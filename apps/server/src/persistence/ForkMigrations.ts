import * as Effect from "effect/Effect";
import * as SqlClient from "effect/sql/SqlClient";

import { COLLABORATOR_LINK_PROOF_KEY } from "./AuthPairingLinks.ts";

const tableExists = Effect.fn("ForkMigrations.tableExists")(function* (name: string) {
  const sql = yield* SqlClient.SqlClient;
  const rows = yield* sql<{ readonly name: string }>`
    SELECT name FROM sqlite_master WHERE type = 'table' AND name = ${name}
  `;
  return rows.length > 0;
});

const indexExists = Effect.fn("ForkMigrations.indexExists")(function* (name: string) {
  const sql = yield* SqlClient.SqlClient;
  const rows = yield* sql<{ readonly name: string }>`
    SELECT name FROM sqlite_master WHERE type = 'index' AND name = ${name}
  `;
  return rows.length > 0;
});

/** Column names, or undefined when the table does not exist (a partial migration run). */
const columnNames = Effect.fn("ForkMigrations.columnNames")(function* (table: string) {
  const sql = yield* SqlClient.SqlClient;
  if (!(yield* tableExists(table))) return undefined;
  const columns = yield* sql<{ readonly name: string }>`
    SELECT name FROM pragma_table_info(${table})
  `;
  return new Set(columns.map((column) => column.name));
});

const PEER_LINK_KEY_PIN_COLUMNS = [
  "key_pin_json",
  "pinned_urls_json",
  "pin_key_secret_name",
] as const;

const inspectPeerLinkKeyPinSchema = Effect.gen(function* () {
  const existing = yield* columnNames("peer_environment_links");
  if (existing === undefined) {
    return {
      hasPeerTable: false,
      missingColumns: [] as ReadonlyArray<string>,
      missingDeadlinesTable: false,
    };
  }
  return {
    hasPeerTable: true,
    missingColumns: PEER_LINK_KEY_PIN_COLUMNS.filter((name) => !existing.has(name)),
    missingDeadlinesTable: !(yield* tableExists("peer_link_code_deadlines")),
  };
});

const peerLinkKeyPins = {
  name: "fork:PeerLinkKeyPins",
  pending: inspectPeerLinkKeyPinSchema.pipe(
    Effect.map(
      (state) =>
        state.hasPeerTable && (state.missingColumns.length > 0 || state.missingDeadlinesTable),
    ),
  ),
  run: Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const state = yield* inspectPeerLinkKeyPinSchema;
    // Pinned peer links keep their addresses in `pinned_urls_json` and store `[]` in `urls_json`
    // so a downgraded server that ignores `key_pin_json` never sends link tokens in clear.
    if (state.missingColumns.includes("key_pin_json")) {
      yield* sql`ALTER TABLE peer_environment_links ADD COLUMN key_pin_json TEXT`;
    }
    if (state.missingColumns.includes("pinned_urls_json")) {
      yield* sql`ALTER TABLE peer_environment_links ADD COLUMN pinned_urls_json TEXT`;
    }
    if (state.missingColumns.includes("pin_key_secret_name")) {
      yield* sql`ALTER TABLE peer_environment_links ADD COLUMN pin_key_secret_name TEXT`;
    }
    if (state.missingDeadlinesTable) {
      yield* sql`
        CREATE TABLE IF NOT EXISTS peer_link_code_deadlines (
          code_hash TEXT PRIMARY KEY,
          deadline_ms INTEGER NOT NULL
        )
      `;
    }
  }),
};

const COLLABORATOR_TABLES = [
  "collaborators",
  "collaborator_directory_state",
  "projection_thread_shares",
  "collaborator_visibility_watermarks",
  "attachment_uploads",
] as const;

const COLLABORATOR_COLUMNS = [
  ["auth_pairing_links", "collaborator_id"],
  ["auth_sessions", "collaborator_id"],
  ["peer_environment_links", "peer_collaborator_id"],
] as const;

const COLLABORATOR_INDEXES = [
  "idx_collaborators_active_name",
  "idx_projection_thread_shares_collaborator",
  "idx_auth_sessions_collaborator",
] as const;

/** Columns to add: those missing from tables that exist. */
const missingCollaboratorColumns = Effect.gen(function* () {
  const missing: Array<(typeof COLLABORATOR_COLUMNS)[number]> = [];
  for (const entry of COLLABORATOR_COLUMNS) {
    const columns = yield* columnNames(entry[0]);
    if (columns !== undefined && !columns.has(entry[1])) missing.push(entry);
  }
  return missing;
});

const collaboratorsAndThreadShares = {
  name: "fork:CollaboratorsAndThreadShares",
  pending: Effect.gen(function* () {
    for (const table of COLLABORATOR_TABLES) {
      if (!(yield* tableExists(table))) return true;
    }
    for (const index of COLLABORATOR_INDEXES) {
      if (index === "idx_auth_sessions_collaborator" && !(yield* tableExists("auth_sessions"))) {
        continue;
      }
      if (!(yield* indexExists(index))) return true;
    }
    return (yield* missingCollaboratorColumns).length > 0;
  }),
  run: Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    yield* sql`
      CREATE TABLE IF NOT EXISTS collaborators (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        initials TEXT NOT NULL,
        default_access TEXT NOT NULL,
        runtime_mode_ceiling TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        revoked_at TEXT
      )
    `;
    // Revoked rows keep their names for the audit trail, so only active names must differ.
    yield* sql`
      CREATE UNIQUE INDEX IF NOT EXISTS idx_collaborators_active_name
        ON collaborators(LOWER(TRIM(name))) WHERE revoked_at IS NULL
    `;
    // Its own revision, so directory changes never invent orchestration sequences.
    yield* sql`
      CREATE TABLE IF NOT EXISTS collaborator_directory_state (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        version INTEGER NOT NULL DEFAULT 0
      )
    `;
    yield* sql`
      INSERT OR IGNORE INTO collaborator_directory_state (singleton, version) VALUES (1, 0)
    `;
    yield* sql`
      CREATE TABLE IF NOT EXISTS projection_thread_shares (
        thread_id TEXT NOT NULL,
        collaborator_id TEXT NOT NULL,
        access TEXT NOT NULL,
        granted_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (thread_id, collaborator_id)
      )
    `;
    yield* sql`
      CREATE INDEX IF NOT EXISTS idx_projection_thread_shares_collaborator
        ON projection_thread_shares(collaborator_id, thread_id)
    `;
    yield* sql`
      CREATE TABLE IF NOT EXISTS collaborator_visibility_watermarks (
        actor_key TEXT PRIMARY KEY,
        sequence INTEGER NOT NULL
      )
    `;
    yield* sql`
      CREATE TABLE IF NOT EXISTS attachment_uploads (
        attachment_id TEXT PRIMARY KEY,
        owner_collaborator_id TEXT,
        target_thread_id TEXT,
        target_project_id TEXT,
        created_at TEXT NOT NULL
      )
    `;
    for (const [table, column] of yield* missingCollaboratorColumns) {
      yield* sql`ALTER TABLE ${sql(table)} ADD COLUMN ${sql(column)} TEXT`;
    }
    if (yield* tableExists("auth_sessions")) {
      yield* sql`
        CREATE INDEX IF NOT EXISTS idx_auth_sessions_collaborator
          ON auth_sessions(collaborator_id) WHERE collaborator_id IS NOT NULL
      `;
    }
  }),
};

/** Collaborator codes minted before they carried `COLLABORATOR_LINK_PROOF_KEY`. */
const unmarkedCollaboratorPairingLinks = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  const columns = yield* columnNames("auth_pairing_links");
  if (columns === undefined || !columns.has("collaborator_id")) return false;
  const rows = yield* sql<{ readonly id: string }>`
    SELECT id FROM auth_pairing_links
    WHERE collaborator_id IS NOT NULL AND proof_key_thumbprint IS NULL
    LIMIT 1
  `;
  return rows.length > 0;
});

const collaboratorPairingLinksRefusedByOlderServers = {
  name: "fork:CollaboratorPairingLinksRefusedByOlderServers",
  pending: unmarkedCollaboratorPairingLinks,
  run: Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    yield* sql`
      UPDATE auth_pairing_links
      SET proof_key_thumbprint = ${COLLABORATOR_LINK_PROOF_KEY}
      WHERE collaborator_id IS NOT NULL AND proof_key_thumbprint IS NULL
    `;
  }),
};

const SIGN_OUT_GENERATION_COLUMNS = [
  ["collaborators", "sign_out_generation", "INTEGER NOT NULL DEFAULT 0"],
  ["auth_pairing_links", "collaborator_sign_out_generation", "INTEGER"],
] as const;

const missingSignOutGenerationColumns = Effect.gen(function* () {
  const missing: Array<(typeof SIGN_OUT_GENERATION_COLUMNS)[number]> = [];
  for (const entry of SIGN_OUT_GENERATION_COLUMNS) {
    const columns = yield* columnNames(entry[0]);
    if (columns !== undefined && !columns.has(entry[1])) missing.push(entry);
  }
  return missing;
});

/**
 * Each sign-out of a collaborator advances its generation; a code or sign-in from an earlier one
 * is refused, even when it raced the cascade that revokes them.
 */
const collaboratorSignOutGenerations = {
  name: "fork:CollaboratorSignOutGenerations",
  pending: missingSignOutGenerationColumns.pipe(Effect.map((missing) => missing.length > 0)),
  run: Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    for (const [table, column, type] of yield* missingSignOutGenerationColumns) {
      yield* sql.unsafe(`ALTER TABLE ${table} ADD COLUMN ${column} ${type}`);
    }
  }),
};

/**
 * A sign-out of every collaborator that has not yet succeeded. It outlives a restart, so a
 * server that failed to sign collaborators out keeps them out until a sign-out succeeds.
 */
const collaboratorSignOutPending = {
  name: "fork:CollaboratorSignOutPending",
  pending: columnNames("collaborator_directory_state").pipe(
    Effect.map((columns) => columns !== undefined && !columns.has("sign_out_pending")),
  ),
  run: Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    yield* sql`
      ALTER TABLE collaborator_directory_state
      ADD COLUMN sign_out_pending INTEGER NOT NULL DEFAULT 0
    `;
  }),
};

/**
 * Idempotent fork-only schema additions applied outside `effect_sql_migrations`
 * so upstream integer migration IDs never collide when merging `upstream/main`.
 */
const FORK_MIGRATIONS = [
  peerLinkKeyPins,
  collaboratorsAndThreadShares,
  collaboratorPairingLinksRefusedByOlderServers,
  collaboratorSignOutGenerations,
  collaboratorSignOutPending,
];

export const hasPendingForkMigrations = Effect.fn("hasPendingForkMigrations")(function* () {
  for (const migration of FORK_MIGRATIONS) {
    if (yield* migration.pending) return true;
  }
  return false;
});

export const runForkMigrations = Effect.fn("runForkMigrations")(function* () {
  const sql = yield* SqlClient.SqlClient;
  const executed: Array<string> = [];
  for (const migration of FORK_MIGRATIONS) {
    if (!(yield* migration.pending)) continue;
    yield* sql.withTransaction(migration.run);
    executed.push(migration.name);
  }
  return executed as ReadonlyArray<string>;
});
