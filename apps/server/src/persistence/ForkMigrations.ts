import * as Effect from "effect/Effect";
import * as SqlClient from "effect/sql/SqlClient";

const PEER_LINK_KEY_PIN_COLUMNS = [
  "key_pin_json",
  "pinned_urls_json",
  "pin_key_secret_name",
] as const;

const inspectPeerLinkKeyPinSchema = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  const peerTable = yield* sql<{ readonly name: string }>`
    SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'peer_environment_links'
  `;
  if (peerTable.length === 0) {
    return {
      hasPeerTable: false,
      missingColumns: [] as ReadonlyArray<string>,
      missingDeadlinesTable: false,
    };
  }
  const columns = yield* sql<{ readonly name: string }>`
    PRAGMA table_info(peer_environment_links)
  `;
  const existing = new Set(columns.map((column) => column.name));
  const missingColumns = PEER_LINK_KEY_PIN_COLUMNS.filter((name) => !existing.has(name));
  const deadlinesTable = yield* sql<{ readonly name: string }>`
    SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'peer_link_code_deadlines'
  `;
  return {
    hasPeerTable: true,
    missingColumns,
    missingDeadlinesTable: deadlinesTable.length === 0,
  };
});

/**
 * Idempotent fork-only schema additions applied outside `effect_sql_migrations`
 * so upstream integer migration IDs never collide when merging `upstream/main`.
 */
export const hasPendingForkMigrations = Effect.fn("hasPendingForkMigrations")(function* () {
  const state = yield* inspectPeerLinkKeyPinSchema;
  return state.hasPeerTable && (state.missingColumns.length > 0 || state.missingDeadlinesTable);
});

export const runForkMigrations = Effect.fn("runForkMigrations")(function* () {
  const sql = yield* SqlClient.SqlClient;
  const state = yield* inspectPeerLinkKeyPinSchema;
  if (!state.hasPeerTable || (state.missingColumns.length === 0 && !state.missingDeadlinesTable)) {
    return [] as ReadonlyArray<string>;
  }
  yield* sql.withTransaction(
    Effect.gen(function* () {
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
  );
  return ["fork:PeerLinkKeyPins"] as ReadonlyArray<string>;
});
