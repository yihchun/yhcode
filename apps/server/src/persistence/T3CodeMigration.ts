// @effect-diagnostics nodeBuiltinImport:off - migration uses worker SQLite snapshots, O_NOFOLLOW copies, inode checks, and statfs.
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodeFSP from "node:fs/promises";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import * as NodeWorkerThreads from "node:worker_threads";

import {
  type T3ExportInput,
  type T3ExportResult,
  type T3ImportInput,
  type T3ImportResult,
  type T3ImportStatus,
  T3MigrationError,
} from "@t3tools/contracts";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as NodeSqliteClient from "@t3tools/shared/nodeSqliteClient";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schedule from "effect/Schedule";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import * as SqlClient from "effect/sql/SqlClient";
import { isSqlError } from "effect/sql/SqlError";

import { resolveHostCliCommand } from "../cli/invocation.ts";
import * as ServerConfig from "../config.ts";
import { rebuildMessageSearch } from "../orchestration-v2/messageSearchIndex.ts";
import { expandHomePath } from "../os-jank.ts";
import * as ServerOwnership from "../serverOwnership.ts";
import { stripInlineSecretsFromRawSettings } from "../settingsSecrets.ts";
import * as DatabaseStorage from "./DatabaseStorage.ts";
import { BUILD_MIGRATION_HEAD } from "./databaseMigrationHead.ts";
import { skippedV2Migrations } from "./Migrations.ts";
import { reconciledV2PreviewHistory } from "./reconcileV2PreviewMigration.ts";

const COMPANION_FILES = ["settings.json", "keybindings.json", "keybindings-migrations"] as const;
const COMPANION_STATE_DIRS = ["attachments", "themes"] as const;
const COMPANION_BASE_DIRS = ["workflows"] as const;

const SESSION_AND_LINK_TABLES = [
  "auth_sessions",
  "auth_pairing_links",
  "peer_environment_links",
  "auth_connect_devices",
  "scheduled_task_webhook_relay_deliveries",
  "scheduled_task_webhook_deliveries",
  "scheduled_task_webhook_pending",
  "scheduled_task_webhook_replay_keys",
  "workflow_hooks",
  "orchestration_v2_effect_outbox",
  "orchestration_v2_effect_outbox_next",
] as const;

const FORK_ONLY_INDEXES = [
  "idx_collaborators_active_name",
  "idx_projection_thread_shares_collaborator",
  "idx_auth_sessions_collaborator",
] as const;

const FORK_ONLY_TABLES = [
  "peer_link_code_deadlines",
  "collaborators",
  "collaborator_directory_state",
  "projection_thread_shares",
  "collaborator_visibility_watermarks",
  "attachment_uploads",
] as const;

const FORK_ONLY_COLUMNS = [
  ["peer_environment_links", "key_pin_json"],
  ["peer_environment_links", "pinned_urls_json"],
  ["peer_environment_links", "pin_key_secret_name"],
  ["peer_environment_links", "peer_collaborator_id"],
  ["auth_sessions", "collaborator_id"],
  ["auth_pairing_links", "collaborator_id"],
  ["auth_pairing_links", "collaborator_sign_out_generation"],
] as const;

const FORK_ONLY_SETTINGS_KEYS = [
  "collaboratorSharingEnabled",
  "enabledShareAccessLevels",
  "ownerDisplayName",
  "ownerInitials",
] as const;

const REQUIRED_T3_TABLES = [
  "effect_sql_migrations",
  "projection_projects",
  "orchestration_v2_projection_threads",
] as const;

const STAGING_DIR_PREFIX = ".t3-import-staging-";
const MAX_IMPORT_APPLY_ATTEMPTS = 2;
const EVENT_LOG_PRUNED_THROUGH = "event_log_pruned_through";
const MAX_COPY_DEPTH = 64;
const SAFE_FOLDER_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._ -]{0,119}$/;

const ImportRequestMarker = Schema.Struct({
  stagingDir: Schema.String,
  requestedAt: Schema.Number,
  attempts: Schema.optionalKey(Schema.Int),
});
const decodeImportRequestMarker = Schema.decodeUnknownEffect(
  Schema.fromJsonString(ImportRequestMarker),
);
const encodeImportRequestMarker = Schema.encodeEffect(Schema.fromJsonString(ImportRequestMarker));

const isMigrationError = Schema.is(T3MigrationError);

const migrationFiles = (path: Path.Path, stateDir: string) => ({
  request: path.join(stateDir, "t3-import-requested.json"),
  failure: path.join(stateDir, "t3-import-failed"),
});

interface SourceInspection {
  readonly tables: ReadonlyArray<string>;
  readonly migrations: ReadonlyArray<{ readonly id: number; readonly name: string }>;
  readonly projectCount: number;
  readonly threadCount: number;
}

const sqliteOpenTarget = (sourcePath: string, immutable: boolean): string =>
  immutable ? `${NodeURL.pathToFileURL(sourcePath).href}?mode=ro&immutable=1` : sourcePath;

const inspectWorkerSource = `
const { parentPort, workerData } = require("node:worker_threads");
const { DatabaseSync } = require("node:sqlite");
const db = new DatabaseSync(workerData.target, { readOnly: true });
try {
  db.exec("PRAGMA busy_timeout = 5000;");
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((r) => String(r.name));
  const tableSet = new Set(tables);
  let migrations = [];
  if (tableSet.has("effect_sql_migrations")) {
    migrations = db
      .prepare("SELECT migration_id, name FROM effect_sql_migrations ORDER BY migration_id")
      .all()
      .map((r) => ({ id: Number(r.migration_id), name: String(r.name) }));
  }
  const hasColumn = (table, column) =>
    db.prepare("SELECT 1 FROM pragma_table_info(?) WHERE name = ?").get(table, column) !== undefined;
  let projectCount = 0;
  if (tableSet.has("projection_projects")) {
    const query = hasColumn("projection_projects", "deleted_at")
      ? "SELECT COUNT(*) AS count FROM projection_projects WHERE deleted_at IS NULL"
      : "SELECT COUNT(*) AS count FROM projection_projects";
    projectCount = Number(db.prepare(query).get()?.count ?? 0);
  }
  let threadCount = 0;
  if (tableSet.has("orchestration_v2_projection_threads")) {
    const query = hasColumn("orchestration_v2_projection_threads", "deleted_at")
      ? "SELECT COUNT(*) AS count FROM orchestration_v2_projection_threads WHERE deleted_at IS NULL"
      : "SELECT COUNT(*) AS count FROM orchestration_v2_projection_threads";
    threadCount = Number(db.prepare(query).get()?.count ?? 0);
  }
  parentPort.postMessage({ tables, migrations, projectCount, threadCount });
} finally {
  db.close();
}
`;

// VACUUM INTO snapshots a live WAL-mode database consistently off the event loop without touching source files.
const snapshotWorkerSource = `
const { workerData } = require("node:worker_threads");
const { DatabaseSync } = require("node:sqlite");
const database = new DatabaseSync(workerData.target, { readOnly: true });
try {
  database.exec("PRAGMA busy_timeout = 5000;");
  database.prepare("VACUUM INTO ?").run(workerData.destinationPath);
} finally {
  database.close();
}
`;

const shouldUseImmutableRead = Effect.fn("T3CodeMigration.shouldUseImmutableRead")(function* (
  sourceStateDir: string,
  sourceDbPath: string,
) {
  const path = yield* Path.Path;
  const fs = yield* FileSystem.FileSystem;
  const held = ServerOwnership.isServerOwnershipHeld(
    path.join(sourceStateDir, "server-runtime.json"),
  );
  if (held) return false;
  const walStat = yield* fs.stat(`${sourceDbPath}-wal`).pipe(Effect.option);
  return Option.isNone(walStat) || Number(walStat.value.size) === 0;
});

const inspectSourceDatabase = Effect.fn("T3CodeMigration.inspectSourceDatabase")(function* (
  sourceStateDir: string,
  sourceDbPath: string,
) {
  const immutable = yield* shouldUseImmutableRead(sourceStateDir, sourceDbPath);
  const target = sqliteOpenTarget(sourceDbPath, immutable);
  return yield* Effect.callback<SourceInspection, T3MigrationError>((resume) => {
    let settled = false;
    let payload: SourceInspection | undefined;
    const done = (effect: Effect.Effect<SourceInspection, T3MigrationError>) => {
      if (settled) return;
      settled = true;
      resume(effect);
    };
    const worker = new NodeWorkerThreads.Worker(inspectWorkerSource, {
      eval: true,
      workerData: { target },
    });
    worker.once("message", (message: SourceInspection) => {
      payload = message;
    });
    worker.once("error", (cause) =>
      done(
        Effect.fail(
          new T3MigrationError({
            reason: `Could not inspect SQLite database at ${sourceDbPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
          }),
        ),
      ),
    );
    worker.once("exit", (code) => {
      if (code === 0 && payload !== undefined) {
        done(Effect.succeed(payload));
      } else {
        done(
          Effect.fail(
            new T3MigrationError({
              reason: `Could not inspect SQLite database at ${sourceDbPath} (worker exited with ${code}).`,
            }),
          ),
        );
      }
    });
    return Effect.promise(() => worker.terminate());
  });
});

const snapshotSqliteDatabase = Effect.fn("T3CodeMigration.snapshotSqliteDatabase")(function* (
  sourceStateDir: string,
  sourceDbPath: string,
  destinationPath: string,
) {
  const immutable = yield* shouldUseImmutableRead(sourceStateDir, sourceDbPath);
  const target = sqliteOpenTarget(sourceDbPath, immutable);
  yield* Effect.callback<void, T3MigrationError>((resume) => {
    let settled = false;
    const done = (effect: Effect.Effect<void, T3MigrationError>) => {
      if (settled) return;
      settled = true;
      resume(effect);
    };
    const fail = (cause: unknown) =>
      done(
        Effect.fail(
          new T3MigrationError({
            reason: `Could not snapshot SQLite database at ${sourceDbPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
          }),
        ),
      );
    const worker = new NodeWorkerThreads.Worker(snapshotWorkerSource, {
      eval: true,
      workerData: { target, destinationPath },
    });
    worker.once("error", fail);
    worker.once("exit", (code) =>
      code === 0 ? done(Effect.void) : fail(new Error(`Snapshot worker exited with ${code}`)),
    );
    return Effect.promise(() => worker.terminate());
  });
});

const validateSourceCompatibility = (inspection: SourceInspection): string | undefined => {
  const tableSet = new Set(inspection.tables);
  for (const required of REQUIRED_T3_TABLES) {
    if (!tableSet.has(required)) {
      return `The database does not look like a T3 Code V2 database (missing table ${required}).`;
    }
  }
  const newer = inspection.migrations
    .filter(({ id }) => id > BUILD_MIGRATION_HEAD)
    .map(({ id, name }) => `${id}_${name}`);
  if (newer.length > 0) {
    return `This T3 Code database has migrations newer than this YHcode build supports: ${newer.join(", ")}. Update YHcode before migrating.`;
  }
  const reconciled = reconciledV2PreviewHistory(inspection.migrations);
  const incompatible =
    reconciled === null ? ["an unexpected V2 preview history"] : skippedV2Migrations(reconciled);
  if (incompatible.length > 0) {
    return `This T3 Code database has an incompatible migration history: ${incompatible.join(", ")}.`;
  }
  return undefined;
};

/** Rejects dangling symlinks along `targetPath` and returns the canonical on-disk path. */
const resolveVerifiedPath = Effect.fn("T3CodeMigration.resolveVerifiedPath")(function* (
  targetPath: string,
) {
  const path = yield* Path.Path;
  const resolved = path.resolve(targetPath);

  return yield* Effect.try({
    try: () => {
      // Walk every existing prefix to catch dangling symlinks before falling back to an ancestor.
      const parsed = path.parse(resolved);
      const rest = resolved.slice(parsed.root.length);
      const segments = rest.length === 0 ? [] : rest.split(path.sep).filter(Boolean);
      let prefix = parsed.root;
      let existingPrefix = parsed.root;
      let trailingStart = segments.length;

      for (let i = 0; i < segments.length; i++) {
        prefix = path.join(prefix, segments[i]!);
        let lstat: NodeFS.Stats;
        try {
          lstat = NodeFS.lstatSync(prefix);
        } catch (cause) {
          if ((cause as NodeJS.ErrnoException)?.code === "ENOENT") {
            trailingStart = i;
            break;
          }
          throw cause;
        }
        if (lstat.isSymbolicLink()) {
          try {
            NodeFS.statSync(prefix);
          } catch (cause) {
            if ((cause as NodeJS.ErrnoException)?.code === "ENOENT") {
              throw new T3MigrationError({
                reason: `Path ${targetPath} contains a dangling symbolic link at ${prefix}.`,
              });
            }
            throw cause;
          }
        }
        existingPrefix = prefix;
      }

      const realPrefix = NodeFS.realpathSync.native(existingPrefix);
      const trailing = segments.slice(trailingStart);
      return trailing.length === 0 ? realPrefix : path.join(realPrefix, ...trailing);
    },
    catch: (cause) =>
      isMigrationError(cause)
        ? cause
        : new T3MigrationError({
            reason: `Could not resolve path ${targetPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
          }),
  });
});

const statIdentity = (targetPath: string): string | null => {
  try {
    const stat = NodeFS.statSync(targetPath, { bigint: true });
    return `${stat.dev}:${stat.ino}`;
  } catch {
    return null;
  }
};

const ancestorIdentities = (path: Path.Path, targetPath: string): Set<string> => {
  const ids = new Set<string>();
  let current = path.resolve(targetPath);
  while (true) {
    const id = statIdentity(current);
    if (id !== null) ids.add(id);
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return ids;
};

const isSameOrWithinPath = (
  path: Path.Path,
  candidate: string,
  ancestor: string,
  platform: NodeJS.Platform,
): boolean => {
  const normalize = (value: string) =>
    platform === "darwin" || platform === "win32" ? value.toLowerCase() : value;
  const relative = path.relative(normalize(ancestor), normalize(candidate));
  if (
    relative === "" ||
    (relative !== ".." &&
      !relative.startsWith(`..${path.sep}`) &&
      !relative.startsWith("../") &&
      !path.isAbsolute(relative))
  ) {
    return true;
  }
  const ancestorId = statIdentity(ancestor);
  return ancestorId !== null && ancestorIdentities(path, candidate).has(ancestorId);
};

const pathsOverlap = (
  path: Path.Path,
  left: string,
  right: string,
  platform: NodeJS.Platform,
): boolean =>
  isSameOrWithinPath(path, left, right, platform) ||
  isSameOrWithinPath(path, right, left, platform);

const formatGiB = (bytes: number) => `${(bytes / 1024 ** 3).toFixed(2)} GiB`;

const checkDiskSpaceForCopy = Effect.fn("T3CodeMigration.checkDiskSpaceForCopy")(function* (
  destinationDir: string,
  sourceDbPath: string,
) {
  const path = yield* Path.Path;
  const fs = yield* FileSystem.FileSystem;
  const dbStat = yield* fs.stat(sourceDbPath).pipe(Effect.option);
  const walStat = yield* fs.stat(`${sourceDbPath}-wal`).pipe(Effect.option);
  const sourceBytes =
    (Option.isSome(dbStat) ? Number(dbStat.value.size) : 0) +
    (Option.isSome(walStat) ? Number(walStat.value.size) : 0);
  // Snapshot + VACUUM copy + companion headroom.
  const neededBytes = Math.ceil(sourceBytes * 2.5);
  if (neededBytes === 0) return;

  let probeDir = path.resolve(destinationDir);
  while (!(yield* fs.exists(probeDir))) {
    const parent = path.dirname(probeDir);
    if (parent === probeDir) break;
    probeDir = parent;
  }
  const stats = yield* Effect.tryPromise({
    try: () => NodeFSP.statfs(probeDir),
    catch: () => undefined,
  }).pipe(Effect.option);
  if (Option.isNone(stats)) return;
  const freeBytes = Number(stats.value.bavail) * Number(stats.value.bsize);
  if (Number.isFinite(freeBytes) && freeBytes < neededBytes) {
    return yield* new T3MigrationError({
      reason: `Not enough free disk space in ${probeDir}. Need about ${formatGiB(neededBytes)}, only ${formatGiB(freeBytes)} available.`,
    });
  }
});

const existingTableSet = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  const rows = yield* sql<{ readonly name: string }>`
    SELECT name FROM sqlite_master WHERE type = 'table'
  `;
  return new Set(rows.map((row) => row.name));
});

const tableColumnSet = Effect.fnUntraced(function* (table: string) {
  const sql = yield* SqlClient.SqlClient;
  const rows = yield* sql<{ readonly name: string }>`
    SELECT name FROM pragma_table_info(${table})
  `;
  return new Set(rows.map((row) => row.name));
});

const readDatabaseCounts = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  const tables = yield* existingTableSet;
  let projectCount = 0;
  let threadCount = 0;
  if (tables.has("projection_projects")) {
    const columns = yield* tableColumnSet("projection_projects");
    const rows = columns.has("deleted_at")
      ? yield* sql<{ readonly count: number }>`
          SELECT COUNT(*) AS count FROM projection_projects WHERE deleted_at IS NULL
        `
      : yield* sql<{ readonly count: number }>`
          SELECT COUNT(*) AS count FROM projection_projects
        `;
    projectCount = Number(rows[0]?.count ?? 0);
  }
  if (tables.has("orchestration_v2_projection_threads")) {
    const columns = yield* tableColumnSet("orchestration_v2_projection_threads");
    const rows = columns.has("deleted_at")
      ? yield* sql<{ readonly count: number }>`
          SELECT COUNT(*) AS count
          FROM orchestration_v2_projection_threads
          WHERE deleted_at IS NULL
        `
      : yield* sql<{ readonly count: number }>`
          SELECT COUNT(*) AS count FROM orchestration_v2_projection_threads
        `;
    threadCount = Number(rows[0]?.count ?? 0);
  }
  return { projectCount, threadCount };
});

const readMigrationHead = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  const tables = yield* existingTableSet;
  if (!tables.has("effect_sql_migrations")) return undefined;
  const rows = yield* sql<{ readonly head: number | null }>`
    SELECT MAX(migration_id) AS head FROM effect_sql_migrations
  `;
  const head = rows[0]?.head;
  return typeof head === "number" && Number.isInteger(head) ? head : undefined;
});

const verifyQuickCheck = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  const rows = yield* sql<{ readonly quick_check: string }>`PRAGMA quick_check`;
  const ok = rows.length === 1 && rows[0]?.quick_check === "ok";
  if (!ok) {
    return yield* new T3MigrationError({
      reason: `SQLite integrity check failed: ${rows.map((r) => r.quick_check).join("; ") || "unknown error"}.`,
    });
  }
});

const scrubSharedCredentials = Effect.fnUntraced(function* (
  tables: ReadonlySet<string>,
  options: { readonly disableScheduledTasks: boolean },
) {
  const sql = yield* SqlClient.SqlClient;
  for (const table of SESSION_AND_LINK_TABLES) {
    if (tables.has(table)) {
      yield* sql`DELETE FROM ${sql(table)}`;
    }
  }
  if (tables.has("scheduled_tasks")) {
    const columns = yield* tableColumnSet("scheduled_tasks");
    if (columns.has("webhook_token")) {
      yield* sql`UPDATE scheduled_tasks SET webhook_token = NULL`;
    }
    if (columns.has("webhook_secret")) {
      yield* sql`UPDATE scheduled_tasks SET webhook_secret = NULL`;
    }
    if (options.disableScheduledTasks && columns.has("enabled")) {
      yield* sql`UPDATE scheduled_tasks SET enabled = 0`;
    }
  }
});

const sanitizeImportedDatabase = Effect.fn("T3CodeMigration.sanitizeImportedDatabase")(function* (
  stagedDbPath: string,
) {
  return yield* Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const tables = yield* existingTableSet;
    yield* sql.withTransaction(
      Effect.gen(function* () {
        yield* scrubSharedCredentials(tables, { disableScheduledTasks: true });
        // Advance the prune watermark to the imported head so any client with a smaller cursor reloads a full snapshot.
        if (
          tables.has("orchestration_v2_projection_metadata") &&
          tables.has("orchestration_v2_events")
        ) {
          const headRows = yield* sql<{ readonly head: number | null }>`
            SELECT MAX(sequence) AS head FROM orchestration_v2_events
          `;
          const head = Number(headRows[0]?.head ?? 0);
          if (head > 0) {
            const metaCols = yield* tableColumnSet("orchestration_v2_projection_metadata");
            if (metaCols.has("projection_name") && metaCols.has("last_sequence")) {
              const nowIso = DateTime.formatIso(yield* DateTime.now);
              if (metaCols.has("updated_at")) {
                yield* sql`
                  INSERT INTO orchestration_v2_projection_metadata (projection_name, last_sequence, updated_at)
                  VALUES (${EVENT_LOG_PRUNED_THROUGH}, ${head}, ${nowIso})
                  ON CONFLICT(projection_name) DO UPDATE SET
                    last_sequence = MAX(last_sequence, excluded.last_sequence),
                    updated_at = excluded.updated_at
                `;
              } else {
                yield* sql`
                  INSERT INTO orchestration_v2_projection_metadata (projection_name, last_sequence)
                  VALUES (${EVENT_LOG_PRUNED_THROUGH}, ${head})
                  ON CONFLICT(projection_name) DO UPDATE SET
                    last_sequence = MAX(last_sequence, excluded.last_sequence)
                `;
              }
            }
          }
        }
      }),
    );
    const counts = yield* readDatabaseCounts;
    yield* sql`PRAGMA auto_vacuum = INCREMENTAL`;
    yield* sql`VACUUM`;
    yield* rebuildMessageSearch(sql);
    yield* verifyQuickCheck;
    yield* sql`PRAGMA wal_checkpoint(TRUNCATE)`;
    return counts;
  }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: stagedDbPath, writerWorker: true })));
});

const checkCollaboratorExportBlockers = Effect.fnUntraced(function* (tables: ReadonlySet<string>) {
  const sql = yield* SqlClient.SqlClient;
  if (tables.has("projection_thread_shares")) {
    const shareCols = yield* tableColumnSet("projection_thread_shares");
    const rows = shareCols.has("revoked_at")
      ? yield* sql<{ readonly count: number }>`
          SELECT COUNT(*) AS count FROM projection_thread_shares WHERE revoked_at IS NULL
        `
      : yield* sql<{ readonly count: number }>`
          SELECT COUNT(*) AS count FROM projection_thread_shares
        `;
    if (Number(rows[0]?.count ?? 0) > 0) {
      return yield* new T3MigrationError({
        reason:
          "Cannot export while threads are shared with collaborators. Unshare all threads in YHcode before exporting back to T3 Code.",
      });
    }
  }

  if (tables.has("orchestration_v2_projection_threads")) {
    const cols = yield* tableColumnSet("orchestration_v2_projection_threads");
    if (cols.has("payload_json")) {
      const rows = yield* sql<{ readonly count: number }>`
        SELECT COUNT(*) AS count
        FROM orchestration_v2_projection_threads
        WHERE deleted_at IS NULL
          AND json_valid(payload_json)
          AND json_type(payload_json, '$.collaboration.shares') = 'array'
          AND json_array_length(json_extract(payload_json, '$.collaboration.shares')) > 0
      `;
      if (Number(rows[0]?.count ?? 0) > 0) {
        return yield* new T3MigrationError({
          reason:
            "Cannot export while threads are shared with collaborators. Unshare all threads in YHcode before exporting back to T3 Code.",
        });
      }
    }
  }

  if (tables.has("orchestration_v2_projection_turn_items")) {
    const cols = yield* tableColumnSet("orchestration_v2_projection_turn_items");
    if (cols.has("payload_json") && cols.has("type") && cols.has("status")) {
      const hasRuns = tables.has("orchestration_v2_projection_runs");
      const rows = hasRuns
        ? yield* sql<{ readonly count: number }>`
            SELECT COUNT(*) AS count
            FROM orchestration_v2_projection_turn_items AS items
            LEFT JOIN orchestration_v2_projection_runs AS runs
              ON runs.run_id = items.run_id
            WHERE items.type = 'user_message'
              AND json_valid(items.payload_json)
              AND json_extract(items.payload_json, '$.inputIntent') = 'queued_turn'
              AND (
                runs.status IN ('queued', 'pending', 'running')
                OR (runs.run_id IS NULL AND items.status NOT IN ('completed', 'cancelled', 'failed'))
              )
              AND (
                json_extract(items.payload_json, '$.author.kind') = 'collaborator'
                OR json_extract(items.payload_json, '$.author.collaboratorId') IS NOT NULL
                OR json_extract(items.payload_json, '$.editedBy.kind') = 'collaborator'
                OR json_extract(items.payload_json, '$.collaboratorId') IS NOT NULL
              )
          `
        : yield* sql<{ readonly count: number }>`
            SELECT COUNT(*) AS count
            FROM orchestration_v2_projection_turn_items
            WHERE type = 'user_message'
              AND status NOT IN ('completed', 'cancelled', 'failed')
              AND json_valid(payload_json)
              AND json_extract(payload_json, '$.inputIntent') = 'queued_turn'
              AND (
                json_extract(payload_json, '$.author.kind') = 'collaborator'
                OR json_extract(payload_json, '$.author.collaboratorId') IS NOT NULL
                OR json_extract(payload_json, '$.editedBy.kind') = 'collaborator'
                OR json_extract(payload_json, '$.collaboratorId') IS NOT NULL
              )
          `;
      if (Number(rows[0]?.count ?? 0) > 0) {
        return yield* new T3MigrationError({
          reason:
            "Cannot export while collaborator-queued turn inputs exist. Clear queued collaborator messages before exporting back to T3 Code.",
        });
      }
    }
  }

  if (tables.has("orchestration_v2_projection_runs")) {
    const cols = yield* tableColumnSet("orchestration_v2_projection_runs");
    if (cols.has("payload_json") && cols.has("status")) {
      const rows = yield* sql<{ readonly count: number }>`
        SELECT COUNT(*) AS count
        FROM orchestration_v2_projection_runs
        WHERE status IN ('queued', 'pending', 'running')
          AND json_valid(payload_json)
          AND (
            json_extract(payload_json, '$.runtimeModeCeiling') IS NOT NULL
            OR json_extract(payload_json, '$.collaboratorId') IS NOT NULL
            OR json_extract(payload_json, '$.author.kind') = 'collaborator'
          )
      `;
      if (Number(rows[0]?.count ?? 0) > 0) {
        return yield* new T3MigrationError({
          reason:
            "Cannot export while collaborator-authored runs are queued or running. Wait for or cancel them before exporting back to T3 Code.",
        });
      }
    }
  }
});

const sanitizeExportedDatabase = Effect.fn("T3CodeMigration.sanitizeExportedDatabase")(function* (
  exportedDbPath: string,
) {
  return yield* Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const tables = yield* existingTableSet;
    yield* checkCollaboratorExportBlockers(tables);
    const counts = yield* readDatabaseCounts;
    const migrationHead = yield* readMigrationHead;
    yield* sql.withTransaction(
      Effect.gen(function* () {
        yield* scrubSharedCredentials(tables, { disableScheduledTasks: false });
        if (tables.has("orchestration_v2_events")) {
          const eventCols = yield* tableColumnSet("orchestration_v2_events");
          if (eventCols.has("event_type")) {
            yield* sql`
              DELETE FROM orchestration_v2_events
              WHERE event_type = 'thread.collaboration-updated'
            `;
          }
        }
        if (tables.has("orchestration_v2_projection_threads")) {
          const threadCols = yield* tableColumnSet("orchestration_v2_projection_threads");
          if (threadCols.has("payload_json")) {
            yield* sql`
              UPDATE orchestration_v2_projection_threads
              SET payload_json = json_remove(payload_json, '$.collaboration')
              WHERE json_valid(payload_json)
                AND json_extract(payload_json, '$.collaboration') IS NOT NULL
            `;
          }
        }
        for (const index of FORK_ONLY_INDEXES) {
          yield* sql`DROP INDEX IF EXISTS ${sql(index)}`;
        }
        for (const table of FORK_ONLY_TABLES) {
          if (tables.has(table)) {
            yield* sql`DROP TABLE IF EXISTS ${sql(table)}`;
          }
        }
        for (const [table, column] of FORK_ONLY_COLUMNS) {
          if (!tables.has(table)) continue;
          const columns = yield* tableColumnSet(table);
          if (columns.has(column)) {
            yield* sql`ALTER TABLE ${sql(table)} DROP COLUMN ${sql(column)}`;
          }
        }
      }),
    );
    yield* sql`PRAGMA auto_vacuum = INCREMENTAL`;
    yield* sql`VACUUM`;
    yield* rebuildMessageSearch(sql);
    yield* verifyQuickCheck;
    yield* sql`PRAGMA wal_checkpoint(TRUNCATE)`;
    return { ...counts, migrationHead };
  }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: exportedDbPath, writerWorker: true })));
});

const checkpointTargetAndReadOwnerSessions = Effect.fn(
  "T3CodeMigration.checkpointTargetAndReadOwnerSessions",
)(function* (databasePath: string, readOwnerSessions: boolean) {
  const fs = yield* FileSystem.FileSystem;
  if (!(yield* fs.exists(databasePath))) {
    return {
      columns: [] as ReadonlyArray<string>,
      rows: [] as ReadonlyArray<Record<string, unknown>>,
    };
  }
  return yield* Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    yield* sql`PRAGMA busy_timeout = 0`;
    yield* sql`PRAGMA main.locking_mode = EXCLUSIVE`;
    yield* sql`BEGIN EXCLUSIVE`;
    yield* sql`COMMIT`;
    yield* sql`PRAGMA wal_checkpoint(TRUNCATE)`;

    if (!readOwnerSessions) {
      return {
        columns: [] as ReadonlyArray<string>,
        rows: [] as ReadonlyArray<Record<string, unknown>>,
      };
    }
    const tables = yield* existingTableSet;
    if (!tables.has("auth_sessions")) {
      return {
        columns: [] as ReadonlyArray<string>,
        rows: [] as ReadonlyArray<Record<string, unknown>>,
      };
    }
    const cols = [...(yield* tableColumnSet("auth_sessions"))].filter(
      (col) => col !== "collaborator_id",
    );
    const allCols = yield* tableColumnSet("auth_sessions");
    const whereParts: Array<string> = [];
    if (allCols.has("revoked_at")) whereParts.push("revoked_at IS NULL");
    if (allCols.has("collaborator_id")) whereParts.push("collaborator_id IS NULL");
    const selectList = cols.map((col) => `"${col.replaceAll('"', '""')}"`).join(", ");
    const whereClause = whereParts.length === 0 ? "" : ` WHERE ${whereParts.join(" AND ")}`;
    const rows = yield* sql.unsafe<Record<string, unknown>>(
      `SELECT ${selectList} FROM auth_sessions${whereClause}`,
    );
    return { columns: cols, rows };
  }).pipe(
    Effect.provide(NodeSqliteClient.layer({ filename: databasePath, writerWorker: true })),
    Effect.mapError((cause) =>
      isSqlError(cause) && cause.reason._tag === "LockTimeoutError"
        ? new T3MigrationError({
            reason:
              "Stop the YHcode server and desktop app before running this migration on its database.",
          })
        : new T3MigrationError({
            reason: `Could not lock YHcode database at ${databasePath}: ${cause instanceof Error ? cause.message : String(cause)}`,
          }),
    ),
  );
});

const restoreOwnerSessionsIntoStagedDb = Effect.fn(
  "T3CodeMigration.restoreOwnerSessionsIntoStagedDb",
)(function* (
  stagedDbPath: string,
  preserved: {
    readonly columns: ReadonlyArray<string>;
    readonly rows: ReadonlyArray<Record<string, unknown>>;
  },
) {
  if (preserved.rows.length === 0) return;
  yield* Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const tables = yield* existingTableSet;
    if (!tables.has("auth_sessions")) return;
    const targetCols = yield* tableColumnSet("auth_sessions");
    const sharedCols = preserved.columns.filter((col) => targetCols.has(col));
    if (sharedCols.length === 0) return;
    const colList = sharedCols.map((col) => `"${col.replaceAll('"', '""')}"`).join(", ");
    const placeholders = sharedCols.map(() => "?").join(", ");
    yield* sql.withTransaction(
      Effect.forEach(
        preserved.rows,
        (row) =>
          sql.unsafe(
            `INSERT OR REPLACE INTO auth_sessions (${colList}) VALUES (${placeholders})`,
            sharedCols.map((col) => row[col] ?? null),
          ),
        { discard: true },
      ),
    );
    yield* sql`PRAGMA wal_checkpoint(TRUNCATE)`;
  }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: stagedDbPath, writerWorker: true })));
});

const verifyStagedDatabaseIntegrity = Effect.fn("T3CodeMigration.verifyStagedDatabaseIntegrity")(
  function* (stagedDbPath: string) {
    yield* verifyQuickCheck.pipe(
      Effect.provide(NodeSqliteClient.layer({ filename: stagedDbPath, writerWorker: true })),
    );
  },
);

const sanitizeSettingsJson = (raw: string, mode: "import" | "export"): string | null => {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }
  const sanitized = stripInlineSecretsFromRawSettings(parsed as Record<string, unknown>);
  if (mode === "import") {
    delete sanitized.guestSharingEnabled;
  } else {
    for (const key of FORK_ONLY_SETTINGS_KEYS) {
      delete sanitized[key];
    }
  }
  return `${JSON.stringify(sanitized, null, 2)}\n`;
};

const O_NOFOLLOW = NodeFS.constants.O_NOFOLLOW ?? 0;

/** Reads a regular file without following symlinks; returns `null` for symlinks, missing, or special files. */
const readRegularFileNoFollow = (filePath: string): Buffer | null => {
  let lstat: NodeFS.Stats;
  try {
    lstat = NodeFS.lstatSync(filePath);
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw cause;
  }
  if (!lstat.isFile() || lstat.isSymbolicLink()) return null;
  const fd = NodeFS.openSync(filePath, NodeFS.constants.O_RDONLY | O_NOFOLLOW);
  try {
    const fstat = NodeFS.fstatSync(fd);
    if (!fstat.isFile()) return null;
    return NodeFS.readFileSync(fd);
  } finally {
    NodeFS.closeSync(fd);
  }
};

const writePrivateFile = (filePath: string, data: string | Buffer, mode = 0o600): void => {
  NodeFS.writeFileSync(filePath, data, { mode });
  try {
    NodeFS.chmodSync(filePath, mode);
  } catch {
    // Windows does not enforce POSIX permission bits.
  }
};

const ensurePrivateDirectory = (dirPath: string): void => {
  NodeFS.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  try {
    NodeFS.chmodSync(dirPath, 0o700);
  } catch {
    // Windows does not enforce POSIX permission bits.
  }
};

const copyRegularFileNoFollow = (srcPath: string, dstPath: string, mode = 0o600): boolean => {
  const content = readRegularFileNoFollow(srcPath);
  if (content === null) return false;
  writePrivateFile(dstPath, content, mode);
  return true;
};

const copyDirectoryNoFollow = (srcDir: string, dstDir: string, depth = 0): boolean => {
  if (depth > MAX_COPY_DEPTH) return false;
  let lstat: NodeFS.Stats;
  try {
    lstat = NodeFS.lstatSync(srcDir);
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException)?.code === "ENOENT") return false;
    throw cause;
  }
  if (!lstat.isDirectory() || lstat.isSymbolicLink()) return false;
  ensurePrivateDirectory(dstDir);
  for (const entry of NodeFS.readdirSync(srcDir, { withFileTypes: true })) {
    const srcEntry = NodePath.join(srcDir, entry.name);
    const dstEntry = NodePath.join(dstDir, entry.name);
    let entryStat: NodeFS.Stats;
    try {
      entryStat = NodeFS.lstatSync(srcEntry);
    } catch {
      continue;
    }
    if (entryStat.isSymbolicLink()) continue;
    if (entryStat.isDirectory()) {
      copyDirectoryNoFollow(srcEntry, dstEntry, depth + 1);
    } else if (entryStat.isFile()) {
      copyRegularFileNoFollow(srcEntry, dstEntry, 0o600);
    }
  }
  return true;
};

/** Moves a file or directory, falling back to symlink-safe copy + remove across filesystems (`EXDEV`). */
const movePathSafe = (src: string, dst: string): void => {
  try {
    NodeFS.renameSync(src, dst);
    return;
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException)?.code !== "EXDEV") throw cause;
  }
  const lstat = NodeFS.lstatSync(src);
  if (lstat.isDirectory()) {
    copyDirectoryNoFollow(src, dst);
    NodeFS.rmSync(src, { recursive: true, force: true });
  } else if (lstat.isFile()) {
    copyRegularFileNoFollow(src, dst, 0o600);
    NodeFS.rmSync(src, { force: true });
  } else {
    throw new T3MigrationError({ reason: `Cannot move non-regular path ${src}.` });
  }
};

const copyCompanionFiles = Effect.fn("T3CodeMigration.copyCompanionFiles")(function* (input: {
  readonly sourceStateDir: string;
  readonly sourceBaseDir: string | null;
  readonly destStateDir: string;
  readonly destBaseDir: string;
  readonly mode: "import" | "export";
}) {
  const path = yield* Path.Path;
  const copied: Array<string> = ["statev2.sqlite"];

  for (const file of COMPANION_FILES) {
    const src = path.join(input.sourceStateDir, file);
    const dst = path.join(input.destStateDir, file);
    if (file === "settings.json") {
      const raw = yield* Effect.sync(() => readRegularFileNoFollow(src));
      if (raw === null) continue;
      const sanitized = sanitizeSettingsJson(raw.toString("utf8"), input.mode);
      if (sanitized === null) {
        yield* Effect.logWarning(
          "Skipping settings.json during migration because it is not valid JSON.",
          { src },
        );
        continue;
      }
      yield* Effect.sync(() => writePrivateFile(dst, sanitized, 0o600));
      copied.push(file);
    } else {
      const didCopy = yield* Effect.sync(() => copyRegularFileNoFollow(src, dst, 0o600));
      if (didCopy) copied.push(file);
    }
  }

  for (const dir of COMPANION_STATE_DIRS) {
    const src = path.join(input.sourceStateDir, dir);
    const dst = path.join(input.destStateDir, dir);
    const didCopy = yield* Effect.sync(() => copyDirectoryNoFollow(src, dst));
    if (didCopy) copied.push(`${dir}/`);
  }

  if (input.sourceBaseDir !== null) {
    for (const dir of COMPANION_BASE_DIRS) {
      const src = path.join(input.sourceBaseDir, dir);
      const dst = path.join(input.destBaseDir, dir);
      const didCopy = yield* Effect.sync(() => copyDirectoryNoFollow(src, dst));
      if (didCopy) copied.push(`${dir}/`);
    }
  }

  return copied;
});

/** Resolves a user-supplied T3 Code home or userdata path into `{ sourceStateDir, sourceBaseDir }`. */
const resolveT3SourcePaths = Effect.fn("T3CodeMigration.resolveT3SourcePaths")(function* (
  sourcePath?: string,
) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const homeDir = yield* HostProcess.HomeDirectory;
  const raw =
    sourcePath === undefined || sourcePath.trim() === ""
      ? path.join(homeDir, ".t3")
      : path.resolve(yield* expandHomePath(sourcePath.trim()));
  const nestedUserdata = path.join(raw, "userdata");
  if (yield* fs.exists(path.join(nestedUserdata, "statev2.sqlite"))) {
    return { sourceStateDir: nestedUserdata, sourceBaseDir: raw };
  }
  if (yield* fs.exists(path.join(raw, "statev2.sqlite"))) {
    return {
      sourceStateDir: raw,
      sourceBaseDir: path.basename(raw) === "userdata" ? path.dirname(raw) : null,
    };
  }
  return { sourceStateDir: nestedUserdata, sourceBaseDir: raw };
});

/**
 * Validates import source and target paths before touching the filesystem or taking locks.
 * Rejects dangling symlinks, target overlapping `~/.t3`, bidirectional source/target overlap, and missing source DB.
 */
export const validateImportPaths = Effect.fn("T3CodeMigration.validateImportPaths")(
  function* (input: {
    readonly targetBaseDir: string;
    readonly targetStateDir: string;
    readonly sourcePath?: string | undefined;
  }) {
    const path = yield* Path.Path;
    const homeDir = yield* HostProcess.HomeDirectory;
    const platform = yield* HostProcess.Platform;
    const { sourceStateDir, sourceBaseDir } = yield* resolveT3SourcePaths(input.sourcePath);

    const [canonicalT3Home, canonicalSourceState, canonicalTargetState, canonicalTargetBase] =
      yield* Effect.all([
        resolveVerifiedPath(path.join(homeDir, ".t3")),
        resolveVerifiedPath(sourceStateDir),
        resolveVerifiedPath(input.targetStateDir),
        resolveVerifiedPath(input.targetBaseDir),
      ]);
    const canonicalSourceBase =
      sourceBaseDir === null ? null : yield* resolveVerifiedPath(sourceBaseDir);

    if (
      pathsOverlap(path, canonicalTargetBase, canonicalT3Home, platform) ||
      pathsOverlap(path, canonicalTargetState, canonicalT3Home, platform)
    ) {
      return yield* new T3MigrationError({
        reason:
          "Refusing to migrate into ~/.t3. Point YHcode to a separate data directory (default ~/.yhcode).",
      });
    }

    if (
      pathsOverlap(path, canonicalSourceState, canonicalTargetBase, platform) ||
      pathsOverlap(path, canonicalSourceState, canonicalTargetState, platform) ||
      (canonicalSourceBase !== null &&
        pathsOverlap(path, canonicalSourceBase, canonicalTargetBase, platform))
    ) {
      return yield* new T3MigrationError({
        reason: "The T3 Code source directory overlaps with this YHcode installation.",
      });
    }

    const sourceDbPath = path.join(canonicalSourceState, "statev2.sqlite");
    const dbStat = yield* Effect.sync(() => {
      try {
        return NodeFS.lstatSync(sourceDbPath);
      } catch {
        return null;
      }
    });
    if (dbStat === null || dbStat.isSymbolicLink() || !dbStat.isFile()) {
      return yield* new T3MigrationError({
        reason: `No regular T3 Code database was found at ${sourceDbPath}.`,
      });
    }

    return {
      sourceStateDir: canonicalSourceState,
      sourceBaseDir: canonicalSourceBase,
      sourceDbPath,
      targetStateDir: canonicalTargetState,
      targetBaseDir: canonicalTargetBase,
    };
  },
);

const stageImportFromT3 = Effect.fn("T3CodeMigration.stageImportFromT3")(function* (input: {
  readonly sourceStateDir: string;
  readonly sourceBaseDir: string | null;
  readonly sourceDbPath: string;
  readonly targetStateDir: string;
  readonly stagingDir: string;
}) {
  const path = yield* Path.Path;
  const inspection = yield* inspectSourceDatabase(input.sourceStateDir, input.sourceDbPath);
  const incompatible = validateSourceCompatibility(inspection);
  if (incompatible !== undefined) {
    return yield* new T3MigrationError({ reason: incompatible });
  }
  yield* checkDiskSpaceForCopy(input.targetStateDir, input.sourceDbPath);

  const stagedUserdata = path.join(input.stagingDir, "userdata");
  const stagedDbPath = path.join(stagedUserdata, "statev2.sqlite");

  return yield* Effect.gen(function* () {
    yield* Effect.sync(() => {
      NodeFS.mkdirSync(input.stagingDir, { mode: 0o700 });
      try {
        NodeFS.chmodSync(input.stagingDir, 0o700);
      } catch {
        // Ignore on platforms without POSIX chmod.
      }
      ensurePrivateDirectory(stagedUserdata);
    });
    yield* snapshotSqliteDatabase(input.sourceStateDir, input.sourceDbPath, stagedDbPath);
    yield* Effect.sync(() => {
      try {
        NodeFS.chmodSync(stagedDbPath, 0o600);
      } catch {
        // Ignore on platforms without POSIX chmod.
      }
    });
    const counts = yield* sanitizeImportedDatabase(stagedDbPath);
    const copiedItems = yield* copyCompanionFiles({
      sourceStateDir: input.sourceStateDir,
      sourceBaseDir: input.sourceBaseDir,
      destStateDir: stagedUserdata,
      destBaseDir: input.stagingDir,
      mode: "import",
    });
    return { ...counts, copiedItems };
  }).pipe(
    Effect.onExit((exit) =>
      Exit.isFailure(exit)
        ? Effect.sync(() => NodeFS.rmSync(input.stagingDir, { recursive: true, force: true }))
        : Effect.void,
    ),
  );
});

const formatExportTimestamp = (epochMs: number): string => {
  const parts = DateTime.toPartsUtc(DateTime.makeUnsafe(epochMs));
  const pad = (value: number) => String(value).padStart(2, "0");
  return [
    parts.year,
    pad(parts.month),
    pad(parts.day),
    "-",
    pad(parts.hour),
    pad(parts.minute),
    pad(parts.second),
  ].join("");
};

const applyStagedImport = Effect.fn("T3CodeMigration.applyStagedImport")(function* (input: {
  readonly stagingDir: string;
  readonly targetStateDir: string;
  readonly targetBaseDir: string;
  readonly preserveTargetOwnerSessions: boolean;
  readonly acquireOwnershipLock: boolean;
}) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const stagedUserdata = path.join(input.stagingDir, "userdata");
  const stagedDbPath = path.join(stagedUserdata, "statev2.sqlite");
  if (!(yield* fs.exists(stagedDbPath))) {
    return yield* new T3MigrationError({
      reason: `Staged import database is missing at ${stagedDbPath}.`,
    });
  }

  const doSwap = Effect.gen(function* () {
    yield* verifyStagedDatabaseIntegrity(stagedDbPath);

    const targetDbPath = path.join(input.targetStateDir, "statev2.sqlite");
    yield* Effect.sync(() => ensurePrivateDirectory(input.targetStateDir));

    const preservedSessions = yield* checkpointTargetAndReadOwnerSessions(
      targetDbPath,
      input.preserveTargetOwnerSessions,
    );
    if (preservedSessions.rows.length > 0) {
      yield* restoreOwnerSessionsIntoStagedDb(stagedDbPath, preservedSessions);
      yield* verifyStagedDatabaseIntegrity(stagedDbPath);
    }

    const nowMs = yield* Clock.currentTimeMillis;
    const backupDir = path.join(
      input.targetStateDir,
      `pre-t3-import-${formatExportTimestamp(nowMs)}-${NodeCrypto.randomBytes(3).toString("hex")}`,
    );
    const backupUserdata = path.join(backupDir, "userdata");

    // Collect every replacement pair so we back up all replaced state and can roll back cleanly on failure.
    const plannedSwaps: Array<{
      readonly staged: string;
      readonly target: string;
      readonly backup: string;
      readonly isDb?: boolean;
    }> = [
      {
        staged: stagedDbPath,
        target: targetDbPath,
        backup: path.join(backupUserdata, "statev2.sqlite"),
        isDb: true,
      },
    ];
    for (const file of COMPANION_FILES) {
      const src = path.join(stagedUserdata, file);
      if (NodeFS.existsSync(src)) {
        plannedSwaps.push({
          staged: src,
          target: path.join(input.targetStateDir, file),
          backup: path.join(backupUserdata, file),
        });
      }
    }
    for (const dir of COMPANION_STATE_DIRS) {
      const src = path.join(stagedUserdata, dir);
      if (NodeFS.existsSync(src)) {
        plannedSwaps.push({
          staged: src,
          target: path.join(input.targetStateDir, dir),
          backup: path.join(backupUserdata, dir),
        });
      }
    }
    for (const dir of COMPANION_BASE_DIRS) {
      const src = path.join(input.stagingDir, dir);
      if (NodeFS.existsSync(src)) {
        plannedSwaps.push({
          staged: src,
          target: path.join(input.targetBaseDir, dir),
          backup: path.join(backupDir, dir),
        });
      }
    }

    yield* Effect.try({
      try: () => {
        const backedUp: Array<{ readonly target: string; readonly backup: string }> = [];
        const installed: Array<string> = [];
        let backupCreated = false;
        try {
          for (const item of plannedSwaps) {
            if (NodeFS.existsSync(item.target)) {
              if (!backupCreated) {
                ensurePrivateDirectory(backupUserdata);
                backupCreated = true;
              }
              movePathSafe(item.target, item.backup);
              backedUp.push({ target: item.target, backup: item.backup });
              if (item.isDb) {
                for (const suffix of ["-wal", "-shm"]) {
                  NodeFS.rmSync(`${item.target}${suffix}`, { force: true });
                }
              }
            } else if (item.isDb) {
              for (const suffix of ["-wal", "-shm"]) {
                NodeFS.rmSync(`${item.target}${suffix}`, { force: true });
              }
            }
          }

          for (const item of plannedSwaps) {
            movePathSafe(item.staged, item.target);
            installed.push(item.target);
            if (item.isDb) {
              try {
                NodeFS.chmodSync(item.target, 0o600);
              } catch {
                // Ignore on platforms without POSIX chmod.
              }
            }
          }
        } catch (swapError) {
          // Roll back any installed targets and restore every backed-up item.
          for (const target of installed) {
            try {
              NodeFS.rmSync(target, { recursive: true, force: true });
            } catch {
              // Best-effort rollback.
            }
          }
          for (const entry of backedUp.reverse()) {
            try {
              movePathSafe(entry.backup, entry.target);
            } catch {
              // Best-effort rollback.
            }
          }
          if (backupCreated) {
            try {
              NodeFS.rmSync(backupDir, { recursive: true, force: true });
            } catch {
              // Best-effort cleanup.
            }
          }
          throw swapError;
        }
        NodeFS.rmSync(input.stagingDir, { recursive: true, force: true });
      },
      catch: (cause) =>
        isMigrationError(cause)
          ? cause
          : new T3MigrationError({
              reason: `Could not apply staged T3 Code migration: ${cause instanceof Error ? cause.message : String(cause)}`,
            }),
    });
  });

  if (!input.acquireOwnershipLock) {
    yield* doSwap;
    return;
  }

  yield* ServerOwnership.holdServerOwnershipLock(
    path.join(input.targetStateDir, "server-runtime.json"),
  ).pipe(
    Effect.catchTags({
      ServerAlreadyRunningError: () =>
        Effect.fail(
          new T3MigrationError({
            reason:
              "Stop the YHcode server and desktop app before running this migration on its database.",
          }),
        ),
    }),
    Effect.andThen(doSwap),
    Effect.scoped,
  );
});

const renderRestoreInstructions = (input: {
  readonly exportDir: string;
  readonly projectCount: number;
  readonly threadCount: number;
  readonly migrationHead: number | undefined;
  readonly worktreesDir: string;
  readonly copiedItems: ReadonlyArray<string>;
}): string =>
  [
    "YHcode -> T3 Code Export",
    "========================",
    "",
    `Exported directory: ${input.exportDir}`,
    `Projects: ${input.projectCount}`,
    `Threads: ${input.threadCount}`,
    ...(input.migrationHead === undefined ? [] : [`SQLite migration head: ${input.migrationHead}`]),
    `Included items: ${input.copiedItems.join(", ")}`,
    "",
    "What was sanitized / omitted for safety:",
    "- All fork-only tables, indexes, columns, settings keys, and events (pinned TLS key pins, collaborators, thread shares) were removed.",
    "- All auth sessions, pairing links, peer links, inbound webhook tokens/secrets/deliveries, workflow hooks, effect outbox entries, inline settings secrets, and secrets/ were cleared so no credentials transfer between installs.",
    "- environment-id was omitted so T3 Code keeps its own environment identity.",
    `- Git worktrees were NOT copied. Keep ${input.worktreesDir} on disk if exported threads reference worktrees created in YHcode.`,
    "",
    "How to restore into T3 Code (without losing your T3 Code identity or stored secrets):",
    "  T3 Code data directory:",
    "  - macOS / Linux: ~/.t3/userdata  (and ~/.t3/workflows)",
    "  - Windows:       %USERPROFILE%\\.t3\\userdata  (and %USERPROFILE%\\.t3\\workflows)",
    "",
    "1. Quit the T3 Code desktop app and stop any running `t3` server or background service.",
    "2. Back up your existing `statev2.sqlite`, `settings.json`, `keybindings.json`, `attachments/`, and `themes/` inside T3 Code's `userdata` folder.",
    "   IMPORTANT: Keep `environment-id`, `secrets/`, `connection-catalog.json`, and `client-settings.json` in place so T3 Code keeps its identity, saved secrets, and client settings.",
    "3. Delete any `statev2.sqlite-wal` and `statev2.sqlite-shm` files inside T3 Code's `userdata` folder, then copy `userdata/statev2.sqlite` (and any companion files/folders you want: `settings.json`, `keybindings.json`, `keybindings-migrations`, `attachments/`, `themes/`) from this export folder into T3 Code's `userdata` folder, and copy `workflows/` into T3 Code's `workflows/` folder if present.",
    "4. Start T3 Code. If T3 Code reports a newer database migration, update T3 Code to a release that includes the migration head above.",
    "",
  ].join("\n");

/** Runs an offline T3 Code -> YHcode import when the YHcode server is not running. */
export const importFromT3Offline = Effect.fn("T3CodeMigration.importFromT3Offline")(
  function* (input: {
    readonly targetBaseDir: string;
    readonly targetStateDir: string;
    readonly sourcePath?: string | undefined;
    readonly overwrite?: boolean | undefined;
  }) {
    return yield* Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const verified = yield* validateImportPaths(input);
      const targetDbPath = path.join(verified.targetStateDir, "statev2.sqlite");

      if (yield* fs.exists(targetDbPath)) {
        yield* checkpointTargetAndReadOwnerSessions(targetDbPath, false);
        if (input.overwrite !== true) {
          const existing = yield* readDatabaseCounts.pipe(
            Effect.provide(NodeSqliteClient.layer({ filename: targetDbPath, readonly: true })),
          );
          if (existing.projectCount > 0 || existing.threadCount > 0) {
            return yield* new T3MigrationError({
              reason: `YHcode already has ${existing.projectCount} project(s) and ${existing.threadCount} thread(s) in ${verified.targetStateDir}. Re-run with --overwrite to replace them.`,
            });
          }
        }
      }

      const files = migrationFiles(path, verified.targetStateDir);
      const stagingDir = path.join(
        verified.targetStateDir,
        `${STAGING_DIR_PREFIX}${NodeCrypto.randomUUID()}`,
      );
      yield* Effect.sync(() => ensurePrivateDirectory(verified.targetStateDir));
      const staged = yield* stageImportFromT3({
        sourceStateDir: verified.sourceStateDir,
        sourceBaseDir: verified.sourceBaseDir,
        sourceDbPath: verified.sourceDbPath,
        targetStateDir: verified.targetStateDir,
        stagingDir,
      });
      yield* applyStagedImport({
        stagingDir,
        targetStateDir: verified.targetStateDir,
        targetBaseDir: verified.targetBaseDir,
        preserveTargetOwnerSessions: false,
        acquireOwnershipLock: false,
      });
      yield* fs.remove(files.failure, { force: true });
      return {
        restarting: false,
        projectCount: staged.projectCount,
        threadCount: staged.threadCount,
        copiedItems: staged.copiedItems,
      } satisfies T3ImportResult;
    }).pipe(
      Effect.mapError((cause) =>
        isMigrationError(cause)
          ? cause
          : new T3MigrationError({
              reason: `Could not import from T3 Code: ${cause instanceof Error ? cause.message : String(cause)}`,
            }),
      ),
    );
  },
);

const validateRpcExportFolderName = (folderName: string): string | null => {
  const trimmed = folderName.trim();
  if (trimmed === "") return null;
  if (
    trimmed === "." ||
    trimmed === ".." ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("..") ||
    !SAFE_FOLDER_NAME_PATTERN.test(trimmed)
  ) {
    return "";
  }
  return trimmed;
};

/** Exports a sanitized, upstream-compatible snapshot of YHcode data to a private folder outside `~/.t3`. */
export const exportToT3Snapshot = Effect.fn("T3CodeMigration.exportToT3Snapshot")(
  function* (input: {
    readonly sourceBaseDir: string;
    readonly sourceStateDir: string;
    readonly sourceDbPath: string;
    readonly worktreesDir: string;
    readonly destinationDir?: string | undefined;
  }) {
    return yield* Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const homeDir = yield* HostProcess.HomeDirectory;
      const platform = yield* HostProcess.Platform;

      if (!(yield* fs.exists(input.sourceDbPath))) {
        return yield* new T3MigrationError({
          reason: `No YHcode database was found at ${input.sourceDbPath}.`,
        });
      }

      const nowMs = yield* Clock.currentTimeMillis;
      const rawDest =
        input.destinationDir === undefined || input.destinationDir.trim() === ""
          ? path.join(
              input.sourceBaseDir,
              "exports",
              `t3code-export-${formatExportTimestamp(nowMs)}`,
            )
          : path.resolve(yield* expandHomePath(input.destinationDir.trim()));

      const [
        canonicalDest,
        canonicalT3Home,
        canonicalSourceState,
        canonicalSourceBase,
        canonicalExportsRoot,
      ] = yield* Effect.all([
        resolveVerifiedPath(rawDest),
        resolveVerifiedPath(path.join(homeDir, ".t3")),
        resolveVerifiedPath(input.sourceStateDir),
        resolveVerifiedPath(input.sourceBaseDir),
        resolveVerifiedPath(path.join(input.sourceBaseDir, "exports")),
      ]);

      if (pathsOverlap(path, canonicalDest, canonicalT3Home, platform)) {
        return yield* new T3MigrationError({
          reason:
            "Exporting directly into or overlapping ~/.t3 is not allowed so an existing T3 Code install cannot be overwritten. Choose another folder.",
        });
      }
      const isStrictExportSubdir =
        isSameOrWithinPath(path, canonicalDest, canonicalExportsRoot, platform) &&
        !isSameOrWithinPath(path, canonicalExportsRoot, canonicalDest, platform);
      if (
        pathsOverlap(path, canonicalDest, canonicalSourceState, platform) ||
        (pathsOverlap(path, canonicalDest, canonicalSourceBase, platform) && !isStrictExportSubdir)
      ) {
        return yield* new T3MigrationError({
          reason:
            "Choose an export folder outside YHcode's data directory (or a subfolder under exports/).",
        });
      }

      let destExistsAsEmptyDir = false;
      const existingStat = yield* Effect.sync(() => {
        try {
          return NodeFS.lstatSync(canonicalDest);
        } catch (cause) {
          if ((cause as NodeJS.ErrnoException)?.code === "ENOENT") return null;
          throw cause;
        }
      });
      if (existingStat !== null) {
        if (existingStat.isSymbolicLink() || !existingStat.isDirectory()) {
          return yield* new T3MigrationError({
            reason: `Export destination ${canonicalDest} exists and is not a regular directory.`,
          });
        }
        const entries = yield* fs.readDirectory(canonicalDest);
        if (entries.length > 0) {
          return yield* new T3MigrationError({
            reason: `Export destination ${canonicalDest} is not empty. Choose a new or empty folder.`,
          });
        }
        destExistsAsEmptyDir = true;
      }

      yield* checkDiskSpaceForCopy(canonicalDest, input.sourceDbPath);

      const destParent = path.dirname(canonicalDest);
      yield* Effect.sync(() => NodeFS.mkdirSync(destParent, { recursive: true, mode: 0o700 }));
      const stagingDir = path.join(destParent, `.t3code-export-staging-${NodeCrypto.randomUUID()}`);

      return yield* Effect.acquireRelease(
        Effect.sync(() => {
          NodeFS.mkdirSync(stagingDir, { mode: 0o700 });
          try {
            NodeFS.chmodSync(stagingDir, 0o700);
          } catch {
            // Ignore on platforms without POSIX chmod.
          }
          return stagingDir;
        }),
        (dir) => Effect.sync(() => NodeFS.rmSync(dir, { recursive: true, force: true })),
      ).pipe(
        Effect.flatMap((stage) =>
          Effect.gen(function* () {
            const stageUserdataDir = path.join(stage, "userdata");
            const stageDbPath = path.join(stageUserdataDir, "statev2.sqlite");
            yield* Effect.sync(() => ensurePrivateDirectory(stageUserdataDir));
            yield* snapshotSqliteDatabase(canonicalSourceState, input.sourceDbPath, stageDbPath);
            yield* Effect.sync(() => {
              try {
                NodeFS.chmodSync(stageDbPath, 0o600);
              } catch {
                // Ignore on platforms without POSIX chmod.
              }
            });
            const sanitized = yield* sanitizeExportedDatabase(stageDbPath);
            const copiedItems = yield* copyCompanionFiles({
              sourceStateDir: canonicalSourceState,
              sourceBaseDir:
                path.resolve(canonicalSourceState) === path.resolve(canonicalSourceBase, "userdata")
                  ? canonicalSourceBase
                  : null,
              destStateDir: stageUserdataDir,
              destBaseDir: stage,
              mode: "export",
            });

            const readme = renderRestoreInstructions({
              exportDir: canonicalDest,
              projectCount: sanitized.projectCount,
              threadCount: sanitized.threadCount,
              migrationHead: sanitized.migrationHead,
              worktreesDir: input.worktreesDir,
              copiedItems,
            });
            yield* Effect.sync(() =>
              writePrivateFile(path.join(stage, "RESTORE_TO_T3CODE.txt"), readme, 0o600),
            );

            // Publish atomically only after sanitization, integrity check, and companion copies succeed.
            yield* Effect.try({
              try: () => {
                if (!destExistsAsEmptyDir) {
                  NodeFS.renameSync(stage, canonicalDest);
                  return;
                }
                if (NodeFS.readdirSync(canonicalDest).length > 0) {
                  throw new T3MigrationError({
                    reason: `Export destination ${canonicalDest} is no longer empty.`,
                  });
                }
                try {
                  NodeFS.chmodSync(canonicalDest, 0o700);
                } catch {
                  // Ignore on platforms without POSIX chmod.
                }
                const moved: Array<string> = [];
                try {
                  for (const entry of NodeFS.readdirSync(stage)) {
                    const dst = path.join(canonicalDest, entry);
                    movePathSafe(path.join(stage, entry), dst);
                    moved.push(dst);
                  }
                } catch (publishError) {
                  for (const dst of moved) {
                    try {
                      NodeFS.rmSync(dst, { recursive: true, force: true });
                    } catch {
                      // Best-effort cleanup of partial publish.
                    }
                  }
                  throw publishError;
                }
              },
              catch: (cause) =>
                isMigrationError(cause)
                  ? cause
                  : new T3MigrationError({
                      reason: `Could not publish export to ${canonicalDest}: ${cause instanceof Error ? cause.message : String(cause)}`,
                    }),
            });

            return {
              exportDir: canonicalDest,
              projectCount: sanitized.projectCount,
              threadCount: sanitized.threadCount,
              ...(sanitized.migrationHead === undefined
                ? {}
                : { migrationHead: sanitized.migrationHead }),
              copiedItems,
            } satisfies T3ExportResult;
          }),
        ),
        Effect.scoped,
      );
    }).pipe(
      Effect.mapError((cause) =>
        isMigrationError(cause)
          ? cause
          : new T3MigrationError({
              reason: `Could not export YHcode data for T3 Code: ${cause instanceof Error ? cause.message : String(cause)}`,
            }),
      ),
    );
  },
);

/** Runs a staged T3 Code import requested via RPC while the database is closed. */
export const runRequestedImport = Effect.fn("T3CodeMigration.runRequestedImport")(function* (
  stateDir: string,
  baseDir: string,
  options?: { readonly onStartup?: boolean },
) {
  yield* Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    const files = migrationFiles(path, stateDir);
    if (!(yield* fs.exists(files.request))) return;

    const resolvedStateDir = yield* resolveVerifiedPath(stateDir);
    const resolvedBaseDir = yield* resolveVerifiedPath(baseDir);

    const applyLocked = Effect.gen(function* () {
      // Re-check inside the ownership lock in case an exiting process just finished the swap.
      if (!(yield* fs.exists(files.request))) return;
      const rawMarker = yield* fs.readFileString(files.request);
      const marker = yield* decodeImportRequestMarker(rawMarker);

      // Never trust arbitrary stagingDir paths from the marker file: must be a direct non-symlink child of stateDir.
      const stagingBase = path.basename(marker.stagingDir);
      const expectedStaging = path.join(resolvedStateDir, stagingBase);
      const stagingStat = yield* Effect.sync(() => {
        try {
          return NodeFS.lstatSync(expectedStaging);
        } catch {
          return null;
        }
      });
      if (
        path.resolve(marker.stagingDir) !== expectedStaging ||
        !stagingBase.startsWith(STAGING_DIR_PREFIX) ||
        stagingStat === null ||
        stagingStat.isSymbolicLink() ||
        !stagingStat.isDirectory()
      ) {
        yield* fs.remove(files.request, { force: true });
        yield* fs.writeFileString(
          files.failure,
          "Refused staged T3 Code migration with an invalid staging directory.",
        );
        return;
      }

      const attempts = (marker.attempts ?? 0) + 1;
      if (attempts > MAX_IMPORT_APPLY_ATTEMPTS) {
        yield* fs.remove(files.request, { force: true });
        yield* Effect.sync(() => NodeFS.rmSync(expectedStaging, { recursive: true, force: true }));
        yield* fs.writeFileString(
          files.failure,
          "T3 Code migration exceeded maximum apply attempts after an interrupted restart.",
        );
        return;
      }

      // Record attempt atomically before swapping so a crash midway retries once without looping forever.
      const nextMarker = yield* encodeImportRequestMarker({
        stagingDir: expectedStaging,
        requestedAt: marker.requestedAt,
        attempts,
      });
      const tempMarker = `${files.request}.tmp`;
      yield* fs.writeFileString(tempMarker, nextMarker);
      yield* fs.rename(tempMarker, files.request);

      yield* Effect.logInfo("Applying staged T3 Code migration while database is closed.", {
        attempts,
      });
      yield* applyStagedImport({
        stagingDir: expectedStaging,
        targetStateDir: resolvedStateDir,
        targetBaseDir: resolvedBaseDir,
        preserveTargetOwnerSessions: true,
        acquireOwnershipLock: false,
      }).pipe(
        Effect.matchEffect({
          onSuccess: () =>
            fs
              .remove(files.request, { force: true })
              .pipe(
                Effect.andThen(fs.remove(files.failure, { force: true })),
                Effect.andThen(Effect.logInfo("Applied T3 Code migration.")),
              ),
          onFailure: (error) =>
            fs
              .remove(files.request, { force: true })
              .pipe(
                Effect.andThen(
                  Effect.sync(() =>
                    NodeFS.rmSync(expectedStaging, { recursive: true, force: true }),
                  ),
                ),
                Effect.andThen(fs.writeFileString(files.failure, error.message)),
                Effect.andThen(Effect.logWarning("Staged T3 Code migration failed", { error })),
              ),
        }),
      );
    });

    const acquireAndApply = ServerOwnership.holdServerOwnershipLock(
      path.join(resolvedStateDir, "server-runtime.json"),
    ).pipe(Effect.andThen(applyLocked), Effect.scoped);

    if (options?.onStartup) {
      yield* acquireAndApply.pipe(
        Effect.catchTags({
          // Another live server owns this directory; leave the marker untouched for it.
          ServerAlreadyRunningError: () => Effect.void,
        }),
      );
      return;
    }

    yield* acquireAndApply.pipe(
      Effect.retry({
        times: 10,
        while: (error) =>
          typeof error === "object" &&
          error !== null &&
          "_tag" in error &&
          error._tag === "ServerAlreadyRunningError",
        schedule: Schedule.spaced("1 second"),
      }),
      Effect.catchTags({
        ServerAlreadyRunningError: () =>
          fs
            .writeFileString(
              files.failure,
              "Stop the YHcode server and desktop app before running this migration on its database.",
            )
            .pipe(
              Effect.andThen(
                Effect.logWarning(
                  "Timed out waiting for server ownership lock during T3 migration",
                ),
              ),
            ),
      }),
    );
  }).pipe(
    Effect.catchCause((cause) => Effect.logWarning("Staged T3 Code migration failed", { cause })),
  );
});

export class T3CodeMigration extends Context.Service<
  T3CodeMigration,
  {
    readonly getImportStatus: Effect.Effect<T3ImportStatus, T3MigrationError>;
    readonly requestImportFromT3: (
      input: T3ImportInput,
    ) => Effect.Effect<T3ImportResult, T3MigrationError>;
    readonly exportToT3: (input: T3ExportInput) => Effect.Effect<T3ExportResult, T3MigrationError>;
  }
>()("t3/persistence/T3CodeMigration") {}

const make = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  const config = yield* ServerConfig.ServerConfig;
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const homeDir = yield* HostProcess.HomeDirectory;
  const platform = yield* HostProcess.Platform;
  const restart = yield* DatabaseStorage.ServerRestart;
  const importGate = yield* Semaphore.make(1);
  let restartScheduled = false;

  const files = migrationFiles(path, config.stateDir);
  const targetsUserdata =
    path.resolve(config.dbPath) ===
    path.resolve(config.baseDir, "userdata", path.basename(config.dbPath));
  const { command: importCommand } = yield* resolveHostCliCommand("migrate", [
    "from-t3",
    "--base-dir",
    config.baseDir,
  ]);

  const provideFsAndPath = <A, E>(effect: Effect.Effect<A, E, FileSystem.FileSystem | Path.Path>) =>
    effect.pipe(
      Effect.provideService(FileSystem.FileSystem, fs),
      Effect.provideService(Path.Path, path),
    );

  const getImportStatus = Effect.fn("T3CodeMigration.getImportStatus")(function* () {
    return yield* provideFsAndPath(
      Effect.gen(function* () {
        const sourceStateDir = path.join(homeDir, ".t3", "userdata");
        const lastFailure = Option.getOrUndefined(
          yield* fs.readFileString(files.failure).pipe(Effect.option),
        );
        const current = yield* readDatabaseCounts.pipe(
          Effect.provideService(SqlClient.SqlClient, sql),
          Effect.orElseSucceed(() => ({ projectCount: 0, threadCount: 0 })),
        );
        const targetHasData = current.projectCount > 0 || current.threadCount > 0;
        const base = {
          sourceStateDir,
          targetHasData,
          canRestart: restart !== null && targetsUserdata,
          importCommand,
          ...(lastFailure === undefined ? {} : { lastFailure }),
        };

        const resolvedPaths = yield* Effect.all([
          resolveVerifiedPath(sourceStateDir),
          resolveVerifiedPath(config.stateDir),
          resolveVerifiedPath(config.baseDir),
        ]).pipe(Effect.option);
        if (Option.isNone(resolvedPaths)) {
          return {
            ...base,
            available: false,
            projectCount: 0,
            threadCount: 0,
            databaseBytes: 0,
          } satisfies T3ImportStatus;
        }
        const [canonicalSource, canonicalTargetState, canonicalTargetBase] = resolvedPaths.value;
        const canonicalDbPath = path.join(canonicalSource, "statev2.sqlite");
        const dbStat = yield* Effect.sync(() => {
          try {
            return NodeFS.lstatSync(canonicalDbPath);
          } catch {
            return null;
          }
        });
        if (
          pathsOverlap(path, canonicalSource, canonicalTargetState, platform) ||
          pathsOverlap(path, canonicalSource, canonicalTargetBase, platform) ||
          dbStat === null ||
          dbStat.isSymbolicLink() ||
          !dbStat.isFile()
        ) {
          return {
            ...base,
            available: false,
            projectCount: 0,
            threadCount: 0,
            databaseBytes: 0,
          } satisfies T3ImportStatus;
        }

        const inspection = yield* inspectSourceDatabase(canonicalSource, canonicalDbPath).pipe(
          Effect.option,
        );
        if (Option.isNone(inspection)) {
          return {
            ...base,
            available: false,
            projectCount: 0,
            threadCount: 0,
            databaseBytes: 0,
          } satisfies T3ImportStatus;
        }

        const incompatibleReason = validateSourceCompatibility(inspection.value);
        if (incompatibleReason !== undefined) {
          return {
            ...base,
            available: false,
            projectCount: inspection.value.projectCount,
            threadCount: inspection.value.threadCount,
            databaseBytes: Number(dbStat.size),
            incompatibleReason,
          } satisfies T3ImportStatus;
        }

        return {
          ...base,
          available: true,
          projectCount: inspection.value.projectCount,
          threadCount: inspection.value.threadCount,
          databaseBytes: Number(dbStat.size),
        } satisfies T3ImportStatus;
      }),
    );
  });

  const requestImportFromT3 = Effect.fn("T3CodeMigration.requestImportFromT3")(function* (
    input: T3ImportInput,
  ) {
    return yield* importGate.withPermits(1)(
      provideFsAndPath(
        Effect.gen(function* () {
          if (restartScheduled) {
            return yield* new T3MigrationError({
              reason: "A T3 Code migration restart is already in progress.",
            });
          }
          if (restart === null || !targetsUserdata) {
            return yield* new T3MigrationError({
              reason: `Stop YHcode on this machine, then run: ${importCommand}`,
            });
          }

          if (input.overwrite !== true) {
            const current = yield* readDatabaseCounts.pipe(
              Effect.provideService(SqlClient.SqlClient, sql),
            );
            if (current.projectCount > 0 || current.threadCount > 0) {
              return yield* new T3MigrationError({
                reason:
                  "This YHcode installation already has projects or threads. Confirm replacing them from Settings -> Maintenance to migrate from T3 Code.",
              });
            }
          }

          const verified = yield* validateImportPaths({
            targetBaseDir: config.baseDir,
            targetStateDir: config.stateDir,
          });
          const stagingDir = path.join(
            verified.targetStateDir,
            `${STAGING_DIR_PREFIX}${NodeCrypto.randomUUID()}`,
          );
          const staged = yield* stageImportFromT3({
            sourceStateDir: verified.sourceStateDir,
            sourceBaseDir: verified.sourceBaseDir,
            sourceDbPath: verified.sourceDbPath,
            targetStateDir: verified.targetStateDir,
            stagingDir,
          });

          yield* fs.remove(files.failure, { force: true });
          const requestedAt = yield* Clock.currentTimeMillis;
          const payload = yield* encodeImportRequestMarker({
            stagingDir,
            requestedAt,
            attempts: 0,
          });
          yield* Effect.uninterruptible(
            fs.writeFileString(files.request, payload).pipe(
              Effect.tap(() =>
                Effect.sync(() => {
                  restartScheduled = true;
                }),
              ),
              // Reply before stopping: the restart closes this WebSocket connection.
              Effect.andThen(restart.pipe(Effect.delay("500 millis"), Effect.forkDetach)),
            ),
          );
          yield* Effect.logInfo("Restarting to apply staged T3 Code migration", {
            projectCount: staged.projectCount,
            threadCount: staged.threadCount,
          });
          return {
            restarting: true,
            projectCount: staged.projectCount,
            threadCount: staged.threadCount,
            copiedItems: staged.copiedItems,
          } satisfies T3ImportResult;
        }).pipe(
          Effect.mapError((cause) =>
            isMigrationError(cause)
              ? cause
              : new T3MigrationError({
                  reason: `Could not prepare T3 Code migration: ${cause instanceof Error ? cause.message : String(cause)}`,
                }),
          ),
        ),
      ),
    );
  });

  const exportToT3 = Effect.fn("T3CodeMigration.exportToT3")(function* (input: T3ExportInput) {
    return yield* provideFsAndPath(
      Effect.gen(function* () {
        let destinationDir: string | undefined;
        if (input.folderName !== undefined && input.folderName.trim() !== "") {
          const safeName = validateRpcExportFolderName(input.folderName);
          if (safeName === "") {
            return yield* new T3MigrationError({
              reason:
                "Export folder name must be a simple folder name (letters, numbers, spaces, dots, dashes, or underscores) with no path separators. Use `yhcode migrate to-t3 <path>` on the host to export to a custom path.",
            });
          }
          if (safeName !== null) {
            destinationDir = path.join(config.baseDir, "exports", safeName);
          }
        }
        return yield* exportToT3Snapshot({
          sourceBaseDir: config.baseDir,
          sourceStateDir: config.stateDir,
          sourceDbPath: config.dbPath,
          worktreesDir: config.worktreesDir,
          destinationDir,
        });
      }),
    );
  });

  return T3CodeMigration.of({
    getImportStatus: getImportStatus(),
    requestImportFromT3,
    exportToT3,
  });
});

export const layer = Layer.effect(T3CodeMigration, make);
