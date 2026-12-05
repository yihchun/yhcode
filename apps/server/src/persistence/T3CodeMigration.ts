// @effect-diagnostics nodeBuiltinImport:off - migration uses worker SQLite snapshots, O_NOFOLLOW copies, inode checks, and statfs.
import * as NodeCrypto from "node:crypto";
import * as NodeFS from "node:fs";
import * as NodeFSP from "node:fs/promises";
import * as NodeOS from "node:os";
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
import { fromLenientJson } from "@t3tools/shared/schemaJson";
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
import { ORCHESTRATION_V2_PROJECTION_SCHEMA_VERSION } from "../orchestration-v2/ProjectionStore.ts";
import { expandHomePath } from "../os-jank.ts";
import * as ServerOwnership from "../serverOwnership.ts";
import { stripInlineSecretsFromRawSettings } from "../settingsSecrets.ts";
import * as DatabaseStorage from "./DatabaseStorage.ts";
import { BUILD_MIGRATION_HEAD } from "./databaseMigrationHead.ts";
import { runMigrations, skippedV2Migrations } from "./Migrations.ts";
import {
  EVENT_LOG_IMPORT_WATERMARK,
  EVENT_LOG_PRUNED_THROUGH,
  SKIP_STARTUP_CONTINUATION_METADATA_KEY,
} from "./OrchestrationEventStore.ts";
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
  "workflow_waits",
  "workflow_mail",
  "workflow_triggers",
  "workflow_pool_places",
  "cluster_messages",
  "cluster_replies",
  "pending_settle_scripts",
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

const FIRST_V2_MIGRATION_ID = 55;
const STAGING_DIR_PREFIX = ".t3-import-staging-";
const BACKUP_DIR_PREFIX = "pre-t3-import-";
const MAX_IMPORT_APPLY_ATTEMPTS = 2;
const MAX_COPY_DEPTH = 64;
const COPY_CHUNK_BYTES = 1024 * 1024;
const SAFE_FOLDER_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._ -]{0,119}$/;

const decodeLenientSettingsJsonExit = Schema.decodeUnknownExit(fromLenientJson(Schema.Unknown));

const ImportRequestMarker = Schema.Struct({
  stagingDir: Schema.String,
  requestedAt: Schema.Number,
  overwrite: Schema.optionalKey(Schema.Boolean),
  attempts: Schema.optionalKey(Schema.Int),
  backupDir: Schema.optionalKey(Schema.String),
  phase: Schema.optionalKey(Schema.Literals(["pending", "swapping", "applied"])),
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

type SourceReadMode = "live" | "immutable" | "offline-wal-copy";

const classifySourceReadMode = Effect.fn("T3CodeMigration.classifySourceReadMode")(function* (
  sourceStateDir: string,
  sourceDbPath: string,
) {
  const path = yield* Path.Path;
  const held = ServerOwnership.isServerOwnershipHeld(
    path.join(sourceStateDir, "server-runtime.json"),
  );
  if (held) return "live" as SourceReadMode;
  const walSize = yield* Effect.sync(() => {
    try {
      const stat = NodeFS.lstatSync(`${sourceDbPath}-wal`);
      return stat.isFile() && !stat.isSymbolicLink() ? stat.size : 0;
    } catch {
      return 0;
    }
  });
  return (walSize > 0 ? "offline-wal-copy" : "immutable") as SourceReadMode;
});

/**
 * Prepares a SQLite open target that never creates `-wal` or `-shm` sidecars in `~/.t3`:
 * - live server: opens directly read-only (`-wal`/`-shm` already managed by live server)
 * - idle clean DB: opens with `mode=ro&immutable=1`
 * - offline uncheckpointed WAL DB: copies DB + `-wal` (+ optional `-shm`) to a private temp dir
 */
const withZeroTouchSourceTarget = Effect.fn("T3CodeMigration.withZeroTouchSourceTarget")(function* <
  A,
  E,
  R,
>(sourceStateDir: string, sourceDbPath: string, use: (target: string) => Effect.Effect<A, E, R>) {
  const mode = yield* classifySourceReadMode(sourceStateDir, sourceDbPath);
  if (mode === "live") {
    return yield* use(sqliteOpenTarget(sourceDbPath, false));
  }
  if (mode === "immutable") {
    return yield* use(sqliteOpenTarget(sourceDbPath, true));
  }
  return yield* Effect.acquireRelease(
    Effect.tryPromise({
      try: async () => {
        const tempDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "yhcode-t3-ro-"));
        try {
          NodeFS.chmodSync(tempDir, 0o700);
        } catch {
          // Ignore on platforms without POSIX chmod.
        }
        const tempDbPath = NodePath.join(tempDir, "statev2.sqlite");
        const copiedMain = await copyRegularFileNoFollowAsync(sourceDbPath, tempDbPath, 0o600);
        if (!copiedMain) {
          throw new T3MigrationError({
            reason: `No regular T3 Code database was found at ${sourceDbPath}.`,
          });
        }
        await copyRegularFileNoFollowAsync(`${sourceDbPath}-wal`, `${tempDbPath}-wal`, 0o600);
        await copyRegularFileNoFollowAsync(`${sourceDbPath}-shm`, `${tempDbPath}-shm`, 0o600);
        return { tempDir, tempDbPath };
      },
      catch: (cause) =>
        isMigrationError(cause)
          ? cause
          : new T3MigrationError({
              reason: `Could not stage read-only copy of ${sourceDbPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
            }),
    }),
    ({ tempDir }) => Effect.sync(() => NodeFS.rmSync(tempDir, { recursive: true, force: true })),
  ).pipe(
    Effect.flatMap(({ tempDbPath }) => use(sqliteOpenTarget(tempDbPath, false))),
    Effect.scoped,
  );
});

const inspectSqliteFileInWorker = (
  target: string,
  displayPath: string,
): Effect.Effect<SourceInspection, T3MigrationError> =>
  Effect.callback<SourceInspection, T3MigrationError>((resume) => {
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
            reason: `Could not inspect SQLite database at ${displayPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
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
              reason: `Could not inspect SQLite database at ${displayPath} (worker exited with ${code}).`,
            }),
          ),
        );
      }
    });
    return Effect.promise(() => worker.terminate());
  });

const inspectSourceDatabase = Effect.fn("T3CodeMigration.inspectSourceDatabase")(function* (
  sourceStateDir: string,
  sourceDbPath: string,
) {
  return yield* withZeroTouchSourceTarget(sourceStateDir, sourceDbPath, (target) =>
    inspectSqliteFileInWorker(target, sourceDbPath),
  );
});

const snapshotSqliteDatabase = Effect.fn("T3CodeMigration.snapshotSqliteDatabase")(function* (
  sourceStateDir: string,
  sourceDbPath: string,
  destinationPath: string,
) {
  yield* withZeroTouchSourceTarget(sourceStateDir, sourceDbPath, (target) =>
    Effect.callback<void, T3MigrationError>((resume) => {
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
    }),
  );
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
  if (reconciled === null) {
    return "This T3 Code database has an incompatible migration history: an unexpected V2 preview history.";
  }
  if (!reconciled.some((row) => row.id >= FIRST_V2_MIGRATION_ID)) {
    return "This T3 Code database is missing required V2 migration history and cannot be safely imported.";
  }
  const incompatible = skippedV2Migrations(reconciled);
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

const measureRegularFileBytesNoFollow = async (filePath: string): Promise<number> => {
  try {
    const stat = await NodeFSP.lstat(filePath);
    return stat.isFile() && !stat.isSymbolicLink() ? stat.size : 0;
  } catch {
    return 0;
  }
};

const measureDirectoryBytesNoFollow = async (dirPath: string, depth = 0): Promise<number> => {
  if (depth > MAX_COPY_DEPTH) return 0;
  let total = 0;
  let stat: NodeFS.Stats;
  try {
    stat = await NodeFSP.lstat(dirPath);
  } catch {
    return 0;
  }
  if (!stat.isDirectory() || stat.isSymbolicLink()) return 0;
  let entries: Array<NodeFS.Dirent>;
  try {
    entries = await NodeFSP.readdir(dirPath, { withFileTypes: true });
  } catch {
    return 0;
  }
  for (const entry of entries) {
    const child = NodePath.join(dirPath, entry.name);
    let childStat: NodeFS.Stats;
    try {
      childStat = await NodeFSP.lstat(child);
    } catch {
      continue;
    }
    if (childStat.isSymbolicLink()) continue;
    if (childStat.isDirectory()) {
      total += await measureDirectoryBytesNoFollow(child, depth + 1);
    } else if (childStat.isFile()) {
      total += childStat.size;
    }
  }
  return total;
};

const checkDiskSpaceForCopy = Effect.fn("T3CodeMigration.checkDiskSpaceForCopy")(function* (input: {
  readonly destinationDir: string;
  readonly sourceDbPath: string;
  readonly sourceStateDir: string;
  readonly sourceBaseDir: string | null;
}) {
  const path = yield* Path.Path;
  const fs = yield* FileSystem.FileSystem;
  const { dbBytes, companionBytes } = yield* Effect.promise(async () => {
    const db =
      (await measureRegularFileBytesNoFollow(input.sourceDbPath)) +
      (await measureRegularFileBytesNoFollow(`${input.sourceDbPath}-wal`));
    let companions = 0;
    for (const file of COMPANION_FILES) {
      companions += await measureRegularFileBytesNoFollow(path.join(input.sourceStateDir, file));
    }
    for (const dir of COMPANION_STATE_DIRS) {
      companions += await measureDirectoryBytesNoFollow(path.join(input.sourceStateDir, dir));
    }
    if (input.sourceBaseDir !== null) {
      for (const dir of COMPANION_BASE_DIRS) {
        companions += await measureDirectoryBytesNoFollow(path.join(input.sourceBaseDir, dir));
      }
    }
    return { dbBytes: db, companionBytes: companions };
  });
  // Snapshot + VACUUM headroom (2.5x DB) plus companion files/attachments copy headroom (1.2x).
  const neededBytes = Math.ceil(dbBytes * 2.5 + companionBytes * 1.2);
  if (neededBytes === 0) return;

  let probeDir = path.resolve(input.destinationDir);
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

const readApplicationEventHead = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  const tables = yield* existingTableSet;
  let head = 0;
  if (tables.has("orchestration_events")) {
    const cols = yield* tableColumnSet("orchestration_events");
    const rows =
      cols.has("aggregate_kind") && cols.has("application_event_version")
        ? yield* sql<{ readonly head: number | null }>`
            SELECT MAX(sequence) AS head
            FROM orchestration_events
            WHERE aggregate_kind = 'project'
               OR (application_event_version = 2 AND aggregate_kind = 'thread')
          `
        : yield* sql<{ readonly head: number | null }>`
            SELECT MAX(sequence) AS head FROM orchestration_events
          `;
    head = Math.max(head, Number(rows[0]?.head ?? 0));
  }
  if (tables.has("orchestration_v2_projection_metadata")) {
    const rows = yield* sql<{ readonly last_sequence: number | null }>`
      SELECT last_sequence
      FROM orchestration_v2_projection_metadata
      WHERE projection_name = ${EVENT_LOG_IMPORT_WATERMARK}
    `;
    head = Math.max(head, Number(rows[0]?.last_sequence ?? 0));
  }
  return head;
});

const writeProjectionMetadataRow = Effect.fnUntraced(function* (
  projectionName: string,
  sequence: number,
  nowIso: string,
) {
  const sql = yield* SqlClient.SqlClient;
  yield* sql`
    INSERT INTO orchestration_v2_projection_metadata (
      projection_name, schema_version, last_sequence, updated_at
    )
    VALUES (
      ${projectionName},
      ${ORCHESTRATION_V2_PROJECTION_SCHEMA_VERSION},
      ${sequence},
      ${nowIso}
    )
    ON CONFLICT(projection_name) DO UPDATE SET
      schema_version = excluded.schema_version,
      last_sequence = MAX(last_sequence, excluded.last_sequence),
      updated_at = excluded.updated_at
  `;
});

const scrubSharedCredentials = Effect.fnUntraced(function* (
  tables: ReadonlySet<string>,
  options: { readonly disableScheduledTasks: boolean; readonly nowIso: string },
) {
  const sql = yield* SqlClient.SqlClient;
  for (const table of SESSION_AND_LINK_TABLES) {
    if (tables.has(table)) {
      yield* sql`DELETE FROM ${sql(table)}`;
    }
  }
  // Cancel any in-flight workflow runs so neither import nor export dual-executes live runs from the other install.
  if (tables.has("workflow_runs")) {
    const cols = yield* tableColumnSet("workflow_runs");
    if (cols.has("ended_at") && cols.has("status")) {
      yield* sql`
        UPDATE workflow_runs
        SET status = 'cancelled',
            detail = 'Cancelled during T3 Code migration.',
            pauses = 0,
            updated_at = ${options.nowIso},
            ended_at = ${options.nowIso}
        WHERE ended_at IS NULL
      `;
    }
  }
  // Drop unsettled outbox effects (e.g. pending provider-runtime.continue or cleanup) from the other install.
  if (tables.has("orchestration_v2_effect_outbox")) {
    yield* sql`
      DELETE FROM orchestration_v2_effect_outbox
      WHERE status IN ('pending', 'running')
    `;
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
    // Upgrade older compatible source schemas (e.g. migration 89) to BUILD_MIGRATION_HEAD before swapping
    // so YHcode boots cleanly and owner-session preservation keeps all current columns (e.g. proof_key_thumbprint).
    yield* runMigrations().pipe(
      Effect.mapError(
        (cause) =>
          new T3MigrationError({
            reason: `Could not migrate staged T3 Code database to this YHcode build's schema: ${cause instanceof Error ? cause.message : String(cause)}`,
          }),
      ),
    );
    const tables = yield* existingTableSet;
    const nowIso = DateTime.formatIso(yield* DateTime.now);
    yield* sql.withTransaction(
      Effect.gen(function* () {
        yield* scrubSharedCredentials(tables, { disableScheduledTasks: true, nowIso });
        // Suppress first-boot auto-continuation and unattended resends so live T3 turns are not dual-executed.
        if (tables.has("orchestration_v2_projection_metadata")) {
          yield* writeProjectionMetadataRow(SKIP_STARTUP_CONTINUATION_METADATA_KEY, 1, nowIso);
        }
      }),
    );
    const counts = yield* readDatabaseCounts;
    yield* sql`PRAGMA auto_vacuum = INCREMENTAL`;
    yield* sql`VACUUM`;
    yield* rebuildMessageSearch(sql);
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
                runs.status IN ('preparing', 'queued', 'starting', 'running', 'waiting')
                OR (runs.run_id IS NULL AND items.status NOT IN ('completed', 'cancelled', 'failed', 'interrupted'))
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
              AND status NOT IN ('completed', 'cancelled', 'failed', 'interrupted')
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
        WHERE status IN ('preparing', 'queued', 'starting', 'running', 'waiting')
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
    const nowIso = DateTime.formatIso(yield* DateTime.now);
    yield* sql.withTransaction(
      Effect.gen(function* () {
        yield* scrubSharedCredentials(tables, { disableScheduledTasks: false, nowIso });
        for (const eventTable of ["orchestration_events", "orchestration_v2_events"] as const) {
          if (!tables.has(eventTable)) continue;
          const eventCols = yield* tableColumnSet(eventTable);
          if (eventCols.has("event_type")) {
            yield* sql`
              DELETE FROM ${sql(eventTable)}
              WHERE event_type = 'thread.collaboration-updated'
            `;
          }
        }
        if (tables.has("orchestration_v2_projection_metadata")) {
          yield* sql`
            DELETE FROM orchestration_v2_projection_metadata
            WHERE projection_name IN (
              ${EVENT_LOG_IMPORT_WATERMARK},
              ${SKIP_STARTUP_CONTINUATION_METADATA_KEY}
            )
          `;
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

const checkpointTargetAndInspect = Effect.fn("T3CodeMigration.checkpointTargetAndInspect")(
  function* (
    databasePath: string,
    options: {
      readonly readOwnerSessions: boolean;
      readonly requireEmptyTarget: boolean;
    },
  ) {
    const fs = yield* FileSystem.FileSystem;
    if (!(yield* fs.exists(databasePath))) {
      return {
        columns: [] as ReadonlyArray<string>,
        rows: [] as ReadonlyArray<Record<string, unknown>>,
        targetEventHead: 0,
      };
    }
    return yield* Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient;
      yield* sql`PRAGMA busy_timeout = 0`;
      yield* sql`PRAGMA main.locking_mode = EXCLUSIVE`;
      yield* sql`BEGIN EXCLUSIVE`;
      yield* sql`COMMIT`;
      yield* sql`PRAGMA wal_checkpoint(TRUNCATE)`;

      if (options.requireEmptyTarget) {
        const counts = yield* readDatabaseCounts;
        if (counts.projectCount > 0 || counts.threadCount > 0) {
          return yield* new T3MigrationError({
            reason:
              "This YHcode installation already has projects or threads. Confirm replacing them from Settings -> Maintenance to migrate from T3 Code.",
          });
        }
      }

      const targetEventHead = yield* readApplicationEventHead;

      if (!options.readOwnerSessions) {
        return {
          columns: [] as ReadonlyArray<string>,
          rows: [] as ReadonlyArray<Record<string, unknown>>,
          targetEventHead,
        };
      }
      const tables = yield* existingTableSet;
      if (!tables.has("auth_sessions")) {
        return {
          columns: [] as ReadonlyArray<string>,
          rows: [] as ReadonlyArray<Record<string, unknown>>,
          targetEventHead,
        };
      }
      const allCols = yield* tableColumnSet("auth_sessions");
      const cols = [...allCols].filter((col) => col !== "collaborator_id");
      const whereParts: Array<string> = [];
      if (allCols.has("revoked_at")) whereParts.push("revoked_at IS NULL");
      if (allCols.has("collaborator_id")) whereParts.push("collaborator_id IS NULL");
      const selectList = cols.map((col) => `"${col.replaceAll('"', '""')}"`).join(", ");
      const whereClause = whereParts.length === 0 ? "" : ` WHERE ${whereParts.join(" AND ")}`;
      const rows = yield* sql.unsafe<Record<string, unknown>>(
        `SELECT ${selectList} FROM auth_sessions${whereClause}`,
      );
      return { columns: cols, rows, targetEventHead };
    }).pipe(
      // Plain single connection avoids colliding a background checkpoint worker with EXCLUSIVE locking.
      Effect.provide(NodeSqliteClient.layer({ filename: databasePath })),
      Effect.mapError((cause) =>
        isMigrationError(cause)
          ? cause
          : isSqlError(cause) && cause.reason._tag === "LockTimeoutError"
            ? new T3MigrationError({
                reason:
                  "Stop the YHcode server and desktop app before running this migration on its database.",
              })
            : new T3MigrationError({
                reason: `Could not lock YHcode database at ${databasePath}: ${cause instanceof Error ? cause.message : String(cause)}`,
              }),
      ),
    );
  },
);

const finalizeStagedImportDb = Effect.fn("T3CodeMigration.finalizeStagedImportDb")(function* (
  stagedDbPath: string,
  input: {
    readonly preservedSessions: {
      readonly columns: ReadonlyArray<string>;
      readonly rows: ReadonlyArray<Record<string, unknown>>;
    };
    readonly targetEventHead: number;
  },
) {
  yield* Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const tables = yield* existingTableSet;
    const importedEventHead = yield* readApplicationEventHead;
    // Strictly exceed both old target and imported heads so reconnecting clients always load a fresh snapshot,
    // even when both databases had identical pre-import sequence numbers (including 0 === 0).
    const watermark = Math.max(importedEventHead, input.targetEventHead) + 1;
    const nowIso = DateTime.formatIso(yield* DateTime.now);

    yield* sql.withTransaction(
      Effect.gen(function* () {
        if (input.preservedSessions.rows.length > 0 && tables.has("auth_sessions")) {
          const targetCols = yield* tableColumnSet("auth_sessions");
          const sharedCols = input.preservedSessions.columns.filter((col) => targetCols.has(col));
          if (sharedCols.length > 0) {
            const colList = sharedCols.map((col) => `"${col.replaceAll('"', '""')}"`).join(", ");
            const placeholders = sharedCols.map(() => "?").join(", ");
            for (const row of input.preservedSessions.rows) {
              yield* sql.unsafe(
                `INSERT OR REPLACE INTO auth_sessions (${colList}) VALUES (${placeholders})`,
                sharedCols.map((col) => row[col] ?? null),
              );
            }
          }
        }
        if (tables.has("orchestration_v2_projection_metadata")) {
          yield* writeProjectionMetadataRow(EVENT_LOG_PRUNED_THROUGH, watermark, nowIso);
          yield* writeProjectionMetadataRow(EVENT_LOG_IMPORT_WATERMARK, watermark, nowIso);
        }
        if (tables.has("sqlite_sequence")) {
          const seqRows = yield* sql<{ readonly seq: number }>`
            SELECT seq FROM sqlite_sequence WHERE name = 'orchestration_events'
          `;
          if (seqRows.length > 0) {
            yield* sql`
              UPDATE sqlite_sequence
              SET seq = MAX(seq, ${watermark})
              WHERE name = 'orchestration_events'
            `;
          } else {
            yield* sql`
              INSERT INTO sqlite_sequence (name, seq)
              VALUES ('orchestration_events', ${watermark})
            `;
          }
        }
      }),
    );
    yield* verifyQuickCheck;
    yield* sql`PRAGMA wal_checkpoint(TRUNCATE)`;
  }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: stagedDbPath, writerWorker: true })));
});

const sanitizeSettingsJson = (raw: string, mode: "import" | "export"): string | null => {
  const exit = decodeLenientSettingsJsonExit(raw);
  if (Exit.isFailure(exit)) {
    return null;
  }
  const parsed = exit.value;
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }
  const sanitized = stripInlineSecretsFromRawSettings(parsed as Record<string, unknown>);
  if (mode === "import") {
    delete sanitized.guestSharingEnabled;
    // Start imported workflows disabled on first boot so live T3 workflow triggers/runs do not dual-execute.
    sanitized.workflowsEnabled = false;
  } else {
    for (const key of FORK_ONLY_SETTINGS_KEYS) {
      delete sanitized[key];
    }
  }
  return `${JSON.stringify(sanitized, null, 2)}\n`;
};

const O_NOFOLLOW = NodeFS.constants.O_NOFOLLOW ?? 0;

/** Reads a regular file without following symlinks; returns `null` for symlinks, missing, or special files. */
const readRegularFileNoFollowAsync = async (filePath: string): Promise<Buffer | null> => {
  let handle: NodeFSP.FileHandle;
  try {
    handle = await NodeFSP.open(filePath, NodeFS.constants.O_RDONLY | O_NOFOLLOW);
  } catch (cause) {
    const code = (cause as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ELOOP" || code === "ENOTDIR") return null;
    throw cause;
  }
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) return null;
    return await handle.readFile();
  } finally {
    await handle.close();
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

/** Streams a regular file in bounded chunks without following symlinks on either source or destination. */
const copyRegularFileNoFollowAsync = async (
  srcPath: string,
  dstPath: string,
  mode = 0o600,
): Promise<boolean> => {
  let srcHandle: NodeFSP.FileHandle;
  try {
    srcHandle = await NodeFSP.open(srcPath, NodeFS.constants.O_RDONLY | O_NOFOLLOW);
  } catch (cause) {
    const code = (cause as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ELOOP" || code === "ENOTDIR") return false;
    throw cause;
  }
  let dstHandle: NodeFSP.FileHandle | undefined;
  try {
    const stat = await srcHandle.stat();
    if (!stat.isFile()) return false;
    dstHandle = await NodeFSP.open(
      dstPath,
      NodeFS.constants.O_WRONLY | NodeFS.constants.O_CREAT | NodeFS.constants.O_TRUNC | O_NOFOLLOW,
      mode,
    );
    const buffer = Buffer.allocUnsafe(
      Math.min(COPY_CHUNK_BYTES, Math.max(4096, stat.size || 4096)),
    );
    let position = 0;
    while (true) {
      const { bytesRead } = await srcHandle.read(buffer, 0, buffer.length, position);
      if (bytesRead === 0) break;
      await dstHandle.write(buffer, 0, bytesRead);
      position += bytesRead;
    }
    try {
      await dstHandle.chmod(mode);
    } catch {
      // Windows does not enforce POSIX permission bits.
    }
    return true;
  } finally {
    await dstHandle?.close();
    await srcHandle.close();
  }
};

const copyDirectoryNoFollowAsync = async (
  srcDir: string,
  dstDir: string,
  depth = 0,
): Promise<boolean> => {
  if (depth > MAX_COPY_DEPTH) return false;
  let lstat: NodeFS.Stats;
  try {
    lstat = await NodeFSP.lstat(srcDir);
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException)?.code === "ENOENT") return false;
    throw cause;
  }
  if (!lstat.isDirectory() || lstat.isSymbolicLink()) return false;
  ensurePrivateDirectory(dstDir);
  for (const entry of await NodeFSP.readdir(srcDir, { withFileTypes: true })) {
    const srcEntry = NodePath.join(srcDir, entry.name);
    const dstEntry = NodePath.join(dstDir, entry.name);
    let entryStat: NodeFS.Stats;
    try {
      entryStat = await NodeFSP.lstat(srcEntry);
    } catch {
      continue;
    }
    if (entryStat.isSymbolicLink()) continue;
    if (entryStat.isDirectory()) {
      await copyDirectoryNoFollowAsync(srcEntry, dstEntry, depth + 1);
    } else if (entryStat.isFile()) {
      await copyRegularFileNoFollowAsync(srcEntry, dstEntry, 0o600);
    }
  }
  return true;
};

const copyRegularFileSyncChunked = (srcPath: string, dstPath: string, mode: number): void => {
  const srcFd = NodeFS.openSync(srcPath, NodeFS.constants.O_RDONLY | O_NOFOLLOW);
  let dstFd: number | undefined;
  try {
    const stat = NodeFS.fstatSync(srcFd);
    if (!stat.isFile()) {
      throw new T3MigrationError({ reason: `Cannot move non-regular file ${srcPath}.` });
    }
    dstFd = NodeFS.openSync(
      dstPath,
      NodeFS.constants.O_WRONLY | NodeFS.constants.O_CREAT | NodeFS.constants.O_TRUNC | O_NOFOLLOW,
      mode,
    );
    const buffer = Buffer.allocUnsafe(
      Math.min(COPY_CHUNK_BYTES, Math.max(4096, stat.size || 4096)),
    );
    let position = 0;
    while (true) {
      const bytesRead = NodeFS.readSync(srcFd, buffer, 0, buffer.length, position);
      if (bytesRead === 0) break;
      NodeFS.writeSync(dstFd, buffer, 0, bytesRead);
      position += bytesRead;
    }
    try {
      NodeFS.fchmodSync(dstFd, mode);
    } catch {
      // Windows does not enforce POSIX permission bits.
    }
  } finally {
    if (dstFd !== undefined) NodeFS.closeSync(dstFd);
    NodeFS.closeSync(srcFd);
  }
};

/** Lossless recursive copy for cross-device (`EXDEV`) moves: preserves symlinks and fails closed on special files. */
const copyPathLosslessForMove = (src: string, dst: string, depth = 0): void => {
  if (depth > MAX_COPY_DEPTH) {
    throw new T3MigrationError({
      reason: `Refusing cross-device move: directory nesting exceeded ${MAX_COPY_DEPTH} levels at ${src}.`,
    });
  }
  const lstat = NodeFS.lstatSync(src);
  if (lstat.isSymbolicLink()) {
    NodeFS.symlinkSync(NodeFS.readlinkSync(src), dst);
    return;
  }
  if (lstat.isFile()) {
    copyRegularFileSyncChunked(src, dst, lstat.mode & 0o777);
    return;
  }
  if (lstat.isDirectory()) {
    NodeFS.mkdirSync(dst, { mode: lstat.mode & 0o777 });
    for (const entry of NodeFS.readdirSync(src, { withFileTypes: true })) {
      copyPathLosslessForMove(
        NodePath.join(src, entry.name),
        NodePath.join(dst, entry.name),
        depth + 1,
      );
    }
    try {
      NodeFS.chmodSync(dst, lstat.mode & 0o777);
    } catch {
      // Windows does not enforce POSIX permission bits.
    }
    return;
  }
  throw new T3MigrationError({
    reason: `Refusing cross-device move of unsupported special file at ${src}.`,
  });
};

/** Moves a file or directory, falling back to lossless copy + remove across filesystems (`EXDEV`). */
const movePathSafe = (src: string, dst: string): void => {
  try {
    NodeFS.renameSync(src, dst);
    return;
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException)?.code !== "EXDEV") throw cause;
  }
  try {
    copyPathLosslessForMove(src, dst);
  } catch (copyError) {
    try {
      NodeFS.rmSync(dst, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup of incomplete destination copy.
    }
    throw copyError;
  }
  NodeFS.rmSync(src, { recursive: true, force: true });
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
      const raw = yield* Effect.tryPromise({
        try: () => readRegularFileNoFollowAsync(src),
        catch: (cause) =>
          new T3MigrationError({
            reason: `Could not read ${src}: ${cause instanceof Error ? cause.message : String(cause)}`,
          }),
      });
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
      const didCopy = yield* Effect.tryPromise({
        try: () => copyRegularFileNoFollowAsync(src, dst, 0o600),
        catch: (cause) =>
          new T3MigrationError({
            reason: `Could not copy ${src}: ${cause instanceof Error ? cause.message : String(cause)}`,
          }),
      });
      if (didCopy) copied.push(file);
    }
  }

  for (const dir of COMPANION_STATE_DIRS) {
    const src = path.join(input.sourceStateDir, dir);
    const dst = path.join(input.destStateDir, dir);
    const didCopy = yield* Effect.tryPromise({
      try: () => copyDirectoryNoFollowAsync(src, dst),
      catch: (cause) =>
        new T3MigrationError({
          reason: `Could not copy ${src}: ${cause instanceof Error ? cause.message : String(cause)}`,
        }),
    });
    if (didCopy) copied.push(`${dir}/`);
  }

  if (input.sourceBaseDir !== null) {
    for (const dir of COMPANION_BASE_DIRS) {
      const src = path.join(input.sourceBaseDir, dir);
      const dst = path.join(input.destBaseDir, dir);
      const didCopy = yield* Effect.tryPromise({
        try: () => copyDirectoryNoFollowAsync(src, dst),
        catch: (cause) =>
          new T3MigrationError({
            reason: `Could not copy ${src}: ${cause instanceof Error ? cause.message : String(cause)}`,
          }),
      });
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
        (pathsOverlap(path, canonicalSourceBase, canonicalTargetBase, platform) ||
          pathsOverlap(path, canonicalSourceBase, canonicalTargetState, platform)))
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
  const preInspection = yield* inspectSourceDatabase(input.sourceStateDir, input.sourceDbPath);
  const preIncompatible = validateSourceCompatibility(preInspection);
  if (preIncompatible !== undefined) {
    return yield* new T3MigrationError({ reason: preIncompatible });
  }
  yield* checkDiskSpaceForCopy({
    destinationDir: input.targetStateDir,
    sourceDbPath: input.sourceDbPath,
    sourceStateDir: input.sourceStateDir,
    sourceBaseDir: input.sourceBaseDir,
  });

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
    // Re-validate compatibility on the staged snapshot handle itself so a concurrent source upgrade cannot slip past.
    const stagedInspection = yield* inspectSqliteFileInWorker(
      sqliteOpenTarget(stagedDbPath, true),
      stagedDbPath,
    );
    const stagedIncompatible = validateSourceCompatibility(stagedInspection);
    if (stagedIncompatible !== undefined) {
      return yield* new T3MigrationError({ reason: stagedIncompatible });
    }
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

const writeMarkerAtomic = Effect.fnUntraced(function* (markerPath: string, payload: string) {
  const fs = yield* FileSystem.FileSystem;
  const tempMarker = `${markerPath}.tmp`;
  yield* fs.writeFileString(tempMarker, payload);
  yield* fs.rename(tempMarker, markerPath);
});

const applyStagedImport = Effect.fn("T3CodeMigration.applyStagedImport")(function* (input: {
  readonly stagingDir: string;
  readonly targetStateDir: string;
  readonly targetBaseDir: string;
  readonly preserveTargetOwnerSessions: boolean;
  readonly overwrite: boolean;
  readonly resume?: {
    readonly phase: "pending" | "swapping";
    readonly backupDir?: string | undefined;
    readonly onEnterSwapping: (
      backupDir: string,
    ) => Effect.Effect<void, T3MigrationError, FileSystem.FileSystem>;
    readonly onApplied: () => Effect.Effect<void, T3MigrationError, FileSystem.FileSystem>;
  };
}) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const stagedUserdata = path.join(input.stagingDir, "userdata");
  const stagedDbPath = path.join(stagedUserdata, "statev2.sqlite");
  const targetDbPath = path.join(input.targetStateDir, "statev2.sqlite");
  const resumingSwap = input.resume?.phase === "swapping";

  let backupDir: string;
  if (resumingSwap) {
    if (input.resume?.backupDir === undefined) {
      return yield* new T3MigrationError({
        reason: "Cannot resume interrupted T3 Code migration without a recorded backup directory.",
      });
    }
    backupDir = input.resume.backupDir;
  } else {
    if (!(yield* fs.exists(stagedDbPath))) {
      return yield* new T3MigrationError({
        reason: `Staged import database is missing at ${stagedDbPath}.`,
      });
    }
    yield* Effect.sync(() => ensurePrivateDirectory(input.targetStateDir));
    const targetState = yield* checkpointTargetAndInspect(targetDbPath, {
      readOwnerSessions: input.preserveTargetOwnerSessions,
      requireEmptyTarget: !input.overwrite,
    });
    yield* finalizeStagedImportDb(stagedDbPath, {
      preservedSessions: { columns: targetState.columns, rows: targetState.rows },
      targetEventHead: targetState.targetEventHead,
    });
    const nowMs = yield* Clock.currentTimeMillis;
    backupDir = path.join(
      input.targetStateDir,
      `${BACKUP_DIR_PREFIX}${formatExportTimestamp(nowMs)}-${NodeCrypto.randomBytes(3).toString("hex")}`,
    );
    if (input.resume !== undefined) {
      yield* input.resume.onEnterSwapping(backupDir);
    }
  }

  const backupUserdata = path.join(backupDir, "userdata");

  // Deterministic full slot list allows idempotent completion if the process crashes mid-swap.
  const allSlots: Array<{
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
    ...COMPANION_FILES.map((file) => ({
      staged: path.join(stagedUserdata, file),
      target: path.join(input.targetStateDir, file),
      backup: path.join(backupUserdata, file),
    })),
    ...COMPANION_STATE_DIRS.map((dir) => ({
      staged: path.join(stagedUserdata, dir),
      target: path.join(input.targetStateDir, dir),
      backup: path.join(backupUserdata, dir),
    })),
    ...COMPANION_BASE_DIRS.map((dir) => ({
      staged: path.join(input.stagingDir, dir),
      target: path.join(input.targetBaseDir, dir),
      backup: path.join(backupDir, dir),
    })),
  ];

  yield* Effect.try({
    try: () => {
      const backedUp: Array<{ readonly target: string; readonly backup: string }> = [];
      const installed: Array<string> = [];
      let backupCreated = NodeFS.existsSync(backupDir);
      try {
        // Loop 1: back up every target item that still has a staged replacement waiting to install.
        for (const item of allSlots) {
          if (!NodeFS.existsSync(item.staged)) continue;
          if (NodeFS.existsSync(item.target) && !NodeFS.existsSync(item.backup)) {
            if (!backupCreated) {
              ensurePrivateDirectory(backupUserdata);
              backupCreated = true;
            } else {
              ensurePrivateDirectory(path.dirname(item.backup));
            }
            movePathSafe(item.target, item.backup);
            backedUp.push({ target: item.target, backup: item.backup });
          }
          if (item.isDb) {
            for (const suffix of ["-wal", "-shm"]) {
              NodeFS.rmSync(`${item.target}${suffix}`, { force: true });
            }
          }
        }

        // Loop 2: install every remaining staged item into its target location.
        for (const item of allSlots) {
          if (!NodeFS.existsSync(item.staged)) continue;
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
        if (!resumingSwap) {
          let allRestored = true;
          for (const target of installed) {
            try {
              NodeFS.rmSync(target, { recursive: true, force: true });
            } catch {
              allRestored = false;
            }
          }
          for (const entry of backedUp.reverse()) {
            try {
              movePathSafe(entry.backup, entry.target);
            } catch {
              allRestored = false;
            }
          }
          // Preserve backupDir intact if any rollback step failed so no user data is lost.
          if (backupCreated && allRestored) {
            try {
              NodeFS.rmSync(backupDir, { recursive: true, force: true });
            } catch {
              // Best-effort cleanup once every item was restored.
            }
          }
        }
        throw swapError;
      }
    },
    catch: (cause) =>
      isMigrationError(cause)
        ? cause
        : new T3MigrationError({
            reason: `Could not apply staged T3 Code migration: ${cause instanceof Error ? cause.message : String(cause)}`,
          }),
  });

  // Mark applied / clear the request marker BEFORE deleting stagingDir so a crash during cleanup never records a false failure.
  if (input.resume !== undefined) {
    yield* input.resume.onApplied();
  }
  yield* Effect.sync(() => NodeFS.rmSync(input.stagingDir, { recursive: true, force: true }));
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
    "- All auth sessions, pairing links, peer links, inbound webhook tokens/secrets/deliveries, workflow hooks, active workflow runs/triggers, pending settle scripts, effect outbox entries, inline settings secrets, and secrets/ were cleared so no credentials or live runs transfer between installs.",
    "- environment-id was omitted so T3 Code keeps its own environment identity.",
    `- Git worktrees were NOT copied. Keep ${input.worktreesDir} on disk if exported threads reference worktrees created in YHcode.`,
    "",
    "How to restore into T3 Code (without losing your T3 Code identity or stored secrets):",
    "  T3 Code data directory:",
    "  - macOS / Linux: ~/.t3/userdata  (and ~/.t3/workflows)",
    "  - Windows:       %USERPROFILE%\\.t3\\userdata  (and %USERPROFILE%\\.t3\\workflows)",
    "",
    "1. Quit the T3 Code desktop app and stop any running `t3` server or background service.",
    "2. Back up your existing `statev2.sqlite` together with any `statev2.sqlite-wal` and `statev2.sqlite-shm` files, plus `settings.json`, `keybindings.json`, `keybindings-migrations`, `attachments/`, and `themes/` inside T3 Code's `userdata` folder.",
    "   IMPORTANT: Keep `environment-id`, `secrets/`, `connection-catalog.json`, and `client-settings.json` in place so T3 Code keeps its identity, saved secrets, and client settings.",
    "3. After backing them up, delete any `statev2.sqlite-wal` and `statev2.sqlite-shm` files inside T3 Code's `userdata` folder, then copy `userdata/statev2.sqlite` (and any companion files/folders you want: `settings.json`, `keybindings.json`, `keybindings-migrations`, `attachments/`, `themes/`) from this export folder into T3 Code's `userdata` folder, and copy `workflows/` into T3 Code's `workflows/` folder if present.",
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
      const overwrite = input.overwrite === true;

      if (yield* fs.exists(targetDbPath)) {
        yield* checkpointTargetAndInspect(targetDbPath, {
          readOwnerSessions: false,
          requireEmptyTarget: !overwrite,
        }).pipe(
          Effect.mapError((error) =>
            !overwrite &&
            isMigrationError(error) &&
            error.reason.includes("already has projects or threads")
              ? new T3MigrationError({
                  reason: `YHcode already has projects or threads in ${verified.targetStateDir}. Re-run with --overwrite to replace them.`,
                })
              : error,
          ),
        );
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
        overwrite,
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
    readonly requireWithinExportsRoot?: boolean | undefined;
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
      const rawExportsRoot = path.join(input.sourceBaseDir, "exports");
      const rawDest =
        input.destinationDir === undefined || input.destinationDir.trim() === ""
          ? path.join(rawExportsRoot, `t3code-export-${formatExportTimestamp(nowMs)}`)
          : path.resolve(yield* expandHomePath(input.destinationDir.trim()));

      if (input.requireWithinExportsRoot) {
        const exportsLink = yield* Effect.sync(() => {
          try {
            return NodeFS.lstatSync(rawExportsRoot).isSymbolicLink();
          } catch {
            return false;
          }
        });
        if (exportsLink) {
          return yield* new T3MigrationError({
            reason: `Refusing RPC export because ${rawExportsRoot} is a symbolic link.`,
          });
        }
        const rawDestStat = yield* Effect.sync(() => {
          try {
            return NodeFS.lstatSync(rawDest);
          } catch {
            return null;
          }
        });
        if (rawDestStat !== null) {
          return yield* new T3MigrationError({
            reason: `Export destination ${rawDest} already exists. Choose a new folder name.`,
          });
        }
      }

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
        resolveVerifiedPath(rawExportsRoot),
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
      if (input.requireWithinExportsRoot && !isStrictExportSubdir) {
        return yield* new T3MigrationError({
          reason: `RPC exports must stay inside ${canonicalExportsRoot}.`,
        });
      }
      if (
        pathsOverlap(path, canonicalDest, canonicalSourceState, platform) ||
        (pathsOverlap(path, canonicalDest, canonicalSourceBase, platform) && !isStrictExportSubdir)
      ) {
        return yield* new T3MigrationError({
          reason:
            "Choose an export folder outside YHcode's data directory (or a subfolder under exports/).",
        });
      }

      // Require a non-existent destination so publishing is a single atomic rename with no partial visibility.
      const existingStat = yield* Effect.sync(() => {
        try {
          return NodeFS.lstatSync(canonicalDest);
        } catch (cause) {
          if ((cause as NodeJS.ErrnoException)?.code === "ENOENT") return null;
          throw cause;
        }
      });
      if (existingStat !== null) {
        return yield* new T3MigrationError({
          reason: `Export destination ${canonicalDest} already exists. Choose a new folder path.`,
        });
      }

      const companionSourceBase =
        path.resolve(canonicalSourceState) === path.resolve(canonicalSourceBase, "userdata")
          ? canonicalSourceBase
          : null;
      yield* checkDiskSpaceForCopy({
        destinationDir: canonicalDest,
        sourceDbPath: input.sourceDbPath,
        sourceStateDir: canonicalSourceState,
        sourceBaseDir: companionSourceBase,
      });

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
              sourceBaseDir: companionSourceBase,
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

            // Publish via a single atomic directory rename only after sanitization and integrity checks pass.
            yield* Effect.try({
              try: () => {
                if (NodeFS.existsSync(canonicalDest)) {
                  throw new T3MigrationError({
                    reason: `Export destination ${canonicalDest} already exists.`,
                  });
                }
                NodeFS.renameSync(stage, canonicalDest);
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

const validateDirectChildDir = (
  path: Path.Path,
  parentDir: string,
  candidatePath: string,
  requiredPrefix: string,
  options: { readonly mustExist: boolean },
): string | null => {
  const base = path.basename(candidatePath);
  const expected = path.join(parentDir, base);
  if (path.resolve(candidatePath) !== expected || !base.startsWith(requiredPrefix)) {
    return null;
  }
  let stat: NodeFS.Stats | null = null;
  try {
    stat = NodeFS.lstatSync(expected);
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException)?.code !== "ENOENT") return null;
  }
  if (stat === null) return options.mustExist ? null : expected;
  if (stat.isSymbolicLink() || !stat.isDirectory()) return null;
  return expected;
};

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

      const phase = marker.phase ?? "pending";
      const overwrite = marker.overwrite ?? true;

      // Never trust arbitrary stagingDir paths from the marker file: must be a direct non-symlink child of stateDir.
      const expectedStaging = validateDirectChildDir(
        path,
        resolvedStateDir,
        marker.stagingDir,
        STAGING_DIR_PREFIX,
        { mustExist: phase !== "applied" },
      );
      if (expectedStaging === null) {
        yield* fs.remove(files.request, { force: true });
        yield* fs.writeFileString(
          files.failure,
          "Refused staged T3 Code migration with an invalid staging directory.",
        );
        return;
      }

      // Previous run finished installing every file before dying during cleanup; finish cleanup cleanly.
      if (phase === "applied") {
        yield* fs.remove(files.request, { force: true });
        yield* fs.remove(files.failure, { force: true });
        yield* Effect.sync(() => NodeFS.rmSync(expectedStaging, { recursive: true, force: true }));
        yield* Effect.logInfo("Completed cleanup for applied T3 Code migration.");
        return;
      }

      let expectedBackup: string | undefined;
      if (marker.backupDir !== undefined) {
        const validatedBackup = validateDirectChildDir(
          path,
          resolvedStateDir,
          marker.backupDir,
          BACKUP_DIR_PREFIX,
          { mustExist: false },
        );
        if (validatedBackup === null) {
          yield* fs.remove(files.request, { force: true });
          yield* fs.writeFileString(
            files.failure,
            "Refused staged T3 Code migration with an invalid backup directory.",
          );
          return;
        }
        expectedBackup = validatedBackup;
      }

      const attempts = (marker.attempts ?? 0) + 1;
      if (attempts > MAX_IMPORT_APPLY_ATTEMPTS) {
        yield* fs.remove(files.request, { force: true });
        if (phase !== "swapping") {
          yield* Effect.sync(() =>
            NodeFS.rmSync(expectedStaging, { recursive: true, force: true }),
          );
        }
        yield* fs.writeFileString(
          files.failure,
          "T3 Code migration exceeded maximum apply attempts after an interrupted restart.",
        );
        return;
      }

      const persistMarker = (next: {
        readonly phase: "pending" | "swapping" | "applied";
        readonly backupDir?: string | undefined;
      }) =>
        encodeImportRequestMarker({
          stagingDir: expectedStaging,
          requestedAt: marker.requestedAt,
          overwrite,
          attempts,
          phase: next.phase,
          ...(next.backupDir === undefined ? {} : { backupDir: next.backupDir }),
        }).pipe(
          Effect.flatMap((payload) => writeMarkerAtomic(files.request, payload)),
          Effect.mapError(
            (cause) =>
              new T3MigrationError({
                reason: `Could not update migration marker: ${cause instanceof Error ? cause.message : String(cause)}`,
              }),
          ),
        );

      yield* persistMarker({ phase, backupDir: expectedBackup });

      yield* Effect.logInfo("Applying staged T3 Code migration while database is closed.", {
        attempts,
        phase,
      });
      let enteredSwapping = phase === "swapping";
      yield* applyStagedImport({
        stagingDir: expectedStaging,
        targetStateDir: resolvedStateDir,
        targetBaseDir: resolvedBaseDir,
        preserveTargetOwnerSessions: true,
        overwrite,
        resume: {
          phase,
          backupDir: expectedBackup,
          onEnterSwapping: (backupDir) =>
            persistMarker({ phase: "swapping", backupDir }).pipe(
              Effect.tap(() =>
                Effect.sync(() => {
                  enteredSwapping = true;
                  expectedBackup = backupDir;
                }),
              ),
            ),
          onApplied: () =>
            persistMarker({ phase: "applied", backupDir: expectedBackup }).pipe(
              Effect.andThen(
                fs.remove(files.request, { force: true }).pipe(
                  Effect.andThen(fs.remove(files.failure, { force: true })),
                  Effect.mapError(
                    (cause) =>
                      new T3MigrationError({
                        reason: `Could not clear migration marker: ${cause instanceof Error ? cause.message : String(cause)}`,
                      }),
                  ),
                ),
              ),
            ),
        },
      }).pipe(
        Effect.matchEffect({
          onSuccess: () => Effect.logInfo("Applied T3 Code migration."),
          onFailure: (error) =>
            fs
              .remove(files.request, { force: true })
              .pipe(
                Effect.andThen(
                  enteredSwapping
                    ? Effect.void
                    : Effect.sync(() =>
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
      Effect.provideService(HostProcess.HomeDirectory, homeDir),
      Effect.provideService(HostProcess.Platform, platform),
    );

  const getImportStatus = Effect.fn("T3CodeMigration.getImportStatus")(function* () {
    return yield* provideFsAndPath(
      Effect.gen(function* () {
        const sourceBaseDir = path.join(homeDir, ".t3");
        const sourceStateDir = path.join(sourceBaseDir, "userdata");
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
          resolveVerifiedPath(sourceBaseDir),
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
        const [canonicalSourceBase, canonicalSource, canonicalTargetState, canonicalTargetBase] =
          resolvedPaths.value;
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
          pathsOverlap(path, canonicalSourceBase, canonicalTargetState, platform) ||
          pathsOverlap(path, canonicalSourceBase, canonicalTargetBase, platform) ||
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
            overwrite: input.overwrite === true,
            attempts: 0,
            phase: "pending",
          });
          yield* Effect.uninterruptible(
            writeMarkerAtomic(files.request, payload).pipe(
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
          requireWithinExportsRoot: true,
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
