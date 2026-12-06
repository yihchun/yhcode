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
import { END_STEP } from "../workflows/workflow.ts";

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
const MOVE_TRASH_PREFIX = ".t3-mig-trash-";
const MAX_IMPORT_APPLY_ATTEMPTS = 2;
const MAX_COPY_DEPTH = 64;
const COPY_CHUNK_BYTES = 1024 * 1024;
const SAFE_FOLDER_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._ -]{0,119}$/;

const decodeLenientSettingsJsonExit = Schema.decodeUnknownExit(fromLenientJson(Schema.Unknown));
const decodeJsonUnknownExit = Schema.decodeUnknownExit(Schema.fromJsonString(Schema.Unknown));
const encodeJsonUnknownExit = Schema.encodeExit(Schema.fromJsonString(Schema.Unknown));

const ImportRequestMarker = Schema.Struct({
  stagingDir: Schema.String,
  requestedAt: Schema.Number,
  requestId: Schema.optionalKey(Schema.String),
  sourceDbPath: Schema.optionalKey(Schema.String),
  overwrite: Schema.optionalKey(Schema.Boolean),
  preserveTargetOwnerSessions: Schema.optionalKey(Schema.Boolean),
  attempts: Schema.optionalKey(Schema.Int),
  backupDir: Schema.optionalKey(Schema.String),
  hadTargetDb: Schema.optionalKey(Schema.Boolean),
  backedUpComplete: Schema.optionalKey(Schema.Boolean),
  installedTargets: Schema.optionalKey(Schema.Array(Schema.String)),
  installedWithoutBackup: Schema.optionalKey(Schema.Array(Schema.String)),
  restoredTargets: Schema.optionalKey(Schema.Array(Schema.String)),
  trashPaths: Schema.optionalKey(Schema.Array(Schema.String)),
  phase: Schema.optionalKey(Schema.Literals(["pending", "swapping", "rolling-back", "applied"])),
});
const decodeImportRequestMarker = Schema.decodeUnknownEffect(
  Schema.fromJsonString(ImportRequestMarker),
);
const encodeImportRequestMarker = Schema.encodeEffect(Schema.fromJsonString(ImportRequestMarker));
const encodeImportRequestMarkerSync = Schema.encodeSync(Schema.fromJsonString(ImportRequestMarker));

const LastAppliedImport = Schema.Struct({
  requestId: Schema.String,
  appliedAt: Schema.Number,
});
const decodeLastAppliedImport = Schema.decodeUnknownEffect(
  Schema.fromJsonString(LastAppliedImport),
);
const encodeLastAppliedImport = Schema.encodeEffect(Schema.fromJsonString(LastAppliedImport));

const isMigrationError = Schema.is(T3MigrationError);

const migrationFiles = (path: Path.Path, stateDir: string) => ({
  request: path.join(stateDir, "t3-import-requested.json"),
  failure: path.join(stateDir, "t3-import-failed"),
  applied: path.join(stateDir, "t3-import-last-applied.json"),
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

interface RegularFileIdentity {
  readonly dev: number;
  readonly ino: number;
  readonly size: number;
  readonly mtimeMs: number;
}

const sameFileIdentity = (a: RegularFileIdentity | null, b: RegularFileIdentity | null): boolean =>
  a === null
    ? b === null
    : b !== null &&
      a.dev === b.dev &&
      a.ino === b.ino &&
      a.size === b.size &&
      a.mtimeMs === b.mtimeMs;

const statRegularFileIdentity = (filePath: string): RegularFileIdentity | null => {
  let stat: NodeFS.Stats;
  try {
    stat = NodeFS.lstatSync(filePath);
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw cause;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) return null;
  return {
    dev: Number(stat.dev),
    ino: Number(stat.ino),
    size: Number(stat.size),
    mtimeMs: stat.mtimeMs,
  };
};

const OFFLINE_WAL_COPY_MAX_ATTEMPTS = 3;

const createRoStagingResource = () => {
  const tempDir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "yhcode-t3-ro-"));
  try {
    NodeFS.chmodSync(tempDir, 0o700);
  } catch {
    // Ignore on platforms without POSIX chmod.
  }
  return {
    tempDir,
    controller: new AbortController(),
    inFlightCopy: null as Promise<unknown> | null,
  };
};

/**
 * Prepares a SQLite open target that never creates `-wal` or `-shm` sidecars in `~/.t3`:
 * live server -> RO, idle clean -> immutable, offline WAL -> verified private temp copy.
 */
const withZeroTouchSourceTarget = Effect.fn("T3CodeMigration.withZeroTouchSourceTarget")(function* <
  A,
  E,
  R,
>(sourceStateDir: string, sourceDbPath: string, use: (target: string) => Effect.Effect<A, E, R>) {
  const path = yield* Path.Path;
  const runtimePath = path.join(sourceStateDir, "server-runtime.json");
  const walPath = `${sourceDbPath}-wal`;
  const shmPath = `${sourceDbPath}-shm`;

  for (let attempt = 0; attempt < OFFLINE_WAL_COPY_MAX_ATTEMPTS; attempt++) {
    const heldBefore = ServerOwnership.isServerOwnershipHeld(runtimePath);
    if (heldBefore) {
      return yield* use(sqliteOpenTarget(sourceDbPath, false));
    }
    const dbBefore = yield* Effect.sync(() => statRegularFileIdentity(sourceDbPath));
    if (dbBefore === null) {
      return yield* new T3MigrationError({
        reason: `No regular T3 Code database was found at ${sourceDbPath}.`,
      });
    }
    const walBefore = yield* Effect.sync(() => statRegularFileIdentity(walPath));
    if (walBefore === null || walBefore.size === 0) {
      return yield* use(sqliteOpenTarget(sourceDbPath, true));
    }

    const attemptOutcome = yield* Effect.acquireRelease(
      Effect.try({
        try: createRoStagingResource,
        catch: (cause) =>
          new T3MigrationError({
            reason: `Could not create temporary read-only staging directory for ${sourceDbPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
          }),
      }),
      (resource) =>
        Effect.sync(() => {
          resource.controller.abort();
        }).pipe(
          Effect.andThen(
            resource.inFlightCopy === null
              ? Effect.void
              : Effect.promise(() =>
                  resource.inFlightCopy!.then(
                    () => undefined,
                    () => undefined,
                  ),
                ),
          ),
          Effect.andThen(
            Effect.sync(() => {
              try {
                NodeFS.rmSync(resource.tempDir, { recursive: true, force: true });
              } catch {
                // Best-effort cleanup of read-only staging directory.
              }
            }),
          ),
        ),
    ).pipe(
      Effect.flatMap((resource) =>
        Effect.gen(function* () {
          const tempDbPath = NodePath.join(resource.tempDir, "statev2.sqlite");
          const copied = yield* Effect.tryPromise({
            try: (effectSignal) => {
              const onAbort = () => resource.controller.abort();
              if (effectSignal.aborted) {
                resource.controller.abort();
              } else {
                effectSignal.addEventListener("abort", onAbort, { once: true });
              }
              const copyPromise = (async () => {
                try {
                  const signal = resource.controller.signal;
                  const copiedMain = await copyRegularFileNoFollowAsync(
                    sourceDbPath,
                    tempDbPath,
                    0o600,
                    signal,
                  );
                  if (!copiedMain) {
                    throw new T3MigrationError({
                      reason: `No regular T3 Code database was found at ${sourceDbPath}.`,
                    });
                  }
                  const copiedWal = await copyRegularFileNoFollowAsync(
                    walPath,
                    `${tempDbPath}-wal`,
                    0o600,
                    signal,
                  );
                  if (!copiedWal) {
                    return {
                      consistent: false as const,
                      becameLive: ServerOwnership.isServerOwnershipHeld(runtimePath),
                    };
                  }
                  await copyRegularFileNoFollowAsync(shmPath, `${tempDbPath}-shm`, 0o600, signal);
                  const heldAfter = ServerOwnership.isServerOwnershipHeld(runtimePath);
                  const dbAfter = statRegularFileIdentity(sourceDbPath);
                  const walAfter = statRegularFileIdentity(walPath);
                  if (
                    heldAfter ||
                    !sameFileIdentity(dbBefore, dbAfter) ||
                    !sameFileIdentity(walBefore, walAfter)
                  ) {
                    return { consistent: false as const, becameLive: heldAfter };
                  }
                  return { consistent: true as const };
                } finally {
                  effectSignal.removeEventListener("abort", onAbort);
                }
              })();
              resource.inFlightCopy = copyPromise;
              return copyPromise;
            },
            catch: (cause) =>
              isMigrationError(cause)
                ? cause
                : new T3MigrationError({
                    reason: `Could not stage read-only copy of ${sourceDbPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
                  }),
          });

          if (!copied.consistent) {
            return {
              done: false as const,
              becameLive: copied.becameLive,
            };
          }
          const value = yield* use(sqliteOpenTarget(tempDbPath, false));
          return { done: true as const, value };
        }),
      ),
      Effect.scoped,
    );

    if (attemptOutcome.done) {
      return attemptOutcome.value;
    }
    if (attemptOutcome.becameLive) {
      return yield* use(sqliteOpenTarget(sourceDbPath, false));
    }
  }

  if (ServerOwnership.isServerOwnershipHeld(runtimePath)) {
    return yield* use(sqliteOpenTarget(sourceDbPath, false));
  }
  return yield* new T3MigrationError({
    reason: `The T3 Code database at ${sourceDbPath} changed while preparing a read-only snapshot. Please retry.`,
  });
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

const snapshotSqliteTargetInWorker = (
  target: string,
  displayPath: string,
  destinationPath: string,
): Effect.Effect<void, T3MigrationError> =>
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
            reason: `Could not snapshot SQLite database at ${displayPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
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

const snapshotSqliteDatabase = Effect.fn("T3CodeMigration.snapshotSqliteDatabase")(function* (
  sourceStateDir: string,
  sourceDbPath: string,
  destinationPath: string,
) {
  yield* withZeroTouchSourceTarget(sourceStateDir, sourceDbPath, (target) =>
    snapshotSqliteTargetInWorker(target, sourceDbPath, destinationPath),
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

const disarmThreadAutomation = Effect.fnUntraced(function* (tables: ReadonlySet<string>) {
  const sql = yield* SqlClient.SqlClient;
  if (!tables.has("orchestration_v2_projection_threads")) return;
  const threadCols = yield* tableColumnSet("orchestration_v2_projection_threads");
  if (!threadCols.has("thread_id") || !threadCols.has("payload_json")) return;

  // End active PR watches so the other install does not duplicate PR-watch agent wakes.
  const watchedRows = yield* sql<{
    readonly thread_id: string;
    readonly payload_json: string;
  }>`
    SELECT thread_id, payload_json
    FROM orchestration_v2_projection_threads
    WHERE json_valid(payload_json)
      AND json_type(payload_json, '$.pullRequests') = 'array'
      AND EXISTS (
        SELECT 1 FROM json_each(payload_json, '$.pullRequests')
        WHERE json_type(value, '$.watch') IS NOT NULL
      )
  `;
  for (const row of watchedRows) {
    const decoded = decodeJsonUnknownExit(row.payload_json);
    if (
      Exit.isFailure(decoded) ||
      decoded.value === null ||
      typeof decoded.value !== "object" ||
      Array.isArray(decoded.value)
    ) {
      continue;
    }
    const parsed = { ...(decoded.value as Record<string, unknown>) };
    if (!Array.isArray(parsed.pullRequests)) continue;
    parsed.pullRequests = parsed.pullRequests.map((entry) => {
      if (entry === null || typeof entry !== "object" || Array.isArray(entry)) return entry;
      const record = entry as Record<string, unknown>;
      if (record.watch === undefined) return entry;
      const { watch, ...rest } = record;
      return { ...rest, endedWatch: watch };
    });
    const encoded = encodeJsonUnknownExit(parsed);
    if (Exit.isFailure(encoded)) continue;
    yield* sql`
      UPDATE orchestration_v2_projection_threads
      SET payload_json = ${encoded.value}
      WHERE thread_id = ${row.thread_id}
    `;
  }

  // Disarm usage-limit auto-resume/snooze for imported failed runs so UsageLimitRecoveryWorker
  // neither dispatches armed threads nor re-arms the same imported failure when autoResume is enabled.
  if (
    tables.has("orchestration_v2_projection_runs") &&
    tables.has("orchestration_v2_projection_turn_items")
  ) {
    const runCols = yield* tableColumnSet("orchestration_v2_projection_runs");
    const itemCols = yield* tableColumnSet("orchestration_v2_projection_turn_items");
    if (
      runCols.has("run_id") &&
      runCols.has("thread_id") &&
      runCols.has("status") &&
      runCols.has("completed_at") &&
      runCols.has("ordinal") &&
      runCols.has("payload_json") &&
      itemCols.has("turn_item_id") &&
      itemCols.has("thread_id") &&
      itemCols.has("run_id") &&
      itemCols.has("node_id") &&
      itemCols.has("type") &&
      itemCols.has("status") &&
      itemCols.has("updated_at") &&
      itemCols.has("ordinal") &&
      itemCols.has("payload_json")
    ) {
      const limitRows = yield* sql<{
        readonly thread_id: string;
        readonly payload_json: string;
        readonly run_id: string;
        readonly reset_at: string;
      }>`
        SELECT t.thread_id, t.payload_json, r.run_id,
          json_extract(item.payload_json, '$.failure.resetAt') AS reset_at
        FROM orchestration_v2_projection_threads t
        INNER JOIN orchestration_v2_projection_runs r ON r.run_id = (
          SELECT latest.run_id FROM orchestration_v2_projection_runs latest
          WHERE latest.thread_id = t.thread_id
            AND latest.status <> 'queued'
            AND NOT (
              latest.status = 'cancelled'
              AND json_extract(latest.payload_json, '$.startedAt') IS NULL
            )
          ORDER BY latest.completed_at IS NULL DESC, latest.completed_at DESC,
            latest.ordinal DESC, latest.run_id DESC
          LIMIT 1
        ) AND r.status = 'failed'
        INNER JOIN orchestration_v2_projection_turn_items item ON item.turn_item_id = (
          SELECT error.turn_item_id FROM orchestration_v2_projection_turn_items error
          WHERE error.thread_id = t.thread_id AND error.run_id = r.run_id
            AND error.type = 'error' AND error.status = 'failed'
            AND error.node_id IS json_extract(r.payload_json, '$.rootNodeId')
          ORDER BY error.updated_at DESC, error.ordinal DESC, error.turn_item_id DESC
          LIMIT 1
        )
        WHERE json_valid(t.payload_json)
          AND json_valid(item.payload_json)
          AND json_extract(item.payload_json, '$.failure.class') = 'usage_limit'
          AND json_extract(item.payload_json, '$.failure.resetAt') IS NOT NULL
      `;
      for (const row of limitRows) {
        const decoded = decodeJsonUnknownExit(row.payload_json);
        if (
          Exit.isFailure(decoded) ||
          decoded.value === null ||
          typeof decoded.value !== "object" ||
          Array.isArray(decoded.value)
        ) {
          continue;
        }
        const parsed = {
          ...(decoded.value as Record<string, unknown>),
          limitRecovery: {
            runId: row.run_id,
            resetAt: String(row.reset_at),
            autoResume: false,
            snooze: false,
          },
        };
        const encoded = encodeJsonUnknownExit(parsed);
        if (Exit.isFailure(encoded)) continue;
        yield* sql`
          UPDATE orchestration_v2_projection_threads
          SET payload_json = ${encoded.value}
          WHERE thread_id = ${row.thread_id}
        `;
      }
    }
  }

  // Also clear any remaining armed limitRecovery entries whose failure item was missing or custom.
  const armedRows = yield* sql<{
    readonly thread_id: string;
    readonly payload_json: string;
  }>`
    SELECT thread_id, payload_json
    FROM orchestration_v2_projection_threads
    WHERE json_valid(payload_json)
      AND (
        json_extract(payload_json, '$.limitRecovery.autoResume') = 1
        OR json_extract(payload_json, '$.limitRecovery.snooze') = 1
      )
  `;
  for (const row of armedRows) {
    const decoded = decodeJsonUnknownExit(row.payload_json);
    if (
      Exit.isFailure(decoded) ||
      decoded.value === null ||
      typeof decoded.value !== "object" ||
      Array.isArray(decoded.value)
    ) {
      continue;
    }
    const parsed = { ...(decoded.value as Record<string, unknown>) };
    const current = parsed.limitRecovery;
    if (current !== null && typeof current === "object" && !Array.isArray(current)) {
      parsed.limitRecovery = {
        ...(current as Record<string, unknown>),
        autoResume: false,
        snooze: false,
      };
      const encoded = encodeJsonUnknownExit(parsed);
      if (Exit.isFailure(encoded)) continue;
      yield* sql`
        UPDATE orchestration_v2_projection_threads
        SET payload_json = ${encoded.value}
        WHERE thread_id = ${row.thread_id}
      `;
    }
  }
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
  // Cancel any in-flight workflow runs and close steps + record completed onEnd so WorkflowStore.runsToEnd
  // and cancelsCutShort never execute cleanup hooks against live resources in the other install.
  if (tables.has("workflow_runs")) {
    const runCols = yield* tableColumnSet("workflow_runs");
    if (runCols.has("run_id") && runCols.has("ended_at") && runCols.has("status")) {
      const affectedRuns = yield* sql<{ readonly run_id: string }>`
        SELECT run_id FROM workflow_runs
        WHERE ended_at IS NULL OR status = 'cancelled'
      `;
      yield* sql`
        UPDATE workflow_runs
        SET status = 'cancelled',
            detail = 'Cancelled during T3 Code migration.',
            pauses = 0,
            updated_at = ${options.nowIso},
            ended_at = ${options.nowIso}
        WHERE ended_at IS NULL
      `;
      if (tables.has("workflow_steps") && affectedRuns.length > 0) {
        const stepCols = yield* tableColumnSet("workflow_steps");
        if (
          stepCols.has("run_id") &&
          stepCols.has("name") &&
          stepCols.has("status") &&
          stepCols.has("ended_at")
        ) {
          for (const row of affectedRuns) {
            yield* sql`
              UPDATE workflow_steps
              SET status = 'failed',
                  detail = 'Cancelled during T3 Code migration.',
                  ended_at = ${options.nowIso}
              WHERE run_id = ${row.run_id} AND status = 'running'
            `;
            if (stepCols.has("kind") && stepCols.has("attempts") && stepCols.has("started_at")) {
              yield* sql`
                INSERT INTO workflow_steps (
                  run_id, name, kind, status, attempts, detail, started_at, ended_at
                )
                VALUES (
                  ${row.run_id}, ${END_STEP}, 'step', 'completed', 1,
                  'Skipped onEnd during T3 Code migration.', ${options.nowIso}, ${options.nowIso}
                )
                ON CONFLICT(run_id, name) DO UPDATE SET
                  status = 'completed',
                  detail = 'Skipped onEnd during T3 Code migration.',
                  ended_at = ${options.nowIso}
                WHERE workflow_steps.status != 'completed'
              `;
            }
          }
        }
      }
    }
  }
  yield* disarmThreadAutomation(tables);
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
    // Zero deleted credential/session cells in place; VACUUM INTO already compacted this file,
    // so avoiding a second full VACUUM prevents multi-GB imports from stalling for tens of seconds.
    yield* sql`PRAGMA secure_delete = ON`;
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
    const autoVacuumRows = yield* sql<{ readonly auto_vacuum: number }>`PRAGMA auto_vacuum`;
    if (autoVacuumRows[0]?.auto_vacuum === 2) {
      yield* sql`PRAGMA incremental_vacuum`;
    }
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
        if (tables.has("orchestration_v2_projection_provider_sessions")) {
          const sessionCols = yield* tableColumnSet(
            "orchestration_v2_projection_provider_sessions",
          );
          if (sessionCols.has("status") && sessionCols.has("payload_json")) {
            yield* sql`
              UPDATE orchestration_v2_projection_provider_sessions
              SET status = 'stopped',
                  payload_json = CASE
                    WHEN json_valid(payload_json) THEN json_set(payload_json, '$.status', 'stopped')
                    ELSE payload_json
                  END
              WHERE status NOT IN ('stopped', 'error')
            `;
          } else if (sessionCols.has("status")) {
            yield* sql`
              UPDATE orchestration_v2_projection_provider_sessions
              SET status = 'stopped'
              WHERE status NOT IN ('stopped', 'error')
            `;
          }
        }
        if (tables.has("orchestration_v2_projection_runs")) {
          const runCols = yield* tableColumnSet("orchestration_v2_projection_runs");
          if (runCols.has("status") && runCols.has("payload_json") && runCols.has("completed_at")) {
            yield* sql`
              UPDATE orchestration_v2_projection_runs
              SET status = 'cancelled',
                  completed_at = COALESCE(completed_at, ${nowIso}),
                  payload_json = CASE
                    WHEN json_valid(payload_json) THEN json_set(
                      json_remove(payload_json, '$.restartContinuationOfRunId'),
                      '$.status', 'cancelled',
                      '$.completedAt', COALESCE(json_extract(payload_json, '$.completedAt'), ${nowIso})
                    )
                    ELSE payload_json
                  END
              WHERE status IN ('preparing', 'queued', 'starting', 'running', 'waiting')
            `;
          } else if (runCols.has("status") && runCols.has("payload_json")) {
            yield* sql`
              UPDATE orchestration_v2_projection_runs
              SET status = 'cancelled',
                  payload_json = CASE
                    WHEN json_valid(payload_json) THEN json_set(
                      json_remove(payload_json, '$.restartContinuationOfRunId'),
                      '$.status', 'cancelled',
                      '$.completedAt', COALESCE(json_extract(payload_json, '$.completedAt'), ${nowIso})
                    )
                    ELSE payload_json
                  END
              WHERE status IN ('preparing', 'queued', 'starting', 'running', 'waiting')
            `;
          } else if (runCols.has("status")) {
            yield* sql`
              UPDATE orchestration_v2_projection_runs
              SET status = 'cancelled'
              WHERE status IN ('preparing', 'queued', 'starting', 'running', 'waiting')
            `;
          }
        }
        // Terminalize active child rows and clear streaming flags so exported mid-turn threads stay consistent.
        if (tables.has("orchestration_v2_projection_run_attempts")) {
          const cols = yield* tableColumnSet("orchestration_v2_projection_run_attempts");
          if (cols.has("status") && cols.has("payload_json")) {
            yield* sql`
              UPDATE orchestration_v2_projection_run_attempts
              SET status = 'cancelled',
                  payload_json = CASE
                    WHEN json_valid(payload_json) THEN json_set(
                      payload_json,
                      '$.status', 'cancelled',
                      '$.completedAt', COALESCE(json_extract(payload_json, '$.completedAt'), ${nowIso})
                    )
                    ELSE payload_json
                  END
              WHERE status IN ('pending', 'running')
            `;
          } else if (cols.has("status")) {
            yield* sql`
              UPDATE orchestration_v2_projection_run_attempts
              SET status = 'cancelled'
              WHERE status IN ('pending', 'running')
            `;
          }
        }
        if (tables.has("orchestration_v2_projection_nodes")) {
          const cols = yield* tableColumnSet("orchestration_v2_projection_nodes");
          if (cols.has("status") && cols.has("completed_at") && cols.has("payload_json")) {
            yield* sql`
              UPDATE orchestration_v2_projection_nodes
              SET status = 'cancelled',
                  completed_at = COALESCE(completed_at, ${nowIso}),
                  payload_json = CASE
                    WHEN json_valid(payload_json) THEN json_set(
                      payload_json,
                      '$.status', 'cancelled',
                      '$.completedAt', COALESCE(json_extract(payload_json, '$.completedAt'), ${nowIso})
                    )
                    ELSE payload_json
                  END
              WHERE status IN ('pending', 'running', 'waiting')
            `;
          } else if (cols.has("status") && cols.has("payload_json")) {
            yield* sql`
              UPDATE orchestration_v2_projection_nodes
              SET status = 'cancelled',
                  payload_json = CASE
                    WHEN json_valid(payload_json) THEN json_set(
                      payload_json,
                      '$.status', 'cancelled',
                      '$.completedAt', COALESCE(json_extract(payload_json, '$.completedAt'), ${nowIso})
                    )
                    ELSE payload_json
                  END
              WHERE status IN ('pending', 'running', 'waiting')
            `;
          }
        }
        if (tables.has("orchestration_v2_projection_provider_turns")) {
          const cols = yield* tableColumnSet("orchestration_v2_projection_provider_turns");
          if (cols.has("status") && cols.has("completed_at") && cols.has("payload_json")) {
            yield* sql`
              UPDATE orchestration_v2_projection_provider_turns
              SET status = 'cancelled',
                  completed_at = COALESCE(completed_at, ${nowIso}),
                  payload_json = CASE
                    WHEN json_valid(payload_json) THEN json_set(
                      payload_json,
                      '$.status', 'cancelled',
                      '$.completedAt', COALESCE(json_extract(payload_json, '$.completedAt'), ${nowIso})
                    )
                    ELSE payload_json
                  END
              WHERE status IN ('pending', 'running')
            `;
          } else if (cols.has("status") && cols.has("payload_json")) {
            yield* sql`
              UPDATE orchestration_v2_projection_provider_turns
              SET status = 'cancelled',
                  payload_json = CASE
                    WHEN json_valid(payload_json) THEN json_set(
                      payload_json,
                      '$.status', 'cancelled',
                      '$.completedAt', COALESCE(json_extract(payload_json, '$.completedAt'), ${nowIso})
                    )
                    ELSE payload_json
                  END
              WHERE status IN ('pending', 'running')
            `;
          }
        }
        if (tables.has("orchestration_v2_projection_turn_items")) {
          const cols = yield* tableColumnSet("orchestration_v2_projection_turn_items");
          if (cols.has("status") && cols.has("updated_at") && cols.has("payload_json")) {
            yield* sql`
              UPDATE orchestration_v2_projection_turn_items
              SET status = 'cancelled',
                  updated_at = ${nowIso},
                  payload_json = CASE
                    WHEN NOT json_valid(payload_json) THEN payload_json
                    WHEN json_extract(payload_json, '$.streaming') IS NOT NULL THEN json_set(
                      payload_json,
                      '$.status', 'cancelled',
                      '$.streaming', json('false'),
                      '$.completedAt', COALESCE(json_extract(payload_json, '$.completedAt'), ${nowIso}),
                      '$.updatedAt', ${nowIso}
                    )
                    ELSE json_set(
                      payload_json,
                      '$.status', 'cancelled',
                      '$.completedAt', COALESCE(json_extract(payload_json, '$.completedAt'), ${nowIso}),
                      '$.updatedAt', ${nowIso}
                    )
                  END
              WHERE status IN ('pending', 'running', 'waiting')
            `;
            // Cancel pending sub-status on all interactive request cards so exported cards are never actionable.
            for (const [cardType, statusKey] of [
              ["secret_request", "secretStatus"],
              ["link_request", "linkStatus"],
              ["handoff_request", "handoffStatus"],
              ["feedback_request", "feedbackStatus"],
            ] as const) {
              const jsonPath = `$.${statusKey}`;
              yield* sql`
                UPDATE orchestration_v2_projection_turn_items
                SET status = 'cancelled',
                    updated_at = ${nowIso},
                    payload_json = json_set(
                      payload_json,
                      '$.status', 'cancelled',
                      ${jsonPath}, 'cancelled',
                      '$.completedAt', COALESCE(json_extract(payload_json, '$.completedAt'), ${nowIso}),
                      '$.updatedAt', ${nowIso}
                    )
                WHERE json_valid(payload_json)
                  AND json_extract(payload_json, '$.type') = ${cardType}
                  AND json_extract(payload_json, ${jsonPath}) = 'pending'
              `;
            }
          }
        }
        if (tables.has("orchestration_v2_projection_runtime_requests")) {
          const cols = yield* tableColumnSet("orchestration_v2_projection_runtime_requests");
          if (cols.has("status") && cols.has("resolved_at") && cols.has("payload_json")) {
            const notResumableJson =
              '{"type":"not_resumable","reason":"Cancelled during T3 Code export."}';
            yield* sql`
              UPDATE orchestration_v2_projection_runtime_requests
              SET status = 'cancelled',
                  resolved_at = COALESCE(resolved_at, ${nowIso}),
                  payload_json = CASE
                    WHEN json_valid(payload_json) THEN json_set(
                      payload_json,
                      '$.status', 'cancelled',
                      '$.resolvedAt', COALESCE(json_extract(payload_json, '$.resolvedAt'), ${nowIso}),
                      '$.responseCapability', json(${notResumableJson})
                    )
                    ELSE payload_json
                  END
              WHERE status = 'pending'
            `;
          }
        }
        if (tables.has("orchestration_v2_projection_messages")) {
          const cols = yield* tableColumnSet("orchestration_v2_projection_messages");
          if (cols.has("streaming") && cols.has("updated_at") && cols.has("payload_json")) {
            yield* sql`
              UPDATE orchestration_v2_projection_messages
              SET streaming = 0,
                  updated_at = ${nowIso},
                  payload_json = CASE
                    WHEN json_valid(payload_json) THEN json_set(
                      payload_json,
                      '$.streaming', json('false'),
                      '$.updatedAt', ${nowIso}
                    )
                    ELSE payload_json
                  END
              WHERE streaming != 0
            `;
          } else if (cols.has("streaming")) {
            yield* sql`
              UPDATE orchestration_v2_projection_messages
              SET streaming = 0
              WHERE streaming != 0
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

/**
 * Rejects symlinks, non-regular files, and hard links aliasing the source DB on target SQLite leaf files
 * before any read-write SQLite handle opens or checkpoints them.
 */
const assertSafeTargetDbLeaf = (targetDbPath: string, sourceDbPath?: string): void => {
  const sourceIdentities: Array<{ readonly dev: number; readonly ino: number }> = [];
  if (sourceDbPath !== undefined) {
    for (const candidate of [sourceDbPath, `${sourceDbPath}-wal`, `${sourceDbPath}-shm`]) {
      try {
        const stat = NodeFS.lstatSync(candidate);
        if (!stat.isSymbolicLink() && stat.isFile()) {
          sourceIdentities.push({ dev: Number(stat.dev), ino: Number(stat.ino) });
        }
      } catch {
        // Ignore missing source sidecar.
      }
    }
  }
  for (const suffix of ["", "-wal", "-shm"] as const) {
    const candidate = `${targetDbPath}${suffix}`;
    let stat: NodeFS.Stats;
    try {
      stat = NodeFS.lstatSync(candidate);
    } catch (cause) {
      if ((cause as NodeJS.ErrnoException)?.code === "ENOENT") continue;
      throw new T3MigrationError({
        reason: `Could not inspect target database path ${candidate}: ${cause instanceof Error ? cause.message : String(cause)}`,
      });
    }
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new T3MigrationError({
        reason: `Refusing migration: target database file ${candidate} is a symlink or non-regular file.`,
      });
    }
    if (
      sourceIdentities.some(
        (sourceId) => sourceId.dev === Number(stat.dev) && sourceId.ino === Number(stat.ino),
      )
    ) {
      throw new T3MigrationError({
        reason: `Refusing migration: target database file ${candidate} aliases the T3 Code source database.`,
      });
    }
    if (stat.nlink > 1) {
      throw new T3MigrationError({
        reason: `Refusing migration: target database file ${candidate} has multiple hard links (nlink=${stat.nlink}).`,
      });
    }
  }
};

const checkpointTargetAndInspect = Effect.fn("T3CodeMigration.checkpointTargetAndInspect")(
  function* (
    databasePath: string,
    options: {
      readonly readOwnerSessions: boolean;
      readonly requireEmptyTarget: boolean;
      readonly sourceDbPath?: string | undefined;
    },
  ) {
    const fs = yield* FileSystem.FileSystem;
    yield* Effect.try({
      try: () => assertSafeTargetDbLeaf(databasePath, options.sourceDbPath),
      catch: (cause) =>
        isMigrationError(cause)
          ? cause
          : new T3MigrationError({
              reason: `Could not validate target database ${databasePath}: ${cause instanceof Error ? cause.message : String(cause)}`,
            }),
    });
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

/** Loops until every byte in `buffer[0..length)` is written to an async FileHandle (handles short writes). */
export const writeAllToHandle = async (
  handle: {
    readonly write: (
      buffer: Buffer,
      offset: number,
      length: number,
    ) => Promise<{ readonly bytesWritten: number }>;
  },
  buffer: Buffer,
  length: number,
  signal?: AbortSignal,
): Promise<void> => {
  let offset = 0;
  while (offset < length) {
    if (signal?.aborted) {
      throw new Error("File copy aborted.");
    }
    const { bytesWritten } = await handle.write(buffer, offset, length - offset);
    if (bytesWritten <= 0) {
      throw new Error("Short write made no progress while copying file.");
    }
    offset += bytesWritten;
  }
};

/** Loops until every byte in `buffer[0..length)` is written synchronously to a file descriptor (handles short writes). */
export const writeAllToFdSync = (
  fd: number,
  buffer: Buffer,
  length: number,
  writeSync: (
    fd: number,
    buffer: Buffer,
    offset: number,
    length: number,
  ) => number = NodeFS.writeSync,
): void => {
  let offset = 0;
  while (offset < length) {
    const bytesWritten = writeSync(fd, buffer, offset, length - offset);
    if (bytesWritten <= 0) {
      throw new Error("Short write made no progress while copying file.");
    }
    offset += bytesWritten;
  }
};

/** Streams a regular file in bounded chunks without following symlinks on either source or destination. */
const copyRegularFileNoFollowAsync = async (
  srcPath: string,
  dstPath: string,
  mode = 0o600,
  signal?: AbortSignal,
): Promise<boolean> => {
  if (signal?.aborted) {
    throw new Error("File copy aborted.");
  }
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
    if (signal?.aborted) {
      throw new Error("File copy aborted.");
    }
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
      if (signal?.aborted) {
        throw new Error("File copy aborted.");
      }
      const { bytesRead } = await srcHandle.read(buffer, 0, buffer.length, position);
      if (bytesRead === 0) break;
      if (signal?.aborted) {
        throw new Error("File copy aborted.");
      }
      await writeAllToHandle(dstHandle, buffer, bytesRead, signal);
      position += bytesRead;
    }
    if (signal?.aborted) {
      throw new Error("File copy aborted.");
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
      writeAllToFdSync(dstFd, buffer, bytesRead);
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

const pathEntryExists = (filePath: string): boolean => {
  try {
    NodeFS.lstatSync(filePath);
    return true;
  } catch (cause) {
    const code = (cause as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT" || code === "ENOTDIR") return false;
    throw cause;
  }
};

const realpathNonSymlinkDir = (dirPath: string): string | null => {
  try {
    const stat = NodeFS.lstatSync(dirPath);
    if (stat.isSymbolicLink() || !stat.isDirectory()) return null;
    return NodeFS.realpathSync(dirPath);
  } catch {
    return null;
  }
};

const buildAllowedTrashParents = (input: {
  readonly stateDir: string;
  readonly baseDir: string;
  readonly stagingDir?: string | undefined;
  readonly backupDir?: string | undefined;
}): ReadonlySet<string> => {
  const allowed = new Set<string>();
  const canonicalStateDir = realpathNonSymlinkDir(input.stateDir);
  if (canonicalStateDir !== null) {
    allowed.add(canonicalStateDir);
  }
  const canonicalBaseDir = realpathNonSymlinkDir(input.baseDir);
  if (canonicalBaseDir !== null) {
    allowed.add(canonicalBaseDir);
  }
  if (canonicalStateDir !== null) {
    for (const childDir of [input.stagingDir, input.backupDir]) {
      if (childDir === undefined) continue;
      const canonicalChild = realpathNonSymlinkDir(childDir);
      if (canonicalChild === null || NodePath.dirname(canonicalChild) !== canonicalStateDir) {
        continue;
      }
      allowed.add(canonicalChild);
      const nestedUserdata = NodePath.join(canonicalChild, "userdata");
      const canonicalNested = realpathNonSymlinkDir(nestedUserdata);
      if (canonicalNested !== null && canonicalNested === nestedUserdata) {
        allowed.add(canonicalNested);
      }
    }
  }
  return allowed;
};

const resolveAllowedTrashPath = (
  candidate: string,
  allowedParentDirs: ReadonlySet<string>,
): string | null => {
  const resolved = NodePath.resolve(candidate);
  const parent = NodePath.dirname(resolved);
  const base = NodePath.basename(resolved);
  if (!base.startsWith(MOVE_TRASH_PREFIX)) {
    return null;
  }
  const canonicalParent = realpathNonSymlinkDir(parent);
  if (canonicalParent === null || !allowedParentDirs.has(canonicalParent)) {
    return null;
  }
  return NodePath.join(canonicalParent, base);
};

const cleanupRecordedTrashPaths = (
  trashPaths: Iterable<string>,
  allowedParentDirs: ReadonlySet<string>,
): void => {
  for (const candidate of new Set(trashPaths)) {
    const safeTarget = resolveAllowedTrashPath(candidate, allowedParentDirs);
    if (safeTarget === null) continue;
    try {
      NodeFS.rmSync(safeTarget, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup of recorded EXDEV tombstone paths.
    }
  }
};

/** Moves a file or directory, falling back to an atomic temp-sibling lossless copy + rename across filesystems (`EXDEV`). */
export const movePathSafe = (
  src: string,
  dst: string,
  options?: {
    readonly onDestinationPublished?: () => void;
    readonly onTrashPathAllocated?: (trashPath: string) => void;
    readonly renameSync?: typeof NodeFS.renameSync;
    readonly rmSync?: typeof NodeFS.rmSync;
  },
): void => {
  const renameSync = options?.renameSync ?? NodeFS.renameSync;
  const rmSync = options?.rmSync ?? NodeFS.rmSync;
  try {
    renameSync(src, dst);
    options?.onDestinationPublished?.();
    return;
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException)?.code !== "EXDEV") throw cause;
  }
  const tempDst = NodePath.join(
    NodePath.dirname(dst),
    `.${NodePath.basename(dst)}.tmp-${NodeCrypto.randomUUID()}`,
  );
  try {
    copyPathLosslessForMove(src, tempDst);
    renameSync(tempDst, dst);
  } catch (copyError) {
    try {
      rmSync(tempDst, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup of incomplete destination copy.
    }
    throw copyError;
  }
  options?.onDestinationPublished?.();
  // Atomically hide src behind a recorded sibling tombstone before recursive delete so a crash mid-rmSync
  // never leaves a half-deleted directory at src's live path.
  const trashSrc = NodePath.join(
    NodePath.dirname(src),
    `${MOVE_TRASH_PREFIX}${NodePath.basename(src)}-${NodeCrypto.randomUUID()}`,
  );
  let removalPath = src;
  try {
    options?.onTrashPathAllocated?.(trashSrc);
    renameSync(src, trashSrc);
    removalPath = trashSrc;
  } catch {
    // Fall back to direct removal if allocating or renaming the sibling tombstone fails.
  }
  rmSync(removalPath, { recursive: true, force: true });
};

const buildFallbackImportSettingsJson = async (
  existingTargetStateDir: string | undefined,
): Promise<string> => {
  if (existingTargetStateDir !== undefined) {
    const existingRaw = await readRegularFileNoFollowAsync(
      NodePath.join(existingTargetStateDir, "settings.json"),
    ).catch(() => null);
    if (existingRaw !== null) {
      const exit = decodeLenientSettingsJsonExit(existingRaw.toString("utf8"));
      if (
        Exit.isSuccess(exit) &&
        exit.value !== null &&
        typeof exit.value === "object" &&
        !Array.isArray(exit.value)
      ) {
        return `${JSON.stringify({ ...(exit.value as Record<string, unknown>), workflowsEnabled: false }, null, 2)}\n`;
      }
    }
  }
  return `${JSON.stringify({ workflowsEnabled: false }, null, 2)}\n`;
};

const copyCompanionFiles = Effect.fn("T3CodeMigration.copyCompanionFiles")(function* (input: {
  readonly sourceStateDir: string;
  readonly sourceBaseDir: string | null;
  readonly destStateDir: string;
  readonly destBaseDir: string;
  readonly existingTargetStateDir?: string | undefined;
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
      const sanitized =
        raw === null ? null : sanitizeSettingsJson(raw.toString("utf8"), input.mode);
      if (sanitized !== null) {
        yield* Effect.sync(() => writePrivateFile(dst, sanitized, 0o600));
        copied.push(file);
        continue;
      }
      if (raw !== null) {
        yield* Effect.logWarning(
          "Skipping source settings.json during migration because it is not valid JSON.",
          { src },
        );
      }
      // On import, always stage workflowsEnabled: false even when source settings.json is absent or unparseable
      // so an existing target settings.json cannot keep workflows enabled alongside imported ~/.t3/workflows/.
      if (input.mode === "import") {
        const fallback = yield* Effect.promise(() =>
          buildFallbackImportSettingsJson(input.existingTargetStateDir),
        );
        yield* Effect.sync(() => writePrivateFile(dst, fallback, 0o600));
        copied.push(file);
      }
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

    const targetDbPath = path.join(canonicalTargetState, "statev2.sqlite");
    yield* Effect.try({
      try: () => assertSafeTargetDbLeaf(targetDbPath, sourceDbPath),
      catch: (cause) =>
        isMigrationError(cause)
          ? cause
          : new T3MigrationError({
              reason: `Could not validate target database ${targetDbPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
            }),
    });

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
  const stagedUserdata = path.join(input.stagingDir, "userdata");
  const stagedDbPath = path.join(stagedUserdata, "statev2.sqlite");

  return yield* Effect.gen(function* () {
    // Share a single zero-touch read target across pre-inspection and VACUUM INTO so offline WAL DBs copy once.
    yield* withZeroTouchSourceTarget(input.sourceStateDir, input.sourceDbPath, (target) =>
      Effect.gen(function* () {
        const preInspection = yield* inspectSqliteFileInWorker(target, input.sourceDbPath);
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
        yield* Effect.sync(() => {
          NodeFS.mkdirSync(input.stagingDir, { mode: 0o700 });
          try {
            NodeFS.chmodSync(input.stagingDir, 0o700);
          } catch {
            // Ignore on platforms without POSIX chmod.
          }
          ensurePrivateDirectory(stagedUserdata);
        });
        yield* snapshotSqliteTargetInWorker(target, input.sourceDbPath, stagedDbPath);
      }),
    );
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
      existingTargetStateDir: input.targetStateDir,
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

const writeMarkerAtomicSync = (markerPath: string, payload: string): void => {
  const tempMarker = `${markerPath}.tmp`;
  NodeFS.writeFileSync(tempMarker, payload, { mode: 0o600 });
  try {
    NodeFS.chmodSync(tempMarker, 0o600);
  } catch {
    // Ignore on platforms without POSIX chmod.
  }
  NodeFS.renameSync(tempMarker, markerPath);
};

const findLatestBackupDir = (stateDir: string): string | null => {
  try {
    const candidates = NodeFS.readdirSync(stateDir, { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && entry.name.startsWith(BACKUP_DIR_PREFIX))
      .map((entry) => entry.name)
      .toSorted()
      .toReversed();
    return candidates[0] === undefined ? null : NodePath.join(stateDir, candidates[0]);
  } catch {
    return null;
  }
};

const applyStagedImport = Effect.fn("T3CodeMigration.applyStagedImport")(function* (input: {
  readonly stagingDir: string;
  readonly targetStateDir: string;
  readonly targetBaseDir: string;
  readonly preserveTargetOwnerSessions: boolean;
  readonly overwrite: boolean;
  readonly sourceDbPath?: string | undefined;
  readonly resume?: {
    readonly phase: "pending" | "swapping" | "rolling-back";
    readonly backupDir?: string | undefined;
    readonly hadTargetDb?: boolean | undefined;
    readonly backedUpComplete?: boolean | undefined;
    readonly installedTargets?: ReadonlyArray<string> | undefined;
    readonly installedWithoutBackup?: ReadonlyArray<string> | undefined;
    readonly restoredTargets?: ReadonlyArray<string> | undefined;
    readonly trashPaths?: ReadonlyArray<string> | undefined;
    readonly onEnterSwapping: (
      backupDir: string,
    ) => Effect.Effect<void, T3MigrationError, FileSystem.FileSystem>;
    readonly onUpdateSwappingSync?: (
      backupDir: string,
      progress: {
        readonly backedUpComplete: boolean;
        readonly installedTargets: ReadonlyArray<string>;
        readonly trashPaths: ReadonlyArray<string>;
      },
    ) => void;
    readonly onEnterRollingBackSync?: (
      backupDir: string,
      context: {
        readonly hadTargetDb: boolean;
        readonly installedWithoutBackup: ReadonlyArray<string>;
        readonly restoredTargets: ReadonlyArray<string>;
        readonly trashPaths: ReadonlyArray<string>;
      },
    ) => void;
    readonly onUpdateRollingBackSync?: (
      backupDir: string,
      context: {
        readonly hadTargetDb: boolean;
        readonly installedWithoutBackup: ReadonlyArray<string>;
        readonly restoredTargets: ReadonlyArray<string>;
        readonly trashPaths: ReadonlyArray<string>;
      },
    ) => void;
    readonly onRollbackRestored?: () => void;
    readonly onApplied: () => Effect.Effect<void, T3MigrationError, FileSystem.FileSystem>;
  };
}) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const stagedUserdata = path.join(input.stagingDir, "userdata");
  const stagedDbPath = path.join(stagedUserdata, "statev2.sqlite");
  const targetDbPath = path.join(input.targetStateDir, "statev2.sqlite");
  const resumingSwap = input.resume?.phase === "swapping";
  const resumingRollback = input.resume?.phase === "rolling-back";

  let backupDir: string;
  let hadTargetDbBeforeSwap = input.resume?.hadTargetDb ?? false;
  if (resumingSwap || resumingRollback) {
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
    hadTargetDbBeforeSwap = yield* Effect.sync(() => pathEntryExists(targetDbPath));
    const targetState = yield* checkpointTargetAndInspect(targetDbPath, {
      readOwnerSessions: input.preserveTargetOwnerSessions,
      requireEmptyTarget: !input.overwrite,
      sourceDbPath: input.sourceDbPath,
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

  const dbSlot = allSlots[0]!;
  const allowedTargets = new Set(allSlots.map((slot) => slot.target));
  const computeAllowedTrashParents = () =>
    buildAllowedTrashParents({
      stateDir: input.targetStateDir,
      baseDir: input.targetBaseDir,
      stagingDir: input.stagingDir,
      backupDir,
    });
  const initialAllowedTrashParents =
    resumingSwap || resumingRollback ? computeAllowedTrashParents() : new Set<string>();
  const recordedTrashPaths = new Set<string>(
    resumingSwap || resumingRollback
      ? (input.resume?.trashPaths ?? []).flatMap((candidate) => {
          const valid = resolveAllowedTrashPath(candidate, initialAllowedTrashParents);
          return valid === null ? [] : [valid];
        })
      : [],
  );

  const performRollbackSync = (
    targetsToRemoveWithoutBackup: ReadonlyArray<string>,
    expectTargetDb: boolean,
    restoredTargets: Set<string>,
    onPersistRollback: (next: {
      readonly restoredTargets: ReadonlyArray<string>;
      readonly trashPaths: ReadonlyArray<string>;
    }) => void,
  ): boolean => {
    let allRestored = true;
    for (const target of targetsToRemoveWithoutBackup) {
      if (!allowedTargets.has(target) || restoredTargets.has(target)) continue;
      const slot = allSlots.find((candidate) => candidate.target === target);
      if (slot === undefined || pathEntryExists(slot.backup)) continue;
      try {
        NodeFS.rmSync(slot.target, { recursive: true, force: true });
        if (slot.isDb) {
          for (const suffix of ["-wal", "-shm"]) {
            NodeFS.rmSync(`${slot.target}${suffix}`, { force: true });
          }
        }
      } catch {
        allRestored = false;
      }
    }
    for (const slot of allSlots.toReversed()) {
      if (restoredTargets.has(slot.target)) {
        // Already completely restored on an earlier attempt: never remove slot.target, only leftover backup.
        if (pathEntryExists(slot.backup)) {
          try {
            NodeFS.rmSync(slot.backup, { recursive: true, force: true });
          } catch {
            allRestored = false;
          }
        }
        continue;
      }
      if (!pathEntryExists(slot.backup)) continue;
      try {
        NodeFS.rmSync(slot.target, { recursive: true, force: true });
        if (slot.isDb) {
          for (const suffix of ["-wal", "-shm"]) {
            NodeFS.rmSync(`${slot.target}${suffix}`, { force: true });
          }
        }
        movePathSafe(slot.backup, slot.target, {
          onDestinationPublished: () => {
            restoredTargets.add(slot.target);
            onPersistRollback({
              restoredTargets: [...restoredTargets],
              trashPaths: [...recordedTrashPaths],
            });
          },
          onTrashPathAllocated: (trashPath) => {
            recordedTrashPaths.add(trashPath);
            onPersistRollback({
              restoredTargets: [...restoredTargets],
              trashPaths: [...recordedTrashPaths],
            });
          },
        });
      } catch {
        allRestored = false;
      }
    }
    cleanupRecordedTrashPaths(recordedTrashPaths, computeAllowedTrashParents());
    if (allSlots.some((slot) => pathEntryExists(slot.backup))) {
      allRestored = false;
    }
    if (expectTargetDb && statRegularFileIdentity(targetDbPath) === null) {
      allRestored = false;
    }
    return allRestored;
  };

  let rollbackCleanedUp = false;
  yield* Effect.try({
    try: () => {
      if (resumingRollback) {
        if (input.resume?.restoredTargets === undefined) {
          const ambiguousSlot = allSlots.find(
            (slot) => pathEntryExists(slot.backup) && pathEntryExists(slot.target),
          );
          if (ambiguousSlot !== undefined) {
            throw new T3MigrationError({
              reason: `Legacy T3 Code migration rollback journal lacks restore tracking while both ${ambiguousSlot.target} and ${ambiguousSlot.backup} exist. Leaving both copies and backup at ${backupDir} intact for manual recovery.`,
            });
          }
        }
        const expectTargetDb = hadTargetDbBeforeSwap || pathEntryExists(dbSlot.backup);
        const restoredTargets = new Set(
          (input.resume?.restoredTargets ?? []).filter((target) => allowedTargets.has(target)),
        );
        const installedWithoutBackup = input.resume?.installedWithoutBackup ?? [];
        const allRestored = performRollbackSync(
          installedWithoutBackup,
          expectTargetDb,
          restoredTargets,
          (next) => {
            input.resume?.onUpdateRollingBackSync?.(backupDir, {
              hadTargetDb: expectTargetDb,
              installedWithoutBackup,
              restoredTargets: next.restoredTargets,
              trashPaths: next.trashPaths,
            });
          },
        );
        if (!allRestored) {
          throw new T3MigrationError({
            reason: `Could not finish rolling back interrupted T3 Code migration. Your original data backup is preserved at ${backupDir}.`,
          });
        }
        rollbackCleanedUp = true;
        input.resume?.onRollbackRestored?.();
        try {
          NodeFS.rmSync(backupDir, { recursive: true, force: true });
        } catch {
          // Best-effort cleanup once every backed-up item has been restored.
        }
        throw new T3MigrationError({
          reason: "Rolled back interrupted T3 Code migration and restored original YHcode data.",
        });
      }

      if (
        resumingSwap &&
        (input.resume?.backedUpComplete === undefined ||
          input.resume?.installedTargets === undefined)
      ) {
        const ambiguousSlot = allSlots.find(
          (item) => pathEntryExists(item.staged) && pathEntryExists(item.target),
        );
        if (ambiguousSlot !== undefined) {
          throw new T3MigrationError({
            reason: `Legacy T3 Code migration swap journal lacks progress tracking while both ${ambiguousSlot.staged} and ${ambiguousSlot.target} exist. Leaving target, staging, and backup at ${backupDir} intact for manual recovery.`,
          });
        }
      }

      let backedUpComplete = resumingSwap && input.resume?.backedUpComplete === true;
      const persistedInstalledTargets = new Set(
        resumingSwap
          ? (input.resume?.installedTargets ?? []).filter((target) => allowedTargets.has(target))
          : [],
      );
      const backedUpTargets = new Set<string>();
      const installed: Array<string> = [...persistedInstalledTargets];
      let backupCreated = pathEntryExists(backupDir);
      try {
        // Loop 1: back up every target item that still has a staged replacement waiting to install.
        if (!backedUpComplete) {
          for (const item of allSlots) {
            if (!pathEntryExists(item.staged)) continue;
            if (pathEntryExists(item.backup)) {
              backedUpTargets.add(item.target);
              // Backup is already complete; remove any stale target left by an interrupted EXDEV move.
              if (pathEntryExists(item.target)) {
                NodeFS.rmSync(item.target, { recursive: true, force: true });
              }
            } else if (pathEntryExists(item.target)) {
              if (!backupCreated) {
                ensurePrivateDirectory(backupUserdata);
                backupCreated = true;
              } else {
                ensurePrivateDirectory(path.dirname(item.backup));
              }
              movePathSafe(item.target, item.backup, {
                onDestinationPublished: () => {
                  backedUpTargets.add(item.target);
                },
                onTrashPathAllocated: (trashPath) => {
                  recordedTrashPaths.add(trashPath);
                  input.resume?.onUpdateSwappingSync?.(backupDir, {
                    backedUpComplete: false,
                    installedTargets: [...persistedInstalledTargets],
                    trashPaths: [...recordedTrashPaths],
                  });
                },
              });
            }
            if (item.isDb) {
              for (const suffix of ["-wal", "-shm"]) {
                NodeFS.rmSync(`${item.target}${suffix}`, { force: true });
              }
            }
          }
          backedUpComplete = true;
          input.resume?.onUpdateSwappingSync?.(backupDir, {
            backedUpComplete: true,
            installedTargets: [...persistedInstalledTargets],
            trashPaths: [...recordedTrashPaths],
          });
        }

        // Loop 2: install every remaining staged item into its target location.
        for (const item of allSlots) {
          if (persistedInstalledTargets.has(item.target)) {
            // Already completely installed on a previous attempt: never overwrite target, only remove leftover staging.
            if (pathEntryExists(item.staged)) {
              NodeFS.rmSync(item.staged, { recursive: true, force: true });
            }
            continue;
          }
          if (!pathEntryExists(item.staged)) continue;
          if (resumingSwap && pathEntryExists(item.target)) {
            // Prior attempt crashed after publishing target but before recording installedTargets,
            // so item.staged is still complete; clear target to prevent ENOTEMPTY on retry.
            NodeFS.rmSync(item.target, { recursive: true, force: true });
          }
          movePathSafe(item.staged, item.target, {
            onDestinationPublished: () => {
              if (!installed.includes(item.target)) {
                installed.push(item.target);
              }
              persistedInstalledTargets.add(item.target);
              input.resume?.onUpdateSwappingSync?.(backupDir, {
                backedUpComplete: true,
                installedTargets: [...persistedInstalledTargets],
                trashPaths: [...recordedTrashPaths],
              });
            },
            onTrashPathAllocated: (trashPath) => {
              recordedTrashPaths.add(trashPath);
              input.resume?.onUpdateSwappingSync?.(backupDir, {
                backedUpComplete: true,
                installedTargets: [...persistedInstalledTargets],
                trashPaths: [...recordedTrashPaths],
              });
            },
          });
          if (item.isDb) {
            try {
              NodeFS.chmodSync(item.target, 0o600);
            } catch {
              // Ignore on platforms without POSIX chmod.
            }
          }
        }

        cleanupRecordedTrashPaths(recordedTrashPaths, computeAllowedTrashParents());

        // Never mark applied if targetDbPath is absent (e.g. a crash during a prior rollback left the DB in backupDir).
        if (statRegularFileIdentity(targetDbPath) === null) {
          throw new T3MigrationError({
            reason: `T3 Code migration swap left ${targetDbPath} missing. Your original data backup is preserved at ${backupDir}.`,
          });
        }
      } catch (swapError) {
        if (!resumingSwap) {
          const installedWithoutBackup = installed.filter((target) => !backedUpTargets.has(target));
          const restoredTargets = new Set<string>();
          let persistedRollingBack = input.resume?.onEnterRollingBackSync === undefined;
          if (!persistedRollingBack) {
            try {
              input.resume!.onEnterRollingBackSync!(backupDir, {
                hadTargetDb: hadTargetDbBeforeSwap,
                installedWithoutBackup,
                restoredTargets: [],
                trashPaths: [...recordedTrashPaths],
              });
              persistedRollingBack = true;
            } catch {
              persistedRollingBack = false;
            }
          }
          if (persistedRollingBack) {
            const allRestored = performRollbackSync(
              installedWithoutBackup,
              hadTargetDbBeforeSwap,
              restoredTargets,
              (next) => {
                input.resume?.onUpdateRollingBackSync?.(backupDir, {
                  hadTargetDb: hadTargetDbBeforeSwap,
                  installedWithoutBackup,
                  restoredTargets: next.restoredTargets,
                  trashPaths: next.trashPaths,
                });
              },
            );
            // Preserve backupDir intact if any rollback step failed so no user data is lost.
            if (allRestored) {
              rollbackCleanedUp = true;
              input.resume?.onRollbackRestored?.();
              if (backupCreated || pathEntryExists(backupDir)) {
                try {
                  NodeFS.rmSync(backupDir, { recursive: true, force: true });
                } catch {
                  // Best-effort cleanup once every item was restored.
                }
              }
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
            reason: rollbackCleanedUp
              ? `Could not apply staged T3 Code migration (rolled back and restored original YHcode data): ${cause instanceof Error ? cause.message : String(cause)}`
              : `Could not apply staged T3 Code migration (backup preserved at ${backupDir}): ${cause instanceof Error ? cause.message : String(cause)}`,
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
    "- All auth sessions, pairing links, peer links, inbound webhook tokens/secrets/deliveries, workflow hooks, active workflow runs/steps/triggers, active PR watches, usage-limit auto-resume state, pending settle scripts, effect outbox entries, active provider session states, inline settings secrets, and secrets/ were cleared or stopped so live runs do not auto-continue and credentials do not transfer between installs.",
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
      const files = migrationFiles(path, verified.targetStateDir);
      yield* Effect.sync(() => ensurePrivateDirectory(verified.targetStateDir));

      if (yield* fs.exists(files.request)) {
        const existingRaw = yield* fs.readFileString(files.request).pipe(Effect.option);
        const existingMarker = Option.isSome(existingRaw)
          ? yield* decodeImportRequestMarker(existingRaw.value).pipe(Effect.option)
          : Option.none();
        if (
          Option.isSome(existingMarker) &&
          (existingMarker.value.phase === "swapping" ||
            existingMarker.value.phase === "rolling-back")
        ) {
          return yield* new T3MigrationError({
            reason: `An interrupted T3 Code migration ${existingMarker.value.phase === "rolling-back" ? "rollback" : "swap"} is still pending in ${verified.targetStateDir}${existingMarker.value.backupDir ? ` (backup at ${existingMarker.value.backupDir})` : ""} (journal: ${files.request}). Start YHcode once to complete recovery before running another import.`,
          });
        }
      }

      if (yield* fs.exists(targetDbPath)) {
        yield* checkpointTargetAndInspect(targetDbPath, {
          readOwnerSessions: false,
          requireEmptyTarget: !overwrite,
          sourceDbPath: verified.sourceDbPath,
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

      const stagingDir = path.join(
        verified.targetStateDir,
        `${STAGING_DIR_PREFIX}${NodeCrypto.randomUUID()}`,
      );
      const requestId = NodeCrypto.randomUUID();
      const requestedAt = yield* Clock.currentTimeMillis;
      const staged = yield* stageImportFromT3({
        sourceStateDir: verified.sourceStateDir,
        sourceBaseDir: verified.sourceBaseDir,
        sourceDbPath: verified.sourceDbPath,
        targetStateDir: verified.targetStateDir,
        stagingDir,
      });

      let enteredSwapping = false;
      let rollbackRestored = false;
      let recordedBackup: string | undefined;
      const persistMarker = (next: {
        readonly phase: "pending" | "swapping" | "rolling-back" | "applied";
        readonly backupDir?: string | undefined;
        readonly hadTargetDb?: boolean | undefined;
        readonly backedUpComplete?: boolean | undefined;
        readonly installedTargets?: ReadonlyArray<string> | undefined;
        readonly installedWithoutBackup?: ReadonlyArray<string> | undefined;
        readonly restoredTargets?: ReadonlyArray<string> | undefined;
        readonly trashPaths?: ReadonlyArray<string> | undefined;
      }) =>
        encodeImportRequestMarker({
          stagingDir,
          requestedAt,
          requestId,
          sourceDbPath: verified.sourceDbPath,
          overwrite,
          preserveTargetOwnerSessions: false,
          attempts: 1,
          phase: next.phase,
          ...(next.backupDir === undefined ? {} : { backupDir: next.backupDir }),
          ...(next.hadTargetDb === undefined ? {} : { hadTargetDb: next.hadTargetDb }),
          ...(next.backedUpComplete === undefined
            ? {}
            : { backedUpComplete: next.backedUpComplete }),
          ...(next.installedTargets === undefined
            ? {}
            : { installedTargets: next.installedTargets }),
          ...(next.installedWithoutBackup === undefined
            ? {}
            : { installedWithoutBackup: next.installedWithoutBackup }),
          ...(next.restoredTargets === undefined ? {} : { restoredTargets: next.restoredTargets }),
          ...(next.trashPaths === undefined ? {} : { trashPaths: next.trashPaths }),
        }).pipe(
          Effect.flatMap((payload) => writeMarkerAtomic(files.request, payload)),
          Effect.mapError(
            (cause) =>
              new T3MigrationError({
                reason: `Could not update migration journal: ${cause instanceof Error ? cause.message : String(cause)}`,
              }),
          ),
        );

      const writeOfflineRollingBackSync = (
        backupDir: string,
        context: {
          readonly hadTargetDb: boolean;
          readonly installedWithoutBackup: ReadonlyArray<string>;
          readonly restoredTargets: ReadonlyArray<string>;
          readonly trashPaths: ReadonlyArray<string>;
        },
      ) => {
        recordedBackup = backupDir;
        writeMarkerAtomicSync(
          files.request,
          encodeImportRequestMarkerSync({
            stagingDir,
            requestedAt,
            requestId,
            sourceDbPath: verified.sourceDbPath,
            overwrite,
            preserveTargetOwnerSessions: false,
            attempts: 1,
            backupDir,
            hadTargetDb: context.hadTargetDb,
            installedWithoutBackup: context.installedWithoutBackup,
            restoredTargets: context.restoredTargets,
            trashPaths: context.trashPaths,
            phase: "rolling-back",
          }),
        );
      };

      yield* persistMarker({ phase: "pending" }).pipe(
        Effect.andThen(
          applyStagedImport({
            stagingDir,
            targetStateDir: verified.targetStateDir,
            targetBaseDir: verified.targetBaseDir,
            preserveTargetOwnerSessions: false,
            overwrite,
            sourceDbPath: verified.sourceDbPath,
            resume: {
              phase: "pending",
              onEnterSwapping: (backupDir) =>
                persistMarker({
                  phase: "swapping",
                  backupDir,
                  backedUpComplete: false,
                  installedTargets: [],
                  trashPaths: [],
                }).pipe(
                  Effect.tap(() =>
                    Effect.sync(() => {
                      enteredSwapping = true;
                      recordedBackup = backupDir;
                    }),
                  ),
                ),
              onUpdateSwappingSync: (backupDir, progress) => {
                recordedBackup = backupDir;
                writeMarkerAtomicSync(
                  files.request,
                  encodeImportRequestMarkerSync({
                    stagingDir,
                    requestedAt,
                    requestId,
                    sourceDbPath: verified.sourceDbPath,
                    overwrite,
                    preserveTargetOwnerSessions: false,
                    attempts: 1,
                    backupDir,
                    backedUpComplete: progress.backedUpComplete,
                    installedTargets: progress.installedTargets,
                    trashPaths: progress.trashPaths,
                    phase: "swapping",
                  }),
                );
              },
              onEnterRollingBackSync: writeOfflineRollingBackSync,
              onUpdateRollingBackSync: writeOfflineRollingBackSync,
              onRollbackRestored: () => {
                rollbackRestored = true;
              },
              onApplied: () =>
                persistMarker({ phase: "applied", backupDir: recordedBackup }).pipe(
                  Effect.andThen(
                    Clock.currentTimeMillis.pipe(
                      Effect.flatMap((appliedAt) =>
                        encodeLastAppliedImport({ requestId, appliedAt }),
                      ),
                      Effect.flatMap((payload) => writeMarkerAtomic(files.applied, payload)),
                      Effect.ignore,
                    ),
                  ),
                  Effect.andThen(
                    fs.remove(files.request, { force: true }).pipe(
                      Effect.andThen(fs.remove(files.failure, { force: true })),
                      Effect.mapError(
                        (cause) =>
                          new T3MigrationError({
                            reason: `Could not clear migration journal: ${cause instanceof Error ? cause.message : String(cause)}`,
                          }),
                      ),
                    ),
                  ),
                ),
            },
          }),
        ),
        Effect.onExit((exit) => {
          if (Exit.isSuccess(exit)) return Effect.void;
          if (!enteredSwapping || rollbackRestored) {
            return fs
              .remove(files.request, { force: true })
              .pipe(
                Effect.andThen(
                  Effect.sync(() => NodeFS.rmSync(stagingDir, { recursive: true, force: true })),
                ),
                Effect.ignore,
              );
          }
          return Effect.void;
        }),
      );

      return {
        restarting: false,
        requestId,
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
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const files = migrationFiles(path, stateDir);
  if (!(yield* fs.exists(files.request))) return;

  const resolvedPaths = yield* Effect.all([
    resolveVerifiedPath(stateDir),
    resolveVerifiedPath(baseDir),
  ]).pipe(
    Effect.catchCause((cause) =>
      Effect.logWarning("Could not resolve paths for staged T3 Code migration", { cause }).pipe(
        Effect.as(null),
      ),
    ),
  );
  if (resolvedPaths === null) return;
  const [resolvedStateDir, resolvedBaseDir] = resolvedPaths;
  const targetDbPath = path.join(resolvedStateDir, "statev2.sqlite");

  const applyLocked = Effect.gen(function* () {
    // Re-check inside the ownership lock in case an exiting process just finished the swap.
    if (!(yield* fs.exists(files.request))) return;

    const homeDir = yield* HostProcess.HomeDirectory;
    const defaultSourceDbPath = path.join(homeDir, ".t3", "userdata", "statev2.sqlite");
    const fallbackSourceDbPath = yield* resolveVerifiedPath(defaultSourceDbPath).pipe(
      Effect.orElseSucceed(() => defaultSourceDbPath),
    );

    const decodedMarker = yield* fs
      .readFileString(files.request)
      .pipe(Effect.flatMap(decodeImportRequestMarker), Effect.option);
    if (Option.isNone(decodedMarker)) {
      const targetLeafCheck = yield* Effect.try({
        try: () => assertSafeTargetDbLeaf(targetDbPath, fallbackSourceDbPath),
        catch: (cause) =>
          isMigrationError(cause)
            ? cause
            : new T3MigrationError({
                reason: `Could not validate target database ${targetDbPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
              }),
      }).pipe(Effect.result);
      if (targetLeafCheck._tag === "Failure") {
        const reason = `${targetLeafCheck.failure.reason} Leaving journal intact at ${files.request} and refusing to open ${targetDbPath}.`;
        yield* fs.writeFileString(files.failure, reason).pipe(Effect.ignore);
        return yield* new T3MigrationError({ reason });
      }
      const backupCandidate = findLatestBackupDir(resolvedStateDir);
      if (statRegularFileIdentity(targetDbPath) === null && backupCandidate !== null) {
        const reason = `Corrupt T3 Code migration journal at ${files.request} while ${targetDbPath} is missing. Restore your backup from ${backupCandidate} before starting YHcode.`;
        yield* fs.writeFileString(files.failure, reason).pipe(Effect.ignore);
        return yield* new T3MigrationError({ reason });
      }
      yield* fs.remove(files.request, { force: true }).pipe(Effect.ignore);
      yield* fs
        .writeFileString(
          files.failure,
          "Cleared corrupt T3 Code migration request marker before startup.",
        )
        .pipe(Effect.ignore);
      yield* Effect.logWarning("Cleared corrupt T3 Code migration marker.", {
        markerPath: files.request,
      });
      return;
    }

    const marker = decodedMarker.value;
    const phase = marker.phase ?? "pending";
    const overwrite = marker.overwrite ?? false;
    const preserveTargetOwnerSessions = marker.preserveTargetOwnerSessions ?? true;
    const effectiveSourceDbPath = marker.sourceDbPath ?? fallbackSourceDbPath;
    const inCriticalPhase = phase === "swapping" || phase === "rolling-back";

    // Refuse startup loudly if target database leaf files are symlinks, hard links, or alias source DB.
    const preCheckLeaf = yield* Effect.try({
      try: () => assertSafeTargetDbLeaf(targetDbPath, effectiveSourceDbPath),
      catch: (cause) =>
        isMigrationError(cause)
          ? cause
          : new T3MigrationError({
              reason: `Could not validate target database ${targetDbPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
            }),
    }).pipe(Effect.result);
    if (preCheckLeaf._tag === "Failure") {
      const reason = `${preCheckLeaf.failure.reason} Leaving journal intact at ${files.request} and refusing to open ${targetDbPath}.`;
      yield* fs.writeFileString(files.failure, reason).pipe(Effect.ignore);
      yield* Effect.logError("Refusing to open unsafe target database during T3 Code migration", {
        reason,
        markerPath: files.request,
        targetDbPath,
      });
      return yield* new T3MigrationError({ reason });
    }

    // Never trust arbitrary stagingDir paths from the marker file: must be a direct non-symlink child of stateDir.
    const expectedStaging = validateDirectChildDir(
      path,
      resolvedStateDir,
      marker.stagingDir,
      STAGING_DIR_PREFIX,
      { mustExist: phase === "pending" || phase === "swapping" },
    );
    if (expectedStaging === null) {
      if (
        inCriticalPhase &&
        (phase === "rolling-back" || statRegularFileIdentity(targetDbPath) === null)
      ) {
        const backupHint = marker.backupDir ?? findLatestBackupDir(resolvedStateDir);
        const reason = `T3 Code migration journal at ${files.request} is in ${phase} state with a missing/invalid staging directory.${backupHint ? ` Backup preserved at ${backupHint}.` : ""}`;
        yield* fs.writeFileString(files.failure, reason).pipe(Effect.ignore);
        return yield* new T3MigrationError({ reason });
      }
      yield* fs.remove(files.request, { force: true }).pipe(Effect.ignore);
      yield* fs
        .writeFileString(
          files.failure,
          "Refused staged T3 Code migration with an invalid staging directory.",
        )
        .pipe(Effect.ignore);
      return;
    }

    // Previous run finished installing every file before dying during cleanup; finish cleanup cleanly.
    if (phase === "applied") {
      if (statRegularFileIdentity(targetDbPath) === null) {
        const backupHint = marker.backupDir ?? findLatestBackupDir(resolvedStateDir);
        const reason = `T3 Code migration marker at ${files.request} reports applied, but ${targetDbPath} is missing.${backupHint ? ` Backup preserved at ${backupHint}.` : ""}`;
        yield* fs.writeFileString(files.failure, reason).pipe(Effect.ignore);
        return yield* new T3MigrationError({ reason });
      }
      if (marker.requestId !== undefined) {
        const appliedAt = yield* Clock.currentTimeMillis;
        yield* encodeLastAppliedImport({
          requestId: marker.requestId,
          appliedAt,
        }).pipe(
          Effect.flatMap((payload) => writeMarkerAtomic(files.applied, payload)),
          Effect.ignore,
        );
      }
      yield* fs.remove(files.request, { force: true }).pipe(Effect.ignore);
      yield* fs.remove(files.failure, { force: true }).pipe(Effect.ignore);
      if (marker.trashPaths !== undefined && marker.trashPaths.length > 0) {
        const validatedAppliedBackup =
          marker.backupDir === undefined
            ? null
            : validateDirectChildDir(path, resolvedStateDir, marker.backupDir, BACKUP_DIR_PREFIX, {
                mustExist: false,
              });
        const appliedTrashParents = buildAllowedTrashParents({
          stateDir: resolvedStateDir,
          baseDir: resolvedBaseDir,
          stagingDir: expectedStaging,
          backupDir: validatedAppliedBackup ?? undefined,
        });
        yield* Effect.sync(() =>
          cleanupRecordedTrashPaths(marker.trashPaths!, appliedTrashParents),
        );
      }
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
        if (
          inCriticalPhase &&
          (phase === "rolling-back" || statRegularFileIdentity(targetDbPath) === null)
        ) {
          const fallbackBackup = findLatestBackupDir(resolvedStateDir);
          const reason = `T3 Code migration journal at ${files.request} has an invalid backup path during ${phase}.${fallbackBackup ? ` Backup preserved at ${fallbackBackup}.` : ""}`;
          yield* fs.writeFileString(files.failure, reason).pipe(Effect.ignore);
          return yield* new T3MigrationError({ reason });
        }
        yield* fs.remove(files.request, { force: true }).pipe(Effect.ignore);
        yield* fs
          .writeFileString(
            files.failure,
            "Refused staged T3 Code migration with an invalid backup directory.",
          )
          .pipe(Effect.ignore);
        return;
      }
      expectedBackup = validatedBackup;
    }

    const attempts = (marker.attempts ?? 0) + 1;
    if (attempts > MAX_IMPORT_APPLY_ATTEMPTS) {
      if (inCriticalPhase) {
        // Never abandon an incomplete swap/rollback or allow SQLite to boot onto an empty/partial database.
        const backupHint = expectedBackup ?? findLatestBackupDir(resolvedStateDir);
        const reason = `T3 Code migration exceeded maximum recovery attempts during ${phase === "rolling-back" ? "rollback" : "file swap"}. Leaving journal intact at ${files.request} to protect your data.${backupHint ? ` Original backup is preserved at ${backupHint}.` : ""} After restoring your data, remove ${files.request} to allow YHcode to start.`;
        yield* fs.writeFileString(files.failure, reason).pipe(Effect.ignore);
        yield* Effect.logError(reason, {
          markerPath: files.request,
          stagingDir: expectedStaging,
          backupDir: backupHint,
        });
        return yield* new T3MigrationError({ reason });
      }
      yield* fs.remove(files.request, { force: true }).pipe(Effect.ignore);
      yield* Effect.sync(() => NodeFS.rmSync(expectedStaging, { recursive: true, force: true }));
      yield* fs
        .writeFileString(
          files.failure,
          "T3 Code migration exceeded maximum apply attempts after an interrupted restart.",
        )
        .pipe(Effect.ignore);
      return;
    }

    const persistMarker = (next: {
      readonly phase: "pending" | "swapping" | "rolling-back" | "applied";
      readonly backupDir?: string | undefined;
      readonly hadTargetDb?: boolean | undefined;
      readonly backedUpComplete?: boolean | undefined;
      readonly installedTargets?: ReadonlyArray<string> | undefined;
      readonly installedWithoutBackup?: ReadonlyArray<string> | undefined;
      readonly restoredTargets?: ReadonlyArray<string> | undefined;
      readonly trashPaths?: ReadonlyArray<string> | undefined;
    }) =>
      encodeImportRequestMarker({
        stagingDir: expectedStaging,
        requestedAt: marker.requestedAt,
        ...(marker.requestId === undefined ? {} : { requestId: marker.requestId }),
        ...(marker.sourceDbPath === undefined ? {} : { sourceDbPath: marker.sourceDbPath }),
        overwrite,
        preserveTargetOwnerSessions,
        attempts,
        phase: next.phase,
        ...(next.backupDir === undefined ? {} : { backupDir: next.backupDir }),
        ...(next.hadTargetDb === undefined ? {} : { hadTargetDb: next.hadTargetDb }),
        ...(next.backedUpComplete === undefined ? {} : { backedUpComplete: next.backedUpComplete }),
        ...(next.installedTargets === undefined ? {} : { installedTargets: next.installedTargets }),
        ...(next.installedWithoutBackup === undefined
          ? {}
          : { installedWithoutBackup: next.installedWithoutBackup }),
        ...(next.restoredTargets === undefined ? {} : { restoredTargets: next.restoredTargets }),
        ...(next.trashPaths === undefined ? {} : { trashPaths: next.trashPaths }),
      }).pipe(
        Effect.flatMap((payload) => writeMarkerAtomic(files.request, payload)),
        Effect.mapError(
          (cause) =>
            new T3MigrationError({
              reason: `Could not update migration marker: ${cause instanceof Error ? cause.message : String(cause)}`,
            }),
        ),
      );

    yield* persistMarker({
      phase,
      backupDir: expectedBackup,
      hadTargetDb: marker.hadTargetDb,
      backedUpComplete: marker.backedUpComplete,
      installedTargets: marker.installedTargets,
      installedWithoutBackup: marker.installedWithoutBackup,
      restoredTargets: marker.restoredTargets,
      trashPaths: inCriticalPhase ? marker.trashPaths : undefined,
    });

    yield* Effect.logInfo("Applying staged T3 Code migration while database is closed.", {
      attempts,
      phase,
    });
    let enteredSwapping = inCriticalPhase;
    let rollbackRestored = false;
    const writeRequestedRollingBackSync = (
      backupDir: string,
      context: {
        readonly hadTargetDb: boolean;
        readonly installedWithoutBackup: ReadonlyArray<string>;
        readonly restoredTargets: ReadonlyArray<string>;
        readonly trashPaths: ReadonlyArray<string>;
      },
    ) => {
      enteredSwapping = true;
      expectedBackup = backupDir;
      writeMarkerAtomicSync(
        files.request,
        encodeImportRequestMarkerSync({
          stagingDir: expectedStaging,
          requestedAt: marker.requestedAt,
          ...(marker.requestId === undefined ? {} : { requestId: marker.requestId }),
          ...(marker.sourceDbPath === undefined ? {} : { sourceDbPath: marker.sourceDbPath }),
          overwrite,
          preserveTargetOwnerSessions,
          attempts,
          backupDir,
          hadTargetDb: context.hadTargetDb,
          installedWithoutBackup: context.installedWithoutBackup,
          restoredTargets: context.restoredTargets,
          trashPaths: context.trashPaths,
          phase: "rolling-back",
        }),
      );
    };
    const applyOutcome = yield* applyStagedImport({
      stagingDir: expectedStaging,
      targetStateDir: resolvedStateDir,
      targetBaseDir: resolvedBaseDir,
      preserveTargetOwnerSessions,
      overwrite,
      sourceDbPath: effectiveSourceDbPath,
      resume: {
        phase,
        backupDir: expectedBackup,
        hadTargetDb: marker.hadTargetDb,
        backedUpComplete: marker.backedUpComplete,
        installedTargets: marker.installedTargets,
        installedWithoutBackup: marker.installedWithoutBackup,
        restoredTargets: marker.restoredTargets,
        trashPaths: inCriticalPhase ? marker.trashPaths : undefined,
        onEnterSwapping: (backupDir) =>
          persistMarker({
            phase: "swapping",
            backupDir,
            backedUpComplete: false,
            installedTargets: [],
            trashPaths: [],
          }).pipe(
            Effect.tap(() =>
              Effect.sync(() => {
                enteredSwapping = true;
                expectedBackup = backupDir;
              }),
            ),
          ),
        onUpdateSwappingSync: (backupDir, progress) => {
          enteredSwapping = true;
          expectedBackup = backupDir;
          writeMarkerAtomicSync(
            files.request,
            encodeImportRequestMarkerSync({
              stagingDir: expectedStaging,
              requestedAt: marker.requestedAt,
              ...(marker.requestId === undefined ? {} : { requestId: marker.requestId }),
              ...(marker.sourceDbPath === undefined ? {} : { sourceDbPath: marker.sourceDbPath }),
              overwrite,
              preserveTargetOwnerSessions,
              attempts,
              backupDir,
              backedUpComplete: progress.backedUpComplete,
              installedTargets: progress.installedTargets,
              trashPaths: progress.trashPaths,
              phase: "swapping",
            }),
          );
        },
        onEnterRollingBackSync: writeRequestedRollingBackSync,
        onUpdateRollingBackSync: writeRequestedRollingBackSync,
        onRollbackRestored: () => {
          rollbackRestored = true;
        },
        onApplied: () =>
          persistMarker({ phase: "applied", backupDir: expectedBackup }).pipe(
            Effect.andThen(
              marker.requestId === undefined
                ? Effect.void
                : Clock.currentTimeMillis.pipe(
                    Effect.flatMap((appliedAt) =>
                      encodeLastAppliedImport({ requestId: marker.requestId!, appliedAt }),
                    ),
                    Effect.flatMap((payload) => writeMarkerAtomic(files.applied, payload)),
                    Effect.ignore,
                  ),
            ),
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
    }).pipe(Effect.result);

    if (applyOutcome._tag === "Success") {
      yield* Effect.logInfo("Applied T3 Code migration.");
      return;
    }

    const error = applyOutcome.failure;
    const postCheckLeaf = yield* Effect.try({
      try: () => assertSafeTargetDbLeaf(targetDbPath, effectiveSourceDbPath),
      catch: (cause) =>
        isMigrationError(cause)
          ? cause
          : new T3MigrationError({
              reason: `Could not validate target database ${targetDbPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
            }),
    }).pipe(Effect.result);
    if (
      postCheckLeaf._tag === "Failure" ||
      error.message.includes("Refusing migration: target database file")
    ) {
      const baseReason =
        postCheckLeaf._tag === "Failure" ? postCheckLeaf.failure.reason : error.message;
      const reason = `${baseReason} Leaving journal intact at ${files.request} and refusing to open ${targetDbPath}.`;
      yield* fs.writeFileString(files.failure, reason).pipe(Effect.ignore);
      return yield* new T3MigrationError({ reason });
    }

    if (!enteredSwapping || rollbackRestored) {
      yield* fs.remove(files.request, { force: true }).pipe(Effect.ignore);
      yield* Effect.sync(() => NodeFS.rmSync(expectedStaging, { recursive: true, force: true }));
      yield* fs.writeFileString(files.failure, error.message).pipe(Effect.ignore);
      yield* Effect.logWarning("Staged T3 Code migration failed", { error });
      return;
    }

    // Swap or rollback did not finish cleanly: keep journal, staging, and backup intact
    // and fail startup loudly so SQLite never opens an empty or partial database.
    const backupHint = expectedBackup ?? findLatestBackupDir(resolvedStateDir);
    const withBackup =
      backupHint !== null && !error.message.includes(backupHint)
        ? `${error.message} Original backup is preserved at ${backupHint}.`
        : error.message;
    const reason = withBackup.includes(files.request)
      ? withBackup
      : `${withBackup} Journal preserved at ${files.request}.`;
    yield* fs.writeFileString(files.failure, reason).pipe(Effect.ignore);
    yield* Effect.logError("Staged T3 Code migration swap did not finish cleanly", {
      reason,
      markerPath: files.request,
      stagingDir: expectedStaging,
      backupDir: backupHint,
    });
    return yield* new T3MigrationError({ reason });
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
      Effect.catchIf(
        (cause) => !isMigrationError(cause),
        (cause) => Effect.logWarning("Staged T3 Code migration failed", { cause }),
      ),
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
              Effect.logWarning("Timed out waiting for server ownership lock during T3 migration"),
            ),
            Effect.ignore,
          ),
    }),
    Effect.catchIf(
      (cause) => !isMigrationError(cause),
      (cause) => Effect.logWarning("Staged T3 Code migration failed", { cause }),
    ),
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
  let cachedStatusInspection: {
    readonly dbPath: string;
    readonly dbIdentity: RegularFileIdentity;
    readonly walIdentity: RegularFileIdentity | null;
    readonly inspection: SourceInspection;
  } | null = null;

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
        const lastApplied = Option.getOrUndefined(
          yield* fs
            .readFileString(files.applied)
            .pipe(Effect.flatMap(decodeLastAppliedImport), Effect.option),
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
          ...(lastApplied === undefined ? {} : { lastAppliedRequestId: lastApplied.requestId }),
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
        const dbIdentity = yield* Effect.sync(() => statRegularFileIdentity(canonicalDbPath));
        const walIdentity = yield* Effect.sync(() =>
          statRegularFileIdentity(`${canonicalDbPath}-wal`),
        );
        if (
          pathsOverlap(path, canonicalSource, canonicalTargetState, platform) ||
          pathsOverlap(path, canonicalSource, canonicalTargetBase, platform) ||
          pathsOverlap(path, canonicalSourceBase, canonicalTargetState, platform) ||
          pathsOverlap(path, canonicalSourceBase, canonicalTargetBase, platform) ||
          dbIdentity === null
        ) {
          return {
            ...base,
            available: false,
            projectCount: 0,
            threadCount: 0,
            databaseBytes: 0,
          } satisfies T3ImportStatus;
        }

        const sourceHeld = ServerOwnership.isServerOwnershipHeld(
          path.join(canonicalSource, "server-runtime.json"),
        );
        let inspectionValue: SourceInspection;
        if (
          !sourceHeld &&
          cachedStatusInspection !== null &&
          cachedStatusInspection.dbPath === canonicalDbPath &&
          sameFileIdentity(cachedStatusInspection.dbIdentity, dbIdentity) &&
          sameFileIdentity(cachedStatusInspection.walIdentity, walIdentity)
        ) {
          inspectionValue = cachedStatusInspection.inspection;
        } else {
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
          inspectionValue = inspection.value;
          if (!sourceHeld) {
            cachedStatusInspection = {
              dbPath: canonicalDbPath,
              dbIdentity,
              walIdentity,
              inspection: inspectionValue,
            };
          }
        }

        const incompatibleReason = validateSourceCompatibility(inspectionValue);
        if (incompatibleReason !== undefined) {
          return {
            ...base,
            available: false,
            projectCount: inspectionValue.projectCount,
            threadCount: inspectionValue.threadCount,
            databaseBytes: dbIdentity.size,
            incompatibleReason,
          } satisfies T3ImportStatus;
        }

        return {
          ...base,
          available: true,
          projectCount: inspectionValue.projectCount,
          threadCount: inspectionValue.threadCount,
          databaseBytes: dbIdentity.size,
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

          const targetDbPath = path.join(verified.targetStateDir, "statev2.sqlite");
          yield* Effect.try({
            try: () => assertSafeTargetDbLeaf(targetDbPath, verified.sourceDbPath),
            catch: (cause) =>
              isMigrationError(cause)
                ? cause
                : new T3MigrationError({
                    reason: `Could not validate target database ${targetDbPath}: ${cause instanceof Error ? cause.message : String(cause)}`,
                  }),
          }).pipe(
            Effect.tapError(() =>
              Effect.sync(() => NodeFS.rmSync(stagingDir, { recursive: true, force: true })),
            ),
          );

          yield* fs.remove(files.failure, { force: true });
          const requestedAt = yield* Clock.currentTimeMillis;
          const requestId = NodeCrypto.randomUUID();
          const payload = yield* encodeImportRequestMarker({
            stagingDir,
            requestedAt,
            requestId,
            sourceDbPath: verified.sourceDbPath,
            overwrite: input.overwrite === true,
            preserveTargetOwnerSessions: true,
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
            requestId,
            projectCount: staged.projectCount,
            threadCount: staged.threadCount,
          });
          return {
            restarting: true,
            requestId,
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
