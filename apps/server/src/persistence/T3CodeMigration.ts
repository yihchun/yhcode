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
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schedule from "effect/Schedule";
import * as Schema from "effect/Schema";
import * as SqlClient from "effect/sql/SqlClient";
import { isSqlError } from "effect/sql/SqlError";

import { resolveHostCliCommand } from "../cli/invocation.ts";
import * as ServerConfig from "../config.ts";
import { expandHomePath } from "../os-jank.ts";
import * as DatabaseStorage from "./DatabaseStorage.ts";

const COMPANION_FILES = ["settings.json", "keybindings.json"] as const;
const COMPANION_STATE_DIRS = ["attachments", "themes"] as const;
const COMPANION_BASE_DIRS = ["workflows"] as const;

const SESSION_AND_LINK_TABLES = [
  "auth_sessions",
  "auth_pairing_links",
  "peer_environment_links",
  "auth_connect_devices",
  "scheduled_task_webhook_relay_deliveries",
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
] as const;

const ImportRequestMarker = Schema.Struct({
  stagingDir: Schema.String,
  requestedAt: Schema.Number,
});
const decodeImportRequestMarker = Schema.decodeUnknownEffect(
  Schema.fromJsonString(ImportRequestMarker),
);
const encodeImportRequestMarker = Schema.encodeEffect(Schema.fromJsonString(ImportRequestMarker));

const isMigrationError = Schema.is(T3MigrationError);

const migrationFiles = (path: Path.Path, stateDir: string) => ({
  request: path.join(stateDir, "t3-import-requested.json"),
  failure: path.join(stateDir, "t3-import-failed"),
  staging: path.join(stateDir, ".t3-import-staging"),
});

// VACUUM INTO snapshots a live WAL-mode database consistently off the event loop without touching source files.
const snapshotWorkerSource = `
const { workerData } = require("node:worker_threads");
const { DatabaseSync } = require("node:sqlite");
const database = new DatabaseSync(workerData.sourcePath, { readOnly: true });
try {
  database.exec("PRAGMA busy_timeout = 5000;");
  database.prepare("VACUUM INTO ?").run(workerData.destinationPath);
} finally {
  database.close();
}
`;

const snapshotSqliteDatabase = Effect.fn("T3CodeMigration.snapshotSqliteDatabase")(function* (
  sourcePath: string,
  destinationPath: string,
) {
  yield* Effect.callback<void, T3MigrationError>((resume) => {
    const fail = (cause: unknown) =>
      resume(
        Effect.fail(
          new T3MigrationError({
            reason: `Could not snapshot SQLite database at ${sourcePath}: ${cause instanceof Error ? cause.message : String(cause)}`,
          }),
        ),
      );
    const worker = new NodeWorkerThreads.Worker(snapshotWorkerSource, {
      eval: true,
      workerData: { sourcePath, destinationPath },
    });
    worker.once("error", fail);
    worker.once("exit", (code) =>
      code === 0 ? resume(Effect.void) : fail(new Error(`Snapshot worker exited with ${code}`)),
    );
    return Effect.promise(() => worker.terminate());
  });
});

/** Resolves symlinks on the deepest existing ancestor so comparisons stay accurate for not-yet-created paths. */
const resolveCanonicalPath = Effect.fn("T3CodeMigration.resolveCanonicalPath")(function* (
  targetPath: string,
) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  let current = path.resolve(targetPath);
  const trailing: Array<string> = [];
  while (true) {
    const real = yield* fs.realPath(current).pipe(Effect.option);
    if (Option.isSome(real)) {
      return trailing.length === 0 ? real.value : path.join(real.value, ...trailing.reverse());
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return path.resolve(targetPath);
    }
    trailing.push(path.basename(current));
    current = parent;
  }
});

const isSameOrWithinPath = (path: Path.Path, candidate: string, ancestor: string): boolean => {
  const relative = path.relative(ancestor, candidate);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
};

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

const sanitizeImportedDatabase = Effect.fn("T3CodeMigration.sanitizeImportedDatabase")(function* (
  stagedDbPath: string,
) {
  return yield* Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const tables = yield* existingTableSet;
    yield* sql.withTransaction(
      Effect.gen(function* () {
        for (const table of SESSION_AND_LINK_TABLES) {
          if (tables.has(table)) {
            yield* sql`DELETE FROM ${sql(table)}`;
          }
        }
      }),
    );
    const counts = yield* readDatabaseCounts;
    yield* sql`PRAGMA auto_vacuum = INCREMENTAL`;
    yield* sql`VACUUM`;
    yield* sql`PRAGMA wal_checkpoint(TRUNCATE)`;
    return counts;
  }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: stagedDbPath })));
});

const sanitizeExportedDatabase = Effect.fn("T3CodeMigration.sanitizeExportedDatabase")(function* (
  exportedDbPath: string,
) {
  return yield* Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const tables = yield* existingTableSet;
    const counts = yield* readDatabaseCounts;
    const migrationHead = yield* readMigrationHead;
    yield* sql.withTransaction(
      Effect.gen(function* () {
        for (const table of SESSION_AND_LINK_TABLES) {
          if (tables.has(table)) {
            yield* sql`DELETE FROM ${sql(table)}`;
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
    yield* sql`PRAGMA wal_checkpoint(TRUNCATE)`;
    return { ...counts, migrationHead };
  }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: exportedDbPath })));
});

const lockDatabaseExclusively = Effect.fn("T3CodeMigration.lockDatabaseExclusively")(function* (
  databasePath: string,
) {
  const fs = yield* FileSystem.FileSystem;
  if (!(yield* fs.exists(databasePath))) return;
  yield* Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    yield* sql`PRAGMA busy_timeout = 0`;
    yield* sql`PRAGMA main.locking_mode = EXCLUSIVE`;
    yield* sql`BEGIN EXCLUSIVE`;
    yield* sql`COMMIT`;
  }).pipe(
    Effect.provide(NodeSqliteClient.layer({ filename: databasePath })),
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

const sanitizeSettingsOnImport = (raw: string): string => {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      const copy = { ...(parsed as Record<string, unknown>) };
      delete copy.guestSharingEnabled;
      return `${JSON.stringify(copy, null, 2)}\n`;
    }
  } catch {
    // Keep unreadable settings verbatim rather than failing the whole import.
  }
  return raw;
};

const copyCompanionFiles = Effect.fn("T3CodeMigration.copyCompanionFiles")(function* (input: {
  readonly sourceStateDir: string;
  readonly sourceBaseDir: string | null;
  readonly destStateDir: string;
  readonly destBaseDir: string;
  readonly mode: "import" | "export";
}) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const copied: Array<string> = ["statev2.sqlite"];

  for (const file of COMPANION_FILES) {
    const src = path.join(input.sourceStateDir, file);
    if (!(yield* fs.exists(src))) continue;
    const dst = path.join(input.destStateDir, file);
    if (input.mode === "import" && file === "settings.json") {
      const content = yield* fs.readFileString(src);
      yield* fs.writeFileString(dst, sanitizeSettingsOnImport(content));
    } else {
      yield* fs.copyFile(src, dst);
    }
    copied.push(file);
  }

  for (const dir of COMPANION_STATE_DIRS) {
    const src = path.join(input.sourceStateDir, dir);
    const info = yield* fs.stat(src).pipe(Effect.option);
    if (Option.isNone(info) || info.value.type !== "Directory") continue;
    yield* fs.copy(src, path.join(input.destStateDir, dir), { overwrite: true });
    copied.push(`${dir}/`);
  }

  if (input.sourceBaseDir !== null) {
    for (const dir of COMPANION_BASE_DIRS) {
      const src = path.join(input.sourceBaseDir, dir);
      const info = yield* fs.stat(src).pipe(Effect.option);
      if (Option.isNone(info) || info.value.type !== "Directory") continue;
      yield* fs.copy(src, path.join(input.destBaseDir, dir), { overwrite: true });
      copied.push(`${dir}/`);
    }
  }

  return copied;
});

/** Resolves a user-supplied T3 Code home or userdata path into `{ stateDir, baseDir }`. */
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

const stageImportFromT3 = Effect.fn("T3CodeMigration.stageImportFromT3")(function* (input: {
  readonly sourceStateDir: string;
  readonly sourceBaseDir: string | null;
  readonly targetStateDir: string;
  readonly targetBaseDir: string;
  readonly stagingDir: string;
}) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const [canonicalSource, canonicalTargetState, canonicalTargetBase] = yield* Effect.all([
    resolveCanonicalPath(input.sourceStateDir),
    resolveCanonicalPath(input.targetStateDir),
    resolveCanonicalPath(input.targetBaseDir),
  ]);
  if (
    canonicalSource === canonicalTargetState ||
    isSameOrWithinPath(path, canonicalSource, canonicalTargetBase)
  ) {
    return yield* new T3MigrationError({
      reason: "The T3 Code source directory points to this YHcode installation.",
    });
  }

  const sourceDbPath = path.join(input.sourceStateDir, "statev2.sqlite");
  if (!(yield* fs.exists(sourceDbPath))) {
    return yield* new T3MigrationError({
      reason: `No T3 Code database was found at ${sourceDbPath}.`,
    });
  }

  const stagedUserdata = path.join(input.stagingDir, "userdata");
  const stagedDbPath = path.join(stagedUserdata, "statev2.sqlite");
  yield* fs.remove(input.stagingDir, { recursive: true, force: true });
  yield* fs.makeDirectory(stagedUserdata, { recursive: true });
  yield* snapshotSqliteDatabase(sourceDbPath, stagedDbPath);
  const counts = yield* sanitizeImportedDatabase(stagedDbPath);
  const copiedItems = yield* copyCompanionFiles({
    sourceStateDir: input.sourceStateDir,
    sourceBaseDir: input.sourceBaseDir,
    destStateDir: stagedUserdata,
    destBaseDir: input.stagingDir,
    mode: "import",
  });
  return { ...counts, copiedItems };
});

const applyStagedImport = Effect.fn("T3CodeMigration.applyStagedImport")(function* (input: {
  readonly stagingDir: string;
  readonly targetStateDir: string;
  readonly targetBaseDir: string;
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

  const targetDbPath = path.join(input.targetStateDir, "statev2.sqlite");
  yield* fs.makeDirectory(input.targetStateDir, { recursive: true });
  yield* lockDatabaseExclusively(targetDbPath);

  if (yield* fs.exists(targetDbPath)) {
    const backupPath = path.join(input.targetStateDir, "statev2.sqlite.pre-t3-import");
    yield* fs.remove(backupPath, { force: true });
    yield* fs.rename(targetDbPath, backupPath);
  }
  for (const suffix of ["-wal", "-shm"]) {
    yield* fs.remove(`${targetDbPath}${suffix}`, { force: true });
  }
  yield* fs.rename(stagedDbPath, targetDbPath);

  for (const file of COMPANION_FILES) {
    const src = path.join(stagedUserdata, file);
    if (!(yield* fs.exists(src))) continue;
    const dst = path.join(input.targetStateDir, file);
    yield* fs.remove(dst, { force: true });
    yield* fs.rename(src, dst);
  }
  for (const dir of COMPANION_STATE_DIRS) {
    const src = path.join(stagedUserdata, dir);
    if (!(yield* fs.exists(src))) continue;
    const dst = path.join(input.targetStateDir, dir);
    yield* fs.remove(dst, { recursive: true, force: true });
    yield* fs.rename(src, dst);
  }
  for (const dir of COMPANION_BASE_DIRS) {
    const src = path.join(input.stagingDir, dir);
    if (!(yield* fs.exists(src))) continue;
    const dst = path.join(input.targetBaseDir, dir);
    yield* fs.remove(dst, { recursive: true, force: true });
    yield* fs.rename(src, dst);
  }

  yield* fs.remove(input.stagingDir, { recursive: true, force: true });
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
    "- All fork-only tables, indexes, and columns (pinned TLS key pins, collaborators, thread shares) were removed.",
    "- All auth sessions, pairing links, peer links, and secrets/ were cleared so no credentials transfer between installs.",
    "- environment-id was omitted so T3 Code keeps its own environment identity.",
    `- Git worktrees were NOT copied. Keep ${input.worktreesDir} on disk if exported threads reference worktrees created in YHcode.`,
    "",
    "How to restore into T3 Code:",
    "1. Quit the T3 Code desktop app and stop any running `t3` server or background service.",
    "2. Back up your existing `~/.t3/userdata` folder (e.g. `mv ~/.t3/userdata ~/.t3/userdata.backup`).",
    "3. Copy `userdata` from this export folder to `~/.t3/userdata` (and `workflows` to `~/.t3/workflows` if present).",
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
      const { sourceStateDir, sourceBaseDir } = yield* resolveT3SourcePaths(input.sourcePath);
      const targetDbPath = path.join(input.targetStateDir, "statev2.sqlite");

      if (yield* fs.exists(targetDbPath)) {
        yield* lockDatabaseExclusively(targetDbPath);
        if (input.overwrite !== true) {
          const existing = yield* readDatabaseCounts.pipe(
            Effect.provide(NodeSqliteClient.layer({ filename: targetDbPath, readonly: true })),
          );
          if (existing.projectCount > 0 || existing.threadCount > 0) {
            return yield* new T3MigrationError({
              reason: `YHcode already has ${existing.projectCount} project(s) and ${existing.threadCount} thread(s) in ${input.targetStateDir}. Re-run with --overwrite to replace them.`,
            });
          }
        }
      }

      const files = migrationFiles(path, input.targetStateDir);
      const staged = yield* stageImportFromT3({
        sourceStateDir,
        sourceBaseDir,
        targetStateDir: input.targetStateDir,
        targetBaseDir: input.targetBaseDir,
        stagingDir: files.staging,
      });
      yield* applyStagedImport({
        stagingDir: files.staging,
        targetStateDir: input.targetStateDir,
        targetBaseDir: input.targetBaseDir,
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

/** Exports a sanitized, upstream-compatible snapshot of YHcode data to a fresh directory outside `~/.t3`. */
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

      const [canonicalDest, canonicalT3Home, canonicalSourceState, canonicalSourceBase] =
        yield* Effect.all([
          resolveCanonicalPath(rawDest),
          resolveCanonicalPath(path.join(homeDir, ".t3")),
          resolveCanonicalPath(input.sourceStateDir),
          resolveCanonicalPath(input.sourceBaseDir),
        ]);

      if (isSameOrWithinPath(path, canonicalDest, canonicalT3Home)) {
        return yield* new T3MigrationError({
          reason:
            "Exporting directly into ~/.t3 is not allowed so an existing T3 Code install cannot be overwritten. Choose another folder.",
        });
      }
      if (
        canonicalDest === canonicalSourceBase ||
        isSameOrWithinPath(path, canonicalDest, canonicalSourceState)
      ) {
        return yield* new T3MigrationError({
          reason: "Choose an export folder outside YHcode's userdata directory.",
        });
      }

      if (yield* fs.exists(rawDest)) {
        const info = yield* fs.stat(rawDest);
        if (info.type !== "Directory") {
          return yield* new T3MigrationError({
            reason: `Export destination ${rawDest} exists and is not a directory.`,
          });
        }
        const entries = yield* fs.readDirectory(rawDest);
        if (entries.length > 0) {
          return yield* new T3MigrationError({
            reason: `Export destination ${rawDest} is not empty. Choose a new or empty folder.`,
          });
        }
      }

      const exportUserdataDir = path.join(rawDest, "userdata");
      const exportDbPath = path.join(exportUserdataDir, "statev2.sqlite");
      yield* fs.makeDirectory(exportUserdataDir, { recursive: true });
      yield* snapshotSqliteDatabase(input.sourceDbPath, exportDbPath);
      const sanitized = yield* sanitizeExportedDatabase(exportDbPath);
      const copiedItems = yield* copyCompanionFiles({
        sourceStateDir: input.sourceStateDir,
        sourceBaseDir:
          path.resolve(input.sourceStateDir) === path.resolve(input.sourceBaseDir, "userdata")
            ? input.sourceBaseDir
            : null,
        destStateDir: exportUserdataDir,
        destBaseDir: rawDest,
        mode: "export",
      });

      const readme = renderRestoreInstructions({
        exportDir: rawDest,
        projectCount: sanitized.projectCount,
        threadCount: sanitized.threadCount,
        migrationHead: sanitized.migrationHead,
        worktreesDir: input.worktreesDir,
        copiedItems,
      });
      yield* fs.writeFileString(path.join(rawDest, "RESTORE_TO_T3CODE.txt"), readme);

      return {
        exportDir: rawDest,
        projectCount: sanitized.projectCount,
        threadCount: sanitized.threadCount,
        ...(sanitized.migrationHead === undefined
          ? {}
          : { migrationHead: sanitized.migrationHead }),
        copiedItems,
      } satisfies T3ExportResult;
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

/** Runs a staged T3 Code import requested via RPC once the server has closed its database. */
export const runRequestedImport = Effect.fn("T3CodeMigration.runRequestedImport")(function* (
  stateDir: string,
  baseDir: string,
) {
  yield* Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    const files = migrationFiles(path, stateDir);
    if (!(yield* fs.exists(files.request))) return;
    const rawMarker = yield* fs.readFileString(files.request);
    // One attempt per request, so a crash midway cannot loop on later exits.
    yield* fs.remove(files.request, { force: true });
    const marker = yield* decodeImportRequestMarker(rawMarker);
    yield* Effect.logInfo("Applying staged T3 Code migration before restart.");
    yield* applyStagedImport({
      stagingDir: marker.stagingDir,
      targetStateDir: stateDir,
      targetBaseDir: baseDir,
    }).pipe(
      Effect.retry({
        times: 10,
        while: (error) =>
          isMigrationError(error) && error.reason.includes("Stop the YHcode server"),
        schedule: Schedule.spaced("1 second"),
      }),
      Effect.matchEffect({
        onSuccess: () =>
          fs
            .remove(files.failure, { force: true })
            .pipe(Effect.andThen(Effect.logInfo("Applied T3 Code migration."))),
        onFailure: (error) =>
          fs
            .writeFileString(files.failure, error.message)
            .pipe(Effect.andThen(Effect.logWarning("Staged T3 Code migration failed", { error }))),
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
  const restart = yield* DatabaseStorage.ServerRestart;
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
        const sourceDbPath = path.join(sourceStateDir, "statev2.sqlite");
        const lastFailure = Option.getOrUndefined(
          yield* fs.readFileString(files.failure).pipe(Effect.option),
        );
        const base = {
          sourceStateDir,
          canRestart: restart !== null && targetsUserdata,
          importCommand,
          ...(lastFailure === undefined ? {} : { lastFailure }),
        };

        const [canonicalSource, canonicalTargetState, canonicalTargetBase] = yield* Effect.all([
          resolveCanonicalPath(sourceStateDir),
          resolveCanonicalPath(config.stateDir),
          resolveCanonicalPath(config.baseDir),
        ]);
        if (
          canonicalSource === canonicalTargetState ||
          isSameOrWithinPath(path, canonicalSource, canonicalTargetBase) ||
          !(yield* fs.exists(sourceDbPath))
        ) {
          return {
            ...base,
            available: false,
            projectCount: 0,
            threadCount: 0,
            databaseBytes: 0,
          } satisfies T3ImportStatus;
        }

        const stat = yield* fs.stat(sourceDbPath).pipe(Effect.option);
        const counts = yield* readDatabaseCounts.pipe(
          Effect.provide(NodeSqliteClient.layer({ filename: sourceDbPath, readonly: true })),
          Effect.option,
        );
        if (Option.isNone(stat) || Option.isNone(counts)) {
          return {
            ...base,
            available: false,
            projectCount: 0,
            threadCount: 0,
            databaseBytes: 0,
          } satisfies T3ImportStatus;
        }

        return {
          ...base,
          available: true,
          projectCount: counts.value.projectCount,
          threadCount: counts.value.threadCount,
          databaseBytes: Number(stat.value.size),
        } satisfies T3ImportStatus;
      }).pipe(
        Effect.mapError((cause) =>
          isMigrationError(cause)
            ? cause
            : new T3MigrationError({
                reason: `Could not inspect T3 Code installation: ${cause instanceof Error ? cause.message : String(cause)}`,
              }),
        ),
      ),
    );
  });

  const requestImportFromT3 = Effect.fn("T3CodeMigration.requestImportFromT3")(function* (
    input: T3ImportInput,
  ) {
    return yield* provideFsAndPath(
      Effect.gen(function* () {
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
                "This YHcode installation already has projects or threads. Confirm replacing them to migrate from T3 Code.",
            });
          }
        }

        const sourceBaseDir = path.join(homeDir, ".t3");
        const sourceStateDir = path.join(sourceBaseDir, "userdata");
        const staged = yield* stageImportFromT3({
          sourceStateDir,
          sourceBaseDir,
          targetStateDir: config.stateDir,
          targetBaseDir: config.baseDir,
          stagingDir: files.staging,
        });

        yield* fs.remove(files.failure, { force: true });
        const requestedAt = yield* Clock.currentTimeMillis;
        const payload = yield* encodeImportRequestMarker({
          stagingDir: files.staging,
          requestedAt,
        });
        yield* Effect.uninterruptible(
          fs.writeFileString(files.request, payload).pipe(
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
    );
  });

  const exportToT3 = Effect.fn("T3CodeMigration.exportToT3")(function* (input: T3ExportInput) {
    return yield* provideFsAndPath(
      exportToT3Snapshot({
        sourceBaseDir: config.baseDir,
        sourceStateDir: config.stateDir,
        sourceDbPath: config.dbPath,
        worktreesDir: config.worktreesDir,
        destinationDir: input.destinationDir,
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
