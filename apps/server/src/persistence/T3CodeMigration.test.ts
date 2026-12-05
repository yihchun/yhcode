import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, it } from "@effect/vitest";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as NodeSqliteClient from "@t3tools/shared/nodeSqliteClient";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as SqlClient from "effect/sql/SqlClient";
import * as TestClock from "effect/testing/TestClock";

import * as ServerConfig from "../config.ts";
import * as DatabaseStorage from "./DatabaseStorage.ts";
import * as T3CodeMigration from "./T3CodeMigration.ts";

const seedT3Install = Effect.fn("test.seedT3Install")(function* (baseDir: string) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const stateDir = path.join(baseDir, "userdata");
  const dbPath = path.join(stateDir, "statev2.sqlite");
  yield* fs.makeDirectory(path.join(stateDir, "attachments"), { recursive: true });
  yield* fs.makeDirectory(path.join(stateDir, "themes"), { recursive: true });
  yield* fs.makeDirectory(path.join(stateDir, "secrets"), { recursive: true });
  yield* fs.makeDirectory(path.join(baseDir, "workflows"), { recursive: true });
  yield* fs.makeDirectory(path.join(baseDir, "worktrees", "wt-1"), { recursive: true });

  yield* fs.writeFileString(
    path.join(stateDir, "settings.json"),
    JSON.stringify({ theme: "ocean", guestSharingEnabled: true }, null, 2),
  );
  yield* fs.writeFileString(
    path.join(stateDir, "keybindings.json"),
    JSON.stringify([{ key: "mod+k", command: "palette" }]),
  );
  yield* fs.writeFileString(path.join(stateDir, "attachments", "note.txt"), "attachment-body");
  yield* fs.writeFileString(path.join(stateDir, "themes", "custom.json"), '{"name":"Custom"}');
  yield* fs.writeFileString(path.join(stateDir, "environment-id"), "t3-env-id\n");
  yield* fs.writeFileString(path.join(stateDir, "secrets", "master.key"), "do-not-copy");
  yield* fs.writeFileString(path.join(baseDir, "workflows", "review.py"), "# workflow\n");
  yield* fs.writeFileString(path.join(baseDir, "worktrees", "wt-1", "README.md"), "wt");

  yield* Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    yield* sql`PRAGMA journal_mode = WAL`;
    yield* sql`CREATE TABLE effect_sql_migrations (migration_id INTEGER PRIMARY KEY, name TEXT)`;
    yield* sql`INSERT INTO effect_sql_migrations VALUES (42, 'base')`;
    yield* sql`CREATE TABLE projection_projects (id TEXT PRIMARY KEY, deleted_at TEXT)`;
    yield* sql`INSERT INTO projection_projects VALUES ('p1', NULL), ('p2', NULL), ('p3', '2026-01-01')`;
    yield* sql`CREATE TABLE orchestration_v2_projection_threads (id TEXT PRIMARY KEY, deleted_at TEXT)`;
    yield* sql`INSERT INTO orchestration_v2_projection_threads VALUES ('t1', NULL), ('t2', NULL), ('t3', NULL), ('t4', '2026-01-01')`;
    yield* sql`CREATE TABLE auth_sessions (session_id TEXT PRIMARY KEY, token TEXT)`;
    yield* sql`INSERT INTO auth_sessions VALUES ('s1', 'secret-token')`;
    yield* sql`CREATE TABLE auth_pairing_links (id TEXT PRIMARY KEY, code TEXT)`;
    yield* sql`INSERT INTO auth_pairing_links VALUES ('pl1', 'pair-code')`;
    yield* sql`CREATE TABLE peer_environment_links (environment_id TEXT PRIMARY KEY, label TEXT)`;
    yield* sql`INSERT INTO peer_environment_links VALUES ('peer1', 'Laptop')`;
    yield* sql`CREATE TABLE auth_connect_devices (id TEXT PRIMARY KEY)`;
    yield* sql`INSERT INTO auth_connect_devices VALUES ('dev1')`;
    yield* sql`CREATE TABLE scheduled_task_webhook_relay_deliveries (id TEXT PRIMARY KEY)`;
    yield* sql`INSERT INTO scheduled_task_webhook_relay_deliveries VALUES ('del1')`;
  }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: dbPath })));

  return { stateDir, dbPath };
});

const seedYhcodeInstallWithForkSchema = Effect.fn("test.seedYhcodeInstallWithForkSchema")(
  function* (baseDir: string) {
    const fs = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    const stateDir = path.join(baseDir, "userdata");
    const dbPath = path.join(stateDir, "statev2.sqlite");
    yield* fs.makeDirectory(path.join(stateDir, "attachments"), { recursive: true });
    yield* fs.makeDirectory(path.join(stateDir, "themes"), { recursive: true });
    yield* fs.makeDirectory(path.join(stateDir, "secrets"), { recursive: true });
    yield* fs.makeDirectory(path.join(baseDir, "workflows"), { recursive: true });
    yield* fs.makeDirectory(path.join(baseDir, "worktrees", "wt-yh"), { recursive: true });

    yield* fs.writeFileString(
      path.join(stateDir, "settings.json"),
      JSON.stringify({ theme: "amber" }),
    );
    yield* fs.writeFileString(path.join(stateDir, "keybindings.json"), "[]");
    yield* fs.writeFileString(path.join(stateDir, "attachments", "img.bin"), "png");
    yield* fs.writeFileString(path.join(stateDir, "themes", "yh.json"), '{"name":"YH"}');
    yield* fs.writeFileString(path.join(stateDir, "environment-id"), "yh-env-id\n");
    yield* fs.writeFileString(path.join(stateDir, "secrets", "pin-key.json"), "private-key");
    yield* fs.writeFileString(path.join(baseDir, "workflows", "ship.py"), "# ship\n");
    yield* fs.writeFileString(path.join(baseDir, "worktrees", "wt-yh", "file.txt"), "wt");

    yield* Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient;
      yield* sql`PRAGMA journal_mode = WAL`;
      yield* sql`CREATE TABLE effect_sql_migrations (migration_id INTEGER PRIMARY KEY, name TEXT)`;
      yield* sql`INSERT INTO effect_sql_migrations VALUES (42, 'base')`;
      yield* sql`CREATE TABLE projection_projects (id TEXT PRIMARY KEY, deleted_at TEXT)`;
      yield* sql`INSERT INTO projection_projects VALUES ('yh-p1', NULL)`;
      yield* sql`CREATE TABLE orchestration_v2_projection_threads (id TEXT PRIMARY KEY, deleted_at TEXT)`;
      yield* sql`INSERT INTO orchestration_v2_projection_threads VALUES ('yh-t1', NULL), ('yh-t2', NULL)`;
      yield* sql`CREATE TABLE auth_sessions (session_id TEXT PRIMARY KEY, collaborator_id TEXT)`;
      yield* sql`INSERT INTO auth_sessions VALUES ('collab-sess', 'collab-1'), ('owner-sess', NULL)`;
      yield* sql`CREATE INDEX idx_auth_sessions_collaborator ON auth_sessions (collaborator_id)`;
      yield* sql`CREATE TABLE auth_pairing_links (id TEXT PRIMARY KEY, collaborator_id TEXT)`;
      yield* sql`INSERT INTO auth_pairing_links VALUES ('collab-link', 'collab-1')`;
      yield* sql`CREATE TABLE peer_environment_links (
        environment_id TEXT PRIMARY KEY,
        label TEXT,
        key_pin_json TEXT,
        pinned_urls_json TEXT,
        pin_key_secret_name TEXT,
        peer_collaborator_id TEXT
      )`;
      yield* sql`INSERT INTO peer_environment_links VALUES ('peer-1', 'VPS', '{}', '[]', 'pin-key', 'collab-1')`;
      yield* sql`CREATE TABLE auth_connect_devices (id TEXT PRIMARY KEY)`;
      yield* sql`INSERT INTO auth_connect_devices VALUES ('cd-1')`;
      yield* sql`CREATE TABLE scheduled_task_webhook_relay_deliveries (id TEXT PRIMARY KEY)`;
      yield* sql`INSERT INTO scheduled_task_webhook_relay_deliveries VALUES ('rd-1')`;

      yield* sql`CREATE TABLE peer_link_code_deadlines (id TEXT PRIMARY KEY)`;
      yield* sql`INSERT INTO peer_link_code_deadlines VALUES ('d1')`;
      yield* sql`CREATE TABLE collaborators (id TEXT PRIMARY KEY, name TEXT)`;
      yield* sql`INSERT INTO collaborators VALUES ('collab-1', 'Alice')`;
      yield* sql`CREATE INDEX idx_collaborators_active_name ON collaborators (name)`;
      yield* sql`CREATE TABLE collaborator_directory_state (id TEXT PRIMARY KEY)`;
      yield* sql`CREATE TABLE projection_thread_shares (thread_id TEXT, collaborator_id TEXT)`;
      yield* sql`INSERT INTO projection_thread_shares VALUES ('yh-t1', 'collab-1')`;
      yield* sql`CREATE INDEX idx_projection_thread_shares_collaborator ON projection_thread_shares (collaborator_id)`;
      yield* sql`CREATE TABLE collaborator_visibility_watermarks (collaborator_id TEXT PRIMARY KEY)`;
      yield* sql`CREATE TABLE attachment_uploads (id TEXT PRIMARY KEY)`;
    }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: dbPath })));

    return { stateDir, dbPath, worktreesDir: path.join(baseDir, "worktrees") };
  },
);

it.layer(NodeServices.layer)("T3CodeMigration", (it) => {
  it.effect(
    "imports a live WAL-mode T3 Code snapshot without touching ~/.t3 or copying credentials",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const root = yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-import-" });
        const fakeHome = path.join(root, "home");
        const t3Base = path.join(fakeHome, ".t3");
        const yhBase = path.join(fakeHome, ".yhcode");
        const yhState = path.join(yhBase, "userdata");
        const { stateDir: t3State, dbPath: t3DbPath } = yield* seedT3Install(t3Base);

        // Keep an active WAL writer open on the T3 Code DB to prove live-safe snapshotting.
        const result = yield* Effect.gen(function* () {
          const t3Sql = yield* SqlClient.SqlClient;
          yield* t3Sql`SELECT COUNT(*) FROM projection_projects`;
          return yield* T3CodeMigration.importFromT3Offline({
            targetBaseDir: yhBase,
            targetStateDir: yhState,
          });
        }).pipe(
          Effect.provide(NodeSqliteClient.layer({ filename: t3DbPath })),
          Effect.provideService(HostProcess.HomeDirectory, fakeHome),
        );

        assert.equal(result.restarting, false);
        assert.equal(result.projectCount, 2);
        assert.equal(result.threadCount, 3);
        assert.include(result.copiedItems, "statev2.sqlite");
        assert.include(result.copiedItems, "settings.json");
        assert.include(result.copiedItems, "keybindings.json");
        assert.include(result.copiedItems, "attachments/");
        assert.include(result.copiedItems, "themes/");
        assert.include(result.copiedItems, "workflows/");

        // Target DB has projects/threads, incremental auto_vacuum, and wiped session/link tables.
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const projects = yield* sql<{ readonly id: string }>`
            SELECT id FROM projection_projects WHERE deleted_at IS NULL ORDER BY id
          `;
          assert.deepEqual(
            projects.map((row) => row.id),
            ["p1", "p2"],
          );
          const autoVacuum = yield* sql<{ readonly auto_vacuum: number }>`PRAGMA auto_vacuum`;
          assert.equal(autoVacuum[0]?.auto_vacuum, 2);
          for (const table of [
            "auth_sessions",
            "auth_pairing_links",
            "peer_environment_links",
            "auth_connect_devices",
            "scheduled_task_webhook_relay_deliveries",
          ]) {
            const rows = yield* sql<{ readonly count: number }>`
              SELECT COUNT(*) AS count FROM ${sql(table)}
            `;
            assert.equal(rows[0]?.count, 0, `${table} must be empty after import`);
          }
        }).pipe(
          Effect.provide(
            NodeSqliteClient.layer({ filename: path.join(yhState, "statev2.sqlite") }),
          ),
        );

        // Settings sanitized; companion files copied; secrets/environment-id/worktrees excluded.
        const importedSettings = JSON.parse(
          yield* fs.readFileString(path.join(yhState, "settings.json")),
        ) as Record<string, unknown>;
        assert.deepEqual(importedSettings, { theme: "ocean" });
        assert.equal(
          yield* fs.readFileString(path.join(yhState, "attachments", "note.txt")),
          "attachment-body",
        );
        assert.equal(
          yield* fs.readFileString(path.join(yhBase, "workflows", "review.py")),
          "# workflow\n",
        );
        assert.isFalse(yield* fs.exists(path.join(yhState, "environment-id")));
        assert.isFalse(yield* fs.exists(path.join(yhState, "secrets")));
        assert.isFalse(yield* fs.exists(path.join(yhBase, "worktrees")));

        // Original ~/.t3 remains intact.
        const origSettings = JSON.parse(
          yield* fs.readFileString(path.join(t3State, "settings.json")),
        ) as Record<string, unknown>;
        assert.equal(origSettings.guestSharingEnabled, true);
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const sessions = yield* sql<{ readonly count: number }>`
            SELECT COUNT(*) AS count FROM auth_sessions
          `;
          assert.equal(sessions[0]?.count, 1);
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: t3DbPath, readonly: true })));

        // Re-importing without overwrite is refused; overwrite succeeds and keeps a backup.
        const refused = yield* T3CodeMigration.importFromT3Offline({
          targetBaseDir: yhBase,
          targetStateDir: yhState,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(refused._tag, "T3MigrationError");
        assert.include(refused.reason, "--overwrite");

        yield* T3CodeMigration.importFromT3Offline({
          targetBaseDir: yhBase,
          targetStateDir: yhState,
          overwrite: true,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome));
        assert.isTrue(yield* fs.exists(path.join(yhState, "statev2.sqlite.pre-t3-import")));

        // Importing from itself is refused.
        const selfImport = yield* T3CodeMigration.importFromT3Offline({
          targetBaseDir: yhBase,
          targetStateDir: yhState,
          sourcePath: yhBase,
          overwrite: true,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(selfImport._tag, "T3MigrationError");
      }),
  );

  it.effect(
    "stages an RPC import, triggers restart, and swaps on shutdown via runRequestedImport",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const root = yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-rpc-" });
        const fakeHome = path.join(root, "home");
        const t3Base = path.join(fakeHome, ".t3");
        const yhBase = path.join(fakeHome, ".yhcode");
        const yhState = path.join(yhBase, "userdata");
        const yhDbPath = path.join(yhState, "statev2.sqlite");

        yield* seedT3Install(t3Base);
        yield* fs.makeDirectory(yhState, { recursive: true });

        // Seed an existing YHcode DB with 1 project to test overwrite guard.
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`CREATE TABLE projection_projects (id TEXT PRIMARY KEY, deleted_at TEXT)`;
          yield* sql`INSERT INTO projection_projects VALUES ('existing-p', NULL)`;
          yield* sql`CREATE TABLE orchestration_v2_projection_threads (id TEXT PRIMARY KEY, deleted_at TEXT)`;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: yhDbPath })));

        const restarted = yield* Deferred.make<void>();
        const config = {
          ...(yield* ServerConfig.ServerConfig.pipe(
            Effect.provide(ServerConfig.layerTest(root, { prefix: "t3-mig-rpc-" })),
          )),
          baseDir: yhBase,
          stateDir: yhState,
          dbPath: yhDbPath,
          worktreesDir: path.join(yhBase, "worktrees"),
        };

        const serviceLayer = T3CodeMigration.layer.pipe(
          Layer.provide(
            Layer.succeed(DatabaseStorage.ServerRestart, Deferred.succeed(restarted, undefined)),
          ),
          Layer.provide(NodeSqliteClient.layer({ filename: yhDbPath })),
          Layer.provide(ServerConfig.layer(config)),
        );

        yield* Effect.gen(function* () {
          const migration = yield* T3CodeMigration.T3CodeMigration;
          const status = yield* migration.getImportStatus;
          assert.isTrue(status.available);
          assert.equal(status.projectCount, 2);
          assert.equal(status.threadCount, 3);
          assert.isAbove(status.databaseBytes, 0);
          assert.isTrue(status.canRestart);

          const needsConfirm = yield* migration.requestImportFromT3({}).pipe(Effect.flip);
          assert.equal(needsConfirm._tag, "T3MigrationError");

          const staged = yield* migration.requestImportFromT3({ overwrite: true });
          assert.isTrue(staged.restarting);
          assert.equal(staged.projectCount, 2);
          assert.equal(staged.threadCount, 3);
          assert.isTrue(yield* fs.exists(path.join(yhState, "t3-import-requested.json")));
          yield* TestClock.adjust("500 millis");
          yield* Deferred.await(restarted);
        }).pipe(
          Effect.provide(serviceLayer),
          Effect.provideService(HostProcess.HomeDirectory, fakeHome),
        );

        // Server has now closed SQLite; shutdown hook swaps in the staged snapshot.
        yield* T3CodeMigration.runRequestedImport(yhState, yhBase);

        assert.isFalse(yield* fs.exists(path.join(yhState, "t3-import-requested.json")));
        assert.isFalse(yield* fs.exists(path.join(yhState, ".t3-import-staging")));
        assert.isTrue(yield* fs.exists(path.join(yhState, "statev2.sqlite.pre-t3-import")));
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const projects = yield* sql<{ readonly id: string }>`
            SELECT id FROM projection_projects WHERE deleted_at IS NULL ORDER BY id
          `;
          assert.deepEqual(
            projects.map((row) => row.id),
            ["p1", "p2"],
          );
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: yhDbPath, readonly: true })));
      }),
  );

  it.effect(
    "exports a live-safe upstream T3 Code snapshot with all fork schema & credentials stripped",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const root = yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-export-" });
        const fakeHome = path.join(root, "home");
        const t3Base = path.join(fakeHome, ".t3");
        const yhBase = path.join(fakeHome, ".yhcode");
        yield* fs.makeDirectory(t3Base, { recursive: true });
        const {
          stateDir: yhState,
          dbPath: yhDbPath,
          worktreesDir,
        } = yield* seedYhcodeInstallWithForkSchema(yhBase);

        // Refuses writing into ~/.t3 directly or via a symlink.
        const intoT3 = yield* T3CodeMigration.exportToT3Snapshot({
          sourceBaseDir: yhBase,
          sourceStateDir: yhState,
          sourceDbPath: yhDbPath,
          worktreesDir,
          destinationDir: path.join(t3Base, "userdata"),
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(intoT3._tag, "T3MigrationError");

        const symlinkToT3 = path.join(root, "link-to-t3");
        yield* fs.symlink(t3Base, symlinkToT3);
        const viaSymlink = yield* T3CodeMigration.exportToT3Snapshot({
          sourceBaseDir: yhBase,
          sourceStateDir: yhState,
          sourceDbPath: yhDbPath,
          worktreesDir,
          destinationDir: path.join(symlinkToT3, "nested"),
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(viaSymlink._tag, "T3MigrationError");

        // Refuses writing into a non-empty folder.
        const nonEmpty = path.join(root, "occupied");
        yield* fs.makeDirectory(nonEmpty, { recursive: true });
        yield* fs.writeFileString(path.join(nonEmpty, "keep.txt"), "existing");
        const refusedNonEmpty = yield* T3CodeMigration.exportToT3Snapshot({
          sourceBaseDir: yhBase,
          sourceStateDir: yhState,
          sourceDbPath: yhDbPath,
          worktreesDir,
          destinationDir: nonEmpty,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(refusedNonEmpty._tag, "T3MigrationError");

        // Live-safe export while a WAL writer connection stays open on YHcode's DB.
        const exportDir = path.join(root, "t3-export");
        const exported = yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`SELECT COUNT(*) FROM projection_projects`;
          return yield* T3CodeMigration.exportToT3Snapshot({
            sourceBaseDir: yhBase,
            sourceStateDir: yhState,
            sourceDbPath: yhDbPath,
            worktreesDir,
            destinationDir: exportDir,
          });
        }).pipe(
          Effect.provide(NodeSqliteClient.layer({ filename: yhDbPath })),
          Effect.provideService(HostProcess.HomeDirectory, fakeHome),
        );

        assert.equal(exported.exportDir, exportDir);
        assert.equal(exported.projectCount, 1);
        assert.equal(exported.threadCount, 2);
        assert.equal(exported.migrationHead, 42);

        const exportedDbPath = path.join(exportDir, "userdata", "statev2.sqlite");
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const tables = new Set(
            (yield* sql<{ readonly name: string }>`
                SELECT name FROM sqlite_master WHERE type = 'table'
              `).map((row) => row.name),
          );
          for (const forkTable of [
            "peer_link_code_deadlines",
            "collaborators",
            "collaborator_directory_state",
            "projection_thread_shares",
            "collaborator_visibility_watermarks",
            "attachment_uploads",
          ]) {
            assert.isFalse(tables.has(forkTable), `Fork table ${forkTable} must be dropped`);
          }

          const indexes = new Set(
            (yield* sql<{ readonly name: string }>`
                SELECT name FROM sqlite_master WHERE type = 'index'
              `).map((row) => row.name),
          );
          for (const forkIndex of [
            "idx_collaborators_active_name",
            "idx_projection_thread_shares_collaborator",
            "idx_auth_sessions_collaborator",
          ]) {
            assert.isFalse(indexes.has(forkIndex), `Fork index ${forkIndex} must be dropped`);
          }

          const peerCols = new Set(
            (yield* sql<{ readonly name: string }>`
                SELECT name FROM pragma_table_info('peer_environment_links')
              `).map((row) => row.name),
          );
          for (const col of [
            "key_pin_json",
            "pinned_urls_json",
            "pin_key_secret_name",
            "peer_collaborator_id",
          ]) {
            assert.isFalse(peerCols.has(col), `peer_environment_links.${col} must be dropped`);
          }

          const sessionCols = new Set(
            (yield* sql<{ readonly name: string }>`
                SELECT name FROM pragma_table_info('auth_sessions')
              `).map((row) => row.name),
          );
          assert.isFalse(sessionCols.has("collaborator_id"));

          const pairingCols = new Set(
            (yield* sql<{ readonly name: string }>`
                SELECT name FROM pragma_table_info('auth_pairing_links')
              `).map((row) => row.name),
          );
          assert.isFalse(pairingCols.has("collaborator_id"));

          for (const table of [
            "auth_sessions",
            "auth_pairing_links",
            "peer_environment_links",
            "auth_connect_devices",
            "scheduled_task_webhook_relay_deliveries",
          ]) {
            const rows = yield* sql<{ readonly count: number }>`
              SELECT COUNT(*) AS count FROM ${sql(table)}
            `;
            assert.equal(rows[0]?.count, 0, `${table} must be cleared on export`);
          }

          const threads = yield* sql<{ readonly id: string }>`
            SELECT id FROM orchestration_v2_projection_threads ORDER BY id
          `;
          assert.deepEqual(
            threads.map((row) => row.id),
            ["yh-t1", "yh-t2"],
          );
        }).pipe(
          Effect.provide(NodeSqliteClient.layer({ filename: exportedDbPath, readonly: true })),
        );

        // Restore instructions and companion files present; secrets/environment-id/worktrees absent.
        const instructions = yield* fs.readFileString(
          path.join(exportDir, "RESTORE_TO_T3CODE.txt"),
        );
        assert.include(instructions, "Projects: 1");
        assert.include(instructions, "Threads: 2");
        assert.include(instructions, "SQLite migration head: 42");
        assert.include(instructions, worktreesDir);
        assert.isTrue(yield* fs.exists(path.join(exportDir, "userdata", "settings.json")));
        assert.isTrue(yield* fs.exists(path.join(exportDir, "userdata", "attachments", "img.bin")));
        assert.isTrue(yield* fs.exists(path.join(exportDir, "workflows", "ship.py")));
        assert.isFalse(yield* fs.exists(path.join(exportDir, "userdata", "environment-id")));
        assert.isFalse(yield* fs.exists(path.join(exportDir, "userdata", "secrets")));
        assert.isFalse(yield* fs.exists(path.join(exportDir, "worktrees")));
      }),
  );
});
