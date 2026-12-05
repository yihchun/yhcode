// @effect-diagnostics nodeBuiltinImport:off - tests assert POSIX permissions, symlink behavior, and directory invariance.
import * as NodeFS from "node:fs";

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
import { BUILD_MIGRATION_HEAD } from "./databaseMigrationHead.ts";
import { runMigrations } from "./Migrations.ts";
import * as T3CodeMigration from "./T3CodeMigration.ts";

const NOW_ISO = "2026-10-01T12:00:00.000Z";

const seedRealSchemaDatabase = Effect.fn("test.seedRealSchemaDatabase")(function* (
  dbPath: string,
  options: {
    readonly projectPrefix: string;
    readonly threadPrefix: string;
    readonly withForkExtensions?: boolean;
  },
) {
  yield* Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    yield* sql`PRAGMA journal_mode = WAL`;
    yield* runMigrations();

    const p1 = `${options.projectPrefix}-p1`;
    const p2 = `${options.projectPrefix}-p2`;
    const pDeleted = `${options.projectPrefix}-p3`;
    yield* sql`
      INSERT INTO projection_projects (project_id, title, workspace_root, scripts_json, created_at, updated_at, deleted_at)
      VALUES
        (${p1}, 'Alpha', '/tmp/alpha', '[]', ${NOW_ISO}, ${NOW_ISO}, NULL),
        (${p2}, 'Beta', '/tmp/beta', '[]', ${NOW_ISO}, ${NOW_ISO}, NULL),
        (${pDeleted}, 'Deleted', '/tmp/deleted', '[]', ${NOW_ISO}, ${NOW_ISO}, ${NOW_ISO})
    `;

    const t1 = `${options.threadPrefix}-t1`;
    const t2 = `${options.threadPrefix}-t2`;
    const tDeleted = `${options.threadPrefix}-t3`;
    yield* sql`
      INSERT INTO orchestration_v2_projection_threads (
        thread_id, project_id, title, default_provider, runtime_mode, interaction_mode,
        created_at, updated_at, deleted_at, payload_json
      )
      VALUES
        (${t1}, ${p1}, 'Thread One', 'codex', 'auto', 'default', ${NOW_ISO}, ${NOW_ISO}, NULL, '{}'),
        (${t2}, ${p1}, 'Thread Two', 'codex', 'auto', 'default', ${NOW_ISO}, ${NOW_ISO}, NULL, '{}'),
        (${tDeleted}, ${p1}, 'Deleted Thread', 'codex', 'auto', 'default', ${NOW_ISO}, ${NOW_ISO}, ${NOW_ISO}, '{}')
    `;

    // Insert 2 messages then delete the first so VACUUM renumbers rowids and tests FTS5 rebuild (B10).
    yield* sql`
      INSERT INTO orchestration_v2_projection_messages (
        message_id, thread_id, role, streaming, created_at, updated_at, payload_json
      )
      VALUES
        ('m-removed', ${t1}, 'assistant', 0, ${NOW_ISO}, ${NOW_ISO}, '{"text":"ephemeral phrase to remove"}'),
        ('m-kept', ${t1}, 'assistant', 0, ${NOW_ISO}, ${NOW_ISO}, '{"text":"quantum xylophone verification phrase"}')
    `;
    yield* sql`DELETE FROM orchestration_v2_projection_messages WHERE message_id = 'm-removed'`;

    // Seed auth sessions, pairing links, peer links, webhook tokens/deliveries, workflow hooks, and effect outbox.
    const sessId = `${options.projectPrefix}-sess-1`;
    yield* sql`
      INSERT INTO auth_sessions (session_id, subject, scopes, method, issued_at, expires_at, revoked_at)
      VALUES (${sessId}, 'owner', '["*"]', 'bootstrap', ${NOW_ISO}, '2027-01-01T00:00:00.000Z', NULL)
    `;
    yield* sql`
      INSERT INTO auth_pairing_links (id, credential, method, scopes, subject, created_at, expires_at)
      VALUES ('src-pair-1', 'secret-pair-cred', 'pairing-link', '["*"]', 'owner', ${NOW_ISO}, '2027-01-01T00:00:00.000Z')
    `;
    yield* sql`
      INSERT INTO peer_environment_links (
        environment_id, secret_name, label, urls_json, access, linked_at, expires_at
      )
      VALUES ('peer-1', 'peer-tok', 'VPS', '["https://vps.example"]', 'auto', ${NOW_ISO}, '2027-01-01T00:00:00.000Z')
    `;
    yield* sql`
      INSERT INTO scheduled_tasks (
        task_id, title, prompt, enabled, schedule_json, project_id, workspace_strategy_json,
        model_selection_json, runtime_mode, interaction_mode, created_by, creation_source,
        created_at, updated_at, last_run_status, run_count, webhook_token, webhook_secret
      )
      VALUES (
        'sched-1', 'Nightly', 'run checks', 1, '{"type":"webhook"}', ${p1}, '{"type":"root"}',
        '{"provider":"codex","model":"gpt-5"}', 'auto', 'default', 'user', 'ui',
        ${NOW_ISO}, ${NOW_ISO}, 'idle', 0, 'wh-bearer-secret', 'wh-hmac-secret'
      )
    `;
    yield* sql`
      INSERT INTO scheduled_task_webhook_deliveries (
        delivery_id, task_id, received_at, method, query, headers_json, body,
        body_bytes, body_truncated, outcome, signature_verified, missing_fields_json
      )
      VALUES (
        'del-1', 'sched-1', ${NOW_ISO}, 'POST', '', '{"authorization":"Bearer raw-secret"}',
        '{"secret":"body"}', 17, 0, 'accepted', 1, '[]'
      )
    `;
    yield* sql`
      INSERT INTO scheduled_task_webhook_pending (
        delivery_id, task_id, coalesce_key, due_at, state, task_json, request_json, delivery_ids_json
      )
      VALUES ('del-pend-1', 'sched-1', 'k1', 1800000000000, 'pending', '{}', '{"secret":true}', '["del-1"]')
    `;
    yield* sql`
      INSERT INTO scheduled_task_webhook_replay_keys (task_id, replay_key, delivery_id, expires_at)
      VALUES ('sched-1', 'rk1', 'del-1', 1800000000000)
    `;
    yield* sql`
      INSERT INTO workflow_hooks (hook_id, token) VALUES ('hook-1', 'active-workflow-bearer-token')
    `;
    yield* sql`
      INSERT INTO orchestration_v2_effect_outbox (
        effect_id, command_id, thread_id, effect_type, payload_json, status, attempt_count, available_at, created_at, updated_at
      )
      VALUES ('eff-1', 'cmd-1', ${t1}, 'dispatch', '{}', 'pending', 0, ${NOW_ISO}, ${NOW_ISO}, ${NOW_ISO})
    `;

    if (options.withForkExtensions) {
      yield* sql`ALTER TABLE auth_sessions ADD COLUMN collaborator_id TEXT`;
      yield* sql`CREATE INDEX idx_auth_sessions_collaborator ON auth_sessions (collaborator_id)`;
      yield* sql`
        INSERT INTO auth_sessions (session_id, subject, scopes, method, issued_at, expires_at, revoked_at, collaborator_id)
        VALUES ('collab-sess', 'alice', '["*"]', 'bootstrap', ${NOW_ISO}, '2027-01-01T00:00:00.000Z', NULL, 'collab-1')
      `;
      yield* sql`ALTER TABLE auth_pairing_links ADD COLUMN collaborator_id TEXT`;
      yield* sql`ALTER TABLE auth_pairing_links ADD COLUMN collaborator_sign_out_generation INTEGER`;
      yield* sql`ALTER TABLE peer_environment_links ADD COLUMN peer_collaborator_id TEXT`;

      yield* sql`CREATE TABLE collaborators (id TEXT PRIMARY KEY, name TEXT)`;
      yield* sql`INSERT INTO collaborators VALUES ('collab-1', 'Alice')`;
      yield* sql`CREATE INDEX idx_collaborators_active_name ON collaborators (name)`;
      yield* sql`CREATE TABLE collaborator_directory_state (singleton INTEGER PRIMARY KEY, version INTEGER NOT NULL DEFAULT 0)`;
      yield* sql`
        CREATE TABLE projection_thread_shares (
          thread_id TEXT NOT NULL,
          collaborator_id TEXT NOT NULL,
          access TEXT NOT NULL,
          granted_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          PRIMARY KEY (thread_id, collaborator_id)
        )
      `;
      yield* sql`
        INSERT INTO projection_thread_shares VALUES (${t1}, 'collab-1', 'write', ${NOW_ISO}, ${NOW_ISO})
      `;
      yield* sql`CREATE INDEX idx_projection_thread_shares_collaborator ON projection_thread_shares (collaborator_id, thread_id)`;
      yield* sql`CREATE TABLE collaborator_visibility_watermarks (actor_key TEXT PRIMARY KEY, sequence INTEGER NOT NULL)`;
      yield* sql`CREATE TABLE attachment_uploads (attachment_id TEXT PRIMARY KEY, created_at TEXT NOT NULL)`;
      yield* sql`
        INSERT INTO orchestration_v2_events (
          event_id, thread_id, event_type, occurred_at, payload_json
        )
        VALUES ('ev-collab-1', ${t1}, 'thread.collaboration-updated', ${NOW_ISO}, '{"collaboratorId":"collab-1"}')
      `;
      yield* sql`
        INSERT INTO orchestration_v2_projection_runs (
          run_id, thread_id, ordinal, provider, status, requested_at, payload_json
        )
        VALUES ('run-collab-queued', ${t1}, 1, 'codex', 'queued', ${NOW_ISO}, '{"runtimeModeCeiling":"approval-required"}')
      `;
      yield* sql`
        INSERT INTO orchestration_v2_projection_turn_items (
          turn_item_id, thread_id, run_id, node_id, ordinal, type, status, updated_at, payload_json
        )
        VALUES (
          'ti-collab-queued', ${t1}, 'run-collab-queued', 'node-1', 1, 'user_message', 'queued', ${NOW_ISO},
          '{"inputIntent":"queued_turn","author":{"kind":"collaborator","collaboratorId":"collab-1"}}'
        )
      `;
    }
  }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: dbPath })));
});

const seedCompanionFiles = Effect.fn("test.seedCompanionFiles")(function* (
  baseDir: string,
  externalSecretPath: string,
) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const stateDir = path.join(baseDir, "userdata");
  yield* fs.makeDirectory(path.join(stateDir, "attachments"), { recursive: true });
  yield* fs.makeDirectory(path.join(stateDir, "themes"), { recursive: true });
  yield* fs.makeDirectory(path.join(stateDir, "secrets"), { recursive: true });
  yield* fs.makeDirectory(path.join(baseDir, "workflows"), { recursive: true });
  yield* fs.makeDirectory(path.join(baseDir, "worktrees", "wt-1"), { recursive: true });

  yield* fs.writeFileString(
    path.join(stateDir, "settings.json"),
    JSON.stringify(
      {
        theme: "ocean",
        guestSharingEnabled: true,
        collaboratorSharingEnabled: true,
        ownerDisplayName: "Yihchun",
        secretProviders: { op: { kind: "onepassword", config: { token: "op-secret" } } },
        github: { token: "ghp_legacy_secret" },
        bitbucket: { token: "bb_legacy_secret" },
        textGenerators: {
          gen1: { provider: "openai", apiKey: "sk-inline-secret", baseUrl: "https://api.example" },
        },
        mcpServers: {
          rawSnippet: {
            url: "https://mcp.example",
            headers: { Authorization: "Bearer inline-mcp-header" },
            oauth: { clientId: "cid", clientSecret: "inline-oauth-secret" },
          },
          structured: {
            transport: {
              type: "stdio",
              command: "node",
              env: [
                { name: "PUBLIC_FLAG", value: "keep-me", sensitive: false },
                { name: "API_TOKEN", value: "strip-me", sensitive: true },
              ],
            },
          },
        },
      },
      null,
      2,
    ),
  );
  yield* fs.writeFileString(path.join(stateDir, "keybindings.json"), "[]");
  yield* fs.writeFileString(path.join(stateDir, "keybindings-migrations"), "1\n");
  yield* fs.writeFileString(path.join(stateDir, "attachments", "note.txt"), "attachment-body");
  // Plant a symlink pointing outside the install to verify symlink-safe copying skips it (B6).
  yield* fs.symlink(externalSecretPath, path.join(stateDir, "attachments", "escape-link.txt"));
  yield* fs.writeFileString(path.join(stateDir, "themes", "custom.json"), '{"name":"Custom"}');
  yield* fs.writeFileString(path.join(stateDir, "environment-id"), "env-id-must-not-copy\n");
  yield* fs.writeFileString(path.join(stateDir, "secrets", "master.key"), "do-not-copy");
  yield* fs.writeFileString(path.join(baseDir, "workflows", "review.py"), "# workflow\n");
  yield* fs.writeFileString(path.join(baseDir, "worktrees", "wt-1", "README.md"), "wt");
});

it.layer(NodeServices.layer)("T3CodeMigration", (it) => {
  it.effect(
    "imports idle and live WAL T3 Code databases with zero ~/.t3 writes, FTS5 rebuild, secret scrubbing, and full backup",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const platform = yield* HostProcess.Platform;
        const root = yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-import-" });
        const fakeHome = path.join(root, "home");
        const t3Base = path.join(fakeHome, ".t3");
        const t3State = path.join(t3Base, "userdata");
        const t3DbPath = path.join(t3State, "statev2.sqlite");
        const yhBase = path.join(fakeHome, ".yhcode");
        const yhState = path.join(yhBase, "userdata");
        const externalSecret = path.join(root, "outside-secret.txt");
        yield* fs.writeFileString(externalSecret, "TOP-SECRET-OUTSIDE");

        yield* seedCompanionFiles(t3Base, externalSecret);
        yield* seedRealSchemaDatabase(t3DbPath, {
          projectPrefix: "t3",
          threadPrefix: "t3",
        });

        // B13: When ~/.t3 DB is closed/idle, reading & importing must create ZERO -wal/-shm sidecars.
        const beforeT3Files = NodeFS.readdirSync(t3State).sort();
        const result = yield* T3CodeMigration.importFromT3Offline({
          targetBaseDir: yhBase,
          targetStateDir: yhState,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome));
        const afterT3Files = NodeFS.readdirSync(t3State).sort();
        assert.deepEqual(afterT3Files, beforeT3Files);

        assert.equal(result.restarting, false);
        assert.equal(result.projectCount, 2);
        assert.equal(result.threadCount, 2);
        assert.include(result.copiedItems, "keybindings-migrations");

        // Verify permissions (0700 userdata, 0600 DB & settings on POSIX).
        if (platform !== "win32") {
          assert.equal(NodeFS.statSync(yhState).mode & 0o777, 0o700);
          assert.equal(NodeFS.statSync(path.join(yhState, "statev2.sqlite")).mode & 0o777, 0o600);
          assert.equal(NodeFS.statSync(path.join(yhState, "settings.json")).mode & 0o777, 0o600);
        }

        // Verify B2 (webhooks/workflow hooks/sessions wiped), NB #2 (scheduled tasks paused, outbox wiped), B10 (FTS5 search works).
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          for (const table of [
            "auth_sessions",
            "auth_pairing_links",
            "peer_environment_links",
            "scheduled_task_webhook_deliveries",
            "scheduled_task_webhook_pending",
            "scheduled_task_webhook_replay_keys",
            "workflow_hooks",
            "orchestration_v2_effect_outbox",
          ]) {
            const rows = yield* sql<{ readonly count: number }>`
              SELECT COUNT(*) AS count FROM ${sql(table)}
            `;
            assert.equal(rows[0]?.count, 0, `${table} must be cleared on import`);
          }
          const taskRows = yield* sql<{
            readonly enabled: number;
            readonly webhook_token: string | null;
            readonly webhook_secret: string | null;
          }>`SELECT enabled, webhook_token, webhook_secret FROM scheduled_tasks`;
          assert.equal(taskRows.length, 1);
          assert.equal(taskRows[0]?.enabled, 0);
          assert.isNull(taskRows[0]?.webhook_token);
          assert.isNull(taskRows[0]?.webhook_secret);

          // B10: FTS5 search finds the surviving message after rowid renumbering by VACUUM.
          const ftsRows = yield* sql<{ readonly message_id: string }>`
            SELECT messages.message_id
            FROM orchestration_v2_message_search
            JOIN orchestration_v2_projection_messages AS messages
              ON messages.rowid = orchestration_v2_message_search.rowid
            WHERE orchestration_v2_message_search MATCH '"quantum xylophone"'
          `;
          assert.deepEqual(
            ftsRows.map((row) => row.message_id),
            ["m-kept"],
          );
        }).pipe(
          Effect.provide(
            NodeSqliteClient.layer({ filename: path.join(yhState, "statev2.sqlite") }),
          ),
        );

        // B6: Inline secrets stripped, guestSharingEnabled removed, symlink skipped.
        const importedSettings = JSON.parse(
          yield* fs.readFileString(path.join(yhState, "settings.json")),
        ) as Record<string, unknown>;
        assert.equal(importedSettings.theme, "ocean");
        assert.isUndefined(importedSettings.guestSharingEnabled);
        assert.isUndefined(importedSettings.secretProviders);
        assert.isUndefined(importedSettings.github);
        assert.isUndefined(importedSettings.bitbucket);
        const textGens = importedSettings.textGenerators as Record<string, Record<string, unknown>>;
        assert.equal(textGens.gen1?.apiKey, "");
        const mcpServers = importedSettings.mcpServers as Record<string, Record<string, unknown>>;
        const rawSnippet = mcpServers.rawSnippet as Record<string, Record<string, unknown>>;
        assert.equal(rawSnippet.headers?.Authorization, "");
        assert.equal(rawSnippet.oauth?.clientSecret, "");
        const structuredTransport = mcpServers.structured?.transport as Record<string, unknown>;
        const envArr = structuredTransport.env as Array<Record<string, unknown>>;
        assert.equal(envArr[0]?.value, "keep-me");
        assert.equal(envArr[1]?.value, "");
        assert.isFalse(yield* fs.exists(path.join(yhState, "attachments", "escape-link.txt")));
        assert.isFalse(yield* fs.exists(path.join(yhState, "environment-id")));
        assert.isFalse(yield* fs.exists(path.join(yhState, "secrets")));
        assert.isFalse(yield* fs.exists(path.join(yhBase, "worktrees")));

        // B8: Overwriting creates a timestamped pre-t3-import-* backup with DB + companion files + workflows.
        yield* fs.writeFileString(path.join(yhBase, "workflows", "my-custom.py"), "# mine\n");
        const refusedNoOverwrite = yield* T3CodeMigration.importFromT3Offline({
          targetBaseDir: yhBase,
          targetStateDir: yhState,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(refusedNoOverwrite._tag, "T3MigrationError");

        // Live uncheckpointed WAL write on ~/.t3 while importing with overwrite: true.
        yield* Effect.gen(function* () {
          const t3Sql = yield* SqlClient.SqlClient;
          yield* t3Sql`
            INSERT INTO projection_projects (project_id, title, workspace_root, scripts_json, created_at, updated_at, deleted_at)
            VALUES ('t3-live-wal', 'Live', '/tmp/live', '[]', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
          const liveRes = yield* T3CodeMigration.importFromT3Offline({
            targetBaseDir: yhBase,
            targetStateDir: yhState,
            overwrite: true,
          });
          assert.equal(liveRes.projectCount, 3);
        }).pipe(
          Effect.provide(NodeSqliteClient.layer({ filename: t3DbPath })),
          Effect.provideService(HostProcess.HomeDirectory, fakeHome),
        );

        const backupDirs = NodeFS.readdirSync(yhState).filter((name) =>
          name.startsWith("pre-t3-import-"),
        );
        assert.equal(backupDirs.length, 1);
        const backupRoot = path.join(yhState, backupDirs[0]!);
        assert.isTrue(yield* fs.exists(path.join(backupRoot, "userdata", "statev2.sqlite")));
        assert.isTrue(yield* fs.exists(path.join(backupRoot, "userdata", "settings.json")));
        assert.isTrue(yield* fs.exists(path.join(backupRoot, "workflows", "my-custom.py")));

        // B3: Rejects target overlapping ~/.t3 (both directions) and dangling symlinks.
        const intoT3 = yield* T3CodeMigration.validateImportPaths({
          targetBaseDir: path.join(t3Base, "nested-yh"),
          targetStateDir: path.join(t3Base, "nested-yh", "userdata"),
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(intoT3._tag, "T3MigrationError");

        const dangling = path.join(root, "dangling-src");
        yield* fs.symlink(path.join(root, "does-not-exist"), dangling);
        const danglingErr = yield* T3CodeMigration.validateImportPaths({
          targetBaseDir: yhBase,
          targetStateDir: yhState,
          sourcePath: dangling,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(danglingErr._tag, "T3MigrationError");

        // B12: Rejects a source DB with a migration newer than BUILD_MIGRATION_HEAD.
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`
            INSERT INTO effect_sql_migrations (migration_id, name, created_at)
            VALUES (${BUILD_MIGRATION_HEAD + 1}, 'FutureMigration', ${NOW_ISO})
          `;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: t3DbPath })));
        const newerErr = yield* T3CodeMigration.importFromT3Offline({
          targetBaseDir: yhBase,
          targetStateDir: yhState,
          overwrite: true,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(newerErr._tag, "T3MigrationError");
        assert.include(newerErr.reason, "FutureMigration");
      }),
  );

  it.effect(
    "serializes RPC imports, preserves YHcode owner sessions on swap, guards tampered markers, and scopes RPC export names",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const root = yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-rpc-" });
        const fakeHome = path.join(root, "home");
        const t3Base = path.join(fakeHome, ".t3");
        const t3DbPath = path.join(t3Base, "userdata", "statev2.sqlite");
        const yhBase = path.join(fakeHome, ".yhcode");
        const yhState = path.join(yhBase, "userdata");
        const yhDbPath = path.join(yhState, "statev2.sqlite");
        const externalSecret = path.join(root, "ext.txt");
        yield* fs.writeFileString(externalSecret, "secret");

        yield* seedCompanionFiles(t3Base, externalSecret);
        yield* seedRealSchemaDatabase(t3DbPath, { projectPrefix: "t3", threadPrefix: "t3" });
        yield* fs.makeDirectory(yhState, { recursive: true });
        yield* seedRealSchemaDatabase(yhDbPath, {
          projectPrefix: "yh",
          threadPrefix: "yh",
          withForkExtensions: true,
        });
        // Add an identifiable YHcode owner session alongside the collaborator session.
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`
            INSERT INTO auth_sessions (session_id, subject, scopes, method, issued_at, expires_at, revoked_at, collaborator_id)
            VALUES ('yh-owner-keep', 'owner', '["*"]', 'bootstrap', ${NOW_ISO}, '2027-01-01T00:00:00.000Z', NULL, NULL)
          `;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: yhDbPath })));

        const restarted = yield* Deferred.make<void>();
        const config = {
          ...(yield* ServerConfig.ServerConfig.pipe(
            Effect.provide(ServerConfig.layerTest(root, { prefix: "t3-mig-rpc-cfg-" })),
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
          assert.isTrue(status.targetHasData);
          assert.equal(status.projectCount, 2);
          assert.isTrue(status.canRestart);

          // B4: RPC exportToT3 rejects path traversal or separators in folderName.
          const badFolder = yield* migration
            .exportToT3({ folderName: "../outside" })
            .pipe(Effect.flip);
          assert.equal(badFolder._tag, "T3MigrationError");

          // B7: Refuses non-overwrite when targetHasData is true.
          const needsConfirm = yield* migration
            .requestImportFromT3({ overwrite: false })
            .pipe(Effect.flip);
          assert.equal(needsConfirm._tag, "T3MigrationError");

          // B11: Concurrent requests serialize and reject once restart is scheduled.
          const staged = yield* migration.requestImportFromT3({ overwrite: true });
          assert.isTrue(staged.restarting);
          const second = yield* migration
            .requestImportFromT3({ overwrite: true })
            .pipe(Effect.flip);
          assert.equal(second._tag, "T3MigrationError");
          assert.include(second.reason, "already in progress");

          yield* TestClock.adjust("500 millis");
          yield* Deferred.await(restarted);
        }).pipe(
          Effect.provide(serviceLayer),
          Effect.provideService(HostProcess.HomeDirectory, fakeHome),
        );

        // B14: runRequestedImport swaps DB, keeps YHcode owner session, drops collaborator & T3 sessions.
        yield* T3CodeMigration.runRequestedImport(yhState, yhBase);

        assert.isFalse(yield* fs.exists(path.join(yhState, "t3-import-requested.json")));
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const sessions = yield* sql<{ readonly session_id: string }>`
            SELECT session_id FROM auth_sessions ORDER BY session_id
          `;
          assert.deepEqual(
            sessions.map((row) => row.session_id),
            ["yh-owner-keep", "yh-sess-1"],
          );
          const projects = yield* sql<{ readonly project_id: string }>`
            SELECT project_id FROM projection_projects WHERE deleted_at IS NULL ORDER BY project_id
          `;
          assert.deepEqual(
            projects.map((row) => row.project_id),
            ["t3-p1", "t3-p2"],
          );
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: yhDbPath, readonly: true })));

        // B11: Tampered stagingDir pointing outside stateDir is rejected safely.
        const outsideDir = path.join(root, "evil-stage");
        yield* fs.makeDirectory(outsideDir, { recursive: true });
        yield* fs.writeFileString(
          path.join(yhState, "t3-import-requested.json"),
          JSON.stringify({ stagingDir: outsideDir, requestedAt: 1 }),
        );
        yield* T3CodeMigration.runRequestedImport(yhState, yhBase);
        assert.isFalse(yield* fs.exists(path.join(yhState, "t3-import-requested.json")));
        assert.include(
          yield* fs.readFileString(path.join(yhState, "t3-import-failed")),
          "invalid staging directory",
        );
      }),
  );

  it.effect(
    "enforces export path containment, fails closed on active collaborators, cleans staging on error, and strips all fork schema & secrets",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const platform = yield* HostProcess.Platform;
        const root = yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-export-" });
        const fakeHome = path.join(root, "home");
        const t3Base = path.join(fakeHome, ".t3");
        const yhBase = path.join(fakeHome, ".yhcode");
        const yhState = path.join(yhBase, "userdata");
        const yhDbPath = path.join(yhState, "statev2.sqlite");
        const worktreesDir = path.join(yhBase, "worktrees");
        const externalSecret = path.join(root, "ext-export.txt");
        yield* fs.writeFileString(externalSecret, "secret");
        yield* fs.makeDirectory(t3Base, { recursive: true });
        yield* seedCompanionFiles(yhBase, externalSecret);
        yield* seedRealSchemaDatabase(yhDbPath, {
          projectPrefix: "yh",
          threadPrefix: "yh",
          withForkExtensions: true,
        });

        // B15 + B1: Active collaborator share refuses export and leaves destination & staging clean!
        const blockedDest = path.join(root, "blocked-export");
        const activeShareErr = yield* T3CodeMigration.exportToT3Snapshot({
          sourceBaseDir: yhBase,
          sourceStateDir: yhState,
          sourceDbPath: yhDbPath,
          worktreesDir,
          destinationDir: blockedDest,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(activeShareErr._tag, "T3MigrationError");
        assert.include(activeShareErr.reason, "shared with collaborators");
        assert.isFalse(yield* fs.exists(blockedDest));
        assert.deepEqual(
          NodeFS.readdirSync(root).filter((name) => name.startsWith(".t3code-export-staging-")),
          [],
        );

        // Remove active share -> queued collaborator run still fails closed (B15).
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`DELETE FROM projection_thread_shares`;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: yhDbPath })));
        const queuedInputErr = yield* T3CodeMigration.exportToT3Snapshot({
          sourceBaseDir: yhBase,
          sourceStateDir: yhState,
          sourceDbPath: yhDbPath,
          worktreesDir,
          destinationDir: blockedDest,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(queuedInputErr._tag, "T3MigrationError");
        assert.include(queuedInputErr.reason, "collaborator-queued turn inputs");

        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`DELETE FROM orchestration_v2_projection_turn_items WHERE turn_item_id = 'ti-collab-queued'`;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: yhDbPath })));
        const queuedCollabErr = yield* T3CodeMigration.exportToT3Snapshot({
          sourceBaseDir: yhBase,
          sourceStateDir: yhState,
          sourceDbPath: yhDbPath,
          worktreesDir,
          destinationDir: blockedDest,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(queuedCollabErr._tag, "T3MigrationError");
        assert.include(queuedCollabErr.reason, "collaborator-authored runs");

        // Clear queued collaborator run (historical thread.collaboration-updated event stays and must be stripped).
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`DELETE FROM orchestration_v2_projection_runs WHERE run_id = 'run-collab-queued'`;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: yhDbPath })));

        // B3: Path containment checks: ~/.t3, case variant ~/.T3/x, ..export, symlink to ~/.t3, dangling symlink, workflows/ self-copy, userdata.
        const symlinkToT3 = path.join(root, "link-to-t3");
        yield* fs.symlink(t3Base, symlinkToT3);
        const danglingDest = path.join(root, "dangling-dest");
        yield* fs.symlink(path.join(root, "missing-target"), danglingDest);

        const forbiddenDestinations = [
          path.join(t3Base, "userdata"),
          path.join(t3Base, "..export"),
          path.join(symlinkToT3, "nested"),
          danglingDest,
          path.join(yhBase, "workflows"),
          path.join(yhBase, "workflows", "sub"),
          path.join(yhState, "sub"),
          yhBase,
          ...(platform === "darwin" ? [path.join(fakeHome, ".T3", "case-bypass")] : []),
        ];
        for (const badDest of forbiddenDestinations) {
          const err = yield* T3CodeMigration.exportToT3Snapshot({
            sourceBaseDir: yhBase,
            sourceStateDir: yhState,
            sourceDbPath: yhDbPath,
            worktreesDir,
            destinationDir: badDest,
          }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
          assert.equal(err._tag, "T3MigrationError", `Expected refusal for ${badDest}`);
        }

        // Live-safe export while a WAL writer connection stays open on YHcode's DB.
        const exportDir = path.join(yhBase, "exports", "clean-backup");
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

        assert.equal(exported.projectCount, 2);
        assert.equal(exported.threadCount, 2);
        assert.equal(exported.migrationHead, BUILD_MIGRATION_HEAD);

        // B1: Private permissions on exported folder and files.
        const exportedDbPath = path.join(exported.exportDir, "userdata", "statev2.sqlite");
        if (platform !== "win32") {
          assert.equal(NodeFS.statSync(exported.exportDir).mode & 0o777, 0o700);
          assert.equal(
            NodeFS.statSync(path.join(exported.exportDir, "userdata")).mode & 0o777,
            0o700,
          );
          assert.equal(NodeFS.statSync(exportedDbPath).mode & 0o777, 0o600);
          assert.equal(
            NodeFS.statSync(path.join(exported.exportDir, "userdata", "settings.json")).mode &
              0o777,
            0o600,
          );
        }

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

          const collabEvents = yield* sql<{ readonly count: number }>`
            SELECT COUNT(*) AS count
            FROM orchestration_v2_events
            WHERE event_type = 'thread.collaboration-updated'
          `;
          assert.equal(collabEvents[0]?.count, 0);

          for (const table of [
            "auth_sessions",
            "auth_pairing_links",
            "peer_environment_links",
            "scheduled_task_webhook_deliveries",
            "scheduled_task_webhook_pending",
            "scheduled_task_webhook_replay_keys",
            "workflow_hooks",
            "orchestration_v2_effect_outbox",
          ]) {
            const rows = yield* sql<{ readonly count: number }>`
              SELECT COUNT(*) AS count FROM ${sql(table)}
            `;
            assert.equal(rows[0]?.count, 0, `${table} must be empty on export`);
          }

          const ftsRows = yield* sql<{ readonly message_id: string }>`
            SELECT messages.message_id
            FROM orchestration_v2_message_search
            JOIN orchestration_v2_projection_messages AS messages
              ON messages.rowid = orchestration_v2_message_search.rowid
            WHERE orchestration_v2_message_search MATCH '"quantum xylophone"'
          `;
          assert.deepEqual(
            ftsRows.map((row) => row.message_id),
            ["m-kept"],
          );
        }).pipe(
          Effect.provide(NodeSqliteClient.layer({ filename: exportedDbPath, readonly: true })),
        );

        // B6: Fork settings keys and inline secrets stripped on export; symlink skipped.
        const exportedSettings = JSON.parse(
          yield* fs.readFileString(path.join(exported.exportDir, "userdata", "settings.json")),
        ) as Record<string, unknown>;
        assert.isUndefined(exportedSettings.collaboratorSharingEnabled);
        assert.isUndefined(exportedSettings.ownerDisplayName);
        assert.isUndefined(exportedSettings.secretProviders);
        assert.isUndefined(exportedSettings.github);
        assert.isFalse(
          yield* fs.exists(
            path.join(exported.exportDir, "userdata", "attachments", "escape-link.txt"),
          ),
        );

        // B14: Restore instructions preserve environment-id and secrets/ and do not tell users to mv userdata.
        const instructions = yield* fs.readFileString(
          path.join(exported.exportDir, "RESTORE_TO_T3CODE.txt"),
        );
        assert.include(instructions, "Keep `environment-id`, `secrets/`");
        assert.notInclude(instructions, "mv ~/.t3/userdata");
        assert.include(instructions, "%USERPROFILE%");
      }),
  );
});
