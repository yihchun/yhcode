// @effect-diagnostics nodeBuiltinImport:off - tests assert POSIX permissions, symlink behavior, and directory invariance.
import * as NodeFS from "node:fs";

import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, it } from "@effect/vitest";
import {
  MessageId,
  NodeId,
  ProviderDriverKind,
  ProviderInstanceId,
  ProviderSessionId,
  ProviderThreadId,
  ProviderTurnId,
  RunAttemptId,
  RunId,
  ThreadId,
  type OrchestrationV2ThreadProjection,
} from "@t3tools/contracts";
import * as IdAllocator from "@t3tools/provider-core/server/IdAllocator";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as NodeSqliteClient from "@t3tools/shared/nodeSqliteClient";
import * as DateTime from "effect/DateTime";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as SqlClient from "effect/sql/SqlClient";
import * as TestClock from "effect/testing/TestClock";

import * as ServerConfig from "../config.ts";
import * as EffectOutbox from "../orchestration-v2/EffectOutbox.ts";
import * as EffectWorker from "../orchestration-v2/EffectWorker.ts";
import * as EventSink from "../orchestration-v2/EventSink.ts";
import * as ProjectionStore from "../orchestration-v2/ProjectionStore.ts";
import * as ProviderRuntimeRecovery from "../orchestration-v2/ProviderRuntimeRecoveryService.ts";
import { canResumeShellFrom } from "../orchestration-v2/ShellStream.ts";
import * as ServerSettings from "../serverSettings.ts";
import * as DatabaseStorage from "./DatabaseStorage.ts";
import { BUILD_MIGRATION_HEAD } from "./databaseMigrationHead.ts";
import { runMigrations } from "./Migrations.ts";
import * as OrchestrationEventStore from "./OrchestrationEventStore.ts";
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
      INSERT INTO workflow_runs (
        run_id, workflow, version, engine_tag, idempotency_key, title, status, started_at, updated_at, ended_at
      )
      VALUES ('wf-live-1', 'review', 1, 'v1', 'ik-1', 'Live WF', 'running', ${NOW_ISO}, ${NOW_ISO}, NULL)
    `;
    yield* sql`
      INSERT INTO workflow_triggers (trigger_id, next_at) VALUES ('trig-1', ${NOW_ISO})
    `;
    yield* sql`
      INSERT INTO workflow_waits (
        run_id, name, workflow, token, schema_json, opened_at
      )
      VALUES ('wf-live-1', 'approval', 'review', 'wait-tok', '{}', ${NOW_ISO})
    `;
    yield* sql`
      INSERT INTO pending_settle_scripts (thread_id, settled_at) VALUES (${t1}, ${NOW_ISO})
    `;
    yield* sql`
      INSERT INTO orchestration_events (
        event_id, aggregate_kind, stream_id, stream_version, event_type,
        occurred_at, actor_kind, payload_json, metadata_json, application_event_version
      )
      VALUES
        (${`${options.projectPrefix}-ev-1`}, 'project', ${p1}, 1, 'project.created', ${NOW_ISO}, 'server', '{}', '{}', 2),
        (${`${options.projectPrefix}-ev-2`}, 'thread', ${t1}, 1, 'thread.created', ${NOW_ISO}, 'server', '{}', '{}', 2)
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
        INSERT INTO orchestration_events (
          event_id, aggregate_kind, stream_id, stream_version, event_type,
          occurred_at, actor_kind, payload_json, metadata_json, application_event_version
        )
        VALUES ('ev-collab-live', 'thread', ${t1}, 99, 'thread.collaboration-updated', ${NOW_ISO}, 'server', '{"collaboratorId":"collab-1"}', '{}', 2)
      `;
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
        VALUES
          ('run-collab-queued', ${t1}, 1, 'codex', 'queued', ${NOW_ISO}, '{"runtimeModeCeiling":"approval-required"}'),
          ('run-collab-waiting', ${t1}, 2, 'codex', 'waiting', ${NOW_ISO}, '{"runtimeModeCeiling":"auto"}')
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

  // R2-B9: Write JSONC with UTF-8 BOM, comments, trailing commas, and sibling `secret` refs on sensitive: false entries.
  yield* fs.writeFileString(
    path.join(stateDir, "settings.json"),
    `\uFEFF{
  // Hand-edited JSONC comment
  "theme": "ocean",
  "workflowsEnabled": true,
  "guestSharingEnabled": true,
  "collaboratorSharingEnabled": true,
  "ownerDisplayName": "Yihchun",
  "secretProviders": { "op": { "kind": "onepassword", "config": { "token": "op-secret" } } },
  "github": { "token": "ghp_legacy_secret" },
  "bitbucket": { "token": "bb_legacy_secret" },
  "textGenerators": {
    "gen1": { "provider": "openai", "apiKey": "sk-inline-secret", "baseUrl": "https://api.example" },
  },
  "mcpServers": {
    "rawSnippet": {
      "url": "https://mcp.example",
      "headers": { "Authorization": "Bearer inline-mcp-header" },
      "oauth": { "clientId": "cid", "clientSecret": "inline-oauth-secret" },
    },
    "structured": {
      "transport": {
        "type": "stdio",
        "command": "node",
        "env": [
          { "name": "PUBLIC_FLAG", "value": "keep-me", "sensitive": false },
          { "name": "API_TOKEN", "value": "strip-me", "sensitive": true },
          {
            "name": "REF_ENV",
            "value": "",
            "sensitive": false,
            "secret": { "provider": "op", "reference": "op://vault/ref" },
          },
        ],
        "oauth": {
          "clientId": "cid-2",
          "clientSecret": { "provider": "op", "reference": "op://vault/oauth" },
        },
      },
    },
  },
}
`,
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

        // Clear queued collaborator run -> still blocked by waiting collaborator run (R2-B3).
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`DELETE FROM orchestration_v2_projection_runs WHERE run_id = 'run-collab-queued'`;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: yhDbPath })));
        const waitingCollabErr = yield* T3CodeMigration.exportToT3Snapshot({
          sourceBaseDir: yhBase,
          sourceStateDir: yhState,
          sourceDbPath: yhDbPath,
          worktreesDir,
          destinationDir: blockedDest,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(waitingCollabErr._tag, "T3MigrationError");
        assert.include(waitingCollabErr.reason, "collaborator-authored runs");

        // Clear waiting collaborator run (historical thread.collaboration-updated events in both event tables must be stripped).
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`DELETE FROM orchestration_v2_projection_runs WHERE run_id = 'run-collab-waiting'`;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: yhDbPath })));

        // R2-B12: Export refuses an existing empty directory so publish is always a single atomic rename.
        const preExistingEmpty = path.join(root, "existing-empty-export");
        yield* fs.makeDirectory(preExistingEmpty, { recursive: true });
        const existingErr = yield* T3CodeMigration.exportToT3Snapshot({
          sourceBaseDir: yhBase,
          sourceStateDir: yhState,
          sourceDbPath: yhDbPath,
          worktreesDir,
          destinationDir: preExistingEmpty,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(existingErr._tag, "T3MigrationError");
        assert.include(existingErr.reason, "already exists");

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
            FROM orchestration_events
            WHERE event_type = 'thread.collaboration-updated'
          `;
          assert.equal(collabEvents[0]?.count, 0);
          const legacyCollabEvents = yield* sql<{ readonly count: number }>`
            SELECT COUNT(*) AS count
            FROM orchestration_v2_events
            WHERE event_type = 'thread.collaboration-updated'
          `;
          assert.equal(legacyCollabEvents[0]?.count, 0);

          for (const table of [
            "auth_sessions",
            "auth_pairing_links",
            "peer_environment_links",
            "scheduled_task_webhook_deliveries",
            "scheduled_task_webhook_pending",
            "scheduled_task_webhook_replay_keys",
            "workflow_hooks",
            "workflow_waits",
            "workflow_triggers",
            "pending_settle_scripts",
            "orchestration_v2_effect_outbox",
          ]) {
            const rows = yield* sql<{ readonly count: number }>`
              SELECT COUNT(*) AS count FROM ${sql(table)}
            `;
            assert.equal(rows[0]?.count, 0, `${table} must be empty on export`);
          }

          const liveWorkflows = yield* sql<{ readonly count: number }>`
            SELECT COUNT(*) AS count FROM workflow_runs WHERE ended_at IS NULL
          `;
          assert.equal(liveWorkflows[0]?.count, 0);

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

        // B14 & R2-B11: Restore instructions preserve environment-id and secrets/ and back up WAL/SHM before deleting them.
        const instructions = yield* fs.readFileString(
          path.join(exported.exportDir, "RESTORE_TO_T3CODE.txt"),
        );
        assert.include(instructions, "Keep `environment-id`, `secrets/`");
        assert.include(instructions, "statev2.sqlite-wal");
        assert.include(instructions, "After backing them up, delete any `statev2.sqlite-wal`");
        assert.notInclude(instructions, "mv ~/.t3/userdata");
        assert.include(instructions, "%USERPROFILE%");
      }),
  );

  it.effect(
    "handles Round 2 invariants: equal-cursor watermark, startup continuation suppression, migration-89 thumbprint preservation, mid-swap crash recovery, empty migration rejection, path containment, JSONC secret refs, overwrite TOCTOU, and offline uncheckpointed WAL zero-touch",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const root = yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-r2-" });
        const fakeHome = path.join(root, "home");
        const t3Base = path.join(fakeHome, ".t3");
        const t3State = path.join(t3Base, "userdata");
        const t3DbPath = path.join(t3State, "statev2.sqlite");
        const yhBase = path.join(fakeHome, ".yhcode");
        const yhState = path.join(yhBase, "userdata");
        const yhDbPath = path.join(yhState, "statev2.sqlite");
        const externalSecret = path.join(root, "outside.txt");
        yield* fs.writeFileString(externalSecret, "outside");

        // R2-B7: validateImportPaths rejects targetStateDir nested inside sourceBase (e.g. ~/.t3/workflows).
        yield* seedCompanionFiles(t3Base, externalSecret);
        yield* seedRealSchemaDatabase(t3DbPath, { projectPrefix: "t3", threadPrefix: "t3" });
        const workflowOverlapErr = yield* T3CodeMigration.validateImportPaths({
          targetBaseDir: yhBase,
          targetStateDir: path.join(t3Base, "workflows"),
          sourcePath: t3Base,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(workflowOverlapErr._tag, "T3MigrationError");

        // R2-B1 (equal cursor), R2-B2 (startup recovery suppression), and R2-B9 (JSONC + secret refs).
        yield* fs.makeDirectory(yhState, { recursive: true });
        yield* seedRealSchemaDatabase(yhDbPath, { projectPrefix: "yh", threadPrefix: "yh" });
        yield* T3CodeMigration.importFromT3Offline({
          targetBaseDir: yhBase,
          targetStateDir: yhState,
          overwrite: true,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome));

        // Verify R2-B9: JSONC settings with BOM/comments/trailing commas parsed, secret refs stripped, workflowsEnabled = false.
        const importedSettings = JSON.parse(
          yield* fs.readFileString(path.join(yhState, "settings.json")),
        ) as {
          readonly theme?: string;
          readonly workflowsEnabled?: boolean;
          readonly mcpServers?: {
            readonly structured?: {
              readonly transport?: {
                readonly env?: ReadonlyArray<Record<string, unknown>>;
                readonly oauth?: Record<string, unknown>;
              };
            };
          };
        };
        assert.equal(importedSettings.theme, "ocean");
        assert.equal(importedSettings.workflowsEnabled, false);
        const refEnv = importedSettings.mcpServers?.structured?.transport?.env?.find(
          (entry) => entry.name === "REF_ENV",
        );
        assert.isDefined(refEnv);
        assert.equal(refEnv?.value, "");
        assert.isUndefined(refEnv?.secret);
        assert.equal(importedSettings.mcpServers?.structured?.transport?.oauth?.clientSecret, "");

        // Verify R2-B1: Real orchestration_events head was 2 on BOTH old YHcode and imported T3 Code;
        // watermark strictly exceeds 2 so pre-import cursor 2 cannot resume without a fresh snapshot.
        yield* Effect.gen(function* () {
          const events = yield* OrchestrationEventStore.OrchestrationEventStore;
          const sql = yield* SqlClient.SqlClient;
          const head = yield* events.latestApplicationSequence;
          assert.isAbove(head, 2);
          assert.isFalse(yield* canResumeShellFrom(events, 2, head));
          assert.isTrue(yield* canResumeShellFrom(events, head, head));

          const metaRows = yield* sql<{
            readonly projection_name: string;
            readonly schema_version: number;
            readonly last_sequence: number;
          }>`
            SELECT projection_name, schema_version, last_sequence
            FROM orchestration_v2_projection_metadata
            WHERE projection_name IN (
              ${OrchestrationEventStore.EVENT_LOG_PRUNED_THROUGH},
              ${OrchestrationEventStore.EVENT_LOG_IMPORT_WATERMARK},
              ${OrchestrationEventStore.SKIP_STARTUP_CONTINUATION_METADATA_KEY}
            )
          `;
          assert.equal(metaRows.length, 3);
          for (const row of metaRows) {
            assert.equal(
              row.schema_version,
              ProjectionStore.ORCHESTRATION_V2_PROJECTION_SCHEMA_VERSION,
            );
          }

          // Verify R2-B2: pending_settle_scripts, active workflow_runs, workflow_waits, workflow_triggers cleared.
          const settleRows = yield* sql<{ readonly count: number }>`
            SELECT COUNT(*) AS count FROM pending_settle_scripts
          `;
          assert.equal(settleRows[0]?.count, 0);
          const liveWf = yield* sql<{ readonly count: number }>`
            SELECT COUNT(*) AS count FROM workflow_runs WHERE ended_at IS NULL
          `;
          assert.equal(liveWf[0]?.count, 0);
          const wfTriggers = yield* sql<{ readonly count: number }>`
            SELECT COUNT(*) AS count FROM workflow_triggers
          `;
          assert.equal(wfTriggers[0]?.count, 0);
          const pendingOutbox = yield* sql<{ readonly count: number }>`
            SELECT COUNT(*) AS count FROM orchestration_v2_effect_outbox WHERE status IN ('pending', 'running')
          `;
          assert.equal(pendingOutbox[0]?.count, 0);
        }).pipe(
          Effect.provide(
            OrchestrationEventStore.layer.pipe(
              Layer.provideMerge(NodeSqliteClient.layer({ filename: yhDbPath })),
            ),
          ),
        );

        // Verify R2-B2: First boot ProviderRuntimeRecoveryService.recover suppresses continuation on imported live run,
        // and consumes the one-shot marker so a subsequent restart DOES allow continuation.
        const liveThreadId = ThreadId.make("t3-t1");
        const liveRunId = RunId.make("run-imported-live");
        const liveAttemptId = RunAttemptId.make("attempt-imported-live");
        const liveSessionId = ProviderSessionId.make("sess-imported-live");
        const liveProviderThreadId = ProviderThreadId.make("pt-imported-live");
        const liveProviderInstanceId = ProviderInstanceId.make("codex");
        const liveDriver = ProviderDriverKind.make("codex");
        const liveNow = DateTime.makeUnsafe(NOW_ISO);
        const liveProjection = {
          thread: {
            id: liveThreadId,
            projectId: "t3-p1",
            providerInstanceId: liveProviderInstanceId,
            archivedAt: null,
            deletedAt: null,
            lineage: { parentThreadId: null, relationshipToParent: null },
            forkedFrom: null,
          },
          runtimeRequests: [],
          providerSessions: [
            {
              id: liveSessionId,
              driver: liveDriver,
              providerInstanceId: liveProviderInstanceId,
              status: "running",
            },
          ],
          providerThreads: [
            {
              id: liveProviderThreadId,
              appThreadId: liveThreadId,
              ownerNodeId: null,
              driver: liveDriver,
              providerInstanceId: liveProviderInstanceId,
              providerSessionId: liveSessionId,
              nativeThreadRef: {
                driver: liveDriver,
                nativeId: "native-imported-live",
                strength: "strong",
              },
              status: "active",
            },
          ],
          providerTurns: [
            {
              id: ProviderTurnId.make("turn-1"),
              runAttemptId: liveAttemptId,
              providerThreadId: liveProviderThreadId,
              status: "running",
            },
          ],
          runs: [
            {
              id: liveRunId,
              threadId: liveThreadId,
              ordinal: 1,
              providerInstanceId: liveProviderInstanceId,
              modelSelection: { instanceId: liveProviderInstanceId, model: "gpt-6" },
              providerThreadId: liveProviderThreadId,
              activeAttemptId: liveAttemptId,
              userMessageId: MessageId.make("msg-1"),
              status: "running",
              requestedAt: liveNow,
              completedAt: null,
            },
          ],
          attempts: [{ id: liveAttemptId, runId: liveRunId, status: "running" }],
          nodes: [{ id: NodeId.make("node-1"), runId: liveRunId, status: "running" }],
          subagents: [],
          messages: [],
          turnItems: [],
        } as unknown as OrchestrationV2ThreadProjection;

        const hasSkipMarker = Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const rows = yield* sql<{ readonly count: number }>`
            SELECT COUNT(*) AS count
            FROM orchestration_v2_projection_metadata
            WHERE projection_name = ${OrchestrationEventStore.SKIP_STARTUP_CONTINUATION_METADATA_KEY}
          `;
          return (rows[0]?.count ?? 0) > 0;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: yhDbPath, readonly: true })));

        assert.isTrue(yield* hasSkipMarker);

        const committedEffectsPerBoot: Array<ReadonlyArray<string>> = [];
        const runRecoveryBoot = Effect.gen(function* () {
          let bootEffects: Array<string> = [];
          const layer = ProviderRuntimeRecovery.layer.pipe(
            Layer.provide(ServerSettings.layerTest({ continueThreadsAfterServerUpdate: true })),
            Layer.provide(
              Layer.mergeAll(
                Layer.mock(ProjectionStore.ProjectionStoreV2)({
                  getRecoveryThreadIds: () => Effect.succeed([liveThreadId]),
                  getRuntimeRecoveryProjection: () => Effect.succeed(liveProjection),
                  getThreadRecords: () =>
                    Effect.succeed({ providerTurns: [], turnItems: [] } as never),
                  getMessagesById: () => Effect.succeed(new Map()),
                }),
                Layer.mock(EventSink.EventSinkV2)({
                  commitCommand: (input) => {
                    bootEffects = (input.effects ?? []).map((effect) => effect.request.type);
                    return Effect.succeed({ committed: true, cancelledEffectCount: 0 } as never);
                  },
                }),
                IdAllocator.layer,
                Layer.mock(EffectWorker.OrchestrationEffectWorkerV2)({
                  runRecoveryOnce: Effect.succeed(false),
                }),
                Layer.mock(EffectOutbox.EffectOutboxV2)({
                  get: () => Effect.succeedNone,
                  reconcileAfterProcessLoss: Effect.succeed({ requeued: 0, cancelled: 0 }),
                  listByCommandId: () => Effect.succeed([]),
                }),
              ),
            ),
          );
          yield* Effect.flatMap(
            ProviderRuntimeRecovery.ProviderRuntimeRecoveryService,
            (recovery) => recovery.recover,
          ).pipe(Effect.provide(layer));
          committedEffectsPerBoot.push(bootEffects);
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: yhDbPath })));

        yield* runRecoveryBoot;
        assert.deepEqual(committedEffectsPerBoot[0], []);
        assert.isFalse(yield* hasSkipMarker);
        yield* runRecoveryBoot;
        assert.include(committedEffectsPerBoot[1] ?? [], "provider-runtime.continue");

        // R2-B5: Reject DB with required tables present but empty effect_sql_migrations.
        const badRoot = path.join(root, "bad-empty-migrations");
        const badState = path.join(badRoot, "userdata");
        const badDbPath = path.join(badState, "statev2.sqlite");
        yield* fs.makeDirectory(badState, { recursive: true });
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`CREATE TABLE effect_sql_migrations (migration_id INTEGER PRIMARY KEY, name TEXT NOT NULL)`;
          yield* sql`CREATE TABLE projection_projects (project_id TEXT PRIMARY KEY, deleted_at TEXT)`;
          yield* sql`CREATE TABLE orchestration_v2_projection_threads (thread_id TEXT PRIMARY KEY, deleted_at TEXT)`;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: badDbPath })));
        const emptyMigErr = yield* T3CodeMigration.importFromT3Offline({
          targetBaseDir: path.join(root, "empty-mig-target"),
          targetStateDir: path.join(root, "empty-mig-target", "userdata"),
          sourcePath: badRoot,
          overwrite: true,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fakeHome), Effect.flip);
        assert.equal(emptyMigErr._tag, "T3MigrationError");
        assert.include(emptyMigErr.reason, "missing required V2 migration history");

        // R2-B6: Importing an older migration-89 DB upgrades staged DB & preserves YHcode proof_key_thumbprint.
        const m89Home = path.join(root, "home-m89");
        const m89T3Base = path.join(m89Home, ".t3");
        const m89T3State = path.join(m89T3Base, "userdata");
        const m89T3Db = path.join(m89T3State, "statev2.sqlite");
        const m89YhBase = path.join(m89Home, ".yhcode");
        const m89YhState = path.join(m89YhBase, "userdata");
        const m89YhDb = path.join(m89YhState, "statev2.sqlite");
        yield* fs.makeDirectory(m89T3State, { recursive: true });
        yield* fs.makeDirectory(m89YhState, { recursive: true });

        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`PRAGMA journal_mode = WAL`;
          yield* runMigrations({ toMigrationInclusive: 89 });
          yield* sql`
            INSERT INTO projection_projects (project_id, title, workspace_root, scripts_json, created_at, updated_at, deleted_at)
            VALUES ('old-p1', 'Legacy', '/tmp/legacy', '[]', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: m89T3Db })));

        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`PRAGMA journal_mode = WAL`;
          yield* runMigrations();
          yield* sql`
            INSERT INTO auth_sessions (
              session_id, subject, scopes, method, issued_at, expires_at, revoked_at, proof_key_thumbprint
            )
            VALUES (
              'yh-thumb-sess', 'owner', '["*"]', 'bootstrap', ${NOW_ISO}, '2027-01-01T00:00:00.000Z', NULL, 'thumb-keep-me'
            )
          `;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: m89YhDb })));

        const m89Config = {
          ...(yield* ServerConfig.ServerConfig.pipe(
            Effect.provide(ServerConfig.layerTest(root, { prefix: "t3-mig-m89-cfg-" })),
          )),
          baseDir: m89YhBase,
          stateDir: m89YhState,
          dbPath: m89YhDb,
          worktreesDir: path.join(m89YhBase, "worktrees"),
        };
        const m89Restart = yield* Deferred.make<void>();
        yield* Effect.gen(function* () {
          const migration = yield* T3CodeMigration.T3CodeMigration;
          const res = yield* migration.requestImportFromT3({ overwrite: true });
          assert.equal(res.restarting, true);
          yield* TestClock.adjust("500 millis");
          yield* Deferred.await(m89Restart);
        }).pipe(
          Effect.provide(
            T3CodeMigration.layer.pipe(
              Layer.provide(NodeSqliteClient.layer({ filename: m89YhDb })),
              Layer.provide(Layer.succeed(ServerConfig.ServerConfig, m89Config)),
              Layer.provide(
                Layer.succeed(
                  DatabaseStorage.ServerRestart,
                  Deferred.succeed(m89Restart, undefined).pipe(Effect.asVoid),
                ),
              ),
              Layer.provide(Layer.succeed(HostProcess.HomeDirectory, m89Home)),
            ),
          ),
        );
        yield* T3CodeMigration.runRequestedImport(m89YhState, m89YhBase);

        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const headRows = yield* sql<{ readonly head: number }>`
            SELECT MAX(migration_id) AS head FROM effect_sql_migrations
          `;
          assert.equal(headRows[0]?.head, BUILD_MIGRATION_HEAD);
          const sessions = yield* sql<{
            readonly session_id: string;
            readonly proof_key_thumbprint: string | null;
          }>`SELECT session_id, proof_key_thumbprint FROM auth_sessions`;
          assert.deepEqual(sessions, [
            { session_id: "yh-thumb-sess", proof_key_thumbprint: "thumb-keep-me" },
          ]);
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: m89YhDb, readonly: true })));

        // R2-B7: RPC export symlink escape is refused.
        const escapeTarget = path.join(root, "escape-external-empty");
        yield* fs.makeDirectory(escapeTarget, { recursive: true });
        yield* fs.makeDirectory(path.join(m89YhBase, "exports"), { recursive: true });
        yield* fs.symlink(escapeTarget, path.join(m89YhBase, "exports", "escape"));
        const rpcEscapeErr = yield* Effect.gen(function* () {
          const migration = yield* T3CodeMigration.T3CodeMigration;
          return yield* migration.exportToT3({ folderName: "escape" });
        }).pipe(
          Effect.provide(
            T3CodeMigration.layer.pipe(
              Layer.provide(NodeSqliteClient.layer({ filename: m89YhDb })),
              Layer.provide(Layer.succeed(ServerConfig.ServerConfig, m89Config)),
              Layer.provide(Layer.succeed(DatabaseStorage.ServerRestart, null)),
              Layer.provide(Layer.succeed(HostProcess.HomeDirectory, m89Home)),
            ),
          ),
          Effect.flip,
        );
        assert.equal(rpcEscapeErr._tag, "T3MigrationError");
        assert.deepEqual(NodeFS.readdirSync(escapeTarget), []);

        // R2-B10: overwrite: false TOCTOU re-check under apply lock.
        const toctouHome = path.join(root, "home-toctou");
        const toctouT3Base = path.join(toctouHome, ".t3");
        const toctouT3State = path.join(toctouT3Base, "userdata");
        const toctouT3Db = path.join(toctouT3State, "statev2.sqlite");
        const toctouYhBase = path.join(toctouHome, ".yhcode");
        const toctouYhState = path.join(toctouYhBase, "userdata");
        const toctouYhDb = path.join(toctouYhState, "statev2.sqlite");
        yield* fs.makeDirectory(toctouT3State, { recursive: true });
        yield* fs.makeDirectory(toctouYhState, { recursive: true });
        yield* seedRealSchemaDatabase(toctouT3Db, { projectPrefix: "t3", threadPrefix: "t3" });
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`PRAGMA journal_mode = WAL`;
          yield* runMigrations();
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: toctouYhDb })));

        const toctouConfig = {
          ...(yield* ServerConfig.ServerConfig.pipe(
            Effect.provide(ServerConfig.layerTest(root, { prefix: "t3-mig-toctou-cfg-" })),
          )),
          baseDir: toctouYhBase,
          stateDir: toctouYhState,
          dbPath: toctouYhDb,
          worktreesDir: path.join(toctouYhBase, "worktrees"),
        };
        const toctouRestart = yield* Deferred.make<void>();
        yield* Effect.gen(function* () {
          const migration = yield* T3CodeMigration.T3CodeMigration;
          const res = yield* migration.requestImportFromT3({ overwrite: false });
          assert.equal(res.restarting, true);
          yield* TestClock.adjust("500 millis");
          yield* Deferred.await(toctouRestart);
        }).pipe(
          Effect.provide(
            T3CodeMigration.layer.pipe(
              Layer.provide(NodeSqliteClient.layer({ filename: toctouYhDb })),
              Layer.provide(Layer.succeed(ServerConfig.ServerConfig, toctouConfig)),
              Layer.provide(
                Layer.succeed(
                  DatabaseStorage.ServerRestart,
                  Deferred.succeed(toctouRestart, undefined).pipe(Effect.asVoid),
                ),
              ),
              Layer.provide(Layer.succeed(HostProcess.HomeDirectory, toctouHome)),
            ),
          ),
        );
        // Simulate a project created after staging but before shutdown apply.
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`
            INSERT INTO projection_projects (project_id, title, workspace_root, scripts_json, created_at, updated_at, deleted_at)
            VALUES ('new-yh-project', 'Created During Staging', '/tmp/new', '[]', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: toctouYhDb })));

        yield* T3CodeMigration.runRequestedImport(toctouYhState, toctouYhBase);
        assert.isTrue(yield* fs.exists(path.join(toctouYhState, "t3-import-failed")));
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const rows = yield* sql<{ readonly project_id: string }>`
            SELECT project_id FROM projection_projects
          `;
          assert.deepEqual(
            rows.map((r) => r.project_id),
            ["new-yh-project"],
          );
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: toctouYhDb, readonly: true })));

        // R2-B4: Mid-swap crash recovery completes remaining companions without false failure.
        const crashBase = path.join(root, "crash-recovery");
        const crashState = path.join(crashBase, "userdata");
        const crashStage = path.join(crashState, ".t3-import-staging-midcrash");
        const crashBackup = path.join(crashState, "pre-t3-import-20261001-abcdef");
        yield* fs.makeDirectory(path.join(crashStage, "userdata", "attachments"), {
          recursive: true,
        });
        yield* fs.makeDirectory(path.join(crashBackup, "userdata"), { recursive: true });
        // Simulate DB already swapped into target, while staged settings.json + attachments/ remain in staging.
        yield* fs.writeFileString(path.join(crashState, "statev2.sqlite"), "swapped-db");
        yield* fs.writeFileString(path.join(crashBackup, "userdata", "statev2.sqlite"), "old-db");
        yield* fs.writeFileString(
          path.join(crashStage, "userdata", "settings.json"),
          '{"theme":"recovered"}\n',
        );
        yield* fs.writeFileString(
          path.join(crashStage, "userdata", "attachments", "a.txt"),
          "recovered-attachment",
        );
        yield* fs.writeFileString(
          path.join(crashState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: crashStage,
            requestedAt: 1,
            overwrite: true,
            attempts: 1,
            backupDir: crashBackup,
            phase: "swapping",
          }),
        );
        yield* T3CodeMigration.runRequestedImport(crashState, crashBase, { onStartup: true });
        assert.isFalse(yield* fs.exists(path.join(crashState, "t3-import-requested.json")));
        assert.isFalse(yield* fs.exists(path.join(crashState, "t3-import-failed")));
        assert.isFalse(yield* fs.exists(crashStage));
        assert.equal(
          yield* fs.readFileString(path.join(crashState, "statev2.sqlite")),
          "swapped-db",
        );
        assert.include(
          yield* fs.readFileString(path.join(crashState, "settings.json")),
          "recovered",
        );
        assert.equal(
          yield* fs.readFileString(path.join(crashState, "attachments", "a.txt")),
          "recovered-attachment",
        );
        assert.equal(
          yield* fs.readFileString(path.join(crashBackup, "userdata", "statev2.sqlite")),
          "old-db",
        );

        // R2-B11: Offline uncheckpointed WAL DB (non-empty -wal, NO -shm) creates ZERO files in ~/.t3.
        const walHome = path.join(root, "home-offline-wal");
        const walT3Base = path.join(walHome, ".t3");
        const walT3State = path.join(walT3Base, "userdata");
        const walT3Db = path.join(walT3State, "statev2.sqlite");
        const walYhBase = path.join(walHome, ".yhcode");
        const walYhState = path.join(walYhBase, "userdata");
        yield* fs.makeDirectory(walT3State, { recursive: true });
        yield* seedRealSchemaDatabase(walT3Db, {
          projectPrefix: "walbase",
          threadPrefix: "walbase",
        });

        // Write a new project while disabling autocheckpoint, then snapshot db + -wal into an unclean offline state (no -shm).
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`PRAGMA wal_autocheckpoint = 0`;
          yield* sql`
            INSERT INTO projection_projects (project_id, title, workspace_root, scripts_json, created_at, updated_at, deleted_at)
            VALUES ('wal-unflushed', 'In WAL Only', '/tmp/wal-only', '[]', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
          // Copy db + -wal while connection still holds unflushed WAL frames, then drop -shm so directory simulates unclean exit.
          NodeFS.copyFileSync(walT3Db, `${walT3Db}.copy`);
          NodeFS.copyFileSync(`${walT3Db}-wal`, `${walT3Db}-wal.copy`);
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: walT3Db })));
        NodeFS.rmSync(`${walT3Db}-wal`, { force: true });
        NodeFS.rmSync(`${walT3Db}-shm`, { force: true });
        NodeFS.renameSync(`${walT3Db}.copy`, walT3Db);
        NodeFS.renameSync(`${walT3Db}-wal.copy`, `${walT3Db}-wal`);
        assert.isAbove(NodeFS.statSync(`${walT3Db}-wal`).size, 0);
        assert.isFalse(NodeFS.existsSync(`${walT3Db}-shm`));

        const beforeWalEntries = NodeFS.readdirSync(walT3State).sort();
        const walConfig = {
          ...(yield* ServerConfig.ServerConfig.pipe(
            Effect.provide(ServerConfig.layerTest(root, { prefix: "t3-mig-wal-cfg-" })),
          )),
          baseDir: walYhBase,
          stateDir: walYhState,
          dbPath: path.join(walYhState, "statev2.sqlite"),
          worktreesDir: path.join(walYhBase, "worktrees"),
        };
        const walStatus = yield* Effect.gen(function* () {
          const migration = yield* T3CodeMigration.T3CodeMigration;
          return yield* migration.getImportStatus;
        }).pipe(
          Effect.provide(
            T3CodeMigration.layer.pipe(
              Layer.provide(NodeSqliteClient.layer({ filename: ":memory:" })),
              Layer.provide(ServerConfig.layer(walConfig)),
              Layer.provide(Layer.succeed(DatabaseStorage.ServerRestart, null)),
              Layer.provide(Layer.succeed(HostProcess.HomeDirectory, walHome)),
            ),
          ),
        );
        assert.equal(walStatus.available, true);
        assert.equal(walStatus.projectCount, 3);
        assert.deepEqual(NodeFS.readdirSync(walT3State).sort(), beforeWalEntries);

        const walImported = yield* T3CodeMigration.importFromT3Offline({
          targetBaseDir: walYhBase,
          targetStateDir: walYhState,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, walHome));
        assert.equal(walImported.projectCount, 3);
        assert.deepEqual(NodeFS.readdirSync(walT3State).sort(), beforeWalEntries);
      }),
  );
});
