// @effect-diagnostics nodeBuiltinImport:off - tests assert POSIX permissions, symlink behavior, and directory invariance.
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";

import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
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
  WorkflowStep,
  type OrchestrationV2ThreadProjection,
} from "@t3tools/contracts";
import * as IdAllocator from "@t3tools/provider-core/server/IdAllocator";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as NodeSqliteClient from "@t3tools/shared/nodeSqliteClient";
import * as DateTime from "effect/DateTime";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import * as SqlClient from "effect/sql/SqlClient";
import * as TestClock from "effect/testing/TestClock";

import * as ServerConfig from "../config.ts";
import { CodexProviderCapabilitiesV2 } from "../orchestration-v2/Adapters/CodexAdapterV2.ts";
import * as EffectOutbox from "../orchestration-v2/EffectOutbox.ts";
import * as EffectWorker from "../orchestration-v2/EffectWorker.ts";
import * as EventSink from "../orchestration-v2/EventSink.ts";
import * as ProjectionStore from "../orchestration-v2/ProjectionStore.ts";
import * as ProviderRuntimeRecovery from "../orchestration-v2/ProviderRuntimeRecoveryService.ts";
import { canResumeShellFrom } from "../orchestration-v2/ShellStream.ts";
import { limitRecoveryCommand } from "../orchestration-v2/UsageLimitRecoveryWorker.ts";
import * as ServerSettings from "../serverSettings.ts";
import * as MilestoneHub from "../milestones/MilestoneHub.ts";
import { END_STEP } from "../workflows/workflow.ts";
import * as WorkflowStore from "../workflows/WorkflowStore.ts";
import * as DatabaseStorage from "./DatabaseStorage.ts";
import { BUILD_MIGRATION_HEAD } from "./databaseMigrationHead.ts";
import { runMigrations } from "./Migrations.ts";
import * as OrchestrationEventStore from "./OrchestrationEventStore.ts";
import * as T3CodeMigration from "./T3CodeMigration.ts";

const NOW_ISO = "2026-10-01T12:00:00.000Z";

const encodeWorkflowStepExit = Schema.encodeUnknownExit(WorkflowStep);

const runAbortedWriteAllToHandleCheck = async (): Promise<{
  readonly aborted: boolean;
  readonly writes: number;
}> => {
  const abortController = new AbortController();
  let writes = 0;
  try {
    await T3CodeMigration.writeAllToHandle(
      {
        write: async (_buf, _off, _len) => {
          writes += 1;
          abortController.abort();
          return { bytesWritten: 4 };
        },
      },
      Buffer.from("0123456789abcdef"),
      16,
      abortController.signal,
    );
    return { aborted: false, writes };
  } catch (cause) {
    return {
      aborted: cause instanceof Error && cause.message.includes("aborted"),
      writes,
    };
  }
};

const stepRowToWorkflowStep = (step: WorkflowStore.StepRow) => ({
  name: step.name,
  kind: step.kind,
  status: step.status,
  attempts: Number(step.attempts),
  detail: step.detail,
  threadId: step.thread_id,
  environmentId: step.environment_id,
  result: step.result_json === null ? null : WorkflowStore.jsonValue(step.result_json),
  said: step.said,
  ...(step.ahead === null ? {} : { ahead: Number(step.ahead) }),
  startedAt: step.started_at,
  endedAt: step.ended_at,
});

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
        const root = yield* fs.realPath(
          yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-import-" }),
        );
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
        const root = yield* fs.realPath(
          yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-rpc-" }),
        );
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
        const root = yield* fs.realPath(
          yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-export-" }),
        );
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
        const root = yield* fs.realPath(
          yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-r2-" }),
        );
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

  it.effect(
    "handles Round 3 invariants: fail-closed swapping journal, short-write draining, workflow onEnd/PR-watch/limit-recovery/fallback-settings/export-session safety, per-thread watermark, target DB leaf guards, legacy overwrite default, and non-secret env preservation",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const root = yield* fs.realPath(
          yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-r3-" }),
        );

        // R3-B2: Short-write draining for both async and sync writers, plus zero-byte progress failure.
        const payload = Buffer.from("0123456789", "utf8");
        const asyncChunks: Array<Buffer> = [];
        yield* Effect.promise(() =>
          T3CodeMigration.writeAllToHandle(
            {
              write: async (buf, offset, length) => {
                const n = Math.min(3, length);
                asyncChunks.push(Buffer.from(buf.subarray(offset, offset + n)));
                return { bytesWritten: n };
              },
            },
            payload,
            payload.length,
          ),
        );
        assert.equal(Buffer.concat(asyncChunks).toString("utf8"), "0123456789");

        const syncChunks: Array<Buffer> = [];
        T3CodeMigration.writeAllToFdSync(0, payload, payload.length, (_fd, buf, offset, length) => {
          const n = Math.min(4, length);
          syncChunks.push(Buffer.from(buf.subarray(offset, offset + n)));
          return n;
        });
        assert.equal(Buffer.concat(syncChunks).toString("utf8"), "0123456789");

        assert.throws(() => T3CodeMigration.writeAllToFdSync(0, payload, payload.length, () => 0));

        // R3-B1: Swapping journal at max attempts with missing targetDbPath MUST fail loudly and keep journal + backup intact.
        const stuckBase = path.join(root, "stuck-swap");
        const stuckState = path.join(stuckBase, "userdata");
        const stuckStage = path.join(stuckState, ".t3-import-staging-stuck");
        const stuckBackup = path.join(stuckState, "pre-t3-import-20261001-123456");
        yield* fs.makeDirectory(path.join(stuckStage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(path.join(stuckBackup, "userdata"), { recursive: true });
        yield* fs.writeFileString(path.join(stuckStage, "userdata", "statev2.sqlite"), "staged-db");
        yield* fs.writeFileString(
          path.join(stuckBackup, "userdata", "statev2.sqlite"),
          "original-db",
        );
        yield* fs.writeFileString(
          path.join(stuckState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: stuckStage,
            requestedAt: 1,
            overwrite: true,
            attempts: 2,
            backupDir: stuckBackup,
            phase: "swapping",
          }),
        );
        const stuckErr = yield* T3CodeMigration.runRequestedImport(stuckState, stuckBase, {
          onStartup: true,
        }).pipe(Effect.flip);
        assert.equal(stuckErr._tag, "T3MigrationError");
        assert.include(stuckErr.reason, stuckBackup);
        assert.include(stuckErr.reason, path.join(stuckState, "t3-import-requested.json"));
        assert.isTrue(yield* fs.exists(path.join(stuckState, "t3-import-requested.json")));
        assert.isTrue(yield* fs.exists(stuckBackup));
        assert.isTrue(yield* fs.exists(stuckStage));

        // R3-B1: Corrupt request marker when target DB exists is cleared cleanly with a failure notice.
        const corruptBase = path.join(root, "corrupt-marker");
        const corruptState = path.join(corruptBase, "userdata");
        yield* fs.makeDirectory(corruptState, { recursive: true });
        yield* fs.writeFileString(path.join(corruptState, "statev2.sqlite"), "intact-db");
        yield* fs.writeFileString(path.join(corruptState, "t3-import-requested.json"), "{not-json");
        yield* T3CodeMigration.runRequestedImport(corruptState, corruptBase, { onStartup: true });
        assert.isFalse(yield* fs.exists(path.join(corruptState, "t3-import-requested.json")));
        assert.isTrue(yield* fs.exists(path.join(corruptState, "t3-import-failed")));

        // R3-B5: Symlink and hard-link target DB leaves aliasing ~/.t3 are rejected before any checkpoint.
        const aliasHome = path.join(root, "home-alias");
        const aliasT3Base = path.join(aliasHome, ".t3");
        const aliasT3State = path.join(aliasT3Base, "userdata");
        const aliasT3Db = path.join(aliasT3State, "statev2.sqlite");
        yield* fs.makeDirectory(aliasT3State, { recursive: true });
        yield* seedRealSchemaDatabase(aliasT3Db, { projectPrefix: "t3", threadPrefix: "t3" });

        const symYhBase = path.join(aliasHome, ".yh-symlink-db");
        const symYhState = path.join(symYhBase, "userdata");
        yield* fs.makeDirectory(symYhState, { recursive: true });
        yield* fs.symlink(aliasT3Db, path.join(symYhState, "statev2.sqlite"));
        const symErr = yield* T3CodeMigration.validateImportPaths({
          targetBaseDir: symYhBase,
          targetStateDir: symYhState,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, aliasHome), Effect.flip);
        assert.equal(symErr._tag, "T3MigrationError");
        assert.include(symErr.reason, "symlink");

        const hardYhBase = path.join(aliasHome, ".yh-hardlink-db");
        const hardYhState = path.join(hardYhBase, "userdata");
        yield* fs.makeDirectory(hardYhState, { recursive: true });
        NodeFS.linkSync(aliasT3Db, path.join(hardYhState, "statev2.sqlite"));
        const hardErr = yield* T3CodeMigration.validateImportPaths({
          targetBaseDir: hardYhBase,
          targetStateDir: hardYhState,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, aliasHome), Effect.flip);
        assert.equal(hardErr._tag, "T3MigrationError");
        assert.include(hardErr.reason, "aliases");

        // R3-B7: Legacy marker omitting `overwrite` defaults to `false` and refuses replacing non-empty target.
        const legacyBase = path.join(root, "legacy-marker");
        const legacyState = path.join(legacyBase, "userdata");
        const legacyDb = path.join(legacyState, "statev2.sqlite");
        const legacyStage = path.join(legacyState, ".t3-import-staging-legacy");
        yield* fs.makeDirectory(path.join(legacyStage, "userdata"), { recursive: true });
        yield* seedRealSchemaDatabase(legacyDb, { projectPrefix: "keep", threadPrefix: "keep" });
        yield* seedRealSchemaDatabase(path.join(legacyStage, "userdata", "statev2.sqlite"), {
          projectPrefix: "incoming",
          threadPrefix: "incoming",
        });
        yield* fs.writeFileString(
          path.join(legacyState, "t3-import-requested.json"),
          JSON.stringify({ stagingDir: legacyStage, requestedAt: 1 }),
        );
        yield* T3CodeMigration.runRequestedImport(legacyState, legacyBase);
        assert.isTrue(yield* fs.exists(path.join(legacyState, "t3-import-failed")));
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const rows = yield* sql<{ readonly project_id: string }>`
            SELECT project_id FROM projection_projects WHERE deleted_at IS NULL ORDER BY project_id
          `;
          assert.deepEqual(
            rows.map((r) => r.project_id),
            ["keep-p1", "keep-p2"],
          );
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: legacyDb, readonly: true })));

        // R3-B3 (3a, 3b, 3c, 3d, 3e), R3-B4 (per-thread equal cursor), R3-B7 (requestId -> lastAppliedRequestId), R3-NB2.
        const fullHome = path.join(root, "home-r3-full");
        const fullT3Base = path.join(fullHome, ".t3");
        const fullT3State = path.join(fullT3Base, "userdata");
        const fullT3Db = path.join(fullT3State, "statev2.sqlite");
        const fullYhBase = path.join(fullHome, ".yhcode");
        const fullYhState = path.join(fullYhBase, "userdata");
        const fullYhDb = path.join(fullYhState, "statev2.sqlite");
        yield* fs.makeDirectory(fullT3State, { recursive: true });
        yield* fs.makeDirectory(fullYhState, { recursive: true });
        // R3-B3d: Deliberately omit ~/.t3/userdata/settings.json while target YHcode has workflowsEnabled: true.
        yield* fs.writeFileString(
          path.join(fullYhState, "settings.json"),
          JSON.stringify({ workflowsEnabled: true, theme: "yh-local" }),
        );

        const sharedThreadId = ThreadId.make("shared-thread-r3");
        const limitThreadArmed = ThreadId.make("limit-armed");
        const limitThreadUnarmed = ThreadId.make("limit-unarmed");
        const resetAtIso = "2026-10-01T12:30:00.000Z";
        const afterResetMs = Date.parse("2026-10-01T13:00:00.000Z");

        const seedThreadRecord = (
          threadId: string,
          title: string,
          extra: Record<string, unknown> = {},
        ) =>
          JSON.stringify({
            id: threadId,
            projectId: "shared-p1",
            title,
            createdBy: "user",
            creationSource: "web",
            providerInstanceId: "codex",
            modelSelection: { instanceId: "codex", model: "gpt-6" },
            runtimeMode: "auto",
            interactionMode: "default",
            branch: null,
            worktreePath: null,
            activeProviderThreadId: null,
            lineage: {
              parentThreadId: null,
              relationshipToParent: null,
              rootThreadId: threadId,
            },
            forkedFrom: null,
            createdAt: NOW_ISO,
            updatedAt: NOW_ISO,
            archivedAt: null,
            deletedAt: null,
            settledOverride: null,
            settledAt: null,
            lastVisitedAt: null,
            ...extra,
          });

        // Seed old YHcode DB with shared-thread-r3 at sequence 1 ("old transcript").
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`PRAGMA journal_mode = WAL`;
          yield* runMigrations();
          yield* sql`
            INSERT INTO projection_projects (project_id, title, workspace_root, scripts_json, created_at, updated_at, deleted_at)
            VALUES ('shared-p1', 'Old Project', '/tmp/shared', '[]', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_threads (
              thread_id, project_id, title, default_provider, runtime_mode, interaction_mode,
              provider_instance_id, created_at, updated_at, archived_at, deleted_at, payload_json
            )
            VALUES (
              ${sharedThreadId}, 'shared-p1', 'Old Title', 'codex', 'auto', 'default',
              'codex', ${NOW_ISO}, ${NOW_ISO}, NULL, NULL,
              ${seedThreadRecord(sharedThreadId, "Old Title")}
            )
          `;
          yield* sql`
            INSERT INTO orchestration_events (
              event_id, aggregate_kind, stream_id, stream_version, event_type,
              occurred_at, actor_kind, payload_json, metadata_json, application_event_version
            )
            VALUES ('old-ev-1', 'thread', ${sharedThreadId}, 1, 'thread.created', ${NOW_ISO}, 'server', '{}', '{}', 2)
          `;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: fullYhDb })));

        // Seed T3 Code DB with shared-thread-r3 also at sequence 1 (different title), active workflow + running step,
        // active PR watch, armed & unarmed usage-limit failed runs, and active provider session.
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`PRAGMA journal_mode = WAL`;
          yield* runMigrations();
          yield* sql`
            INSERT INTO projection_projects (project_id, title, workspace_root, scripts_json, created_at, updated_at, deleted_at)
            VALUES ('shared-p1', 'New T3 Project', '/tmp/shared', '[]', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_threads (
              thread_id, project_id, title, default_provider, runtime_mode, interaction_mode,
              provider_instance_id, created_at, updated_at, archived_at, deleted_at, payload_json
            )
            VALUES
              (
                ${sharedThreadId}, 'shared-p1', 'Imported T3 Title', 'codex', 'auto', 'default',
                'codex', ${NOW_ISO}, ${NOW_ISO}, NULL, NULL,
                ${seedThreadRecord(sharedThreadId, "Imported T3 Title", {
                  pullRequests: [
                    {
                      host: "github.com",
                      repository: "org/repo",
                      number: 42,
                      url: "https://github.com/org/repo/pull/42",
                      source: "agent",
                      linkedAt: NOW_ISO,
                      snapshot: null,
                      stack: null,
                      watch: {
                        until: "merged",
                        startedAt: NOW_ISO,
                        headSha: "abc123",
                        failedChecks: [],
                        passed: false,
                        passedChecks: [],
                        remarksThrough: NOW_ISO,
                        remarkIds: [],
                        conflicting: false,
                        wakes: 0,
                      },
                    },
                  ],
                })}
              ),
              (
                ${limitThreadArmed}, 'shared-p1', 'Armed Limit', 'codex', 'auto', 'default',
                'codex', ${NOW_ISO}, ${NOW_ISO}, NULL, NULL,
                ${seedThreadRecord(limitThreadArmed, "Armed Limit", {
                  limitRecovery: {
                    runId: "run-limit-armed",
                    resetAt: resetAtIso,
                    autoResume: true,
                    snooze: false,
                  },
                })}
              ),
              (
                ${limitThreadUnarmed}, 'shared-p1', 'Unarmed Limit', 'codex', 'auto', 'default',
                'codex', ${NOW_ISO}, ${NOW_ISO}, NULL, NULL,
                ${seedThreadRecord(limitThreadUnarmed, "Unarmed Limit")}
              )
          `;
          yield* sql`
            INSERT INTO orchestration_events (
              event_id, aggregate_kind, stream_id, stream_version, event_type,
              occurred_at, actor_kind, payload_json, metadata_json, application_event_version
            )
            VALUES ('t3-ev-1', 'thread', ${sharedThreadId}, 1, 'thread.created', ${NOW_ISO}, 'server', '{}', '{}', 2)
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_runs (
              run_id, thread_id, ordinal, provider, status, requested_at, completed_at, payload_json
            )
            VALUES
              (
                'run-limit-armed', ${limitThreadArmed}, 1, 'codex', 'failed', ${NOW_ISO}, ${NOW_ISO},
                ${JSON.stringify({
                  id: "run-limit-armed",
                  threadId: limitThreadArmed,
                  ordinal: 1,
                  providerInstanceId: "codex",
                  modelSelection: { instanceId: "codex", model: "gpt-6" },
                  providerThreadId: null,
                  userMessageId: "msg-la",
                  rootNodeId: "node-la",
                  activeAttemptId: null,
                  status: "failed",
                  requestedAt: NOW_ISO,
                  startedAt: NOW_ISO,
                  completedAt: NOW_ISO,
                  checkpointId: null,
                  contextHandoffId: null,
                })}
              ),
              (
                'run-limit-unarmed', ${limitThreadUnarmed}, 1, 'codex', 'failed', ${NOW_ISO}, ${NOW_ISO},
                ${JSON.stringify({
                  id: "run-limit-unarmed",
                  threadId: limitThreadUnarmed,
                  ordinal: 1,
                  providerInstanceId: "codex",
                  modelSelection: { instanceId: "codex", model: "gpt-6" },
                  providerThreadId: null,
                  userMessageId: "msg-lu",
                  rootNodeId: "node-lu",
                  activeAttemptId: null,
                  status: "failed",
                  requestedAt: NOW_ISO,
                  startedAt: NOW_ISO,
                  completedAt: NOW_ISO,
                  checkpointId: null,
                  contextHandoffId: null,
                })}
              ),
              (
                'run-starting-cont', ${sharedThreadId}, 2, 'codex', 'starting', ${NOW_ISO}, NULL,
                ${JSON.stringify({
                  id: "run-starting-cont",
                  threadId: sharedThreadId,
                  ordinal: 2,
                  providerInstanceId: "codex",
                  modelSelection: { instanceId: "codex", model: "gpt-6" },
                  providerThreadId: null,
                  userMessageId: "msg-sc",
                  rootNodeId: null,
                  activeAttemptId: null,
                  status: "starting",
                  requestedAt: NOW_ISO,
                  startedAt: null,
                  completedAt: null,
                  checkpointId: null,
                  contextHandoffId: null,
                  restartContinuationOfRunId: "run-prev",
                })}
              )
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_turn_items (
              turn_item_id, thread_id, run_id, node_id, ordinal, type, status, updated_at, payload_json
            )
            VALUES
              (
                'ti-err-armed', ${limitThreadArmed}, 'run-limit-armed', 'node-la', 1, 'error', 'failed', ${NOW_ISO},
                ${JSON.stringify({
                  id: "ti-err-armed",
                  threadId: limitThreadArmed,
                  runId: "run-limit-armed",
                  nodeId: "node-la",
                  ordinal: 1,
                  type: "error",
                  status: "failed",
                  title: "Rate limit",
                  detail: "Usage limit reached",
                  failure: { class: "usage_limit", resetAt: resetAtIso },
                  createdAt: NOW_ISO,
                  updatedAt: NOW_ISO,
                })}
              ),
              (
                'ti-err-unarmed', ${limitThreadUnarmed}, 'run-limit-unarmed', 'node-lu', 1, 'error', 'failed', ${NOW_ISO},
                ${JSON.stringify({
                  id: "ti-err-unarmed",
                  threadId: limitThreadUnarmed,
                  runId: "run-limit-unarmed",
                  nodeId: "node-lu",
                  ordinal: 1,
                  type: "error",
                  status: "failed",
                  title: "Rate limit",
                  detail: "Usage limit reached",
                  failure: { class: "usage_limit", resetAt: resetAtIso },
                  createdAt: NOW_ISO,
                  updatedAt: NOW_ISO,
                })}
              )
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_provider_sessions (
              provider_session_id, provider, provider_instance_id, status, updated_at, payload_json
            )
            VALUES (
              'ps-live-1', 'codex', 'codex', 'running', ${NOW_ISO},
              ${JSON.stringify({ id: "ps-live-1", driver: "codex", providerInstanceId: "codex", status: "running", updatedAt: NOW_ISO })}
            )
          `;
          yield* sql`
            INSERT INTO workflow_runs (
              run_id, workflow, version, engine_tag, idempotency_key, title, status, started_at, updated_at, ended_at
            )
            VALUES ('wf-r3-active', 'deploy', 1, 'wf-tag', 'ik-r3-1', 'Deploy R3', 'running', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
          yield* sql`
            INSERT INTO workflow_steps (
              run_id, name, kind, status, attempts, started_at
            )
            VALUES ('wf-r3-active', 'build', 'agent', 'running', 1, ${NOW_ISO})
          `;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: fullT3Db })));

        // Stage via RPC to verify requestId -> lastAppliedRequestId (R3-B7) alongside R3-B3 & R3-B4.
        const fullConfig = {
          ...(yield* ServerConfig.ServerConfig.pipe(
            Effect.provide(ServerConfig.layerTest(root, { prefix: "t3-mig-r3-cfg-" })),
          )),
          baseDir: fullYhBase,
          stateDir: fullYhState,
          dbPath: fullYhDb,
          worktreesDir: path.join(fullYhBase, "worktrees"),
        };
        const fullRestart = yield* Deferred.make<void>();
        const reqResult = yield* Effect.gen(function* () {
          const migration = yield* T3CodeMigration.T3CodeMigration;
          const res = yield* migration.requestImportFromT3({ overwrite: true });
          yield* TestClock.adjust("500 millis");
          yield* Deferred.await(fullRestart);
          return res;
        }).pipe(
          Effect.provide(
            T3CodeMigration.layer.pipe(
              Layer.provide(NodeSqliteClient.layer({ filename: fullYhDb })),
              Layer.provide(ServerConfig.layer(fullConfig)),
              Layer.provide(
                Layer.succeed(
                  DatabaseStorage.ServerRestart,
                  Deferred.succeed(fullRestart, undefined).pipe(Effect.asVoid),
                ),
              ),
              Layer.provide(Layer.succeed(HostProcess.HomeDirectory, fullHome)),
            ),
          ),
        );
        assert.isDefined(reqResult.requestId);
        yield* T3CodeMigration.runRequestedImport(fullYhState, fullYhBase);

        // Verify R3-B7: getImportStatus echoes lastAppliedRequestId matching requestId.
        const postStatus = yield* Effect.gen(function* () {
          const migration = yield* T3CodeMigration.T3CodeMigration;
          return yield* migration.getImportStatus;
        }).pipe(
          Effect.provide(
            T3CodeMigration.layer.pipe(
              Layer.provide(NodeSqliteClient.layer({ filename: fullYhDb, readonly: true })),
              Layer.provide(ServerConfig.layer(fullConfig)),
              Layer.provide(Layer.succeed(DatabaseStorage.ServerRestart, null)),
              Layer.provide(Layer.succeed(HostProcess.HomeDirectory, fullHome)),
            ),
          ),
        );
        assert.equal(postStatus.lastAppliedRequestId, reqResult.requestId);

        // Verify R3-B3d: missing source settings.json still staged workflowsEnabled: false while preserving theme.
        const fallbackSettings = JSON.parse(
          yield* fs.readFileString(path.join(fullYhState, "settings.json")),
        ) as { readonly workflowsEnabled?: boolean; readonly theme?: string };
        assert.equal(fallbackSettings.workflowsEnabled, false);
        assert.equal(fallbackSettings.theme, "yh-local");

        // Verify R3-B3a (runsToEnd & cancelsCutShort empty), R3-B3b (PR watch ended), R3-B3c (limit recovery disarmed),
        // and R3-B4 (latestAgentSequence, getThreadSnapshot, getThreadSnapshotWindow all exceed equal cursor 1).
        yield* Effect.gen(function* () {
          const wfStore = yield* WorkflowStore.WorkflowStore;
          const events = yield* OrchestrationEventStore.OrchestrationEventStore;
          const projections = yield* ProjectionStore.ProjectionStoreV2;

          assert.deepEqual(yield* wfStore.runsToEnd(END_STEP, 3), []);
          assert.deepEqual(yield* wfStore.cancelsCutShort(END_STEP), []);

          const sharedSnap = yield* projections.getThreadSnapshot(sharedThreadId);
          assert.isAbove(sharedSnap.snapshotSequence, 1);
          const sharedWindow = yield* projections.getThreadSnapshotWindow(sharedThreadId, {
            rowLimit: 20,
          });
          assert.isAbove(sharedWindow.snapshotSequence, 1);
          const threadHead = yield* events.latestAgentSequence(sharedThreadId);
          assert.isAbove(threadHead, 1);
          assert.equal(sharedSnap.snapshotSequence, threadHead);
          assert.equal(sharedSnap.projection.thread.title, "Imported T3 Title");

          const prLink = sharedSnap.projection.thread.pullRequests?.[0];
          assert.isDefined(prLink);
          assert.isUndefined(prLink?.watch);
          assert.isDefined(prLink?.endedWatch);

          const armedThread = yield* projections.getThread(limitThreadArmed);
          const unarmedThread = yield* projections.getThread(limitThreadUnarmed);
          assert.equal(armedThread.limitRecovery?.autoResume, false);
          assert.equal(unarmedThread.limitRecovery?.runId, "run-limit-unarmed");
          assert.equal(unarmedThread.limitRecovery?.autoResume, false);

          const candidates = yield* projections.getLimitRecoveryCandidates({
            now: DateTime.makeUnsafe(afterResetMs),
            autoResume: true,
            snooze: true,
          });
          assert.deepEqual(candidates, []);
          assert.isNull(
            limitRecoveryCommand(
              {
                id: limitThreadArmed,
                status: "failed",
                lastErrorClass: "usage_limit",
                usageLimitResetAt: resetAtIso,
                latestRunId: RunId.make("run-limit-armed"),
                latestRunCompletedAt: DateTime.makeUnsafe(NOW_ISO),
                updatedAt: DateTime.makeUnsafe(NOW_ISO),
                archivedAt: null,
                settledOverride: null,
                snoozedUntil: null,
                pendingRuntimeRequest: null,
                limitRecovery: armedThread.limitRecovery ?? null,
              },
              true,
              afterResetMs,
              true,
            ),
          );
        }).pipe(
          Effect.provide(
            Layer.mergeAll(
              WorkflowStore.layer.pipe(Layer.provide(MilestoneHub.layer)),
              OrchestrationEventStore.layer,
              ProjectionStore.layer.pipe(Layer.provide(NodeCrypto.layerDigest)),
            ).pipe(Layer.provideMerge(NodeSqliteClient.layer({ filename: fullYhDb }))),
          ),
        );

        // Verify R3-B3a + R3-B3e on export + R3-NB2 (omitted sensitive env preserved unless secret ref).
        yield* fs.writeFileString(
          path.join(fullYhState, "settings.json"),
          JSON.stringify({
            mcpServers: {
              test: {
                transport: {
                  type: "stdio",
                  command: "node",
                  env: [
                    { name: "PLAIN_VAR", value: "keep-value" },
                    { name: "SECRET_VAR", value: "top-secret", sensitive: true },
                    {
                      name: "REF_VAR",
                      value: "x",
                      secret: { provider: "onepassword", reference: "op://vault/item/key" },
                    },
                  ],
                },
              },
            },
          }),
        );
        // Re-seed an active workflow run + step in YHcode before export to verify export also zeroes runsToEnd/cancelsCutShort.
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`
            INSERT INTO workflow_runs (
              run_id, workflow, version, engine_tag, idempotency_key, title, status, started_at, updated_at, ended_at
            )
            VALUES ('wf-r3-export-active', 'deploy', 1, 'wf-tag', 'ik-r3-exp', 'Deploy Export', 'running', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
          yield* sql`
            INSERT INTO workflow_steps (
              run_id, name, kind, status, attempts, started_at
            )
            VALUES ('wf-r3-export-active', 'push', 'agent', 'running', 1, ${NOW_ISO})
          `;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: fullYhDb })));

        const exportedDir = path.join(root, "r3-export-out");
        yield* T3CodeMigration.exportToT3Snapshot({
          sourceBaseDir: fullYhBase,
          sourceStateDir: fullYhState,
          sourceDbPath: fullYhDb,
          worktreesDir: path.join(fullYhBase, "worktrees"),
          destinationDir: exportedDir,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, fullHome));

        const exportedSettings = JSON.parse(
          yield* fs.readFileString(path.join(exportedDir, "userdata", "settings.json")),
        ) as {
          readonly mcpServers?: {
            readonly test?: {
              readonly transport?: {
                readonly env?: ReadonlyArray<Record<string, unknown>>;
              };
            };
          };
        };
        const exportedEnv = exportedSettings.mcpServers?.test?.transport?.env ?? [];
        assert.equal(exportedEnv.find((e) => e.name === "PLAIN_VAR")?.value, "keep-value");
        assert.equal(exportedEnv.find((e) => e.name === "SECRET_VAR")?.value, "");
        assert.equal(exportedEnv.find((e) => e.name === "REF_VAR")?.value, "");
        assert.isUndefined(exportedEnv.find((e) => e.name === "REF_VAR")?.secret);

        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const wfStore = yield* WorkflowStore.WorkflowStore;
          assert.deepEqual(yield* wfStore.runsToEnd(END_STEP, 3), []);
          assert.deepEqual(yield* wfStore.cancelsCutShort(END_STEP), []);
          // R4-B1: every exported workflow step must encode cleanly through WorkflowStep (status = 'failed', never 'cancelled').
          const exportedSteps = yield* wfStore.steps("wf-r3-export-active");
          assert.isAtLeast(exportedSteps.length, 2);
          for (const step of exportedSteps) {
            assert.isTrue(Exit.isSuccess(encodeWorkflowStepExit(stepRowToWorkflowStep(step))));
          }
          assert.equal(exportedSteps.find((s) => s.name === "push")?.status, "failed");
          assert.equal(exportedSteps.find((s) => s.name === END_STEP)?.status, "completed");

          const liveSessions = yield* sql<{ readonly status: string }>`
            SELECT status FROM orchestration_v2_projection_provider_sessions WHERE provider_session_id = 'ps-live-1'
          `;
          assert.equal(liveSessions[0]?.status, "stopped");
          const contRuns = yield* sql<{ readonly ref: string | null; readonly status: string }>`
            SELECT status, json_extract(payload_json, '$.restartContinuationOfRunId') AS ref
            FROM orchestration_v2_projection_runs
            WHERE run_id = 'run-starting-cont'
          `;
          assert.equal(contRuns[0]?.status, "cancelled");
          assert.isNull(contRuns[0]?.ref);
        }).pipe(
          Effect.provide(
            WorkflowStore.layer.pipe(
              Layer.provide(MilestoneHub.layer),
              Layer.provideMerge(
                NodeSqliteClient.layer({
                  filename: path.join(exportedDir, "userdata", "statev2.sqlite"),
                }),
              ),
            ),
          ),
        );
      }),
  );

  it.effect(
    "Round 4 regressions: WorkflowStep encoding, interrupted rollback phase, EXDEV publish-before-rm, unattended export recovery, unsafe target fail-closed, interruptible WAL copy, and offline preserveTargetOwnerSessions",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const root = yield* fs.realPath(
          yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-r4-" }),
        );

        // R4-B1: Imported workflow steps use status='failed' (not 'cancelled') and encode cleanly through WorkflowStep.
        const wfHome = path.join(root, "home-r4-wf");
        const wfT3State = path.join(wfHome, ".t3", "userdata");
        const wfT3Db = path.join(wfT3State, "statev2.sqlite");
        const wfYhBase = path.join(wfHome, ".yhcode");
        const wfYhState = path.join(wfYhBase, "userdata");
        const wfYhDb = path.join(wfYhState, "statev2.sqlite");
        yield* fs.makeDirectory(wfT3State, { recursive: true });
        yield* seedRealSchemaDatabase(wfT3Db, { projectPrefix: "wf", threadPrefix: "wf" });
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`
            INSERT INTO workflow_runs (
              run_id, workflow, version, engine_tag, idempotency_key, title, status, started_at, updated_at, ended_at
            )
            VALUES ('wf-r4-active', 'deploy', 1, 'wf-tag', 'ik-r4', 'Deploy R4', 'running', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
          yield* sql`
            INSERT INTO workflow_steps (
              run_id, name, kind, status, attempts, started_at
            )
            VALUES ('wf-r4-active', 'build', 'agent', 'running', 1, ${NOW_ISO})
          `;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: wfT3Db })));

        yield* T3CodeMigration.importFromT3Offline({
          targetBaseDir: wfYhBase,
          targetStateDir: wfYhState,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, wfHome));

        yield* Effect.gen(function* () {
          const wfStore = yield* WorkflowStore.WorkflowStore;
          assert.deepEqual(yield* wfStore.runsToEnd(END_STEP, 3), []);
          assert.deepEqual(yield* wfStore.cancelsCutShort(END_STEP), []);
          const steps = yield* wfStore.steps("wf-r4-active");
          assert.isAtLeast(steps.length, 2);
          for (const step of steps) {
            assert.isTrue(Exit.isSuccess(encodeWorkflowStepExit(stepRowToWorkflowStep(step))));
          }
          assert.equal(steps.find((s) => s.name === "build")?.status, "failed");
          assert.equal(steps.find((s) => s.name === END_STEP)?.status, "completed");
        }).pipe(
          Effect.provide(
            WorkflowStore.layer.pipe(
              Layer.provide(MilestoneHub.layer),
              Layer.provideMerge(NodeSqliteClient.layer({ filename: wfYhDb })),
            ),
          ),
        );

        // R4-B2: Interrupted rollback (`phase: "rolling-back"`) restores remaining backups, removes
        // no-backup installed items, never installs staged companions, and never writes last-applied.
        const rbBase = path.join(root, "r4-rollback");
        const rbState = path.join(rbBase, "userdata");
        const rbDb = path.join(rbState, "statev2.sqlite");
        const rbStage = path.join(rbState, ".t3-import-staging-rb");
        const rbBackup = path.join(rbState, "pre-t3-import-20261205-000000-abcdef");
        yield* fs.makeDirectory(path.join(rbStage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(path.join(rbBackup, "userdata"), { recursive: true });
        yield* fs.makeDirectory(path.join(rbState, "themes"), { recursive: true });
        // Simulate crash mid-rollback: original DB already restored at rbDb, original settings still in backup,
        // incoming settings still in staging, and incoming themes/ (no backup) still present at target.
        yield* seedRealSchemaDatabase(rbDb, { projectPrefix: "orig-rb", threadPrefix: "orig-rb" });
        yield* fs.writeFileString(
          path.join(rbBackup, "userdata", "settings.json"),
          '{"orig":true}',
        );
        yield* fs.writeFileString(
          path.join(rbStage, "userdata", "settings.json"),
          '{"incoming":true}',
        );
        yield* fs.writeFileString(path.join(rbState, "themes", "incoming.json"), '{"extra":true}');
        yield* fs.writeFileString(
          path.join(rbState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: rbStage,
            requestedAt: 1,
            requestId: "req-rb-interrupted",
            overwrite: true,
            attempts: 1,
            backupDir: rbBackup,
            hadTargetDb: true,
            installedWithoutBackup: [path.join(rbState, "themes")],
            phase: "rolling-back",
          }),
        );

        yield* T3CodeMigration.runRequestedImport(rbState, rbBase, { onStartup: true });
        assert.isFalse(yield* fs.exists(path.join(rbState, "t3-import-requested.json")));
        assert.isFalse(yield* fs.exists(path.join(rbState, "t3-import-last-applied.json")));
        assert.isTrue(yield* fs.exists(path.join(rbState, "t3-import-failed")));
        assert.isFalse(yield* fs.exists(rbBackup));
        assert.isFalse(yield* fs.exists(rbStage));
        assert.isFalse(yield* fs.exists(path.join(rbState, "themes")));
        assert.equal(
          yield* fs.readFileString(path.join(rbState, "settings.json")),
          '{"orig":true}',
        );
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const rows = yield* sql<{ readonly project_id: string }>`
            SELECT project_id FROM projection_projects WHERE deleted_at IS NULL ORDER BY project_id
          `;
          assert.deepEqual(
            rows.map((r) => r.project_id),
            ["orig-rb-p1", "orig-rb-p2"],
          );
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: rbDb, readonly: true })));

        // R4-B2b: rolling-back at max attempts locks out startup loudly naming both backupDir and journal path.
        const rbStuckBase = path.join(root, "r4-rollback-stuck");
        const rbStuckState = path.join(rbStuckBase, "userdata");
        const rbStuckStage = path.join(rbStuckState, ".t3-import-staging-rb-stuck");
        const rbStuckBackup = path.join(rbStuckState, "pre-t3-import-20261205-000001-123456");
        yield* fs.makeDirectory(path.join(rbStuckBackup, "userdata"), { recursive: true });
        yield* fs.writeFileString(
          path.join(rbStuckBackup, "userdata", "statev2.sqlite"),
          "original-db",
        );
        yield* fs.writeFileString(
          path.join(rbStuckState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: rbStuckStage,
            requestedAt: 1,
            overwrite: true,
            attempts: 2,
            backupDir: rbStuckBackup,
            phase: "rolling-back",
          }),
        );
        const rbStuckErr = yield* T3CodeMigration.runRequestedImport(rbStuckState, rbStuckBase, {
          onStartup: true,
        }).pipe(Effect.flip);
        assert.equal(rbStuckErr._tag, "T3MigrationError");
        assert.include(rbStuckErr.reason, rbStuckBackup);
        assert.include(rbStuckErr.reason, path.join(rbStuckState, "t3-import-requested.json"));
        assert.isTrue(yield* fs.exists(path.join(rbStuckState, "t3-import-requested.json")));
        assert.isTrue(yield* fs.exists(rbStuckBackup));

        // R4-B3: Cross-device EXDEV movePathSafe invokes onDestinationPublished BEFORE rmSync(src) throws.
        const exdevRoot = path.join(root, "r4-exdev");
        const exdevSrcDir = path.join(exdevRoot, "src-dir");
        const exdevDstDir = path.join(exdevRoot, "dst-dir");
        yield* fs.makeDirectory(exdevSrcDir, { recursive: true });
        yield* fs.writeFileString(path.join(exdevSrcDir, "keep.txt"), "precious-data");
        let renameAttempts = 0;
        let publishedBeforeRm = false;
        const rmErrMessage = yield* Effect.try({
          try: () => {
            T3CodeMigration.movePathSafe(exdevSrcDir, exdevDstDir, {
              onDestinationPublished: () => {
                publishedBeforeRm = true;
              },
              renameSync: (from, to) => {
                renameAttempts += 1;
                if (renameAttempts === 1) {
                  const err = new Error(
                    "EXDEV: cross-device link not permitted",
                  ) as NodeJS.ErrnoException;
                  err.code = "EXDEV";
                  throw err;
                }
                NodeFS.renameSync(from, to);
              },
              rmSync: () => {
                throw new Error("EACCES: simulated source cleanup failure");
              },
            });
          },
          catch: (cause) => (cause instanceof Error ? cause.message : String(cause)),
        }).pipe(Effect.flip);
        assert.include(rmErrMessage, "simulated source cleanup");
        assert.isTrue(publishedBeforeRm);
        assert.equal(yield* fs.readFileString(path.join(exdevDstDir, "keep.txt")), "precious-data");

        // R4-B4: Export cancels unstarted unattended (mcp / scheduledTask) runs so ProviderRuntimeRecovery.recover
        // emits zero provider-turn.start and zero provider-runtime.continue effects on restored export.
        const unattendedHome = path.join(root, "home-r4-unattended");
        const unattendedBase = path.join(unattendedHome, ".yhcode");
        const unattendedState = path.join(unattendedBase, "userdata");
        const unattendedDb = path.join(unattendedState, "statev2.sqlite");
        yield* fs.makeDirectory(unattendedState, { recursive: true });
        const unattendedThreadId = ThreadId.make("exp-u-unattended");
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`PRAGMA journal_mode = WAL`;
          yield* runMigrations();
          yield* sql`
            INSERT INTO projection_projects (project_id, title, workspace_root, scripts_json, created_at, updated_at, deleted_at)
            VALUES ('exp-u-p1', 'Unattended Project', '/tmp/exp-u', '[]', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
          const validThreadPayload = JSON.stringify({
            id: unattendedThreadId,
            projectId: "exp-u-p1",
            title: "Unattended Export Thread",
            createdBy: "user",
            creationSource: "web",
            providerInstanceId: "codex",
            modelSelection: { instanceId: "codex", model: "gpt-6" },
            runtimeMode: "auto",
            interactionMode: "default",
            branch: null,
            worktreePath: null,
            activeProviderThreadId: null,
            lineage: {
              parentThreadId: null,
              relationshipToParent: null,
              rootThreadId: unattendedThreadId,
            },
            forkedFrom: null,
            createdAt: NOW_ISO,
            updatedAt: NOW_ISO,
            archivedAt: null,
            deletedAt: null,
            settledOverride: null,
            settledAt: null,
            lastVisitedAt: null,
          });
          yield* sql`
            INSERT INTO orchestration_v2_projection_threads (
              thread_id, project_id, title, default_provider, runtime_mode, interaction_mode,
              provider_instance_id, created_at, updated_at, archived_at, deleted_at, payload_json
            )
            VALUES (
              ${unattendedThreadId}, 'exp-u-p1', 'Unattended Export Thread', 'codex', 'auto', 'default',
              'codex', ${NOW_ISO}, ${NOW_ISO}, NULL, NULL, ${validThreadPayload}
            )
          `;
          const mcpMsgId = MessageId.make("msg-mcp-unstarted");
          const schedMsgId = MessageId.make("msg-sched-unstarted");
          const mcpRunId = RunId.make("run-mcp-unstarted");
          const schedRunId = RunId.make("run-sched-unstarted");
          const mcpAttemptId = RunAttemptId.make("att-mcp-unstarted");
          const schedAttemptId = RunAttemptId.make("att-sched-unstarted");
          const mcpNodeId = NodeId.make("node-mcp-unstarted");
          const schedNodeId = NodeId.make("node-sched-unstarted");
          const mcpMessagePayload = JSON.stringify({
            id: mcpMsgId,
            threadId: unattendedThreadId,
            runId: mcpRunId,
            nodeId: mcpNodeId,
            role: "user",
            createdBy: "agent",
            creationSource: "mcp",
            text: "MCP unattended prompt",
            attachments: [],
            streaming: false,
            createdAt: NOW_ISO,
            updatedAt: NOW_ISO,
          });
          const schedMessagePayload = JSON.stringify({
            id: schedMsgId,
            threadId: unattendedThreadId,
            runId: schedRunId,
            nodeId: schedNodeId,
            role: "user",
            createdBy: "user",
            creationSource: "server",
            scheduledTaskId: "sched-task-1",
            text: "Scheduled unattended prompt",
            attachments: [],
            streaming: false,
            createdAt: NOW_ISO,
            updatedAt: NOW_ISO,
          });
          yield* sql`
            INSERT INTO orchestration_v2_projection_messages (
              message_id, thread_id, role, streaming, created_at, updated_at, payload_json
            )
            VALUES
              (${mcpMsgId}, ${unattendedThreadId}, 'user', 0, ${NOW_ISO}, ${NOW_ISO}, ${mcpMessagePayload}),
              (${schedMsgId}, ${unattendedThreadId}, 'user', 0, ${NOW_ISO}, ${NOW_ISO}, ${schedMessagePayload})
          `;
          const makeStartingRunPayload = (
            id: RunId,
            ordinal: number,
            userMessageId: MessageId,
            rootNodeId: NodeId,
            activeAttemptId: RunAttemptId,
          ) =>
            JSON.stringify({
              id,
              threadId: unattendedThreadId,
              ordinal,
              providerInstanceId: "codex",
              modelSelection: { instanceId: "codex", model: "gpt-6" },
              providerThreadId: null,
              userMessageId,
              rootNodeId,
              activeAttemptId,
              status: "starting",
              requestedAt: NOW_ISO,
              startedAt: null,
              completedAt: null,
              checkpointId: null,
              contextHandoffId: null,
            });
          yield* sql`
            INSERT INTO orchestration_v2_projection_runs (
              run_id, thread_id, ordinal, provider, provider_instance_id, provider_thread_id, status, requested_at, completed_at, payload_json
            )
            VALUES
              (${mcpRunId}, ${unattendedThreadId}, 10, 'codex', 'codex', NULL, 'starting', ${NOW_ISO}, NULL, ${makeStartingRunPayload(mcpRunId, 10, mcpMsgId, mcpNodeId, mcpAttemptId)}),
              (${schedRunId}, ${unattendedThreadId}, 11, 'codex', 'codex', NULL, 'starting', ${NOW_ISO}, NULL, ${makeStartingRunPayload(schedRunId, 11, schedMsgId, schedNodeId, schedAttemptId)})
          `;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: unattendedDb })));

        const runUnattendedRecovery = (dbFilename: string) =>
          Effect.gen(function* () {
            const commitEffects: Array<string> = [];
            const resendEffects: Array<string> = [];
            yield* Effect.flatMap(
              ProviderRuntimeRecovery.ProviderRuntimeRecoveryService,
              (recovery) => recovery.recover,
            ).pipe(
              Effect.provide(
                ProviderRuntimeRecovery.layer.pipe(
                  Layer.provide(
                    ServerSettings.layerTest({ continueThreadsAfterServerUpdate: true }),
                  ),
                  Layer.provide(
                    Layer.mergeAll(
                      ProjectionStore.layer.pipe(Layer.provide(NodeCrypto.layerDigest)),
                      EffectOutbox.layer,
                      IdAllocator.layer,
                      Layer.mock(EventSink.EventSinkV2)({
                        commitCommand: (input) => {
                          commitEffects.push(
                            ...(input.effects ?? []).map((effect) => effect.request.type),
                          );
                          return Effect.succeed({
                            committed: true,
                            cancelledEffectCount: 0,
                          } as never);
                        },
                        writeWithEffects: (input) => {
                          resendEffects.push(
                            ...(input.effects ?? []).map((effect) => effect.request.type),
                          );
                          return Effect.succeed({ committed: true } as never);
                        },
                      }),
                      Layer.mock(EffectWorker.OrchestrationEffectWorkerV2)({
                        runRecoveryOnce: Effect.succeed(false),
                      }),
                    ),
                  ),
                  Layer.provideMerge(NodeSqliteClient.layer({ filename: dbFilename })),
                ),
              ),
            );
            return { commitEffects, resendEffects };
          });

        // Prove the unsanitized source DB WOULD emit provider-turn.start resends for both unattended runs.
        const beforeExportRecovery = yield* runUnattendedRecovery(unattendedDb);
        assert.deepEqual(beforeExportRecovery.resendEffects, [
          "provider-turn.start",
          "provider-turn.start",
        ]);

        const unattendedExportDir = path.join(root, "r4-unattended-export");
        yield* T3CodeMigration.exportToT3Snapshot({
          sourceBaseDir: unattendedBase,
          sourceStateDir: unattendedState,
          sourceDbPath: unattendedDb,
          worktreesDir: path.join(unattendedBase, "worktrees"),
          destinationDir: unattendedExportDir,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, unattendedHome));

        const exportedUnattendedDb = path.join(unattendedExportDir, "userdata", "statev2.sqlite");
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const runRows = yield* sql<{ readonly run_id: string; readonly status: string }>`
            SELECT run_id, status FROM orchestration_v2_projection_runs
            WHERE run_id IN ('run-mcp-unstarted', 'run-sched-unstarted')
            ORDER BY run_id
          `;
          assert.deepEqual(runRows, [
            { run_id: "run-mcp-unstarted", status: "cancelled" },
            { run_id: "run-sched-unstarted", status: "cancelled" },
          ]);
        }).pipe(
          Effect.provide(
            NodeSqliteClient.layer({ filename: exportedUnattendedDb, readonly: true }),
          ),
        );
        const afterExportRecovery = yield* runUnattendedRecovery(exportedUnattendedDb);
        assert.deepEqual(afterExportRecovery.commitEffects, []);
        assert.deepEqual(afterExportRecovery.resendEffects, []);

        // R4-B5: Unsafe target DB leaf (symlink / hardlink / -shm alias / legacy journal omitting sourceDbPath)
        // must fail runRequestedImport loudly and retain t3-import-requested.json so startup never opens SQLite.
        const unsafeHome = path.join(root, "home-r4-unsafe");
        const unsafeT3State = path.join(unsafeHome, ".t3", "userdata");
        const unsafeT3Db = path.join(unsafeT3State, "statev2.sqlite");
        yield* fs.makeDirectory(unsafeT3State, { recursive: true });
        yield* seedRealSchemaDatabase(unsafeT3Db, { projectPrefix: "u-t3", threadPrefix: "u-t3" });
        yield* fs.writeFileString(`${unsafeT3Db}-shm`, "source-shm-bytes");

        // 5a: Symlinked targetDbPath with pending marker fails startup loudly and retains marker.
        const symStartupBase = path.join(unsafeHome, ".yh-r4-sym");
        const symStartupState = path.join(symStartupBase, "userdata");
        const symStage = path.join(symStartupState, ".t3-import-staging-sym");
        yield* fs.makeDirectory(path.join(symStage, "userdata"), { recursive: true });
        yield* fs.symlink(unsafeT3Db, path.join(symStartupState, "statev2.sqlite"));
        yield* fs.writeFileString(
          path.join(symStartupState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: symStage,
            requestedAt: 1,
            overwrite: true,
            phase: "pending",
          }),
        );
        const symStartupErr = yield* T3CodeMigration.runRequestedImport(
          symStartupState,
          symStartupBase,
          { onStartup: true },
        ).pipe(Effect.provideService(HostProcess.HomeDirectory, unsafeHome), Effect.flip);
        assert.equal(symStartupErr._tag, "T3MigrationError");
        assert.include(symStartupErr.reason, "symlink");
        assert.isTrue(yield* fs.exists(path.join(symStartupState, "t3-import-requested.json")));

        // 5b: -shm hard-linked to source -shm with legacy marker omitting sourceDbPath fails startup loudly.
        const shmStartupBase = path.join(unsafeHome, ".yh-r4-shm");
        const shmStartupState = path.join(shmStartupBase, "userdata");
        const shmStage = path.join(shmStartupState, ".t3-import-staging-shm");
        yield* fs.makeDirectory(path.join(shmStage, "userdata"), { recursive: true });
        yield* fs.writeFileString(path.join(shmStartupState, "statev2.sqlite"), "regular-db");
        NodeFS.linkSync(`${unsafeT3Db}-shm`, path.join(shmStartupState, "statev2.sqlite-shm"));
        yield* fs.writeFileString(
          path.join(shmStartupState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: shmStage,
            requestedAt: 1,
            overwrite: true,
            phase: "pending",
          }),
        );
        const shmStartupErr = yield* T3CodeMigration.runRequestedImport(
          shmStartupState,
          shmStartupBase,
          { onStartup: true },
        ).pipe(Effect.provideService(HostProcess.HomeDirectory, unsafeHome), Effect.flip);
        assert.equal(shmStartupErr._tag, "T3MigrationError");
        assert.include(shmStartupErr.reason, "aliases");
        assert.isTrue(yield* fs.exists(path.join(shmStartupState, "t3-import-requested.json")));

        // 5c: Independent hard link (nlink > 1) unrelated to ~/.t3 also rejected.
        const nlinkStartupBase = path.join(unsafeHome, ".yh-r4-nlink");
        const nlinkStartupState = path.join(nlinkStartupBase, "userdata");
        const nlinkStage = path.join(nlinkStartupState, ".t3-import-staging-nlink");
        const externalTarget = path.join(root, "unrelated-hardlink-target.sqlite");
        yield* fs.makeDirectory(path.join(nlinkStage, "userdata"), { recursive: true });
        yield* fs.writeFileString(externalTarget, "unrelated-bytes");
        NodeFS.linkSync(externalTarget, path.join(nlinkStartupState, "statev2.sqlite"));
        yield* fs.writeFileString(
          path.join(nlinkStartupState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: nlinkStage,
            requestedAt: 1,
            overwrite: true,
            phase: "pending",
          }),
        );
        const nlinkErr = yield* T3CodeMigration.runRequestedImport(
          nlinkStartupState,
          nlinkStartupBase,
          { onStartup: true },
        ).pipe(Effect.provideService(HostProcess.HomeDirectory, unsafeHome), Effect.flip);
        assert.equal(nlinkErr._tag, "T3MigrationError");
        assert.include(nlinkErr.reason, "hard links");
        assert.isTrue(yield* fs.exists(path.join(nlinkStartupState, "t3-import-requested.json")));

        // R4-B6: Interrupting offline WAL copy aborts async copy and leaves zero yhcode-t3-ro-* leaks in tmpdir.
        const abortCheck = yield* Effect.promise(() => runAbortedWriteAllToHandleCheck());
        assert.isTrue(abortCheck.aborted);
        assert.equal(abortCheck.writes, 1);

        const intHome = path.join(root, "home-r4-interrupt");
        const intT3State = path.join(intHome, ".t3", "userdata");
        const intT3Db = path.join(intT3State, "statev2.sqlite");
        const intYhBase = path.join(intHome, ".yhcode");
        const intYhState = path.join(intYhBase, "userdata");
        yield* fs.makeDirectory(intT3State, { recursive: true });
        yield* seedRealSchemaDatabase(intT3Db, { projectPrefix: "int", threadPrefix: "int" });
        // Write a multi-MiB offline -wal sidecar so copyRegularFileNoFollowAsync runs multiple chunks.
        NodeFS.writeFileSync(`${intT3Db}-wal`, Buffer.alloc(32 * 1024 * 1024, 0x41));
        const listRoTmpDirs = () =>
          NodeFS.readdirSync(NodeOS.tmpdir()).filter((entry) => entry.startsWith("yhcode-t3-ro-"));
        const beforeRoDirs = new Set(listRoTmpDirs());
        const importFiber = yield* T3CodeMigration.importFromT3Offline({
          targetBaseDir: intYhBase,
          targetStateDir: intYhState,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, intHome), Effect.forkChild);
        // Poll on setImmediate until the private copy dir appears mid-copy, then interrupt immediately.
        const sawCopyDir = yield* Effect.promise(
          () =>
            new Promise<boolean>((resolve) => {
              let polls = 0;
              const check = () => {
                const current = listRoTmpDirs().filter((name) => !beforeRoDirs.has(name));
                if (current.length > 0) {
                  resolve(true);
                  return;
                }
                if (polls >= 20000) {
                  resolve(false);
                  return;
                }
                polls += 1;
                setImmediate(check);
              };
              check();
            }),
        );
        yield* Fiber.interrupt(importFiber);
        assert.isTrue(sawCopyDir);
        const leakedRoDirs = listRoTmpDirs().filter((name) => !beforeRoDirs.has(name));
        assert.deepEqual(leakedRoDirs, []);

        // R4-B7: Interrupted offline CLI pending journal (`preserveTargetOwnerSessions: false`) does NOT
        // preserve target owner sessions when resumed by runRequestedImport, whereas legacy marker (omitted) does.
        const cliHome = path.join(root, "home-r4-cli-sessions");
        const cliBase = path.join(cliHome, ".yhcode");
        const cliState = path.join(cliBase, "userdata");
        const cliDb = path.join(cliState, "statev2.sqlite");
        const cliStage = path.join(cliState, ".t3-import-staging-cli-off");
        const cliStagedDb = path.join(cliStage, "userdata", "statev2.sqlite");
        yield* fs.makeDirectory(path.join(cliStage, "userdata"), { recursive: true });
        yield* seedRealSchemaDatabase(cliDb, { projectPrefix: "cli-old", threadPrefix: "cli-old" });
        yield* seedRealSchemaDatabase(cliStagedDb, {
          projectPrefix: "cli-new",
          threadPrefix: "cli-new",
        });
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`DELETE FROM auth_sessions`;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: cliStagedDb })));
        yield* fs.writeFileString(
          path.join(cliState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: cliStage,
            requestedAt: 1,
            requestId: "req-cli-offline-resume",
            overwrite: true,
            preserveTargetOwnerSessions: false,
            attempts: 1,
            phase: "pending",
          }),
        );
        yield* T3CodeMigration.runRequestedImport(cliState, cliBase, { onStartup: true }).pipe(
          Effect.provideService(HostProcess.HomeDirectory, cliHome),
        );
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const sessions = yield* sql<{ readonly session_id: string }>`
            SELECT session_id FROM auth_sessions
          `;
          assert.deepEqual(sessions, []);
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: cliDb, readonly: true })));
      }),
  );

  it.effect(
    "Round 5 regressions: EXDEV tombstone + rollback restoredTargets, relocated relative symlink rollback, EXDEV forward swap recovery (with/without backup and Loop 1 retry), and export mid-turn child-row terminalization",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const root = yield* fs.realPath(
          yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-r5-" }),
        );

        // R5-B1a: EXDEV movePathSafe atomically hides src behind a tombstone sibling BEFORE rmSync runs.
        const tombRoot = path.join(root, "r5-tombstone");
        const tombSrc = path.join(tombRoot, "workflows");
        const tombDst = path.join(tombRoot, "workflows-dst");
        yield* fs.makeDirectory(tombSrc, { recursive: true });
        yield* fs.writeFileString(path.join(tombSrc, "a.py"), "# a\n");
        yield* fs.writeFileString(path.join(tombSrc, "b.py"), "# b\n");
        let tombRenameCount = 0;
        let tombPublished = false;
        const tombErr = yield* Effect.try({
          try: () => {
            T3CodeMigration.movePathSafe(tombSrc, tombDst, {
              onDestinationPublished: () => {
                tombPublished = true;
              },
              renameSync: (from, to) => {
                tombRenameCount += 1;
                if (tombRenameCount === 1) {
                  const err = new Error("EXDEV") as NodeJS.ErrnoException;
                  err.code = "EXDEV";
                  throw err;
                }
                NodeFS.renameSync(from, to);
              },
              rmSync: () => {
                throw new Error("simulated crash mid-rmSync");
              },
            });
          },
          catch: (cause) => (cause instanceof Error ? cause.message : String(cause)),
        }).pipe(Effect.flip);
        assert.include(tombErr, "simulated crash mid-rmSync");
        assert.isTrue(tombPublished);
        // Live src path is already gone (moved atomically to .t3-mig-trash-*), while dst has complete {a.py, b.py}.
        assert.isFalse(NodeFS.existsSync(tombSrc));
        assert.equal(yield* fs.readFileString(path.join(tombDst, "a.py")), "# a\n");
        assert.equal(yield* fs.readFileString(path.join(tombDst, "b.py")), "# b\n");
        const tombSiblings = NodeFS.readdirSync(tombRoot).filter((name) =>
          name.startsWith(".t3-mig-trash-"),
        );
        assert.equal(tombSiblings.length, 1);

        // R5-B1b: Interrupted EXDEV rollback retry with restoredTargets preserves complete target {a.py, b.py}
        // instead of overwriting it with partial backup {b.py}.
        const rbExdevBase = path.join(root, "r5-rb-exdev");
        const rbExdevState = path.join(rbExdevBase, "userdata");
        const rbExdevDb = path.join(rbExdevState, "statev2.sqlite");
        const rbExdevStage = path.join(rbExdevState, ".t3-import-staging-r5-rb");
        const rbExdevBackup = path.join(rbExdevState, "pre-t3-import-20261205-010101-aaaaaa");
        const rbExdevTargetWf = path.join(rbExdevBase, "workflows");
        const rbExdevBackupWf = path.join(rbExdevBackup, "workflows");
        yield* fs.makeDirectory(path.join(rbExdevStage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(rbExdevTargetWf, { recursive: true });
        yield* fs.makeDirectory(rbExdevBackupWf, { recursive: true });
        yield* seedRealSchemaDatabase(rbExdevDb, { projectPrefix: "rb-ex", threadPrefix: "rb-ex" });
        yield* fs.writeFileString(path.join(rbExdevTargetWf, "a.py"), "# complete a\n");
        yield* fs.writeFileString(path.join(rbExdevTargetWf, "b.py"), "# complete b\n");
        // Partial leftover backup missing a.py: retry must NOT delete target or replace with partial backup.
        yield* fs.writeFileString(path.join(rbExdevBackupWf, "b.py"), "# partial b\n");
        yield* fs.writeFileString(
          path.join(rbExdevState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: rbExdevStage,
            requestedAt: 1,
            requestId: "req-r5-rb-exdev",
            overwrite: true,
            attempts: 1,
            backupDir: rbExdevBackup,
            hadTargetDb: true,
            restoredTargets: [rbExdevTargetWf],
            phase: "rolling-back",
          }),
        );
        yield* T3CodeMigration.runRequestedImport(rbExdevState, rbExdevBase, { onStartup: true });
        assert.isFalse(yield* fs.exists(path.join(rbExdevState, "t3-import-requested.json")));
        assert.isFalse(yield* fs.exists(path.join(rbExdevState, "t3-import-last-applied.json")));
        assert.isTrue(yield* fs.exists(path.join(rbExdevState, "t3-import-failed")));
        assert.isFalse(yield* fs.exists(rbExdevBackup));
        assert.equal(
          yield* fs.readFileString(path.join(rbExdevTargetWf, "a.py")),
          "# complete a\n",
        );
        assert.equal(
          yield* fs.readFileString(path.join(rbExdevTargetWf, "b.py")),
          "# complete b\n",
        );

        // R5-B2: Relocated relative symlink companion (settings.json -> original.json) is detected via lstatSync
        // and restored cleanly on rollback instead of being discarded when broken in backupDir.
        const symRbBase = path.join(root, "r5-rel-symlink");
        const symRbState = path.join(symRbBase, "userdata");
        const symRbDb = path.join(symRbState, "statev2.sqlite");
        const symRbStage = path.join(symRbState, ".t3-import-staging-r5-sym");
        const symRbBackup = path.join(symRbState, "pre-t3-import-20261205-010102-bbbbbb");
        yield* fs.makeDirectory(path.join(symRbStage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(path.join(symRbBackup, "userdata"), { recursive: true });
        yield* fs.writeFileString(path.join(symRbState, "original.json"), '{"fromOriginal":true}');
        yield* fs.writeFileString(path.join(symRbState, "settings.json"), '{"incoming":true}');
        yield* seedRealSchemaDatabase(path.join(symRbBackup, "userdata", "statev2.sqlite"), {
          projectPrefix: "sym-orig",
          threadPrefix: "sym-orig",
        });
        const backupSettingsLink = path.join(symRbBackup, "userdata", "settings.json");
        NodeFS.symlinkSync("original.json", backupSettingsLink);
        // Confirm existsSync (follows symlink) is false while lstatSync sees the relocated symlink.
        assert.isFalse(NodeFS.existsSync(backupSettingsLink));
        yield* fs.writeFileString(
          path.join(symRbState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: symRbStage,
            requestedAt: 1,
            requestId: "req-r5-rel-symlink",
            overwrite: true,
            attempts: 1,
            backupDir: symRbBackup,
            hadTargetDb: true,
            restoredTargets: [],
            phase: "rolling-back",
          }),
        );
        yield* T3CodeMigration.runRequestedImport(symRbState, symRbBase, { onStartup: true });
        const restoredSettingsPath = path.join(symRbState, "settings.json");
        assert.isTrue(NodeFS.lstatSync(restoredSettingsPath).isSymbolicLink());
        assert.equal(NodeFS.readlinkSync(restoredSettingsPath), "original.json");
        assert.equal(yield* fs.readFileString(restoredSettingsPath), '{"fromOriginal":true}');
        assert.isFalse(yield* fs.exists(symRbBackup));
        assert.isTrue(yield* fs.exists(symRbDb));

        // R5-B3a: Forward swapping recovery with NO original backup and partial leftover staging/workflows/{b.py}
        // after installedTargets was recorded skips Loop 1 and preserves complete target/workflows/{a.py, b.py}.
        const fwdNoBakBase = path.join(root, "r5-fwd-nobak");
        const fwdNoBakState = path.join(fwdNoBakBase, "userdata");
        const fwdNoBakDb = path.join(fwdNoBakState, "statev2.sqlite");
        const fwdNoBakStage = path.join(fwdNoBakState, ".t3-import-staging-r5-nobak");
        const fwdNoBakBackup = path.join(fwdNoBakState, "pre-t3-import-20261205-010103-cccccc");
        const fwdNoBakTargetWf = path.join(fwdNoBakBase, "workflows");
        const fwdNoBakStageWf = path.join(fwdNoBakStage, "workflows");
        yield* fs.makeDirectory(path.join(fwdNoBakStage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(fwdNoBakStageWf, { recursive: true });
        yield* fs.makeDirectory(fwdNoBakTargetWf, { recursive: true });
        yield* fs.makeDirectory(path.join(fwdNoBakBackup, "userdata"), { recursive: true });
        yield* seedRealSchemaDatabase(fwdNoBakDb, {
          projectPrefix: "fwd-nb",
          threadPrefix: "fwd-nb",
        });
        yield* fs.writeFileString(path.join(fwdNoBakTargetWf, "a.py"), "# installed a\n");
        yield* fs.writeFileString(path.join(fwdNoBakTargetWf, "b.py"), "# installed b\n");
        yield* fs.writeFileString(path.join(fwdNoBakStageWf, "b.py"), "# partial leftover b\n");
        yield* fs.writeFileString(
          path.join(fwdNoBakState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: fwdNoBakStage,
            requestedAt: 1,
            requestId: "req-r5-fwd-nobak",
            overwrite: true,
            attempts: 1,
            backupDir: fwdNoBakBackup,
            backedUpComplete: true,
            installedTargets: [fwdNoBakDb, fwdNoBakTargetWf],
            phase: "swapping",
          }),
        );
        yield* T3CodeMigration.runRequestedImport(fwdNoBakState, fwdNoBakBase, { onStartup: true });
        assert.isFalse(yield* fs.exists(path.join(fwdNoBakState, "t3-import-requested.json")));
        assert.isTrue(yield* fs.exists(path.join(fwdNoBakState, "t3-import-last-applied.json")));
        assert.isFalse(yield* fs.exists(path.join(fwdNoBakBackup, "workflows")));
        assert.equal(
          yield* fs.readFileString(path.join(fwdNoBakTargetWf, "a.py")),
          "# installed a\n",
        );
        assert.equal(
          yield* fs.readFileString(path.join(fwdNoBakTargetWf, "b.py")),
          "# installed b\n",
        );

        // R5-B3b: Forward swapping recovery WITH original backup when prior crash happened after EXDEV publish
        // before installedTargets updated (target/workflows exists AND complete staging/workflows/{a,b} exists)
        // clears target before installing instead of failing with ENOTEMPTY.
        const fwdWithBakBase = path.join(root, "r5-fwd-withbak");
        const fwdWithBakState = path.join(fwdWithBakBase, "userdata");
        const fwdWithBakDb = path.join(fwdWithBakState, "statev2.sqlite");
        const fwdWithBakStage = path.join(fwdWithBakState, ".t3-import-staging-r5-withbak");
        const fwdWithBakBackup = path.join(fwdWithBakState, "pre-t3-import-20261205-010104-dddddd");
        const fwdWithBakTargetWf = path.join(fwdWithBakBase, "workflows");
        const fwdWithBakStageWf = path.join(fwdWithBakStage, "workflows");
        const fwdWithBakBackupWf = path.join(fwdWithBakBackup, "workflows");
        yield* fs.makeDirectory(path.join(fwdWithBakStage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(fwdWithBakStageWf, { recursive: true });
        yield* fs.makeDirectory(fwdWithBakTargetWf, { recursive: true });
        yield* fs.makeDirectory(fwdWithBakBackupWf, { recursive: true });
        yield* seedRealSchemaDatabase(fwdWithBakDb, {
          projectPrefix: "fwd-wb",
          threadPrefix: "fwd-wb",
        });
        yield* fs.writeFileString(path.join(fwdWithBakTargetWf, "stale.py"), "# pre-crash\n");
        yield* fs.writeFileString(path.join(fwdWithBakStageWf, "a.py"), "# new a\n");
        yield* fs.writeFileString(path.join(fwdWithBakStageWf, "b.py"), "# new b\n");
        yield* fs.writeFileString(path.join(fwdWithBakBackupWf, "orig.py"), "# orig\n");
        yield* fs.writeFileString(
          path.join(fwdWithBakState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: fwdWithBakStage,
            requestedAt: 1,
            requestId: "req-r5-fwd-withbak",
            overwrite: true,
            attempts: 1,
            backupDir: fwdWithBakBackup,
            backedUpComplete: true,
            installedTargets: [fwdWithBakDb],
            phase: "swapping",
          }),
        );
        yield* T3CodeMigration.runRequestedImport(fwdWithBakState, fwdWithBakBase, {
          onStartup: true,
        });
        assert.isFalse(yield* fs.exists(path.join(fwdWithBakState, "t3-import-requested.json")));
        assert.isTrue(yield* fs.exists(path.join(fwdWithBakState, "t3-import-last-applied.json")));
        assert.isFalse(yield* fs.exists(path.join(fwdWithBakTargetWf, "stale.py")));
        assert.equal(yield* fs.readFileString(path.join(fwdWithBakTargetWf, "a.py")), "# new a\n");
        assert.equal(yield* fs.readFileString(path.join(fwdWithBakTargetWf, "b.py")), "# new b\n");
        assert.equal(
          yield* fs.readFileString(path.join(fwdWithBakBackupWf, "orig.py")),
          "# orig\n",
        );

        // R5-B3c: Forward swapping recovery when Loop 1 crashed after publishing backup/workflows before
        // removing target/workflows (backedUpComplete omitted/false) removes stale target and finishes cleanly.
        const fwdLoop1Base = path.join(root, "r5-fwd-loop1");
        const fwdLoop1State = path.join(fwdLoop1Base, "userdata");
        const fwdLoop1Db = path.join(fwdLoop1State, "statev2.sqlite");
        const fwdLoop1Stage = path.join(fwdLoop1State, ".t3-import-staging-r5-loop1");
        const fwdLoop1Backup = path.join(fwdLoop1State, "pre-t3-import-20261205-010105-eeeeee");
        const fwdLoop1TargetWf = path.join(fwdLoop1Base, "workflows");
        const fwdLoop1StageWf = path.join(fwdLoop1Stage, "workflows");
        const fwdLoop1BackupWf = path.join(fwdLoop1Backup, "workflows");
        yield* fs.makeDirectory(path.join(fwdLoop1Stage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(fwdLoop1StageWf, { recursive: true });
        yield* fs.makeDirectory(fwdLoop1TargetWf, { recursive: true });
        yield* fs.makeDirectory(fwdLoop1BackupWf, { recursive: true });
        yield* seedRealSchemaDatabase(path.join(fwdLoop1Stage, "userdata", "statev2.sqlite"), {
          projectPrefix: "fwd-l1",
          threadPrefix: "fwd-l1",
        });
        yield* fs.writeFileString(path.join(fwdLoop1TargetWf, "orig.py"), "# orig\n");
        yield* fs.writeFileString(path.join(fwdLoop1BackupWf, "orig.py"), "# orig\n");
        yield* fs.writeFileString(path.join(fwdLoop1StageWf, "incoming.py"), "# incoming\n");
        yield* fs.writeFileString(
          path.join(fwdLoop1State, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: fwdLoop1Stage,
            requestedAt: 1,
            requestId: "req-r5-fwd-loop1",
            overwrite: true,
            attempts: 1,
            backupDir: fwdLoop1Backup,
            backedUpComplete: false,
            installedTargets: [],
            phase: "swapping",
          }),
        );
        yield* T3CodeMigration.runRequestedImport(fwdLoop1State, fwdLoop1Base, { onStartup: true });
        assert.isFalse(yield* fs.exists(path.join(fwdLoop1State, "t3-import-requested.json")));
        assert.isTrue(yield* fs.exists(fwdLoop1Db));
        assert.isFalse(yield* fs.exists(path.join(fwdLoop1TargetWf, "orig.py")));
        assert.equal(
          yield* fs.readFileString(path.join(fwdLoop1TargetWf, "incoming.py")),
          "# incoming\n",
        );
        assert.equal(yield* fs.readFileString(path.join(fwdLoop1BackupWf, "orig.py")), "# orig\n");

        // R5-NB2: Exported mid-turn thread terminalizes active run/attempt/node/provider_turn/turn_items/
        // runtime_request and clears streaming=0 on messages, decoding cleanly via ProjectionStore.getThreadSnapshot.
        const midTurnHome = path.join(root, "home-r5-midturn");
        const midTurnBase = path.join(midTurnHome, ".yhcode");
        const midTurnState = path.join(midTurnBase, "userdata");
        const midTurnDb = path.join(midTurnState, "statev2.sqlite");
        yield* fs.makeDirectory(midTurnState, { recursive: true });
        const midThreadId = ThreadId.make("mid-turn-thread");
        const midRunId = RunId.make("mid-run-1");
        const midAttemptId = RunAttemptId.make("mid-att-1");
        const midNodeId = NodeId.make("mid-node-1");
        const midSessionId = ProviderSessionId.make("mid-sess-1");
        const midProvThreadId = ProviderThreadId.make("mid-pt-1");
        const midProvTurnId = ProviderTurnId.make("mid-turn-1");
        const midUserMsgId = MessageId.make("mid-msg-user");
        const midAsstMsgId = MessageId.make("mid-msg-asst");
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`PRAGMA journal_mode = WAL`;
          yield* runMigrations();
          yield* sql`
            INSERT INTO projection_projects (project_id, title, workspace_root, scripts_json, created_at, updated_at, deleted_at)
            VALUES ('mid-p1', 'Mid-Turn Project', '/tmp/mid', '[]', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_threads (
              thread_id, project_id, title, default_provider, runtime_mode, interaction_mode,
              provider_instance_id, created_at, updated_at, archived_at, deleted_at, payload_json
            )
            VALUES (
              ${midThreadId}, 'mid-p1', 'Mid-Turn Thread', 'codex', 'auto', 'default',
              'codex', ${NOW_ISO}, ${NOW_ISO}, NULL, NULL,
              ${JSON.stringify({
                id: midThreadId,
                projectId: "mid-p1",
                title: "Mid-Turn Thread",
                createdBy: "user",
                creationSource: "web",
                providerInstanceId: "codex",
                modelSelection: { instanceId: "codex", model: "gpt-6" },
                runtimeMode: "auto",
                interactionMode: "default",
                branch: null,
                worktreePath: null,
                activeProviderThreadId: midProvThreadId,
                lineage: {
                  parentThreadId: null,
                  relationshipToParent: null,
                  rootThreadId: midThreadId,
                },
                forkedFrom: null,
                createdAt: NOW_ISO,
                updatedAt: NOW_ISO,
                archivedAt: null,
                deletedAt: null,
                settledOverride: null,
                settledAt: null,
                lastVisitedAt: null,
              })}
            )
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_provider_sessions (
              provider_session_id, thread_id, provider, provider_instance_id, status, model, updated_at, payload_json
            )
            VALUES (
              ${midSessionId}, ${midThreadId}, 'codex', 'codex', 'running', 'gpt-6', ${NOW_ISO},
              ${JSON.stringify({
                id: midSessionId,
                driver: "codex",
                providerInstanceId: "codex",
                status: "running",
                cwd: "/tmp/mid",
                model: "gpt-6",
                capabilities: CodexProviderCapabilitiesV2,
                createdAt: NOW_ISO,
                updatedAt: NOW_ISO,
                lastError: null,
              })}
            )
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_provider_threads (
              provider_thread_id, thread_id, owner_node_id, provider, provider_instance_id,
              provider_session_id, status, first_run_ordinal, last_run_ordinal, updated_at, payload_json
            )
            VALUES (
              ${midProvThreadId}, ${midThreadId}, NULL, 'codex', 'codex', ${midSessionId},
              'active', 1, 1, ${NOW_ISO},
              ${JSON.stringify({
                id: midProvThreadId,
                appThreadId: midThreadId,
                ownerNodeId: null,
                driver: "codex",
                providerInstanceId: "codex",
                providerSessionId: midSessionId,
                nativeThreadRef: null,
                nativeConversationHeadRef: null,
                status: "active",
                firstRunOrdinal: 1,
                lastRunOrdinal: 1,
                handoffIds: [],
                forkedFrom: null,
                createdAt: NOW_ISO,
                updatedAt: NOW_ISO,
              })}
            )
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_runs (
              run_id, thread_id, ordinal, provider, provider_instance_id, provider_thread_id,
              status, requested_at, completed_at, payload_json
            )
            VALUES (
              ${midRunId}, ${midThreadId}, 1, 'codex', 'codex', ${midProvThreadId},
              'running', ${NOW_ISO}, NULL,
              ${JSON.stringify({
                id: midRunId,
                threadId: midThreadId,
                ordinal: 1,
                providerInstanceId: "codex",
                modelSelection: { instanceId: "codex", model: "gpt-6" },
                providerThreadId: midProvThreadId,
                userMessageId: midUserMsgId,
                rootNodeId: midNodeId,
                activeAttemptId: midAttemptId,
                status: "running",
                requestedAt: NOW_ISO,
                startedAt: NOW_ISO,
                completedAt: null,
                checkpointId: null,
                contextHandoffId: null,
              })}
            )
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_run_attempts (
              attempt_id, thread_id, run_id, attempt_ordinal, root_node_id, provider,
              provider_instance_id, provider_thread_id, provider_turn_id, status, payload_json
            )
            VALUES (
              ${midAttemptId}, ${midThreadId}, ${midRunId}, 1, ${midNodeId}, 'codex',
              'codex', ${midProvThreadId}, ${midProvTurnId}, 'running',
              ${JSON.stringify({
                id: midAttemptId,
                runId: midRunId,
                attemptOrdinal: 1,
                rootNodeId: midNodeId,
                providerInstanceId: "codex",
                providerThreadId: midProvThreadId,
                providerTurnId: midProvTurnId,
                reason: "initial",
                status: "running",
                startedAt: NOW_ISO,
                completedAt: null,
              })}
            )
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_nodes (
              node_id, thread_id, run_id, parent_node_id, root_node_id, kind, status,
              provider_thread_id, provider_turn_id, runtime_request_id, checkpoint_scope_id,
              started_at, completed_at, payload_json
            )
            VALUES (
              ${midNodeId}, ${midThreadId}, ${midRunId}, NULL, ${midNodeId}, 'root_turn', 'running',
              ${midProvThreadId}, ${midProvTurnId}, NULL, NULL, ${NOW_ISO}, NULL,
              ${JSON.stringify({
                id: midNodeId,
                threadId: midThreadId,
                runId: midRunId,
                parentNodeId: null,
                rootNodeId: midNodeId,
                kind: "root_turn",
                status: "running",
                countsForRun: true,
                providerThreadId: midProvThreadId,
                providerTurnId: midProvTurnId,
                nativeItemRef: null,
                runtimeRequestId: null,
                checkpointScopeId: null,
                startedAt: NOW_ISO,
                completedAt: null,
              })}
            )
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_provider_turns (
              provider_turn_id, thread_id, provider_thread_id, node_id, run_attempt_id,
              ordinal, status, started_at, completed_at, payload_json
            )
            VALUES (
              ${midProvTurnId}, ${midThreadId}, ${midProvThreadId}, ${midNodeId}, ${midAttemptId},
              1, 'running', ${NOW_ISO}, NULL,
              ${JSON.stringify({
                id: midProvTurnId,
                providerThreadId: midProvThreadId,
                nodeId: midNodeId,
                runAttemptId: midAttemptId,
                nativeTurnRef: null,
                ordinal: 1,
                status: "running",
                startedAt: NOW_ISO,
                completedAt: null,
              })}
            )
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_runtime_requests (
              runtime_request_id, thread_id, node_id, provider_turn_id, kind, status,
              created_at, resolved_at, payload_json
            )
            VALUES (
              'mid-req-1', ${midThreadId}, ${midNodeId}, ${midProvTurnId}, 'command', 'pending',
              ${NOW_ISO}, NULL,
              ${JSON.stringify({
                id: "mid-req-1",
                nodeId: midNodeId,
                providerTurnId: midProvTurnId,
                nativeRequestRef: null,
                kind: "command",
                status: "pending",
                responseCapability: { type: "live", providerSessionId: midSessionId },
                createdAt: NOW_ISO,
                resolvedAt: null,
              })}
            )
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_messages (
              message_id, thread_id, run_id, node_id, role, streaming, created_at, updated_at, payload_json
            )
            VALUES
              (
                ${midUserMsgId}, ${midThreadId}, ${midRunId}, ${midNodeId}, 'user', 0, ${NOW_ISO}, ${NOW_ISO},
                ${JSON.stringify({
                  id: midUserMsgId,
                  threadId: midThreadId,
                  runId: midRunId,
                  nodeId: midNodeId,
                  role: "user",
                  createdBy: "user",
                  creationSource: "web",
                  text: "Hello",
                  attachments: [],
                  streaming: false,
                  createdAt: NOW_ISO,
                  updatedAt: NOW_ISO,
                })}
              ),
              (
                ${midAsstMsgId}, ${midThreadId}, ${midRunId}, ${midNodeId}, 'assistant', 1, ${NOW_ISO}, ${NOW_ISO},
                ${JSON.stringify({
                  id: midAsstMsgId,
                  threadId: midThreadId,
                  runId: midRunId,
                  nodeId: midNodeId,
                  role: "assistant",
                  createdBy: "agent",
                  creationSource: "provider",
                  text: "Partial streaming response...",
                  attachments: [],
                  streaming: true,
                  createdAt: NOW_ISO,
                  updatedAt: NOW_ISO,
                })}
              )
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_turn_items (
              turn_item_id, thread_id, run_id, node_id, provider_thread_id, provider_turn_id,
              parent_item_id, ordinal, type, status, updated_at, payload_json
            )
            VALUES
              (
                'mid-item-asst', ${midThreadId}, ${midRunId}, ${midNodeId}, ${midProvThreadId}, ${midProvTurnId},
                NULL, 1, 'assistant_message', 'running', ${NOW_ISO},
                ${JSON.stringify({
                  id: "mid-item-asst",
                  threadId: midThreadId,
                  runId: midRunId,
                  nodeId: midNodeId,
                  providerThreadId: midProvThreadId,
                  providerTurnId: midProvTurnId,
                  nativeItemRef: null,
                  parentItemId: null,
                  ordinal: 1,
                  status: "running",
                  title: null,
                  startedAt: NOW_ISO,
                  completedAt: null,
                  updatedAt: NOW_ISO,
                  type: "assistant_message",
                  messageId: midAsstMsgId,
                  text: "Partial streaming response...",
                  streaming: true,
                })}
              ),
              (
                'mid-item-secret', ${midThreadId}, ${midRunId}, ${midNodeId}, ${midProvThreadId}, ${midProvTurnId},
                NULL, 2, 'secret_request', 'waiting', ${NOW_ISO},
                ${JSON.stringify({
                  id: "mid-item-secret",
                  threadId: midThreadId,
                  runId: midRunId,
                  nodeId: midNodeId,
                  providerThreadId: midProvThreadId,
                  providerTurnId: midProvTurnId,
                  nativeItemRef: null,
                  parentItemId: null,
                  ordinal: 2,
                  status: "waiting",
                  title: "API Key",
                  startedAt: NOW_ISO,
                  completedAt: null,
                  updatedAt: NOW_ISO,
                  type: "secret_request",
                  requestId: "sec-req-1",
                  label: "API Key",
                  reason: "Needed for call",
                  secretStatus: "pending",
                })}
              )
          `;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: midTurnDb })));

        const midExportDir = path.join(root, "r5-midturn-export");
        yield* T3CodeMigration.exportToT3Snapshot({
          sourceBaseDir: midTurnBase,
          sourceStateDir: midTurnState,
          sourceDbPath: midTurnDb,
          worktreesDir: path.join(midTurnBase, "worktrees"),
          destinationDir: midExportDir,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, midTurnHome));

        const midExportedDb = path.join(midExportDir, "userdata", "statev2.sqlite");
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          const projections = yield* ProjectionStore.ProjectionStoreV2;
          const snap = yield* projections.getThreadSnapshot(midThreadId);
          assert.equal(snap.projection.runs[0]?.status, "cancelled");
          assert.isNotNull(snap.projection.runs[0]?.completedAt);
          assert.equal(snap.projection.attempts[0]?.status, "cancelled");
          assert.isNotNull(snap.projection.attempts[0]?.completedAt);
          assert.equal(snap.projection.nodes[0]?.status, "cancelled");
          assert.isNotNull(snap.projection.nodes[0]?.completedAt);
          assert.equal(snap.projection.providerTurns[0]?.status, "cancelled");
          assert.isNotNull(snap.projection.providerTurns[0]?.completedAt);
          assert.equal(snap.projection.runtimeRequests[0]?.status, "cancelled");
          assert.equal(
            snap.projection.runtimeRequests[0]?.responseCapability.type,
            "not_resumable",
          );
          assert.isNotNull(snap.projection.runtimeRequests[0]?.resolvedAt);
          const asstMsg = snap.projection.messages.find((m) => m.id === midAsstMsgId);
          assert.isDefined(asstMsg);
          assert.equal(asstMsg?.streaming, false);
          const asstItem = snap.projection.turnItems.find((i) => i.id === "mid-item-asst");
          assert.equal(asstItem?.status, "cancelled");
          assert.equal(asstItem?.type === "assistant_message" ? asstItem.streaming : true, false);
          const secretItem = snap.projection.turnItems.find((i) => i.id === "mid-item-secret");
          assert.equal(secretItem?.status, "cancelled");
          assert.equal(
            secretItem?.type === "secret_request" ? secretItem.secretStatus : "pending",
            "cancelled",
          );
          const streamingRows = yield* sql<{ readonly count: number }>`
            SELECT COUNT(*) AS count FROM orchestration_v2_projection_messages WHERE streaming != 0
          `;
          assert.equal(Number(streamingRows[0]?.count ?? -1), 0);
        }).pipe(
          Effect.provide(
            ProjectionStore.layer.pipe(
              Layer.provide(NodeCrypto.layerDigest),
              Layer.provideMerge(
                NodeSqliteClient.layer({ filename: midExportedDb, readonly: true }),
              ),
            ),
          ),
        );
      }),
  );

  it.effect(
    "Round 6 regressions: recorded-only trash cleanup, ambiguous legacy rolling-back and swapping fail-closed guards, and export request-card sub-status cancellation",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const root = yield* fs.realPath(
          yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-r6-" }),
        );

        // R6-B1a: movePathSafe notifies onTrashPathAllocated BEFORE renaming src to the tombstone.
        const allocRoot = path.join(root, "r6-alloc");
        const allocSrc = path.join(allocRoot, "workflows");
        const allocDst = path.join(allocRoot, "workflows-dst");
        yield* fs.makeDirectory(allocSrc, { recursive: true });
        yield* fs.writeFileString(path.join(allocSrc, "a.py"), "# a\n");
        let allocatedTrashPath: string | null = null;
        let allocatedBeforeRename = false;
        let allocRenames = 0;
        T3CodeMigration.movePathSafe(allocSrc, allocDst, {
          onTrashPathAllocated: (trashPath) => {
            allocatedTrashPath = trashPath;
          },
          renameSync: (from, to) => {
            allocRenames += 1;
            if (allocRenames === 1) {
              const err = new Error("EXDEV") as NodeJS.ErrnoException;
              err.code = "EXDEV";
              throw err;
            }
            if (allocRenames === 3) {
              allocatedBeforeRename = allocatedTrashPath === String(to);
            }
            NodeFS.renameSync(from, to);
          },
        });
        assert.isNotNull(allocatedTrashPath);
        assert.isTrue(allocatedBeforeRename);

        // R6-B1b: Unrelated .t3-mig-trash-personal/saved survives BOTH forward swap recovery AND rollback,
        // while recorded migration tombstones ARE deleted and tampered out-of-scope trashPaths are ignored.
        const outsideVictim = path.join(root, ".t3-mig-trash-outside");
        yield* fs.writeFileString(outsideVictim, "must-not-delete");

        const fwdTrashBase = path.join(root, "r6-fwd-trash");
        const fwdTrashState = path.join(fwdTrashBase, "userdata");
        const fwdTrashDb = path.join(fwdTrashState, "statev2.sqlite");
        const fwdTrashStage = path.join(fwdTrashState, ".t3-import-staging-r6-trash");
        const fwdTrashBackup = path.join(fwdTrashState, "pre-t3-import-20261205-020201-111111");
        const fwdPersonalBase = path.join(fwdTrashBase, ".t3-mig-trash-personal", "saved");
        const fwdPersonalState = path.join(fwdTrashState, ".t3-mig-trash-personal", "saved");
        const fwdRecordedTrash = path.join(fwdTrashBase, ".t3-mig-trash-workflows-actual");
        yield* fs.makeDirectory(path.join(fwdTrashStage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(path.join(fwdTrashBackup, "userdata"), { recursive: true });
        yield* fs.makeDirectory(path.dirname(fwdPersonalBase), { recursive: true });
        yield* fs.makeDirectory(path.dirname(fwdPersonalState), { recursive: true });
        yield* fs.makeDirectory(fwdRecordedTrash, { recursive: true });
        yield* fs.writeFileString(fwdPersonalBase, "keep-base");
        yield* fs.writeFileString(fwdPersonalState, "keep-state");
        yield* fs.writeFileString(path.join(fwdRecordedTrash, "old.py"), "trash");
        yield* seedRealSchemaDatabase(fwdTrashDb, { projectPrefix: "r6-f", threadPrefix: "r6-f" });
        yield* fs.writeFileString(
          path.join(fwdTrashState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: fwdTrashStage,
            requestedAt: 1,
            requestId: "req-r6-fwd-trash",
            overwrite: true,
            attempts: 1,
            backupDir: fwdTrashBackup,
            backedUpComplete: true,
            installedTargets: [fwdTrashDb],
            trashPaths: [fwdRecordedTrash, outsideVictim],
            phase: "swapping",
          }),
        );
        yield* T3CodeMigration.runRequestedImport(fwdTrashState, fwdTrashBase, { onStartup: true });
        assert.equal(yield* fs.readFileString(fwdPersonalBase), "keep-base");
        assert.equal(yield* fs.readFileString(fwdPersonalState), "keep-state");
        assert.isFalse(yield* fs.exists(fwdRecordedTrash));
        assert.equal(yield* fs.readFileString(outsideVictim), "must-not-delete");

        const rbTrashBase = path.join(root, "r6-rb-trash");
        const rbTrashState = path.join(rbTrashBase, "userdata");
        const rbTrashDb = path.join(rbTrashState, "statev2.sqlite");
        const rbTrashStage = path.join(rbTrashState, ".t3-import-staging-r6-rb-trash");
        const rbTrashBackup = path.join(rbTrashState, "pre-t3-import-20261205-020202-222222");
        const rbPersonalBase = path.join(rbTrashBase, ".t3-mig-trash-personal", "saved");
        const rbPersonalState = path.join(rbTrashState, ".t3-mig-trash-personal", "saved");
        const rbRecordedTrash = path.join(rbTrashState, ".t3-mig-trash-settings.json-actual");
        yield* fs.makeDirectory(path.join(rbTrashStage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(path.join(rbTrashBackup, "userdata"), { recursive: true });
        yield* fs.makeDirectory(path.dirname(rbPersonalBase), { recursive: true });
        yield* fs.makeDirectory(path.dirname(rbPersonalState), { recursive: true });
        yield* fs.writeFileString(rbPersonalBase, "keep-rb-base");
        yield* fs.writeFileString(rbPersonalState, "keep-rb-state");
        yield* fs.writeFileString(rbRecordedTrash, "trash-rb");
        yield* seedRealSchemaDatabase(rbTrashDb, { projectPrefix: "r6-r", threadPrefix: "r6-r" });
        yield* fs.writeFileString(
          path.join(rbTrashState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: rbTrashStage,
            requestedAt: 1,
            requestId: "req-r6-rb-trash",
            overwrite: true,
            attempts: 1,
            backupDir: rbTrashBackup,
            hadTargetDb: true,
            restoredTargets: [],
            trashPaths: [rbRecordedTrash, outsideVictim],
            phase: "rolling-back",
          }),
        );
        yield* T3CodeMigration.runRequestedImport(rbTrashState, rbTrashBase, { onStartup: true });
        assert.equal(yield* fs.readFileString(rbPersonalBase), "keep-rb-base");
        assert.equal(yield* fs.readFileString(rbPersonalState), "keep-rb-state");
        assert.isFalse(yield* fs.exists(rbRecordedTrash));
        assert.equal(yield* fs.readFileString(outsideVictim), "must-not-delete");

        // R6-B2: Legacy rolling-back journal (omitting restoredTargets) with BOTH target/{a,b} and backup/{b}
        // refuses loudly and preserves both target, backup, and journal intact.
        const legRbBase = path.join(root, "r6-legacy-rb");
        const legRbState = path.join(legRbBase, "userdata");
        const legRbDb = path.join(legRbState, "statev2.sqlite");
        const legRbStage = path.join(legRbState, ".t3-import-staging-r6-leg-rb");
        const legRbBackup = path.join(legRbState, "pre-t3-import-20261205-020203-333333");
        const legRbTargetWf = path.join(legRbBase, "workflows");
        const legRbBackupWf = path.join(legRbBackup, "workflows");
        yield* fs.makeDirectory(path.join(legRbStage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(legRbTargetWf, { recursive: true });
        yield* fs.makeDirectory(legRbBackupWf, { recursive: true });
        yield* seedRealSchemaDatabase(legRbDb, { projectPrefix: "leg-rb", threadPrefix: "leg-rb" });
        yield* fs.writeFileString(path.join(legRbTargetWf, "a.py"), "# complete a\n");
        yield* fs.writeFileString(path.join(legRbTargetWf, "b.py"), "# complete b\n");
        yield* fs.writeFileString(path.join(legRbBackupWf, "b.py"), "# partial b\n");
        yield* fs.writeFileString(
          path.join(legRbState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: legRbStage,
            requestedAt: 1,
            requestId: "req-r6-leg-rb",
            overwrite: true,
            attempts: 1,
            backupDir: legRbBackup,
            hadTargetDb: true,
            phase: "rolling-back",
          }),
        );
        const legRbErr = yield* T3CodeMigration.runRequestedImport(legRbState, legRbBase, {
          onStartup: true,
        }).pipe(Effect.flip);
        assert.equal(legRbErr._tag, "T3MigrationError");
        assert.include(legRbErr.reason, legRbBackup);
        assert.isTrue(yield* fs.exists(path.join(legRbState, "t3-import-requested.json")));
        assert.isFalse(yield* fs.exists(path.join(legRbState, "t3-import-last-applied.json")));
        assert.equal(yield* fs.readFileString(path.join(legRbTargetWf, "a.py")), "# complete a\n");
        assert.equal(yield* fs.readFileString(path.join(legRbTargetWf, "b.py")), "# complete b\n");
        assert.equal(yield* fs.readFileString(path.join(legRbBackupWf, "b.py")), "# partial b\n");

        // R6-B3: Legacy swapping journal (omitting backedUpComplete/installedTargets) with backup, target/{a,b},
        // and staging/{b} refuses loudly without writing last-applied and preserves target, backup, staging, journal.
        const legSwBase = path.join(root, "r6-legacy-swap");
        const legSwState = path.join(legSwBase, "userdata");
        const legSwDb = path.join(legSwState, "statev2.sqlite");
        const legSwStage = path.join(legSwState, ".t3-import-staging-r6-leg-sw");
        const legSwBackup = path.join(legSwState, "pre-t3-import-20261205-020204-444444");
        const legSwTargetWf = path.join(legSwBase, "workflows");
        const legSwStageWf = path.join(legSwStage, "workflows");
        const legSwBackupWf = path.join(legSwBackup, "workflows");
        yield* fs.makeDirectory(path.join(legSwStage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(legSwTargetWf, { recursive: true });
        yield* fs.makeDirectory(legSwStageWf, { recursive: true });
        yield* fs.makeDirectory(legSwBackupWf, { recursive: true });
        yield* seedRealSchemaDatabase(legSwDb, { projectPrefix: "leg-sw", threadPrefix: "leg-sw" });
        yield* fs.writeFileString(path.join(legSwTargetWf, "a.py"), "# installed a\n");
        yield* fs.writeFileString(path.join(legSwTargetWf, "b.py"), "# installed b\n");
        yield* fs.writeFileString(path.join(legSwStageWf, "b.py"), "# partial b\n");
        yield* fs.writeFileString(path.join(legSwBackupWf, "orig.py"), "# orig\n");
        yield* fs.writeFileString(
          path.join(legSwState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: legSwStage,
            requestedAt: 1,
            requestId: "req-r6-leg-sw",
            overwrite: true,
            attempts: 1,
            backupDir: legSwBackup,
            phase: "swapping",
          }),
        );
        const legSwErr = yield* T3CodeMigration.runRequestedImport(legSwState, legSwBase, {
          onStartup: true,
        }).pipe(Effect.flip);
        assert.equal(legSwErr._tag, "T3MigrationError");
        assert.include(legSwErr.reason, legSwBackup);
        assert.isTrue(yield* fs.exists(path.join(legSwState, "t3-import-requested.json")));
        assert.isFalse(yield* fs.exists(path.join(legSwState, "t3-import-last-applied.json")));
        assert.equal(yield* fs.readFileString(path.join(legSwTargetWf, "a.py")), "# installed a\n");
        assert.equal(yield* fs.readFileString(path.join(legSwTargetWf, "b.py")), "# installed b\n");
        assert.equal(yield* fs.readFileString(path.join(legSwStageWf, "b.py")), "# partial b\n");
        assert.equal(yield* fs.readFileString(path.join(legSwBackupWf, "orig.py")), "# orig\n");

        // R6-B4: Export cancels pending sub-status on ALL FOUR request cards (secret, link, handoff, feedback)
        // and decodes cleanly through real ProjectionStore.getThreadSnapshot.
        const cardsHome = path.join(root, "home-r6-cards");
        const cardsBase = path.join(cardsHome, ".yhcode");
        const cardsState = path.join(cardsBase, "userdata");
        const cardsDb = path.join(cardsState, "statev2.sqlite");
        yield* fs.makeDirectory(cardsState, { recursive: true });
        const cardsThreadId = ThreadId.make("r6-cards-thread");
        const cardsRunId = RunId.make("r6-cards-run");
        const cardsNodeId = NodeId.make("r6-cards-node");
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`PRAGMA journal_mode = WAL`;
          yield* runMigrations();
          yield* sql`
            INSERT INTO projection_projects (project_id, title, workspace_root, scripts_json, created_at, updated_at, deleted_at)
            VALUES ('r6-p1', 'Cards Project', '/tmp/r6-cards', '[]', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_threads (
              thread_id, project_id, title, default_provider, runtime_mode, interaction_mode,
              provider_instance_id, created_at, updated_at, archived_at, deleted_at, payload_json
            )
            VALUES (
              ${cardsThreadId}, 'r6-p1', 'Cards Thread', 'codex', 'auto', 'default',
              'codex', ${NOW_ISO}, ${NOW_ISO}, NULL, NULL,
              ${JSON.stringify({
                id: cardsThreadId,
                projectId: "r6-p1",
                title: "Cards Thread",
                createdBy: "user",
                creationSource: "web",
                providerInstanceId: "codex",
                modelSelection: { instanceId: "codex", model: "gpt-6" },
                runtimeMode: "auto",
                interactionMode: "default",
                branch: null,
                worktreePath: null,
                activeProviderThreadId: null,
                lineage: {
                  parentThreadId: null,
                  relationshipToParent: null,
                  rootThreadId: cardsThreadId,
                },
                forkedFrom: null,
                createdAt: NOW_ISO,
                updatedAt: NOW_ISO,
                archivedAt: null,
                deletedAt: null,
                settledOverride: null,
                settledAt: null,
                lastVisitedAt: null,
              })}
            )
          `;
          const baseCard = (id: string, ordinal: number, title: string) => ({
            id,
            threadId: cardsThreadId,
            runId: cardsRunId,
            nodeId: cardsNodeId,
            providerThreadId: null,
            providerTurnId: null,
            nativeItemRef: null,
            parentItemId: null,
            ordinal,
            status: "waiting",
            title,
            startedAt: NOW_ISO,
            completedAt: null,
            updatedAt: NOW_ISO,
          });
          yield* sql`
            INSERT INTO orchestration_v2_projection_turn_items (
              turn_item_id, thread_id, run_id, node_id, provider_thread_id, provider_turn_id,
              parent_item_id, ordinal, type, status, updated_at, payload_json
            )
            VALUES
              (
                'card-secret', ${cardsThreadId}, ${cardsRunId}, ${cardsNodeId}, NULL, NULL,
                NULL, 1, 'secret_request', 'waiting', ${NOW_ISO},
                ${JSON.stringify({
                  ...baseCard("card-secret", 1, "Secret"),
                  type: "secret_request",
                  requestId: "sec-1",
                  label: "API Key",
                  reason: "Needed",
                  secretStatus: "pending",
                })}
              ),
              (
                'card-link', ${cardsThreadId}, ${cardsRunId}, ${cardsNodeId}, NULL, NULL,
                NULL, 2, 'link_request', 'waiting', ${NOW_ISO},
                ${JSON.stringify({
                  ...baseCard("card-link", 2, "Link VPS"),
                  type: "link_request",
                  reason: "Link remote host",
                  hint: "vps",
                  linkStatus: "pending",
                })}
              ),
              (
                'card-handoff', ${cardsThreadId}, ${cardsRunId}, ${cardsNodeId}, NULL, NULL,
                NULL, 3, 'handoff_request', 'waiting', ${NOW_ISO},
                ${JSON.stringify({
                  ...baseCard("card-handoff", 3, "Handoff"),
                  type: "handoff_request",
                  handoffStatus: "pending",
                })}
              ),
              (
                'card-feedback', ${cardsThreadId}, ${cardsRunId}, ${cardsNodeId}, NULL, NULL,
                NULL, 4, 'feedback_request', 'waiting', ${NOW_ISO},
                ${JSON.stringify({
                  ...baseCard("card-feedback", 4, "Feedback"),
                  type: "feedback_request",
                  preview: {
                    kind: "bug",
                    subject: "Test report",
                    expected: "Expected",
                    actual: "Actual",
                    workaround: "",
                    trace: null,
                  },
                  feedbackStatus: "pending",
                })}
              )
          `;
        }).pipe(Effect.provide(NodeSqliteClient.layer({ filename: cardsDb })));

        const cardsExportDir = path.join(root, "r6-cards-export");
        yield* T3CodeMigration.exportToT3Snapshot({
          sourceBaseDir: cardsBase,
          sourceStateDir: cardsState,
          sourceDbPath: cardsDb,
          worktreesDir: path.join(cardsBase, "worktrees"),
          destinationDir: cardsExportDir,
        }).pipe(Effect.provideService(HostProcess.HomeDirectory, cardsHome));

        const cardsExportedDb = path.join(cardsExportDir, "userdata", "statev2.sqlite");
        yield* Effect.gen(function* () {
          const projections = yield* ProjectionStore.ProjectionStoreV2;
          const snap = yield* projections.getThreadSnapshot(cardsThreadId);
          const secret = snap.projection.turnItems.find((i) => i.id === "card-secret");
          const link = snap.projection.turnItems.find((i) => i.id === "card-link");
          const handoff = snap.projection.turnItems.find((i) => i.id === "card-handoff");
          const feedback = snap.projection.turnItems.find((i) => i.id === "card-feedback");
          assert.equal(secret?.status, "cancelled");
          assert.equal(
            secret?.type === "secret_request" ? secret.secretStatus : "pending",
            "cancelled",
          );
          assert.equal(link?.status, "cancelled");
          assert.equal(link?.type === "link_request" ? link.linkStatus : "pending", "cancelled");
          assert.equal(handoff?.status, "cancelled");
          assert.equal(
            handoff?.type === "handoff_request" ? handoff.handoffStatus : "pending",
            "cancelled",
          );
          assert.equal(feedback?.status, "cancelled");
          assert.equal(
            feedback?.type === "feedback_request" ? feedback.feedbackStatus : "pending",
            "cancelled",
          );
        }).pipe(
          Effect.provide(
            ProjectionStore.layer.pipe(
              Layer.provide(NodeCrypto.layerDigest),
              Layer.provideMerge(
                NodeSqliteClient.layer({ filename: cardsExportedDb, readonly: true }),
              ),
            ),
          ),
        );
      }),
  );

  it.effect(
    "Round 7 regressions: symlinked nested userdata trash parent skipped and fresh pending import ignores stale trashPaths",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const root = yield* fs.realPath(
          yield* fs.makeTempDirectoryScoped({ prefix: "t3-mig-r7-" }),
        );

        // R7-B1a: Symlinked stagingDir/userdata pointing outside must NEVER let phase="applied" cleanup delete outside files.
        const outsideDir = path.join(root, "outside-victim-dir");
        const outsideFile = path.join(outsideDir, ".t3-mig-trash-victim");
        yield* fs.makeDirectory(outsideDir, { recursive: true });
        yield* fs.writeFileString(outsideFile, "outside-precious-data");

        const symAppliedBase = path.join(root, "r7-sym-applied");
        const symAppliedState = path.join(symAppliedBase, "userdata");
        const symAppliedDb = path.join(symAppliedState, "statev2.sqlite");
        const symAppliedStage = path.join(symAppliedState, ".t3-import-staging-r7-applied");
        yield* fs.makeDirectory(symAppliedStage, { recursive: true });
        yield* seedRealSchemaDatabase(symAppliedDb, {
          projectPrefix: "r7-ap",
          threadPrefix: "r7-ap",
        });
        NodeFS.symlinkSync(outsideDir, path.join(symAppliedStage, "userdata"));
        yield* fs.writeFileString(
          path.join(symAppliedState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: symAppliedStage,
            requestedAt: 1,
            requestId: "req-r7-sym-applied",
            overwrite: true,
            attempts: 1,
            trashPaths: [path.join(symAppliedStage, "userdata", ".t3-mig-trash-victim")],
            phase: "applied",
          }),
        );
        yield* T3CodeMigration.runRequestedImport(symAppliedState, symAppliedBase, {
          onStartup: true,
        });
        assert.equal(yield* fs.readFileString(outsideFile), "outside-precious-data");

        // R7-B1b: Symlinked backupDir/userdata pointing outside must NEVER let swapping/rollback cleanup delete outside files.
        const symSwapBase = path.join(root, "r7-sym-swap");
        const symSwapState = path.join(symSwapBase, "userdata");
        const symSwapDb = path.join(symSwapState, "statev2.sqlite");
        const symSwapStage = path.join(symSwapState, ".t3-import-staging-r7-swap");
        const symSwapBackup = path.join(symSwapState, "pre-t3-import-20261205-030301-111111");
        yield* fs.makeDirectory(path.join(symSwapStage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(symSwapBackup, { recursive: true });
        yield* seedRealSchemaDatabase(symSwapDb, { projectPrefix: "r7-sw", threadPrefix: "r7-sw" });
        NodeFS.symlinkSync(outsideDir, path.join(symSwapBackup, "userdata"));
        yield* fs.writeFileString(
          path.join(symSwapState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: symSwapStage,
            requestedAt: 1,
            requestId: "req-r7-sym-swap",
            overwrite: true,
            attempts: 1,
            backupDir: symSwapBackup,
            backedUpComplete: true,
            installedTargets: [symSwapDb],
            trashPaths: [path.join(symSwapBackup, "userdata", ".t3-mig-trash-victim")],
            phase: "swapping",
          }),
        );
        yield* T3CodeMigration.runRequestedImport(symSwapState, symSwapBase, { onStartup: true });
        assert.equal(yield* fs.readFileString(outsideFile), "outside-precious-data");

        // R7-B2: Fresh import (phase: "pending") with stale trashPaths in the marker ignores them
        // and leaves targetBaseDir/.t3-mig-trash-personal/saved intact.
        const pendBase = path.join(root, "r7-pending-stale-trash");
        const pendState = path.join(pendBase, "userdata");
        const pendStage = path.join(pendState, ".t3-import-staging-r7-pend");
        const pendStagedDb = path.join(pendStage, "userdata", "statev2.sqlite");
        const personalSaved = path.join(pendBase, ".t3-mig-trash-personal", "saved");
        yield* fs.makeDirectory(path.join(pendStage, "userdata"), { recursive: true });
        yield* fs.makeDirectory(path.dirname(personalSaved), { recursive: true });
        yield* fs.writeFileString(personalSaved, "keep-fresh-pending");
        yield* seedRealSchemaDatabase(pendStagedDb, {
          projectPrefix: "r7-p",
          threadPrefix: "r7-p",
        });
        yield* fs.writeFileString(
          path.join(pendState, "t3-import-requested.json"),
          JSON.stringify({
            stagingDir: pendStage,
            requestedAt: 1,
            requestId: "req-r7-pending-stale",
            overwrite: true,
            attempts: 0,
            trashPaths: [path.join(pendBase, ".t3-mig-trash-personal")],
            phase: "pending",
          }),
        );
        yield* T3CodeMigration.runRequestedImport(pendState, pendBase, { onStartup: true });
        assert.isTrue(yield* fs.exists(path.join(pendState, "t3-import-last-applied.json")));
        assert.equal(yield* fs.readFileString(personalSaved), "keep-fresh-pending");
      }),
  );
});
