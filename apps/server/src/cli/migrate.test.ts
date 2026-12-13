// oxlint-disable effecttsgo/node-builtin-import -- tests assert directory listing invariance on ~/.t3.
import * as NodeFS from "node:fs";

import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, it } from "@effect/vitest";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as NetService from "@t3tools/shared/Net";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as NodeSqliteClient from "@t3tools/shared/nodeSqliteClient";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as SqlClient from "effect/sql/SqlClient";
import * as Command from "effect/cli/Command";
import * as TestConsole from "effect/testing/TestConsole";

import { makeCli } from "../binCli.ts";
import { runMigrations } from "../persistence/Migrations.ts";

const NOW_ISO = "2026-10-01T12:00:00.000Z";
const layerCli = Layer.mergeAll(
  NodeServices.layer,
  NodeCrypto.layer,
  NetService.layer,
  FetchHttpClient.layer,
);

const runMigrateCli = (args: ReadonlyArray<string>, fakeHome: string) =>
  Command.runWith(makeCli(), { version: "0.0.0" })(args).pipe(
    Effect.provide(layerCli),
    Effect.provideService(HostProcess.HomeDirectory, fakeHome),
  );

it.layer(NodeServices.layer)("CLI migrate commands", (it) => {
  it.effect(
    "imports from T3 Code, refuses targeting ~/.t3 without touching it, and exports back via `yhcode migrate`",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const root = yield* fs.makeTempDirectoryScoped({ prefix: "yh-cli-migrate-" });
        const fakeHome = path.join(root, "home");
        const t3Base = path.join(fakeHome, ".t3");
        const t3State = path.join(t3Base, "userdata");
        const yhBase = path.join(fakeHome, ".yhcode");
        const exportDir = path.join(root, "exported");

        yield* fs.makeDirectory(t3State, { recursive: true });
        yield* Effect.gen(function* () {
          const sql = yield* SqlClient.SqlClient;
          yield* sql`PRAGMA journal_mode = WAL`;
          yield* runMigrations();
          yield* sql`
            INSERT INTO projection_projects (project_id, title, workspace_root, scripts_json, created_at, updated_at, deleted_at)
            VALUES ('p-cli', 'CLI Project', '/tmp/cli', '[]', ${NOW_ISO}, ${NOW_ISO}, NULL)
          `;
          yield* sql`
            INSERT INTO orchestration_v2_projection_threads (
              thread_id, project_id, title, default_provider, runtime_mode, interaction_mode,
              created_at, updated_at, deleted_at, payload_json
            )
            VALUES ('t-cli', 'p-cli', 'CLI Thread', 'codex', 'auto', 'default', ${NOW_ISO}, ${NOW_ISO}, NULL, '{}')
          `;
        }).pipe(
          Effect.provide(
            NodeSqliteClient.layer({ filename: path.join(t3State, "statev2.sqlite") }),
          ),
        );

        // B5: Passing --base-dir ~/.t3 must fail BEFORE creating directories or server-owner.sqlite inside ~/.t3.
        const beforeT3StateFiles = NodeFS.readdirSync(t3State).sort();
        const selfTargetErr = yield* runMigrateCli(
          ["migrate", "from-t3", "--base-dir", t3Base],
          fakeHome,
        ).pipe(Effect.flip);
        assert.include(selfTargetErr.message, "~/.t3");
        assert.deepEqual(NodeFS.readdirSync(t3State).sort(), beforeT3StateFiles);

        yield* runMigrateCli(["migrate", "from-t3", "--base-dir", yhBase, "--json"], fakeHome);
        const importLines = yield* TestConsole.logLines;
        const imported = JSON.parse(String(importLines.at(-1))) as {
          readonly projectCount: number;
          readonly threadCount: number;
          readonly restarting: boolean;
        };
        assert.equal(imported.restarting, false);
        assert.equal(imported.projectCount, 1);
        assert.equal(imported.threadCount, 1);

        yield* runMigrateCli(
          ["migrate", "to-t3", exportDir, "--base-dir", yhBase, "--json"],
          fakeHome,
        );
        const exportLines = yield* TestConsole.logLines;
        const exported = JSON.parse(String(exportLines.at(-1))) as {
          readonly exportDir: string;
          readonly projectCount: number;
          readonly threadCount: number;
        };
        assert.equal(exported.exportDir, NodeFS.realpathSync.native(exportDir));
        assert.equal(exported.projectCount, 1);
        assert.equal(exported.threadCount, 1);
        assert.isTrue(yield* fs.exists(path.join(exportDir, "userdata", "statev2.sqlite")));
        assert.isTrue(yield* fs.exists(path.join(exportDir, "RESTORE_TO_T3CODE.txt")));

        // Exporting directly into ~/.t3 fails cleanly with a UserError.
        const refused = yield* runMigrateCli(
          ["migrate", "to-t3", path.join(t3Base, "overwrite"), "--base-dir", yhBase],
          fakeHome,
        ).pipe(Effect.flip);
        assert.include(refused.message, "~/.t3");
      }).pipe(Effect.provide(Layer.fresh(TestConsole.layer))),
  );
});
