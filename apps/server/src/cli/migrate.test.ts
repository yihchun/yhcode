import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, it } from "@effect/vitest";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as NetService from "@t3tools/shared/Net";
import * as NodeSqliteClient from "@t3tools/shared/nodeSqliteClient";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as SqlClient from "effect/sql/SqlClient";
import * as Command from "effect/cli/Command";
import * as TestConsole from "effect/testing/TestConsole";

import { makeCli } from "../binCli.ts";

const layerCli = Layer.mergeAll(NodeServices.layer, NodeCrypto.layer, NetService.layer);

const runMigrateCli = (args: ReadonlyArray<string>, fakeHome: string) =>
  Command.runWith(makeCli(), { version: "0.0.0" })(args).pipe(
    Effect.provide(layerCli),
    Effect.provideService(HostProcess.HomeDirectory, fakeHome),
  );

it.layer(NodeServices.layer)("CLI migrate commands", (it) => {
  it.effect("imports from T3 Code and exports back via `yhcode migrate`", () =>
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
        yield* sql`CREATE TABLE projection_projects (id TEXT PRIMARY KEY, deleted_at TEXT)`;
        yield* sql`INSERT INTO projection_projects VALUES ('p-cli', NULL)`;
        yield* sql`CREATE TABLE orchestration_v2_projection_threads (id TEXT PRIMARY KEY, deleted_at TEXT)`;
        yield* sql`INSERT INTO orchestration_v2_projection_threads VALUES ('t-cli', NULL)`;
        yield* sql`CREATE TABLE auth_sessions (session_id TEXT PRIMARY KEY)`;
        yield* sql`INSERT INTO auth_sessions VALUES ('s-cli')`;
      }).pipe(
        Effect.provide(NodeSqliteClient.layer({ filename: path.join(t3State, "statev2.sqlite") })),
      );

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
      assert.equal(exported.exportDir, exportDir);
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
