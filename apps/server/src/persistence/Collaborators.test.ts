import { assert, it } from "@effect/vitest";
import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { ThreadId } from "@t3tools/contracts/baseSchemas";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as SqlClient from "effect/sql/SqlClient";

import { CollaboratorRepository, layer as collaboratorRepositoryLayer } from "./Collaborators.ts";
import * as Sqlite from "./Sqlite.ts";

const layer = it.layer(collaboratorRepositoryLayer.pipe(Layer.provide(Sqlite.layerMemory)));

const bob = CollaboratorId.make("collab:bob");
const carol = CollaboratorId.make("collab:carol");
const thread = ThreadId.make("thread-1");
const at = (day: number) => `2026-12-${String(day).padStart(2, "0")}T00:00:00.000Z`;
const share = (collaboratorId: CollaboratorId, access: "read" | "write_full", day = 1) => ({
  collaboratorId,
  access,
  grantedAt: at(1),
  updatedAt: at(day),
});

layer("CollaboratorRepository", (it) => {
  it.effect("bumps the directory version on every create, update and first revoke", () =>
    Effect.gen(function* () {
      const repository = yield* CollaboratorRepository;
      const start = yield* repository.directoryVersion;

      const created = yield* repository.create({
        id: bob,
        name: "Bob",
        initials: "B",
        defaultAccess: "read",
        createdAt: at(1),
      });
      assert.strictEqual(created.kind, "ok");
      if (created.kind !== "ok") return;
      assert.strictEqual(created.directoryVersion, start + 1);
      assert.deepStrictEqual(created.collaborator, {
        id: bob,
        name: "Bob",
        initials: "B",
        defaultAccess: "read",
        createdAt: at(1),
        updatedAt: at(1),
      });

      assert.deepStrictEqual(
        yield* repository.create({
          id: carol,
          name: " bob",
          initials: "C",
          defaultAccess: "read",
          createdAt: at(1),
        }),
        { kind: "duplicate_name" },
      );

      const updated = yield* repository.update({
        id: bob,
        name: "Bobby",
        runtimeModeCeiling: "auto",
        updatedAt: at(2),
      });
      assert.strictEqual(updated.kind, "ok");
      if (updated.kind !== "ok") return;
      assert.strictEqual(updated.directoryVersion, start + 2);
      assert.strictEqual(updated.collaborator.name, "Bobby");
      assert.strictEqual(updated.collaborator.initials, "B");
      assert.strictEqual(updated.collaborator.runtimeModeCeiling, "auto");

      const cleared = yield* repository.update({
        id: bob,
        runtimeModeCeiling: null,
        updatedAt: at(3),
      });
      assert.isTrue(cleared.kind === "ok" && cleared.collaborator.runtimeModeCeiling === undefined);

      const revoked = yield* repository.revoke({ id: bob, revokedAt: at(4) });
      assert.isTrue(revoked.kind === "ok" && revoked.collaborator.revokedAt === at(4));
      const version = yield* repository.directoryVersion;
      const again = yield* repository.revoke({ id: bob, revokedAt: at(5) });
      assert.isTrue(again.kind === "ok" && again.collaborator.revokedAt === at(4));
      assert.strictEqual(yield* repository.directoryVersion, version);

      assert.deepStrictEqual(yield* repository.update({ id: bob, name: "B2", updatedAt: at(6) }), {
        kind: "revoked",
      });
      assert.deepStrictEqual(yield* repository.revoke({ id: carol, revokedAt: at(6) }), {
        kind: "not_found",
      });

      assert.deepStrictEqual(yield* repository.list({ includeRevoked: false }), []);
      assert.deepStrictEqual(
        (yield* repository.list({ includeRevoked: true })).map((collaborator) => collaborator.name),
        ["Bobby"],
      );
      assert.isTrue(Option.isSome(yield* repository.getById(bob)));

      // A revoked name is free again.
      const reused = yield* repository.create({
        id: carol,
        name: "Bobby",
        initials: "BB",
        defaultAccess: "write_full",
        createdAt: at(7),
      });
      assert.strictEqual(reused.kind, "ok");
      assert.strictEqual(
        yield* repository.bumpDirectoryVersion,
        yield* repository.directoryVersion,
      );
    }),
  );

  it.effect("moves watermarks only for collaborators whose share rows changed", () =>
    Effect.gen(function* () {
      const repository = yield* CollaboratorRepository;
      assert.strictEqual(yield* repository.visibilityWatermark(bob), 0);

      assert.deepStrictEqual(
        yield* repository.replaceThreadShares({
          threadId: thread,
          shares: [share(bob, "read"), share(carol, "write_full")],
          sequence: 10,
        }),
        [bob, carol],
      );
      assert.deepStrictEqual(
        yield* repository.replaceThreadShares({
          threadId: thread,
          shares: [share(bob, "write_full", 2), share(carol, "write_full")],
          sequence: 11,
        }),
        [bob],
      );
      assert.strictEqual(yield* repository.visibilityWatermark(bob), 11);
      assert.strictEqual(yield* repository.visibilityWatermark(carol), 10);
      assert.deepStrictEqual(yield* repository.listThreadShares(bob), [
        { threadId: thread, ...share(bob, "write_full", 2) },
      ]);

      assert.deepStrictEqual(
        yield* repository.replaceThreadShares({ threadId: thread, shares: [], sequence: 12 }),
        [bob, carol],
      );
      assert.deepStrictEqual(yield* repository.listThreadShares(carol), []);
      assert.strictEqual(yield* repository.visibilityWatermark(carol), 12);

      // A replayed older event never moves a watermark back.
      yield* repository.advanceVisibilityWatermarks({ collaboratorIds: [carol], sequence: 5 });
      assert.strictEqual(yield* repository.visibilityWatermark(carol), 12);
      yield* repository.advanceVisibilityWatermarks({ collaboratorIds: [carol], sequence: 13 });
      assert.strictEqual(yield* repository.visibilityWatermark(carol), 13);
    }),
  );
});

it.layer(collaboratorRepositoryLayer.pipe(Layer.provideMerge(Sqlite.layerMemory)))(
  "CollaboratorRepository with rows this build cannot read",
  (it) => {
    it.effect("leaves an unreadable row out, and reads an unreadable fence as the narrowest", () =>
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient;
        const repository = yield* CollaboratorRepository;
        yield* repository.create({
          id: bob,
          name: "Bob",
          initials: "B",
          defaultAccess: "read",
          createdAt: at(1),
        });
        yield* sql`
          INSERT INTO collaborators (id, name, initials, default_access, created_at, updated_at)
          VALUES (${carol}, 'Carol', 'C', 'some_future_level', ${at(1)}, ${at(1)})
        `;
        yield* sql`
          INSERT INTO projection_thread_shares (thread_id, collaborator_id, access, granted_at, updated_at)
          VALUES (${thread}, ${bob}, 'read', ${at(1)}, ${at(1)}),
            ('thread-2', ${bob}, 'some_future_level', ${at(1)}, ${at(1)})
        `;
        const payload = (fence: unknown) =>
          JSON.stringify({ collaboration: { kind: "collaboration", shares: [], mcpFence: fence } });
        for (const [threadId, fence] of [
          ["thread-fenced", { kind: "collaborator", collaboratorId: bob }],
          ["thread-odd-fence", { kind: "some_future_fence" }],
        ] as const) {
          yield* sql`
            INSERT INTO orchestration_v2_projection_threads (
              thread_id, project_id, title, default_provider, runtime_mode, interaction_mode,
              created_at, updated_at, payload_json
            ) VALUES (
              ${threadId}, 'project', 'T', 'codex', 'full-access', 'default', ${at(1)}, ${at(1)},
              ${payload(fence)}
            )
          `;
        }

        const listed = yield* repository.list({ includeRevoked: true });
        assert.deepStrictEqual(
          listed.map((collaborator) => collaborator.id),
          [bob],
        );
        const shares = yield* repository.listThreadShares(bob);
        assert.deepStrictEqual(
          shares.map((row) => row.threadId),
          [thread],
        );
        assert.deepStrictEqual(yield* repository.listMcpFences, [
          {
            threadId: ThreadId.make("thread-fenced"),
            fence: { kind: "collaborator", collaboratorId: bob },
          },
          {
            threadId: ThreadId.make("thread-odd-fence"),
            fence: { kind: "thread_subagents", rootThreadId: ThreadId.make("thread-odd-fence") },
          },
        ]);
      }),
    );

    it.effect("fails to list active ids when a stored id is not canonical", () =>
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient;
        const repository = yield* CollaboratorRepository;
        yield* sql`
          INSERT INTO collaborators (id, name, initials, default_access, created_at, updated_at)
          VALUES (' collab:padded ', 'Padded', 'P', 'read', ${at(1)}, ${at(1)})
        `;

        const result = yield* Effect.exit(repository.activeIds);

        assert.isTrue(result._tag === "Failure");
      }),
    );
  },
);
