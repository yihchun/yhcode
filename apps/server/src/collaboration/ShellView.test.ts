import { type CollaboratorAccessLevel, CollaboratorId } from "@t3tools/contracts/collaborator";
import type { OrchestrationProjectShell } from "@t3tools/contracts/orchestrationProject";
import type { OrchestrationV2ThreadShell } from "@t3tools/contracts/orchestrationV2";
import { ProjectId, ThreadId } from "@t3tools/contracts/baseSchemas";
import { expect, it } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as PubSub from "effect/PubSub";
import * as Ref from "effect/Ref";
import * as Stream from "effect/Stream";

import { type CollaboratorChange, CollaboratorService } from "./CollaboratorService.ts";
import { makeCollaboratorShellView, type ShellDelta } from "./ShellView.ts";
import { ThreadAccessService, type VisibleThread } from "./ThreadAccessService.ts";

const bob = CollaboratorId.make("collab:bob");
const projectA = ProjectId.make("project:a");
const projectB = ProjectId.make("project:b");
const shellOf = (id: string, projectId = projectA, parent?: string) =>
  ({
    id: ThreadId.make(id),
    projectId,
    lineage: {
      parentThreadId: parent === undefined ? null : ThreadId.make(parent),
      relationshipToParent: parent === undefined ? null : "subagent",
      rootThreadId: ThreadId.make(parent ?? id),
    },
  }) as OrchestrationV2ThreadShell;
const projectOf = (id: ProjectId) => ({ id }) as OrchestrationProjectShell;

const makeHarness = Effect.gen(function* () {
  const shares = yield* Ref.make(
    new Map<ThreadId, { readonly access: CollaboratorAccessLevel; readonly projectId: ProjectId }>([
      [ThreadId.make("thread:a"), { access: "read", projectId: projectA }],
    ]),
  );
  const version = yield* Ref.make(4);
  const watermark = yield* Ref.make(10);
  const changes = yield* PubSub.unbounded<CollaboratorChange>();
  const subscribed = yield* Deferred.make<void>();
  const layer = Layer.mergeAll(
    Layer.mock(ThreadAccessService)({
      visibleThreads: () =>
        Ref.get(shares).pipe(Effect.map((current) => new Map<ThreadId, VisibleThread>(current))),
      decorateShells: (_actor, shells) =>
        Effect.succeed(shells.map((shell) => ({ ...shell, threadAccess: "read" as const }))),
    }),
    Layer.mock(CollaboratorService)({
      directShares: () =>
        Ref.get(shares).pipe(
          Effect.map((current) => new Map([...current].map(([id, s]) => [id, s.access]))),
        ),
      directoryVersion: Ref.get(version),
      visibilityWatermark: () => Ref.get(watermark),
      subscribeChanges: PubSub.subscribe(changes).pipe(
        Effect.tap(() => Deferred.succeed(subscribed, undefined)),
        Effect.map(Stream.fromSubscription),
      ),
    }),
  );
  const view = yield* makeCollaboratorShellView(bob, {
    latestSequence: Effect.succeed(20),
    readShells: (threadIds) =>
      Ref.get(shares).pipe(
        Effect.map((current) =>
          threadIds.map((id) => shellOf(id, current.get(id)?.projectId ?? projectA)),
        ),
      ),
    listProjects: (projectIds) => Effect.succeed(projectIds.map(projectOf)),
  }).pipe(Effect.provide(layer));
  return { view, shares, version, watermark, changes, subscribed, layer };
});

const run = (harness: Effect.Success<typeof makeHarness>, items: ReadonlyArray<ShellDelta>) =>
  Stream.runCollect(harness.view.mapItems(Stream.fromIterable(items))).pipe(
    Effect.map((collected) => Array.from(collected)),
  );

it.effect("snapshots only what is shared, with the directory version it was named from", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    if (Option.isNone(harness.view.loadSnapshot)) throw new Error("expected a snapshot loader");
    const { snapshot } = yield* harness.view.loadSnapshot.value;
    expect(snapshot.threads.map((thread) => thread.id)).toEqual(["thread:a"]);
    expect(snapshot.threads[0]?.threadAccess).toBe("read");
    expect(snapshot.projects.map((project) => project.id)).toEqual([projectA]);
    expect(snapshot.collaboratorDirectoryVersion).toBe(4);
  }),
);

it.effect("drops events on threads it cannot see before reading any row", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    if (Option.isNone(harness.view.loadSnapshot)) throw new Error("expected a snapshot loader");
    yield* harness.view.loadSnapshot.value;
    const items = yield* run(harness, [
      { kind: "thread.updated", sequence: 21, location: "active", thread: shellOf("thread:x") },
      { kind: "project.updated", sequence: 22, project: projectOf(projectB) },
      { kind: "thread.updated", sequence: 23, location: "active", thread: shellOf("thread:a") },
    ]);
    expect(items.map((item) => item.kind)).toEqual(["thread.updated"]);
    expect(items[0]?.sequence).toBe(23);
  }),
);

it.effect("drops a kind it does not scope rather than passing it through", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    if (Option.isNone(harness.view.loadSnapshot)) throw new Error("expected a snapshot loader");
    yield* harness.view.loadSnapshot.value;
    const items = yield* run(harness, [
      { kind: "project.renamed", sequence: 21, workspaceRoot: "/private" } as unknown as ShellDelta,
      {
        kind: "visibility.delta",
        sequence: 22,
        upsertProjects: [projectOf(projectB)],
        upsertThreads: [shellOf("thread:x", projectB)],
        removeThreadIds: [],
        removeProjectIds: [],
      },
    ]);
    expect(items).toEqual([]);
  }),
);

it.effect("delivers a first thread in a new project, and its removal, as one delta each", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    if (Option.isNone(harness.view.loadSnapshot)) throw new Error("expected a snapshot loader");
    yield* harness.view.loadSnapshot.value;
    yield* Ref.update(harness.shares, (current) =>
      new Map(current).set(ThreadId.make("thread:b"), {
        access: "write_content",
        projectId: projectB,
      }),
    );
    const gained = yield* run(harness, [
      {
        kind: "thread.updated",
        sequence: 30,
        location: "active",
        thread: shellOf("thread:b", projectB),
      },
    ]);
    expect(gained).toEqual([
      {
        kind: "visibility.delta",
        sequence: 30,
        upsertProjects: [projectOf(projectB)],
        upsertThreads: [{ ...shellOf("thread:b", projectB), threadAccess: "read" }],
        removeThreadIds: [],
        removeProjectIds: [],
      },
    ]);

    yield* Ref.update(harness.shares, (current) => {
      const next = new Map(current);
      next.delete(ThreadId.make("thread:b"));
      return next;
    });
    const lost = yield* run(harness, [
      {
        kind: "thread.updated",
        sequence: 31,
        location: "active",
        thread: shellOf("thread:b", projectB),
      },
    ]);
    expect(lost).toEqual([
      {
        kind: "visibility.delta",
        sequence: 31,
        upsertProjects: [],
        upsertThreads: [],
        removeThreadIds: [ThreadId.make("thread:b")],
        removeProjectIds: [projectB],
      },
    ]);
  }),
);

it.effect("refuses to resume once the visible set or the directory moved past the cursor", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    expect(yield* harness.view.canResume(12, 4)).toBe(true);
    // A share changed at sequence 10, after a cursor of 9.
    expect(yield* harness.view.canResume(9, 4)).toBe(false);
    // A rename moved the directory to 5 while the client held rows named at 4.
    yield* Ref.set(harness.version, 5);
    expect(yield* harness.view.canResume(12, 4)).toBe(false);
    expect(yield* harness.view.canResume(12, undefined)).toBe(false);
  }),
);

it.effect("refreshes badges on a rename without a sequence, and ends when access is revoked", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    if (Option.isNone(harness.view.loadSnapshot)) throw new Error("expected a snapshot loader");
    yield* harness.view.loadSnapshot.value;
    const collected = yield* Effect.forkChild(
      Stream.runCollect(harness.view.sideItems).pipe(Effect.exit),
    );
    yield* Deferred.await(harness.subscribed);
    yield* PubSub.publish(harness.changes, { type: "directory.updated", directoryVersion: 5 });
    yield* PubSub.publish(harness.changes, {
      type: "collaborator.revoked",
      collaboratorId: bob,
      directoryVersion: 6,
    });
    const exit = yield* Fiber.await(collected);
    expect(exit._tag).toBe("Success");
    if (exit._tag !== "Success") return;
    expect(exit.value._tag).toBe("Failure");
  }).pipe(Effect.scoped),
);

it.effect("archiving a shared thread takes it off the collaborator's active list", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    if (Option.isNone(harness.view.loadSnapshot)) throw new Error("expected a snapshot loader");
    yield* harness.view.loadSnapshot.value;
    // Still shared, so still visible: only the active list loses it.
    const items = yield* run(harness, [
      {
        kind: "thread.removed",
        sequence: 21,
        location: "active",
        threadId: ThreadId.make("thread:a"),
      },
    ]);
    expect(items).toEqual([
      {
        kind: "visibility.delta",
        sequence: 21,
        upsertProjects: [],
        upsertThreads: [],
        removeThreadIds: ["thread:a"],
        removeProjectIds: [],
      },
    ]);
  }),
);
