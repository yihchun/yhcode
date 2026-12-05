// @effect-diagnostics nodeBuiltinImport:off - The containment tests need real directories and symlinks.
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";

import * as NodeServices from "@effect/platform-node/NodeServices";
import {
  type Collaborator,
  type CollaboratorAccessLevel,
  CollaboratorId,
  CommandId,
  type OrchestrationV2AppThread,
  ProjectId,
  ProviderInstanceId,
  ThreadId,
} from "@t3tools/contracts";
import { expect, it } from "@effect/vitest";
import { afterAll } from "vite-plus/test";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";

import * as ProjectStore from "../orchestration-v2/ProjectStore.ts";
import * as ProjectionStore from "../orchestration-v2/ProjectionStore.ts";
import * as ServerSettings from "../serverSettings.ts";
import { collaboratorCommandRequirement } from "./collaboratorCommandPolicy.ts";
import * as CollaboratorService from "./CollaboratorService.ts";
import * as ThreadAccessService from "./ThreadAccessService.ts";

const bob = CollaboratorId.make("collab:bob");
const carol = CollaboratorId.make("collab:carol");
const asBob = { kind: "collaborator", collaboratorId: bob, via: "client" } as const;
const shared = ProjectId.make("project:shared");
const secret = ProjectId.make("project:secret");
const archivedProject = ProjectId.make("project:archived");
const now = DateTime.makeUnsafe("2026-12-01T00:00:00.000Z");
const iso = "2026-12-01T00:00:00.000Z";

const sandbox = NodeFS.realpathSync(
  NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "t3-access-")),
);
const sharedRoot = NodePath.join(sandbox, "shared");
const worktree = NodePath.join(sandbox, "shared-worktree");
const secretRoot = NodePath.join(sandbox, "secret");
const archivedRoot = NodePath.join(sandbox, "archived");
for (const dir of [
  sharedRoot,
  worktree,
  secretRoot,
  archivedRoot,
  NodePath.join(sharedRoot, "src"),
]) {
  NodeFS.mkdirSync(dir, { recursive: true });
}
afterAll(() => NodeFS.rmSync(sandbox, { recursive: true, force: true }));
// A link inside the shared project that points at the unshared one.
NodeFS.symlinkSync(secretRoot, NodePath.join(sharedRoot, "escape"));

function thread(
  id: string,
  input: {
    readonly projectId?: ProjectId;
    readonly shares?: ReadonlyArray<readonly [CollaboratorId, CollaboratorAccessLevel]>;
    readonly parent?: { readonly id: string; readonly relationship: "fork" | "subagent" };
    readonly worktreePath?: string | null;
    readonly archived?: boolean;
    readonly deleted?: boolean;
  } = {},
): OrchestrationV2AppThread {
  const threadId = ThreadId.make(id);
  return {
    createdBy: "user",
    creationSource: "web",
    id: threadId,
    projectId: input.projectId ?? shared,
    title: id,
    providerInstanceId: ProviderInstanceId.make("codex"),
    modelSelection: { instanceId: ProviderInstanceId.make("codex"), model: "gpt-5.5" },
    runtimeMode: "full-access",
    interactionMode: "default",
    branch: null,
    worktreePath: input.worktreePath ?? null,
    activeProviderThreadId: null,
    lineage: {
      parentThreadId: input.parent === undefined ? null : ThreadId.make(input.parent.id),
      relationshipToParent: input.parent?.relationship ?? null,
      rootThreadId: threadId,
    },
    forkedFrom: null,
    createdAt: now,
    updatedAt: now,
    archivedAt: input.archived === true ? now : null,
    settledOverride: null,
    settledAt: null,
    lastVisitedAt: null,
    deletedAt: input.deleted === true ? now : null,
    ...(input.shares === undefined
      ? {}
      : {
          collaboration: {
            kind: "collaboration",
            shares: input.shares.map(([collaboratorId, access]) => ({
              collaboratorId,
              access,
              grantedAt: iso,
              updatedAt: iso,
            })),
          },
        }),
  };
}

const threads = [
  thread("thread:read", { shares: [[bob, "read"]] }),
  thread("thread:write", { shares: [[bob, "write_content"]], worktreePath: worktree }),
  thread("thread:child", { parent: { id: "thread:write", relationship: "subagent" } }),
  thread("thread:grandchild", { parent: { id: "thread:child", relationship: "subagent" } }),
  thread("thread:fork", { parent: { id: "thread:write", relationship: "fork" } }),
  thread("thread:narrowed", {
    parent: { id: "thread:write", relationship: "subagent" },
    shares: [[bob, "read"]],
  }),
  thread("thread:secret", { projectId: secret }),
  thread("thread:carols", { projectId: secret, shares: [[carol, "write_full"]] }),
  thread("thread:archived", {
    projectId: archivedProject,
    shares: [[bob, "read_fork"]],
    archived: true,
  }),
  thread("thread:deleted", { projectId: secret, shares: [[bob, "write_full"]], deleted: true }),
];
const byId = new Map(threads.map((entry) => [entry.id, entry]));

const project = (projectId: ProjectId, workspaceRoot: string): ProjectStore.ProjectRow => ({
  projectId,
  title: projectId,
  hasCustomTitle: false,
  workspaceRoot,
  defaultModelSelection: null,
  defaultThreadEnvMode: null,
  autoPull: false,
  faviconPath: null,
  projectIcon: null,
  scripts: [],
  trackedFolders: [],
  pinnedAt: null,
  archivedAt: null,
  createdAt: iso,
  updatedAt: iso,
  deletedAt: null,
});
const projects = new Map([
  [shared, project(shared, sharedRoot)],
  [secret, project(secret, secretRoot)],
  [archivedProject, project(archivedProject, archivedRoot)],
]);

const collaborator = (id: CollaboratorId, revoked = false): Collaborator => ({
  id,
  name: id === bob ? "Bob" : "Carol",
  initials: id === bob ? "B" : "C",
  defaultAccess: "read",
  createdAt: iso,
  updatedAt: iso,
  ...(revoked ? { revokedAt: iso } : {}),
});

const layerAccess = (input: { readonly enabled?: boolean; readonly bobRevoked?: boolean } = {}) =>
  ThreadAccessService.layer.pipe(
    Layer.provide(
      Layer.mock(CollaboratorService.CollaboratorService)({
        get: (id) =>
          Effect.succeed(
            id === bob
              ? Option.some(collaborator(bob, input.bobRevoked))
              : id === carol
                ? Option.some(collaborator(carol))
                : Option.none(),
          ),
        directShares: (id) =>
          Effect.succeed(
            new Map(
              threads.flatMap((entry) => {
                const share = entry.collaboration?.shares.find((s) => s.collaboratorId === id);
                return share === undefined ? [] : [[entry.id, share.access] as const];
              }),
            ),
          ),
      }),
    ),
    Layer.provide(
      Layer.mock(ProjectionStore.ProjectionStoreV2)({
        findThread: (id) => Effect.succeed(byId.get(id) ?? null),
      }),
    ),
    Layer.provide(
      Layer.mock(ProjectStore.ProjectStoreV2)({
        get: (id) => Effect.succeed(Option.fromNullishOr(projects.get(id))),
      }),
    ),
    Layer.provide(
      ServerSettings.layerTest({
        collaboratorSharingEnabled: input.enabled ?? true,
        ownerDisplayName: "Alice Smith",
      }),
    ),
    Layer.provide(NodeServices.layer),
  );

it.effect("resolves direct shares, subagent inheritance and nothing through a fork", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const resolve = (id: string) => access.resolve(asBob, ThreadId.make(id));
    expect(yield* resolve("thread:read")).toBe("read");
    expect(yield* resolve("thread:write")).toBe("write_content");
    expect(yield* resolve("thread:child")).toBe("write_content");
    expect(yield* resolve("thread:grandchild")).toBe("write_content");
    // A subagent's own share wins over what it would inherit.
    expect(yield* resolve("thread:narrowed")).toBe("read");
    expect(yield* resolve("thread:fork")).toBe("none");
    expect(yield* resolve("thread:secret")).toBe("none");
    expect(yield* resolve("thread:carols")).toBe("none");
    expect(yield* resolve("thread:deleted")).toBe("none");
    expect(yield* resolve("thread:missing")).toBe("none");

    expect(yield* access.resolve({ kind: "owner" }, ThreadId.make("thread:secret"))).toBe("owner");
    expect(yield* access.resolve({ kind: "system" }, ThreadId.make("thread:secret"))).toBe("owner");
    expect(yield* access.allows(asBob, ThreadId.make("thread:child"), "write_content")).toBe(true);
    expect(yield* access.allows(asBob, ThreadId.make("thread:read"), "read_fork")).toBe(false);
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("stops inheriting past the depth limit", () =>
  Effect.gen(function* () {
    const chain = Array.from(
      { length: ThreadAccessService.MAX_INHERITANCE_DEPTH + 2 },
      (_, index) =>
        thread(
          `thread:depth-${index}`,
          index === 0
            ? { shares: [[bob, "read"]] }
            : { parent: { id: `thread:depth-${index - 1}`, relationship: "subagent" } },
        ),
    );
    const lookup = new Map(chain.map((entry) => [entry.id, entry]));
    const resolveAt = (index: number) =>
      ThreadAccessService.resolveCollaboratorAccess(bob, chain[index]!, (id) =>
        Effect.succeed(lookup.get(id) ?? null),
      );
    expect(yield* resolveAt(ThreadAccessService.MAX_INHERITANCE_DEPTH)).toBe("read");
    expect(yield* resolveAt(ThreadAccessService.MAX_INHERITANCE_DEPTH + 1)).toBeUndefined();
  }),
);

it.effect("grants nothing while sharing is off or the collaborator is revoked", () =>
  Effect.gen(function* () {
    for (const layer of [layerAccess({ enabled: false }), layerAccess({ bobRevoked: true })]) {
      const access = yield* ThreadAccessService.ThreadAccessService.pipe(Effect.provide(layer));
      expect(yield* access.resolve(asBob, ThreadId.make("thread:write"))).toBe("none");
      expect(yield* access.visibleProjectIds(bob)).toEqual(new Set());
      expect(yield* access.canLaunchInProject(bob, shared)).toBe(false);
    }
  }),
);

it.effect("derives visible projects and launch rights from live direct shares", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    // The archived share still shows its project; the deleted one does not count.
    expect(yield* access.visibleProjectIds(bob)).toEqual(new Set([shared, archivedProject]));
    expect(yield* access.canLaunchInProject(bob, shared)).toBe(true);
    // Only an archived `read_fork` share there: not enough to start fresh work.
    expect(yield* access.canLaunchInProject(bob, archivedProject)).toBe(false);
    expect(yield* access.canLaunchInProject(bob, secret)).toBe(false);
    expect(yield* access.canLaunchInProject(carol, shared)).toBe(false);
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("contains paths in visible roots after symlinks and matches write cwds exactly", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const rootOf = (target: string) =>
      access.visibleRootFor(bob, target).pipe(Effect.map(Option.getOrUndefined));
    expect(yield* rootOf(NodePath.join(sharedRoot, "src", "index.ts"))).toEqual({
      projectId: shared,
      rootPath: sharedRoot,
    });
    expect((yield* rootOf(NodePath.join(worktree, "a.txt")))?.rootPath).toBe(worktree);
    expect(yield* rootOf(NodePath.join(sharedRoot, "escape"))).toBeUndefined();
    expect(yield* rootOf(NodePath.join(sharedRoot, "..", "secret"))).toBeUndefined();
    expect(yield* rootOf(NodePath.join(sandbox, "unknown"))).toBeUndefined();

    const writable = (cwd: string) =>
      access.writableThreadForCwd(bob, cwd).pipe(Effect.map(Option.getOrUndefined));
    expect(yield* writable(worktree)).toBe(ThreadId.make("thread:write"));
    expect(yield* writable(`${worktree}/`)).toBe(ThreadId.make("thread:write"));
    // The project checkout is only shared read-only, and a subfolder is not the thread's cwd.
    expect(yield* writable(sharedRoot)).toBeUndefined();
    expect(yield* writable(NodePath.join(worktree, "src"))).toBeUndefined();
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("keeps a fenced agent to its thread and that thread's subagents", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const fenced = { kind: "fenced_thread", rootThreadId: ThreadId.make("thread:write") } as const;
    expect(yield* access.resolve(fenced, ThreadId.make("thread:grandchild"))).toBe("owner");
    expect(yield* access.resolve(fenced, ThreadId.make("thread:fork"))).toBe("none");
    expect(yield* access.resolve(fenced, ThreadId.make("thread:read"))).toBe("none");
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("decorates shared shells per viewer and leaves private ones bare", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const write = byId.get(ThreadId.make("thread:write"))!;
    expect(
      yield* access.decorateShell({ kind: "owner" }, byId.get(ThreadId.make("thread:secret"))!),
    ).toEqual({});
    expect(yield* access.decorateShell({ kind: "owner" }, write)).toEqual({
      collaborationKind: "collaboration",
      participants: [
        {
          kind: "collaborator",
          collaboratorId: bob,
          name: "Bob",
          initials: "B",
          access: "write_content",
        },
      ],
    });
    expect(yield* access.decorateShell(asBob, write)).toEqual({
      collaborationKind: "collaboration",
      threadAccess: "write_content",
      participants: [
        { kind: "owner", name: "Alice Smith", initials: "AS" },
        {
          kind: "collaborator",
          collaboratorId: bob,
          name: "Bob",
          initials: "B",
          access: "write_content",
        },
      ],
    });
    expect(yield* access.decorateShell(asBob, byId.get(ThreadId.make("thread:child"))!)).toEqual({
      threadAccess: "write_content",
    });
  }).pipe(Effect.provide(layerAccess())),
);

it("resolves what each command needs from a collaborator", () => {
  const commandId = CommandId.make("command:1");
  const threadId = ThreadId.make("thread:1");
  const otherId = ThreadId.make("thread:2");
  expect(
    collaboratorCommandRequirement({ type: "thread.visit", commandId, threadId } as never),
  ).toEqual({
    kind: "ignore",
  });
  expect(
    collaboratorCommandRequirement({ type: "thread.settle", commandId, threadId } as never),
  ).toEqual({ kind: "threads", grants: [{ threadId, minimum: "write_full" }] });
  expect(
    collaboratorCommandRequirement({
      type: "thread.fork",
      commandId,
      sourceThreadId: threadId,
      targetThreadId: otherId,
    } as never),
  ).toEqual({ kind: "threads", grants: [{ threadId, minimum: "read_fork" }] });
  expect(
    collaboratorCommandRequirement({
      type: "thread.merge_back",
      commandId,
      sourceThreadId: threadId,
      targetThreadId: otherId,
    } as never),
  ).toEqual({
    kind: "threads",
    grants: [
      { threadId, minimum: "read" },
      { threadId: otherId, minimum: "write_content" },
    ],
  });
  expect(
    collaboratorCommandRequirement({
      type: "thread.create",
      commandId,
      threadId,
      projectId: shared,
    } as never),
  ).toEqual({ kind: "launch", projectId: shared });
  expect(
    collaboratorCommandRequirement({ type: "prepared-run.release", commandId, threadId } as never),
  ).toEqual({ kind: "deny" });
});
