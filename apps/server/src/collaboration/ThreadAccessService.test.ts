// oxlint-disable effecttsgo/node-builtin-import -- The containment tests need real directories and symlinks.
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";

import * as NodeServices from "@effect/platform-node/NodeServices";
import { ChatAttachmentId } from "@t3tools/contracts/chatAttachment";
import {
  type Collaborator,
  type CollaboratorAccessLevel,
  CollaboratorId,
} from "@t3tools/contracts/collaborator";
import {
  CommandId,
  MessageId,
  RunId,
  RuntimeRequestId,
  ProjectId,
  ThreadId,
} from "@t3tools/contracts/baseSchemas";
import type {
  OrchestrationV2AppThread,
  OrchestrationV2Command,
  OrchestrationV2ThreadShell,
  OrchestrationV2ThreadStreamItem,
  OrchestrationV2TurnItem,
} from "@t3tools/contracts/orchestrationV2";
import { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import { expect, it } from "@effect/vitest";
import { afterAll } from "vite-plus/test";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";

import { withClaimedIds } from "../orchestration-v2/AttachmentClaims.ts";
import * as ProjectStore from "../orchestration-v2/ProjectStore.ts";
import * as ProjectionStore from "../orchestration-v2/ProjectionStore.ts";
import * as ServerSettings from "../serverSettings.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import {
  collaboratorCommandRequirement,
  isClientMetadataUpdate,
} from "./collaboratorCommandPolicy.ts";
import * as CollaboratorService from "./CollaboratorService.ts";
import * as ThreadAccessService from "./ThreadAccessService.ts";

const bob = CollaboratorId.make("collab:bob");
const carol = CollaboratorId.make("collab:carol");
const asBob = { kind: "collaborator", collaboratorId: bob, via: "client" } as const;
const shared = ProjectId.make("project:shared");
const secret = ProjectId.make("project:secret");
const archivedProject = ProjectId.make("project:archived");
const innerProject = ProjectId.make("project:inner");
const now = DateTime.makeUnsafe("2026-12-01T00:00:00.000Z");
const iso = "2026-12-01T00:00:00.000Z";

const sandbox = NodeFS.realpathSync(
  NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "t3-access-")),
);
const sharedRoot = NodePath.join(sandbox, "shared");
const worktree = NodePath.join(sandbox, "shared-worktree");
const secretRoot = NodePath.join(sandbox, "secret");
const archivedRoot = NodePath.join(sandbox, "archived");
// Bob's own fully shared worktree, and one he shares with a private thread of the owner's.
const ownTree = NodePath.join(sandbox, "own-tree");
const sharedTree = NodePath.join(sandbox, "shared-tree");
// A worktree kept inside its project's own checkout.
const nestedTree = NodePath.join(sharedRoot, ".worktrees", "nested");
// A shared project whose checkout sits inside another shared project's.
const innerRoot = NodePath.join(sharedRoot, "inner");
for (const dir of [
  NodePath.join(innerRoot, "src"),
  NodePath.join(nestedTree, "src"),
  ownTree,
  sharedTree,
  sharedRoot,
  worktree,
  secretRoot,
  NodePath.join(secretRoot, "sub"),
  archivedRoot,
  NodePath.join(sharedRoot, "src"),
]) {
  NodeFS.mkdirSync(dir, { recursive: true });
}
afterAll(() => NodeFS.rmSync(sandbox, { recursive: true, force: true }));
// A link inside the shared project that points at the unshared one.
NodeFS.symlinkSync(secretRoot, NodePath.join(sharedRoot, "escape"));
// One a level down, so `link/..` collapses to the shared root on paper but climbs into the secret.
NodeFS.symlinkSync(NodePath.join(secretRoot, "sub"), NodePath.join(sharedRoot, "deep"));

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
  thread("thread:own-tree", { shares: [[bob, "write_full"]], worktreePath: ownTree }),
  thread("thread:shared-tree", { shares: [[bob, "write_full"]], worktreePath: sharedTree }),
  thread("thread:owners-tree", { worktreePath: sharedTree }),
  thread("thread:nested", { shares: [[bob, "write_content"]], worktreePath: nestedTree }),
  thread("thread:inner", { projectId: innerProject, shares: [[bob, "read"]] }),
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
  [innerProject, project(innerProject, innerRoot)],
]);

const collaborator = (id: CollaboratorId, revoked = false): Collaborator => ({
  id,
  name: id === bob ? "Bob" : "Carol",
  initials: id === bob ? "B" : "C",
  defaultAccess: "read",
  createdAt: iso,
  updatedAt: iso,
  ...(revoked ? { revokedAt: iso } : {}),
  // Carol may not run agents above approval-required.
  ...(id === carol ? { runtimeModeCeiling: "approval-required" as const } : {}),
});

// What each thread's messages show. `thread:write` and a colliding `Thread:Write` share the
// `thread-write` segment, so only exact membership tells their files apart.
const ownFile = "thread-write-00000000-0000-4000-8000-000000000000-png";
const collidingFile = "thread-write-11111111-1111-4111-8111-111111111111-png";
const shownFiles = new Map<string, ReadonlyArray<string>>([
  ["thread:write", [ownFile]],
  ["Thread:Write", [collidingFile]],
  ["thread:carols", ["thread-carols-00000000-0000-4000-8000-000000000000-png"]],
]);

const queuedRuns = new Map([
  [RunId.make("run:bobs"), { userMessageId: MessageId.make("message:bobs"), author: bob }],
  [RunId.make("run:owners"), { userMessageId: MessageId.make("message:owners"), author: null }],
]);
const runtimeRequestKinds = new Map<string, string>([
  ["request:command", "command"],
  ["request:question", "user_input"],
  ["request:auth", "auth_refresh"],
]);

const layerAccess = (
  input: {
    readonly enabled?: boolean;
    /** A pending sign-out keeps collaborators out even with sharing on. */
    readonly signOutPending?: boolean;
    readonly bobRevoked?: boolean;
    /** Null leaves the owner's name blank. */
    readonly ownerDisplayName?: string | null;
    readonly threads?: ReadonlyArray<OrchestrationV2AppThread>;
  } = {},
) => {
  const rows = input.threads ?? threads;
  const rowsById = new Map(rows.map((entry) => [entry.id, entry]));
  return ThreadAccessService.layer.pipe(
    Layer.provide(
      Layer.mock(CollaboratorService.CollaboratorService)({
        admitsCollaborators: Effect.succeed((input.enabled ?? true) && !input.signOutPending),
        get: (id) =>
          Effect.succeed(
            id === bob
              ? Option.some(collaborator(bob, input.bobRevoked))
              : id === carol
                ? Option.some(collaborator(carol))
                : Option.none(),
          ),
        sharedThreadIds: Effect.succeed(
          new Set(rows.filter((entry) => entry.collaboration !== undefined).map((e) => e.id)),
        ),
        directShares: (id) =>
          Effect.succeed(
            new Map(
              rows.flatMap((entry) => {
                const share = entry.collaboration?.shares.find((s) => s.collaboratorId === id);
                return share === undefined ? [] : [[entry.id, share.access] as const];
              }),
            ),
          ),
      }),
    ),
    Layer.provide(
      Layer.mock(ProjectionStore.ProjectionStoreV2)({
        findThread: (id) => Effect.succeed(rowsById.get(id) ?? null),
        getThreadShownAttachmentIds: (id) => Effect.succeed(shownFiles.get(id) ?? []),
        listLiveNestedThreads: () =>
          Effect.succeed(
            rows.flatMap((entry) =>
              entry.deletedAt === null && entry.lineage.relationshipToParent === "subagent"
                ? [
                    {
                      threadId: entry.id,
                      parentThreadId: entry.lineage.parentThreadId!,
                      projectId: entry.projectId,
                      sideChat: false,
                    },
                  ]
                : [],
            ),
          ),
        getThreadWorktreePaths: () =>
          Effect.succeed(
            rows.flatMap((entry) =>
              entry.worktreePath === null || entry.deletedAt !== null
                ? []
                : [{ threadId: entry.id, worktreePath: entry.worktreePath }],
            ),
          ),
        getThreadRecords: ((_threadId: ThreadId, _fields: unknown, filter?: { runIds?: [RunId] }) =>
          Effect.succeed({
            runs: (filter?.runIds ?? []).flatMap((runId) => {
              const run = queuedRuns.get(runId);
              return run === undefined ? [] : [{ id: runId, userMessageId: run.userMessageId }];
            }),
          })) as never,
        getMessagesById: (_threadId, messageIds) =>
          Effect.succeed(
            new Map(
              messageIds.flatMap((messageId) => {
                const run = [...queuedRuns.values()].find((r) => r.userMessageId === messageId);
                return run === undefined
                  ? []
                  : [
                      [
                        messageId,
                        {
                          id: messageId,
                          ...(run.author === null
                            ? {}
                            : {
                                author: {
                                  kind: "collaborator",
                                  collaboratorId: run.author,
                                  name: "Bob",
                                  initials: "B",
                                  via: "client",
                                },
                              }),
                        },
                      ] as const,
                    ];
              }),
            ) as never,
          ),
        getRuntimeRequest: (_threadId, requestId) =>
          Effect.succeed(
            (runtimeRequestKinds.has(requestId)
              ? { id: requestId, kind: runtimeRequestKinds.get(requestId) }
              : undefined) as never,
          ),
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
        ...(input.ownerDisplayName === null
          ? {}
          : { ownerDisplayName: input.ownerDisplayName ?? "Alice Smith" }),
      }),
    ),
    Layer.provide(
      Layer.mock(ServerEnvironment.ServerEnvironment)({
        getDescriptor: Effect.succeed({ label: "YHmac" } as never),
      }),
    ),
    Layer.provide(NodeServices.layer),
  );
};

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

it.effect("grants nothing while sharing is off, a sign-out is pending, or Bob is revoked", () =>
  Effect.gen(function* () {
    for (const layer of [
      layerAccess({ enabled: false }),
      layerAccess({ signOutPending: true }),
      layerAccess({ bobRevoked: true }),
    ]) {
      const access = yield* ThreadAccessService.ThreadAccessService.pipe(Effect.provide(layer));
      // Socket calls, signed asset URLs and upload URLs all check through these.
      expect(yield* access.isActive(bob)).toBe(false);
      expect(yield* access.resolve(asBob, ThreadId.make("thread:write"))).toBe("none");
      expect(yield* access.allows(asBob, ThreadId.make("thread:write"), "read")).toBe(false);
      expect(Option.isNone(yield* access.visibleRootFor(bob, sharedRoot))).toBe(true);
      expect(Option.isNone(yield* access.writableThreadForCwd(bob, worktree))).toBe(true);
      expect(yield* access.visibleProjectIds(bob)).toEqual(new Set());
      expect(yield* access.canLaunchInProject(bob, shared)).toBe(false);
    }
  }),
);

it.effect("derives visible projects and launch rights from live direct shares", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    // The archived share still shows its project; the deleted one does not count.
    expect(yield* access.visibleProjectIds(bob)).toEqual(
      new Set([shared, archivedProject, innerProject]),
    );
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
    expect(yield* rootOf(NodePath.join(sharedRoot, "escape", "missing.txt"))).toBeUndefined();
    expect((yield* rootOf(NodePath.join(sharedRoot, "src", "new.ts")))?.rootPath).toBe(sharedRoot);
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

it.effect("refuses home, relative and padded paths a handler would resolve elsewhere", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    // Resolved against this process's folder it lands in the shared root; a handler expands `~`
    // to the home folder and resolves relative paths against its own folder instead.
    const relativeIntoShared = NodePath.relative(process.cwd(), NodePath.join(sharedRoot, "src"));
    const relativeIntoWorktree = NodePath.relative(process.cwd(), worktree);
    for (const requested of ["~", "~/x", relativeIntoShared, ` ${sharedRoot}`, `${sharedRoot} `]) {
      expect(Option.isNone(yield* access.visibleRootFor(bob, requested))).toBe(true);
    }
    for (const requested of ["~", relativeIntoWorktree, ` ${worktree}`]) {
      expect(Option.isNone(yield* access.writableThreadForCwd(bob, requested))).toBe(true);
      expect(yield* access.isThreadWorkspace(ThreadId.make("thread:write"), requested)).toBe(false);
    }
    expect(yield* access.mayChangeCheckout(bob, NodePath.relative(process.cwd(), ownTree))).toBe(
      false,
    );
    expect(
      yield* access.worktreeRemoval(bob, {
        cwd: sharedRoot,
        path: NodePath.relative(process.cwd(), ownTree),
      }),
    ).toBe("denied");
    expect(
      yield* access.worktreeRemoval(bob, {
        cwd: NodePath.relative(process.cwd(), sharedRoot),
        path: ownTree,
      }),
    ).toBe("denied");
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("refuses `..` that the OS would climb from a link's target", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    // `chdir` and `git -C` follow `deep` into the secret project, then climb to its root.
    const climbed = `${sharedRoot}/deep/..`;
    expect(NodeFS.realpathSync.native(climbed)).toBe(secretRoot);
    expect(Option.isNone(yield* access.visibleRootFor(bob, climbed))).toBe(true);
    expect(Option.isNone(yield* access.visibleRootFor(bob, `${sharedRoot}/src/..`))).toBe(true);
    const writeThread = ThreadId.make("thread:write");
    expect(yield* access.threadWorkspaceContains(writeThread, `${worktree}/x/..`)).toBe(false);
    expect(yield* access.isThreadWorkspace(writeThread, `${worktree}/x/..`)).toBe(false);
    expect(Option.isNone(yield* access.writableThreadForCwd(bob, `${worktree}/x/..`))).toBe(true);
    expect(ThreadAccessService.collaboratorFileTarget(sharedRoot, "deep/../x")).toBeUndefined();
    expect(ThreadAccessService.collaboratorFileTarget(sharedRoot, "deep\\..\\x")).toBeUndefined();
    expect(
      ThreadAccessService.collaboratorFileTarget(sharedRoot, `${sharedRoot}/deep/../x`, {
        hostAbsolute: "linux",
      }),
    ).toBeUndefined();
    expect(ThreadAccessService.collaboratorFileTarget(sharedRoot, "src/a..b")).toBe(
      NodePath.join(sharedRoot, "src", "a..b"),
    );
  }).pipe(Effect.provide(layerAccess())),
);

it("never looks up a network or device path outside a root the owner already uses", () => {
  const mayResolve = (value: string, roots: ReadonlyArray<string>) =>
    ThreadAccessService.collaboratorPathMayResolve(NodePath.win32, value, roots);
  const roots = ["C:\\work\\shared", "\\\\nas\\projects\\app"];
  for (const value of [
    "\\\\attacker\\share\\x",
    "//attacker/share/x",
    "\\\\?\\UNC\\attacker\\share",
    "\\\\?\\C:\\work\\shared\\a.ts",
    "\\\\.\\pipe\\x",
    "\\\\nas\\projects\\other",
  ]) {
    expect(mayResolve(value, roots)).toBe(false);
  }
  expect(mayResolve("\\\\nas\\projects\\app\\src\\a.ts", roots)).toBe(true);
  expect(mayResolve("C:\\work\\shared\\a.ts", roots)).toBe(true);
  expect(mayResolve("C:\\elsewhere", [])).toBe(true);
  expect(mayResolve("\\\\attacker\\share", [])).toBe(false);
});

it.effect("keeps a fenced agent to its thread and that thread's subagents", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const fenced = { kind: "fenced_thread", rootThreadId: ThreadId.make("thread:write") } as const;
    expect(yield* access.resolve(fenced, ThreadId.make("thread:grandchild"))).toBe("owner");
    expect(yield* access.resolve(fenced, ThreadId.make("thread:fork"))).toBe("none");
    expect(yield* access.resolve(fenced, ThreadId.make("thread:read"))).toBe("none");
  }).pipe(Effect.provide(layerAccess())),
);

// Only an older version could have shared a captain, so its shares stay stored and grant nothing.
it.effect.each([
  ["a captain", { captain: { promotedAt: iso } }],
  ["a former captain, or a fork of one", { captain: null, captainEndedAt: iso }],
] as const)("gives nobody access through %s", ([, role]) => {
  const captain = { ...thread("thread:captain", { shares: [[bob, "write_full"]] }), ...role };
  const worker = thread("thread:worker", {
    parent: { id: "thread:captain", relationship: "subagent" },
  });
  const moved = thread("thread:moved", {
    parent: { id: "thread:captain", relationship: "subagent" },
  });
  const taken = {
    ...moved,
    takenOver: { at: iso, lineage: thread("thread:moved").lineage },
  } satisfies OrchestrationV2AppThread;
  return Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    for (const { id } of [captain, worker, taken]) {
      expect(yield* access.resolve(asBob, id)).toBe("none");
    }
    expect([...(yield* access.visibleThreads(bob)).keys()]).toEqual([]);
    expect(yield* access.canLaunchInProject(bob, shared)).toBe(false);
    const stop = { type: "thread.stop", commandId: CommandId.make("stop"), threadId: captain.id };
    expect(yield* access.authorizeCommand(asBob, stop as never)).toBe("deny");
    const fenced = { kind: "fenced_thread", rootThreadId: captain.id } as const;
    expect(yield* access.resolve(fenced, taken.id)).toBe("none");
  }).pipe(Effect.provide(layerAccess({ threads: [captain, worker, taken] })));
});

// Only an older version could have shared these, so their own shares grant nothing either.
it.effect("gives nobody access to a thread a captain runs, here or over a link", () => {
  const shares = [[bob, "write_full"]] as const;
  const captain = { ...thread("thread:captain"), captain: { promotedAt: iso } };
  const worker = thread("thread:worker", {
    parent: { id: "thread:captain", relationship: "subagent" },
    shares,
  });
  const claimed = {
    ...thread("thread:claimed", { shares }),
    takenOver: { at: iso, lineage: thread("thread:claimed").lineage },
  } satisfies OrchestrationV2AppThread;
  const nested = thread("thread:claimed-worker", {
    parent: { id: "thread:claimed", relationship: "subagent" },
    shares,
  });
  return Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    for (const { id } of [worker, claimed, nested]) {
      expect(yield* access.resolve(asBob, id)).toBe("none");
    }
    expect([...(yield* access.visibleThreads(bob)).keys()]).toEqual([]);
  }).pipe(Effect.provide(layerAccess({ threads: [captain, worker, claimed, nested] })));
});

it("keeps a captain's other threads, and what the owner wrote in them, from collaborators", () => {
  const record = {
    id: ThreadId.make("thread:read"),
    captain: { promotedAt: iso },
    takenOver: { at: iso, lineage: thread("thread:read").lineage },
    linkedThreads: [{ title: "Private plan" }],
  } as unknown as OrchestrationV2AppThread;
  const item = {
    id: "turn-item:captain-said:1",
    type: "system_notice",
    message: "You wrote to Private plan",
    captainThread: { title: "Private plan", taken: true, told: false, said: "secret words" },
  } as unknown as OrchestrationV2TurnItem;
  const snapshot = ThreadAccessService.projectionForCollaborator({
    thread: record,
    turnItems: [item],
    visibleTurnItems: [{ item }] as never,
  });
  const events = [
    { type: "turn-item.updated", payload: item },
    { type: "thread.metadata-updated", payload: record },
  ].map((event) =>
    ThreadAccessService.threadStreamItemForCollaborator({
      kind: "event",
      sequence: 1,
      event,
    } as unknown as OrchestrationV2ThreadStreamItem),
  );
  expect(snapshot.thread.captain).toEqual({ promotedAt: iso });
  expect(JSON.stringify([snapshot, events])).not.toMatch(/Private plan|secret words|takenOver/);
});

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
  // A captain runs the owner's other threads, so a collaborator cannot start one either.
  expect(
    collaboratorCommandRequirement({
      type: "thread.create",
      commandId,
      threadId,
      projectId: shared,
      captain: true,
    } as never),
  ).toEqual({ kind: "deny" });
  // Groups organize the owner's sidebar, so even full access cannot regroup a thread.
  expect(
    collaboratorCommandRequirement({
      type: "thread.group.set",
      commandId,
      threadId,
      group: null,
    } as never),
  ).toEqual({ kind: "deny" });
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

it.effect("authorizes commands by level, guards and cascades, and quietly ignores read marks", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const asCarol = { kind: "collaborator", collaboratorId: carol, via: "client" } as const;
    const commandId = CommandId.make("command:auth");
    const at = (id: string) => ThreadId.make(id);
    const authorize = (
      command: Parameters<typeof access.authorizeCommand>[1],
      actor: Parameters<typeof access.authorizeCommand>[0] = asBob,
      cascade: ReadonlyArray<ThreadId> = [],
    ) => access.authorizeCommand(actor, command, cascade);

    expect(
      yield* authorize({
        type: "thread.visit",
        commandId,
        threadId: at("thread:read"),
        visitedAt: iso,
      }),
    ).toBe("ignore");
    expect(yield* authorize({ type: "thread.stop", commandId, threadId: at("thread:read") })).toBe(
      "deny",
    );
    expect(yield* authorize({ type: "thread.stop", commandId, threadId: at("thread:write") })).toBe(
      "allow",
    );
    expect(
      yield* authorize({ type: "thread.stop", commandId, threadId: at("thread:grandchild") }),
    ).toBe("allow");
    // Owners and the server are never checked.
    expect(
      yield* authorize(
        {
          type: "thread.share.set",
          commandId,
          threadId: at("thread:secret"),
          collaboratorId: bob,
          access: "read",
        },
        { kind: "owner" },
      ),
    ).toBe("allow");
    expect(
      yield* authorize({
        type: "thread.share.set",
        commandId,
        threadId: at("thread:write"),
        collaboratorId: bob,
        access: "write_full",
      }),
    ).toBe("deny");
    // Server-internal commands are never a collaborator's.
    expect(
      yield* authorize({
        type: "thread.background-work.settle",
        commandId,
        threadId: at("thread:write"),
      } as never),
    ).toBe("deny");

    // Leaving names only yourself.
    expect(
      yield* authorize({
        type: "thread.share.leave",
        commandId,
        threadId: at("thread:read"),
        collaboratorId: bob,
      }),
    ).toBe("allow");
    expect(
      yield* authorize({
        type: "thread.share.leave",
        commandId,
        threadId: at("thread:read"),
        collaboratorId: carol,
      }),
    ).toBe("deny");

    // write_content edits and cancels only the collaborator's own queued prompts.
    const cancel = (runId: string) =>
      authorize({
        type: "queued-run.cancel",
        commandId,
        threadId: at("thread:write"),
        runId: RunId.make(runId),
      });
    expect(yield* cancel("run:bobs")).toBe("allow");
    expect(yield* cancel("run:owners")).toBe("deny");
    expect(
      yield* authorize(
        {
          type: "queued-run.cancel",
          commandId,
          threadId: at("thread:carols"),
          runId: RunId.make("run:owners"),
        },
        asCarol,
      ),
    ).toBe("allow");

    // Below full access a collaborator may answer questions, never approve tools or sign in.
    const respond = (requestId: string, actor = asCarol) =>
      authorize(
        {
          type: "runtime-request.respond",
          commandId,
          threadId: at("thread:carols"),
          requestId: RuntimeRequestId.make(requestId),
        },
        actor,
      );
    expect(yield* respond("request:question")).toBe("allow");
    expect(yield* respond("request:command")).toBe("deny");
    expect(yield* respond("request:auth")).toBe("deny");
    expect(
      yield* authorize(
        {
          type: "thread.runtime-mode.set",
          commandId,
          threadId: at("thread:carols"),
          runtimeMode: "full-access",
        },
        asCarol,
      ),
    ).toBe("deny");
    expect(
      yield* authorize(
        {
          type: "thread.runtime-mode.set",
          commandId,
          threadId: at("thread:carols"),
          runtimeMode: "approval-required",
        },
        asCarol,
      ),
    ).toBe("allow");

    // Deleting a thread changes its side chats and subagents too.
    expect(
      yield* authorize(
        { type: "thread.delete", commandId, threadId: at("thread:carols") },
        asCarol,
        [at("thread:secret")],
      ),
    ).toBe("deny");
    expect(
      yield* authorize(
        { type: "thread.delete", commandId, threadId: at("thread:carols") },
        asCarol,
      ),
    ).toBe("allow");

    // Fresh threads only in a project with a forkable live share.
    const create = (projectId: ProjectId) =>
      authorize({
        type: "thread.create",
        commandId,
        threadId: at("thread:new"),
        projectId,
      } as never);
    expect(yield* create(shared)).toBe("allow");
    expect(yield* create(secret)).toBe("deny");

    // A fenced agent stays within its thread and that thread's subagents.
    const fenced = { kind: "fenced_thread", rootThreadId: at("thread:write") } as const;
    expect(
      yield* authorize({ type: "thread.stop", commandId, threadId: at("thread:child") }, fenced),
    ).toBe("allow");
    expect(
      yield* authorize({ type: "thread.stop", commandId, threadId: at("thread:fork") }, fenced),
    ).toBe("deny");
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("lets a collaborator's prompt carry only this thread's files and readable context", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const threadId = ThreadId.make("thread:write");
    const attachment = (id: string) => ({
      type: "image" as const,
      id: ChatAttachmentId.make(id),
      name: "a.png",
      mimeType: "image/png",
      sizeBytes: 1,
    });
    const send = (input: {
      attachments?: ReadonlyArray<ReturnType<typeof attachment>>;
      context?: unknown;
    }) =>
      access.authorizeCommand(asBob, {
        type: "message.dispatch",
        commandId: CommandId.make("command:send"),
        threadId,
        messageId: MessageId.make("message:send"),
        text: "hi",
        attachments: input.attachments ?? [],
        ...(input.context === undefined ? {} : { context: input.context }),
        dispatchMode: { type: "start_immediately" },
        createdBy: "user",
        creationSource: "web",
      } as never);
    const own = attachment(ownFile);
    const foreign = attachment("thread-secret-00000000-0000-4000-8000-000000000000-png");
    expect(yield* send({ attachments: [own] })).toBe("allow");
    expect(yield* send({ attachments: [foreign] })).toBe("deny");
    // Another thread's file under the same segment is not this thread's.
    const colliding = attachment(collidingFile);
    expect(yield* send({ attachments: [colliding] })).toBe("deny");
    // A copy this command just claimed from the sender's own upload is, though no thread shows it.
    const fresh = attachment("thread-write-22222222-2222-4222-8222-222222222222-png");
    expect(yield* send({ attachments: [fresh] })).toBe("deny");
    expect(yield* send({ attachments: [fresh] }).pipe(withClaimedIds([fresh.id]))).toBe("allow");
    const threadContext = (id: string) => ({
      version: 1,
      records: [
        {
          contextId: "ctx-1",
          label: "x",
          kind: "thread",
          environmentId: "env",
          threadId: id,
          title: "x",
        },
      ],
    });
    expect(yield* send({ context: threadContext("thread:read") })).toBe("allow");
    expect(yield* send({ context: threadContext("thread:secret") })).toBe("deny");

    // An edit that keeps its attachments still names only this thread's files in its context.
    const imageContext = (attachmentId: string) => ({
      version: 1,
      records: [{ contextId: "ctx-2", label: "a.png", kind: "image", attachmentId }],
    });
    const editKeepingAttachments = (context: unknown) =>
      access.authorizeCommand(asBob, {
        type: "queued-run.edit",
        commandId: CommandId.make("command:edit"),
        threadId,
        runId: RunId.make("run:bobs"),
        text: "hi",
        context,
      } as never);
    expect(yield* editKeepingAttachments(imageContext(own.id))).toBe("allow");
    expect(yield* editKeepingAttachments(imageContext(foreign.id))).toBe("deny");
    expect(yield* editKeepingAttachments(imageContext(colliding.id))).toBe("deny");

    // An answer's files are this thread's too, or another thread's file would be signed here.
    const answer = (id: string) =>
      access.authorizeCommand(
        { kind: "collaborator", collaboratorId: carol, via: "client" },
        {
          type: "runtime-request.respond",
          commandId: CommandId.make("command:answer"),
          threadId: ThreadId.make("thread:carols"),
          requestId: RuntimeRequestId.make("request:question"),
          attachmentsByQuestionId: { q1: [attachment(id)] },
        },
      );
    expect(yield* answer("thread-carols-00000000-0000-4000-8000-000000000000-png")).toBe("allow");
    expect(yield* answer(foreign.id)).toBe("deny");
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("names a blank owner after this machine, as Settings promises", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    expect(yield* access.attribution({ kind: "owner" })).toEqual({
      kind: "owner",
      name: "YHmac",
      initials: "Y",
      via: "client",
    });
  }).pipe(Effect.provide(layerAccess({ ownerDisplayName: null }))),
);

it.effect("stamps a person, never the server or an agent acting for someone", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    expect(yield* access.attribution({ kind: "owner" })).toEqual({
      kind: "owner",
      name: "Alice Smith",
      initials: "AS",
      via: "client",
    });
    expect(
      yield* access.attribution({ kind: "collaborator", collaboratorId: bob, via: "peer_link" }),
    ).toEqual({
      kind: "collaborator",
      collaboratorId: bob,
      name: "Bob",
      initials: "B",
      via: "peer_link",
    });
    expect(yield* access.attribution({ kind: "system" })).toBeUndefined();
    expect(
      yield* access.attribution({ kind: "collaborator", collaboratorId: bob, via: "local_agent" }),
    ).toBeUndefined();
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("sees direct shares and their subagents, never a fork or another's thread", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const visible = yield* access.visibleThreads(bob);
    expect(new Map([...visible].map(([id, entry]) => [id, entry.access]))).toEqual(
      new Map([
        [ThreadId.make("thread:read"), "read"],
        [ThreadId.make("thread:write"), "write_content"],
        [ThreadId.make("thread:child"), "write_content"],
        [ThreadId.make("thread:grandchild"), "write_content"],
        [ThreadId.make("thread:narrowed"), "read"],
        [ThreadId.make("thread:archived"), "read_fork"],
        [ThreadId.make("thread:own-tree"), "write_full"],
        [ThreadId.make("thread:shared-tree"), "write_full"],
        [ThreadId.make("thread:nested"), "write_content"],
        [ThreadId.make("thread:inner"), "read"],
      ]),
    );
    expect([...(yield* access.visibleThreads(carol)).keys()]).toEqual([
      ThreadId.make("thread:carols"),
    ]);
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("removes or switches a worktree only when every thread on it is the collaborator's", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const remove = (path: string, cwd = sharedRoot) => access.worktreeRemoval(bob, { cwd, path });
    expect(yield* remove(ownTree)).toBe("remove");
    // The owner's private thread still uses it: kept, without saying whose it is.
    expect(yield* remove(sharedTree)).toBe("kept");
    // Shared at write_content only.
    expect(yield* remove(worktree)).toBe("denied");
    expect(yield* remove(NodePath.join(sandbox, "unknown"))).toBe("denied");
    // Git would run in a folder that is not shared.
    expect(yield* remove(ownTree, secretRoot)).toBe("denied");

    expect(yield* access.mayChangeCheckout(bob, ownTree)).toBe(true);
    expect(yield* access.mayChangeCheckout(bob, sharedTree)).toBe(false);
    expect(yield* access.mayChangeCheckout(bob, worktree)).toBe(false);
    // A project's root checkout is the owner's.
    expect(yield* access.mayChangeCheckout(bob, sharedRoot)).toBe(false);
    expect(yield* access.isThreadWorkspace(ThreadId.make("thread:write"), worktree)).toBe(true);
    expect(yield* access.isThreadWorkspace(ThreadId.make("thread:write"), sharedRoot)).toBe(false);
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("finds a nested shared project's folder among that project's own roots", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const target = NodePath.join(innerRoot, "src");
    const rootOf = (projectId?: ProjectId) =>
      access
        .visibleRootFor(bob, target, projectId)
        .pipe(Effect.map((root) => Option.getOrUndefined(root)?.rootPath));
    // Asset signing takes the outermost; a launch or change in the inner project needs its own.
    expect(yield* rootOf()).toBe(sharedRoot);
    expect(yield* rootOf(innerProject)).toBe(innerRoot);
    expect(yield* rootOf(shared)).toBe(sharedRoot);
    expect(yield* rootOf(secret)).toBeUndefined();
    expect(
      Option.isNone(
        yield* access.visibleRootFor(bob, NodePath.join(sharedRoot, "src"), innerProject),
      ),
    ).toBe(true);
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("finds a folder inside a thread's own worktree even when it sits in the project", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const nested = ThreadId.make("thread:nested");
    // The project root contains it too, and the outermost visible root wins.
    expect(
      Option.getOrUndefined(yield* access.visibleRootFor(bob, NodePath.join(nestedTree, "src")))
        ?.rootPath,
    ).toBe(sharedRoot);
    expect(yield* access.threadWorkspaceContains(nested, NodePath.join(nestedTree, "src"))).toBe(
      true,
    );
    expect(yield* access.threadWorkspaceContains(nested, nestedTree)).toBe(true);
    expect(yield* access.threadWorkspaceContains(nested, NodePath.join(sharedRoot, "src"))).toBe(
      false,
    );
    expect(yield* access.threadWorkspaceContains(nested, "~")).toBe(false);
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("passes the owner's private shells through untouched", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const privateShell = { id: ThreadId.make("thread:secret") } as OrchestrationV2ThreadShell;
    const [decorated] = yield* access.decorateShells({ kind: "owner" }, [privateShell]);
    expect(decorated).toBe(privateShell);
    const [sharedShell] = yield* access.decorateShells({ kind: "owner" }, [
      { id: ThreadId.make("thread:read") } as OrchestrationV2ThreadShell,
    ]);
    expect(sharedShell?.participants?.map((badge) => badge.name)).toEqual(["Bob"]);
  }).pipe(Effect.provide(layerAccess())),
);

it.effect("keeps the owner's thread groups from collaborators in shells and thread streams", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    // Named after a parent thread that is not shared.
    const group = { id: "group-1", name: "Private parent" };
    const shell = { id: ThreadId.make("thread:read"), group } as OrchestrationV2ThreadShell;
    const [owners] = yield* access.decorateShells({ kind: "owner" }, [shell]);
    expect(owners?.group).toEqual(group);
    const [bobs] = yield* access.decorateShells(
      { kind: "collaborator", collaboratorId: bob, via: "client" },
      [shell],
    );
    expect(bobs?.group).toBeNull();

    const thread = { id: ThreadId.make("thread:read"), group } as OrchestrationV2AppThread;
    expect(ThreadAccessService.projectionForCollaborator({ thread }).thread.group).toBeNull();
    const forBob = (item: unknown) =>
      ThreadAccessService.threadStreamItemForCollaborator(item as OrchestrationV2ThreadStreamItem);
    expect(forBob({ kind: "snapshot", snapshotSequence: 1, projection: { thread } })).toMatchObject(
      { projection: { thread: { group: null } } },
    );
    expect(
      forBob({
        kind: "event",
        sequence: 2,
        event: { type: "thread.metadata-updated", payload: thread },
      }),
    ).toMatchObject({ event: { payload: { group: null } } });
  }).pipe(Effect.provide(layerAccess())),
);

it("lets a thread be claimed for reuse at write_content, and nothing else in metadata", () => {
  const command = (fields: Record<string, unknown>) =>
    ({
      type: "thread.metadata.update",
      commandId: CommandId.make("command:meta"),
      threadId: ThreadId.make("thread:write"),
      ...fields,
    }) as Extract<OrchestrationV2Command, { type: "thread.metadata.update" }>;
  expect(collaboratorCommandRequirement(command({ expectedEmpty: true }))).toEqual({
    kind: "threads",
    grants: [{ threadId: ThreadId.make("thread:write"), minimum: "write_content" }],
  });
  expect(collaboratorCommandRequirement(command({ expectedEmpty: true, title: "x" }))).toEqual({
    kind: "threads",
    grants: [{ threadId: ThreadId.make("thread:write"), minimum: "write_full" }],
  });
  expect(isClientMetadataUpdate(command({ title: "Renamed" }))).toBe(true);
  expect(isClientMetadataUpdate(command({ worktreePath: "/elsewhere" }))).toBe(false);
  expect(isClientMetadataUpdate(command({ expectedEmpty: true }))).toBe(false);
});

it.effect("signs a collaborator only the files a thread shows, never a colliding thread's", () =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService.ThreadAccessService;
    const threadId = ThreadId.make("thread:write");
    expect(yield* access.threadShowsAttachment(threadId, ownFile)).toBe(true);
    expect(yield* access.threadShowsAttachment(threadId, collidingFile)).toBe(false);
  }).pipe(Effect.provide(layerAccess())),
);
