// @effect-diagnostics nodeBuiltinImport:off - Effect's realPath keeps the requested letter case.
import * as NodeFSP from "node:fs/promises";

import {
  type CollaboratorAccessLevel,
  type CollaboratorId,
  deriveCollaboratorInitials,
  type OrchestrationV2AppThread,
  type OrchestrationV2ThreadShell,
  type ProjectId,
  THREAD_PARTICIPANT_BADGE_LIMIT,
  type ThreadAccess,
  type ThreadCollaborationState,
  threadAccessAtLeast,
  type ThreadId,
  type ThreadParticipantBadge,
} from "@t3tools/contracts";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";

import * as ProjectStore from "../orchestration-v2/ProjectStore.ts";
import * as ProjectionStore from "../orchestration-v2/ProjectionStore.ts";
import * as ServerSettings from "../serverSettings.ts";
import { isWithinRoot } from "../workspace/KnownWorkspaces.ts";
import * as CollaboratorService from "./CollaboratorService.ts";
import type { ThreadAccessActor } from "./CommandAccessActor.ts";

/** A thread the actor cannot see at all resolves to `none`. */
export type EffectiveThreadAccess = ThreadAccess | "none";

/** How far up a subagent chain a share is looked for; deeper chains inherit nothing. */
export const MAX_INHERITANCE_DEPTH = 8;

type ThreadFacts = Pick<
  OrchestrationV2AppThread,
  "id" | "projectId" | "worktreePath" | "lineage" | "archivedAt" | "deletedAt"
> & { readonly collaboration?: ThreadCollaborationState | undefined };

/**
 * A collaborator's own level on a thread: its direct share, or else the share of the nearest
 * ancestor it is a subagent of. A fork never inherits; it gets its own share when made.
 */
export const resolveCollaboratorAccess = Effect.fnUntraced(function* <E, R>(
  collaboratorId: CollaboratorId,
  thread: ThreadFacts,
  parentOf: (threadId: ThreadId) => Effect.Effect<ThreadFacts | null, E, R>,
): Effect.fn.Return<CollaboratorAccessLevel | undefined, E, R> {
  let current: ThreadFacts | null = thread;
  for (let depth = 0; current !== null && depth <= MAX_INHERITANCE_DEPTH; depth++) {
    if (current.deletedAt !== null) return undefined;
    const share = current.collaboration?.shares.find(
      (entry) => entry.collaboratorId === collaboratorId,
    );
    if (share !== undefined) return share.access;
    const lineage: ThreadFacts["lineage"] = current.lineage;
    if (lineage.relationshipToParent !== "subagent" || lineage.parentThreadId === null) {
      return undefined;
    }
    current = yield* parentOf(lineage.parentThreadId);
  }
  return undefined;
});

export class ThreadAccessError extends Schema.TaggedError<ThreadAccessError>()(
  "ThreadAccessError",
  {
    cause: Schema.Defect(),
  },
) {
  override get message(): string {
    return "Failed to resolve thread access.";
  }
}

/** The viewer-specific collaboration fields of a thread shell; all absent on private threads. */
export type ThreadShellCollaborationFields = Pick<
  OrchestrationV2ThreadShell,
  | "collaborationKind"
  | "createdByCollaboratorId"
  | "threadAccess"
  | "participants"
  | "participantOverflowCount"
>;

export class ThreadAccessService extends Context.Service<
  ThreadAccessService,
  {
    /** `owner` for the host and server; the collaborator's level, or `none`, otherwise. */
    readonly resolve: (
      actor: ThreadAccessActor,
      threadId: ThreadId,
    ) => Effect.Effect<EffectiveThreadAccess, ThreadAccessError>;
    /** Whether `actor` holds at least `minimum` on the thread. */
    readonly allows: (
      actor: ThreadAccessActor,
      threadId: ThreadId,
      minimum: ThreadAccess,
    ) => Effect.Effect<boolean, ThreadAccessError>;
    /** Projects holding a live thread shared directly with the collaborator. */
    readonly visibleProjectIds: (
      collaboratorId: CollaboratorId,
    ) => Effect.Effect<ReadonlySet<ProjectId>, ThreadAccessError>;
    /** True only with a live, unarchived thread there shared at `read_fork` or above. */
    readonly canLaunchInProject: (
      collaboratorId: CollaboratorId,
      projectId: ProjectId,
    ) => Effect.Effect<boolean, ThreadAccessError>;
    /**
     * The visible project or worktree root `path` resolves inside, symlinks followed, or none.
     * Reads use this; writes use `writableThreadForCwd`.
     */
    readonly visibleRootFor: (
      collaboratorId: CollaboratorId,
      path: string,
    ) => Effect.Effect<
      Option.Option<{ readonly projectId: ProjectId; readonly rootPath: string }>,
      ThreadAccessError
    >;
    /**
     * A thread the collaborator may change content in whose workspace is exactly `cwd`, after
     * symlinks. Never a looser project match: a sibling checkout is someone else's work.
     */
    readonly writableThreadForCwd: (
      collaboratorId: CollaboratorId,
      cwd: string,
    ) => Effect.Effect<Option.Option<ThreadId>, ThreadAccessError>;
    /** Shell fields for this viewer; empty for an owner's private thread. */
    readonly decorateShell: (
      actor: ThreadAccessActor,
      thread: {
        readonly id: ThreadId;
        readonly collaboration?: ThreadCollaborationState | undefined;
      },
    ) => Effect.Effect<ThreadShellCollaborationFields, ThreadAccessError>;
  }
>()("t3/collaboration/ThreadAccessService") {}

const make = Effect.gen(function* () {
  const collaborators = yield* CollaboratorService.CollaboratorService;
  const projections = yield* ProjectionStore.ProjectionStoreV2;
  const projects = yield* ProjectStore.ProjectStoreV2;
  const serverSettings = yield* ServerSettings.ServerSettingsService;
  const path = yield* Path.Path;

  const settings = serverSettings.getSettings.pipe(
    Effect.mapError((cause) => new ThreadAccessError({ cause })),
  );
  const findThread = (threadId: ThreadId) =>
    projections
      .findThread(threadId)
      .pipe(Effect.mapError((cause) => new ThreadAccessError({ cause })));
  const realPath = (value: string) =>
    Effect.promise(() => NodeFSP.realpath(value).catch(() => path.resolve(value)));

  /** Live: off when sharing is off or the collaborator is gone or revoked. */
  const isActive = Effect.fnUntraced(function* (collaboratorId: CollaboratorId) {
    if (!(yield* settings).collaboratorSharingEnabled) return false;
    const collaborator = yield* collaborators.get(collaboratorId);
    return Option.isSome(collaborator) && collaborator.value.revokedAt === undefined;
  });

  const resolveForCollaborator = Effect.fnUntraced(function* (
    collaboratorId: CollaboratorId,
    threadId: ThreadId,
  ) {
    if (!(yield* isActive(collaboratorId))) return "none" as const;
    const thread = yield* findThread(threadId);
    if (thread === null) return "none" as const;
    return (yield* resolveCollaboratorAccess(collaboratorId, thread, findThread)) ?? "none";
  });

  /** The thread itself or one of its subagents, however deep within the inheritance limit. */
  const isWithinFence = Effect.fnUntraced(function* (rootThreadId: ThreadId, threadId: ThreadId) {
    let current = yield* findThread(threadId);
    for (let depth = 0; current !== null && depth <= MAX_INHERITANCE_DEPTH; depth++) {
      if (current.deletedAt !== null) return false;
      if (current.id === rootThreadId) return true;
      if (
        current.lineage.relationshipToParent !== "subagent" ||
        current.lineage.parentThreadId === null
      ) {
        return false;
      }
      current = yield* findThread(current.lineage.parentThreadId);
    }
    return false;
  });

  const resolve: ThreadAccessService["Service"]["resolve"] = Effect.fn(
    "ThreadAccessService.resolve",
  )(function* (actor, threadId) {
    switch (actor.kind) {
      case "system":
      case "owner":
        return "owner";
      case "fenced_thread":
        return (yield* isWithinFence(actor.rootThreadId, threadId)) ? "owner" : "none";
      case "collaborator":
        return yield* resolveForCollaborator(actor.collaboratorId, threadId);
    }
  });

  /**
   * The collaborator's live direct shares, with their threads. The cache only finds candidates;
   * each thread's own collaboration decides the level.
   */
  const sharedThreads = Effect.fnUntraced(function* (collaboratorId: CollaboratorId) {
    if (!(yield* isActive(collaboratorId))) return [];
    const candidates = yield* collaborators.directShares(collaboratorId);
    const threads = yield* Effect.forEach([...candidates.keys()], findThread, { concurrency: 4 });
    return threads.flatMap((thread) => {
      const share = thread?.collaboration?.shares.find(
        (entry) => entry.collaboratorId === collaboratorId,
      );
      return thread === null || thread.deletedAt !== null || share === undefined
        ? []
        : [{ thread, access: share.access }];
    });
  });

  const projectRoot = (projectId: ProjectId) =>
    projects.get(projectId).pipe(
      Effect.map(Option.map((project) => project.workspaceRoot)),
      Effect.mapError((cause) => new ThreadAccessError({ cause })),
    );

  const ownerBadge = Effect.gen(function* () {
    const current = yield* settings;
    const name = current.ownerDisplayName ?? "Owner";
    return {
      kind: "owner",
      name,
      initials: current.ownerInitials ?? deriveCollaboratorInitials(name) ?? "O",
    } satisfies ThreadParticipantBadge;
  });

  return ThreadAccessService.of({
    resolve,
    allows: Effect.fn("ThreadAccessService.allows")(function* (actor, threadId, minimum) {
      const access = yield* resolve(actor, threadId);
      return access !== "none" && threadAccessAtLeast(access, minimum);
    }),
    visibleProjectIds: Effect.fn("ThreadAccessService.visibleProjectIds")(
      function* (collaboratorId) {
        return new Set(
          (yield* sharedThreads(collaboratorId)).map(({ thread }) => thread.projectId),
        );
      },
    ),
    canLaunchInProject: Effect.fn("ThreadAccessService.canLaunchInProject")(
      function* (collaboratorId, projectId) {
        return (yield* sharedThreads(collaboratorId)).some(
          ({ thread, access }) =>
            thread.projectId === projectId &&
            thread.archivedAt === null &&
            threadAccessAtLeast(access, "read_fork"),
        );
      },
    ),
    visibleRootFor: Effect.fn("ThreadAccessService.visibleRootFor")(
      function* (collaboratorId, target) {
        const shared = yield* sharedThreads(collaboratorId);
        if (shared.length === 0) return Option.none();
        const resolved = yield* realPath(target);
        const candidates = new Map<string, ProjectId>();
        for (const { thread } of shared) {
          if (thread.worktreePath !== null) candidates.set(thread.worktreePath, thread.projectId);
          const root = yield* projectRoot(thread.projectId);
          if (Option.isSome(root)) candidates.set(root.value, thread.projectId);
        }
        for (const [root, projectId] of candidates) {
          const rootPath = yield* realPath(root);
          if (isWithinRoot(path, resolved, rootPath)) return Option.some({ projectId, rootPath });
        }
        return Option.none();
      },
    ),
    writableThreadForCwd: Effect.fn("ThreadAccessService.writableThreadForCwd")(
      function* (collaboratorId, cwd) {
        const resolved = yield* realPath(cwd);
        for (const { thread, access } of yield* sharedThreads(collaboratorId)) {
          if (!threadAccessAtLeast(access, "write_content")) continue;
          const workspace =
            thread.worktreePath ?? Option.getOrUndefined(yield* projectRoot(thread.projectId));
          if (workspace !== undefined && (yield* realPath(workspace)) === resolved) {
            return Option.some(thread.id);
          }
        }
        return Option.none();
      },
    ),
    decorateShell: Effect.fn("ThreadAccessService.decorateShell")(function* (actor, thread) {
      const viewer = actor.kind === "collaborator" ? actor.collaboratorId : undefined;
      const threadAccess =
        viewer === undefined ? undefined : yield* resolveForCollaborator(viewer, thread.id);
      const collaboration = thread.collaboration;
      if (collaboration === undefined) {
        // A subagent inherits its parent's share but carries no collaboration of its own.
        return threadAccess === undefined || threadAccess === "none" ? {} : { threadAccess };
      }
      const badges: Array<ThreadParticipantBadge> = viewer === undefined ? [] : [yield* ownerBadge];
      for (const share of collaboration.shares) {
        const collaborator = yield* collaborators.get(share.collaboratorId);
        if (Option.isNone(collaborator) || collaborator.value.revokedAt !== undefined) continue;
        badges.push({
          kind: "collaborator",
          collaboratorId: share.collaboratorId,
          name: collaborator.value.name,
          initials: collaborator.value.initials,
          access: share.access,
        });
      }
      if (!badges.some((badge) => badge.kind === "collaborator")) {
        return threadAccess === undefined || threadAccess === "none" ? {} : { threadAccess };
      }
      const overflow = badges.length - THREAD_PARTICIPANT_BADGE_LIMIT;
      return {
        collaborationKind: collaboration.kind,
        ...(collaboration.createdByCollaboratorId === undefined
          ? {}
          : { createdByCollaboratorId: collaboration.createdByCollaboratorId }),
        ...(threadAccess === undefined || threadAccess === "none" ? {} : { threadAccess }),
        participants: badges.slice(0, THREAD_PARTICIPANT_BADGE_LIMIT),
        ...(overflow > 0 ? { participantOverflowCount: overflow } : {}),
      } satisfies ThreadShellCollaborationFields;
    }),
  });
});

export const layer = Layer.effect(ThreadAccessService, make);
