// oxlint-disable effecttsgo/node-builtin-import -- Effect's realPath keeps the requested letter case.
import * as NodeFSP from "node:fs/promises";
import * as NodePath from "node:path";

import type { ChatAttachment } from "@t3tools/contracts/chatAttachment";
import {
  type CollaboratorAccessLevel,
  type CollaboratorId,
  deriveCollaboratorInitials,
  type MessageAuthorAttribution,
  THREAD_PARTICIPANT_BADGE_LIMIT,
  type ThreadAccess,
  type ThreadCollaborationState,
  threadAccessAtLeast,
  type ThreadParticipantBadge,
} from "@t3tools/contracts/collaborator";
import { isRuntimeModeAbove, type RuntimeMode } from "@t3tools/contracts/providerPolicy";
import type {
  OrchestrationV2AppThread,
  OrchestrationV2ProjectedTurnItem,
  OrchestrationV2ServerCommand,
  OrchestrationV2ThreadShell,
  OrchestrationV2ThreadStreamItem,
  OrchestrationV2TurnItem,
} from "@t3tools/contracts/orchestrationV2";
import type { OrchestrationMessageContext } from "@t3tools/contracts/composerContext";
import type { ProjectId, RunId, ThreadId } from "@t3tools/contracts/baseSchemas";
import { isNetworkPath } from "@t3tools/shared/path";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";

import * as ProjectStore from "../orchestration-v2/ProjectStore.ts";
import * as ProjectionStore from "../orchestration-v2/ProjectionStore.ts";
import { directShare, holdsCaptainHistory } from "../orchestration-v2/ThreadCollaboration.ts";
import * as ServerSettings from "../serverSettings.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import { isWithinRoot } from "../workspace/KnownWorkspaces.ts";
import { ClaimedAttachmentIds } from "../orchestration-v2/AttachmentClaims.ts";
import * as CollaboratorService from "./CollaboratorService.ts";
import type { ThreadAccessActor } from "./CommandAccessActor.ts";
import {
  collaboratorCommandRequirement,
  isCollaboratorCommand,
  startsFreshContext,
} from "./collaboratorCommandPolicy.ts";

/**
 * Whether a path climbs with `..`. Joining or normalizing would collapse it lexically, while the
 * OS follows a link first and climbs from its target, so a collaborator's path never may.
 */
const climbsPath = (value: string): boolean => value.split(/[\\/]/).includes("..");

/**
 * Whether a collaborator's absolute path may reach the filesystem. Resolving a network or device
 * path (`\\host\share`, `\\?\`, `\\.\`) makes Windows sign in to that host as the host's
 * user, so one is looked up only when it is lexically inside a root the owner already uses.
 */
export const collaboratorPathMayResolve = (
  path: Pick<Path.Path, "resolve" | "relative" | "sep" | "isAbsolute">,
  value: string,
  roots: Iterable<string>,
): boolean => {
  if (!isNetworkPath(value)) return true;
  const resolved = path.resolve(value);
  for (const root of roots) {
    if (isWithinRoot(path, resolved, path.resolve(root))) return true;
  }
  return false;
};

/**
 * `file` resolved under `cwd`, or none for an absolute, home or drive path, which the owner's
 * reads accept but a collaborator's never do. With `hostAbsolute`, the host's platform, an
 * absolute path native to it passes too, for the caller to hold inside a visible root; a home path, a network path
 * or another platform's absolute path still never does.
 */
export const collaboratorFileTarget = (
  cwd: string,
  file: string,
  options: { readonly hostAbsolute?: NodeJS.Platform } = {},
): string | undefined => {
  if (/^~/.test(file) || climbsPath(file)) return undefined;
  const relative =
    !NodePath.posix.isAbsolute(file) &&
    !NodePath.win32.isAbsolute(file) &&
    !/^[A-Za-z]:/.test(file);
  if (relative) return NodePath.resolve(cwd, file);
  if (options.hostAbsolute === undefined) return undefined;
  const hostPath = options.hostAbsolute === "win32" ? NodePath.win32 : NodePath.posix;
  const hostNative =
    hostPath === NodePath.win32
      ? /^[A-Za-z]:[\\/]/.test(file)
      : file.startsWith("/") && !file.startsWith("//");
  return hostNative ? hostPath.normalize(file) : undefined;
};

/** A thread the actor cannot see at all resolves to `none`. */
export type EffectiveThreadAccess = ThreadAccess | "none";

/** How far up a subagent chain a share is looked for; deeper chains inherit nothing. */
export const MAX_INHERITANCE_DEPTH = 8;

type ThreadFacts = Pick<
  OrchestrationV2AppThread,
  | "id"
  | "projectId"
  | "worktreePath"
  | "lineage"
  | "takenOver"
  | "captain"
  | "captainEndedAt"
  | "archivedAt"
  | "deletedAt"
> & { readonly collaboration?: ThreadCollaborationState | undefined };

/**
 * The lineage access follows. A thread a captain took over keeps the one it had, so handing a
 * private thread to a shared captain shares nothing and puts it inside no fence.
 */
export const accessLineage = <
  Lineage extends Pick<
    OrchestrationV2AppThread["lineage"],
    "relationshipToParent" | "parentThreadId"
  >,
>(thread: {
  readonly lineage: Lineage;
  readonly takenOver?: OrchestrationV2AppThread["takenOver"];
}) => thread.takenOver?.lineage ?? thread.lineage;

/**
 * Whether a captain runs this thread, here or over a link, directly or through a thread it works
 * for. What the captain asks of it can quote the owner's other threads.
 */
export const isRunByCaptain = Effect.fnUntraced(function* <E, R>(
  thread: ThreadFacts,
  parentOf: (threadId: ThreadId) => Effect.Effect<ThreadFacts | null, E, R>,
): Effect.fn.Return<boolean, E, R> {
  const seen = new Set<ThreadId>();
  let current: ThreadFacts | null = thread;
  while (current !== null && current.deletedAt === null && !seen.has(current.id)) {
    if (current.captain != null || current.takenOver != null) return true;
    seen.add(current.id);
    const lineage: ThreadFacts["lineage"] = current.lineage;
    if (lineage.relationshipToParent !== "subagent" || lineage.parentThreadId === null)
      return false;
    current = yield* parentOf(lineage.parentThreadId);
  }
  return false;
});

/**
 * A collaborator's own level on a thread: its direct share, or else the share of the nearest
 * ancestor it is a subagent of. A fork never inherits; it gets its own share when made.
 * A share on a captain or a thread one runs, which only an older version could have made, grants
 * nothing.
 */
export const resolveCollaboratorAccess = Effect.fnUntraced(function* <E, R>(
  collaboratorId: CollaboratorId,
  thread: ThreadFacts,
  parentOf: (threadId: ThreadId) => Effect.Effect<ThreadFacts | null, E, R>,
): Effect.fn.Return<CollaboratorAccessLevel | undefined, E, R> {
  let current: ThreadFacts | null = thread;
  for (let depth = 0; current !== null && depth <= MAX_INHERITANCE_DEPTH; depth++) {
    if (current.deletedAt !== null || holdsCaptainHistory(current)) return undefined;
    const share = current.collaboration?.shares.find(
      (entry) => entry.collaboratorId === collaboratorId,
    );
    if (share !== undefined) {
      return (yield* isRunByCaptain(current, parentOf)) ? undefined : share.access;
    }
    const lineage: ThreadFacts["lineage"] = accessLineage(current);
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

/** Whether a command runs for an actor, is a silent no-op (a collaborator's read marks), or is refused. */
export type CommandAuthorization = "allow" | "ignore" | "deny";

const COMMAND_THREAD_FIELDS = [
  "threadId",
  "sourceThreadId",
  "targetThreadId",
  "parentThreadId",
  "captainThreadId",
];

/** Every thread a command names, for the fence check. */
const commandThreadIds = (command: OrchestrationV2ServerCommand): ReadonlyArray<ThreadId> =>
  COMMAND_THREAD_FIELDS.flatMap((field) => {
    const value: unknown = (command as Record<string, unknown>)[field];
    return typeof value === "string" ? [value as ThreadId] : [];
  });

/**
 * A thread record without what names the owner's other threads, which may not be shared: its
 * group, and what a captain runs on linked machines.
 */
const threadForCollaborator = <
  Thread extends Pick<OrchestrationV2AppThread, "group" | "takenOver" | "linkedThreads">,
>(
  thread: Thread,
): Thread => {
  if (thread.group == null && thread.takenOver == null && thread.linkedThreads === undefined) {
    return thread;
  }
  const { takenOver: _takenOver, linkedThreads: _linkedThreads, ...rest } = thread;
  return { ...rest, ...(thread.group == null ? {} : { group: null }) } as Thread;
};

/**
 * A captain's marker names another thread, and can hold what the owner wrote there. A command's
 * saved output is a path on the owner's machine.
 */
export const turnItemForCollaborator = <Item extends OrchestrationV2TurnItem>(item: Item): Item => {
  if (item.type === "command_execution" && item.savedOutputPath) {
    return { ...item, savedOutputPath: null };
  }
  if (item.type !== "system_notice" || item.captainThread === undefined) return item;
  const { captainThread, ...rest } = item;
  return {
    ...rest,
    message:
      captainThread.said !== undefined
        ? "You wrote to another thread"
        : captainThread.taken
          ? "Took over another thread"
          : "Gave back another thread",
  } as unknown as Item;
};

/** Timeline rows as a collaborator sees them. */
export const turnItemRowsForCollaborator = (
  rows: ReadonlyArray<OrchestrationV2ProjectedTurnItem>,
): ReadonlyArray<OrchestrationV2ProjectedTurnItem> =>
  rows.map((row) => {
    const item = turnItemForCollaborator(row.item);
    return item === row.item ? row : { ...row, item };
  });

/** A projection as a collaborator sees it. */
export const projectionForCollaborator = <
  Projection extends {
    readonly thread: OrchestrationV2AppThread;
    readonly turnItems?: ReadonlyArray<OrchestrationV2TurnItem>;
    readonly visibleTurnItems?: ReadonlyArray<OrchestrationV2ProjectedTurnItem>;
  },
>(
  projection: Projection,
): Projection => ({
  ...projection,
  thread: threadForCollaborator(projection.thread),
  ...(projection.turnItems === undefined
    ? {}
    : { turnItems: projection.turnItems.map(turnItemForCollaborator) }),
  ...(projection.visibleTurnItems === undefined
    ? {}
    : { visibleTurnItems: turnItemRowsForCollaborator(projection.visibleTurnItems) }),
});

/** A thread stream item as a collaborator sees it, its thread records and markers alike. */
export const threadStreamItemForCollaborator = (
  item: OrchestrationV2ThreadStreamItem,
): OrchestrationV2ThreadStreamItem => {
  if (item.kind === "snapshot") {
    return { ...item, projection: projectionForCollaborator(item.projection) };
  }
  if (item.kind !== "event") return item;
  if (item.event.type === "turn-item.updated") {
    const payload = turnItemForCollaborator(item.event.payload);
    return payload === item.event.payload ? item : { ...item, event: { ...item.event, payload } };
  }
  const payload: object = item.event.payload;
  if (!("group" in payload || "takenOver" in payload || "linkedThreads" in payload)) return item;
  return {
    ...item,
    event: {
      ...item.event,
      payload: threadForCollaborator(
        payload as Pick<OrchestrationV2AppThread, "group" | "takenOver" | "linkedThreads">,
      ),
    },
  } as typeof item;
};

/** The viewer-specific collaboration fields of a thread shell; all absent on private threads. */
export type ThreadShellCollaborationFields = Pick<
  OrchestrationV2ThreadShell,
  | "collaborationKind"
  | "createdByCollaboratorId"
  | "threadAccess"
  | "participants"
  | "participantOverflowCount"
>;

export interface VisibleThread {
  readonly access: CollaboratorAccessLevel;
  readonly projectId: ProjectId;
}

export class ThreadAccessService extends Context.Service<
  ThreadAccessService,
  {
    /** `owner` for the host and server; the collaborator's level, or `none`, otherwise. */
    readonly resolve: (
      actor: ThreadAccessActor,
      threadId: ThreadId,
    ) => Effect.Effect<EffectiveThreadAccess, ThreadAccessError>;
    /** An attachment stored for this thread, or shown in its history from a fork source. */
    readonly threadShowsAttachment: (
      threadId: ThreadId,
      attachmentId: string,
    ) => Effect.Effect<boolean, ThreadAccessError>;
    /** Sharing admits collaborators and this one exists and is not revoked. */
    readonly isActive: (
      collaboratorId: CollaboratorId,
    ) => Effect.Effect<boolean, ThreadAccessError>;
    /** Whether `actor` holds at least `minimum` on the thread. */
    readonly allows: (
      actor: ThreadAccessActor,
      threadId: ThreadId,
      minimum: ThreadAccess,
    ) => Effect.Effect<boolean, ThreadAccessError>;
    /**
     * Every live thread the collaborator can see, archived ones included: direct shares and the
     * subagents beneath them, never a sibling fork.
     */
    readonly visibleThreads: (
      collaboratorId: CollaboratorId,
    ) => Effect.Effect<ReadonlyMap<ThreadId, VisibleThread>, ThreadAccessError>;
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
     * The outermost visible project or worktree root `path` resolves inside, symlinks followed,
     * or none; with `projectId`, only that project's roots count, since a shared project may sit
     * inside another. Reads use this; writes use `writableThreadForCwd`.
     */
    readonly visibleRootFor: (
      collaboratorId: CollaboratorId,
      path: string,
      projectId?: ProjectId,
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
    /**
     * Whether a collaborator may remove the worktree at `path` from the shared folder `cwd`: only one of their own `write_full`
     * threads' worktrees, and `kept` while any other live thread, private ones included, uses it.
     */
    readonly worktreeRemoval: (
      collaboratorId: CollaboratorId,
      input: { readonly cwd: string; readonly path: string },
    ) => Effect.Effect<"remove" | "kept" | "denied", ThreadAccessError>;
    /** Whether `cwd` is exactly the thread's own workspace, after symlinks. */
    readonly isThreadWorkspace: (
      threadId: ThreadId,
      cwd: string,
    ) => Effect.Effect<boolean, ThreadAccessError>;
    /** Whether `path` resolves inside the thread's own workspace, after symlinks. */
    readonly threadWorkspaceContains: (
      threadId: ThreadId,
      path: string,
    ) => Effect.Effect<boolean, ThreadAccessError>;
    /**
     * Whether the collaborator may change what `cwd` has checked out. Every live thread on that
     * checkout, private ones included, must be theirs at `write_full`; a project's root checkout
     * is the owner's and never qualifies.
     */
    readonly mayChangeCheckout: (
      collaboratorId: CollaboratorId,
      cwd: string,
    ) => Effect.Effect<boolean, ThreadAccessError>;
    /**
     * Grants and revocation for one command, rechecked under the thread lock and again at commit.
     * `cascadeIds` are the side chats and subagents an archive, unarchive or delete also changes.
     */
    readonly authorizeCommand: (
      actor: ThreadAccessActor,
      command: OrchestrationV2ServerCommand,
      cascadeIds?: ReadonlyArray<ThreadId>,
    ) => Effect.Effect<CommandAuthorization, ThreadAccessError>;
    /** Who a person's prompt is from; none for the server and agents acting for someone. */
    readonly attribution: (
      actor: ThreadAccessActor,
    ) => Effect.Effect<MessageAuthorAttribution | undefined, ThreadAccessError>;
    /**
     * Why the owner may not share at `access`, or nothing. A level turned off in Settings stays
     * allowed on a share that already has it.
     */
    readonly shareRefusal: (
      collaboratorId: CollaboratorId,
      access: CollaboratorAccessLevel,
      currentAccess: CollaboratorAccessLevel | undefined,
    ) => Effect.Effect<
      | "disabled"
      | "collaborator_not_found"
      | "collaborator_revoked"
      | "access_level_disabled"
      | undefined,
      ThreadAccessError
    >;
    /** The collaborator's live ceiling; none when they have none. */
    readonly runtimeModeCeiling: (
      collaboratorId: CollaboratorId,
    ) => Effect.Effect<RuntimeMode | undefined>;
    /**
     * The viewer's shell fields merged into each shell. The owner's private threads are passed
     * through untouched, without a read.
     */
    readonly decorateShells: <Shell extends OrchestrationV2ThreadShell>(
      actor: ThreadAccessActor,
      shells: ReadonlyArray<Shell>,
    ) => Effect.Effect<ReadonlyArray<Shell>, ThreadAccessError>;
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
  // Settings promise that a blank owner name falls back to this machine's name.
  const machineName = yield* Effect.cached(
    (yield* ServerEnvironment.ServerEnvironment).getDescriptor.pipe(
      Effect.map((descriptor) => descriptor.label),
    ),
  );

  const settings = serverSettings.getSettings.pipe(
    Effect.mapError((cause) => new ThreadAccessError({ cause })),
  );
  const findThread = (threadId: ThreadId) =>
    projections
      .findThread(threadId)
      .pipe(Effect.mapError((cause) => new ThreadAccessError({ cause })));
  // A missing path resolves through its nearest existing folder, so a link out of a root still
  // counts as outside for files under it that do not exist yet.
  const realPath = (value: string) =>
    Effect.promise(async () => {
      const absolute = path.resolve(value);
      for (let candidate = absolute; ; candidate = path.dirname(candidate)) {
        const real = await NodeFSP.realpath(candidate).catch(() => undefined);
        if (real !== undefined) return path.join(real, path.relative(candidate, absolute));
        if (path.dirname(candidate) === candidate) return absolute;
      }
    });
  // A path a collaborator names. Handlers expand `~` and trim, and resolve a relative one against
  // their own folder, so only a path that means the same everywhere is checked at all. `..` is
  // refused because `realPath` resolves it lexically, before the links the OS would follow.
  // `roots` are the raw roots it may fall in, the only places a network path may be looked up.
  const requestedPath = (value: string, roots: Iterable<string>) =>
    path.isAbsolute(value) &&
    value === value.trim() &&
    !climbsPath(value) &&
    collaboratorPathMayResolve(path, value, roots)
      ? realPath(value)
      : Effect.undefined;

  /** Live: off when sharing is off, a sign-out is pending, or the collaborator is gone or revoked. */
  const isActive = Effect.fnUntraced(function* (collaboratorId: CollaboratorId) {
    if (!(yield* collaborators.admitsCollaborators)) return false;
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
      const lineage = accessLineage(current);
      if (lineage.relationshipToParent !== "subagent" || lineage.parentThreadId === null) {
        return false;
      }
      current = yield* findThread(lineage.parentThreadId);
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
    const shared = yield* Effect.forEach(threads, (thread) =>
      thread === null || directShare(thread.collaboration, collaboratorId) === undefined
        ? Effect.succeed([])
        : resolveCollaboratorAccess(collaboratorId, thread, findThread).pipe(
            Effect.map((access) => (access === undefined ? [] : [{ thread, access }])),
          ),
    );
    return shared.flat();
  });

  const visibleThreads = Effect.fnUntraced(function* (collaboratorId: CollaboratorId) {
    const visible = new Map<ThreadId, VisibleThread>();
    const shared = yield* sharedThreads(collaboratorId);
    for (const { thread, access } of shared) {
      visible.set(thread.id, { access, projectId: thread.projectId });
    }
    // One read covers a whole root family, so each family is read once.
    const families = new Map(shared.map(({ thread }) => [thread.lineage.rootThreadId, thread.id]));
    for (const sharedId of families.values()) {
      const nested = yield* projections
        .listLiveNestedThreads(sharedId)
        .pipe(Effect.mapError((cause) => new ThreadAccessError({ cause })));
      for (const { threadId } of nested) {
        if (visible.has(threadId)) continue;
        const thread = yield* findThread(threadId);
        if (thread === null) continue;
        const access = yield* resolveCollaboratorAccess(collaboratorId, thread, findThread);
        if (access !== undefined) visible.set(threadId, { access, projectId: thread.projectId });
      }
    }
    return visible;
  });

  const projectRoot = (projectId: ProjectId) =>
    projects.get(projectId).pipe(
      Effect.map(Option.map((project) => project.workspaceRoot)),
      Effect.mapError((cause) => new ThreadAccessError({ cause })),
    );

  const ownerBadge = Effect.gen(function* () {
    const current = yield* settings;
    const name = current.ownerDisplayName ?? (yield* machineName);
    return {
      kind: "owner",
      name,
      initials: current.ownerInitials ?? deriveCollaboratorInitials(name) ?? "O",
    } satisfies ThreadParticipantBadge;
  });

  const canLaunchInProject = Effect.fnUntraced(function* (
    collaboratorId: CollaboratorId,
    projectId: ProjectId,
  ) {
    return (yield* sharedThreads(collaboratorId)).some(
      ({ thread, access }) =>
        thread.projectId === projectId &&
        thread.archivedAt === null &&
        threadAccessAtLeast(access, "read_fork"),
    );
  });

  const liveCeiling = Effect.fnUntraced(function* (collaboratorId: CollaboratorId) {
    const collaborator = yield* collaborators.get(collaboratorId);
    return Option.isSome(collaborator) ? collaborator.value.runtimeModeCeiling : undefined;
  });

  const queuedRunAuthor = Effect.fnUntraced(
    function* (threadId: ThreadId, runId: RunId) {
      const { runs } = yield* projections.getThreadRecords(threadId, ["runs"], {
        runIds: [runId],
      });
      const run = runs[0];
      if (run === undefined) return undefined;
      const messages = yield* projections.getMessagesById(threadId, [run.userMessageId]);
      return messages.get(run.userMessageId)?.author;
    },
    Effect.mapError((cause) => new ThreadAccessError({ cause })),
  );

  const ownsQueuedRun = Effect.fnUntraced(function* (
    collaboratorId: CollaboratorId,
    threadId: ThreadId,
    runId: RunId,
  ) {
    const author = yield* queuedRunAuthor(threadId, runId);
    return author?.kind === "collaborator" && author.collaboratorId === collaboratorId;
  });

  /**
   * Every file the thread shows, inherited ones included. Matched exactly, since an id's thread
   * segment is shared by colliding ids.
   */
  const shownAttachmentIds = (threadId: ThreadId) =>
    projections.getThreadShownAttachmentIds(threadId).pipe(
      Effect.map((ids): ReadonlySet<string> => new Set(ids)),
      Effect.mapError((cause) => new ThreadAccessError({ cause })),
    );

  /**
   * What a collaborator's prompt may carry: files this thread already shows or that this command
   * just claimed from their own uploads, and context only from threads they can read.
   */
  const promptContentAllowed = Effect.fnUntraced(function* (
    collaboratorId: CollaboratorId,
    threadId: ThreadId,
    content: {
      readonly attachments?: ReadonlyArray<ChatAttachment> | undefined;
      readonly context?: OrchestrationMessageContext | undefined;
      readonly sourcePlanRef?: { readonly threadId: ThreadId } | undefined;
    },
  ) {
    const claimed = yield* ClaimedAttachmentIds;
    let shown: ReadonlySet<string> | undefined;
    const isThreadFile = Effect.fnUntraced(function* (attachmentId: string) {
      if (claimed.has(attachmentId)) return true;
      shown ??= yield* shownAttachmentIds(threadId);
      return shown.has(attachmentId);
    });
    const attachmentIds = new Set<string>();
    for (const attachment of content.attachments ?? []) {
      if (!(yield* isThreadFile(attachment.id))) return false;
      attachmentIds.add(attachment.id);
    }
    const readable = (id: ThreadId) =>
      resolveForCollaborator(collaboratorId, id).pipe(Effect.map((access) => access !== "none"));
    if (content.sourcePlanRef !== undefined && !(yield* readable(content.sourcePlanRef.threadId))) {
      return false;
    }
    for (const record of content.context?.records ?? []) {
      if ((record.kind === "image" || record.kind === "file") && "attachmentId" in record) {
        // Without attachments (an edit that keeps them), a record still names only this thread's.
        if (
          content.attachments === undefined
            ? !(yield* isThreadFile(record.attachmentId))
            : !attachmentIds.has(record.attachmentId)
        ) {
          return false;
        }
      } else if (record.kind === "thread" && "threadId" in record) {
        if (!(yield* readable(record.threadId))) return false;
      } else if (record.kind === "response" && "citation" in record) {
        if (!(yield* readable(record.citation.threadId))) return false;
        for (const subagent of record.subagents ?? []) {
          if (subagent.environmentId === undefined && !(yield* readable(subagent.threadId))) {
            return false;
          }
        }
      }
    }
    return true;
  });

  /** Per-command guards beyond the level, for a collaborator already holding it. */
  const collaboratorGuard = Effect.fnUntraced(function* (
    collaboratorId: CollaboratorId,
    command: OrchestrationV2ServerCommand,
    level: CollaboratorAccessLevel,
  ) {
    switch (command.type) {
      case "thread.share.leave":
        return command.collaboratorId === collaboratorId;
      case "message.dispatch":
        // Here as well as at socket ingress, so an MCP send obeys it too.
        if (startsFreshContext(command) && !threadAccessAtLeast(level, "write_full")) return false;
        return yield* promptContentAllowed(collaboratorId, command.threadId, command);
      case "queued-run.edit":
        if (startsFreshContext(command) && !threadAccessAtLeast(level, "write_full")) return false;
        if (!(yield* promptContentAllowed(collaboratorId, command.threadId, command))) return false;
        if (threadAccessAtLeast(level, "write_full")) return true;
        return yield* ownsQueuedRun(collaboratorId, command.threadId, command.runId);
      case "queued-run.cancel": {
        if (threadAccessAtLeast(level, "write_full")) return true;
        return yield* ownsQueuedRun(collaboratorId, command.threadId, command.runId);
      }
      case "runtime-request.respond":
      case "thread.user-input.dismiss": {
        // Answers carry files too: only this thread's, as a prompt's are.
        if (
          command.type === "runtime-request.respond" &&
          !(yield* promptContentAllowed(collaboratorId, command.threadId, {
            attachments: Object.values(command.attachmentsByQuestionId ?? {}).flat(),
          }))
        ) {
          return false;
        }
        const request = yield* projections
          .getRuntimeRequest(command.threadId, command.requestId)
          .pipe(Effect.mapError((cause) => new ThreadAccessError({ cause })));
        if (request === undefined) return false;
        if (request.kind === "auth_refresh" || request.kind === "dynamic_tool_call") return false;
        // Below full access a collaborator may answer questions, never approve tools.
        return (
          request.kind === "user_input" ||
          !isRuntimeModeAbove("full-access", yield* liveCeiling(collaboratorId))
        );
      }
      case "thread.runtime-mode.set":
        return !isRuntimeModeAbove(command.runtimeMode, yield* liveCeiling(collaboratorId));
      default:
        return true;
    }
  });

  const visibleRootFor = Effect.fnUntraced(function* (
    collaboratorId: CollaboratorId,
    target: string,
    projectId?: ProjectId,
  ) {
    const shared = (yield* sharedThreads(collaboratorId)).filter(
      ({ thread }) => projectId === undefined || thread.projectId === projectId,
    );
    if (shared.length === 0) return Option.none();
    const candidates = new Map<string, ProjectId>();
    // Shared threads often share a project; read each project's root once.
    const roots = new Map<ProjectId, Option.Option<string>>();
    for (const { thread } of shared) {
      if (thread.worktreePath !== null) candidates.set(thread.worktreePath, thread.projectId);
      const root = roots.get(thread.projectId) ?? (yield* projectRoot(thread.projectId));
      roots.set(thread.projectId, root);
      if (Option.isSome(root)) candidates.set(root.value, thread.projectId);
    }
    const resolved = yield* requestedPath(target, candidates.keys());
    if (resolved === undefined) return Option.none();
    // The outermost root holding it: a page under a nested worktree may still load files from
    // the shared project around it.
    let outermost: { readonly projectId: ProjectId; readonly rootPath: string } | undefined;
    for (const [root, projectId] of candidates) {
      const rootPath = yield* realPath(root);
      if (
        isWithinRoot(path, resolved, rootPath) &&
        (outermost === undefined || isWithinRoot(path, outermost.rootPath, rootPath))
      ) {
        outermost = { projectId, rootPath };
      }
    }
    return Option.fromNullishOr(outermost);
  });

  /** The thread's own workspace and a requested path, both after symlinks. */
  const threadWorkspaceAnd = Effect.fnUntraced(function* (threadId: ThreadId, requested: string) {
    const thread = yield* findThread(threadId);
    if (thread === null || thread.deletedAt !== null) return undefined;
    const workspace =
      thread.worktreePath ?? Option.getOrUndefined(yield* projectRoot(thread.projectId));
    if (workspace === undefined) return undefined;
    const resolved = yield* requestedPath(requested, [workspace]);
    if (resolved === undefined) return undefined;
    return { workspace: yield* realPath(workspace), resolved };
  });

  const authorizeCommand: ThreadAccessService["Service"]["authorizeCommand"] = Effect.fn(
    "ThreadAccessService.authorizeCommand",
  )(function* (actor, command, cascadeIds = []) {
    switch (actor.kind) {
      case "system":
      case "owner":
        return "allow";
      case "fenced_thread": {
        if (command.type === "thread.create") return "deny";
        for (const threadId of [...commandThreadIds(command), ...cascadeIds]) {
          if (!(yield* isWithinFence(actor.rootThreadId, threadId))) return "deny";
        }
        return "allow";
      }
      case "collaborator":
        break;
    }
    const { collaboratorId } = actor;
    if (!isCollaboratorCommand(command)) return "deny";
    const requirement = collaboratorCommandRequirement(command);
    switch (requirement.kind) {
      case "ignore":
      case "deny":
        return requirement.kind;
      case "launch":
        return (yield* isActive(collaboratorId)) &&
          (yield* canLaunchInProject(collaboratorId, requirement.projectId)) &&
          (command.type !== "thread.create" ||
            command.initialMessage === undefined ||
            (yield* promptContentAllowed(collaboratorId, command.threadId, command.initialMessage)))
          ? "allow"
          : "deny";
      case "threads":
        break;
    }
    let commandLevel: CollaboratorAccessLevel | undefined;
    for (const grant of requirement.grants) {
      const access = yield* resolveForCollaborator(collaboratorId, grant.threadId);
      if (access === "none" || !threadAccessAtLeast(access, grant.minimum)) return "deny";
      commandLevel ??= access;
    }
    for (const threadId of cascadeIds) {
      const access = yield* resolveForCollaborator(collaboratorId, threadId);
      if (access === "none" || !threadAccessAtLeast(access, "write_full")) return "deny";
    }
    if (commandLevel === undefined) return "deny";
    return (yield* collaboratorGuard(collaboratorId, command, commandLevel)) ? "allow" : "deny";
  });

  const decorateShell: ThreadAccessService["Service"]["decorateShell"] = Effect.fn(
    "ThreadAccessService.decorateShell",
  )(function* (actor, thread) {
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
  });

  const decorateShells: ThreadAccessService["Service"]["decorateShells"] = Effect.fn(
    "ThreadAccessService.decorateShells",
  )(function* <Shell extends OrchestrationV2ThreadShell>(
    actor: ThreadAccessActor,
    shells: ReadonlyArray<Shell>,
  ) {
    const shared = actor.kind === "collaborator" ? null : yield* collaborators.sharedThreadIds;
    if (shared !== null && shared.size === 0) return shells;
    return yield* Effect.forEach(
      shells,
      (shell) =>
        shared !== null && !shared.has(shell.id)
          ? Effect.succeed(shell)
          : findThread(shell.id).pipe(
              Effect.flatMap((thread) =>
                decorateShell(actor, { id: shell.id, collaboration: thread?.collaboration }),
              ),
              // Groups are the owner's and are named after their threads, shared or not.
              Effect.map((fields): Shell =>
                actor.kind === "collaborator"
                  ? { ...shell, ...fields, group: null }
                  : { ...shell, ...fields },
              ),
            ),
      { concurrency: 4 },
    );
  });

  return ThreadAccessService.of({
    resolve,
    isActive,
    threadShowsAttachment: Effect.fn("ThreadAccessService.threadShowsAttachment")(
      function* (threadId, attachmentId) {
        return (yield* shownAttachmentIds(threadId)).has(attachmentId);
      },
    ),
    decorateShells,
    decorateShell,
    authorizeCommand,
    attribution: Effect.fn("ThreadAccessService.attribution")(function* (actor) {
      if (actor.kind === "owner") return { ...(yield* ownerBadge), via: "client" as const };
      if (actor.kind !== "collaborator" || actor.via === "local_agent") return undefined;
      const collaborator = yield* collaborators.get(actor.collaboratorId);
      if (Option.isNone(collaborator)) return undefined;
      return {
        kind: "collaborator" as const,
        collaboratorId: actor.collaboratorId,
        name: collaborator.value.name,
        initials: collaborator.value.initials,
        via: actor.via,
      };
    }),
    runtimeModeCeiling: liveCeiling,
    shareRefusal: Effect.fn("ThreadAccessService.shareRefusal")(
      function* (collaboratorId, access, currentAccess) {
        const current = yield* settings;
        if (!current.collaboratorSharingEnabled) return "disabled";
        const collaborator = yield* collaborators.get(collaboratorId);
        if (Option.isNone(collaborator)) return "collaborator_not_found";
        if (collaborator.value.revokedAt !== undefined) return "collaborator_revoked";
        if (access !== currentAccess && !current.enabledShareAccessLevels.includes(access)) {
          return "access_level_disabled";
        }
        return undefined;
      },
    ),
    allows: Effect.fn("ThreadAccessService.allows")(function* (actor, threadId, minimum) {
      const access = yield* resolve(actor, threadId);
      return access !== "none" && threadAccessAtLeast(access, minimum);
    }),
    visibleThreads: Effect.fn("ThreadAccessService.visibleThreads")(visibleThreads),
    visibleProjectIds: Effect.fn("ThreadAccessService.visibleProjectIds")(
      function* (collaboratorId) {
        return new Set(
          (yield* sharedThreads(collaboratorId)).map(({ thread }) => thread.projectId),
        );
      },
    ),
    canLaunchInProject: Effect.fn("ThreadAccessService.canLaunchInProject")(canLaunchInProject),
    visibleRootFor: Effect.fn("ThreadAccessService.visibleRootFor")(visibleRootFor),
    writableThreadForCwd: Effect.fn("ThreadAccessService.writableThreadForCwd")(
      function* (collaboratorId, cwd) {
        const workspaces: Array<{ readonly threadId: ThreadId; readonly workspace: string }> = [];
        for (const { thread, access } of yield* sharedThreads(collaboratorId)) {
          if (!threadAccessAtLeast(access, "write_content")) continue;
          const workspace =
            thread.worktreePath ?? Option.getOrUndefined(yield* projectRoot(thread.projectId));
          if (workspace !== undefined) workspaces.push({ threadId: thread.id, workspace });
        }
        const resolved = yield* requestedPath(
          cwd,
          workspaces.map((entry) => entry.workspace),
        );
        if (resolved === undefined) return Option.none();
        for (const { threadId, workspace } of workspaces) {
          if ((yield* realPath(workspace)) === resolved) return Option.some(threadId);
        }
        return Option.none();
      },
    ),
    worktreeRemoval: Effect.fn("ThreadAccessService.worktreeRemoval")(function* (
      collaboratorId,
      { cwd, path: target },
    ) {
      // Git runs in `cwd`, so it must be a shared folder too.
      if (Option.isNone(yield* visibleRootFor(collaboratorId, cwd))) return "denied";
      const bound = yield* projections
        .getThreadWorktreePaths({ includeArchived: true })
        .pipe(Effect.mapError((cause) => new ThreadAccessError({ cause })));
      // Git resolves `path` against `cwd`; both being absolute keeps this check and that removal on one folder.
      const resolved = yield* requestedPath(
        target,
        bound.map((entry) => entry.worktreePath),
      );
      if (resolved === undefined) return "denied";
      let owned = false;
      let others = 0;
      for (const { threadId, worktreePath } of bound) {
        if ((yield* realPath(worktreePath)) !== resolved) continue;
        const access = yield* resolveForCollaborator(collaboratorId, threadId);
        if (access !== "none" && threadAccessAtLeast(access, "write_full")) owned = true;
        else others++;
      }
      if (!owned) return "denied";
      return others > 0 ? "kept" : "remove";
    }),
    isThreadWorkspace: Effect.fn("ThreadAccessService.isThreadWorkspace")(
      function* (threadId, cwd) {
        const paths = yield* threadWorkspaceAnd(threadId, cwd);
        return paths !== undefined && paths.workspace === paths.resolved;
      },
    ),
    threadWorkspaceContains: Effect.fn("ThreadAccessService.threadWorkspaceContains")(
      function* (threadId, target) {
        const paths = yield* threadWorkspaceAnd(threadId, target);
        return paths !== undefined && isWithinRoot(path, paths.resolved, paths.workspace);
      },
    ),
    mayChangeCheckout: Effect.fn("ThreadAccessService.mayChangeCheckout")(
      function* (collaboratorId, cwd) {
        const bound = yield* projections
          .getThreadWorktreePaths({ includeArchived: true })
          .pipe(Effect.mapError((cause) => new ThreadAccessError({ cause })));
        const resolved = yield* requestedPath(
          cwd,
          bound.map((entry) => entry.worktreePath),
        );
        if (resolved === undefined) return false;
        let sharers = 0;
        for (const { threadId, worktreePath } of bound) {
          if ((yield* realPath(worktreePath)) !== resolved) continue;
          sharers++;
          const access = yield* resolveForCollaborator(collaboratorId, threadId);
          if (access === "none" || !threadAccessAtLeast(access, "write_full")) return false;
        }
        return sharers > 0;
      },
    ),
  });
});

export const layer = Layer.effect(ThreadAccessService, make);
