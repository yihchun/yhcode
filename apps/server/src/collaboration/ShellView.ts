import type { CollaboratorId } from "@t3tools/contracts/collaborator";
import { EnvironmentAuthorizationError, AuthOrchestrationReadScope } from "@t3tools/contracts/auth";
import type { OrchestrationProjectShell } from "@t3tools/contracts/orchestrationProject";
import type {
  OrchestrationV2ShellSnapshot,
  OrchestrationV2ShellStreamItem,
  OrchestrationV2ThreadShell,
} from "@t3tools/contracts/orchestrationV2";
import type { ProjectId, ThreadId } from "@t3tools/contracts/baseSchemas";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";

import { ORCHESTRATION_V2_PROJECTION_SCHEMA_VERSION } from "../orchestration-v2/ProjectionStore.ts";
import { affectsCollaborator, CollaboratorService } from "./CollaboratorService.ts";
import type { ThreadAccessActor } from "./CommandAccessActor.ts";
import { ThreadAccessService, type VisibleThread } from "./ThreadAccessService.ts";

type Item = OrchestrationV2ShellStreamItem;
/** The sequenced items the live tail carries. */
export type ShellDelta = Extract<Item, { readonly sequence: number }>;

export class ShellViewError extends Schema.TaggedError<ShellViewError>()("ShellViewError", {
  cause: Schema.Defect(),
}) {
  override get message(): string {
    return "Failed to read the shell for this viewer.";
  }
}
const viewError = (cause: unknown) => new ShellViewError({ cause });

/**
 * How one subscriber sees the shell. The owner sees every row, with participants added to shared
 * threads; a collaborator sees only what is shared with them, and learns of visibility changes
 * through `visibility.delta` and of renames through `directory.updated`.
 */
export interface ShellView {
  /** A collaborator's snapshot, read from their visible set instead of the whole host. */
  readonly loadSnapshot: Option.Option<
    Effect.Effect<
      {
        readonly snapshot: OrchestrationV2ShellSnapshot;
        readonly subagentThreadIds: Set<string>;
      },
      ShellViewError
    >
  >;
  readonly decorateSnapshot: (
    snapshot: OrchestrationV2ShellSnapshot,
  ) => Effect.Effect<OrchestrationV2ShellSnapshot, ShellViewError>;
  readonly filterProjects: (
    projects: ReadonlyArray<OrchestrationProjectShell>,
  ) => Effect.Effect<ReadonlyArray<OrchestrationProjectShell>>;
  readonly mapItems: <E, R>(
    stream: Stream.Stream<ShellDelta, E, R>,
  ) => Stream.Stream<ShellDelta, E | ShellViewError, R>;
  /** Also checks the visibility watermark and directory version a collaborator's rows came from. */
  readonly canResume: (
    afterSequence: number,
    directoryVersion: number | undefined,
  ) => Effect.Effect<boolean, ShellViewError>;
  /** Unsequenced items beside the event log, ending the stream when access ends. */
  readonly sideItems: Stream.Stream<Item, ShellViewError | EnvironmentAuthorizationError>;
}

/** The owner's view without collaboration services: the shell as it always was. */
export const plainShellView: ShellView = {
  loadSnapshot: Option.none(),
  decorateSnapshot: Effect.succeed,
  filterProjects: Effect.succeed,
  mapItems: (stream) => stream,
  canResume: () => Effect.succeed(true),
  sideItems: Stream.empty,
};

const decorateSnapshotWith =
  (access: ThreadAccessService["Service"], actor: ThreadAccessActor) =>
  (snapshot: OrchestrationV2ShellSnapshot) =>
    Effect.all([
      access.decorateShells(actor, snapshot.threads),
      access.decorateShells(actor, snapshot.archivedThreads),
    ]).pipe(
      Effect.mapError(viewError),
      Effect.map(([threads, archivedThreads]) =>
        threads === snapshot.threads && archivedThreads === snapshot.archivedThreads
          ? snapshot
          : { ...snapshot, threads, archivedThreads },
      ),
    );

/** Participants on the owner's shared threads; private threads pass through without a read. */
export const makeOwnerShellView = Effect.gen(function* () {
  const access = yield* ThreadAccessService;
  const actor = { kind: "owner" } as const;
  return {
    ...plainShellView,
    decorateSnapshot: decorateSnapshotWith(access, actor),
    mapItems: (stream) =>
      stream.pipe(
        Stream.mapEffect((item) =>
          item.kind === "thread.updated"
            ? access.decorateShells(actor, [item.thread]).pipe(
                Effect.mapError(viewError),
                Effect.map(([thread]): ShellDelta =>
                  thread === undefined || thread === item.thread ? item : { ...item, thread },
                ),
              )
            : Effect.succeed<ShellDelta>(item),
        ),
      ),
  } satisfies ShellView;
});

interface CollaboratorShellState {
  readonly visible: ReadonlyMap<ThreadId, VisibleThread>;
  readonly projectIds: ReadonlySet<ProjectId>;
  /** The direct shares the visible set was computed from. */
  readonly shared: ReadonlySet<ThreadId>;
}

const sameKeys = (left: ReadonlySet<ThreadId>, right: Iterable<ThreadId>) => {
  let size = 0;
  for (const key of right) {
    if (!left.has(key)) return false;
    size++;
  }
  return size === left.size;
};

const accessEnded = () =>
  new EnvironmentAuthorizationError({
    message: "Your access to this environment ended.",
    requiredScope: AuthOrchestrationReadScope,
  });

/**
 * A collaborator's view. Each subscriber keeps the set it was sent; a committed event that moves
 * it becomes one `visibility.delta` at that event's sequence, and events on threads outside it
 * are dropped before any row is read.
 */
export const makeCollaboratorShellView = Effect.fn("ShellView.makeCollaboratorShellView")(
  function* (
    collaboratorId: CollaboratorId,
    reads: {
      readonly latestSequence: Effect.Effect<number, { readonly _tag: string }>;
      /** Active shells of these threads; archived and deleted ones are left out. */
      readonly readShells: (
        threadIds: ReadonlyArray<ThreadId>,
      ) => Effect.Effect<ReadonlyArray<OrchestrationV2ThreadShell>, { readonly _tag: string }>;
      readonly listProjects: (
        projectIds: ReadonlyArray<ProjectId>,
      ) => Effect.Effect<ReadonlyArray<OrchestrationProjectShell>, { readonly _tag: string }>;
    },
  ) {
    const access = yield* ThreadAccessService;
    const collaborators = yield* CollaboratorService;
    const actor = { kind: "collaborator", collaboratorId, via: "client" } as const;
    const state = yield* Ref.make<CollaboratorShellState>({
      visible: new Map(),
      projectIds: new Set(),
      shared: new Set(),
    });

    const computeState = Effect.gen(function* () {
      const shared = new Set((yield* collaborators.directShares(collaboratorId)).keys());
      const visible = yield* access.visibleThreads(collaboratorId);
      const projectIds = new Set([...visible.values()].map((thread) => thread.projectId));
      return { visible, projectIds, shared } satisfies CollaboratorShellState;
    }).pipe(Effect.mapError(viewError));

    const readVisibleShells = (
      threadIds: ReadonlyArray<ThreadId>,
    ): Effect.Effect<ReadonlyArray<OrchestrationV2ThreadShell>, ShellViewError> =>
      threadIds.length === 0
        ? Effect.succeed([])
        : reads.readShells(threadIds).pipe(
            Effect.flatMap((shells) => access.decorateShells(actor, shells)),
            Effect.mapError(viewError),
          );
    const listProjects = (projectIds: ReadonlyArray<ProjectId>) =>
      projectIds.length === 0
        ? Effect.succeed([])
        : reads.listProjects(projectIds).pipe(Effect.mapError(viewError));

    const loadSnapshot = Effect.gen(function* () {
      const snapshotSequence = yield* reads.latestSequence.pipe(Effect.mapError(viewError));
      const next = yield* computeState;
      yield* Ref.set(state, next);
      const threads = yield* readVisibleShells([...next.visible.keys()]);
      const projects = yield* listProjects([...next.projectIds]);
      return {
        snapshot: {
          schemaVersion: ORCHESTRATION_V2_PROJECTION_SCHEMA_VERSION,
          snapshotSequence,
          projects,
          threads,
          archivedThreads: [],
          collaboratorDirectoryVersion: yield* collaborators.directoryVersion,
        } satisfies OrchestrationV2ShellSnapshot,
        subagentThreadIds: new Set<string>(
          threads
            .filter((thread) => thread.lineage.relationshipToParent === "subagent")
            .map((thread) => thread.id),
        ),
      };
    });

    /** Whether this event could change what the collaborator sees. */
    const mayMoveVisibility = (
      current: CollaboratorShellState,
      item: ShellDelta,
      shared: Iterable<ThreadId>,
    ) => {
      if (!sameKeys(current.shared, shared)) return true;
      if (item.kind === "thread.removed") return current.visible.has(item.threadId);
      if (item.kind !== "thread.updated" || current.visible.has(item.thread.id)) return false;
      const { parentThreadId, relationshipToParent } = item.thread.lineage;
      return (
        relationshipToParent === "subagent" &&
        parentThreadId !== null &&
        current.visible.has(parentThreadId)
      );
    };

    const step = Effect.fnUntraced(function* (
      item: ShellDelta,
    ): Effect.fn.Return<ReadonlyArray<ShellDelta>, ShellViewError> {
      const current = yield* Ref.get(state);
      switch (item.kind) {
        case "project.updated":
          return current.projectIds.has(item.project.id) ? [item] : [];
        case "project.removed":
          return current.projectIds.has(item.projectId) ? [item] : [];
        case "thread.updated":
        case "thread.removed":
          break;
        // Only this view makes `visibility.delta`, and wire compaction makes `cursor` and
        // `thread.patched` downstream of this view; the event log never emits them here.
        case "visibility.delta":
        case "cursor":
        case "thread.patched":
          return [];
        // A kind added later stays off a collaborator's stream until it is scoped here.
        default:
          item satisfies never;
          return [];
      }
      const shared = (yield* collaborators.directShares(collaboratorId)).keys();
      if (!mayMoveVisibility(current, item, shared)) {
        if (item.kind === "thread.removed") return [];
        if (!current.visible.has(item.thread.id)) return [];
        const [thread] = yield* access
          .decorateShells(actor, [item.thread])
          .pipe(Effect.mapError(viewError));
        return [{ ...item, thread: thread ?? item.thread }];
      }
      const next = yield* computeState;
      yield* Ref.set(state, next);
      const removeThreadIds = [...current.visible.keys()].filter((id) => !next.visible.has(id));
      const addedThreadIds = [...next.visible.keys()].filter((id) => !current.visible.has(id));
      if (item.kind === "thread.updated" && next.visible.has(item.thread.id)) {
        if (!addedThreadIds.includes(item.thread.id)) addedThreadIds.push(item.thread.id);
      }
      const removeProjectIds = [...current.projectIds].filter((id) => !next.projectIds.has(id));
      const addedProjectIds = [...next.projectIds].filter((id) => !current.projectIds.has(id));
      const upsertThreads = yield* readVisibleShells(addedThreadIds);
      const upsertProjects = yield* listProjects(addedProjectIds);
      // A thread archived since it was shared leaves the active list like a removal.
      const upserted = new Set(upsertThreads.map((thread) => thread.id));
      for (const id of addedThreadIds) {
        if (!upserted.has(id) && current.visible.has(id)) removeThreadIds.push(id);
      }
      // Archiving keeps a thread shared, so it stays visible yet leaves the active list.
      if (
        item.kind === "thread.removed" &&
        item.location === "active" &&
        next.visible.has(item.threadId) &&
        !removeThreadIds.includes(item.threadId)
      ) {
        removeThreadIds.push(item.threadId);
      }
      if (
        removeThreadIds.length === 0 &&
        upsertThreads.length === 0 &&
        removeProjectIds.length === 0 &&
        upsertProjects.length === 0
      ) {
        return [];
      }
      return [
        {
          kind: "visibility.delta",
          sequence: item.sequence,
          upsertProjects,
          upsertThreads,
          removeThreadIds,
          removeProjectIds,
        } satisfies ShellDelta,
      ];
    });

    const sideItems = Stream.unwrap(
      Effect.gen(function* () {
        const changes = yield* collaborators.subscribeChanges;
        return changes.pipe(
          Stream.filter(
            (change) =>
              change.type === "directory.updated" ||
              (change.type !== "shares.updated" && affectsCollaborator(collaboratorId)(change)),
          ),
          Stream.mapEffect(
            (change): Effect.Effect<Item, ShellViewError | EnvironmentAuthorizationError> =>
              change.type === "directory.updated"
                ? Ref.get(state).pipe(
                    Effect.flatMap((current) => readVisibleShells([...current.visible.keys()])),
                    Effect.map((updatedThreads): Item => ({
                      kind: "directory.updated",
                      directoryVersion: change.directoryVersion,
                      updatedThreads,
                    })),
                  )
                : Effect.fail(accessEnded()),
          ),
        );
      }),
    );

    return {
      loadSnapshot: Option.some(loadSnapshot),
      decorateSnapshot: decorateSnapshotWith(access, actor),
      filterProjects: (projects) =>
        Ref.get(state).pipe(
          Effect.map((current) => projects.filter((project) => current.projectIds.has(project.id))),
        ),
      mapItems: (stream) =>
        stream.pipe(
          Stream.mapEffect(step),
          Stream.flatMap((items) => Stream.fromIterable(items)),
        ),
      canResume: Effect.fnUntraced(function* (afterSequence, directoryVersion) {
        if (directoryVersion !== (yield* collaborators.directoryVersion)) return false;
        const watermark = yield* collaborators
          .visibilityWatermark(collaboratorId)
          .pipe(Effect.mapError(viewError));
        if (afterSequence < watermark) return false;
        yield* Ref.set(state, yield* computeState);
        return true;
      }),
      sideItems,
    } satisfies ShellView;
  },
);
