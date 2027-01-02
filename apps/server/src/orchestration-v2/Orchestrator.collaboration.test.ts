import { assert, it } from "@effect/vitest";
import * as NodeServices from "@effect/platform-node/NodeServices";
import {
  type Collaborator,
  type CollaboratorAccessLevel,
  CollaboratorId,
  type ThreadCollaborationState,
} from "@t3tools/contracts/collaborator";
import {
  CommandId,
  EnvironmentId,
  EventId,
  MessageId,
  NodeId,
  ProjectId,
  ThreadId,
} from "@t3tools/contracts/baseSchemas";
import type { OrchestrationV2Command } from "@t3tools/contracts/orchestrationV2";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as Cause from "effect/Cause";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Ref from "effect/Ref";
import * as SqlClient from "effect/sql/SqlClient";
import type * as ProviderAdapter from "@t3tools/provider-core/server/ProviderAdapter";

import { CommandAccessActor, type ThreadAccessActor } from "../collaboration/CommandAccessActor.ts";
import * as CollaboratorService from "../collaboration/CollaboratorService.ts";
import * as ThreadAccessService from "../collaboration/ThreadAccessService.ts";
import * as SqlitePersistence from "../persistence/Sqlite.ts";
import * as ServerSettings from "../serverSettings.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import { CodexProviderCapabilities } from "./Adapters/CodexAdapterSupport.ts";
import * as EventSink from "./EventSink.ts";
import * as Orchestrator from "./Orchestrator.ts";
import * as ProjectionStore from "./ProjectionStore.ts";
import * as ProjectStore from "./ProjectStore.ts";
import * as ProviderAdapterRegistry from "./ProviderAdapterRegistry.ts";
import * as ProviderReplayHarness from "../../testkit/ProviderReplayHarness.ts";

const instanceId = ProviderInstanceId.make("codex");
const modelSelection = { instanceId, model: "gpt-5.1-codex" };
const adapter = {
  instanceId,
  driver: ProviderDriverKind.make("codex"),
  getCapabilities: () => Effect.succeed(CodexProviderCapabilities),
  planSelectionTransition: () => Effect.succeed({ type: "apply_on_next_turn" as const }),
  openSession: () => Effect.die("No provider process needed for access checks"),
} as ProviderAdapter.ProviderAdapter["Service"];

const bob = CollaboratorId.make("collab:bob");
const carol = CollaboratorId.make("collab:carol");
const asBob = { kind: "collaborator", collaboratorId: bob, via: "client" } as const;
const asCarol = { kind: "collaborator", collaboratorId: carol, via: "client" } as const;
const project = ProjectId.make("project:collab");
const iso = "2026-12-01T00:00:00.000Z";

const collaborators = new Map<CollaboratorId, Collaborator>([
  [
    bob,
    {
      id: bob,
      name: "Bob",
      initials: "B",
      defaultAccess: "read",
      createdAt: iso,
      updatedAt: iso,
    },
  ],
  [
    carol,
    {
      id: carol,
      name: "Carol",
      initials: "C",
      defaultAccess: "read",
      runtimeModeCeiling: "approval-required",
      createdAt: iso,
      updatedAt: iso,
    },
  ],
]);

// The share cache EventSink keeps in step, and the order it heard about threads in.
const cache = Ref.makeUnsafe(new Map<ThreadId, ThreadCollaborationState | null>());
const announcedMoves = Ref.makeUnsafe<ReadonlyArray<ThreadId>>([]);

const layerDatabase = SqlitePersistence.layerMemory;
const layerProjections = ProjectionStore.layer.pipe(
  Layer.provide(NodeCrypto.layerDigest),
  Layer.provide(layerDatabase),
);
const layerCollaborators = Layer.mock(CollaboratorService.CollaboratorService)({
  admitsCollaborators: Effect.succeed(true),
  get: (id) => Effect.succeed(Option.fromNullishOr(collaborators.get(id))),
  directShares: (id) =>
    Ref.get(cache).pipe(
      Effect.map(
        (threads) =>
          new Map(
            [...threads].flatMap(([threadId, collaboration]) => {
              const share = collaboration?.shares.find((entry) => entry.collaboratorId === id);
              return share === undefined ? [] : [[threadId, share.access] as const];
            }),
          ),
      ),
    ),
  applyThreadCollaboration: (threadId, collaboration) =>
    Ref.update(cache, (threads) => new Map(threads).set(threadId, collaboration)),
  announceThreadMoved: (threadId) => Ref.update(announcedMoves, (moves) => [...moves, threadId]),
  sharedThreadIds: Ref.get(cache).pipe(
    Effect.map(
      (threads) =>
        new Set(
          [...threads]
            .filter(([, collaboration]) => (collaboration?.shares.length ?? 0) > 0)
            .map(([threadId]) => threadId),
        ),
    ),
  ),
});
const layerAccess = ThreadAccessService.layer.pipe(
  Layer.provide(layerCollaborators),
  Layer.provide(layerProjections),
  Layer.provide(ProjectStore.layer.pipe(Layer.provide(layerDatabase))),
  Layer.provide(
    ServerSettings.layerTest({ collaboratorSharingEnabled: true, ownerDisplayName: "Alice" }),
  ),
  Layer.provide(
    Layer.mock(ServerEnvironment.ServerEnvironment)({
      getDescriptor: Effect.succeed({ label: "Host" } as never),
    }),
  ),
  Layer.provide(NodeServices.layer),
);
const layerTest = Layer.mergeAll(
  layerDatabase,
  layerProjections,
  ProviderReplayHarness.layerWithRegistry(
    { name: "collaboration-access" },
    ProviderAdapterRegistry.layerFromAdapters([adapter]),
    {
      databaseLayer: layerDatabase,
      runEffectWorker: false,
      settings: { captainsEnabled: true },
    },
  ),
).pipe(Layer.provideMerge(Layer.merge(layerAccess, layerCollaborators)));

const as =
  (actor: ThreadAccessActor) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    effect.pipe(Effect.provideService(CommandAccessActor, actor));

const failureOf = <A, E>(exit: Exit.Exit<A, E>) =>
  Exit.isFailure(exit) ? Option.getOrUndefined(Cause.findErrorOption(exit.cause)) : undefined;

let counter = 0;
const nextCommandId = (label: string) => CommandId.make(`command:${label}:${++counter}`);

const createThread = (
  threadId: ThreadId,
  runtimeMode: "full-access" | "approval-required",
  projectId = project,
) =>
  Effect.flatMap(Orchestrator.OrchestratorV2, (orchestrator) =>
    orchestrator.dispatch({
      type: "thread.create",
      commandId: nextCommandId("create"),
      threadId,
      projectId,
      title: threadId,
      modelSelection,
      runtimeMode,
      interactionMode: "default",
      branch: null,
      worktreePath: null,
      createdBy: "user",
      creationSource: "web",
    }),
  );

const share = (
  threadId: ThreadId,
  collaboratorId: CollaboratorId,
  access: CollaboratorAccessLevel,
) =>
  Effect.flatMap(Orchestrator.OrchestratorV2, (orchestrator) =>
    orchestrator.dispatch({
      type: "thread.share.set",
      commandId: nextCommandId("share"),
      threadId,
      collaboratorId,
      access,
    }),
  );

const setModel = (threadId: ThreadId, commandId: CommandId, model = "gpt-6") =>
  Effect.flatMap(Orchestrator.OrchestratorV2, (orchestrator) =>
    orchestrator.dispatch({
      type: "thread.model-selection.set",
      commandId,
      threadId,
      modelSelection: { ...modelSelection, model },
    }),
  );

const send = (
  threadId: ThreadId,
  messageId: string,
  extra: Partial<Extract<OrchestrationV2Command, { readonly type: "message.dispatch" }>> = {},
) =>
  Effect.flatMap(Orchestrator.OrchestratorV2, (orchestrator) =>
    orchestrator.dispatch({
      type: "message.dispatch",
      commandId: nextCommandId("send"),
      threadId,
      messageId: MessageId.make(messageId),
      text: "hello",
      attachments: [],
      dispatchMode: { type: "start_immediately" },
      createdBy: "user",
      creationSource: "web",
      ...extra,
    }),
  );

const setCaptain = (threadId: ThreadId, captain: boolean) =>
  Effect.flatMap(Orchestrator.OrchestratorV2, (orchestrator) =>
    orchestrator.dispatch({
      type: "thread.captain.set",
      commandId: nextCommandId("captain"),
      threadId,
      captain,
    }),
  );

const assignTo = (captainThreadId: ThreadId, threadId: ThreadId) =>
  Effect.flatMap(Orchestrator.OrchestratorV2, (orchestrator) =>
    orchestrator.dispatch({
      type: "thread.captain.assign",
      commandId: nextCommandId("assign"),
      threadId,
      captainThreadId,
    }),
  );

const claimRemotely = (threadId: ThreadId) =>
  Effect.flatMap(Orchestrator.OrchestratorV2, (orchestrator) =>
    orchestrator.dispatch({
      type: "thread.captain-claim.set",
      commandId: nextCommandId("claim"),
      threadId,
      claimId: `claim:${threadId}`,
      captain: {
        environmentId: EnvironmentId.make("environment:elsewhere"),
        threadId: ThreadId.make("thread:remote-captain"),
        title: "Remote captain",
      },
    }),
  );

const causeOf = (exit: Exit.Exit<unknown, unknown>) =>
  (failureOf(exit) as { readonly cause?: unknown } | undefined)?.cause;

/** Gives Bob a share no command would, as an older version could have stored it. */
const storeShare = (threadId: ThreadId) =>
  Effect.gen(function* () {
    const eventSink = yield* EventSink.EventSinkV2;
    yield* eventSink.write({
      events: [
        {
          id: EventId.make(`event:legacy-share:${threadId}`),
          type: "thread.collaboration-updated",
          threadId,
          occurredAt: yield* DateTime.now,
          payload: {
            collaboration: {
              kind: "collaboration",
              shares: [
                { collaboratorId: bob, access: "write_full", grantedAt: iso, updatedAt: iso },
              ],
            },
          },
        },
      ],
    });
  });

/** Stores a thread as one that works for `parent`. */
const makeSubagentOf = (parent: ThreadId, threadId: ThreadId) =>
  Effect.gen(function* () {
    const eventSink = yield* EventSink.EventSinkV2;
    yield* createThread(threadId, "full-access");
    const thread = yield* threadOf(threadId);
    const now = yield* DateTime.now;
    yield* eventSink.write({
      events: [
        {
          id: EventId.make(`event:subagent-of:${threadId}`),
          type: "thread.metadata-updated",
          threadId,
          occurredAt: now,
          payload: {
            ...thread,
            lineage: {
              parentThreadId: parent,
              relationshipToParent: "subagent",
              rootThreadId: (yield* threadOf(parent)).lineage.rootThreadId,
            },
            updatedAt: now,
          },
        },
      ],
    });
  });

const threadOf = (threadId: ThreadId) =>
  Effect.flatMap(ProjectionStore.ProjectionStoreV2, (projections) =>
    projections.getThread(threadId),
  );

it.layer(layerTest)("collaborator access in the orchestrator", (it) => {
  it.effect("shares project into the share index, watermark and cache in one commit", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient;
      const threadId = ThreadId.make("thread:indexed");
      yield* createThread(threadId, "full-access");
      // A private thread leaves the share tables alone.
      assert.deepEqual(
        yield* sql`SELECT * FROM projection_thread_shares WHERE thread_id = ${threadId}`,
        [],
      );
      assert.isFalse((yield* Ref.get(cache)).has(threadId));

      const shared = yield* share(threadId, bob, "read");
      const thread = yield* threadOf(threadId);
      assert.equal(thread.collaboration?.kind, "collaboration");
      assert.deepEqual(thread.collaboration?.mcpFence, {
        kind: "thread_subagents",
        rootThreadId: threadId,
      });
      assert.deepEqual(
        yield* sql<{ collaborator_id: string; access: string }>`
          SELECT collaborator_id, access FROM projection_thread_shares WHERE thread_id = ${threadId}
        `,
        [{ collaborator_id: bob, access: "read" }],
      );
      assert.deepEqual(
        yield* sql<{ sequence: number }>`
          SELECT sequence FROM collaborator_visibility_watermarks WHERE actor_key = ${bob}
        `,
        [{ sequence: shared.sequence }],
      );
      assert.equal((yield* Ref.get(cache)).get(threadId)?.shares[0]?.collaboratorId, bob);

      // Unsharing removes the row; the fence stays, so the collaboration stays too.
      const orchestrator = yield* Orchestrator.OrchestratorV2;
      yield* orchestrator.dispatch({
        type: "thread.share.remove",
        commandId: nextCommandId("unshare"),
        threadId,
        collaboratorId: bob,
      });
      assert.deepEqual(
        yield* sql`SELECT * FROM projection_thread_shares WHERE thread_id = ${threadId}`,
        [],
      );
      assert.deepEqual((yield* threadOf(threadId)).collaboration?.shares, []);
      assert.isDefined((yield* threadOf(threadId)).collaboration?.mcpFence);
    }),
  );

  it.effect("tells a shared thread's sharers when its worktree moves, and only then", () =>
    Effect.gen(function* () {
      const orchestrator = yield* Orchestrator.OrchestratorV2;
      const shared = ThreadId.make("thread:moving");
      const unshared = ThreadId.make("thread:moving-private");
      yield* createThread(shared, "full-access");
      yield* createThread(unshared, "full-access");
      yield* share(shared, bob, "read");
      yield* Ref.set(announcedMoves, []);
      const update = (threadId: ThreadId, fields: { title?: string; worktreePath?: string }) =>
        orchestrator.dispatch({
          type: "thread.metadata.update",
          commandId: nextCommandId("metadata"),
          threadId,
          ...fields,
        });

      yield* update(shared, { title: "Renamed" });
      yield* update(unshared, { worktreePath: "/work/elsewhere" });
      assert.deepEqual(yield* Ref.get(announcedMoves), []);
      yield* update(shared, { worktreePath: "/work/elsewhere" });
      assert.deepEqual(yield* Ref.get(announcedMoves), [shared]);
    }),
  );

  it.effect("tells sharers of a project's shared threads when its folder moves", () =>
    Effect.gen(function* () {
      const eventSink = yield* EventSink.EventSinkV2;
      const shared = ThreadId.make("thread:project-moving");
      const unshared = ThreadId.make("thread:project-moving-private");
      const elsewhere = ThreadId.make("thread:project-staying");
      const other = ProjectId.make("project:staying");
      yield* createThread(shared, "full-access");
      yield* createThread(unshared, "full-access");
      yield* createThread(elsewhere, "full-access", other);
      yield* share(shared, bob, "read");
      yield* share(elsewhere, bob, "read");
      yield* Ref.set(announcedMoves, []);
      const updateProject = (label: string, fields: { title?: string; workspaceRoot?: string }) =>
        Effect.gen(function* () {
          const commandId = nextCommandId(label);
          const now = yield* DateTime.now;
          const occurredAt = DateTime.formatIso(now);
          yield* eventSink.commitProjectCommand({
            commandId,
            projectId: project,
            commandType: "project.meta.update",
            acceptedAt: now,
            event: {
              eventId: EventId.make(`event:${commandId}`),
              aggregateKind: "project",
              aggregateId: project,
              occurredAt,
              commandId,
              causationEventId: null,
              correlationId: commandId,
              metadata: {},
              type: "project.meta-updated",
              payload: { projectId: project, ...fields, updatedAt: occurredAt },
            },
          });
        });

      yield* updateProject("project-title", { title: "Renamed" });
      assert.deepEqual(yield* Ref.get(announcedMoves), []);
      yield* updateProject("project-root", { workspaceRoot: "/work/moved" });
      // Every shared thread in the project, including earlier tests' threads; no other.
      const announced = yield* Ref.get(announcedMoves);
      assert.include(announced, shared);
      assert.notInclude(announced, unshared);
      assert.notInclude(announced, elsewhere);
    }),
  );

  it.effect("refuses below the level before any receipt, so the id stays usable", () =>
    Effect.gen(function* () {
      const threadId = ThreadId.make("thread:levels");
      yield* createThread(threadId, "full-access");
      yield* share(threadId, bob, "read");
      const commandId = nextCommandId("model");

      const refused = failureOf(yield* Effect.exit(as(asBob)(setModel(threadId, commandId))));
      assert.equal(refused?._tag, "OrchestratorThreadAccessDeniedError");
      // A read mark is a silent no-op for a collaborator.
      const orchestrator = yield* Orchestrator.OrchestratorV2;
      const visit = yield* as(asBob)(
        orchestrator.dispatch({
          type: "thread.visit",
          commandId: nextCommandId("visit"),
          threadId,
          visitedAt: iso,
        }),
      );
      assert.deepEqual(visit.storedEvents, []);
      assert.isNull((yield* threadOf(threadId)).lastVisitedAt);
      // Its ack is a constant: no thread's head, nor the host's, which would show its activity.
      const missing = yield* as(asBob)(
        orchestrator.dispatch({
          type: "thread.mark-unread",
          commandId: nextCommandId("unread"),
          threadId: ThreadId.make("thread:missing"),
        }),
      );
      assert.equal(visit.sequence, 0);
      assert.equal(missing.sequence, 0);

      // The refusal recorded nothing, so the same id still runs once access allows it.
      yield* share(threadId, bob, "write_content");
      const accepted = yield* as(asBob)(setModel(threadId, commandId));
      assert.isFalse(accepted.replayed === true);
      assert.equal((yield* threadOf(threadId)).modelSelection.model, "gpt-6");
      // Lifecycle stays the owner's at write_content.
      const settle = failureOf(
        yield* Effect.exit(
          as(asBob)(
            orchestrator.dispatch({
              type: "thread.settle",
              commandId: nextCommandId("settle"),
              threadId,
            }),
          ),
        ),
      );
      assert.equal(settle?._tag, "OrchestratorThreadAccessDeniedError");
    }),
  );

  it.effect("never names another thread when a collaborator reuses its command id", () =>
    Effect.gen(function* () {
      const privateThread = ThreadId.make("thread:private-receipt");
      const sharedThread = ThreadId.make("thread:shared-receipt");
      yield* createThread(privateThread, "full-access");
      yield* createThread(sharedThread, "full-access");
      yield* share(sharedThread, bob, "write_content");
      const commandId = nextCommandId("reused");
      yield* setModel(privateThread, commandId);

      const failure = failureOf(yield* Effect.exit(as(asBob)(setModel(sharedThread, commandId))));
      assert.equal(failure?._tag, "OrchestratorThreadAccessDeniedError");
      assert.notInclude(failure?.message ?? "", privateThread);
      // The owner still gets the precise conflict.
      const ownerFailure = failureOf(yield* Effect.exit(setModel(sharedThread, commandId)));
      assert.equal(ownerFailure?._tag, "OrchestratorCommandIdConflictError");
    }),
  );

  it.effect("stamps who sent a prompt only on shared threads and only for people", () =>
    Effect.gen(function* () {
      const projections = yield* ProjectionStore.ProjectionStoreV2;
      const privateThread = ThreadId.make("thread:private-author");
      const sharedThread = ThreadId.make("thread:shared-author");
      yield* createThread(privateThread, "full-access");
      yield* createThread(sharedThread, "full-access");
      yield* share(sharedThread, bob, "write_content");
      const authorOf = (threadId: ThreadId, messageId: string) =>
        projections
          .getMessagesById(threadId, [MessageId.make(messageId)])
          .pipe(Effect.map((messages) => messages.get(MessageId.make(messageId))));

      yield* as({ kind: "owner" })(send(privateThread, "message:private-owner"));
      assert.notProperty(yield* authorOf(privateThread, "message:private-owner"), "author");

      yield* as(asBob)(
        send(sharedThread, "message:bob", { dispatchMode: { type: "queue_after_active" } }),
      );
      assert.deepEqual((yield* authorOf(sharedThread, "message:bob"))?.author, {
        kind: "collaborator",
        collaboratorId: bob,
        name: "Bob",
        initials: "B",
        via: "client",
      });
      // The server and agents acting for someone keep their own attribution.
      yield* send(sharedThread, "message:system", { dispatchMode: { type: "queue_after_active" } });
      assert.notProperty(yield* authorOf(sharedThread, "message:system"), "author");
      yield* as({ kind: "collaborator", collaboratorId: bob, via: "local_agent" })(
        send(sharedThread, "message:agent", { dispatchMode: { type: "queue_after_active" } }),
      );
      assert.notProperty(yield* authorOf(sharedThread, "message:agent"), "author");
    }),
  );

  it.effect("needs full access to start fresh context, from MCP as from a client", () =>
    Effect.gen(function* () {
      const threadId = ThreadId.make("thread:fresh-context");
      yield* createThread(threadId, "full-access");
      yield* share(threadId, bob, "write_content");
      // An MCP send reaches the orchestrator without socket ingress, so the guard decides alone.
      const viaLink = as({ kind: "collaborator", collaboratorId: bob, via: "peer_link" });
      const queued = { dispatchMode: { type: "queue_after_active" } } as const;
      const fresh = failureOf(
        yield* Effect.exit(
          viaLink(send(threadId, "message:fresh", { ...queued, freshContext: true })),
        ),
      );
      assert.equal(fresh?._tag, "OrchestratorThreadAccessDeniedError");
      const clear = failureOf(
        yield* Effect.exit(viaLink(send(threadId, "message:clear", { ...queued, text: "/clear" }))),
      );
      assert.equal(clear?._tag, "OrchestratorThreadAccessDeniedError");
      yield* viaLink(send(threadId, "message:plain", queued));

      yield* share(threadId, bob, "write_full");
      yield* viaLink(send(threadId, "message:fresh-full", { ...queued, freshContext: true }));
    }),
  );

  it.effect("stamps who edited a queued prompt, keeping who sent it", () =>
    Effect.gen(function* () {
      const projections = yield* ProjectionStore.ProjectionStoreV2;
      const orchestrator = yield* Orchestrator.OrchestratorV2;
      const sharedThread = ThreadId.make("thread:shared-edit");
      yield* createThread(sharedThread, "full-access");
      yield* share(sharedThread, bob, "write_full");
      yield* as({ kind: "owner" })(send(sharedThread, "message:first"));
      yield* as({ kind: "owner" })(
        send(sharedThread, "message:queued", { dispatchMode: { type: "queue_after_active" } }),
      );
      const queued = (yield* projections.getThreadProjection(sharedThread)).runs.at(-1)!;
      assert.equal(queued.status, "queued");
      yield* as(asBob)(
        orchestrator.dispatch({
          type: "queued-run.edit",
          commandId: nextCommandId("edit"),
          threadId: sharedThread,
          runId: queued.id,
          text: "edited by bob",
        }),
      );
      const message = (yield* projections.getMessagesById(sharedThread, [
        MessageId.make("message:queued"),
      ])).get(MessageId.make("message:queued"));
      assert.equal(message?.author?.kind, "owner");
      assert.deepEqual(message?.editedBy, {
        kind: "collaborator",
        collaboratorId: bob,
        name: "Bob",
        initials: "B",
        via: "client",
      });
    }),
  );

  it.effect("persists a capped collaborator's ceiling on the run and refuses work above it", () =>
    Effect.gen(function* () {
      const projections = yield* ProjectionStore.ProjectionStoreV2;
      const broad = ThreadId.make("thread:broad");
      const narrow = ThreadId.make("thread:narrow");
      yield* createThread(broad, "full-access");
      yield* createThread(narrow, "approval-required");
      yield* share(broad, carol, "write_content");
      yield* share(narrow, carol, "write_content");

      const above = failureOf(yield* Effect.exit(as(asCarol)(send(broad, "message:above"))));
      assert.equal(above?._tag, "OrchestratorThreadAccessDeniedError");

      yield* as(asCarol)(send(narrow, "message:within"));
      const { runs } = yield* projections.getThreadRecords(narrow, ["runs"]);
      assert.equal(
        runs.find((run) => run.userMessageId === MessageId.make("message:within"))
          ?.runtimeModeCeiling,
        "approval-required",
      );
      const raise = failureOf(
        yield* Effect.exit(
          as(asCarol)(
            Effect.flatMap(Orchestrator.OrchestratorV2, (orchestrator) =>
              orchestrator.dispatch({
                type: "thread.runtime-mode.set",
                commandId: nextCommandId("raise"),
                threadId: narrow,
                runtimeMode: "full-access",
              }),
            ),
          ),
        ),
      );
      assert.equal(raise?._tag, "OrchestratorThreadAccessDeniedError");
    }),
  );

  it.effect("gives a collaborator's new thread and fork to them alone, within their ceiling", () =>
    Effect.gen(function* () {
      const orchestrator = yield* Orchestrator.OrchestratorV2;
      const elsewhere = ProjectId.make("project:fork-only");
      const source = ThreadId.make("thread:fork-source");
      yield* createThread(source, "full-access", elsewhere);
      yield* share(source, carol, "read");

      const launched = ThreadId.make("thread:carols-own");
      const refused = failureOf(
        yield* Effect.exit(as(asCarol)(createThread(launched, "full-access", elsewhere))),
      );
      assert.equal(refused?._tag, "OrchestratorThreadAccessDeniedError");

      yield* share(source, carol, "read_fork");
      yield* as(asCarol)(createThread(launched, "full-access", elsewhere));
      const created = yield* threadOf(launched);
      assert.equal(created.runtimeMode, "approval-required");
      assert.deepEqual(created.collaboration?.mcpFence, {
        kind: "collaborator",
        collaboratorId: carol,
      });
      assert.equal(created.collaboration?.kind, "borrowed");
      assert.equal(created.collaboration?.createdByCollaboratorId, carol);
      assert.deepEqual(
        created.collaboration?.shares.map((entry) => [entry.collaboratorId, entry.access]),
        [[carol, "write_full"]],
      );
      // A second person joining a borrowed thread makes it multi-party.
      yield* share(launched, bob, "read");
      assert.deepEqual((yield* threadOf(launched)).collaboration?.mcpFence, {
        kind: "thread_subagents",
        rootThreadId: launched,
      });

      const fork = ThreadId.make("thread:carols-fork");
      yield* as(asCarol)(
        orchestrator.dispatch({
          type: "thread.fork",
          commandId: nextCommandId("fork"),
          sourceThreadId: source,
          targetThreadId: fork,
          sourcePoint: { type: "latest_stable" },
          // A side chat needs no finished source run, which this harness never makes.
          sideChat: true,
          createdBy: "user",
          creationSource: "web",
        } as never),
      );
      const forked = yield* threadOf(fork);
      assert.equal(forked.collaboration?.createdByCollaboratorId, carol);
      assert.equal(forked.runtimeMode, "approval-required");
    }),
  );

  it.effect("lets a collaborator leave only a direct share and names the granting thread", () =>
    Effect.gen(function* () {
      const orchestrator = yield* Orchestrator.OrchestratorV2;
      const parent = ThreadId.make("thread:leave-parent");
      yield* createThread(parent, "full-access");
      yield* share(parent, bob, "write_content");
      const leave = (threadId: ThreadId, collaboratorId = bob) =>
        orchestrator.dispatch({
          type: "thread.share.leave",
          commandId: nextCommandId("leave"),
          threadId,
          collaboratorId,
        });

      const someoneElse = failureOf(yield* Effect.exit(as(asBob)(leave(parent, carol))));
      assert.equal(someoneElse?._tag, "OrchestratorThreadAccessDeniedError");
      yield* as(asBob)(leave(parent));
      assert.deepEqual((yield* threadOf(parent)).collaboration?.shares, []);
      const again = failureOf(yield* Effect.exit(as(asBob)(leave(parent))));
      assert.equal(again?._tag, "OrchestratorThreadAccessDeniedError");
    }),
  );

  it.effect("never shares a captain, a former one or a fork of one", () =>
    Effect.gen(function* () {
      const orchestrator = yield* Orchestrator.OrchestratorV2;
      const captain = ThreadId.make("thread:captain-unshared");
      const fork = ThreadId.make("thread:captain-fork");
      yield* createThread(captain, "full-access");
      yield* setCaptain(captain, true);
      yield* orchestrator.dispatch({
        type: "thread.fork",
        commandId: nextCommandId("fork"),
        sourceThreadId: captain,
        targetThreadId: fork,
        sourcePoint: { type: "latest_stable" },
        sideChat: true,
        createdBy: "user",
        creationSource: "web",
      } as never);
      const refused = (threadId: ThreadId) =>
        Effect.gen(function* () {
          const failure = failureOf(yield* Effect.exit(share(threadId, bob, "read")));
          assert.equal(failure?._tag, "OrchestratorDispatchError");
          assert.propertyVal((failure as { readonly cause?: unknown }).cause, "reason", "captain");
          assert.isUndefined((yield* threadOf(threadId)).collaboration);
        });
      yield* refused(captain);
      yield* refused(fork);
      // Its history still holds what its threads were asked and answered.
      yield* setCaptain(captain, false);
      yield* refused(captain);
    }),
  );

  it.effect("makes no captain of a thread whose context collaborators wrote in", () =>
    Effect.gen(function* () {
      const orchestrator = yield* Orchestrator.OrchestratorV2;
      const threadId = ThreadId.make("thread:shared-not-captain");
      yield* createThread(threadId, "full-access");
      yield* share(threadId, bob, "write_content");
      assert.match(
        String(causeOf(yield* Effect.exit(setCaptain(threadId, true)))),
        /shared with collaborators cannot be a captain/,
      );
      yield* orchestrator.dispatch({
        type: "thread.share.remove",
        commandId: nextCommandId("unshare"),
        threadId,
        collaboratorId: bob,
      });
      assert.match(
        String(causeOf(yield* Effect.exit(setCaptain(threadId, true)))),
        /Start a fresh session/,
      );
      yield* as({ kind: "owner" })(send(threadId, "message:promote-fresh", { freshContext: true }));
      yield* orchestrator.dispatch({
        type: "thread.stop",
        commandId: nextCommandId("stop"),
        threadId,
      });
      yield* setCaptain(threadId, true);
      assert.isNotNull((yield* threadOf(threadId)).captain ?? null);
    }),
  );

  it.effect("gives no captain a thread that is shared, still fenced or has a shared subagent", () =>
    Effect.gen(function* () {
      const orchestrator = yield* Orchestrator.OrchestratorV2;
      const captain = ThreadId.make("thread:takeover-captain");
      const target = ThreadId.make("thread:takeover-target");
      const parent = ThreadId.make("thread:takeover-parent");
      const nested = ThreadId.make("thread:takeover-nested");
      yield* createThread(captain, "full-access");
      yield* setCaptain(captain, true);
      yield* createThread(target, "full-access");
      yield* createThread(parent, "full-access");
      yield* makeSubagentOf(parent, nested);
      const refused = (threadId: ThreadId, reason: RegExp) =>
        Effect.gen(function* () {
          for (const take of [assignTo(captain, threadId), claimRemotely(threadId)]) {
            assert.match(String(causeOf(yield* Effect.exit(take))), reason);
          }
          assert.isNull((yield* threadOf(threadId)).takenOver ?? null);
        });

      yield* share(target, bob, "write_content");
      yield* refused(target, /cannot run a thread shared with collaborators/);
      yield* orchestrator.dispatch({
        type: "thread.share.remove",
        commandId: nextCommandId("unshare"),
        threadId: target,
        collaboratorId: bob,
      });
      yield* refused(target, /Start a fresh session/);
      yield* send(target, "message:takeover-fresh", { freshContext: true });
      yield* assignTo(captain, target);
      assert.equal((yield* threadOf(target)).lineage.parentThreadId, captain);

      yield* share(nested, bob, "read");
      yield* refused(parent, /subagent thread .* is shared/);
      assert.match(
        String(causeOf(yield* Effect.exit(setCaptain(parent, true)))),
        /subagent thread .* is shared/,
      );
    }),
  );

  it.effect("never shares a thread a captain runs, here or over a link", () =>
    Effect.gen(function* () {
      const captain = ThreadId.make("thread:running-captain");
      const taken = ThreadId.make("thread:run-taken");
      const worker = ThreadId.make("thread:run-worker");
      const claimed = ThreadId.make("thread:run-claimed");
      const claimedWorker = ThreadId.make("thread:run-claimed-worker");
      for (const threadId of [captain, taken, claimed]) {
        yield* createThread(threadId, "full-access");
      }
      yield* setCaptain(captain, true);
      yield* assignTo(captain, taken);
      yield* makeSubagentOf(captain, worker);
      yield* claimRemotely(claimed);
      yield* makeSubagentOf(claimed, claimedWorker);
      for (const threadId of [taken, worker, claimed, claimedWorker]) {
        const exit = yield* Effect.exit(share(threadId, bob, "read"));
        assert.propertyVal(causeOf(exit), "reason", "captain");
        assert.isUndefined((yield* threadOf(threadId)).collaboration);
      }

      // Given back, it is the owner's to share again.
      const orchestrator = yield* Orchestrator.OrchestratorV2;
      yield* orchestrator.dispatch({
        type: "thread.captain.assign",
        commandId: nextCommandId("give-back"),
        threadId: taken,
        captainThreadId: null,
      });
      yield* share(taken, bob, "read");
    }),
  );

  it.effect("never tells a captain that the owner wrote what a collaborator did", () =>
    Effect.gen(function* () {
      const projections = yield* ProjectionStore.ProjectionStoreV2;
      const captain = ThreadId.make("thread:said-captain");
      const taken = ThreadId.make("thread:said-taken");
      yield* createThread(captain, "full-access");
      yield* setCaptain(captain, true);
      yield* createThread(taken, "full-access");
      yield* assignTo(captain, taken);
      yield* storeShare(taken);
      const said = Effect.map(
        projections.getThreadRecords(captain, ["turnItems"], { turnItemTypes: ["system_notice"] }),
        ({ turnItems }) =>
          turnItems.flatMap((item) =>
            item.type === "system_notice" && item.captainThread?.said !== undefined
              ? [item.captainThread.said]
              : [],
          ),
      );

      const denied = yield* Effect.exit(
        as(asBob)(send(taken, "message:said-bob", { text: "from Bob" })),
      );
      assert.equal(failureOf(denied)?._tag, "OrchestratorThreadAccessDeniedError");
      // Past the access check, the notice itself still tells whose words they are.
      yield* as({ kind: "fenced_thread", rootThreadId: taken })(
        send(taken, "message:said-fenced", { text: "from a fenced agent" }),
      );
      yield* as({ kind: "system" })(
        send(taken, "message:said-author", {
          text: "from Bob, sent by the server",
          author: { ...asBob, name: "Bob", initials: "B" },
        } as never),
      );
      assert.deepEqual(yield* said, []);
      yield* as({ kind: "owner" })(send(taken, "message:said-owner", { text: "from the owner" }));
      assert.deepEqual(yield* said, ["from the owner"]);
    }),
  );

  it.effect("keeps private threads from a captain an older version shared", () =>
    Effect.gen(function* () {
      const orchestrator = yield* Orchestrator.OrchestratorV2;
      const captain = ThreadId.make("thread:legacy-captain");
      const taken = ThreadId.make("thread:legacy-taken");
      const secret = ThreadId.make("thread:legacy-private");
      for (const threadId of [captain, taken, secret]) yield* createThread(threadId, "full-access");
      yield* setCaptain(captain, true);
      yield* assignTo(captain, taken);
      yield* storeShare(captain);

      assert.isTrue(Exit.isFailure(yield* Effect.exit(assignTo(captain, secret))));
      assert.isNull((yield* threadOf(secret)).lineage.parentThreadId);
      for (const threadId of [captain, taken]) {
        const stopped = yield* Effect.exit(
          as(asBob)(
            orchestrator.dispatch({
              type: "thread.stop",
              commandId: nextCommandId("stop"),
              threadId,
            }),
          ),
        );
        assert.equal(failureOf(stopped)?._tag, "OrchestratorThreadAccessDeniedError");
      }
    }),
  );

  it.effect("marks a collaborator's Stop, which the server then carries out", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient;
      const eventSink = yield* EventSink.EventSinkV2;
      const orchestrator = yield* Orchestrator.OrchestratorV2;
      const threadId = ThreadId.make("thread:stop-shared");
      yield* createThread(threadId, "full-access");
      yield* share(threadId, bob, "write_content");
      const now = yield* DateTime.now;
      yield* eventSink.write({
        events: [
          {
            id: EventId.make("event:stop-task"),
            type: "subagent.updated",
            threadId,
            occurredAt: now,
            payload: {
              id: NodeId.make("node:stop-task"),
              threadId,
              runId: null,
              parentNodeId: NodeId.make("node:stop-parent"),
              origin: "app_owned",
              createdBy: "agent",
              driver: ProviderDriverKind.make("codex"),
              providerInstanceId: instanceId,
              providerThreadId: null,
              childThreadId: ThreadId.make("thread:stop-child"),
              nativeTaskRef: null,
              prompt: "work",
              title: null,
              model: null,
              status: "completed",
              result: "done",
              startedAt: now,
              completedAt: now,
              updatedAt: now,
            },
          },
        ],
      });
      const requestOf = (actor: ThreadAccessActor) =>
        Effect.gen(function* () {
          const commandId = nextCommandId("stop");
          yield* as(actor)(orchestrator.dispatch({ type: "thread.stop", commandId, threadId }));
          const [row] = yield* sql<{ readonly payload_json: string }>`
            SELECT payload_json FROM orchestration_v2_effect_outbox
            WHERE command_id = ${commandId} AND effect_type = 'delegated-tasks.stop'
          `;
          return JSON.parse(row!.payload_json);
        });
      assert.propertyVal(yield* requestOf(asBob), "sparesTakenOver", true);
      assert.notProperty(yield* requestOf({ kind: "owner" }), "sparesTakenOver");
    }),
  );

  it.effect("drops the fence on the owner's fresh start once nobody is shared", () =>
    Effect.gen(function* () {
      const threadId = ThreadId.make("thread:fence");
      yield* createThread(threadId, "full-access");
      yield* share(threadId, bob, "write_content");
      // Still shared: a fresh start keeps the fence.
      yield* send(threadId, "message:fresh-shared", { freshContext: true });
      assert.isDefined((yield* threadOf(threadId)).collaboration?.mcpFence);

      const orchestrator = yield* Orchestrator.OrchestratorV2;
      yield* orchestrator.dispatch({
        type: "thread.share.remove",
        commandId: nextCommandId("unshare"),
        threadId,
        collaboratorId: bob,
      });
      // Unsharing alone leaves it: the agent's context still holds what Bob saw.
      assert.isDefined((yield* threadOf(threadId)).collaboration?.mcpFence);
      yield* orchestrator.dispatch({
        type: "thread.stop",
        commandId: nextCommandId("stop"),
        threadId,
      });
      yield* as({ kind: "owner" })(send(threadId, "message:fresh-private", { freshContext: true }));
      // Nothing left to say, so the thread is private again and sends no collaboration bytes.
      assert.notProperty(yield* threadOf(threadId), "collaboration");
    }),
  );
});
