import { AuthOrchestrationReadScope } from "@t3tools/contracts/auth";
import type { ThreadId } from "@t3tools/contracts/baseSchemas";
import {
  EnvironmentHttpApi,
  EnvironmentAuthenticatedPrincipal,
} from "@t3tools/contracts/environmentHttp";
import type { OrchestrationProjectShell } from "@t3tools/contracts/orchestrationProject";
import {
  OrchestrationV2ThreadBoundedSnapshot,
  type OrchestrationV2ProjectedTurnItem,
  type OrchestrationV2ThreadProjection,
} from "@t3tools/contracts/orchestrationV2";
import * as NodeHttpServerRequest from "@effect/platform-node/NodeHttpServerRequest";
import type { CollaboratorId } from "@t3tools/contracts/collaborator";
import { dedupeHistoryPageBodies } from "@t3tools/shared/orchestrationV2DedupedBodies";
import * as Digest from "effect/crypto/Digest";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Option from "effect/Option";
import * as RcMap from "effect/RcMap";
import * as Semaphore from "effect/Semaphore";
import * as Result from "effect/Result";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";
import * as HttpServerRequest from "effect/http/HttpServerRequest";
import * as HttpServerResponse from "effect/http/HttpServerResponse";
import * as HttpApiBuilder from "effect/http-api/HttpApiBuilder";
import * as HttpApiError from "effect/http-api/HttpApiError";
import * as SqlClient from "effect/sql/SqlClient";

import {
  annotateEnvironmentRequest,
  failEnvironmentInternal,
  failEnvironmentInvalidRequest,
  failEnvironmentNotFound,
  requireEnvironmentScope,
} from "../auth/http.ts";
import * as SessionStore from "../auth/SessionStore.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import {
  collaborationServices,
  threadAccessHolds,
  withCollaborationServices,
} from "../collaboration/collaboratorHttp.ts";
import { affectsCollaborator, CollaboratorService } from "../collaboration/CollaboratorService.ts";
import {
  projectionForCollaborator,
  turnItemRowsForCollaborator,
  ThreadAccessService,
} from "../collaboration/ThreadAccessService.ts";
import { makeCollaboratorShellView, makeOwnerShellView } from "../collaboration/ShellView.ts";
import { traceLocalHandlerWork } from "../cloud/traceRelayRequest.ts";
import { matchesIfNoneMatch } from "../httpConditional.ts";
import * as OrchestrationEventStore from "../persistence/OrchestrationEventStore.ts";
import * as ProjectEnrichmentService from "../project/ProjectEnrichmentService.ts";
import {
  buildBoundedThreadProjection,
  decodeThreadHistoryCursor,
  InvalidThreadHistoryCursorError,
  THREAD_HISTORY_SNAPSHOT_ROW_LIMIT,
  THREAD_HISTORY_PAGE_POLICY,
  OLDER_THREAD_USER_TURN_LIMIT,
  type DeferredWorkMode,
} from "./threadHistoryPaging.ts";
import * as ThreadManagementService from "./ThreadManagementService.ts";
import * as ProjectStore from "./ProjectStore.ts";
import {
  loadShellUnlessResumable,
  loadSubscriberShellSnapshot,
  planShellResume,
  projectIdentitiesDigest,
} from "./ShellStream.ts";
import { encodeThreadSnapshotBody } from "./threadSnapshotBody.ts";
import { boundedSnapshotResponseFields } from "./ThreadStream.ts";
import { compactHistoryPageForWire, projectThreadProjectionForWire } from "./WireProjection.ts";

const isInvalidThreadHistoryCursorError = Schema.is(InvalidThreadHistoryCursorError);

const isThreadTranscriptTooLargeError = Schema.is(
  ThreadManagementService.ThreadTranscriptTooLargeError,
);

const encodeBoundedThreadSnapshotJson = Schema.encodeEffect(
  Schema.fromJsonString(Schema.toCodecJson(OrchestrationV2ThreadBoundedSnapshot)),
);

function isThreadNotFound(error: unknown): boolean {
  return (
    Predicate.hasProperty(error, "cause") &&
    Predicate.hasProperty(error.cause, "_tag") &&
    error.cause._tag === "ProjectionStoreThreadNotFoundError"
  );
}

export const layer = HttpApiBuilder.group(
  EnvironmentHttpApi,
  "orchestration",
  Effect.fnUntraced(function* (handlers) {
    const sql = yield* SqlClient.SqlClient;
    const environment = yield* ServerEnvironment.ServerEnvironmentIdentity;
    const threadManagement = yield* ThreadManagementService.ThreadManagementService;
    const applicationEvents = yield* OrchestrationEventStore.OrchestrationEventStore;
    const projectStore = yield* ProjectStore.ProjectStoreV2;
    const projectEnrichment = yield* ProjectEnrichmentService.ProjectEnrichmentService;
    const digest = yield* Digest.Digest;

    const enrichProjectShells = Effect.fn("http.orchestration.enrichProjectShells")(
      (projects: ReadonlyArray<OrchestrationProjectShell>) =>
        Effect.forEach(
          projects,
          (project) =>
            // Use available enrichment only; git probes can take a minute and exceed shell-snapshot budgets.
            projectEnrichment.getAvailable(project.workspaceRoot).pipe(
              Effect.map((enrichment) => ({
                ...project,
                repositoryIdentity: enrichment.repositoryIdentity,
              })),
            ),
          { concurrency: 16 },
        ),
    );

    const loadShellSnapshot = Effect.fn("http.orchestration.loadShellSnapshot")(
      function* (options: {
        readonly omitIdleSubagents: boolean;
        readonly omitOlderSettled: boolean;
        readonly omitOlderDelegatedTasks: boolean;
        readonly compactShell: boolean;
        readonly compactIds: boolean;
      }) {
        const { snapshot } = yield* loadSubscriberShellSnapshot({
          sql,
          listShellIndex: threadManagement.listActiveShellIndex(),
          readThreads: (threadIds) =>
            threadManagement.readShellSnapshot({
              location: "active",
              ...(threadIds === undefined ? {} : { threadIds }),
            }),
          listProjects: projectStore.listShells(),
          latestSequence: applicationEvents.latestApplicationSequence,
          options,
        });
        const projects = yield* enrichProjectShells(snapshot.projects);
        return {
          ...snapshot,
          eventLogId: applicationEvents.eventLogId,
          projects,
          projectIdentities: projectIdentitiesDigest(projects),
          ...(options.compactShell ? { compactShell: true as const } : {}),
          ...(options.compactIds ? { idTable: true as const } : {}),
        };
      },
    );

    const parseCursor = (value: string | undefined) => {
      const parsed = value === undefined ? Number.NaN : Number(value);
      return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
    };

    // A client that holds rows names their cursor; a small answer tells it to keep them.
    const answerShellSnapshot = Effect.fn("http.orchestration.answerShellSnapshot")(
      (query: {
        readonly omitIdleSubagents?: string;
        readonly omitOlderSettled?: string;
        readonly omitOlderDelegatedTasks?: string;
        readonly resumeFrom?: string;
        readonly eventLogId?: string;
        readonly compactShell?: string;
        readonly compactIds?: string;
      }) =>
        loadShellUnlessResumable({
          events: applicationEvents,
          resumeFrom: parseCursor(query.resumeFrom),
          eventLogId: query.eventLogId,
          listActiveSubagentThreadIds: threadManagement.listActiveSubagentThreadIds(),
          loadSnapshot: loadShellSnapshot({
            omitIdleSubagents: query.omitIdleSubagents === "1",
            omitOlderSettled: query.omitOlderSettled === "1",
            omitOlderDelegatedTasks: query.omitOlderDelegatedTasks === "1",
            compactShell: query.compactShell === "1",
            compactIds: query.compactIds === "1",
          }).pipe(
            Effect.flatMap((snapshot) =>
              withCollaborationServices(
                makeOwnerShellView.pipe(
                  Effect.flatMap((view) => view.decorateSnapshot(snapshot)),
                  Effect.map((decorated) => ({ ...snapshot, ...decorated })),
                ),
                () => snapshot,
              ),
            ),
          ),
        }),
    );

    /**
     * A collaborator's shell: only what is shared with them. Resuming also needs their visible
     * set and directory unchanged since the client's cursor, as the socket checks.
     */
    const answerCollaboratorShellSnapshot = Effect.fn(
      "http.orchestration.answerCollaboratorShellSnapshot",
    )(function* (
      collaboratorId: CollaboratorId,
      query: {
        readonly resumeFrom?: string;
        readonly eventLogId?: string;
        readonly directoryVersion?: string;
        readonly compactShell?: string;
        readonly compactIds?: string;
      },
    ) {
      const view = yield* makeCollaboratorShellView(collaboratorId, {
        latestSequence: applicationEvents.latestApplicationSequence,
        readShells: (threadIds) =>
          threadManagement
            .getShellSnapshot({ threadIds })
            .pipe(Effect.map((snapshot) => snapshot.threads)),
        listProjects: (projectIds) => projectStore.listShells({ projectIds }),
      });
      const resumeFrom = parseCursor(query.resumeFrom);
      if (
        resumeFrom !== undefined &&
        (yield* planShellResume(
          applicationEvents,
          resumeFrom,
          yield* applicationEvents.latestApplicationSequence,
          threadManagement.listActiveSubagentThreadIds(),
          query.eventLogId,
        )).kind !== "snapshot" &&
        (yield* view.canResume(resumeFrom, parseCursor(query.directoryVersion)))
      ) {
        return { resumable: true as const };
      }
      if (view.loadSnapshot._tag === "None") return yield* Effect.die("A collaborator view loads.");
      const { snapshot } = yield* view.loadSnapshot.value;
      const projects = yield* enrichProjectShells(snapshot.projects);
      return {
        ...snapshot,
        eventLogId: applicationEvents.eventLogId,
        projects,
        projectIdentities: projectIdentitiesDigest(projects),
        ...(query.compactShell === "1" ? { compactShell: true as const } : {}),
        ...(query.compactIds === "1" ? { idTable: true as const } : {}),
      };
    });

    /** A thread a collaborator cannot read answers exactly as a missing one. */
    const requireThreadReadable = Effect.fnUntraced(function* (threadId: ThreadId) {
      const principal = yield* EnvironmentAuthenticatedPrincipal;
      if (principal.collaboratorId === undefined) return;
      const readable = yield* withCollaborationServices(
        threadAccessHolds(principal.collaboratorId, threadId, "read").pipe(
          Effect.orElseSucceed(() => false),
        ),
        () => false,
      );
      if (!readable) return yield* failEnvironmentNotFound("thread_not_found");
    });

    /** A collaborator's snapshot leaves out the owner's thread group. */
    const forViewer = <Snapshot extends { readonly projection: OrchestrationV2ThreadProjection }>(
      snapshot: Snapshot,
    ) =>
      EnvironmentAuthenticatedPrincipal.pipe(
        Effect.map((principal): Snapshot =>
          principal.collaboratorId === undefined
            ? snapshot
            : { ...snapshot, projection: projectionForCollaborator(snapshot.projection) },
        ),
      );

    /** Timeline rows leave out what names the owner's other threads, as a snapshot's do. */
    const itemsForViewer = <
      Page extends { readonly items: ReadonlyArray<OrchestrationV2ProjectedTurnItem> },
    >(
      page: Page,
    ) =>
      EnvironmentAuthenticatedPrincipal.pipe(
        Effect.map((principal): Page =>
          principal.collaboratorId === undefined
            ? page
            : { ...page, items: turnItemRowsForCollaborator(page.items) },
        ),
      );

    const loadThreadSnapshot = Effect.fn("http.orchestration.loadThreadSnapshot")(function* (
      threadId: ThreadId,
    ) {
      const snapshot = yield* threadManagement.getThreadSnapshot(threadId).pipe(
        Effect.map((loaded) => ({
          ...loaded,
          projection: projectThreadProjectionForWire(loaded.projection),
        })),
        Effect.flatMap(forViewer),
        Effect.catch(
          Effect.fnUntraced(function* (error) {
            if (isThreadNotFound(error)) {
              return yield* failEnvironmentNotFound("thread_not_found");
            }
            return yield* failEnvironmentInternal("orchestration_thread_snapshot_failed", error);
          }),
        ),
      );
      return yield* encodeThreadSnapshotBody({
        snapshotSequence: snapshot.snapshotSequence,
        projection: snapshot.projection,
      }).pipe(
        // The same defect, and the same empty 500, as a failed response encoding.
        Effect.catch((cause) =>
          Effect.die(new HttpApiError.HttpApiSchemaError({ kind: "Body", cause })),
        ),
      );
    });

    type SnapshotBatch = { body?: Effect.Success<ReturnType<typeof loadThreadSnapshot>> };
    const snapshotReads = yield* RcMap.make({
      lookup: (_threadId: ThreadId) =>
        Effect.sync(() => ({ lock: Semaphore.makeUnsafe(1), next: {} as SnapshotBatch })),
    });
    const sharedThreadSnapshotBody = Effect.fn("http.orchestration.sharedThreadSnapshotBody")(
      function* (threadId: ThreadId) {
        const reads = yield* RcMap.get(snapshotReads, threadId);
        const batch = reads.next;
        return yield* reads.lock.withPermit(
          Effect.gen(function* () {
            if (batch.body !== undefined) return batch.body;
            // Requests waiting together can share the encoded rows. A later request must see
            // writes made since this read began, so it joins the next batch.
            yield* Effect.yieldNow;
            if (reads.next === batch) reads.next = {};
            batch.body = yield* loadThreadSnapshot(threadId);
            return batch.body;
          }),
        );
      },
      Effect.scoped,
    );

    const loadThreadSnapshotWindow = Effect.fn("http.orchestration.loadThreadSnapshotWindow")(
      function* (
        threadId: Parameters<typeof threadManagement.getThreadSnapshot>[0],
        anchorItemId?: Parameters<
          typeof threadManagement.getThreadSnapshotWindow
        >[1]["anchorItemId"],
        anchorThreadId?: Parameters<
          typeof threadManagement.getThreadSnapshotWindow
        >[1]["anchorThreadId"],
        deferWork: boolean | DeferredWorkMode = false,
        pruneOffWindowMessages = false,
        detachPrompt = false,
      ) {
        return yield* threadManagement
          .getThreadSnapshotWindow(threadId, {
            rowLimit: THREAD_HISTORY_SNAPSHOT_ROW_LIMIT,
            deferWork,
            pruneOffWindowMessages,
            detachPrompt,
            userTurnLimit:
              anchorItemId === undefined
                ? THREAD_HISTORY_PAGE_POLICY.maxUserTurns
                : OLDER_THREAD_USER_TURN_LIMIT,
            ...(anchorItemId === undefined ? {} : { anchorItemId }),
            ...(anchorThreadId === undefined ? {} : { anchorThreadId }),
          })
          .pipe(
            Effect.map((snapshot) => ({
              ...snapshot,
              projection: projectThreadProjectionForWire(snapshot.projection),
            })),
            Effect.flatMap(forViewer),
            Effect.catch(
              Effect.fnUntraced(function* (error) {
                if (isThreadNotFound(error)) {
                  return yield* failEnvironmentNotFound("thread_not_found");
                }
                return yield* failEnvironmentInternal("orchestration_thread_history_failed", error);
              }),
            ),
          );
      },
    );

    return handlers
      .handle(
        "shellSnapshot",
        Effect.fn("environment.orchestration.shellSnapshot")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.identifier);
          const principal = yield* requireEnvironmentScope(AuthOrchestrationReadScope);
          const collaboratorId = principal.collaboratorId;
          if (collaboratorId === undefined) {
            return yield* answerShellSnapshot(args.query).pipe(
              traceLocalHandlerWork,
              Effect.catch((cause) =>
                failEnvironmentInternal("orchestration_snapshot_failed", cause),
              ),
            );
          }
          const services = yield* collaborationServices;
          if (Option.isNone(services)) {
            return yield* failEnvironmentInternal("orchestration_snapshot_failed");
          }
          return yield* answerCollaboratorShellSnapshot(collaboratorId, args.query).pipe(
            Effect.provideService(ThreadAccessService, services.value[0]),
            Effect.provideService(CollaboratorService, services.value[1]),
            traceLocalHandlerWork,
            Effect.catch((cause) =>
              failEnvironmentInternal("orchestration_snapshot_failed", cause),
            ),
          );
        }),
      )
      .handle(
        "threadSnapshot",
        Effect.fn("environment.orchestration.threadSnapshot")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.identifier);
          const principal = yield* requireEnvironmentScope(AuthOrchestrationReadScope);
          yield* requireThreadReadable(args.params.threadId);
          // Batches key on the thread alone, so only the owner's requests may share a body: a
          // collaborator's leaves rows out.
          const body = yield* (
            principal.collaboratorId === undefined
              ? sharedThreadSnapshotBody(args.params.threadId)
              : loadThreadSnapshot(args.params.threadId)
          ).pipe(traceLocalHandlerWork);
          const collaboratorId = principal.collaboratorId;
          if (collaboratorId === undefined) {
            return HttpServerResponse.stream(body, { contentType: "application/json" });
          }
          const services = yield* collaborationServices;
          if (Option.isNone(services)) {
            return yield* failEnvironmentNotFound("thread_not_found");
          }
          const [threadAccess, collaborators] = services.value;
          const holds = threadAccess
            .allows(
              { kind: "collaborator", collaboratorId, via: "client" },
              args.params.threadId,
              "read",
            )
            .pipe(Effect.orElseSucceed(() => false));
          const sessions = yield* Effect.serviceOption(SessionStore.SessionStore);
          const sessionActive = Option.match(sessions, {
            onNone: () => Effect.succeed(true),
            onSome: (store) =>
              store.isActive(principal.sessionId).pipe(Effect.orElseSucceed(() => false)),
          });
          // Re-check both thread access and session validity after loading/encoding so a
          // revocation during preparation fails before HTTP 200 and emits zero snapshot bytes.
          const [readable, active] = yield* Effect.all([holds, sessionActive]);
          if (!readable || !active) {
            return yield* failEnvironmentNotFound("thread_not_found");
          }
          const request = yield* Effect.serviceOption(HttpServerRequest.HttpServerRequest);
          const nodeResponse = Option.match(request, {
            onNone: () => undefined,
            onSome: (req) => {
              try {
                const res = NodeHttpServerRequest.toServerResponse(req);
                return typeof res?.destroy === "function" ? res : undefined;
              } catch {
                return undefined;
              }
            },
          });
          const destroyNodeResponse = () => {
            if (
              nodeResponse !== undefined &&
              !nodeResponse.writableEnded &&
              !nodeResponse.destroyed
            ) {
              nodeResponse.destroy(
                nodeResponse.req?.httpVersionMajor === 2
                  ? new Error("The response was aborted")
                  : undefined,
              );
            }
          };
          const gatedBody = Stream.unwrap(
            Effect.gen(function* () {
              // Subscribe both watchers before re-checking so a revocation before chunk 0 cannot slip past.
              const changes = yield* collaborators.subscribeChanges;
              let seenChanges = 0;
              let pendingChecks = 0;
              let checkIdle = Deferred.makeUnsafe<void>();
              Deferred.doneUnsafe(checkIdle, Effect.void);
              const accessLost = changes.pipe(
                Stream.filter((change) => {
                  if (!affectsCollaborator(collaboratorId)(change)) return false;
                  seenChanges += 1;
                  if (pendingChecks === 0) {
                    checkIdle = Deferred.makeUnsafe<void>();
                  }
                  pendingChecks += 1;
                  return true;
                }),
                Stream.mapEffect(() =>
                  holds.pipe(
                    Effect.tap((ok) =>
                      Effect.sync(() => {
                        if (!ok) return;
                        pendingChecks -= 1;
                        if (pendingChecks === 0) {
                          Deferred.doneUnsafe(checkIdle, Effect.void);
                        }
                      }),
                    ),
                    Effect.onInterrupt(() =>
                      Effect.sync(() => {
                        pendingChecks = Math.max(0, pendingChecks - 1);
                        if (pendingChecks === 0) {
                          Deferred.doneUnsafe(checkIdle, Effect.void);
                        }
                      }),
                    ),
                  ),
                ),
                Stream.filter((ok) => !ok),
                Stream.runHead,
                Effect.asVoid,
              );
              const sessionLost = Option.match(sessions, {
                onNone: () => Effect.never,
                onSome: (store) => store.awaitInvalidation(principal.sessionId).pipe(Effect.ignore),
              });
              const accessFiber = yield* Effect.forkScoped(accessLost, {
                startImmediately: true,
              });
              const sessionFiber = yield* Effect.forkScoped(sessionLost, {
                startImmediately: true,
              });
              const revoked = Effect.raceFirst(
                Fiber.await(accessFiber),
                Fiber.await(sessionFiber),
              ).pipe(Effect.asVoid);

              // Abort a backpressured Node ServerResponse immediately on revocation so NodeHttpServer
              // unblocks drainLatch.await and drops buffered unsent bytes instead of waiting for drain.
              yield* Effect.forkScoped(
                revoked.pipe(Effect.andThen(Effect.sync(destroyNodeResponse))),
                { startImmediately: true },
              );

              const awaitSafeToEmit = Effect.gen(function* () {
                while (true) {
                  const changesBefore = seenChanges;
                  if (
                    accessFiber.pollUnsafe() !== undefined ||
                    sessionFiber.pollUnsafe() !== undefined
                  ) {
                    destroyNodeResponse();
                    return false;
                  }
                  // Let accessFiber drain any event already queued in `changes` before reading pendingChecks.
                  yield* Effect.yieldNow;
                  if (
                    accessFiber.pollUnsafe() !== undefined ||
                    sessionFiber.pollUnsafe() !== undefined
                  ) {
                    destroyNodeResponse();
                    return false;
                  }
                  if (pendingChecks > 0) {
                    yield* Effect.raceFirst(Deferred.await(checkIdle), revoked);
                    continue;
                  }
                  // Check access then session sequentially with no intervening yield afterward so
                  // a SQLite session revocation cannot commit between sessionActive and returning true.
                  const checkAccessAndSession: Effect.Effect<boolean> = holds.pipe(
                    Effect.flatMap((ok) => (ok ? sessionActive : Effect.succeed(false))),
                  );
                  const stillAuthorized = yield* Effect.raceFirst(
                    checkAccessAndSession,
                    revoked.pipe(Effect.as(false)),
                  );
                  if (
                    !stillAuthorized ||
                    accessFiber.pollUnsafe() !== undefined ||
                    sessionFiber.pollUnsafe() !== undefined
                  ) {
                    destroyNodeResponse();
                    return false;
                  }
                  if (seenChanges !== changesBefore || pendingChecks > 0) {
                    continue;
                  }
                  return true;
                }
              });

              if (!(yield* awaitSafeToEmit)) {
                return Stream.empty;
              }
              // Keep takeWhileEffect downstream of interruptWhen so Channel.merge cannot buffer
              // a pre-approved chunk ahead of a backpressured HTTP writer.
              return body.pipe(
                Stream.interruptWhen(revoked),
                Stream.takeWhileEffect(() => awaitSafeToEmit),
              );
            }),
          );
          // Disable compression (no-transform) so zlib/zstd/brotli cannot buffer multiple chunks
          // ahead of the socket writer and flush them after access revocation.
          return HttpServerResponse.stream(gatedBody, {
            contentType: "application/json",
            headers: { "cache-control": "private, no-store, no-transform" },
          });
        }),
      )
      .handle(
        "threadTranscript",
        Effect.fn("environment.orchestration.threadTranscript")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.identifier);
          yield* requireEnvironmentScope(AuthOrchestrationReadScope);
          yield* requireThreadReadable(args.params.threadId);
          return yield* threadManagement.getThreadTranscript(args.params.threadId).pipe(
            Effect.provideService(ServerEnvironment.ServerEnvironmentIdentity, environment),
            Effect.flatMap(itemsForViewer),
            traceLocalHandlerWork,
            Effect.catch(
              Effect.fnUntraced(function* (error) {
                if (isThreadTranscriptTooLargeError(error)) {
                  return yield* failEnvironmentInvalidRequest("thread_transcript_too_large");
                }
                if (isThreadNotFound(error)) {
                  return yield* failEnvironmentNotFound("thread_not_found");
                }
                return yield* failEnvironmentInternal(
                  "orchestration_thread_snapshot_failed",
                  error,
                );
              }),
            ),
          );
        }),
      )
      .handle(
        "threadBoundedSnapshot",
        Effect.fn("environment.orchestration.threadBoundedSnapshot")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.identifier);
          yield* requireEnvironmentScope(AuthOrchestrationReadScope);
          yield* requireThreadReadable(args.params.threadId);
          const deferWork = args.query.deferWork === "1";
          const compactTurnItems = args.query.compactTurnItems === "1";
          const dedupeBodies = args.query.dedupeBodies === "1";
          const compactIds = args.query.compactIds === "1";
          const compactItemBodies = args.query.compactItemBodies === "1";
          const pruneOffWindowMessages = args.query.pruneOffWindowMessages === "1";
          const snapshot = yield* loadThreadSnapshotWindow(
            args.params.threadId,
            undefined,
            undefined,
            deferWork ? (args.query.deferTurns === "1" ? "turn" : true) : false,
            pruneOffWindowMessages,
            args.query.historyGap === "1",
          ).pipe(traceLocalHandlerWork);
          const bounded = buildBoundedThreadProjection({
            projection: snapshot.projection,
            snapshotSequence: snapshot.snapshotSequence,
            pruneOffWindowMessages,
            detachedPrompt: snapshot.detachedPrompt,
          });
          const payload = {
            snapshotSequence: snapshot.snapshotSequence,
            ...boundedSnapshotResponseFields({
              bounded,
              compactTurnItems,
              dedupeBodies,
              compactIds,
              compactItemBodies,
            }),
          };
          const json = yield* encodeBoundedThreadSnapshotJson(payload).pipe(
            Effect.catch((cause) =>
              Effect.die(new HttpApiError.HttpApiSchemaError({ kind: "Body", cause })),
            ),
          );
          const hash = yield* digest.digestHex(Digest.sha256, new TextEncoder().encode(json));
          const etag = `W/"tbs-${hash.slice(0, 32)}"`;
          if (matchesIfNoneMatch(args.request.headers["if-none-match"], etag)) {
            return HttpServerResponse.empty({
              status: 304,
              headers: {
                etag,
                "cache-control": "private, no-cache",
                vary: "Accept-Encoding",
              },
            });
          }
          // Left out of the ETag, so a restarted server still answers 304 for an unchanged thread.
          const body = `{"eventLogId":"${applicationEvents.eventLogId}",${json.slice(1)}`;
          return HttpServerResponse.text(body, {
            contentType: "application/json",
            headers: {
              etag,
              "cache-control": "private, no-cache",
            },
          });
        }),
      )
      .handle(
        "threadHistoryPage",
        Effect.fn("environment.orchestration.threadHistoryPage")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.identifier);
          yield* requireEnvironmentScope(AuthOrchestrationReadScope);
          yield* requireThreadReadable(args.params.threadId);
          const decoded = Result.try(() => decodeThreadHistoryCursor(args.query.cursor));
          if (Result.isFailure(decoded)) {
            const cause = decoded.failure;
            if (isInvalidThreadHistoryCursorError(cause))
              return yield* failEnvironmentInvalidRequest("invalid_history_cursor");
            return yield* failEnvironmentInternal("orchestration_thread_history_failed", cause);
          }
          const conversationOnly = args.query.view === "conversation";
          const deferTurns =
            !conversationOnly && args.query.deferWork === "1" && args.query.deferTurns === "1";
          return yield* threadManagement
            .getThreadHistoryPage(
              args.params.threadId,
              args.query.cursor,
              args.query.throughEntryId,
              conversationOnly,
              args.query.view === "work"
                ? "work"
                : args.query.detach === "1"
                  ? deferTurns
                    ? "detached-turns"
                    : "detached"
                  : deferTurns
                    ? "deferred-turns"
                    : args.query.deferWork === "1"
                      ? "deferred"
                      : undefined,
              args.query.throughStart === "1",
            )
            .pipe(
              Effect.flatMap(itemsForViewer),
              Effect.map((page) => {
                const compacted =
                  args.query.compactItemBodies === "1" ? compactHistoryPageForWire(page) : page;
                const deduped =
                  args.query.dedupeBodies === "1" ? dedupeHistoryPageBodies(compacted) : compacted;
                return args.query.compactIds === "1"
                  ? { ...deduped, idTable: true as const }
                  : deduped;
              }),
              traceLocalHandlerWork,
              Effect.catch(
                Effect.fnUntraced(function* (cause) {
                  if (isThreadNotFound(cause))
                    return yield* failEnvironmentNotFound("thread_not_found");
                  return yield* failEnvironmentInternal(
                    "orchestration_thread_history_failed",
                    cause,
                  );
                }),
              ),
            );
        }),
      );
  }),
);
