import { clientCapabilities } from "@t3tools/client-runtime/connection";
import { decodeConnectionCatalogDocumentRecoverable } from "@t3tools/client-runtime/platform";
import * as NodeNet from "node:net";

import {
  bootstrapRemoteBearerSession,
  exchangeRemoteDpopAccessToken,
} from "@t3tools/client-runtime/authorization";
import { fetchRemoteEnvironmentDescriptor } from "@t3tools/client-runtime/environment";
import {
  classifyPairingCodePolicy,
  type DesktopPinnedTlsBootstrapPairingInput,
  type DesktopPinnedTlsBootstrapPairingResult,
  type DesktopPinnedTlsDisconnectInput,
  type DesktopPinnedTlsEnsureForwardInput,
  type DesktopPinnedTlsEnsureForwardResult,
  type DesktopPinnedTlsErrorReason,
  DesktopPinnedTlsErrorReasonSchema,
  type DesktopPinnedTlsPosture,
  type DesktopPinnedTlsRedeemPairingInput,
  type DesktopPinnedTlsRedeemPairingResult,
  type DesktopPinnedTlsSyncReportedPinsInput,
  type EnvironmentId,
  normalizePairingCode,
  type ServerTlsPinInfo,
  type TlsIdentityAlgorithm,
} from "@t3tools/contracts";
import {
  canonicalizeTlsAlgorithms,
  highestMutualTlsAlgorithm,
  isAlgorithmDowngrade,
  sessionIdFromToken,
  type StoredTlsPin,
} from "@t3tools/shared/keyPin";
import {
  bootstrapKeyPin,
  createPinnedTlsContext,
  detectNodeTlsCapabilities,
  fetchAndVerifyLearnedPin,
  type PinnedTlsContext,
  PinnedTlsError,
} from "@t3tools/shared/pinnedTlsClient";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as HttpClient from "effect/http/HttpClient";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";

import * as DesktopConnectionCatalogStore from "../app/DesktopConnectionCatalogStore.ts";
import { makeLocalSocketOwnerCheck } from "../net/LocalSocketOwner.ts";
import * as DesktopPinnedTlsStore from "./DesktopPinnedTlsStore.ts";

// The pairing is redeemed for the web UI this app runs, which shows collaborators only their shares.
const DESKTOP_CLIENT_CAPABILITIES = clientCapabilities(true);

export class DesktopPinnedTlsError extends Schema.TaggedError<DesktopPinnedTlsError>()(
  "DesktopPinnedTlsError",
  {
    reason: DesktopPinnedTlsErrorReasonSchema,
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

const SYNC_PROBE_TIMEOUT_MS = 3_000;

function mapPinnedTlsErrorReason(
  cause: PinnedTlsError | DesktopPinnedTlsStore.DesktopPinnedTlsStoreError,
): DesktopPinnedTlsErrorReason {
  if (cause._tag === "DesktopPinnedTlsStoreError") {
    return cause.reason === "load_failed" ? "store_corrupt" : "storage_unavailable";
  }
  switch (cause.reason) {
    case "connect_failed":
      return "connect_failed";
    case "rate_limited":
      return "rate_limited";
    case "old_server":
      return "old_server";
    case "not_direct_tls":
      return "not_direct_tls";
    case "credential_rejected":
      return "credential_rejected";
    case "mac_mismatch":
      return "mac_mismatch";
    case "algorithm_downgrade":
      return "algorithm_downgrade";
    case "certificate_rejected":
    case "pin_mismatch":
    case "unsupported_certificate_algorithm":
      return "certificate_rejected";
    case "pq_kem_required":
    case "psk_dhe_ke_required":
      return "pq_kem_required";
    case "code_deadline_expired":
      return "code_deadline_expired";
    case "wrong_environment":
      return "environment_mismatch";
    default:
      return "bootstrap_failed";
  }
}

function mapStoreError(
  cause: DesktopPinnedTlsStore.DesktopPinnedTlsStoreError,
): DesktopPinnedTlsError {
  return new DesktopPinnedTlsError({
    reason: cause.reason === "load_failed" ? "store_corrupt" : "storage_unavailable",
    message: cause.message,
    cause,
  });
}

export interface DesktopPinnedTlsForwardOptions {
  /** Override advertised algorithms in tests (e.g. simulate Electron/BoringSSL P-256-only vs ML-DSA). */
  readonly supportedAlgorithms?: ReadonlyArray<TlsIdentityAlgorithm>;
  readonly ecdhCurveOverride?: string;
  readonly timeoutMs?: number;
  readonly onHandshake?: (info: {
    readonly environmentId: EnvironmentId;
    readonly resumed: boolean;
    readonly kemGroup: string;
    readonly pqKem: boolean;
  }) => void;
}

export interface DesktopPinnedTlsEnsureTrustedForwardInput {
  readonly environmentId: EnvironmentId;
  readonly remoteHttpBaseUrl: string;
  readonly reportedPins: ReadonlyArray<ServerTlsPinInfo>;
}

export class DesktopPinnedTlsForward extends Context.Service<
  DesktopPinnedTlsForward,
  {
    readonly bootstrapPairing: (
      input: DesktopPinnedTlsBootstrapPairingInput,
    ) => Effect.Effect<DesktopPinnedTlsBootstrapPairingResult, DesktopPinnedTlsError>;
    readonly redeemPairing: (
      input: DesktopPinnedTlsRedeemPairingInput,
    ) => Effect.Effect<DesktopPinnedTlsRedeemPairingResult, DesktopPinnedTlsError>;
    readonly finishForwardClaim: (claim: string, retain: boolean) => Effect.Effect<boolean>;
    readonly finalizeForwardClaim: <E, R>(
      claim: string,
      writeCatalog: Effect.Effect<boolean | "stored" | "conflict" | "unavailable", E, R>,
    ) => Effect.Effect<
      { readonly saved: boolean; readonly retryable: boolean; readonly conflict?: boolean },
      E,
      R
    >;
    readonly ensureForward: (
      input: DesktopPinnedTlsEnsureForwardInput,
    ) => Effect.Effect<DesktopPinnedTlsEnsureForwardResult, DesktopPinnedTlsError>;
    readonly ensureTrustedForward: (
      input: DesktopPinnedTlsEnsureTrustedForwardInput,
    ) => Effect.Effect<DesktopPinnedTlsEnsureForwardResult, DesktopPinnedTlsError>;
    readonly disconnect: (input: DesktopPinnedTlsDisconnectInput) => Effect.Effect<void>;
    readonly forgetEnvironment: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<void, DesktopPinnedTlsError>;
    readonly syncReportedPins: (
      input: DesktopPinnedTlsSyncReportedPinsInput,
    ) => Effect.Effect<DesktopPinnedTlsPosture | null>;
    readonly getPosture: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<DesktopPinnedTlsPosture | null, DesktopPinnedTlsError>;
    readonly closeAll: Effect.Effect<void, DesktopPinnedTlsError>;
  }
>()("@t3tools/desktop/tls/DesktopPinnedTlsForward") {}

interface ParsedRemoteHttpOrigin {
  readonly origin: string;
  readonly host: string;
  readonly port: number;
}

function parseRemoteHttpOrigin(rawUrl: string): ParsedRemoteHttpOrigin | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:") return null;
    const host = parsed.hostname.replace(/^\[|\]$/g, "");
    if (!host) return null;
    const port = parsed.port ? Number(parsed.port) : 80;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { origin: parsed.origin, host, port };
  } catch {
    return null;
  }
}

function isLoopbackRemoteAddress(address: string | undefined): boolean {
  if (address === undefined) return false;
  const plain = address.replace(/^::ffff:/i, "");
  return plain === "127.0.0.1" || plain === "::1";
}

function postureOf(pin: StoredTlsPin): DesktopPinnedTlsPosture {
  return {
    mode: "pinned",
    alg: pin.alg,
    pqKem: pin.pqKem,
    pin: pin.pin,
  };
}

interface ManagedLoopbackServer {
  readonly server: NodeNet.Server;
  readonly localPort: number;
  readonly localHttpBaseUrl: string;
  readonly localWsBaseUrl: string;
  readonly activeSockets: Set<NodeNet.Socket>;
  readonly destroyConnections: () => void;
  readonly close: () => Promise<void>;
}

interface PendingPairingClaimState {
  promoted: boolean;
  committing: boolean;
  pqRequiredDuringCommit: boolean;
}

interface PendingPairingClaim {
  readonly claim: string;
  readonly environmentId: EnvironmentId;
  readonly remote: ParsedRemoteHttpOrigin;
  readonly pin: StoredTlsPin;
  readonly contextRef: { current: PinnedTlsContext };
  readonly consumeHandshakeError: () => PinnedTlsError | undefined;
  readonly state: PendingPairingClaimState;
  readonly forward: ManagedLoopbackServer;
  readonly keepClaimForCatalogSave: boolean;
  redeeming: boolean;
  redeemed: boolean;
  pqPersistPending: boolean;
  baselineRestoredPin: string | undefined;
  committedEntry?: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry;
  committedEpoch?: number;
}

function forwardMapKey(environmentId: EnvironmentId, remoteOrigin: string): string {
  return `${environmentId}\0${remoteOrigin}`;
}

const isPinnedTlsError = Schema.is(PinnedTlsError);
const isStoreError = Schema.is(DesktopPinnedTlsStore.DesktopPinnedTlsStoreError);
const isDesktopPinnedTlsError = Schema.is(DesktopPinnedTlsError);

const DURABLE_RETRY_INITIAL_DELAY_MS = 25;
const DURABLE_RETRY_MAX_DELAY_MS = 5_000;

function isCertificateRejectedError(error: unknown): boolean {
  return isPinnedTlsError(error) && error.reason === "certificate_rejected";
}

export const make = Effect.fn("DesktopPinnedTlsForward.make")(function* (
  options: DesktopPinnedTlsForwardOptions = {},
) {
  const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
  const catalogStore = Option.getOrUndefined(
    yield* Effect.serviceOption(DesktopConnectionCatalogStore.DesktopConnectionCatalogStore),
  );
  const random = yield* SecureRandom.SecureRandom;
  const httpClient = yield* HttpClient.HttpClient;
  const isOwnLocalSocket = yield* makeLocalSocketOwnerCheck;
  const runtimeServices = yield* Effect.context<never>();

  const envContexts = new Map<EnvironmentId, PinnedTlsContext>();
  const envEpoch = new Map<EnvironmentId, number>();
  // Highest epoch retained for an environment; any claim from an earlier epoch is permanently stale.
  const lastRetainedEpoch = new Map<EnvironmentId, number>();
  // Active classical durable writes per environment so concurrent PQ observations mark them ratcheted.
  const activeClassicalWrites = new Map<EnvironmentId, { ratcheted: boolean }>();
  // Environments that have observed hybrid PQ KEM in this session (cleared only on forget/delete).
  const observedPqEnvironments = new Set<EnvironmentId>();
  // Authenticated origins where hybrid PQ KEM was observed for an environment in this session.
  const observedPqOriginsByEnv = new Map<EnvironmentId, Set<string>>();
  // Last retained pin entry while one or more unretained redeemed claims are pending for an env.
  const retainedEntryBaseline = new Map<
    EnvironmentId,
    Option.Option<DesktopPinnedTlsStore.StoredDesktopTlsPinEntry>
  >();
  // Epoch installed by an unretained claim rollback, so a still-pending earlier claim can restore
  // itself on retain if only rolled-back claims intervened.
  const lastRollbackEpoch = new Map<EnvironmentId, number>();
  const forwards = new Map<string, ManagedLoopbackServer>();
  const inFlightForwards = new Map<ManagedLoopbackServer, EnvironmentId>();
  const pendingClaims = new Map<string, PendingPairingClaim>();
  const repinInFlight = new Map<string, Promise<PinnedTlsContext | null>>();
  // Environments whose store.deletePin failed during forgetEnvironment; fail closed until deleted.
  const pendingDeletions = new Set<EnvironmentId>();
  // Monotonic forget sequence + per-env last forget sequence so in-flight bootstrapPairing
  // (with or without expectedEnvironmentId) aborts cleanly if its env was forgotten mid-flight.
  let forgetSeq = 0;
  const envForgetSeq = new Map<EnvironmentId, number>();
  let startupRecoveryComplete = false;
  const opLock = yield* Semaphore.make(1);
  // Inner lock (always acquired after opLock when both are held) serializing provisional
  // inFlightForwards bind+registration against forgetEnvironment/closeAll without blocking
  // concurrent bootstrapPairing behind long-lived opLock writes.
  const inFlightForwardLock = yield* Semaphore.make(1);

  interface DurableStoreTask {
    readonly environmentId: EnvironmentId;
    readonly forgetSeq: number;
    readonly preservesPq: boolean;
    readonly run: () => Effect.Effect<void, DesktopPinnedTlsStore.DesktopPinnedTlsStoreError>;
    attempts: number;
    nextRetryAtMs: number | undefined;
  }
  const durableStoreTasks = new Map<string, DurableStoreTask>();
  let durableRetryFiber: Fiber.Fiber<void, never> | undefined;
  let durableRetryLoopToken: object | undefined;
  let closeGeneration = 0;
  let closingCount = 0;
  const isClosing = () => closingCount > 0;

  const currentEpoch = (environmentId: EnvironmentId): number => envEpoch.get(environmentId) ?? 0;
  const bumpEpoch = (environmentId: EnvironmentId): number => {
    const next = currentEpoch(environmentId) + 1;
    envEpoch.set(environmentId, next);
    return next;
  };

  const runSyncEffect = Effect.runPromiseWith(runtimeServices);
  const runForkEffect = Effect.runForkWith(runtimeServices);

  const cancelDurableTasksForEnv = (environmentId: EnvironmentId) => {
    for (const [taskKey, task] of durableStoreTasks) {
      if (task.environmentId === environmentId) {
        durableStoreTasks.delete(taskKey);
      }
    }
  };

  const clearPqDurableTasksForEnv = (environmentId: EnvironmentId) => {
    const exactPrefix = `pq:${environmentId}:`;
    const envKey = `pq-env:${environmentId}`;
    const initKey = `pq-init:${environmentId}`;
    for (const taskKey of Array.from(durableStoreTasks.keys())) {
      if (taskKey === envKey || taskKey === initKey || taskKey.startsWith(exactPrefix)) {
        durableStoreTasks.delete(taskKey);
      }
    }
  };

  const startDurableRetryLoop = () => {
    if (isClosing() || durableRetryLoopToken !== undefined || durableStoreTasks.size === 0) return;
    const token = {};
    const startCloseGen = closeGeneration;
    durableRetryLoopToken = token;
    durableRetryFiber = runForkEffect(
      Effect.gen(function* () {
        while (durableStoreTasks.size > 0) {
          if (isClosing() || closeGeneration !== startCloseGen) break;
          const now = yield* Clock.currentTimeMillis;
          let earliest = Number.POSITIVE_INFINITY;
          for (const task of durableStoreTasks.values()) {
            if (task.nextRetryAtMs === undefined) {
              task.nextRetryAtMs = now + DURABLE_RETRY_INITIAL_DELAY_MS;
            }
            if (task.nextRetryAtMs < earliest) earliest = task.nextRetryAtMs;
          }
          const delayMs = earliest - now;
          if (delayMs > 0) {
            yield* Effect.sleep(Duration.millis(delayMs));
          }
          if (isClosing() || closeGeneration !== startCloseGen) break;
          const tickNow = yield* Clock.currentTimeMillis;
          for (const [taskKey, task] of Array.from(durableStoreTasks.entries())) {
            if (isClosing() || closeGeneration !== startCloseGen) break;
            if (task.nextRetryAtMs === undefined || task.nextRetryAtMs > tickNow) continue;
            if (durableStoreTasks.get(taskKey) !== task) continue;
            if ((envForgetSeq.get(task.environmentId) ?? 0) !== task.forgetSeq) {
              durableStoreTasks.delete(taskKey);
              continue;
            }
            const res = yield* Effect.result(
              opLock.withPermits(1)(
                Effect.uninterruptible(
                  Effect.gen(function* () {
                    if (
                      isClosing() ||
                      closeGeneration !== startCloseGen ||
                      durableStoreTasks.get(taskKey) !== task ||
                      (envForgetSeq.get(task.environmentId) ?? 0) !== task.forgetSeq
                    ) {
                      return;
                    }
                    yield* task.run();
                  }),
                ),
              ),
            );
            if (Result.isSuccess(res)) {
              if (durableStoreTasks.get(taskKey) === task) {
                durableStoreTasks.delete(taskKey);
              }
              continue;
            }
            task.attempts += 1;
            const backoffMs = Math.min(
              DURABLE_RETRY_INITIAL_DELAY_MS * 2 ** Math.min(task.attempts - 1, 20),
              DURABLE_RETRY_MAX_DELAY_MS,
            );
            task.nextRetryAtMs = (yield* Clock.currentTimeMillis) + backoffMs;
          }
        }
      }).pipe(
        Effect.ensuring(
          Effect.sync(() => {
            if (durableRetryLoopToken === token) {
              durableRetryLoopToken = undefined;
              durableRetryFiber = undefined;
            }
            if (!isClosing() && closeGeneration === startCloseGen && durableStoreTasks.size > 0) {
              startDurableRetryLoop();
            }
          }),
        ),
      ),
    );
  };

  const enqueueDurableStoreTask = (
    taskKey: string,
    environmentId: EnvironmentId,
    run: () => Effect.Effect<void, DesktopPinnedTlsStore.DesktopPinnedTlsStoreError>,
    opts?: { readonly preservesPq?: boolean; readonly startRetryLoop?: boolean },
  ) => {
    const capturedForgetSeq = envForgetSeq.get(environmentId) ?? 0;
    durableStoreTasks.set(taskKey, {
      environmentId,
      forgetSeq: capturedForgetSeq,
      preservesPq:
        opts?.preservesPq === true ||
        taskKey.startsWith("pq:") ||
        taskKey.startsWith("pq-env:") ||
        taskKey.startsWith("pq-init:"),
      run,
      attempts: 1,
      nextRetryAtMs: undefined,
    });
    if (opts?.startRetryLoop !== false && !isClosing()) {
      startDurableRetryLoop();
    }
  };

  const observedPqOriginsSnapshot = (environmentId: EnvironmentId): ReadonlyArray<string> =>
    Array.from(observedPqOriginsByEnv.get(environmentId) ?? []);

  const allObservedPqOriginsIncluded = (
    environmentId: EnvironmentId,
    persistedOrigins: ReadonlyArray<string>,
  ): boolean => {
    const current = observedPqOriginsByEnv.get(environmentId);
    if (current === undefined || current.size === 0) return true;
    for (const origin of current) {
      if (!persistedOrigins.includes(origin)) return false;
    }
    return true;
  };

  const reconcilePqTasksAfterPersist = (
    environmentId: EnvironmentId,
    persistedOrigins: ReadonlyArray<string>,
    completedTaskKey?: string,
  ) => {
    if (allObservedPqOriginsIncluded(environmentId, persistedOrigins)) {
      clearPqDurableTasksForEnv(environmentId);
    } else {
      if (completedTaskKey !== undefined) {
        durableStoreTasks.delete(completedTaskKey);
      }
      enqueuePqEnvTask(environmentId);
    }
  };

  const markPqKemRatchetedWithOrigins = Effect.fn(
    "desktop.pinnedTls.markPqKemRatchetedWithOrigins",
  )(function* (environmentId: EnvironmentId, expectedPin?: string) {
    const origins = observedPqOriginsSnapshot(environmentId);
    const persisted = yield* store.markPqKemRatcheted({
      environmentId,
      ...(expectedPin !== undefined ? { expectedPin } : {}),
      ...(origins.length > 0 ? { origins } : {}),
    });
    return { persisted, origins } as const;
  });

  const enqueuePqPinTask = (environmentId: EnvironmentId, expectedPin: string) => {
    const taskKey = `pq:${environmentId}:${expectedPin}`;
    enqueueDurableStoreTask(taskKey, environmentId, () =>
      markPqKemRatchetedWithOrigins(environmentId, expectedPin).pipe(
        Effect.tap(({ persisted, origins }) =>
          Effect.sync(() => {
            if (persisted) {
              reconcilePqTasksAfterPersist(environmentId, origins, taskKey);
            } else {
              durableStoreTasks.delete(taskKey);
            }
          }),
        ),
        Effect.asVoid,
      ),
    );
  };

  const enqueuePqEnvTask = (
    environmentId: EnvironmentId,
    opts?: { readonly startRetryLoop?: boolean },
  ) => {
    const taskKey = `pq-env:${environmentId}`;
    enqueueDurableStoreTask(
      taskKey,
      environmentId,
      () =>
        markPqKemRatchetedWithOrigins(environmentId).pipe(
          Effect.tap(({ persisted, origins }) =>
            Effect.sync(() => {
              if (persisted) {
                reconcilePqTasksAfterPersist(environmentId, origins, taskKey);
              } else {
                durableStoreTasks.delete(taskKey);
              }
            }),
          ),
          Effect.asVoid,
        ),
      {
        preservesPq: true,
        ...(opts?.startRetryLoop !== undefined ? { startRetryLoop: opts.startRetryLoop } : {}),
      },
    );
  };

  const enqueuePqInitTask = (
    environmentId: EnvironmentId,
    fallbackEntry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry,
    opts?: { readonly startRetryLoop?: boolean },
  ) => {
    const taskKey = `pq-init:${environmentId}`;
    enqueueDurableStoreTask(
      taskKey,
      environmentId,
      () =>
        Effect.gen(function* () {
          const origins = observedPqOriginsSnapshot(environmentId);
          yield* store.ensurePqPin({
            environmentId,
            fallbackEntry,
            ...(origins.length > 0 ? { origins } : {}),
          });
          reconcilePqTasksAfterPersist(environmentId, origins, taskKey);
        }),
      {
        preservesPq: true,
        ...(opts?.startRetryLoop !== undefined ? { startRetryLoop: opts.startRetryLoop } : {}),
      },
    );
  };

  const persistPqRatchetBestEffort = (environmentId: EnvironmentId, expectedPin: string) =>
    markPqKemRatchetedWithOrigins(environmentId, expectedPin).pipe(
      Effect.tap(({ persisted, origins }) =>
        Effect.sync(() => {
          const taskKey = `pq:${environmentId}:${expectedPin}`;
          if (persisted) {
            reconcilePqTasksAfterPersist(environmentId, origins, taskKey);
          } else {
            durableStoreTasks.delete(taskKey);
          }
        }),
      ),
      Effect.catch(() =>
        Effect.sync(() => {
          enqueuePqPinTask(environmentId, expectedPin);
        }),
      ),
      Effect.asVoid,
    );

  const clearPendingRollbackWithPq = Effect.fn("desktop.pinnedTls.clearPendingRollbackWithPq")(
    function* (input: {
      readonly environmentId: EnvironmentId;
      readonly expectedClaimId: string;
      readonly expectedPin: string;
      readonly ratchetPq: boolean;
    }) {
      const origins = input.ratchetPq ? observedPqOriginsSnapshot(input.environmentId) : [];
      const clearRes = yield* Effect.result(
        store.clearPendingRollback({
          environmentId: input.environmentId,
          expectedClaimId: input.expectedClaimId,
          expectedPin: input.expectedPin,
          ...(input.ratchetPq ? { ratchetPq: true } : {}),
          ...(origins.length > 0 ? { origins } : {}),
        }),
      );
      if (Result.isFailure(clearRes)) {
        enqueueDurableStoreTask(
          `pendingRollback:${input.environmentId}`,
          input.environmentId,
          () =>
            Effect.gen(function* () {
              const shouldRatchet = input.ratchetPq || anyLivePqKemForEnv(input.environmentId);
              const retryOrigins = shouldRatchet
                ? observedPqOriginsSnapshot(input.environmentId)
                : [];
              const res = yield* store.clearPendingRollback({
                environmentId: input.environmentId,
                expectedClaimId: input.expectedClaimId,
                expectedPin: input.expectedPin,
                ...(shouldRatchet ? { ratchetPq: true } : {}),
                ...(retryOrigins.length > 0 ? { origins: retryOrigins } : {}),
              });
              if (shouldRatchet) {
                if (res.pqKemDurable) {
                  reconcilePqTasksAfterPersist(input.environmentId, retryOrigins);
                } else {
                  enqueuePqEnvTask(input.environmentId);
                }
              }
            }),
          { preservesPq: input.ratchetPq },
        );
        return false;
      }
      durableStoreTasks.delete(`pendingRollback:${input.environmentId}`);
      if (input.ratchetPq) {
        if (clearRes.success.pqKemDurable) {
          reconcilePqTasksAfterPersist(input.environmentId, origins);
          return allObservedPqOriginsIncluded(input.environmentId, origins);
        }
        enqueuePqEnvTask(input.environmentId);
        return false;
      }
      return clearRes.success.pqKemDurable;
    },
  );

  const activeTopClaimForEnv = (environmentId: EnvironmentId): PendingPairingClaim | undefined => {
    const epoch = currentEpoch(environmentId);
    for (const candidate of pendingClaims.values()) {
      if (
        candidate.environmentId === environmentId &&
        candidate.redeemed &&
        candidate.committedEpoch === epoch
      ) {
        return candidate;
      }
    }
    return undefined;
  };

  const flushDurableStoreTasksUnlocked = Effect.fn(
    "desktop.pinnedTls.flushDurableStoreTasksUnlocked",
  )(function* (failMessagePrefix: string) {
    let firstFlushError: DesktopPinnedTlsStore.DesktopPinnedTlsStoreError | undefined;
    const attempted = new Set<DurableStoreTask>();
    for (let pass = 0; pass < 8; pass += 1) {
      const pendingBatch = Array.from(durableStoreTasks.entries()).filter(
        ([, task]) => !attempted.has(task),
      );
      if (pendingBatch.length === 0) break;
      for (const [taskKey, task] of pendingBatch) {
        attempted.add(task);
        if (durableStoreTasks.get(taskKey) !== task) continue;
        if ((envForgetSeq.get(task.environmentId) ?? 0) !== task.forgetSeq) {
          durableStoreTasks.delete(taskKey);
          continue;
        }
        const flushed = yield* Effect.result(task.run());
        if (Result.isSuccess(flushed)) {
          if (durableStoreTasks.get(taskKey) === task) {
            durableStoreTasks.delete(taskKey);
          }
        } else if (task.preservesPq || taskKey.startsWith("delete:")) {
          firstFlushError ??= flushed.failure;
        }
      }
    }
    const unresolvedPqEnvs = new Set<EnvironmentId>();
    for (const [taskKey, task] of Array.from(durableStoreTasks.entries())) {
      if ((envForgetSeq.get(task.environmentId) ?? 0) !== task.forgetSeq) {
        durableStoreTasks.delete(taskKey);
        continue;
      }
      if (task.preservesPq) {
        unresolvedPqEnvs.add(task.environmentId);
      }
      if (firstFlushError === undefined && (task.preservesPq || taskKey.startsWith("delete:"))) {
        firstFlushError = new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
          reason: "storage_unavailable",
          message: `${failMessagePrefix} ${taskKey}.`,
        });
      }
    }
    return { firstFlushError, unresolvedPqEnvs } as const;
  });

  const ensureRecovered = Effect.fn("desktop.pinnedTls.ensureRecovered")(function* (
    logCatalogFailure = true,
  ) {
    if (startupRecoveryComplete && !isClosing()) return;
    yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          if (isClosing()) {
            return yield* new DesktopPinnedTlsError({
              reason: "connect_failed",
              message: "Pinned TLS forward is closing.",
            });
          }
          if (startupRecoveryComplete) return;
          // Flush any durable tasks preserved across a failed closeAll before resuming operations.
          const { firstFlushError: firstBlockingFlushError } =
            yield* flushDurableStoreTasksUnlocked(
              "Could not flush durable pinned TLS task before recovery:",
            );
          if (durableStoreTasks.size > 0) {
            startDurableRetryLoop();
          }
          if (firstBlockingFlushError !== undefined) {
            return yield* mapStoreError(firstBlockingFlushError);
          }
          const hasPending = yield* store.hasPendingRollbacks.pipe(Effect.mapError(mapStoreError));
          if (!hasPending) {
            startupRecoveryComplete = true;
            return;
          }
          const committedSessions = new Set<string>();
          if (catalogStore !== undefined) {
            const status = yield* catalogStore.readStatus;
            if (status._tag === "unreadable") {
              if (logCatalogFailure) {
                yield* Effect.logWarning(
                  "Could not read saved environment catalog to reconcile pending TLS pin rollbacks.",
                  { reason: status.reason },
                );
              }
              return yield* new DesktopPinnedTlsError({
                reason: status.reason,
                message:
                  "Could not read the saved environment catalog to reconcile pending pinned TLS rollbacks.",
                ...(status.cause !== undefined ? { cause: status.cause } : {}),
              });
            }
            if (status._tag === "ok") {
              if (status.raw.trim().length === 0) {
                if (logCatalogFailure) {
                  yield* Effect.logWarning(
                    "Saved environment catalog is empty; refusing to reconcile pending TLS pin rollbacks.",
                  );
                }
                return yield* new DesktopPinnedTlsError({
                  reason: "store_corrupt",
                  message:
                    "The saved environment catalog is empty and cannot reconcile pending pinned TLS rollbacks.",
                });
              }
              const decoded = yield* Effect.result(
                decodeConnectionCatalogDocumentRecoverable(status.raw),
              );
              if (Result.isFailure(decoded) || decoded.success.droppedUnknownEntries) {
                if (logCatalogFailure) {
                  yield* Effect.logWarning(
                    "Saved environment catalog could not be decoded cleanly; refusing to reconcile pending TLS pin rollbacks.",
                    { droppedUnknownEntries: Result.isSuccess(decoded) },
                  );
                }
                return yield* new DesktopPinnedTlsError({
                  reason: "store_corrupt",
                  message:
                    "Could not decode the saved environment catalog to reconcile pending pinned TLS rollbacks.",
                  ...(Result.isFailure(decoded) ? { cause: decoded.failure } : {}),
                });
              }
              const doc = decoded.success.document;
              const envByConnectionId = new Map<string, EnvironmentId>();
              for (const profile of doc.profiles) {
                envByConnectionId.set(profile.connectionId, profile.environmentId);
              }
              for (const target of doc.targets) {
                if (
                  target._tag === "BearerConnectionTarget" ||
                  target._tag === "SshConnectionTarget" ||
                  target._tag === "PinnedTlsConnectionTarget"
                ) {
                  envByConnectionId.set(target.connectionId, target.environmentId);
                }
              }
              for (const storedCred of doc.credentials) {
                const envId = envByConnectionId.get(storedCred.connectionId);
                if (envId === undefined) continue;
                const rawToken =
                  storedCred.credential._tag === "BearerConnectionCredential"
                    ? storedCred.credential.token
                    : storedCred.credential.accessToken;
                const sid = sessionIdFromToken(rawToken);
                if (sid !== undefined) {
                  committedSessions.add(`${envId}\0${sid}`);
                }
              }
              for (const dpop of doc.remoteDpopTokens) {
                const sid = sessionIdFromToken(dpop.accessToken);
                if (sid !== undefined) {
                  committedSessions.add(`${dpop.environmentId}\0${sid}`);
                }
              }
            }
          }
          yield* store
            .recoverPendingRollbacks({
              isSessionCommitted: (envId, sid) => committedSessions.has(`${envId}\0${sid}`),
            })
            .pipe(Effect.mapError(mapStoreError));
          startupRecoveryComplete = true;
        }),
      ),
    );
  });

  const clearPendingDeletionUnlocked = Effect.fn("desktop.pinnedTls.clearPendingDeletionUnlocked")(
    function* (environmentId: EnvironmentId) {
      if (!pendingDeletions.has(environmentId)) return;
      yield* store.deletePin(environmentId).pipe(Effect.mapError(mapStoreError));
      pendingDeletions.delete(environmentId);
      durableStoreTasks.delete(`delete:${environmentId}`);
    },
  );

  const ensurePendingDeletionCleared = Effect.fn("desktop.pinnedTls.ensurePendingDeletionCleared")(
    function* (environmentId: EnvironmentId) {
      if (!pendingDeletions.has(environmentId)) return;
      yield* opLock.withPermits(1)(
        Effect.uninterruptible(clearPendingDeletionUnlocked(environmentId)),
      );
    },
  );

  const flushPendingDeletions = Effect.fn("desktop.pinnedTls.flushPendingDeletions")(function* () {
    if (pendingDeletions.size === 0) return;
    yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          for (const envId of Array.from(pendingDeletions)) {
            yield* clearPendingDeletionUnlocked(envId);
          }
        }),
      ),
    );
  });

  const hasAnyPendingClaimForEnv = (environmentId: EnvironmentId): boolean => {
    for (const pending of pendingClaims.values()) {
      if (pending.environmentId === environmentId) return true;
    }
    return false;
  };

  const upgradePendingClaimsToPq = (environmentId: EnvironmentId) => {
    for (const pending of pendingClaims.values()) {
      if (pending.environmentId !== environmentId || pending.state.promoted) {
        continue;
      }
      if (pending.state.committing) {
        pending.state.pqRequiredDuringCommit = true;
        pending.forward.destroyConnections();
        continue;
      }
      if (!pending.contextRef.current.pin.pqKem) {
        const previousClaimContext = pending.contextRef.current;
        pending.contextRef.current = buildContextForPin(
          environmentId,
          {
            ...previousClaimContext.pin,
            pqKem: true,
          },
          pending.remote.origin,
        );
        pending.forward.destroyConnections();
        previousClaimContext.destroy();
      }
    }
  };

  const recordObservedPqOrigin = (environmentId: EnvironmentId, origin: string | undefined) => {
    if (origin === undefined) return;
    let origins = observedPqOriginsByEnv.get(environmentId);
    if (origins === undefined) {
      origins = new Set<string>();
      observedPqOriginsByEnv.set(environmentId, origins);
    }
    origins.add(origin);
  };

  const clearObservedPqForEnv = (environmentId: EnvironmentId) => {
    observedPqEnvironments.delete(environmentId);
    observedPqOriginsByEnv.delete(environmentId);
  };

  const recordObservedPqForEnv = (
    environmentId: EnvironmentId,
    opts?: { readonly persistLiveToDisk?: boolean; readonly origin?: string },
  ) => {
    observedPqEnvironments.add(environmentId);
    recordObservedPqOrigin(environmentId, opts?.origin);
    const prefix = `${environmentId}\0`;
    for (const key of forwards.keys()) {
      if (key.startsWith(prefix)) {
        recordObservedPqOrigin(environmentId, key.slice(prefix.length));
      }
    }
    for (const pending of pendingClaims.values()) {
      if (pending.environmentId === environmentId) {
        recordObservedPqOrigin(environmentId, pending.remote.origin);
      }
    }
    const activeWrite = activeClassicalWrites.get(environmentId);
    if (activeWrite !== undefined) {
      activeWrite.ratcheted = true;
    }
    const shouldPersistToDisk =
      opts?.persistLiveToDisk !== false && !activeClassicalWrites.has(environmentId);
    if (shouldPersistToDisk) {
      enqueuePqEnvTask(environmentId);
    }
    const liveCtx = envContexts.get(environmentId);
    if (liveCtx !== undefined && !liveCtx.pin.pqKem) {
      const upgradedPin: StoredTlsPin = { ...liveCtx.pin, pqKem: true };
      replaceContextForEnvironment(
        environmentId,
        buildContextForPin(environmentId, upgradedPin, opts?.origin),
      );
      if (shouldPersistToDisk) {
        void runSyncEffect(persistPqRatchetBestEffort(environmentId, upgradedPin.pin));
      }
    }
    upgradePendingClaimsToPq(environmentId);
  };

  const unpromotedSiblings = (
    environmentId: EnvironmentId,
    excludePending?: PendingPairingClaim,
  ): Array<PendingPairingClaim> => {
    const siblings: Array<PendingPairingClaim> = [];
    for (const pending of pendingClaims.values()) {
      if (
        pending !== excludePending &&
        pending.environmentId === environmentId &&
        !pending.state.promoted
      ) {
        siblings.push(pending);
      }
    }
    return siblings;
  };

  const anyLivePqKemForEnv = (environmentId: EnvironmentId): boolean => {
    if (observedPqEnvironments.has(environmentId)) return true;
    if (envContexts.get(environmentId)?.pin.pqKem === true) return true;
    for (const pending of pendingClaims.values()) {
      if (
        pending.environmentId === environmentId &&
        (pending.contextRef.current.pin.pqKem || pending.state.pqRequiredDuringCommit)
      ) {
        return true;
      }
    }
    return false;
  };

  const withPq = (
    entry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry,
    pqKem: boolean,
  ): DesktopPinnedTlsStore.StoredDesktopTlsPinEntry =>
    pqKem && !entry.pin.pqKem ? { ...entry, pin: { ...entry.pin, pqKem: true } } : entry;

  const quiesceClassicalWrite = (
    environmentId: EnvironmentId,
    prevCtx: PinnedTlsContext | undefined,
    siblings: ReadonlyArray<PendingPairingClaim>,
  ) => {
    const writeToken = { ratcheted: false };
    activeClassicalWrites.set(environmentId, writeToken);
    const clearWriteToken = () => {
      if (activeClassicalWrites.get(environmentId) === writeToken) {
        activeClassicalWrites.delete(environmentId);
      }
    };
    const quiescedPrev = prevCtx !== undefined;
    if (quiescedPrev) {
      replaceContextForEnvironment(environmentId, null);
    }
    const quiescedSiblings: Array<{
      readonly sibling: PendingPairingClaim;
      readonly pin: StoredTlsPin;
    }> = [];
    for (const sibling of siblings) {
      const siblingPin = sibling.contextRef.current.pin;
      quiescedSiblings.push({ sibling, pin: siblingPin });
      sibling.state.pqRequiredDuringCommit = false;
      sibling.state.committing = true;
      sibling.forward.destroyConnections();
      sibling.contextRef.current.destroy();
    }
    const didRatchet = () =>
      writeToken.ratcheted ||
      quiescedSiblings.some((entry) => entry.sibling.state.pqRequiredDuringCommit);
    const restoreSiblings = (pqKem: boolean) => {
      clearWriteToken();
      for (const entry of quiescedSiblings) {
        const nextPq = pqKem || entry.pin.pqKem || entry.sibling.state.pqRequiredDuringCommit;
        entry.sibling.contextRef.current = buildContextForPin(
          environmentId,
          {
            ...entry.pin,
            pqKem: nextPq,
          },
          entry.sibling.remote.origin,
        );
        entry.sibling.state.committing = false;
        entry.sibling.state.pqRequiredDuringCommit = false;
      }
    };
    const restoreOnFailure = (fallbackPrevPin: StoredTlsPin | undefined) => {
      const ratcheted = didRatchet();
      clearWriteToken();
      if (quiescedPrev) {
        const basePin = fallbackPrevPin ?? prevCtx.pin;
        const restorePin: StoredTlsPin =
          ratcheted && !basePin.pqKem ? { ...basePin, pqKem: true } : basePin;
        replaceContextForEnvironment(environmentId, buildContextForPin(environmentId, restorePin));
      }
      if (ratcheted) {
        enqueuePqEnvTask(environmentId);
      }
      restoreSiblings(ratcheted);
    };
    return {
      quiescedPrev,
      didRatchet,
      restoreSiblings,
      restoreOnFailure,
    };
  };

  const buildContextForPin = (
    environmentId: EnvironmentId,
    pin: StoredTlsPin,
    origin?: string,
  ): PinnedTlsContext => {
    const createdForgetSeq = envForgetSeq.get(environmentId) ?? 0;
    return createPinnedTlsContext(pin, {
      ...(options.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: options.ecdhCurveOverride }
        : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      onPqKemRatcheted: () => {
        if ((envForgetSeq.get(environmentId) ?? 0) !== createdForgetSeq) {
          return;
        }
        recordObservedPqForEnv(environmentId, origin !== undefined ? { origin } : undefined);
        if (!activeClassicalWrites.has(environmentId)) {
          void runSyncEffect(persistPqRatchetBestEffort(environmentId, pin.pin));
        }
      },
      ...(options.onHandshake !== undefined
        ? {
            onHandshake: (info) =>
              options.onHandshake?.({
                environmentId,
                ...info,
              }),
          }
        : {}),
    });
  };

  const destroyConnectionsForEnvironment = (environmentId: EnvironmentId) => {
    const prefix = `${environmentId}\0`;
    for (const [key, managed] of forwards) {
      if (key.startsWith(prefix)) {
        managed.destroyConnections();
      }
    }
  };

  const replaceContextForEnvironment = (
    environmentId: EnvironmentId,
    nextContext: PinnedTlsContext | null,
  ) => {
    const previous = envContexts.get(environmentId);
    if (previous !== undefined && previous !== nextContext) {
      previous.destroy();
    }
    destroyConnectionsForEnvironment(environmentId);
    if (nextContext === null) {
      envContexts.delete(environmentId);
    } else {
      envContexts.set(environmentId, nextContext);
    }
  };

  const pinWithLivePq = (environmentId: EnvironmentId, pin: StoredTlsPin): StoredTlsPin =>
    !pin.pqKem && anyLivePqKemForEnv(environmentId) ? { ...pin, pqKem: true } : pin;

  const getOrCreateContextForEnvironment = (
    environmentId: EnvironmentId,
    pin: StoredTlsPin,
    origin?: string,
  ): PinnedTlsContext => {
    const effectivePin = pinWithLivePq(environmentId, pin);
    const existing = envContexts.get(environmentId);
    if (
      existing !== undefined &&
      existing.pin.pin === effectivePin.pin &&
      existing.pin.alg === effectivePin.alg &&
      (!effectivePin.pqKem || existing.pin.pqKem)
    ) {
      return existing;
    }
    const created = buildContextForPin(environmentId, effectivePin, origin);
    replaceContextForEnvironment(environmentId, created);
    return created;
  };

  /**
   * Silently re-pins an environment using its stored 256-bit `pinKey` after a planned server
   * cert rotation or `p256 -> ml-dsa-65` capability upgrade. Single-flight per `(environment, origin)`.
   */
  const repinWithPinKey = (
    environmentId: EnvironmentId,
    remoteOrigin: string,
    timeoutMsOverride?: number,
  ): Promise<PinnedTlsContext | null> => {
    const flightKey = forwardMapKey(environmentId, remoteOrigin);
    const existing = repinInFlight.get(flightKey);
    if (existing !== undefined) return existing;
    const startCloseGen = closeGeneration;
    const startForgetSeq = forgetSeq;
    const promise = runSyncEffect(
      Effect.gen(function* () {
        const recovered = yield* Effect.result(ensureRecovered());
        if (Result.isFailure(recovered)) return null;
        const cleared = yield* Effect.result(ensurePendingDeletionCleared(environmentId));
        if (Result.isFailure(cleared)) return null;
        const snapshot = yield* opLock.withPermits(1)(
          Effect.gen(function* () {
            if (
              closeGeneration !== startCloseGen ||
              isClosing() ||
              !startupRecoveryComplete ||
              (envForgetSeq.get(environmentId) ?? 0) > startForgetSeq
            ) {
              return null;
            }
            const clearedInitial = yield* Effect.result(
              clearPendingDeletionUnlocked(environmentId),
            );
            if (Result.isFailure(clearedInitial)) return null;
            const startEpoch = currentEpoch(environmentId);
            const storedOpt = yield* store
              .getPin(environmentId)
              .pipe(Effect.orElseSucceed(Option.none));
            return { startEpoch, storedOpt };
          }),
        );
        if (snapshot === null || Option.isNone(snapshot.storedOpt)) return null;
        const stored = snapshot.storedOpt.value;
        const { pinKey, sessionId } = stored;
        if (pinKey === undefined || sessionId === undefined) return null;

        const effectiveTimeoutMs = timeoutMsOverride ?? options.timeoutMs;
        const repinned = yield* bootstrapKeyPin({
          baseUrl: remoteOrigin,
          credential: {
            kind: "pin-key",
            sessionId,
            pinKey,
          },
          expectedEnvironmentId: environmentId,
          previousAlg: stored.pin.alg,
          requirePqKem: stored.pin.pqKem || anyLivePqKemForEnv(environmentId),
          ...(options.supportedAlgorithms !== undefined
            ? { supportedAlgorithms: options.supportedAlgorithms }
            : {}),
          ...(options.ecdhCurveOverride !== undefined
            ? { ecdhCurveOverride: options.ecdhCurveOverride }
            : {}),
          ...(effectiveTimeoutMs !== undefined ? { timeoutMs: effectiveTimeoutMs } : {}),
          onBeforeSendRequest: Effect.fn("desktop.pinnedTls.repinWithPinKey.beforeSendRequest")(
            function* (info) {
              if (!info.pqKem && anyLivePqKemForEnv(environmentId)) {
                return yield* new PinnedTlsError({
                  reason: "pq_kem_required",
                  message:
                    "This environment previously negotiated post-quantum key exchange and will not downgrade to classical ECDHE.",
                });
              }
            },
          ),
        }).pipe(Effect.option);
        if (Option.isNone(repinned)) return null;
        const repinObservedPq = repinned.value.pin.pqKem;
        if (
          repinObservedPq &&
          (closeGeneration === startCloseGen || isClosing()) &&
          !pendingDeletions.has(environmentId) &&
          (envForgetSeq.get(environmentId) ?? 0) <= startForgetSeq
        ) {
          recordObservedPqForEnv(environmentId, {
            origin: remoteOrigin,
            persistLiveToDisk: false,
          });
          enqueuePqEnvTask(environmentId, {
            startRetryLoop: closeGeneration === startCloseGen && !isClosing(),
          });
        }

        return yield* opLock.withPermits(1)(
          Effect.uninterruptible(
            Effect.gen(function* () {
              if (
                closeGeneration !== startCloseGen ||
                isClosing() ||
                !startupRecoveryComplete ||
                (envForgetSeq.get(environmentId) ?? 0) > startForgetSeq
              ) {
                return null;
              }
              const clearedPostProbe = yield* Effect.result(
                clearPendingDeletionUnlocked(environmentId),
              );
              if (Result.isFailure(clearedPostProbe)) return null;
              if (repinObservedPq) {
                recordObservedPqForEnv(environmentId, {
                  origin: remoteOrigin,
                  persistLiveToDisk: false,
                });
                enqueuePqEnvTask(environmentId);
              }
              // Abort if the environment was forgotten, re-paired, or rotated while probing;
              // if a sibling multi-origin flight already installed the exact same pin, reuse it.
              if (currentEpoch(environmentId) !== snapshot.startEpoch) {
                if (repinObservedPq) {
                  const currentStored = yield* store
                    .getPin(environmentId)
                    .pipe(Effect.orElseSucceed(Option.none));
                  if (Option.isSome(currentStored)) {
                    yield* persistPqRatchetBestEffort(environmentId, currentStored.value.pin.pin);
                  }
                }
                const live = envContexts.get(environmentId);
                return live !== undefined && live.pin.pin === repinned.value.pin.pin ? live : null;
              }
              const prevCtx = envContexts.get(environmentId);
              const siblings = unpromotedSiblings(environmentId);
              if (!repinned.value.pin.pqKem && anyLivePqKemForEnv(environmentId)) {
                if (prevCtx !== undefined && prevCtx.pin.pqKem) {
                  yield* persistPqRatchetBestEffort(environmentId, prevCtx.pin.pin);
                }
                return null;
              }
              const quiesce = !repinned.value.pin.pqKem
                ? quiesceClassicalWrite(environmentId, prevCtx, siblings)
                : undefined;
              let persistedEntry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry = {
                pin: repinned.value.pin,
                sessionId,
                pinKey,
                knownOrigins: [remoteOrigin],
              };
              const applied = yield* store
                .savePin({
                  environmentId,
                  entry: persistedEntry,
                  expectedCurrentPin: stored.pin.pin,
                  expectedPinKey: pinKey,
                  expectedSessionId: sessionId,
                  onPersisted: (entry) => {
                    persistedEntry = entry;
                  },
                })
                .pipe(Effect.orElseSucceed(() => false));
              if (!applied) {
                const currentStored = yield* store
                  .getPin(environmentId)
                  .pipe(Effect.orElseSucceed(Option.none));
                if (quiesce !== undefined) {
                  quiesce.restoreOnFailure(
                    Option.isSome(currentStored) ? currentStored.value.pin : prevCtx?.pin,
                  );
                }
                if (repinObservedPq) {
                  const retainedPin = Option.isSome(currentStored)
                    ? currentStored.value.pin.pin
                    : stored.pin.pin;
                  yield* persistPqRatchetBestEffort(environmentId, retainedPin);
                }
                return null;
              }

              const nextEpoch = bumpEpoch(environmentId);
              lastRetainedEpoch.set(environmentId, nextEpoch);
              retainedEntryBaseline.delete(environmentId);
              lastRollbackEpoch.delete(environmentId);
              durableStoreTasks.delete(`pendingRollback:${environmentId}`);
              const finalPin: StoredTlsPin =
                !persistedEntry.pin.pqKem &&
                (quiesce?.didRatchet() === true || anyLivePqKemForEnv(environmentId))
                  ? { ...persistedEntry.pin, pqKem: true }
                  : persistedEntry.pin;
              if (finalPin.pqKem) {
                recordObservedPqOrigin(environmentId, remoteOrigin);
              }
              if (finalPin.pqKem && !persistedEntry.pin.pqKem) {
                yield* persistPqRatchetBestEffort(environmentId, finalPin.pin);
              } else if (finalPin.pqKem) {
                reconcilePqTasksAfterPersist(
                  environmentId,
                  persistedEntry.knownOrigins ?? [remoteOrigin],
                );
              }
              const nextContext = buildContextForPin(environmentId, finalPin, remoteOrigin);
              replaceContextForEnvironment(environmentId, nextContext);
              quiesce?.restoreSiblings(finalPin.pqKem);
              return nextContext;
            }),
          ),
        );
      }),
    ).finally(() => {
      if (repinInFlight.get(flightKey) === promise) {
        repinInFlight.delete(flightKey);
      }
    });
    repinInFlight.set(flightKey, promise);
    return promise;
  };

  const startLoopbackForward = (input: {
    readonly remote: ParsedRemoteHttpOrigin;
    readonly getContext: () => PinnedTlsContext | undefined;
    readonly onCertRejected?: () => Promise<PinnedTlsContext | null>;
    readonly onHandshakeError?: (error: unknown) => void;
  }): Effect.Effect<ManagedLoopbackServer, DesktopPinnedTlsError> =>
    Effect.callback<ManagedLoopbackServer, DesktopPinnedTlsError>((resume) => {
      const activeSockets = new Set<NodeNet.Socket>();
      const establishedSockets = new Set<NodeNet.Socket>();
      let closed = false;
      let cancelled = false;

      const server = NodeNet.createServer({ allowHalfOpen: false }, (localSocket) => {
        if (closed || !isLoopbackRemoteAddress(localSocket.remoteAddress)) {
          localSocket.destroy();
          return;
        }
        // Hold all bytes until the pinned TLS 1.3 handshake validates the peer certificate.
        localSocket.pause();
        activeSockets.add(localSocket);

        const abortController = new AbortController();
        localSocket.once("close", () => {
          activeSockets.delete(localSocket);
          establishedSockets.delete(localSocket);
          abortController.abort();
        });
        localSocket.on("error", () => {
          localSocket.destroy();
        });

        const connectUpstream = async () => {
          const ownConnection = await Effect.runPromiseWith(runtimeServices)(
            isOwnLocalSocket(localSocket).pipe(Effect.orElseSucceed(() => false)),
          );
          if (!ownConnection || closed || localSocket.destroyed) {
            localSocket.destroy();
            return;
          }
          const ctx = input.getContext();
          if (ctx === undefined) {
            localSocket.destroy();
            return;
          }
          let tlsSocket;
          try {
            tlsSocket = await ctx.openSocket({
              host: input.remote.host,
              port: input.remote.port,
              signal: abortController.signal,
            });
          } catch (error) {
            input.onHandshakeError?.(error);
            if (
              !localSocket.destroyed &&
              isCertificateRejectedError(error) &&
              input.onCertRejected !== undefined
            ) {
              const refreshed = await input.onCertRejected();
              if (refreshed !== null && !localSocket.destroyed) {
                try {
                  tlsSocket = await refreshed.openSocket({
                    host: input.remote.host,
                    port: input.remote.port,
                    signal: abortController.signal,
                  });
                } catch {
                  localSocket.destroy();
                  return;
                }
              } else {
                localSocket.destroy();
                return;
              }
            } else {
              localSocket.destroy();
              return;
            }
          }

          if (closed || localSocket.destroyed || tlsSocket.destroyed) {
            localSocket.destroy();
            tlsSocket.destroy();
            return;
          }

          tlsSocket.on("error", () => {
            localSocket.destroy();
            tlsSocket.destroy();
          });
          tlsSocket.once("close", (hadError) => {
            if (hadError) {
              localSocket.destroy();
            } else {
              localSocket.end();
            }
          });
          localSocket.once("close", (hadError) => {
            if (hadError) {
              tlsSocket.destroy();
            } else {
              tlsSocket.end();
            }
          });

          establishedSockets.add(localSocket);
          localSocket.pipe(tlsSocket);
          tlsSocket.pipe(localSocket);
        };

        void connectUpstream();
      });

      server.once("error", (cause) => {
        if (cancelled) return;
        resume(
          Effect.fail(
            new DesktopPinnedTlsError({
              reason: "forward_failed",
              message: `Could not bind local pinned-TLS forward for ${input.remote.origin}.`,
              cause,
            }),
          ),
        );
      });

      server.listen(0, "127.0.0.1", () => {
        if (cancelled) {
          server.close();
          return;
        }
        const address = server.address();
        if (address === null || typeof address === "string") {
          server.close();
          resume(
            Effect.fail(
              new DesktopPinnedTlsError({
                reason: "forward_failed",
                message: `Could not resolve local pinned-TLS forward port for ${input.remote.origin}.`,
              }),
            ),
          );
          return;
        }
        const localPort = address.port;
        const destroyConnections = () => {
          // Destroy only sockets already piped to a previous context; paused sockets waiting
          // on a single-flight pinKey re-pin proceed on the refreshed context.
          for (const socket of establishedSockets) {
            socket.destroy();
          }
          establishedSockets.clear();
        };
        const close = () =>
          new Promise<void>((resolve) => {
            if (closed) {
              resolve();
              return;
            }
            closed = true;
            for (const socket of activeSockets) {
              socket.destroy();
            }
            activeSockets.clear();
            establishedSockets.clear();
            server.close(() => resolve());
          });
        resume(
          Effect.succeed({
            server,
            localPort,
            localHttpBaseUrl: `http://127.0.0.1:${localPort}/`,
            localWsBaseUrl: `ws://127.0.0.1:${localPort}/`,
            activeSockets,
            destroyConnections,
            close,
          }),
        );
      });

      return Effect.sync(() => {
        cancelled = true;
        closed = true;
        for (const socket of activeSockets) {
          socket.destroy();
        }
        activeSockets.clear();
        establishedSockets.clear();
        server.close();
      });
    });

  const closeManagedForward = (managed: ManagedLoopbackServer) =>
    Effect.promise(() => managed.close());

  const ensureManagedForward = Effect.fn("desktop.pinnedTls.ensureManagedForward")(function* (
    environmentId: EnvironmentId,
    remote: ParsedRemoteHttpOrigin,
    pin: StoredTlsPin,
  ) {
    getOrCreateContextForEnvironment(environmentId, pin, remote.origin);
    const key = forwardMapKey(environmentId, remote.origin);
    const existing = forwards.get(key);
    if (existing !== undefined) {
      return existing;
    }
    const created = yield* startLoopbackForward({
      remote,
      getContext: () => envContexts.get(environmentId),
      onCertRejected: () => repinWithPinKey(environmentId, remote.origin),
    });
    forwards.set(key, created);
    return created;
  });

  const knownEnvironmentIdsForOrigin = (origin: string): Array<EnvironmentId> => {
    const ids = new Set<EnvironmentId>();
    const suffix = `\0${origin}`;
    for (const key of forwards.keys()) {
      if (key.endsWith(suffix)) {
        ids.add(key.slice(0, -suffix.length) as EnvironmentId);
      }
    }
    for (const pending of pendingClaims.values()) {
      if (pending.remote.origin === origin) {
        ids.add(pending.environmentId);
      }
    }
    for (const [envId, origins] of observedPqOriginsByEnv) {
      if (origins.has(origin)) {
        ids.add(envId);
      }
    }
    return [...ids];
  };

  const targetEnvironmentIdsForOrigin = Effect.fn(
    "desktop.pinnedTls.targetEnvironmentIdsForOrigin",
  )(function* (expectedEnvironmentId: EnvironmentId | undefined, remoteOrigin: string) {
    if (expectedEnvironmentId !== undefined) {
      return [expectedEnvironmentId] as ReadonlyArray<EnvironmentId>;
    }
    const ids = new Set<EnvironmentId>(knownEnvironmentIdsForOrigin(remoteOrigin));
    const persisted = yield* store
      .listEnvironmentIdsForOrigin(remoteOrigin)
      .pipe(Effect.mapError(mapStoreError));
    for (const envId of persisted) {
      ids.add(envId);
    }
    // Pre-upgrade pin store entries may predate `knownOrigins`: match saved catalog direct routes.
    if (catalogStore !== undefined) {
      const status = yield* catalogStore.readStatus;
      if (status._tag === "unreadable") {
        if (
          yield* store.hasOriginlessPqPin(anyLivePqKemForEnv).pipe(Effect.mapError(mapStoreError))
        ) {
          return yield* new DesktopPinnedTlsError({
            reason: status.reason,
            message:
              "Could not read the saved environment catalog to verify legacy post-quantum TLS pins.",
            ...(status.cause !== undefined ? { cause: status.cause } : {}),
          });
        }
      } else if (status._tag === "ok") {
        const rawCatalog = status.raw;
        if (rawCatalog.trim().length === 0) {
          if (
            yield* store.hasOriginlessPqPin(anyLivePqKemForEnv).pipe(Effect.mapError(mapStoreError))
          ) {
            return yield* new DesktopPinnedTlsError({
              reason: "store_corrupt",
              message:
                "The saved environment catalog is empty and cannot verify legacy post-quantum TLS pins.",
            });
          }
        } else {
          const decoded = yield* Effect.result(
            decodeConnectionCatalogDocumentRecoverable(rawCatalog),
          );
          if (Result.isFailure(decoded)) {
            if (
              yield* store
                .hasOriginlessPqPin(anyLivePqKemForEnv)
                .pipe(Effect.mapError(mapStoreError))
            ) {
              return yield* new DesktopPinnedTlsError({
                reason: "store_corrupt",
                message:
                  "Could not decode the saved environment catalog to verify legacy post-quantum TLS pins.",
                cause: decoded.failure,
              });
            }
          } else {
            for (const profile of decoded.success.document.profiles) {
              if (
                (profile._tag === "BearerConnectionProfile" ||
                  profile._tag === "PinnedTlsConnectionProfile") &&
                parseRemoteHttpOrigin(profile.httpBaseUrl)?.origin === remoteOrigin
              ) {
                ids.add(profile.environmentId);
              }
            }
            if (decoded.success.droppedUnknownEntries) {
              if (
                yield* store
                  .hasOriginlessPqPin(anyLivePqKemForEnv)
                  .pipe(Effect.mapError(mapStoreError))
              ) {
                return yield* new DesktopPinnedTlsError({
                  reason: "store_corrupt",
                  message:
                    "The saved environment catalog dropped unreadable entries and cannot verify legacy post-quantum TLS pins.",
                });
              }
            }
          }
        }
      }
    }
    return [...ids];
  });

  const hasPriorPqKem = Effect.fn("desktop.pinnedTls.hasPriorPqKem")(function* (
    environmentId: EnvironmentId,
  ) {
    const storedOpt = yield* store.getPin(environmentId).pipe(Effect.mapError(mapStoreError));
    return (
      (Option.isSome(storedOpt) && storedOpt.value.pin.pqKem) || anyLivePqKemForEnv(environmentId)
    );
  });

  const anyPriorPqKemForTarget = Effect.fn("desktop.pinnedTls.anyPriorPqKemForTarget")(function* (
    expectedEnvironmentId: EnvironmentId | undefined,
    remoteOrigin: string,
  ) {
    const candidates = yield* targetEnvironmentIdsForOrigin(expectedEnvironmentId, remoteOrigin);
    for (const envId of candidates) {
      if (yield* hasPriorPqKem(envId)) {
        return true;
      }
    }
    return false;
  });

  const bootstrapPairing: DesktopPinnedTlsForward["Service"]["bootstrapPairing"] = Effect.fn(
    "desktop.pinnedTls.bootstrapPairing",
  )(function* (input) {
    // Capture before any async work so mid-flight forgetEnvironment or closeAll always aborts registration.
    const startCloseGen = closeGeneration;
    const startForgetSeq = forgetSeq;
    const wasForgottenOrClosed = (environmentId: EnvironmentId) =>
      closeGeneration !== startCloseGen ||
      isClosing() ||
      (envForgetSeq.get(environmentId) ?? 0) > startForgetSeq;
    const remote = parseRemoteHttpOrigin(input.remoteHttpBaseUrl);
    if (remote === null) {
      return yield* new DesktopPinnedTlsError({
        reason: "invalid_url",
        message: `Pinned TLS pairing requires an http:// address, got ${input.remoteHttpBaseUrl}.`,
      });
    }
    const policy = classifyPairingCodePolicy(input.pairingCode);
    if (policy !== "require-pin") {
      return yield* new DesktopPinnedTlsError({
        reason: "plaintext_opt_in_required",
        message:
          "This server uses an older pairing code and cannot encrypt direct HTTP connections.",
      });
    }
    const parsedCode = normalizePairingCode(input.pairingCode);
    if (parsedCode === undefined) {
      return yield* new DesktopPinnedTlsError({
        reason: "bootstrap_failed",
        message: "The pairing code format is invalid.",
      });
    }
    yield* ensureRecovered();
    if (input.expectedEnvironmentId !== undefined) {
      yield* ensurePendingDeletionCleared(input.expectedEnvironmentId);
    } else {
      yield* flushPendingDeletions();
    }
    const expectedRequirePqKem = yield* anyPriorPqKemForTarget(
      input.expectedEnvironmentId,
      remote.origin,
    );
    const codeHash = DesktopPinnedTlsStore.hashPairingCodeForDeadline(parsedCode.normalized);
    const bootstrapped = yield* bootstrapKeyPin({
      baseUrl: remote.origin,
      credential: { kind: "pairing-code", code: input.pairingCode },
      ...(input.expectedEnvironmentId !== undefined
        ? { expectedEnvironmentId: input.expectedEnvironmentId }
        : {}),
      ...(expectedRequirePqKem ? { requirePqKem: true } : {}),
      ...(options.supportedAlgorithms !== undefined
        ? { supportedAlgorithms: options.supportedAlgorithms }
        : {}),
      ...(options.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: options.ecdhCurveOverride }
        : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      onBeforeSendRequest: Effect.fn("desktop.pinnedTls.bootstrapPairing.beforeSendRequest")(
        function* (info) {
          // Run deadline persistence first so a PQ ratchet engaging during deadline I/O is caught
          // before a single byte of `/api/auth/key-pin` is written on a classical socket.
          yield* store.checkAndStartCodeDeadline(codeHash).pipe(
            Effect.mapError((cause) =>
              cause._tag === "PinnedTlsError"
                ? cause
                : new PinnedTlsError({
                    reason: "invalid_pin",
                    message: cause.message,
                    cause,
                  }),
            ),
          );
          if (!info.pqKem) {
            const candidateIds = yield* targetEnvironmentIdsForOrigin(
              input.expectedEnvironmentId,
              remote.origin,
            ).pipe(
              Effect.mapError(
                (cause) =>
                  new PinnedTlsError({
                    reason: "invalid_pin",
                    message: cause.message,
                    cause,
                  }),
              ),
            );
            for (const envId of candidateIds) {
              const storedOpt = yield* store.getPin(envId).pipe(
                Effect.mapError(
                  (cause) =>
                    new PinnedTlsError({
                      reason: "invalid_pin",
                      message: cause.message,
                      cause,
                    }),
                ),
              );
              if (Option.isSome(storedOpt) && storedOpt.value.pin.pqKem) {
                return yield* new PinnedTlsError({
                  reason: "pq_kem_required",
                  message:
                    "This environment previously negotiated post-quantum key exchange and will not downgrade to classical ECDHE. Remove the environment to re-pair.",
                });
              }
            }
            // Final synchronous check after all async store I/O with zero yields before sending.
            const liveCandidates =
              input.expectedEnvironmentId !== undefined
                ? [input.expectedEnvironmentId]
                : [...new Set([...candidateIds, ...knownEnvironmentIdsForOrigin(remote.origin)])];
            if (liveCandidates.some(anyLivePqKemForEnv)) {
              return yield* new PinnedTlsError({
                reason: "pq_kem_required",
                message:
                  "This environment previously negotiated post-quantum key exchange and will not downgrade to classical ECDHE. Remove the environment to re-pair.",
              });
            }
          }
        },
      ),
      onAfterResponse: () =>
        store.assertWithinCodeDeadline(codeHash).pipe(
          Effect.mapError((cause) =>
            cause._tag === "PinnedTlsError"
              ? cause
              : new PinnedTlsError({
                  reason: "invalid_pin",
                  message: cause.message,
                  cause,
                }),
          ),
        ),
    }).pipe(
      Effect.mapError(
        (cause) =>
          new DesktopPinnedTlsError({
            reason:
              cause.reason === "invalid_pin" && isDesktopPinnedTlsError(cause.cause)
                ? cause.cause.reason
                : cause.reason === "invalid_pin" && isStoreError(cause.cause)
                  ? mapStoreError(cause.cause).reason
                  : expectedRequirePqKem && cause.reason === "tls_handshake_failed"
                    ? "pq_kem_required"
                    : mapPinnedTlsErrorReason(cause),
            message: cause.message,
            cause,
          }),
      ),
    );

    if (wasForgottenOrClosed(bootstrapped.environmentId)) {
      return yield* new DesktopPinnedTlsError({
        reason: "claim_invalid",
        message: "The environment was forgotten while pairing was in progress.",
      });
    }
    const persistObservedPqOnDiskUnlocked = Effect.fn(
      "desktop.pinnedTls.persistObservedPqOnDiskUnlocked",
    )(function* (environmentId: EnvironmentId) {
      const storedRes = yield* Effect.result(store.getPin(environmentId));
      if (Result.isFailure(storedRes)) {
        enqueuePqEnvTask(environmentId);
        return;
      }
      if (Option.isSome(storedRes.success)) {
        const stored = storedRes.success.value;
        const origins = observedPqOriginsSnapshot(environmentId);
        const missingOrigin = origins.some(
          (origin) => stored.knownOrigins?.includes(origin) !== true,
        );
        if (!stored.pin.pqKem || missingOrigin) {
          yield* persistPqRatchetBestEffort(environmentId, stored.pin.pin);
          return;
        }
      }
      clearPqDurableTasksForEnv(environmentId);
    });
    if (bootstrapped.pin.pqKem) {
      // Mark synchronously before opLock so a paused classical savePin observes the ratchet without
      // deadlocking, and immediately back it with a durable retry task so interruption before
      // acquiring opLock cannot drop the persistence obligation for an existing stored pin.
      recordObservedPqForEnv(bootstrapped.environmentId, {
        persistLiveToDisk: false,
        origin: remote.origin,
      });
      if (!activeClassicalWrites.has(bootstrapped.environmentId)) {
        enqueuePqEnvTask(bootstrapped.environmentId);
        yield* opLock.withPermits(1)(
          Effect.uninterruptible(
            Effect.gen(function* () {
              if (wasForgottenOrClosed(bootstrapped.environmentId)) {
                return;
              }
              yield* persistObservedPqOnDiskUnlocked(bootstrapped.environmentId);
            }),
          ),
        );
      }
    }
    const postBootstrapRequirePqKem = yield* hasPriorPqKem(bootstrapped.environmentId);
    if (postBootstrapRequirePqKem && !bootstrapped.pin.pqKem) {
      return yield* new DesktopPinnedTlsError({
        reason: "pq_kem_required",
        message:
          "This environment previously negotiated post-quantum key exchange and will not downgrade to classical ECDHE. Remove the environment to re-pair.",
      });
    }

    const contextRef: { current: PinnedTlsContext } = {
      current: buildContextForPin(bootstrapped.environmentId, bootstrapped.pin, remote.origin),
    };
    let lastClaimHandshakeError: PinnedTlsError | undefined;
    const consumeHandshakeError = () => {
      const error = lastClaimHandshakeError;
      lastClaimHandshakeError = undefined;
      return error;
    };
    const claimState: PendingPairingClaimState = {
      promoted: false,
      committing: false,
      pqRequiredDuringCommit: false,
    };
    let forward: ManagedLoopbackServer | undefined;
    let registeredToken: string | undefined;
    const { descriptor, claim, boundForward } = yield* Effect.uninterruptibleMask((restore) =>
      Effect.gen(function* () {
        const started = yield* restore(
          inFlightForwardLock.withPermits(1)(
            Effect.uninterruptible(
              Effect.gen(function* () {
                if (wasForgottenOrClosed(bootstrapped.environmentId)) {
                  return yield* new DesktopPinnedTlsError({
                    reason: "claim_invalid",
                    message: "The environment was forgotten while pairing was in progress.",
                  });
                }
                const bound = yield* startLoopbackForward({
                  remote,
                  getContext: () => {
                    if (claimState.promoted) return envContexts.get(bootstrapped.environmentId);
                    if (
                      claimState.committing ||
                      (!contextRef.current.pin.pqKem &&
                        activeClassicalWrites.has(bootstrapped.environmentId))
                    ) {
                      return undefined;
                    }
                    if (
                      !contextRef.current.pin.pqKem &&
                      anyLivePqKemForEnv(bootstrapped.environmentId)
                    ) {
                      const previousClaimContext = contextRef.current;
                      contextRef.current = buildContextForPin(
                        bootstrapped.environmentId,
                        {
                          ...previousClaimContext.pin,
                          pqKem: true,
                        },
                        remote.origin,
                      );
                      previousClaimContext.destroy();
                    }
                    return contextRef.current;
                  },
                  onCertRejected: () =>
                    claimState.promoted
                      ? repinWithPinKey(bootstrapped.environmentId, remote.origin)
                      : Promise.resolve(null),
                  onHandshakeError: (error) => {
                    if (!claimState.promoted && isPinnedTlsError(error)) {
                      lastClaimHandshakeError = error;
                    }
                  },
                });
                if (wasForgottenOrClosed(bootstrapped.environmentId)) {
                  yield* closeManagedForward(bound);
                  return yield* new DesktopPinnedTlsError({
                    reason: "claim_invalid",
                    message: "The environment was forgotten while pairing was in progress.",
                  });
                }
                forward = bound;
                inFlightForwards.set(bound, bootstrapped.environmentId);
                return bound;
              }),
            ),
          ),
        );
        const descriptor = yield* restore(
          fetchRemoteEnvironmentDescriptor({
            httpBaseUrl: started.localHttpBaseUrl,
          }).pipe(
            Effect.provideService(HttpClient.HttpClient, httpClient),
            Effect.mapError((cause) => {
              if (wasForgottenOrClosed(bootstrapped.environmentId)) {
                return new DesktopPinnedTlsError({
                  reason: "claim_invalid",
                  message: "The environment was forgotten while pairing was in progress.",
                  cause,
                });
              }
              const tlsError = consumeHandshakeError();
              if (
                tlsError !== undefined &&
                (tlsError.reason === "pq_kem_required" || tlsError.reason === "psk_dhe_ke_required")
              ) {
                return new DesktopPinnedTlsError({
                  reason: "pq_kem_required",
                  message: tlsError.message,
                  cause: tlsError,
                });
              }
              return new DesktopPinnedTlsError({
                reason: "connect_failed",
                message: `Could not read environment descriptor over pinned TLS: ${cause.message}`,
                cause,
              });
            }),
          ),
        );

        if (descriptor.environmentId !== bootstrapped.environmentId) {
          return yield* new DesktopPinnedTlsError({
            reason: "environment_mismatch",
            message: `Descriptor environment ${descriptor.environmentId} did not match authenticated pin environment ${bootstrapped.environmentId}.`,
          });
        }

        const nextClaim = yield* restore(
          opLock.withPermits(1)(
            Effect.uninterruptible(
              Effect.gen(function* () {
                if (wasForgottenOrClosed(bootstrapped.environmentId)) {
                  return yield* new DesktopPinnedTlsError({
                    reason: "claim_invalid",
                    message: "The environment was forgotten while pairing was in progress.",
                  });
                }
                if (contextRef.current.pin.pqKem) {
                  recordObservedPqForEnv(bootstrapped.environmentId, {
                    persistLiveToDisk: false,
                    origin: remote.origin,
                  });
                  yield* persistObservedPqOnDiskUnlocked(bootstrapped.environmentId);
                } else if (yield* hasPriorPqKem(bootstrapped.environmentId)) {
                  const previousClaimContext = contextRef.current;
                  contextRef.current = buildContextForPin(
                    bootstrapped.environmentId,
                    {
                      ...previousClaimContext.pin,
                      pqKem: true,
                    },
                    remote.origin,
                  );
                  started.destroyConnections();
                  previousClaimContext.destroy();
                }
                const token = (yield* random.uuidV4()).replace(/-/g, "");
                pendingClaims.set(token, {
                  claim: token,
                  environmentId: bootstrapped.environmentId,
                  remote,
                  pin: bootstrapped.pin,
                  contextRef,
                  consumeHandshakeError,
                  state: claimState,
                  forward: started,
                  keepClaimForCatalogSave: input.claimForward !== false,
                  redeeming: false,
                  redeemed: false,
                  pqPersistPending: false,
                  baselineRestoredPin: undefined,
                });
                inFlightForwards.delete(started);
                registeredToken = token;
                return token;
              }),
            ),
          ),
        );
        return { descriptor, claim: nextClaim, boundForward: started };
      }),
    ).pipe(
      Effect.onExit((exit) => {
        if (forward !== undefined) {
          inFlightForwards.delete(forward);
        }
        return Exit.isSuccess(exit)
          ? Effect.void
          : registeredToken !== undefined
            ? finishForwardClaim(registeredToken, false).pipe(Effect.asVoid)
            : forward !== undefined
              ? closeManagedForward(forward).pipe(
                  Effect.andThen(Effect.sync(() => contextRef.current.destroy())),
                )
              : Effect.sync(() => contextRef.current.destroy());
      }),
    );

    return {
      environmentId: bootstrapped.environmentId,
      label: descriptor.label,
      descriptor,
      localHttpBaseUrl: boundForward.localHttpBaseUrl,
      localWsBaseUrl: boundForward.localWsBaseUrl,
      posture: postureOf(contextRef.current.pin),
      forwardClaim: claim,
    } satisfies DesktopPinnedTlsBootstrapPairingResult;
  });

  const redeemPairing: DesktopPinnedTlsForward["Service"]["redeemPairing"] = Effect.fn(
    "desktop.pinnedTls.redeemPairing",
  )(function* (input) {
    const startCloseGen = closeGeneration;
    yield* ensureRecovered();
    const existingPending = pendingClaims.get(input.forwardClaim);
    if (existingPending !== undefined) {
      yield* ensurePendingDeletionCleared(existingPending.environmentId);
    }
    const pending = pendingClaims.get(input.forwardClaim);
    if (
      closeGeneration !== startCloseGen ||
      isClosing() ||
      !startupRecoveryComplete ||
      pending === undefined ||
      pending.redeemed ||
      pending.redeeming
    ) {
      return yield* new DesktopPinnedTlsError({
        reason: "claim_invalid",
        message: "The pinned TLS pairing session is no longer active. Try pairing again.",
      });
    }
    pending.redeeming = true;
    const parsedCode = normalizePairingCode(input.pairingCode);
    const credential = parsedCode?.normalized ?? input.pairingCode.trim();
    const access = yield* Effect.gen(function* () {
      // Enforce any PQ KEM ratchet engaged before sending pairing credentials over the forward.
      const priorPqBeforeExchange = yield* hasPriorPqKem(pending.environmentId);
      if (pendingClaims.get(input.forwardClaim) !== pending || pending.redeemed) {
        return yield* new DesktopPinnedTlsError({
          reason: "claim_invalid",
          message: "The pinned TLS pairing session was cancelled before completion.",
        });
      }
      if (priorPqBeforeExchange && !pending.contextRef.current.pin.pqKem) {
        const previousClaimContext = pending.contextRef.current;
        const upgradedContext = buildContextForPin(
          pending.environmentId,
          {
            ...previousClaimContext.pin,
            pqKem: true,
          },
          pending.remote.origin,
        );
        pending.contextRef.current = upgradedContext;
        pending.forward.destroyConnections();
        previousClaimContext.destroy();
      }
      if (priorPqBeforeExchange) {
        // Verify hybrid PQ TLS 1.3 before sending credentials (also lets any destroyed keep-alive
        // loopback sockets close before the token-exchange HTTP request opens a fresh connection).
        yield* Effect.tryPromise({
          try: async (signal) => {
            const socket = await pending.contextRef.current.openSocket({
              host: pending.remote.host,
              port: pending.remote.port,
              signal,
            });
            socket.destroy();
          },
          catch: (error) => {
            if (isPinnedTlsError(error)) {
              return new DesktopPinnedTlsError({
                reason:
                  error.reason === "tls_handshake_failed" ||
                  error.reason === "pq_kem_required" ||
                  error.reason === "psk_dhe_ke_required"
                    ? "pq_kem_required"
                    : mapPinnedTlsErrorReason(error),
                message: error.message,
                cause: error,
              });
            }
            return new DesktopPinnedTlsError({
              reason: "pq_kem_required",
              message:
                "This environment previously negotiated post-quantum key exchange and will not downgrade to classical ECDHE. Remove the environment to re-pair.",
              cause: error,
            });
          },
        });
      }
      pending.consumeHandshakeError();
      return yield* (
        input.dpopProof !== undefined
          ? exchangeRemoteDpopAccessToken({
              httpBaseUrl: pending.forward.localHttpBaseUrl,
              credential,
              ...(input.clientMetadata !== undefined
                ? { clientMetadata: input.clientMetadata }
                : {}),
              capabilities: DESKTOP_CLIENT_CAPABILITIES,
              dpopProof: input.dpopProof,
            })
          : bootstrapRemoteBearerSession({
              httpBaseUrl: pending.forward.localHttpBaseUrl,
              credential,
              ...(input.clientMetadata !== undefined
                ? { clientMetadata: input.clientMetadata }
                : {}),
              capabilities: DESKTOP_CLIENT_CAPABILITIES,
            })
      ).pipe(
        Effect.provideService(HttpClient.HttpClient, httpClient),
        Effect.mapError((cause) => {
          if (
            closeGeneration !== startCloseGen ||
            pendingClaims.get(input.forwardClaim) !== pending
          ) {
            return new DesktopPinnedTlsError({
              reason: "claim_invalid",
              message: "The pinned TLS pairing session was cancelled before completion.",
              cause,
            });
          }
          const tlsError = pending.consumeHandshakeError();
          if (
            cause._tag === "RemoteEnvironmentAuthFetchError" &&
            tlsError !== undefined &&
            (tlsError.reason === "pq_kem_required" ||
              tlsError.reason === "psk_dhe_ke_required" ||
              ((priorPqBeforeExchange || pending.contextRef.current.pin.pqKem) &&
                tlsError.reason === "tls_handshake_failed"))
          ) {
            return new DesktopPinnedTlsError({
              reason: "pq_kem_required",
              message: tlsError.message,
              cause: tlsError,
            });
          }
          let reason: DesktopPinnedTlsErrorReason = "redeem_failed";
          switch (cause._tag) {
            case "RemoteEnvironmentAuthTimeoutError":
            case "RemoteEnvironmentAuthFetchError":
            case "RemoteEnvironmentAuthInvalidJsonError":
            case "EnvironmentInternalError":
            case "EnvironmentConnectApprovalPendingError":
              reason = "connect_failed";
              break;
            case "RemoteEnvironmentAuthUndeclaredStatusError":
              reason =
                cause.status === 429
                  ? "rate_limited"
                  : cause.status >= 500
                    ? "connect_failed"
                    : "redeem_failed";
              break;
            default:
              reason = "redeem_failed";
              break;
          }
          return new DesktopPinnedTlsError({
            reason,
            message: cause.message,
            cause,
          });
        }),
      );
    }).pipe(
      Effect.onExit(() =>
        Effect.sync(() => {
          pending.redeeming = false;
        }),
      ),
    );

    const sessionId = sessionIdFromToken(access.access_token);
    // Persist pin + pinKey inside main's safeStorage; never expose pinKey to the renderer.
    const persistedPin = yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          // Re-check claim validity under opLock in case finishForwardClaim(claim, false) or closeAll ran in flight.
          if (
            closeGeneration !== startCloseGen ||
            pendingClaims.get(input.forwardClaim) !== pending ||
            pending.redeemed
          ) {
            return yield* new DesktopPinnedTlsError({
              reason: "claim_invalid",
              message: "The pinned TLS pairing session was cancelled before completion.",
            });
          }
          yield* clearPendingDeletionUnlocked(pending.environmentId);
          const currentStored = yield* store
            .getPin(pending.environmentId)
            .pipe(Effect.mapError(mapStoreError));
          const claimContext = pending.contextRef.current;
          const finalPin = claimContext.pin;
          const prevCtx = envContexts.get(pending.environmentId);
          const siblings = unpromotedSiblings(pending.environmentId, pending);
          const priorPqKem =
            (Option.isSome(currentStored) && currentStored.value.pin.pqKem) ||
            anyLivePqKemForEnv(pending.environmentId);
          const effectivePin: StoredTlsPin =
            priorPqKem && !finalPin.pqKem ? { ...finalPin, pqKem: true } : finalPin;
          // Quiesce prevCtx, claimContext, and any classical sibling claims before the single
          // durable savePin when writing a classical pin so none can ratchet or reopen mid-write.
          const quiescedClaim = !effectivePin.pqKem;
          const quiesce = quiescedClaim
            ? quiesceClassicalWrite(
                pending.environmentId,
                prevCtx !== claimContext ? prevCtx : undefined,
                siblings,
              )
            : undefined;
          if (quiescedClaim) {
            pending.state.pqRequiredDuringCommit = false;
            pending.state.committing = true;
            pending.forward.destroyConnections();
            claimContext.destroy();
          }
          const existingBaselineOpt = retainedEntryBaseline.get(pending.environmentId);
          const effectiveBaselineOpt: Option.Option<DesktopPinnedTlsStore.StoredDesktopTlsPinEntry> =
            existingBaselineOpt !== undefined
              ? existingBaselineOpt
              : Option.isSome(currentStored) &&
                  prevCtx?.pin.pqKem === true &&
                  !currentStored.value.pin.pqKem
                ? Option.some({
                    ...currentStored.value,
                    pin: { ...currentStored.value.pin, pqKem: true },
                  })
                : currentStored;
          const committedEntry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry = {
            pin: effectivePin,
            ...(sessionId !== undefined ? { sessionId } : {}),
            ...(access.pinKey !== undefined ? { pinKey: access.pinKey } : {}),
            knownOrigins: [pending.remote.origin],
            ...(pending.keepClaimForCatalogSave
              ? {
                  pendingRollback: {
                    claimId: pending.claim,
                    baseline: Option.isSome(effectiveBaselineOpt)
                      ? DesktopPinnedTlsStore.toRollbackBaseline(effectiveBaselineOpt.value)
                      : null,
                  },
                }
              : {}),
          };
          let persistedEntry = committedEntry;
          const saved = yield* Effect.result(
            store.savePin({
              environmentId: pending.environmentId,
              entry: committedEntry,
              onPersisted: (entry) => {
                persistedEntry = entry;
              },
            }),
          );
          if (Result.isFailure(saved)) {
            const ratchetedDuringCommit =
              pending.state.pqRequiredDuringCommit || quiesce?.didRatchet() === true;
            if (quiesce !== undefined) {
              const basePrevPin = Option.isSome(currentStored)
                ? currentStored.value.pin
                : prevCtx?.pin;
              quiesce.restoreOnFailure(
                ratchetedDuringCommit && basePrevPin !== undefined && !basePrevPin.pqKem
                  ? { ...basePrevPin, pqKem: true }
                  : basePrevPin,
              );
            }
            if (quiescedClaim) {
              const restoredClaimPin: StoredTlsPin =
                ratchetedDuringCommit && !finalPin.pqKem ? { ...finalPin, pqKem: true } : finalPin;
              pending.contextRef.current = buildContextForPin(
                pending.environmentId,
                restoredClaimPin,
                pending.remote.origin,
              );
              pending.state.committing = false;
              pending.state.pqRequiredDuringCommit = false;
            }
            return yield* mapStoreError(saved.failure);
          }
          const ratchetedDuringCommit =
            pending.state.pqRequiredDuringCommit ||
            quiesce?.didRatchet() === true ||
            anyLivePqKemForEnv(pending.environmentId);
          let ratchetPersistFailure: DesktopPinnedTlsStore.DesktopPinnedTlsStoreError | undefined;
          if (ratchetedDuringCommit && !persistedEntry.pin.pqKem) {
            persistedEntry = withPq(persistedEntry, true);
            const ratchetRes = yield* Effect.result(
              markPqKemRatchetedWithOrigins(pending.environmentId, persistedEntry.pin.pin),
            );
            if (Result.isFailure(ratchetRes)) {
              ratchetPersistFailure = ratchetRes.failure;
            } else if (ratchetRes.success.persisted) {
              reconcilePqTasksAfterPersist(pending.environmentId, ratchetRes.success.origins);
            }
          } else if (persistedEntry.pin.pqKem) {
            reconcilePqTasksAfterPersist(
              pending.environmentId,
              persistedEntry.knownOrigins ?? [pending.remote.origin],
            );
          }
          // Any prior queued pendingRollback task belongs to an older claim and is now superseded.
          durableStoreTasks.delete(`pendingRollback:${pending.environmentId}`);
          if (quiescedClaim) {
            pending.state.committing = false;
            pending.state.pqRequiredDuringCommit = false;
          }
          // Snapshot the last retained entry only after savePin succeeds and only before the first
          // unretained claim commits; consecutive unretained claims share that baseline.
          if (
            pending.keepClaimForCatalogSave &&
            !retainedEntryBaseline.has(pending.environmentId)
          ) {
            retainedEntryBaseline.set(
              pending.environmentId,
              Option.isSome(effectiveBaselineOpt) && persistedEntry.pin.pqKem
                ? Option.some(withPq(effectiveBaselineOpt.value, true))
                : effectiveBaselineOpt,
            );
          }
          const promotedContext =
            quiescedClaim || (persistedEntry.pin.pqKem && !claimContext.pin.pqKem)
              ? buildContextForPin(pending.environmentId, persistedEntry.pin, pending.remote.origin)
              : claimContext;
          if (promotedContext !== claimContext) {
            claimContext.destroy();
            pending.contextRef.current = promotedContext;
          }
          pending.committedEntry = persistedEntry;
          pending.committedEpoch = bumpEpoch(pending.environmentId);
          pending.pqPersistPending = ratchetPersistFailure !== undefined;
          lastRollbackEpoch.delete(pending.environmentId);
          if (!pending.keepClaimForCatalogSave) {
            lastRetainedEpoch.set(pending.environmentId, pending.committedEpoch);
            retainedEntryBaseline.delete(pending.environmentId);
            durableStoreTasks.delete(`pendingRollback:${pending.environmentId}`);
          }
          replaceContextForEnvironment(pending.environmentId, promotedContext);
          pending.state.promoted = true;
          quiesce?.restoreSiblings(persistedEntry.pin.pqKem);
          const key = forwardMapKey(pending.environmentId, pending.remote.origin);
          const previousForward = forwards.get(key);
          if (previousForward !== undefined && previousForward !== pending.forward) {
            yield* closeManagedForward(previousForward);
          }
          forwards.set(key, pending.forward);
          pending.redeemed = true;
          if (!pending.keepClaimForCatalogSave) {
            pendingClaims.delete(input.forwardClaim);
          }
          if (ratchetPersistFailure !== undefined) {
            enqueuePqPinTask(pending.environmentId, persistedEntry.pin.pin);
            return yield* mapStoreError(ratchetPersistFailure);
          }
          return promotedContext.pin;
        }),
      ),
    );

    return {
      access_token: access.access_token,
      token_type: access.token_type,
      expires_in: access.expires_in,
      ...(sessionId !== undefined ? { session_id: sessionId } : {}),
      posture: postureOf(persistedPin),
      ...(access.collaborator !== undefined ? { collaborator: access.collaborator } : {}),
    } satisfies DesktopPinnedTlsRedeemPairingResult;
  });

  const rollbackClaimUnlocked = Effect.fn("desktop.pinnedTls.rollbackClaimUnlocked")(function* (
    pending: PendingPairingClaim,
  ) {
    const envId = pending.environmentId;
    const key = forwardMapKey(envId, pending.remote.origin);
    const closePendingForward = Effect.gen(function* () {
      if (forwards.get(key) === pending.forward) {
        forwards.delete(key);
      }
      yield* closeManagedForward(pending.forward);
    });
    if (!pending.redeemed) {
      pendingClaims.delete(pending.claim);
      yield* closePendingForward;
      pending.contextRef.current.destroy();
      return true;
    }
    if (pending.baselineRestoredPin !== undefined) {
      // A prior rollback already restored the baseline on disk and bumped epoch to lastRollbackEpoch;
      // finish persisting pqKem: true onto that baseline (or clean up if a newer retained epoch superseded it).
      const expectedPin = pending.baselineRestoredPin;
      const epoch = currentEpoch(envId);
      if ((lastRetainedEpoch.get(envId) ?? 0) >= epoch && lastRollbackEpoch.get(envId) !== epoch) {
        pending.baselineRestoredPin = undefined;
        pendingClaims.delete(pending.claim);
        yield* closePendingForward;
        if (envContexts.get(envId) !== pending.contextRef.current) {
          pending.contextRef.current.destroy();
        }
        return true;
      }
      const ratchetRes = yield* Effect.result(markPqKemRatchetedWithOrigins(envId, expectedPin));
      if (Result.isFailure(ratchetRes)) {
        return false;
      }
      if (ratchetRes.success.persisted) {
        reconcilePqTasksAfterPersist(
          envId,
          ratchetRes.success.origins,
          `pq:${envId}:${expectedPin}`,
        );
      } else {
        durableStoreTasks.delete(`pq:${envId}:${expectedPin}`);
      }
      pending.baselineRestoredPin = undefined;
      pendingClaims.delete(pending.claim);
      yield* closePendingForward;
      if (envContexts.get(envId) !== pending.contextRef.current) {
        pending.contextRef.current.destroy();
      }
      return true;
    }
    // Only roll back if no newer commit (re-pair, rotation, forget) superseded this claim.
    if (pending.committedEpoch === undefined || currentEpoch(envId) !== pending.committedEpoch) {
      pendingClaims.delete(pending.claim);
      yield* closePendingForward;
      if (envContexts.get(envId) !== pending.contextRef.current) {
        pending.contextRef.current.destroy();
      }
      return true;
    }
    // Catalog save failed or window closed after redemption: roll back to the last retained
    // pin on disk first, preserving any observed PQ KEM ratchet and keeping failed rollbacks retryable.
    const baseline = retainedEntryBaseline.get(envId) ?? Option.none();
    if (Option.isSome(baseline)) {
      const currentStoredRes = yield* Effect.result(store.getPin(envId));
      const prevCtx = envContexts.get(envId);
      const siblings = unpromotedSiblings(envId, pending);
      const preservePq =
        baseline.value.pin.pqKem ||
        pending.committedEntry?.pin.pqKem === true ||
        anyLivePqKemForEnv(envId) ||
        (Result.isSuccess(currentStoredRes) &&
          Option.isSome(currentStoredRes.success) &&
          currentStoredRes.success.value.pin.pqKem);
      const restoredBaseline: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry =
        DesktopPinnedTlsStore.toRollbackBaseline(withPq(baseline.value, preservePq));
      const quiesce = !restoredBaseline.pin.pqKem
        ? quiesceClassicalWrite(envId, prevCtx, siblings)
        : undefined;
      let persistedBaseline = restoredBaseline;
      const restoredRes = yield* Effect.result(
        store.savePin({
          environmentId: envId,
          entry: restoredBaseline,
          preserveKnownOrigins: false,
          onPersisted: (entry) => {
            persistedBaseline = entry;
          },
        }),
      );
      if (Result.isFailure(restoredRes) || !restoredRes.success) {
        quiesce?.restoreOnFailure(prevCtx?.pin);
        const rebuilt = envContexts.get(envId);
        if (rebuilt !== undefined && pending.contextRef.current !== rebuilt) {
          pending.contextRef.current.destroy();
          pending.contextRef.current = rebuilt;
        }
        return false;
      }
      const restoredPin: StoredTlsPin =
        !persistedBaseline.pin.pqKem &&
        (quiesce?.didRatchet() === true || anyLivePqKemForEnv(envId))
          ? { ...persistedBaseline.pin, pqKem: true }
          : persistedBaseline.pin;
      if (restoredPin.pqKem && !persistedBaseline.pin.pqKem) {
        const ratchetRes = yield* Effect.result(
          markPqKemRatchetedWithOrigins(envId, restoredPin.pin),
        );
        if (Result.isFailure(ratchetRes)) {
          // Disk already holds the baseline (not `pending`): bump epoch to `lastRollbackEpoch` and
          // drop `retainedEntryBaseline` so finalizeForwardClaim cannot take the `committedEpoch === epoch`
          // shortcut and must re-write `pending` before `writeCatalog`.
          if (pending.committedEntry !== undefined) {
            pending.committedEntry = withPq(pending.committedEntry, true);
          }
          pending.baselineRestoredPin = restoredPin.pin;
          durableStoreTasks.delete(`pendingRollback:${envId}`);
          retainedEntryBaseline.delete(envId);
          const nextEpoch = bumpEpoch(envId);
          lastRollbackEpoch.set(envId, nextEpoch);
          const pqContext = buildContextForPin(envId, restoredPin);
          replaceContextForEnvironment(envId, pqContext);
          if (pending.contextRef.current !== pqContext) {
            pending.contextRef.current.destroy();
            pending.contextRef.current = pqContext;
          }
          quiesce?.restoreSiblings(true);
          enqueuePqPinTask(envId, restoredPin.pin);
          return false;
        }
        if (ratchetRes.success.persisted) {
          reconcilePqTasksAfterPersist(envId, ratchetRes.success.origins);
        }
      } else if (restoredPin.pqKem) {
        reconcilePqTasksAfterPersist(envId, persistedBaseline.knownOrigins ?? []);
      }
      durableStoreTasks.delete(`pendingRollback:${envId}`);
      pendingClaims.delete(pending.claim);
      if (forwards.get(key) === pending.forward) {
        forwards.delete(key);
      }
      retainedEntryBaseline.delete(envId);
      const nextEpoch = bumpEpoch(envId);
      lastRollbackEpoch.set(envId, nextEpoch);
      const restored = buildContextForPin(envId, restoredPin);
      replaceContextForEnvironment(envId, restored);
      quiesce?.restoreSiblings(restoredPin.pqKem);
      yield* closeManagedForward(pending.forward);
      return true;
    }
    const deletedRes = yield* Effect.result(store.deletePin(envId));
    if (Result.isFailure(deletedRes)) {
      return false;
    }
    durableStoreTasks.delete(`pendingRollback:${envId}`);
    pendingClaims.delete(pending.claim);
    yield* closePendingForward;
    retainedEntryBaseline.delete(envId);
    const nextEpoch = bumpEpoch(envId);
    lastRollbackEpoch.set(envId, nextEpoch);
    replaceContextForEnvironment(envId, null);
    if (!hasAnyPendingClaimForEnv(envId) && !envContexts.has(envId)) {
      clearObservedPqForEnv(envId);
      cancelDurableTasksForEnv(envId);
    }
    return true;
  });

  const retainClaimUnlocked = Effect.fn("desktop.pinnedTls.retainClaimUnlocked")(function* (
    pending: PendingPairingClaim,
  ) {
    if (!pending.redeemed || pending.committedEntry === undefined) {
      yield* rollbackClaimUnlocked(pending);
      return false;
    }
    const envId = pending.environmentId;
    if (
      pending.committedEpoch === undefined ||
      pending.committedEpoch < (lastRetainedEpoch.get(envId) ?? 0)
    ) {
      yield* rollbackClaimUnlocked(pending);
      return false;
    }
    const epoch = currentEpoch(envId);
    const claimRatchetedPq =
      pending.committedEntry.pin.pqKem || pending.contextRef.current.pin.pqKem;
    if (pending.committedEpoch === epoch) {
      if (pending.pqPersistPending) {
        const expectedPin = pending.committedEntry.pin.pin;
        const ratchetRes = yield* Effect.result(markPqKemRatchetedWithOrigins(envId, expectedPin));
        if (Result.isFailure(ratchetRes)) {
          return false;
        }
        pending.pqPersistPending = false;
        if (ratchetRes.success.persisted) {
          reconcilePqTasksAfterPersist(envId, ratchetRes.success.origins);
        }
      }
      const expectedPin = pending.committedEntry.pin.pin;
      const expectedClaimId = pending.claim;
      const ratchetPq =
        pending.committedEntry.pin.pqKem ||
        pending.contextRef.current.pin.pqKem ||
        anyLivePqKemForEnv(envId);
      yield* clearPendingRollbackWithPq({
        environmentId: envId,
        expectedClaimId,
        expectedPin,
        ratchetPq,
      });
      lastRetainedEpoch.set(envId, epoch);
      retainedEntryBaseline.delete(envId);
      lastRollbackEpoch.delete(envId);
      pendingClaims.delete(pending.claim);
      return true;
    }
    if (retainedEntryBaseline.has(envId)) {
      // This claim succeeded while a newer unretained claim sits on top of it: advance
      // the rollback baseline so rolling back the newer claim restores this retained pin,
      // never dropping a PQ KEM ratchet observed on either this claim or the prior baseline.
      const existingBaseline = retainedEntryBaseline.get(envId);
      const preservePq =
        claimRatchetedPq ||
        (existingBaseline !== undefined &&
          Option.isSome(existingBaseline) &&
          existingBaseline.value.pin.pqKem);
      const nextBaselineEntry = withPq(pending.committedEntry, preservePq);
      retainedEntryBaseline.set(envId, Option.some(nextBaselineEntry));
      const diskBaseline = DesktopPinnedTlsStore.toRollbackBaseline(nextBaselineEntry);
      const topClaim = activeTopClaimForEnv(envId);
      const updateInput = {
        environmentId: envId,
        ...(topClaim !== undefined ? { expectedClaimId: topClaim.claim } : {}),
        baseline: diskBaseline,
      };
      const updateRes = yield* Effect.result(store.updatePendingRollbackBaseline(updateInput));
      if (Result.isFailure(updateRes)) {
        enqueueDurableStoreTask(`pendingRollback:${envId}`, envId, () =>
          store.updatePendingRollbackBaseline(updateInput),
        );
      } else {
        durableStoreTasks.delete(`pendingRollback:${envId}`);
      }
      lastRetainedEpoch.set(
        envId,
        Math.max(lastRetainedEpoch.get(envId) ?? 0, pending.committedEpoch),
      );
      pendingClaims.delete(pending.claim);
      return true;
    }
    if (lastRollbackEpoch.get(envId) === epoch) {
      // Only unretained rollback(s) intervened since this claim redeemed: re-apply this
      // retained claim to disk and memory so catalog and pin store stay synchronized,
      // quiescing any outgoing classical contexts and keeping failed restores retryable.
      const storedRes = yield* Effect.result(store.getPin(envId));
      if (Result.isFailure(storedRes)) {
        return false;
      }
      const prevCtx = envContexts.get(envId);
      const siblings = unpromotedSiblings(envId, pending);
      const preservePq =
        claimRatchetedPq ||
        anyLivePqKemForEnv(envId) ||
        (Option.isSome(storedRes.success) && storedRes.success.value.pin.pqKem);
      const restoredEntry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry =
        DesktopPinnedTlsStore.toRollbackBaseline(withPq(pending.committedEntry, preservePq));
      const quiesce = !restoredEntry.pin.pqKem
        ? quiesceClassicalWrite(envId, prevCtx, siblings)
        : undefined;
      let persistedEntry = restoredEntry;
      const savedRes = yield* Effect.result(
        store.savePin({
          environmentId: envId,
          entry: restoredEntry,
          onPersisted: (entry) => {
            persistedEntry = entry;
          },
        }),
      );
      if (Result.isFailure(savedRes) || !savedRes.success) {
        quiesce?.restoreOnFailure(
          Option.isSome(storedRes.success) ? storedRes.success.value.pin : prevCtx?.pin,
        );
        return false;
      }
      pending.baselineRestoredPin = undefined;
      const finalPin: StoredTlsPin =
        !persistedEntry.pin.pqKem && (quiesce?.didRatchet() === true || anyLivePqKemForEnv(envId))
          ? { ...persistedEntry.pin, pqKem: true }
          : persistedEntry.pin;
      if (finalPin.pqKem && !persistedEntry.pin.pqKem) {
        const ratchetRes = yield* Effect.result(markPqKemRatchetedWithOrigins(envId, finalPin.pin));
        if (Result.isFailure(ratchetRes)) {
          pending.committedEntry = withPq(persistedEntry, true);
          const pqContext = buildContextForPin(envId, finalPin);
          replaceContextForEnvironment(envId, pqContext);
          if (pending.contextRef.current !== pqContext) {
            pending.contextRef.current.destroy();
            pending.contextRef.current = pqContext;
          }
          quiesce?.restoreSiblings(true);
          enqueuePqPinTask(envId, finalPin.pin);
          return false;
        }
        if (ratchetRes.success.persisted) {
          reconcilePqTasksAfterPersist(envId, ratchetRes.success.origins);
        }
      } else if (finalPin.pqKem) {
        reconcilePqTasksAfterPersist(envId, persistedEntry.knownOrigins ?? []);
      }
      durableStoreTasks.delete(`pendingRollback:${envId}`);
      pendingClaims.delete(pending.claim);
      const nextEpoch = bumpEpoch(envId);
      lastRetainedEpoch.set(envId, nextEpoch);
      lastRollbackEpoch.delete(envId);
      replaceContextForEnvironment(envId, buildContextForPin(envId, finalPin));
      quiesce?.restoreSiblings(finalPin.pqKem);
      return true;
    }
    yield* rollbackClaimUnlocked(pending);
    return false;
  });

  const finishForwardClaim: DesktopPinnedTlsForward["Service"]["finishForwardClaim"] = Effect.fn(
    "desktop.pinnedTls.finishForwardClaim",
  )(function* (claim, retain) {
    const recovered = yield* Effect.result(ensureRecovered());
    if (Result.isFailure(recovered)) return false;
    return yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          const pending = pendingClaims.get(claim);
          if (pending === undefined) return !retain;
          const cleared = yield* Effect.result(clearPendingDeletionUnlocked(pending.environmentId));
          if (Result.isFailure(cleared)) return false;
          return retain
            ? yield* retainClaimUnlocked(pending)
            : yield* rollbackClaimUnlocked(pending);
        }),
      ),
    );
  });

  const finalizeForwardClaim: DesktopPinnedTlsForward["Service"]["finalizeForwardClaim"] =
    Effect.fn("desktop.pinnedTls.finalizeForwardClaim")(function* <E, R>(
      claim: string,
      writeCatalog: Effect.Effect<boolean | "stored" | "conflict" | "unavailable", E, R>,
    ) {
      const recovered = yield* Effect.result(ensureRecovered());
      if (Result.isFailure(recovered)) {
        return { saved: false, retryable: true };
      }
      return yield* opLock.withPermits(1)(
        Effect.uninterruptible(
          Effect.gen(function* () {
            const pending = pendingClaims.get(claim);
            if (
              pending === undefined ||
              !pending.redeemed ||
              pending.committedEntry === undefined
            ) {
              return { saved: false, retryable: false };
            }
            const envId = pending.environmentId;
            const cleared = yield* Effect.result(clearPendingDeletionUnlocked(envId));
            if (Result.isFailure(cleared)) {
              return { saved: false, retryable: true };
            }
            if (
              pending.committedEpoch === undefined ||
              pending.committedEpoch < (lastRetainedEpoch.get(envId) ?? 0)
            ) {
              // Permanently stale claim superseded by a newer retained epoch: close & reject BEFORE writeCatalog.
              yield* rollbackClaimUnlocked(pending);
              return { saved: false, retryable: false };
            }
            const epoch = currentEpoch(envId);
            const claimRatchetedPq =
              pending.committedEntry.pin.pqKem || pending.contextRef.current.pin.pqKem;

            if (pending.committedEpoch === epoch || retainedEntryBaseline.has(envId)) {
              const isTopClaim = pending.committedEpoch === epoch;
              if (isTopClaim && pending.pqPersistPending) {
                const expectedPin = pending.committedEntry.pin.pin;
                const ratchetRes = yield* Effect.result(
                  markPqKemRatchetedWithOrigins(envId, expectedPin),
                );
                if (Result.isFailure(ratchetRes)) {
                  return { saved: false, retryable: true };
                }
                pending.pqPersistPending = false;
                if (ratchetRes.success.persisted) {
                  reconcilePqTasksAfterPersist(envId, ratchetRes.success.origins);
                }
              }
              let stagedSiblingPlan:
                | {
                    readonly nextBaselineEntry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry;
                    readonly diskBaseline: DesktopPinnedTlsStore.StoredDesktopTlsRollbackBaseline;
                    readonly topClaimId: string | undefined;
                  }
                | undefined;
              if (!isTopClaim) {
                // Stage sibling claim A onto top claim B's `pendingRollback.stagedBaselines` BEFORE
                // `writeCatalog` so a crash between `writeCatalog` and `updatePendingRollbackBaseline`
                // reconciles against the catalog and restores A instead of pre-A.
                const existingBaseline = retainedEntryBaseline.get(envId);
                const preservePq =
                  claimRatchetedPq ||
                  (existingBaseline !== undefined &&
                    Option.isSome(existingBaseline) &&
                    existingBaseline.value.pin.pqKem);
                const nextBaselineEntry = withPq(pending.committedEntry, preservePq);
                const diskBaseline = DesktopPinnedTlsStore.toRollbackBaseline(nextBaselineEntry);
                const topClaim = activeTopClaimForEnv(envId);
                if (topClaim !== undefined) {
                  const stageRes = yield* Effect.result(
                    store.stagePendingRollbackBaseline({
                      environmentId: envId,
                      expectedClaimId: topClaim.claim,
                      baseline: diskBaseline,
                    }),
                  );
                  if (Result.isFailure(stageRes)) {
                    return { saved: false, retryable: true };
                  }
                }
                stagedSiblingPlan = {
                  nextBaselineEntry,
                  diskBaseline,
                  topClaimId: topClaim?.claim,
                };
              }
              const writeResult = yield* Effect.result(writeCatalog);
              if (
                Result.isSuccess(writeResult) &&
                (writeResult.success === true || writeResult.success === "stored")
              ) {
                if (isTopClaim) {
                  const expectedPin = pending.committedEntry.pin.pin;
                  const expectedClaimId = pending.claim;
                  const ratchetPq =
                    pending.committedEntry.pin.pqKem ||
                    pending.contextRef.current.pin.pqKem ||
                    anyLivePqKemForEnv(envId);
                  yield* clearPendingRollbackWithPq({
                    environmentId: envId,
                    expectedClaimId,
                    expectedPin,
                    ratchetPq,
                  });
                  lastRetainedEpoch.set(envId, epoch);
                  retainedEntryBaseline.delete(envId);
                  lastRollbackEpoch.delete(envId);
                  pendingClaims.delete(claim);
                } else if (stagedSiblingPlan !== undefined) {
                  retainedEntryBaseline.set(
                    envId,
                    Option.some(stagedSiblingPlan.nextBaselineEntry),
                  );
                  const updateInput = {
                    environmentId: envId,
                    ...(stagedSiblingPlan.topClaimId !== undefined
                      ? { expectedClaimId: stagedSiblingPlan.topClaimId }
                      : {}),
                    baseline: stagedSiblingPlan.diskBaseline,
                  };
                  const updateRes = yield* Effect.result(
                    store.updatePendingRollbackBaseline(updateInput),
                  );
                  if (Result.isFailure(updateRes)) {
                    enqueueDurableStoreTask(`pendingRollback:${envId}`, envId, () =>
                      store.updatePendingRollbackBaseline(updateInput),
                    );
                  } else {
                    durableStoreTasks.delete(`pendingRollback:${envId}`);
                  }
                  lastRetainedEpoch.set(
                    envId,
                    Math.max(lastRetainedEpoch.get(envId) ?? 0, pending.committedEpoch),
                  );
                  pendingClaims.delete(claim);
                }
                return { saved: true, retryable: false };
              }
              if (Result.isSuccess(writeResult) && writeResult.success === "conflict") {
                // CAS conflict: keep the claim and its pendingRollback marker intact so the
                // renderer can re-read the merged catalog and retry with the same claim token.
                return { saved: false, retryable: true, conflict: true };
              }
              const rolledBack = yield* rollbackClaimUnlocked(pending);
              if (Result.isFailure(writeResult)) {
                return yield* Effect.fail(writeResult.failure);
              }
              return { saved: false, retryable: !rolledBack };
            }

            if (lastRollbackEpoch.get(envId) === epoch) {
              // Restore the claim's pin to disk WITH a `pendingRollback` marker BEFORE writing the
              // catalog so a crash before `writeCatalog` rolls back and a crash after `writeCatalog`
              // reconciles via the committed catalog session.
              const storedRes = yield* Effect.result(store.getPin(envId));
              if (Result.isFailure(storedRes)) {
                return { saved: false, retryable: true };
              }
              const preRestoreStored = storedRes.success;
              const prevCtx = envContexts.get(envId);
              const siblings = unpromotedSiblings(envId, pending);
              const preservePq =
                claimRatchetedPq ||
                anyLivePqKemForEnv(envId) ||
                (Option.isSome(preRestoreStored) && preRestoreStored.value.pin.pqKem);
              const preRestoreBaseline = Option.isSome(preRestoreStored)
                ? DesktopPinnedTlsStore.toRollbackBaseline(
                    withPq(preRestoreStored.value, preservePq),
                  )
                : null;
              const restoredEntry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry = {
                ...DesktopPinnedTlsStore.toRollbackBaseline(
                  withPq(pending.committedEntry, preservePq),
                ),
                pendingRollback: {
                  claimId: pending.claim,
                  baseline: preRestoreBaseline,
                },
              };
              const quiesce = !restoredEntry.pin.pqKem
                ? quiesceClassicalWrite(envId, prevCtx, siblings)
                : undefined;
              let persistedEntry = restoredEntry;
              const savedRes = yield* Effect.result(
                store.savePin({
                  environmentId: envId,
                  entry: restoredEntry,
                  onPersisted: (entry) => {
                    persistedEntry = entry;
                  },
                }),
              );
              if (Result.isFailure(savedRes) || !savedRes.success) {
                quiesce?.restoreOnFailure(
                  Option.isSome(preRestoreStored) ? preRestoreStored.value.pin : prevCtx?.pin,
                );
                return { saved: false, retryable: true };
              }
              pending.baselineRestoredPin = undefined;
              durableStoreTasks.delete(`pendingRollback:${envId}`);
              if (quiesce !== undefined && quiesce.didRatchet() && !persistedEntry.pin.pqKem) {
                const pqPin: StoredTlsPin = { ...persistedEntry.pin, pqKem: true };
                const ratchetRes = yield* Effect.result(
                  markPqKemRatchetedWithOrigins(envId, pqPin.pin),
                );
                if (Result.isFailure(ratchetRes)) {
                  // Do not write catalog until pqKem: true is durable; expose as active unretained
                  // commit so either retry-save or cancel-rollback handles disk cleanly.
                  pending.committedEntry = withPq(persistedEntry, true);
                  pending.committedEpoch = bumpEpoch(envId);
                  pending.pqPersistPending = true;
                  lastRollbackEpoch.delete(envId);
                  retainedEntryBaseline.set(
                    envId,
                    Option.isSome(preRestoreStored)
                      ? Option.some(withPq(preRestoreStored.value, true))
                      : Option.none(),
                  );
                  const pqContext = buildContextForPin(envId, pqPin);
                  replaceContextForEnvironment(envId, pqContext);
                  if (pending.contextRef.current !== pqContext) {
                    pending.contextRef.current.destroy();
                    pending.contextRef.current = pqContext;
                  }
                  quiesce.restoreSiblings(true);
                  enqueuePqPinTask(envId, pqPin.pin);
                  return { saved: false, retryable: true };
                }
                persistedEntry = withPq(persistedEntry, true);
                if (ratchetRes.success.persisted) {
                  reconcilePqTasksAfterPersist(envId, ratchetRes.success.origins);
                }
              }
              const writeResult = yield* Effect.result(writeCatalog);
              if (
                Result.isSuccess(writeResult) &&
                (writeResult.success === true || writeResult.success === "stored")
              ) {
                pendingClaims.delete(claim);
                const nextEpoch = bumpEpoch(envId);
                lastRetainedEpoch.set(envId, nextEpoch);
                lastRollbackEpoch.delete(envId);
                const expectedClaimId = pending.claim;
                const expectedPin = persistedEntry.pin.pin;
                const ratchetOnClear =
                  persistedEntry.pin.pqKem ||
                  quiesce?.didRatchet() === true ||
                  anyLivePqKemForEnv(envId);
                const clearedWithPq = yield* clearPendingRollbackWithPq({
                  environmentId: envId,
                  expectedClaimId,
                  expectedPin,
                  ratchetPq: ratchetOnClear,
                });
                const diskHasPq = persistedEntry.pin.pqKem || (ratchetOnClear && clearedWithPq);
                const finalPin: StoredTlsPin =
                  !diskHasPq && (quiesce?.didRatchet() === true || anyLivePqKemForEnv(envId))
                    ? { ...persistedEntry.pin, pqKem: true }
                    : diskHasPq && !persistedEntry.pin.pqKem
                      ? { ...persistedEntry.pin, pqKem: true }
                      : persistedEntry.pin;
                if (finalPin.pqKem && !diskHasPq) {
                  yield* persistPqRatchetBestEffort(envId, finalPin.pin);
                } else if (finalPin.pqKem) {
                  reconcilePqTasksAfterPersist(
                    envId,
                    persistedEntry.knownOrigins ?? [pending.remote.origin],
                  );
                }
                replaceContextForEnvironment(
                  envId,
                  buildContextForPin(envId, finalPin, pending.remote.origin),
                );
                quiesce?.restoreSiblings(finalPin.pqKem);
                return { saved: true, retryable: false };
              }
              if (Result.isSuccess(writeResult) && writeResult.success === "conflict") {
                // CAS conflict after restoring the pin with pendingRollback: promote to an active
                // unretained commit so the renderer's CAS retry enters the fast commit branch without
                // reverting/re-writing disk, while abandonment still rolls back to preRestoreStored.
                const conflictHasPq =
                  persistedEntry.pin.pqKem ||
                  quiesce?.didRatchet() === true ||
                  anyLivePqKemForEnv(envId);
                const conflictPin: StoredTlsPin =
                  conflictHasPq && !persistedEntry.pin.pqKem
                    ? { ...persistedEntry.pin, pqKem: true }
                    : persistedEntry.pin;
                let conflictPqPending = false;
                if (conflictPin.pqKem && !persistedEntry.pin.pqKem) {
                  const ratchetRes = yield* Effect.result(
                    markPqKemRatchetedWithOrigins(envId, conflictPin.pin),
                  );
                  if (Result.isFailure(ratchetRes)) {
                    conflictPqPending = true;
                    enqueuePqPinTask(envId, conflictPin.pin);
                  } else if (ratchetRes.success.persisted) {
                    reconcilePqTasksAfterPersist(envId, ratchetRes.success.origins);
                  }
                }
                pending.committedEntry = withPq(persistedEntry, conflictPin.pqKem);
                pending.committedEpoch = bumpEpoch(envId);
                pending.pqPersistPending = conflictPqPending;
                lastRollbackEpoch.delete(envId);
                retainedEntryBaseline.set(
                  envId,
                  Option.isSome(preRestoreStored)
                    ? Option.some(withPq(preRestoreStored.value, conflictPin.pqKem))
                    : Option.none(),
                );
                const conflictContext = buildContextForPin(
                  envId,
                  conflictPin,
                  pending.remote.origin,
                );
                replaceContextForEnvironment(envId, conflictContext);
                if (pending.contextRef.current !== conflictContext) {
                  pending.contextRef.current.destroy();
                  pending.contextRef.current = conflictContext;
                }
                quiesce?.restoreSiblings(conflictPin.pqKem);
                return { saved: false, retryable: true, conflict: true };
              }
              // Catalog write failed after pin restore succeeded: revert disk & memory to pre-restore
              // identity/session fields while preserving any observed PQ KEM ratchet.
              const observedPq =
                persistedEntry.pin.pqKem ||
                quiesce?.didRatchet() === true ||
                prevCtx?.pin.pqKem === true;
              let reverted = false;
              let revertedContextPin: StoredTlsPin | undefined;
              if (Option.isSome(preRestoreStored)) {
                const revertTarget: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry =
                  DesktopPinnedTlsStore.toRollbackBaseline(
                    withPq(preRestoreStored.value, observedPq),
                  );
                let rolledBackEntry = revertTarget;
                const revertRes = yield* Effect.result(
                  store.savePin({
                    environmentId: envId,
                    entry: revertTarget,
                    preserveKnownOrigins: false,
                    onPersisted: (entry) => {
                      rolledBackEntry = entry;
                    },
                  }),
                );
                reverted = Result.isSuccess(revertRes) && revertRes.success;
                if (reverted) {
                  const finalRevertedPin: StoredTlsPin =
                    (observedPq || quiesce?.didRatchet() === true) && !rolledBackEntry.pin.pqKem
                      ? { ...rolledBackEntry.pin, pqKem: true }
                      : rolledBackEntry.pin;
                  if (finalRevertedPin.pqKem && !rolledBackEntry.pin.pqKem) {
                    const ratchetRes = yield* Effect.result(
                      markPqKemRatchetedWithOrigins(envId, finalRevertedPin.pin),
                    );
                    if (Result.isFailure(ratchetRes)) {
                      reverted = false;
                      revertedContextPin = finalRevertedPin;
                      enqueuePqPinTask(envId, finalRevertedPin.pin);
                    } else if (ratchetRes.success.persisted) {
                      reconcilePqTasksAfterPersist(envId, ratchetRes.success.origins);
                    }
                  } else if (finalRevertedPin.pqKem) {
                    reconcilePqTasksAfterPersist(envId, rolledBackEntry.knownOrigins ?? []);
                  }
                  if (reverted) {
                    replaceContextForEnvironment(
                      envId,
                      buildContextForPin(envId, finalRevertedPin),
                    );
                    quiesce?.restoreSiblings(finalRevertedPin.pqKem);
                  }
                }
              } else {
                const revertRes = yield* Effect.result(store.deletePin(envId));
                reverted = Result.isSuccess(revertRes);
                if (reverted) {
                  replaceContextForEnvironment(envId, null);
                  quiesce?.restoreSiblings(observedPq || quiesce?.didRatchet() === true);
                }
              }
              if (reverted) {
                durableStoreTasks.delete(`pendingRollback:${envId}`);
                pendingClaims.delete(claim);
                const key = forwardMapKey(envId, pending.remote.origin);
                if (forwards.get(key) === pending.forward) {
                  forwards.delete(key);
                }
                yield* closeManagedForward(pending.forward);
                if (envContexts.get(envId) !== pending.contextRef.current) {
                  pending.contextRef.current.destroy();
                }
                if (
                  Option.isNone(preRestoreStored) &&
                  !hasAnyPendingClaimForEnv(envId) &&
                  !envContexts.has(envId)
                ) {
                  clearObservedPqForEnv(envId);
                  cancelDurableTasksForEnv(envId);
                }
              } else if (revertedContextPin !== undefined) {
                // Disk already holds preRestoreStored; only markPqKemRatcheted failed after
                // a concurrent PQ ratchet during revert. Keep lastRollbackEpoch intact so a retry
                // of finalizeForwardClaim re-writes pending.committedEntry (with pqKem: true)
                // before writeCatalog, while the durable task persists pqKem: true onto baseline.
                pending.committedEntry = withPq(persistedEntry, true);
                pending.baselineRestoredPin = revertedContextPin.pin;
                replaceContextForEnvironment(envId, buildContextForPin(envId, revertedContextPin));
                quiesce?.restoreSiblings(true);
              } else {
                const finalPersistedPin: StoredTlsPin =
                  (observedPq || quiesce?.didRatchet() === true) && !persistedEntry.pin.pqKem
                    ? { ...persistedEntry.pin, pqKem: true }
                    : persistedEntry.pin;
                let persistPending = false;
                if (finalPersistedPin.pqKem && !persistedEntry.pin.pqKem) {
                  const ratchetRes = yield* Effect.result(
                    markPqKemRatchetedWithOrigins(envId, finalPersistedPin.pin),
                  );
                  if (Result.isFailure(ratchetRes)) {
                    persistPending = true;
                    enqueuePqPinTask(envId, finalPersistedPin.pin);
                  } else if (ratchetRes.success.persisted) {
                    reconcilePqTasksAfterPersist(envId, ratchetRes.success.origins);
                  }
                }
                pending.committedEntry = withPq(persistedEntry, finalPersistedPin.pqKem);
                pending.committedEpoch = bumpEpoch(envId);
                pending.pqPersistPending = persistPending;
                lastRollbackEpoch.delete(envId);
                retainedEntryBaseline.set(
                  envId,
                  Option.isSome(preRestoreStored)
                    ? Option.some(withPq(preRestoreStored.value, finalPersistedPin.pqKem))
                    : Option.none(),
                );
                const rebuilt = buildContextForPin(envId, finalPersistedPin);
                replaceContextForEnvironment(envId, rebuilt);
                if (pending.contextRef.current !== rebuilt) {
                  pending.contextRef.current.destroy();
                  pending.contextRef.current = rebuilt;
                }
                quiesce?.restoreSiblings(finalPersistedPin.pqKem);
              }
              if (Result.isFailure(writeResult)) {
                return yield* Effect.fail(writeResult.failure);
              }
              return { saved: false, retryable: !reverted };
            }

            // Stale claim superseded by a newer retained claim: close & refuse BEFORE writing catalog.
            yield* rollbackClaimUnlocked(pending);
            return { saved: false, retryable: false };
          }),
        ),
      );
    });

  const ensureForward: DesktopPinnedTlsForward["Service"]["ensureForward"] = Effect.fn(
    "desktop.pinnedTls.ensureForward",
  )(function* (input) {
    const startCloseGen = closeGeneration;
    const startForgetSeq = forgetSeq;
    const remote = parseRemoteHttpOrigin(input.remoteHttpBaseUrl);
    if (remote === null) {
      return yield* new DesktopPinnedTlsError({
        reason: "invalid_url",
        message: `Pinned TLS forward requires an http:// address, got ${input.remoteHttpBaseUrl}.`,
      });
    }
    yield* ensureRecovered();
    yield* ensurePendingDeletionCleared(input.environmentId);
    const existingResult = yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          if (closeGeneration !== startCloseGen || isClosing() || !startupRecoveryComplete) {
            return yield* new DesktopPinnedTlsError({
              reason: "connect_failed",
              message: "Pinned TLS forward was closed before connecting.",
            });
          }
          if ((envForgetSeq.get(input.environmentId) ?? 0) > startForgetSeq) {
            return yield* new DesktopPinnedTlsError({
              reason: "pin_missing",
              message: `Environment ${input.environmentId} was forgotten before connecting.`,
            });
          }
          yield* clearPendingDeletionUnlocked(input.environmentId);
          const startEpoch = currentEpoch(input.environmentId);
          const storedOpt = yield* store
            .getPin(input.environmentId)
            .pipe(Effect.mapError(mapStoreError));
          if (Option.isSome(storedOpt)) {
            if (storedOpt.value.knownOrigins?.includes(remote.origin) !== true) {
              yield* store
                .recordKnownOrigin({ environmentId: input.environmentId, origin: remote.origin })
                .pipe(Effect.mapError(mapStoreError));
            }
            const effectivePin = pinWithLivePq(input.environmentId, storedOpt.value.pin);
            const managed = yield* ensureManagedForward(input.environmentId, remote, effectivePin);
            const ctx = envContexts.get(input.environmentId);
            return {
              _tag: "Ready" as const,
              result: {
                localHttpBaseUrl: managed.localHttpBaseUrl,
                localWsBaseUrl: managed.localWsBaseUrl,
                posture: postureOf(ctx?.pin ?? effectivePin),
              } satisfies DesktopPinnedTlsEnsureForwardResult,
            };
          }
          if (input.bearerToken === undefined) {
            return yield* new DesktopPinnedTlsError({
              reason: "pin_missing",
              message: `No pinned TLS certificate is stored for environment ${input.environmentId}. Re-add the environment to pair again.`,
            });
          }
          return { _tag: "NeedsUpgrade" as const, startEpoch, bearerToken: input.bearerToken };
        }),
      ),
    );
    if (existingResult._tag === "Ready") {
      return existingResult.result;
    }

    // Run legacy token-claims network bootstrap outside opLock so slow hosts never stall other envs,
    // then always re-acquire opLock (even on failure) so a concurrent pairing cannot downgrade to HTTP.
    const upgradeResult = yield* bootstrapKeyPin({
      baseUrl: remote.origin,
      credential: { kind: "token-claims", sessionToken: existingResult.bearerToken },
      expectedEnvironmentId: input.environmentId,
      ...(anyLivePqKemForEnv(input.environmentId) ? { requirePqKem: true } : {}),
      ...(options.supportedAlgorithms !== undefined
        ? { supportedAlgorithms: options.supportedAlgorithms }
        : {}),
      ...(options.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: options.ecdhCurveOverride }
        : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      onBeforeSendRequest: Effect.fn("desktop.pinnedTls.ensureForward.beforeSendRequest")(
        function* (info) {
          if (!info.pqKem && anyLivePqKemForEnv(input.environmentId)) {
            return yield* new PinnedTlsError({
              reason: "pq_kem_required",
              message:
                "This environment previously negotiated post-quantum key exchange and will not downgrade to classical ECDHE. Remove the environment to re-pair.",
            });
          }
        },
      ),
    }).pipe(Effect.result);

    const upgradeObservedPq = Result.isSuccess(upgradeResult) && upgradeResult.success.pin.pqKem;
    const upgradeFallbackEntry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry | undefined =
      upgradeObservedPq
        ? {
            pin: upgradeResult.success.pin,
            knownOrigins: [remote.origin],
          }
        : undefined;
    if (
      upgradeFallbackEntry !== undefined &&
      (closeGeneration === startCloseGen || isClosing()) &&
      !pendingDeletions.has(input.environmentId) &&
      (envForgetSeq.get(input.environmentId) ?? 0) <= startForgetSeq
    ) {
      recordObservedPqForEnv(input.environmentId, {
        origin: remote.origin,
        persistLiveToDisk: false,
      });
      enqueuePqInitTask(input.environmentId, upgradeFallbackEntry, {
        startRetryLoop: closeGeneration === startCloseGen && !isClosing(),
      });
    }

    return yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          if (closeGeneration !== startCloseGen || isClosing() || !startupRecoveryComplete) {
            return yield* new DesktopPinnedTlsError({
              reason: "connect_failed",
              message: "Pinned TLS forward was closed while upgrading to pinned TLS.",
            });
          }
          if ((envForgetSeq.get(input.environmentId) ?? 0) > startForgetSeq) {
            return yield* new DesktopPinnedTlsError({
              reason: "pin_missing",
              message: `Environment ${input.environmentId} was forgotten while upgrading to pinned TLS.`,
            });
          }
          yield* clearPendingDeletionUnlocked(input.environmentId);
          if (upgradeFallbackEntry !== undefined) {
            recordObservedPqForEnv(input.environmentId, {
              origin: remote.origin,
              persistLiveToDisk: false,
            });
            enqueuePqInitTask(input.environmentId, upgradeFallbackEntry);
          }
          const latestOpt = yield* store
            .getPin(input.environmentId)
            .pipe(Effect.mapError(mapStoreError));
          let effectivePin: StoredTlsPin;
          if (Option.isSome(latestOpt)) {
            // Another pairing or sync installed a pin while we probed; always use it (never downgrade).
            const stored = latestOpt.value;
            if (upgradeObservedPq) {
              yield* persistPqRatchetBestEffort(input.environmentId, stored.pin.pin);
            }
            if (stored.knownOrigins?.includes(remote.origin) !== true) {
              yield* store
                .recordKnownOrigin({ environmentId: input.environmentId, origin: remote.origin })
                .pipe(Effect.mapError(mapStoreError));
            }
            effectivePin = pinWithLivePq(input.environmentId, stored.pin);
          } else if (Result.isFailure(upgradeResult)) {
            const mappedReason = mapPinnedTlsErrorReason(upgradeResult.failure);
            if (anyLivePqKemForEnv(input.environmentId) && mappedReason === "old_server") {
              return yield* new DesktopPinnedTlsError({
                reason: "pq_kem_required",
                message:
                  "This environment previously negotiated post-quantum key exchange and will not downgrade to plaintext HTTP. Remove the environment to re-pair.",
                cause: upgradeResult.failure,
              });
            }
            if (currentEpoch(input.environmentId) !== existingResult.startEpoch) {
              return yield* new DesktopPinnedTlsError({
                reason: "pin_missing",
                message: `Environment ${input.environmentId} changed while upgrading to pinned TLS.`,
              });
            }
            return yield* new DesktopPinnedTlsError({
              reason:
                anyLivePqKemForEnv(input.environmentId) &&
                upgradeResult.failure.reason === "tls_handshake_failed"
                  ? "pq_kem_required"
                  : mappedReason,
              message: upgradeResult.failure.message,
              cause: upgradeResult.failure,
            });
          } else if (currentEpoch(input.environmentId) !== existingResult.startEpoch) {
            return yield* new DesktopPinnedTlsError({
              reason: "pin_missing",
              message: `Environment ${input.environmentId} was removed while upgrading to pinned TLS.`,
            });
          } else if (!upgradeResult.success.pin.pqKem && anyLivePqKemForEnv(input.environmentId)) {
            return yield* new DesktopPinnedTlsError({
              reason: "pq_kem_required",
              message:
                "This environment previously negotiated post-quantum key exchange and will not downgrade to classical ECDHE. Remove the environment to re-pair.",
            });
          } else {
            // Token-claims upgrade never receives a pinKey.
            const prevCtx = envContexts.get(input.environmentId);
            const siblings = unpromotedSiblings(input.environmentId);
            const quiesce = !upgradeResult.success.pin.pqKem
              ? quiesceClassicalWrite(input.environmentId, prevCtx, siblings)
              : undefined;
            let persistedEntry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry = {
              pin: upgradeResult.success.pin,
              knownOrigins: [remote.origin],
            };
            const saveRes = yield* Effect.result(
              store.savePin({
                environmentId: input.environmentId,
                entry: persistedEntry,
                onPersisted: (entry) => {
                  persistedEntry = entry;
                },
              }),
            );
            if (Result.isFailure(saveRes)) {
              quiesce?.restoreOnFailure(prevCtx?.pin);
              return yield* mapStoreError(saveRes.failure);
            }
            const nextEpoch = bumpEpoch(input.environmentId);
            lastRetainedEpoch.set(input.environmentId, nextEpoch);
            retainedEntryBaseline.delete(input.environmentId);
            lastRollbackEpoch.delete(input.environmentId);
            const finalPin: StoredTlsPin =
              !persistedEntry.pin.pqKem &&
              (quiesce?.didRatchet() === true || anyLivePqKemForEnv(input.environmentId))
                ? { ...persistedEntry.pin, pqKem: true }
                : persistedEntry.pin;
            if (finalPin.pqKem && !persistedEntry.pin.pqKem) {
              yield* persistPqRatchetBestEffort(input.environmentId, finalPin.pin);
            } else if (finalPin.pqKem) {
              reconcilePqTasksAfterPersist(
                input.environmentId,
                persistedEntry.knownOrigins ?? [remote.origin],
              );
            }
            replaceContextForEnvironment(
              input.environmentId,
              buildContextForPin(input.environmentId, finalPin, remote.origin),
            );
            quiesce?.restoreSiblings(finalPin.pqKem);
            effectivePin = finalPin;
          }
          const managed = yield* ensureManagedForward(input.environmentId, remote, effectivePin);
          const ctx = envContexts.get(input.environmentId);
          return {
            localHttpBaseUrl: managed.localHttpBaseUrl,
            localWsBaseUrl: managed.localWsBaseUrl,
            posture: postureOf(ctx?.pin ?? effectivePin),
          } satisfies DesktopPinnedTlsEnsureForwardResult;
        }),
      ),
    );
  });

  const ensureTrustedForward: DesktopPinnedTlsForward["Service"]["ensureTrustedForward"] =
    Effect.fn("desktop.pinnedTls.ensureTrustedForward")(function* (input) {
      const startCloseGen = closeGeneration;
      const startForgetSeq = forgetSeq;
      const remote = parseRemoteHttpOrigin(input.remoteHttpBaseUrl);
      if (remote === null) {
        return yield* new DesktopPinnedTlsError({
          reason: "invalid_url",
          message: `Pinned TLS forward requires an http:// address, got ${input.remoteHttpBaseUrl}.`,
        });
      }
      const capabilities = detectNodeTlsCapabilities();
      const supportedAlgorithms = canonicalizeTlsAlgorithms(
        options.supportedAlgorithms ?? capabilities.supportedAlgorithms,
      );
      const targetAlg = highestMutualTlsAlgorithm(
        supportedAlgorithms,
        input.reportedPins.map((entry) => entry.alg),
      );
      const targetReported =
        targetAlg !== undefined
          ? input.reportedPins.find((entry) => entry.alg === targetAlg)
          : undefined;
      if (targetAlg === undefined || targetReported === undefined) {
        return yield* new DesktopPinnedTlsError({
          reason: "certificate_rejected",
          message:
            "No mutually supported TLS identity algorithm was reported by the remote server.",
        });
      }

      yield* ensureRecovered();
      yield* ensurePendingDeletionCleared(input.environmentId);

      const initial = yield* opLock.withPermits(1)(
        Effect.uninterruptible(
          Effect.gen(function* () {
            if (closeGeneration !== startCloseGen || isClosing() || !startupRecoveryComplete) {
              return yield* new DesktopPinnedTlsError({
                reason: "connect_failed",
                message: "Pinned TLS forward was closed before connecting.",
              });
            }
            if ((envForgetSeq.get(input.environmentId) ?? 0) > startForgetSeq) {
              return yield* new DesktopPinnedTlsError({
                reason: "pin_missing",
                message: `Environment ${input.environmentId} was forgotten before connecting.`,
              });
            }
            yield* clearPendingDeletionUnlocked(input.environmentId);
            const storedOpt = yield* store
              .getPin(input.environmentId)
              .pipe(Effect.mapError(mapStoreError));
            if (Option.isSome(storedOpt)) {
              const stored = storedOpt.value;
              if (isAlgorithmDowngrade(stored.pin.alg, targetAlg)) {
                return yield* new DesktopPinnedTlsError({
                  reason: "algorithm_downgrade",
                  message: `Remote server reported ${targetAlg}, which downgrades pinned ${stored.pin.alg}.`,
                });
              }
              if (stored.pin.alg === targetAlg && stored.pin.pin === targetReported.pin) {
                const effectivePin = pinWithLivePq(input.environmentId, stored.pin);
                const managed = yield* ensureManagedForward(
                  input.environmentId,
                  remote,
                  effectivePin,
                );
                const ctx = envContexts.get(input.environmentId);
                return {
                  _tag: "Ready" as const,
                  result: {
                    localHttpBaseUrl: managed.localHttpBaseUrl,
                    localWsBaseUrl: managed.localWsBaseUrl,
                    posture: postureOf(ctx?.pin ?? effectivePin),
                  } satisfies DesktopPinnedTlsEnsureForwardResult,
                };
              }
            }
            return {
              _tag: "NeedsProbe" as const,
              requirePqKem:
                (Option.isSome(storedOpt) && storedOpt.value.pin.pqKem) ||
                anyLivePqKemForEnv(input.environmentId),
            };
          }),
        ),
      );
      if (initial._tag === "Ready") {
        return initial.result;
      }

      const verified = yield* fetchAndVerifyLearnedPin({
        baseUrl: remote.origin,
        reportedPins: [targetReported],
        requirePqKem: initial.requirePqKem,
        supportedAlgorithms: [targetAlg],
        ...(options.ecdhCurveOverride !== undefined
          ? { ecdhCurveOverride: options.ecdhCurveOverride }
          : {}),
        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      }).pipe(
        Effect.mapError(
          (cause) =>
            new DesktopPinnedTlsError({
              reason: mapPinnedTlsErrorReason(cause),
              message: cause.message,
              cause,
            }),
        ),
      );

      if (
        verified.pqKem &&
        (closeGeneration === startCloseGen || isClosing()) &&
        !pendingDeletions.has(input.environmentId) &&
        (envForgetSeq.get(input.environmentId) ?? 0) <= startForgetSeq
      ) {
        recordObservedPqForEnv(input.environmentId, { persistLiveToDisk: false });
        const startRetryLoop = closeGeneration === startCloseGen && !isClosing();
        enqueuePqInitTask(input.environmentId, { pin: verified }, { startRetryLoop });
      }

      return yield* opLock.withPermits(1)(
        Effect.uninterruptible(
          Effect.gen(function* () {
            if (closeGeneration !== startCloseGen || isClosing() || !startupRecoveryComplete) {
              return yield* new DesktopPinnedTlsError({
                reason: "connect_failed",
                message: "Pinned TLS forward was closed while verifying trusted TLS pin.",
              });
            }
            if ((envForgetSeq.get(input.environmentId) ?? 0) > startForgetSeq) {
              return yield* new DesktopPinnedTlsError({
                reason: "pin_missing",
                message: `Environment ${input.environmentId} was forgotten while verifying trusted TLS pin.`,
              });
            }
            yield* clearPendingDeletionUnlocked(input.environmentId);
            if (verified.pqKem) {
              recordObservedPqForEnv(input.environmentId, { persistLiveToDisk: false });
              enqueuePqInitTask(input.environmentId, { pin: verified });
            }
            const latestOpt = yield* store
              .getPin(input.environmentId)
              .pipe(Effect.mapError(mapStoreError));
            if (
              !verified.pqKem &&
              (anyLivePqKemForEnv(input.environmentId) ||
                (Option.isSome(latestOpt) && latestOpt.value.pin.pqKem))
            ) {
              return yield* new DesktopPinnedTlsError({
                reason: "pq_kem_required",
                message:
                  "This environment previously negotiated post-quantum key exchange and will not downgrade to classical ECDHE.",
              });
            }
            if (
              Option.isSome(latestOpt) &&
              isAlgorithmDowngrade(latestOpt.value.pin.alg, verified.alg)
            ) {
              return yield* new DesktopPinnedTlsError({
                reason: "algorithm_downgrade",
                message: `Remote server reported ${verified.alg}, which downgrades pinned ${latestOpt.value.pin.alg}.`,
              });
            }
            let effectivePin: StoredTlsPin;
            if (
              Option.isSome(latestOpt) &&
              latestOpt.value.pin.alg === verified.alg &&
              latestOpt.value.pin.pin === verified.pin
            ) {
              const stored = latestOpt.value;
              if (verified.pqKem && !stored.pin.pqKem) {
                yield* persistPqRatchetBestEffort(input.environmentId, stored.pin.pin);
              }
              effectivePin = pinWithLivePq(
                input.environmentId,
                verified.pqKem ? { ...stored.pin, pqKem: true } : stored.pin,
              );
            } else {
              const prevCtx = envContexts.get(input.environmentId);
              const siblings = unpromotedSiblings(input.environmentId);
              const quiesce = !verified.pqKem
                ? quiesceClassicalWrite(input.environmentId, prevCtx, siblings)
                : undefined;
              // Omit ephemeral SSH loopback origins so they do not pollute knownOrigins.
              const replacement = yield* Effect.result(
                store.retirePinKeyAndReplacePin({
                  environmentId: input.environmentId,
                  pin: verified,
                }),
              );
              if (Result.isFailure(replacement)) {
                quiesce?.restoreOnFailure(
                  Option.isSome(latestOpt) ? latestOpt.value.pin : prevCtx?.pin,
                );
                return yield* mapStoreError(replacement.failure);
              }
              if (!replacement.success.replaced) {
                quiesce?.restoreSiblings(replacement.success.pin.pqKem);
                const downgradedAlg = isAlgorithmDowngrade(
                  replacement.success.pin.alg,
                  verified.alg,
                );
                return yield* new DesktopPinnedTlsError({
                  reason: downgradedAlg ? "algorithm_downgrade" : "pq_kem_required",
                  message: downgradedAlg
                    ? `Remote server reported ${verified.alg}, which downgrades pinned ${replacement.success.pin.alg}.`
                    : "This environment previously negotiated post-quantum key exchange and will not downgrade to classical ECDHE.",
                });
              }
              const nextEpoch = bumpEpoch(input.environmentId);
              lastRetainedEpoch.set(input.environmentId, nextEpoch);
              retainedEntryBaseline.delete(input.environmentId);
              lastRollbackEpoch.delete(input.environmentId);
              durableStoreTasks.delete(`pendingRollback:${input.environmentId}`);
              const storedPin = replacement.success.pin;
              const finalPin: StoredTlsPin =
                !storedPin.pqKem &&
                (quiesce?.didRatchet() === true || anyLivePqKemForEnv(input.environmentId))
                  ? { ...storedPin, pqKem: true }
                  : storedPin;
              if (finalPin.pqKem && !storedPin.pqKem) {
                yield* persistPqRatchetBestEffort(input.environmentId, finalPin.pin);
              } else if (finalPin.pqKem) {
                reconcilePqTasksAfterPersist(
                  input.environmentId,
                  Option.isSome(latestOpt) ? (latestOpt.value.knownOrigins ?? []) : [],
                );
              }
              replaceContextForEnvironment(
                input.environmentId,
                buildContextForPin(input.environmentId, finalPin),
              );
              quiesce?.restoreSiblings(finalPin.pqKem);
              effectivePin = finalPin;
            }
            const managed = yield* ensureManagedForward(input.environmentId, remote, effectivePin);
            const ctx = envContexts.get(input.environmentId);
            return {
              localHttpBaseUrl: managed.localHttpBaseUrl,
              localWsBaseUrl: managed.localWsBaseUrl,
              posture: postureOf(ctx?.pin ?? effectivePin),
            } satisfies DesktopPinnedTlsEnsureForwardResult;
          }),
        ),
      );
    });

  const syncReportedPins: DesktopPinnedTlsForward["Service"]["syncReportedPins"] = Effect.fn(
    "desktop.pinnedTls.syncReportedPins",
  )(function* (input) {
    const startCloseGen = closeGeneration;
    const startForgetSeq = forgetSeq;
    const recovered = yield* Effect.result(ensureRecovered());
    if (Result.isFailure(recovered)) return null;
    const cleared = yield* Effect.result(ensurePendingDeletionCleared(input.environmentId));
    if (Result.isFailure(cleared)) return null;
    if (closeGeneration !== startCloseGen || isClosing() || !startupRecoveryComplete) return null;
    const readPinResult = () => Effect.result(store.getPin(input.environmentId));
    const effectivePostureOf = (pin: StoredTlsPin) => {
      const live = envContexts.get(input.environmentId);
      const resolved =
        live !== undefined && live.pin.pin === pin.pin && live.pin.pqKem && !pin.pqKem
          ? live.pin
          : pin;
      return postureOf(pinWithLivePq(input.environmentId, resolved));
    };
    if (input.reportedPins.length === 0) {
      const storedResult = yield* readPinResult();
      if (Result.isFailure(storedResult)) return null;
      return Option.isSome(storedResult.success)
        ? effectivePostureOf(storedResult.success.value.pin)
        : null;
    }
    const capabilities = detectNodeTlsCapabilities();
    const supportedAlgorithms = canonicalizeTlsAlgorithms(
      options.supportedAlgorithms ?? capabilities.supportedAlgorithms,
    );
    const targetAlg = highestMutualTlsAlgorithm(
      supportedAlgorithms,
      input.reportedPins.map((entry) => entry.alg),
    );
    if (targetAlg === undefined) {
      const storedResult = yield* readPinResult();
      if (Result.isFailure(storedResult)) return null;
      return Option.isSome(storedResult.success)
        ? effectivePostureOf(storedResult.success.value.pin)
        : null;
    }
    const targetReported = input.reportedPins.find((entry) => entry.alg === targetAlg);
    if (targetReported === undefined) {
      return null;
    }

    const initial = yield* opLock.withPermits(1)(
      Effect.gen(function* () {
        if (closeGeneration !== startCloseGen || isClosing() || !startupRecoveryComplete)
          return null;
        const clearedInitial = yield* Effect.result(
          clearPendingDeletionUnlocked(input.environmentId),
        );
        if (Result.isFailure(clearedInitial)) return null;
        const epoch = currentEpoch(input.environmentId);
        const pinResult = yield* readPinResult();
        const live = envContexts.get(input.environmentId);
        return { startEpoch: epoch, pinResult, initialLive: live };
      }),
    );
    if (initial === null || Result.isFailure(initial.pinResult)) {
      return null;
    }
    const startEpoch = initial.startEpoch;
    const stored = Option.getOrUndefined(initial.pinResult.success);
    const initialLive = initial.initialLive;
    const probeTimeoutMs = Math.min(
      options.timeoutMs ?? SYNC_PROBE_TIMEOUT_MS,
      SYNC_PROBE_TIMEOUT_MS,
    );
    const parsedRemotes = input.remoteHttpBaseUrls
      .map(parseRemoteHttpOrigin)
      .filter((remote): remote is ParsedRemoteHttpOrigin => remote !== null);

    const readPostureOnFallback = Effect.fn("desktop.pinnedTls.syncReportedPins.fallbackPosture")(
      function* () {
        if (closeGeneration !== startCloseGen || pendingDeletions.has(input.environmentId)) {
          return null;
        }
        if (currentEpoch(input.environmentId) !== startEpoch) {
          return yield* opLock.withPermits(1)(
            Effect.gen(function* () {
              if (closeGeneration !== startCloseGen) {
                return null;
              }
              const clearedPostProbe = yield* Effect.result(
                clearPendingDeletionUnlocked(input.environmentId),
              );
              if (Result.isFailure(clearedPostProbe)) {
                return null;
              }
              const latestResult = yield* readPinResult();
              if (Result.isFailure(latestResult)) {
                return null;
              }
              return Option.isSome(latestResult.success)
                ? effectivePostureOf(latestResult.success.value.pin)
                : null;
            }),
          );
        }
        return stored !== undefined ? effectivePostureOf(stored.pin) : null;
      },
    );

    if (input.viaTrustedHttps) {
      if (
        stored !== undefined &&
        stored.pin.alg === targetAlg &&
        stored.pin.pin === targetReported.pin
      ) {
        return effectivePostureOf(stored.pin);
      }
      // Never downgrade the signature algorithm (e.g. ml-dsa-65 -> p256) over trusted HTTPS.
      if (stored !== undefined && isAlgorithmDowngrade(stored.pin.alg, targetAlg)) {
        return effectivePostureOf(stored.pin);
      }
      if (parsedRemotes.length === 0) {
        return stored !== undefined ? effectivePostureOf(stored.pin) : null;
      }
      // Trusted https:// report: probe candidates concurrently outside opLock, verify hash on a
      // credential-free bootstrap TLS connection, then commit under opLock.
      const verified = yield* Effect.raceAll(
        parsedRemotes.map((remote) =>
          fetchAndVerifyLearnedPin({
            baseUrl: remote.origin,
            reportedPins: [targetReported],
            requirePqKem:
              stored?.pin.pqKem === true ||
              initialLive?.pin.pqKem === true ||
              anyLivePqKemForEnv(input.environmentId),
            supportedAlgorithms: [targetAlg],
            timeoutMs: probeTimeoutMs,
          }).pipe(Effect.map((pin) => ({ pin, origin: remote.origin }))),
        ),
      ).pipe(Effect.option);
      if (
        Option.isSome(verified) &&
        verified.value.pin.pqKem &&
        (closeGeneration === startCloseGen || isClosing()) &&
        !pendingDeletions.has(input.environmentId) &&
        (envForgetSeq.get(input.environmentId) ?? 0) <= startForgetSeq
      ) {
        recordObservedPqForEnv(input.environmentId, {
          origin: verified.value.origin,
          persistLiveToDisk: false,
        });
        const startRetryLoop = closeGeneration === startCloseGen && !isClosing();
        if (stored === undefined) {
          enqueuePqInitTask(
            input.environmentId,
            {
              pin: verified.value.pin,
              knownOrigins: [verified.value.origin],
            },
            { startRetryLoop },
          );
        } else {
          enqueuePqEnvTask(input.environmentId, { startRetryLoop });
        }
      }
      if (
        closeGeneration !== startCloseGen ||
        isClosing() ||
        pendingDeletions.has(input.environmentId)
      ) {
        return null;
      }
      if (Option.isNone(verified)) {
        return yield* readPostureOnFallback();
      }
      const verifiedPin = verified.value.pin;
      const verifiedOrigin = verified.value.origin;
      return yield* opLock.withPermits(1)(
        Effect.uninterruptible(
          Effect.gen(function* () {
            if (
              closeGeneration !== startCloseGen ||
              isClosing() ||
              !startupRecoveryComplete ||
              (envForgetSeq.get(input.environmentId) ?? 0) > startForgetSeq
            ) {
              return null;
            }
            const clearedPostProbe = yield* Effect.result(
              clearPendingDeletionUnlocked(input.environmentId),
            );
            if (Result.isFailure(clearedPostProbe)) {
              return null;
            }
            const syncObservedPq = verifiedPin.pqKem;
            if (syncObservedPq) {
              recordObservedPqForEnv(input.environmentId, {
                origin: verifiedOrigin,
                persistLiveToDisk: false,
              });
              if (stored === undefined) {
                enqueuePqInitTask(input.environmentId, {
                  pin: verifiedPin,
                  knownOrigins: [verifiedOrigin],
                });
              } else {
                enqueuePqEnvTask(input.environmentId);
              }
            }
            const latestResult = yield* readPinResult();
            if (Result.isFailure(latestResult)) {
              return null;
            }
            const latest = latestResult.success;
            const prevCtx = envContexts.get(input.environmentId);
            const siblings = unpromotedSiblings(input.environmentId);
            // Abort if the environment was forgotten, re-paired, or rotated while probing.
            if (currentEpoch(input.environmentId) !== startEpoch) {
              if (syncObservedPq && Option.isSome(latest)) {
                yield* persistPqRatchetBestEffort(input.environmentId, latest.value.pin.pin);
              }
              return Option.isSome(latest) ? effectivePostureOf(latest.value.pin) : null;
            }
            const syncLiveContextWithStored = (storedPin: StoredTlsPin, forceRestore = false) => {
              const currentLive = envContexts.get(input.environmentId);
              if (
                (forceRestore && currentLive === undefined) ||
                (currentLive !== undefined &&
                  (currentLive.pin.pin !== storedPin.pin ||
                    currentLive.pin.alg !== storedPin.alg ||
                    (storedPin.pqKem && !currentLive.pin.pqKem)))
              ) {
                replaceContextForEnvironment(
                  input.environmentId,
                  buildContextForPin(input.environmentId, storedPin),
                );
              }
            };
            // Never regress a PQ KEM ratchet (on disk, live context, or sibling claims) or signature algorithm.
            if (!verifiedPin.pqKem && anyLivePqKemForEnv(input.environmentId)) {
              if (prevCtx !== undefined && prevCtx.pin.pqKem) {
                yield* persistPqRatchetBestEffort(input.environmentId, prevCtx.pin.pin);
                return postureOf(prevCtx.pin);
              }
              return Option.isSome(latest) ? effectivePostureOf(latest.value.pin) : null;
            }
            if (
              Option.isSome(latest) &&
              ((latest.value.pin.pqKem && !verifiedPin.pqKem) ||
                isAlgorithmDowngrade(latest.value.pin.alg, verifiedPin.alg))
            ) {
              if (syncObservedPq) {
                yield* persistPqRatchetBestEffort(input.environmentId, latest.value.pin.pin);
              }
              syncLiveContextWithStored(pinWithLivePq(input.environmentId, latest.value.pin));
              return effectivePostureOf(latest.value.pin);
            }
            // Quiesce outgoing classical live context and classical siblings before the durable write.
            const quiesce = !verifiedPin.pqKem
              ? quiesceClassicalWrite(input.environmentId, prevCtx, siblings)
              : undefined;
            const replacement = yield* Effect.result(
              store.retirePinKeyAndReplacePin({
                environmentId: input.environmentId,
                pin: verifiedPin,
                origin: verifiedOrigin,
              }),
            );
            if (Result.isFailure(replacement)) {
              quiesce?.restoreOnFailure(Option.isSome(latest) ? latest.value.pin : prevCtx?.pin);
              if (syncObservedPq) {
                if (Option.isSome(latest)) {
                  yield* persistPqRatchetBestEffort(input.environmentId, latest.value.pin.pin);
                } else {
                  enqueuePqInitTask(input.environmentId, {
                    pin: verifiedPin,
                    knownOrigins: [verifiedOrigin],
                  });
                }
              }
              return Option.isSome(latest) ? effectivePostureOf(latest.value.pin) : null;
            }
            const { replaced, pin: storedPin } = replacement.success;
            if (!replaced) {
              const effectiveStoredPin: StoredTlsPin =
                !storedPin.pqKem &&
                (quiesce?.didRatchet() === true || anyLivePqKemForEnv(input.environmentId))
                  ? { ...storedPin, pqKem: true }
                  : storedPin;
              if (effectiveStoredPin.pqKem && (!storedPin.pqKem || syncObservedPq)) {
                yield* persistPqRatchetBestEffort(input.environmentId, effectiveStoredPin.pin);
              }
              syncLiveContextWithStored(effectiveStoredPin, quiesce?.quiescedPrev === true);
              quiesce?.restoreSiblings(effectiveStoredPin.pqKem);
              return effectivePostureOf(effectiveStoredPin);
            }
            const nextEpoch = bumpEpoch(input.environmentId);
            lastRetainedEpoch.set(input.environmentId, nextEpoch);
            retainedEntryBaseline.delete(input.environmentId);
            lastRollbackEpoch.delete(input.environmentId);
            durableStoreTasks.delete(`pendingRollback:${input.environmentId}`);
            const finalPin: StoredTlsPin =
              !storedPin.pqKem &&
              (quiesce?.didRatchet() === true || anyLivePqKemForEnv(input.environmentId))
                ? { ...storedPin, pqKem: true }
                : storedPin;
            if (finalPin.pqKem) {
              recordObservedPqOrigin(input.environmentId, verifiedOrigin);
            }
            if (finalPin.pqKem && !storedPin.pqKem) {
              yield* persistPqRatchetBestEffort(input.environmentId, finalPin.pin);
            } else if (finalPin.pqKem) {
              reconcilePqTasksAfterPersist(input.environmentId, [
                ...(Option.isSome(latest) ? (latest.value.knownOrigins ?? []) : []),
                verifiedOrigin,
              ]);
            }
            const nextContext = buildContextForPin(input.environmentId, finalPin, verifiedOrigin);
            replaceContextForEnvironment(input.environmentId, nextContext);
            quiesce?.restoreSiblings(finalPin.pqKem);
            return postureOf(finalPin);
          }),
        ),
      );
    }

    // Over a pinned route: never install a pin directly from reportedPins.
    if (stored === undefined) return null;

    const reportedSameAlg = input.reportedPins.find((entry) => entry.alg === stored.pin.alg);
    if (reportedSameAlg !== undefined && reportedSameAlg.pin !== stored.pin.pin) {
      yield* Effect.logWarning(
        "Ignoring differing TLS pin reported over a pinned connection; planned rotations authenticate via pinKey.",
        { environmentId: input.environmentId, alg: stored.pin.alg },
      );
    }

    // If a stronger mutually-supported algorithm is advertised (e.g. p256 -> ml-dsa-65),
    // treat it only as a hint to authenticate the upgrade via pinKey.
    if (
      targetAlg !== stored.pin.alg &&
      !isAlgorithmDowngrade(stored.pin.alg, targetAlg) &&
      stored.pinKey !== undefined &&
      stored.sessionId !== undefined &&
      parsedRemotes.length > 0
    ) {
      const upgraded = yield* Effect.raceAll(
        parsedRemotes.map((remote) =>
          Effect.promise(() =>
            repinWithPinKey(input.environmentId, remote.origin, probeTimeoutMs),
          ).pipe(
            Effect.filterOrFail(
              (ctx): ctx is PinnedTlsContext => ctx !== null,
              () => "no-repin" as const,
            ),
          ),
        ),
      ).pipe(Effect.option);
      if (closeGeneration !== startCloseGen || pendingDeletions.has(input.environmentId)) {
        return null;
      }
      if (Option.isSome(upgraded)) {
        return postureOf(upgraded.value.pin);
      }
      return yield* readPostureOnFallback();
    }

    return effectivePostureOf(stored.pin);
  });

  const closeForwardsUnlocked = Effect.fn("desktop.pinnedTls.closeForwardsUnlocked")(function* (
    input: DesktopPinnedTlsDisconnectInput,
  ) {
    const origin =
      input.remoteHttpBaseUrl === undefined
        ? null
        : (parseRemoteHttpOrigin(input.remoteHttpBaseUrl)?.origin ?? null);
    const toClose: Array<[string, ManagedLoopbackServer]> = [];
    for (const [key, managed] of forwards) {
      if (origin !== null) {
        if (key === forwardMapKey(input.environmentId, origin)) {
          toClose.push([key, managed]);
        }
      } else if (key.startsWith(`${input.environmentId}\0`)) {
        toClose.push([key, managed]);
      }
    }
    for (const [key, managed] of toClose) {
      forwards.delete(key);
      yield* closeManagedForward(managed);
    }
  });

  const disconnect: DesktopPinnedTlsForward["Service"]["disconnect"] = Effect.fn(
    "desktop.pinnedTls.disconnect",
  )(function* (input) {
    yield* opLock.withPermits(1)(closeForwardsUnlocked(input));
  });

  const forgetEnvironment: DesktopPinnedTlsForward["Service"]["forgetEnvironment"] = Effect.fn(
    "desktop.pinnedTls.forgetEnvironment",
  )(function* (environmentId) {
    yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          const inFlightToClose = yield* inFlightForwardLock.withPermits(1)(
            Effect.sync(() => {
              forgetSeq += 1;
              envForgetSeq.set(environmentId, forgetSeq);
              const matched: Array<ManagedLoopbackServer> = [];
              for (const [managed, envId] of inFlightForwards) {
                if (envId === environmentId) {
                  inFlightForwards.delete(managed);
                  matched.push(managed);
                }
              }
              return matched;
            }),
          );
          cancelDurableTasksForEnv(environmentId);
          bumpEpoch(environmentId);
          retainedEntryBaseline.delete(environmentId);
          lastRollbackEpoch.delete(environmentId);
          lastRetainedEpoch.delete(environmentId);
          activeClassicalWrites.delete(environmentId);
          clearObservedPqForEnv(environmentId);
          replaceContextForEnvironment(environmentId, null);
          const claimsToCancel: Array<PendingPairingClaim> = [];
          for (const [claimId, pending] of pendingClaims) {
            if (pending.environmentId === environmentId) {
              pendingClaims.delete(claimId);
              claimsToCancel.push(pending);
            }
          }
          for (const pending of claimsToCancel) {
            yield* closeManagedForward(pending.forward);
            pending.contextRef.current.destroy();
          }
          for (const managed of inFlightToClose) {
            yield* closeManagedForward(managed);
          }
          yield* closeForwardsUnlocked({ environmentId });
          pendingDeletions.add(environmentId);
          const deleteRes = yield* Effect.result(store.deletePin(environmentId));
          if (Result.isFailure(deleteRes)) {
            yield* Effect.logWarning(
              "Could not remove stored TLS pin while forgetting environment.",
              {
                environmentId,
                reason: deleteRes.failure.reason,
              },
            );
            enqueueDurableStoreTask(`delete:${environmentId}`, environmentId, () =>
              Effect.suspend(() =>
                !pendingDeletions.has(environmentId)
                  ? Effect.void
                  : store.deletePin(environmentId).pipe(
                      Effect.tap(() =>
                        Effect.sync(() => {
                          pendingDeletions.delete(environmentId);
                        }),
                      ),
                    ),
              ),
            );
            return yield* mapStoreError(deleteRes.failure);
          }
          pendingDeletions.delete(environmentId);
          durableStoreTasks.delete(`delete:${environmentId}`);
        }),
      ),
    );
  });

  const getPosture: DesktopPinnedTlsForward["Service"]["getPosture"] = Effect.fn(
    "desktop.pinnedTls.getPosture",
  )(function* (environmentId) {
    const startCloseGen = closeGeneration;
    yield* ensureRecovered();
    yield* ensurePendingDeletionCleared(environmentId);
    if (closeGeneration !== startCloseGen || isClosing() || !startupRecoveryComplete) {
      return yield* new DesktopPinnedTlsError({
        reason: "connect_failed",
        message: "Pinned TLS forward was closed before reading posture.",
      });
    }
    const live = envContexts.get(environmentId);
    if (live !== undefined) return postureOf(live.pin);
    const stored = yield* store.getPin(environmentId).pipe(Effect.mapError(mapStoreError));
    return Option.isSome(stored) ? postureOf(pinWithLivePq(environmentId, stored.value.pin)) : null;
  });

  const closeAll: DesktopPinnedTlsForward["Service"]["closeAll"] = Effect.suspend(() => {
    // Signal background retries and in-flight operations to abort and re-arm recovery before opLock.
    closingCount += 1;
    startupRecoveryComplete = false;
    closeGeneration += 1;
    return Effect.gen(function* () {
      const retryFiber = durableRetryFiber;
      durableRetryFiber = undefined;
      durableRetryLoopToken = undefined;
      if (retryFiber !== undefined) {
        yield* Fiber.interrupt(retryFiber);
      }
      const flushError = yield* opLock.withPermits(1)(
        Effect.uninterruptible(
          Effect.gen(function* () {
            startupRecoveryComplete = false;
            // 1. Drain and close all open forwards and contexts BEFORE flushing durable tasks so
            //    no live or provisional socket can queue a new PQ write after the flush snapshot.
            const drainedInFlight = yield* inFlightForwardLock.withPermits(1)(
              Effect.sync(() => {
                closeGeneration += 1;
                const drained = Array.from(inFlightForwards.keys());
                inFlightForwards.clear();
                return drained;
              }),
            );
            const forwardsToClose = new Set<ManagedLoopbackServer>();
            for (const managed of forwards.values()) forwardsToClose.add(managed);
            for (const managed of drainedInFlight) forwardsToClose.add(managed);
            for (const pending of pendingClaims.values()) {
              forwardsToClose.add(pending.forward);
            }
            forwards.clear();
            yield* Effect.forEach(Array.from(forwardsToClose), closeManagedForward, {
              concurrency: "unbounded",
              discard: true,
            });
            for (const ctx of envContexts.values()) {
              ctx.destroy();
            }
            envContexts.clear();
            for (const pending of pendingClaims.values()) {
              pending.contextRef.current.destroy();
            }

            // 2. Roll back remaining unretained redeemed claims (destroying any context recreated by rollback).
            const remainingRedeemed = Array.from(pendingClaims.values())
              .filter((pending) => pending.redeemed && pending.keepClaimForCatalogSave)
              .sort((a, b) => (b.committedEpoch ?? 0) - (a.committedEpoch ?? 0));
            for (const pending of remainingRedeemed) {
              if (pendingClaims.get(pending.claim) !== pending) continue;
              yield* rollbackClaimUnlocked(pending).pipe(Effect.ignore);
            }
            for (const ctx of envContexts.values()) {
              ctx.destroy();
            }
            envContexts.clear();
            for (const pending of pendingClaims.values()) {
              pending.contextRef.current.destroy();
            }
            pendingClaims.clear();
            retainedEntryBaseline.clear();
            lastRollbackEpoch.clear();
            lastRetainedEpoch.clear();
            activeClassicalWrites.clear();

            // 3. Flush all durable store tasks (looping to cover tasks queued during rollbacks/reconcile)
            //    and fail closed if any PQ or deletion task remains unresolved.
            const { firstFlushError, unresolvedPqEnvs } = yield* flushDurableStoreTasksUnlocked(
              "Could not flush durable pinned TLS task before shutdown:",
            );
            for (const envId of Array.from(observedPqEnvironments)) {
              if (!unresolvedPqEnvs.has(envId)) {
                clearObservedPqForEnv(envId);
              }
            }
            for (const envId of Array.from(observedPqOriginsByEnv.keys())) {
              if (!unresolvedPqEnvs.has(envId)) {
                observedPqOriginsByEnv.delete(envId);
              }
            }

            // Re-bump closeGeneration right before releasing opLock so any operation that started
            // during closeAll cannot proceed past recovery even if storage subsequently recovers.
            startupRecoveryComplete = false;
            closeGeneration += 1;
            const nestedFiber = durableRetryFiber;
            durableRetryFiber = undefined;
            durableRetryLoopToken = undefined;
            if (nestedFiber !== undefined) {
              yield* Fiber.interrupt(nestedFiber);
            }
            return firstFlushError;
          }),
        ),
      );
      if (flushError !== undefined) {
        return yield* mapStoreError(flushError);
      }
    }).pipe(
      Effect.ensuring(
        Effect.sync(() => {
          closingCount = Math.max(0, closingCount - 1);
        }),
      ),
    );
  });

  yield* ensureRecovered(false).pipe(
    Effect.tapError((error) =>
      Effect.logWarning("Could not recover pending TLS pin rollbacks on startup.", {
        reason: error.reason,
        message: error.message,
      }),
    ),
    Effect.ignore,
  );

  yield* Effect.addFinalizer(() => closeAll.pipe(Effect.ignore));

  return DesktopPinnedTlsForward.of({
    bootstrapPairing,
    redeemPairing,
    finishForwardClaim,
    finalizeForwardClaim,
    ensureForward,
    ensureTrustedForward,
    disconnect,
    forgetEnvironment,
    syncReportedPins,
    getPosture,
    closeAll,
  });
});

export const layer = (options: DesktopPinnedTlsForwardOptions = {}) =>
  Layer.effect(DesktopPinnedTlsForward, make(options));
