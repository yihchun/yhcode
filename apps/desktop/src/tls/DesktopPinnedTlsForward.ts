import { clientCapabilities } from "@t3tools/client-runtime/connection";
import { decodeConnectionCatalogDocumentRecoverable } from "@t3tools/client-runtime/platform";
// @effect-diagnostics nodeBuiltinImport:off - `node:net` runs the local loopback TCP-to-TLS forward.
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
import * as Context from "effect/Context";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Effect from "effect/Effect";
import * as HttpClient from "effect/http/HttpClient";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";

import * as DesktopConnectionCatalogStore from "../app/DesktopConnectionCatalogStore.ts";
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
      writeCatalog: Effect.Effect<boolean, E, R>,
    ) => Effect.Effect<{ readonly saved: boolean; readonly retryable: boolean }, E, R>;
    readonly ensureForward: (
      input: DesktopPinnedTlsEnsureForwardInput,
    ) => Effect.Effect<DesktopPinnedTlsEnsureForwardResult, DesktopPinnedTlsError>;
    readonly disconnect: (input: DesktopPinnedTlsDisconnectInput) => Effect.Effect<void>;
    readonly forgetEnvironment: (environmentId: EnvironmentId) => Effect.Effect<void>;
    readonly syncReportedPins: (
      input: DesktopPinnedTlsSyncReportedPinsInput,
    ) => Effect.Effect<DesktopPinnedTlsPosture | null>;
    readonly getPosture: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<DesktopPinnedTlsPosture | null, DesktopPinnedTlsError>;
    readonly closeAll: Effect.Effect<void>;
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
  committedEntry?: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry;
  committedEpoch?: number;
}

function forwardMapKey(environmentId: EnvironmentId, remoteOrigin: string): string {
  return `${environmentId}\0${remoteOrigin}`;
}

const isPinnedTlsError = Schema.is(PinnedTlsError);
const isStoreError = Schema.is(DesktopPinnedTlsStore.DesktopPinnedTlsStoreError);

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
  const runtimeServices = yield* Effect.context<never>();

  const envContexts = new Map<EnvironmentId, PinnedTlsContext>();
  const envEpoch = new Map<EnvironmentId, number>();
  // Highest epoch retained for an environment; any claim from an earlier epoch is permanently stale.
  const lastRetainedEpoch = new Map<EnvironmentId, number>();
  // Active classical durable writes per environment so concurrent PQ observations mark them ratcheted.
  const activeClassicalWrites = new Map<EnvironmentId, { ratcheted: boolean }>();
  // Environments that have observed hybrid PQ KEM in this session (cleared only on forget/delete).
  const observedPqEnvironments = new Set<EnvironmentId>();
  // Last retained pin entry while one or more unretained redeemed claims are pending for an env.
  const retainedEntryBaseline = new Map<
    EnvironmentId,
    Option.Option<DesktopPinnedTlsStore.StoredDesktopTlsPinEntry>
  >();
  // Epoch installed by an unretained claim rollback, so a still-pending earlier claim can restore
  // itself on retain if only rolled-back claims intervened.
  const lastRollbackEpoch = new Map<EnvironmentId, number>();
  const forwards = new Map<string, ManagedLoopbackServer>();
  const pendingClaims = new Map<string, PendingPairingClaim>();
  const repinInFlight = new Map<string, Promise<PinnedTlsContext | null>>();
  const opLock = yield* Semaphore.make(1);

  const currentEpoch = (environmentId: EnvironmentId): number => envEpoch.get(environmentId) ?? 0;
  const bumpEpoch = (environmentId: EnvironmentId): number => {
    const next = currentEpoch(environmentId) + 1;
    envEpoch.set(environmentId, next);
    return next;
  };

  const runSyncEffect = Effect.runPromiseWith(runtimeServices);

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
        pending.contextRef.current = buildContextForPin(environmentId, {
          ...previousClaimContext.pin,
          pqKem: true,
        });
        pending.forward.destroyConnections();
        previousClaimContext.destroy();
      }
    }
  };

  const recordObservedPqForEnv = (environmentId: EnvironmentId) => {
    observedPqEnvironments.add(environmentId);
    const activeWrite = activeClassicalWrites.get(environmentId);
    if (activeWrite !== undefined) {
      activeWrite.ratcheted = true;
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
        entry.sibling.contextRef.current = buildContextForPin(environmentId, {
          ...entry.pin,
          pqKem: nextPq,
        });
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
      restoreSiblings(ratcheted);
    };
    return {
      quiescedPrev,
      didRatchet,
      restoreSiblings,
      restoreOnFailure,
    };
  };

  const buildContextForPin = (environmentId: EnvironmentId, pin: StoredTlsPin): PinnedTlsContext =>
    createPinnedTlsContext(pin, {
      ...(options.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: options.ecdhCurveOverride }
        : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      onPqKemRatcheted: () => {
        recordObservedPqForEnv(environmentId);
        void runSyncEffect(
          store.markPqKemRatcheted({ environmentId, expectedPin: pin.pin }).pipe(Effect.ignore),
        );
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

  const getOrCreateContextForEnvironment = (
    environmentId: EnvironmentId,
    pin: StoredTlsPin,
  ): PinnedTlsContext => {
    const existing = envContexts.get(environmentId);
    if (
      existing !== undefined &&
      existing.pin.pin === pin.pin &&
      existing.pin.alg === pin.alg &&
      (!pin.pqKem || existing.pin.pqKem)
    ) {
      return existing;
    }
    const created = buildContextForPin(environmentId, pin);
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
    const promise = runSyncEffect(
      Effect.gen(function* () {
        const snapshot = yield* opLock.withPermits(1)(
          Effect.gen(function* () {
            const startEpoch = currentEpoch(environmentId);
            const storedOpt = yield* store
              .getPin(environmentId)
              .pipe(Effect.orElseSucceed(Option.none));
            return { startEpoch, storedOpt };
          }),
        );
        if (Option.isNone(snapshot.storedOpt)) return null;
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
          requirePqKem: stored.pin.pqKem,
          ...(options.supportedAlgorithms !== undefined
            ? { supportedAlgorithms: options.supportedAlgorithms }
            : {}),
          ...(options.ecdhCurveOverride !== undefined
            ? { ecdhCurveOverride: options.ecdhCurveOverride }
            : {}),
          ...(effectiveTimeoutMs !== undefined ? { timeoutMs: effectiveTimeoutMs } : {}),
        }).pipe(Effect.option);
        if (Option.isNone(repinned)) return null;

        return yield* opLock.withPermits(1)(
          Effect.uninterruptible(
            Effect.gen(function* () {
              // Abort if the environment was forgotten, re-paired, or rotated while probing;
              // if a sibling multi-origin flight already installed the exact same pin, reuse it.
              if (currentEpoch(environmentId) !== snapshot.startEpoch) {
                const live = envContexts.get(environmentId);
                return live !== undefined && live.pin.pin === repinned.value.pin.pin ? live : null;
              }
              const prevCtx = envContexts.get(environmentId);
              const siblings = unpromotedSiblings(environmentId);
              if (!repinned.value.pin.pqKem && anyLivePqKemForEnv(environmentId)) {
                if (prevCtx !== undefined && prevCtx.pin.pqKem) {
                  yield* store
                    .markPqKemRatcheted({
                      environmentId,
                      expectedPin: prevCtx.pin.pin,
                    })
                    .pipe(Effect.ignore);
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
                if (quiesce !== undefined) {
                  const currentStored = yield* store
                    .getPin(environmentId)
                    .pipe(Effect.orElseSucceed(Option.none));
                  quiesce.restoreOnFailure(
                    Option.isSome(currentStored) ? currentStored.value.pin : prevCtx?.pin,
                  );
                }
                return null;
              }

              const nextEpoch = bumpEpoch(environmentId);
              lastRetainedEpoch.set(environmentId, nextEpoch);
              retainedEntryBaseline.delete(environmentId);
              lastRollbackEpoch.delete(environmentId);
              const finalPin: StoredTlsPin =
                quiesce !== undefined && quiesce.didRatchet() && !persistedEntry.pin.pqKem
                  ? { ...persistedEntry.pin, pqKem: true }
                  : persistedEntry.pin;
              if (finalPin.pqKem && !persistedEntry.pin.pqKem) {
                yield* store
                  .markPqKemRatcheted({ environmentId, expectedPin: finalPin.pin })
                  .pipe(Effect.ignore);
              }
              const nextContext = buildContextForPin(environmentId, finalPin);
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
    getOrCreateContextForEnvironment(environmentId, pin);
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
      const rawCatalogOpt = yield* catalogStore.get.pipe(Effect.orElseSucceed(Option.none));
      if (Option.isSome(rawCatalogOpt) && rawCatalogOpt.value.trim().length > 0) {
        const decoded = yield* decodeConnectionCatalogDocumentRecoverable(rawCatalogOpt.value).pipe(
          Effect.option,
        );
        if (Option.isSome(decoded)) {
          for (const profile of decoded.value.document.profiles) {
            if (
              (profile._tag === "BearerConnectionProfile" ||
                profile._tag === "PinnedTlsConnectionProfile") &&
              parseRemoteHttpOrigin(profile.httpBaseUrl)?.origin === remoteOrigin
            ) {
              ids.add(profile.environmentId);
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
                    cause: cause.cause ?? cause,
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
              cause.reason === "invalid_pin" && isStoreError(cause.cause)
                ? mapStoreError(cause.cause).reason
                : expectedRequirePqKem && cause.reason === "tls_handshake_failed"
                  ? "pq_kem_required"
                  : mapPinnedTlsErrorReason(cause),
            message: cause.message,
            cause,
          }),
      ),
    );

    if (bootstrapped.pin.pqKem) {
      recordObservedPqForEnv(bootstrapped.environmentId);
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
      current: buildContextForPin(bootstrapped.environmentId, bootstrapped.pin),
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
    const forward = yield* startLoopbackForward({
      remote,
      getContext: () => {
        if (claimState.promoted) return envContexts.get(bootstrapped.environmentId);
        if (
          claimState.committing ||
          (!contextRef.current.pin.pqKem && activeClassicalWrites.has(bootstrapped.environmentId))
        ) {
          return undefined;
        }
        if (!contextRef.current.pin.pqKem && anyLivePqKemForEnv(bootstrapped.environmentId)) {
          const previousClaimContext = contextRef.current;
          contextRef.current = buildContextForPin(bootstrapped.environmentId, {
            ...previousClaimContext.pin,
            pqKem: true,
          });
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
    }).pipe(Effect.onError(() => Effect.sync(() => contextRef.current.destroy())));

    let registered = false;
    const { descriptor, claim } = yield* Effect.gen(function* () {
      const descriptor = yield* fetchRemoteEnvironmentDescriptor({
        httpBaseUrl: forward.localHttpBaseUrl,
      }).pipe(
        Effect.provideService(HttpClient.HttpClient, httpClient),
        Effect.mapError((cause) => {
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
      );

      if (descriptor.environmentId !== bootstrapped.environmentId) {
        return yield* new DesktopPinnedTlsError({
          reason: "environment_mismatch",
          message: `Descriptor environment ${descriptor.environmentId} did not match authenticated pin environment ${bootstrapped.environmentId}.`,
        });
      }

      const nextClaim = yield* opLock.withPermits(1)(
        Effect.uninterruptible(
          Effect.gen(function* () {
            if (contextRef.current.pin.pqKem) {
              recordObservedPqForEnv(bootstrapped.environmentId);
            } else if (yield* hasPriorPqKem(bootstrapped.environmentId)) {
              const previousClaimContext = contextRef.current;
              contextRef.current = buildContextForPin(bootstrapped.environmentId, {
                ...previousClaimContext.pin,
                pqKem: true,
              });
              forward.destroyConnections();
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
              forward,
              keepClaimForCatalogSave: input.claimForward !== false,
              redeeming: false,
              redeemed: false,
            });
            registered = true;
            return token;
          }),
        ),
      );
      return { descriptor, claim: nextClaim };
    }).pipe(
      Effect.onExit(() =>
        registered
          ? Effect.void
          : closeManagedForward(forward).pipe(
              Effect.andThen(Effect.sync(() => contextRef.current.destroy())),
            ),
      ),
    );

    return {
      environmentId: bootstrapped.environmentId,
      label: descriptor.label,
      descriptor,
      localHttpBaseUrl: forward.localHttpBaseUrl,
      localWsBaseUrl: forward.localWsBaseUrl,
      posture: postureOf(contextRef.current.pin),
      forwardClaim: claim,
    } satisfies DesktopPinnedTlsBootstrapPairingResult;
  });

  const redeemPairing: DesktopPinnedTlsForward["Service"]["redeemPairing"] = Effect.fn(
    "desktop.pinnedTls.redeemPairing",
  )(function* (input) {
    const pending = pendingClaims.get(input.forwardClaim);
    if (pending === undefined || pending.redeemed || pending.redeeming) {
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
        const upgradedContext = buildContextForPin(pending.environmentId, {
          ...previousClaimContext.pin,
          pqKem: true,
        });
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
          // Re-check claim validity under opLock in case finishForwardClaim(claim, false) ran in flight.
          if (pendingClaims.get(input.forwardClaim) !== pending || pending.redeemed) {
            return yield* new DesktopPinnedTlsError({
              reason: "claim_invalid",
              message: "The pinned TLS pairing session was cancelled before completion.",
            });
          }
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
          const committedEntry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry = {
            pin: effectivePin,
            ...(sessionId !== undefined ? { sessionId } : {}),
            ...(access.pinKey !== undefined ? { pinKey: access.pinKey } : {}),
            knownOrigins: [pending.remote.origin],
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
              );
              pending.state.committing = false;
              pending.state.pqRequiredDuringCommit = false;
            }
            return yield* mapStoreError(saved.failure);
          }
          const ratchetedDuringCommit =
            pending.state.pqRequiredDuringCommit || quiesce?.didRatchet() === true;
          if (ratchetedDuringCommit && !persistedEntry.pin.pqKem) {
            persistedEntry = withPq(persistedEntry, true);
            yield* store
              .markPqKemRatcheted({
                environmentId: pending.environmentId,
                expectedPin: persistedEntry.pin.pin,
              })
              .pipe(Effect.ignore);
          }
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
              Option.isSome(currentStored) &&
                prevCtx?.pin.pqKem === true &&
                !currentStored.value.pin.pqKem
                ? Option.some({
                    ...currentStored.value,
                    pin: { ...currentStored.value.pin, pqKem: true },
                  })
                : currentStored,
            );
          }
          const promotedContext =
            quiescedClaim || (persistedEntry.pin.pqKem && !claimContext.pin.pqKem)
              ? buildContextForPin(pending.environmentId, persistedEntry.pin)
              : claimContext;
          if (promotedContext !== claimContext) {
            claimContext.destroy();
            pending.contextRef.current = promotedContext;
          }
          pending.committedEntry = persistedEntry;
          pending.committedEpoch = bumpEpoch(pending.environmentId);
          lastRollbackEpoch.delete(pending.environmentId);
          if (!pending.keepClaimForCatalogSave) {
            lastRetainedEpoch.set(pending.environmentId, pending.committedEpoch);
            retainedEntryBaseline.delete(pending.environmentId);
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
      const restoredBaseline = withPq(baseline.value, preservePq);
      const quiesce = !restoredBaseline.pin.pqKem
        ? quiesceClassicalWrite(envId, prevCtx, siblings)
        : undefined;
      let persistedBaseline = restoredBaseline;
      const restoredRes = yield* Effect.result(
        store.savePin({
          environmentId: envId,
          entry: restoredBaseline,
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
      pendingClaims.delete(pending.claim);
      yield* closePendingForward;
      retainedEntryBaseline.delete(envId);
      const nextEpoch = bumpEpoch(envId);
      lastRollbackEpoch.set(envId, nextEpoch);
      const restoredPin: StoredTlsPin =
        quiesce !== undefined && quiesce.didRatchet() && !persistedBaseline.pin.pqKem
          ? { ...persistedBaseline.pin, pqKem: true }
          : persistedBaseline.pin;
      if (restoredPin.pqKem && !persistedBaseline.pin.pqKem) {
        yield* store
          .markPqKemRatcheted({ environmentId: envId, expectedPin: restoredPin.pin })
          .pipe(Effect.ignore);
      }
      const restored = buildContextForPin(envId, restoredPin);
      replaceContextForEnvironment(envId, restored);
      quiesce?.restoreSiblings(restoredPin.pqKem);
      return true;
    }
    const deletedRes = yield* Effect.result(store.deletePin(envId));
    if (Result.isFailure(deletedRes)) {
      return false;
    }
    pendingClaims.delete(pending.claim);
    yield* closePendingForward;
    retainedEntryBaseline.delete(envId);
    const nextEpoch = bumpEpoch(envId);
    lastRollbackEpoch.set(envId, nextEpoch);
    replaceContextForEnvironment(envId, null);
    if (!unpromotedSiblings(envId).some((s) => s.contextRef.current.pin.pqKem)) {
      observedPqEnvironments.delete(envId);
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
      retainedEntryBaseline.set(envId, Option.some(withPq(pending.committedEntry, preservePq)));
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
      const restoredEntry = withPq(pending.committedEntry, preservePq);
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
      pendingClaims.delete(pending.claim);
      const nextEpoch = bumpEpoch(envId);
      lastRetainedEpoch.set(envId, nextEpoch);
      lastRollbackEpoch.delete(envId);
      const finalPin: StoredTlsPin =
        quiesce !== undefined && quiesce.didRatchet() && !persistedEntry.pin.pqKem
          ? { ...persistedEntry.pin, pqKem: true }
          : persistedEntry.pin;
      if (finalPin.pqKem && !persistedEntry.pin.pqKem) {
        yield* store
          .markPqKemRatcheted({ environmentId: envId, expectedPin: finalPin.pin })
          .pipe(Effect.ignore);
      }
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
    return yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          const pending = pendingClaims.get(claim);
          if (pending === undefined) return !retain;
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
      writeCatalog: Effect.Effect<boolean, E, R>,
    ) {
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
              const writeResult = yield* Effect.result(writeCatalog);
              if (Result.isSuccess(writeResult) && writeResult.success) {
                if (pending.committedEpoch === epoch) {
                  lastRetainedEpoch.set(envId, epoch);
                  retainedEntryBaseline.delete(envId);
                  lastRollbackEpoch.delete(envId);
                  pendingClaims.delete(claim);
                } else {
                  const existingBaseline = retainedEntryBaseline.get(envId);
                  const preservePq =
                    claimRatchetedPq ||
                    (existingBaseline !== undefined &&
                      Option.isSome(existingBaseline) &&
                      existingBaseline.value.pin.pqKem);
                  retainedEntryBaseline.set(
                    envId,
                    Option.some(withPq(pending.committedEntry, preservePq)),
                  );
                  lastRetainedEpoch.set(
                    envId,
                    Math.max(lastRetainedEpoch.get(envId) ?? 0, pending.committedEpoch),
                  );
                  pendingClaims.delete(claim);
                }
                return { saved: true, retryable: false };
              }
              const rolledBack = yield* rollbackClaimUnlocked(pending);
              if (Result.isFailure(writeResult)) {
                return yield* Effect.fail(writeResult.failure);
              }
              return { saved: false, retryable: !rolledBack };
            }

            if (lastRollbackEpoch.get(envId) === epoch) {
              // Restore the claim's pin to disk BEFORE writing the catalog so catalog and pin store
              // never diverge if pin restoration fails transiently.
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
              const restoredEntry = withPq(pending.committedEntry, preservePq);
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
              const writeResult = yield* Effect.result(writeCatalog);
              if (Result.isSuccess(writeResult) && writeResult.success) {
                pendingClaims.delete(claim);
                const nextEpoch = bumpEpoch(envId);
                lastRetainedEpoch.set(envId, nextEpoch);
                lastRollbackEpoch.delete(envId);
                const finalPin: StoredTlsPin =
                  quiesce !== undefined && quiesce.didRatchet() && !persistedEntry.pin.pqKem
                    ? { ...persistedEntry.pin, pqKem: true }
                    : persistedEntry.pin;
                if (finalPin.pqKem && !persistedEntry.pin.pqKem) {
                  yield* store
                    .markPqKemRatcheted({ environmentId: envId, expectedPin: finalPin.pin })
                    .pipe(Effect.ignore);
                }
                replaceContextForEnvironment(envId, buildContextForPin(envId, finalPin));
                quiesce?.restoreSiblings(finalPin.pqKem);
                return { saved: true, retryable: false };
              }
              // Catalog write failed after pin restore succeeded: revert disk & memory to pre-restore
              // identity/session fields while preserving any observed PQ KEM ratchet.
              const observedPq =
                persistedEntry.pin.pqKem ||
                quiesce?.didRatchet() === true ||
                prevCtx?.pin.pqKem === true;
              let reverted = false;
              if (Option.isSome(preRestoreStored)) {
                const revertTarget = withPq(preRestoreStored.value, observedPq);
                let rolledBackEntry = revertTarget;
                const revertRes = yield* Effect.result(
                  store.savePin({
                    environmentId: envId,
                    entry: revertTarget,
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
                    yield* store
                      .markPqKemRatcheted({
                        environmentId: envId,
                        expectedPin: finalRevertedPin.pin,
                      })
                      .pipe(Effect.ignore);
                  }
                  replaceContextForEnvironment(envId, buildContextForPin(envId, finalRevertedPin));
                  quiesce?.restoreSiblings(finalRevertedPin.pqKem);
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
                pendingClaims.delete(claim);
                const key = forwardMapKey(envId, pending.remote.origin);
                if (forwards.get(key) === pending.forward) {
                  forwards.delete(key);
                }
                yield* closeManagedForward(pending.forward);
                if (envContexts.get(envId) !== pending.contextRef.current) {
                  pending.contextRef.current.destroy();
                }
              } else {
                const finalPersistedPin: StoredTlsPin =
                  (observedPq || quiesce?.didRatchet() === true) && !persistedEntry.pin.pqKem
                    ? { ...persistedEntry.pin, pqKem: true }
                    : persistedEntry.pin;
                if (finalPersistedPin.pqKem && !persistedEntry.pin.pqKem) {
                  yield* store
                    .markPqKemRatcheted({
                      environmentId: envId,
                      expectedPin: finalPersistedPin.pin,
                    })
                    .pipe(Effect.ignore);
                }
                pending.committedEntry = withPq(persistedEntry, finalPersistedPin.pqKem);
                pending.committedEpoch = bumpEpoch(envId);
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
    const remote = parseRemoteHttpOrigin(input.remoteHttpBaseUrl);
    if (remote === null) {
      return yield* new DesktopPinnedTlsError({
        reason: "invalid_url",
        message: `Pinned TLS forward requires an http:// address, got ${input.remoteHttpBaseUrl}.`,
      });
    }
    const existingResult = yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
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
            const managed = yield* ensureManagedForward(
              input.environmentId,
              remote,
              storedOpt.value.pin,
            );
            const ctx = envContexts.get(input.environmentId);
            return {
              _tag: "Ready" as const,
              result: {
                localHttpBaseUrl: managed.localHttpBaseUrl,
                localWsBaseUrl: managed.localWsBaseUrl,
                posture: postureOf(ctx?.pin ?? storedOpt.value.pin),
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
      ...(options.supportedAlgorithms !== undefined
        ? { supportedAlgorithms: options.supportedAlgorithms }
        : {}),
      ...(options.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: options.ecdhCurveOverride }
        : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    }).pipe(Effect.result);

    return yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          const latestOpt = yield* store
            .getPin(input.environmentId)
            .pipe(Effect.mapError(mapStoreError));
          let stored: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry;
          if (Option.isSome(latestOpt)) {
            // Another pairing or sync installed a pin while we probed; always use it (never downgrade).
            stored = latestOpt.value;
            if (stored.knownOrigins?.includes(remote.origin) !== true) {
              yield* store
                .recordKnownOrigin({ environmentId: input.environmentId, origin: remote.origin })
                .pipe(Effect.mapError(mapStoreError));
            }
          } else if (Result.isFailure(upgradeResult)) {
            if (currentEpoch(input.environmentId) !== existingResult.startEpoch) {
              return yield* new DesktopPinnedTlsError({
                reason: "pin_missing",
                message: `Environment ${input.environmentId} changed while upgrading to pinned TLS.`,
              });
            }
            return yield* new DesktopPinnedTlsError({
              reason: mapPinnedTlsErrorReason(upgradeResult.failure),
              message: upgradeResult.failure.message,
              cause: upgradeResult.failure,
            });
          } else if (currentEpoch(input.environmentId) !== existingResult.startEpoch) {
            return yield* new DesktopPinnedTlsError({
              reason: "pin_missing",
              message: `Environment ${input.environmentId} was removed while upgrading to pinned TLS.`,
            });
          } else {
            // Token-claims upgrade never receives a pinKey.
            stored = { pin: upgradeResult.success.pin, knownOrigins: [remote.origin] };
            yield* store
              .savePin({
                environmentId: input.environmentId,
                entry: stored,
              })
              .pipe(Effect.mapError(mapStoreError));
            const nextEpoch = bumpEpoch(input.environmentId);
            lastRetainedEpoch.set(input.environmentId, nextEpoch);
            retainedEntryBaseline.delete(input.environmentId);
            lastRollbackEpoch.delete(input.environmentId);
          }
          const managed = yield* ensureManagedForward(input.environmentId, remote, stored.pin);
          const ctx = envContexts.get(input.environmentId);
          return {
            localHttpBaseUrl: managed.localHttpBaseUrl,
            localWsBaseUrl: managed.localWsBaseUrl,
            posture: postureOf(ctx?.pin ?? stored.pin),
          } satisfies DesktopPinnedTlsEnsureForwardResult;
        }),
      ),
    );
  });

  const syncReportedPins: DesktopPinnedTlsForward["Service"]["syncReportedPins"] = Effect.fn(
    "desktop.pinnedTls.syncReportedPins",
  )(function* (input) {
    const readPinResult = () => Effect.result(store.getPin(input.environmentId));
    const effectivePostureOf = (pin: StoredTlsPin) => {
      const live = envContexts.get(input.environmentId);
      return postureOf(
        live !== undefined && live.pin.pin === pin.pin && live.pin.pqKem && !pin.pqKem
          ? live.pin
          : pin,
      );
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
        const epoch = currentEpoch(input.environmentId);
        const pinResult = yield* readPinResult();
        const live = envContexts.get(input.environmentId);
        return { startEpoch: epoch, pinResult, initialLive: live };
      }),
    );
    if (Result.isFailure(initial.pinResult)) {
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
            requirePqKem: stored?.pin.pqKem === true || initialLive?.pin.pqKem === true,
            supportedAlgorithms: [targetAlg],
            timeoutMs: probeTimeoutMs,
          }).pipe(Effect.map((pin) => ({ pin, origin: remote.origin }))),
        ),
      ).pipe(Effect.option);
      if (Option.isNone(verified)) {
        return stored !== undefined ? effectivePostureOf(stored.pin) : null;
      }
      const verifiedPin = verified.value.pin;
      const verifiedOrigin = verified.value.origin;
      return yield* opLock.withPermits(1)(
        Effect.uninterruptible(
          Effect.gen(function* () {
            const latestResult = yield* readPinResult();
            if (Result.isFailure(latestResult)) {
              return null;
            }
            const latest = latestResult.success;
            const prevCtx = envContexts.get(input.environmentId);
            const siblings = unpromotedSiblings(input.environmentId);
            // Abort if the environment was forgotten, re-paired, or rotated while probing.
            if (currentEpoch(input.environmentId) !== startEpoch) {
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
                yield* store
                  .markPqKemRatcheted({
                    environmentId: input.environmentId,
                    expectedPin: prevCtx.pin.pin,
                  })
                  .pipe(Effect.ignore);
                return postureOf(prevCtx.pin);
              }
              return Option.isSome(latest) ? effectivePostureOf(latest.value.pin) : null;
            }
            if (
              Option.isSome(latest) &&
              ((latest.value.pin.pqKem && !verifiedPin.pqKem) ||
                isAlgorithmDowngrade(latest.value.pin.alg, verifiedPin.alg))
            ) {
              syncLiveContextWithStored(latest.value.pin);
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
              return Option.isSome(latest) ? effectivePostureOf(latest.value.pin) : null;
            }
            const { replaced, pin: storedPin } = replacement.success;
            if (!replaced) {
              syncLiveContextWithStored(storedPin, quiesce?.quiescedPrev === true);
              quiesce?.restoreSiblings(storedPin.pqKem);
              return effectivePostureOf(storedPin);
            }
            const nextEpoch = bumpEpoch(input.environmentId);
            lastRetainedEpoch.set(input.environmentId, nextEpoch);
            retainedEntryBaseline.delete(input.environmentId);
            lastRollbackEpoch.delete(input.environmentId);
            const finalPin: StoredTlsPin =
              quiesce !== undefined && quiesce.didRatchet() && !storedPin.pqKem
                ? { ...storedPin, pqKem: true }
                : storedPin;
            if (finalPin.pqKem && !storedPin.pqKem) {
              yield* store
                .markPqKemRatcheted({
                  environmentId: input.environmentId,
                  expectedPin: finalPin.pin,
                })
                .pipe(Effect.ignore);
            }
            const nextContext = buildContextForPin(input.environmentId, finalPin);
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
      if (Option.isSome(upgraded)) {
        return postureOf(upgraded.value.pin);
      }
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
          yield* closeForwardsUnlocked({ environmentId });
          retainedEntryBaseline.delete(environmentId);
          lastRollbackEpoch.delete(environmentId);
          lastRetainedEpoch.delete(environmentId);
          activeClassicalWrites.delete(environmentId);
          observedPqEnvironments.delete(environmentId);
          bumpEpoch(environmentId);
          replaceContextForEnvironment(environmentId, null);
          yield* store.deletePin(environmentId).pipe(
            Effect.tapError((error) =>
              Effect.logWarning("Could not remove stored TLS pin while forgetting environment.", {
                environmentId,
                reason: error.reason,
              }),
            ),
            Effect.ignore,
          );
        }),
      ),
    );
  });

  const getPosture: DesktopPinnedTlsForward["Service"]["getPosture"] = Effect.fn(
    "desktop.pinnedTls.getPosture",
  )(function* (environmentId) {
    const live = envContexts.get(environmentId);
    if (live !== undefined) return postureOf(live.pin);
    const stored = yield* store.getPin(environmentId).pipe(Effect.mapError(mapStoreError));
    return Option.isSome(stored) ? postureOf(stored.value.pin) : null;
  });

  const closeAll: DesktopPinnedTlsForward["Service"]["closeAll"] = Effect.gen(function* () {
    const allForwards = new Set<ManagedLoopbackServer>();
    for (const managed of forwards.values()) allForwards.add(managed);
    for (const pending of pendingClaims.values()) {
      allForwards.add(pending.forward);
      pending.contextRef.current.destroy();
    }
    forwards.clear();
    pendingClaims.clear();
    retainedEntryBaseline.clear();
    lastRollbackEpoch.clear();
    lastRetainedEpoch.clear();
    activeClassicalWrites.clear();
    observedPqEnvironments.clear();
    for (const ctx of envContexts.values()) {
      ctx.destroy();
    }
    envContexts.clear();
    yield* Effect.forEach([...allForwards], closeManagedForward, {
      concurrency: "unbounded",
      discard: true,
    });
  });

  yield* Effect.addFinalizer(() => closeAll.pipe(Effect.ignore));

  return DesktopPinnedTlsForward.of({
    bootstrapPairing,
    redeemPairing,
    finishForwardClaim,
    finalizeForwardClaim,
    ensureForward,
    disconnect,
    forgetEnvironment,
    syncReportedPins,
    getPosture,
    closeAll,
  });
});

export const layer = (options: DesktopPinnedTlsForwardOptions = {}) =>
  Layer.effect(DesktopPinnedTlsForward, make(options));
