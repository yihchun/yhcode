import { clientCapabilities } from "@t3tools/client-runtime/connection";
import {
  bootstrapRemoteBearerSession,
  exchangeRemoteDpopAccessToken,
} from "@t3tools/client-runtime/authorization";
import { fetchRemoteEnvironmentDescriptor } from "@t3tools/client-runtime/environment";
import {
  type AuthSessionId,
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
import * as Exit from "effect/Exit";
import * as HttpClient from "effect/http/HttpClient";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";

import { makeLocalSocketOwnerCheck } from "../net/LocalSocketOwner.ts";
import * as DesktopPinnedTlsStore from "./DesktopPinnedTlsStore.ts";
import {
  type ManagedLoopbackServer,
  type ParsedRemoteHttpOrigin,
  parseRemoteHttpOrigin,
  startLoopbackForward as startSharedLoopbackForward,
} from "./PinnedLoopbackForward.ts";

// The pairing is redeemed for the web UI this app runs, which shows collaborators only their shares.
const DESKTOP_CLIENT_CAPABILITIES = clientCapabilities(true);
const SYNC_PROBE_TIMEOUT_MS = 3_000;

export class DesktopPinnedTlsError extends Schema.TaggedError<DesktopPinnedTlsError>()(
  "DesktopPinnedTlsError",
  {
    reason: DesktopPinnedTlsErrorReasonSchema,
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

const tlsError = (reason: DesktopPinnedTlsErrorReason, message: string, cause?: unknown) =>
  new DesktopPinnedTlsError({ reason, message, ...(cause !== undefined ? { cause } : {}) });

function mapPinnedTlsErrorReason(
  cause: PinnedTlsError | DesktopPinnedTlsStore.DesktopPinnedTlsStoreError,
): DesktopPinnedTlsErrorReason {
  if (cause._tag === "DesktopPinnedTlsStoreError") {
    return cause.reason === "load_failed" ? "store_corrupt" : "storage_unavailable";
  }
  switch (cause.reason) {
    case "connect_failed":
    case "rate_limited":
    case "old_server":
    case "not_direct_tls":
    case "credential_rejected":
    case "mac_mismatch":
    case "algorithm_downgrade":
    case "code_deadline_expired":
      return cause.reason;
    case "certificate_rejected":
    case "pin_mismatch":
    case "unsupported_certificate_algorithm":
      return "certificate_rejected";
    case "pq_kem_required":
    case "psk_dhe_ke_required":
      return "pq_kem_required";
    case "wrong_environment":
      return "environment_mismatch";
    default:
      return "bootstrap_failed";
  }
}

const mapStoreError = (cause: DesktopPinnedTlsStore.DesktopPinnedTlsStoreError) =>
  tlsError(
    cause.reason === "load_failed" ? "store_corrupt" : "storage_unavailable",
    cause.message,
    cause,
  );

const mapAuthExchangeReason = (cause: {
  readonly _tag: string;
  readonly status?: number;
}): DesktopPinnedTlsErrorReason => {
  if (cause._tag === "RemoteEnvironmentAuthUndeclaredStatusError") {
    return cause.status === 429
      ? "rate_limited"
      : (cause.status ?? 0) >= 500
        ? "connect_failed"
        : "redeem_failed";
  }
  switch (cause._tag) {
    case "RemoteEnvironmentAuthTimeoutError":
    case "RemoteEnvironmentAuthFetchError":
    case "RemoteEnvironmentAuthInvalidJsonError":
    case "EnvironmentInternalError":
    case "EnvironmentConnectApprovalPendingError":
      return "connect_failed";
    default:
      return "redeem_failed";
  }
};

const wrapAsInvalidPin = <A, E extends { readonly _tag: string; readonly message: string }, R>(
  effect: Effect.Effect<A, E, R>,
) =>
  effect.pipe(
    Effect.mapError((cause) =>
      cause._tag === "PinnedTlsError"
        ? (cause as unknown as PinnedTlsError)
        : new PinnedTlsError({ reason: "invalid_pin", message: cause.message, cause }),
    ),
  );

export interface DesktopPinnedTlsForwardOptions {
  /** Override advertised algorithms in tests (e.g. simulate Electron/BoringSSL P-256-only vs ML-DSA). */
  readonly supportedAlgorithms?: ReadonlyArray<TlsIdentityAlgorithm>;
  readonly ecdhCurveOverride?: string;
  readonly timeoutMs?: number;
  readonly onHandshake?: (info: {
    readonly environmentId: EnvironmentId;
    readonly resumed: boolean;
    readonly kemGroup: string;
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
    readonly commitForwardClaim: <E, R>(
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

const postureOf = (pin: StoredTlsPin): DesktopPinnedTlsPosture => ({
  mode: "pinned",
  alg: pin.alg,
  pin: pin.pin,
});

interface PendingOnboardingSession {
  readonly claim: string;
  readonly environmentId: EnvironmentId;
  readonly remote: ParsedRemoteHttpOrigin;
  readonly startForgetSeq: number;
  readonly startPinChangeSeq: number;
  readonly startEpoch: number;
  readonly startCloseGen: number;
  readonly contextRef: { current: PinnedTlsContext };
  readonly consumeHandshakeError: () => PinnedTlsError | undefined;
  readonly claimState: { promoted: boolean };
  readonly forward: ManagedLoopbackServer;
  redeeming: boolean;
  redeemed?: {
    readonly pin: StoredTlsPin;
    readonly sessionId?: AuthSessionId;
    readonly pinKey?: string;
  };
}

const forwardMapKey = (envId: EnvironmentId, remoteOrigin: string) => `${envId}\0${remoteOrigin}`;
const isPinnedTlsError = Schema.is(PinnedTlsError);
const isStoreError = Schema.is(DesktopPinnedTlsStore.DesktopPinnedTlsStoreError);
const isDesktopPinnedTlsError = Schema.is(DesktopPinnedTlsError);

export const make = Effect.fn("DesktopPinnedTlsForward.make")(function* (
  options: DesktopPinnedTlsForwardOptions = {},
) {
  const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
  const random = yield* SecureRandom.SecureRandom;
  const httpClient = yield* HttpClient.HttpClient;
  const isOwnLocalSocket = yield* makeLocalSocketOwnerCheck;
  const runtimeServices = yield* Effect.context<never>();

  const envContexts = new Map<EnvironmentId, PinnedTlsContext>();
  const envEpoch = new Map<EnvironmentId, number>();
  const forwards = new Map<string, ManagedLoopbackServer>();
  const inFlightForwards = new Map<ManagedLoopbackServer, EnvironmentId>();
  const pendingSessions = new Map<string, PendingOnboardingSession>();
  const repinInFlight = new Map<string, Promise<PinnedTlsContext | null>>();
  let forgetSeq = 0;
  const envForgetSeq = new Map<EnvironmentId, number>();
  let pinChangeSeq = 0;
  const envPinChangeSeq = new Map<EnvironmentId, number>();
  let closeGeneration = 0;
  let closingCount = 0;
  const isClosing = () => closingCount > 0;

  const opLock = yield* Semaphore.make(1);
  // Inner lock (acquired after opLock when both are held) serializing provisional
  // inFlightForwards bind+registration against forgetEnvironment/closeAll.
  const inFlightForwardLock = yield* Semaphore.make(1);

  const currentEpoch = (envId: EnvironmentId) => envEpoch.get(envId) ?? 0;
  const bumpEpoch = (envId: EnvironmentId) => {
    const next = currentEpoch(envId) + 1;
    envEpoch.set(envId, next);
    pinChangeSeq += 1;
    envPinChangeSeq.set(envId, pinChangeSeq);
    return next;
  };
  const isSessionStale = (pending: PendingOnboardingSession) =>
    isClosing() ||
    closeGeneration !== pending.startCloseGen ||
    (envForgetSeq.get(pending.environmentId) ?? 0) > pending.startForgetSeq ||
    (envPinChangeSeq.get(pending.environmentId) ?? 0) > pending.startPinChangeSeq ||
    currentEpoch(pending.environmentId) !== pending.startEpoch;
  const runSyncEffect = Effect.runPromiseWith(runtimeServices);
  const getStoredPin = (envId: EnvironmentId) =>
    store.getPin(envId).pipe(Effect.mapError(mapStoreError));
  const closeManagedForward = (managed: ManagedLoopbackServer) =>
    Effect.promise(() => managed.close());

  const sharedBootstrapOpts = (timeoutOverride?: number) => {
    const timeoutMs = timeoutOverride ?? options.timeoutMs;
    return {
      ...(options.supportedAlgorithms !== undefined
        ? { supportedAlgorithms: options.supportedAlgorithms }
        : {}),
      ...(options.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: options.ecdhCurveOverride }
        : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    };
  };

  const replaceContextForEnvironment = (
    envId: EnvironmentId,
    nextContext: PinnedTlsContext | null,
  ) => {
    const previous = envContexts.get(envId);
    if (previous !== undefined && previous !== nextContext) previous.destroy();
    const prefix = `${envId}\0`;
    for (const [key, managed] of forwards) {
      if (key.startsWith(prefix)) managed.destroyConnections();
    }
    if (nextContext === null) envContexts.delete(envId);
    else envContexts.set(envId, nextContext);
  };

  const buildContextForPin = (envId: EnvironmentId, pin: StoredTlsPin): PinnedTlsContext =>
    createPinnedTlsContext(pin, {
      ...(options.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: options.ecdhCurveOverride }
        : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      ...(options.onHandshake !== undefined
        ? { onHandshake: (info) => options.onHandshake?.({ environmentId: envId, ...info }) }
        : {}),
    });

  const startLoopbackForward = (input: {
    readonly remote: ParsedRemoteHttpOrigin;
    readonly getContext: () => PinnedTlsContext | undefined;
    readonly onCertRejected?: () => Promise<PinnedTlsContext | null>;
    readonly onHandshakeError?: (error: unknown) => void;
  }) =>
    startSharedLoopbackForward({ ...input, isOwnLocalSocket }).pipe(
      Effect.mapError((cause) => tlsError("forward_failed", cause.message, cause)),
    );

  const ensureManagedForward = Effect.fn("desktop.pinnedTls.ensureManagedForward")(function* (
    envId: EnvironmentId,
    remote: ParsedRemoteHttpOrigin,
    pin: StoredTlsPin,
  ) {
    const existingCtx = envContexts.get(envId);
    if (
      existingCtx === undefined ||
      existingCtx.pin.pin !== pin.pin ||
      existingCtx.pin.alg !== pin.alg
    ) {
      replaceContextForEnvironment(envId, buildContextForPin(envId, pin));
    }
    const key = forwardMapKey(envId, remote.origin);
    const existing = forwards.get(key);
    if (existing !== undefined) return existing;
    const created = yield* startLoopbackForward({
      remote,
      getContext: () => envContexts.get(envId),
      onCertRejected: () => repinWithPinKey(envId, remote.origin),
    });
    forwards.set(key, created);
    return created;
  });

  /**
   * Silently re-pins an environment using its stored 256-bit `pinKey` after a planned server
   * cert rotation or `p256 -> ml-dsa-65` capability upgrade. Single-flight per `(environment, origin)`.
   */
  const repinWithPinKey = (
    envId: EnvironmentId,
    remoteOrigin: string,
    timeoutMsOverride?: number,
  ): Promise<PinnedTlsContext | null> => {
    const flightKey = forwardMapKey(envId, remoteOrigin);
    const existing = repinInFlight.get(flightKey);
    if (existing !== undefined) return existing;
    const startCloseGen = closeGeneration;
    const startForgetSeq = forgetSeq;
    const aborted = () =>
      closeGeneration !== startCloseGen ||
      isClosing() ||
      (envForgetSeq.get(envId) ?? 0) > startForgetSeq;
    const promise = runSyncEffect(
      Effect.gen(function* () {
        const snapshot = yield* opLock.withPermits(1)(
          Effect.gen(function* () {
            if (aborted()) return null;
            return {
              startEpoch: currentEpoch(envId),
              storedOpt: yield* store.getPin(envId).pipe(Effect.orElseSucceed(Option.none)),
            };
          }),
        );
        if (snapshot === null || Option.isNone(snapshot.storedOpt)) return null;
        const stored = snapshot.storedOpt.value;
        const { pinKey, sessionId } = stored;
        if (pinKey === undefined || sessionId === undefined) return null;

        const repinned = yield* bootstrapKeyPin({
          baseUrl: remoteOrigin,
          credential: { kind: "pin-key", sessionId, pinKey },
          expectedEnvironmentId: envId,
          previousAlg: stored.pin.alg,
          ...sharedBootstrapOpts(timeoutMsOverride),
        }).pipe(Effect.option);
        if (Option.isNone(repinned)) return null;

        return yield* opLock.withPermits(1)(
          Effect.uninterruptible(
            Effect.gen(function* () {
              if (aborted()) return null;
              if (currentEpoch(envId) !== snapshot.startEpoch) {
                const live = envContexts.get(envId);
                return live !== undefined && live.pin.pin === repinned.value.pin.pin ? live : null;
              }
              let persistedEntry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry = {
                pin: repinned.value.pin,
                sessionId,
                pinKey,
              };
              const applied = yield* store
                .savePin({
                  environmentId: envId,
                  entry: persistedEntry,
                  expectedCurrentPin: stored.pin.pin,
                  expectedPinKey: pinKey,
                  expectedSessionId: sessionId,
                  onPersisted: (entry) => {
                    persistedEntry = entry;
                  },
                })
                .pipe(Effect.orElseSucceed(() => false));
              if (!applied) return null;
              bumpEpoch(envId);
              const nextContext = buildContextForPin(envId, persistedEntry.pin);
              replaceContextForEnvironment(envId, nextContext);
              return nextContext;
            }),
          ),
        );
      }),
    ).finally(() => {
      if (repinInFlight.get(flightKey) === promise) repinInFlight.delete(flightKey);
    });
    repinInFlight.set(flightKey, promise);
    return promise;
  };

  const bootstrapPairing: DesktopPinnedTlsForward["Service"]["bootstrapPairing"] = Effect.fn(
    "desktop.pinnedTls.bootstrapPairing",
  )(function* (input) {
    const startCloseGen = closeGeneration;
    const startForgetSeq = forgetSeq;
    const startPinChangeSeq = pinChangeSeq;
    const wasForgottenOrClosed = (envId: EnvironmentId) =>
      closeGeneration !== startCloseGen ||
      isClosing() ||
      (envForgetSeq.get(envId) ?? 0) > startForgetSeq ||
      (envPinChangeSeq.get(envId) ?? 0) > startPinChangeSeq;

    const remote = parseRemoteHttpOrigin(input.remoteHttpBaseUrl);
    if (remote === null) {
      return yield* tlsError(
        "invalid_url",
        `Pinned TLS pairing requires an http:// address, got ${input.remoteHttpBaseUrl}.`,
      );
    }
    if (classifyPairingCodePolicy(input.pairingCode) !== "require-pin") {
      return yield* tlsError(
        "plaintext_opt_in_required",
        "This server uses an older pairing code and cannot encrypt direct HTTP connections.",
      );
    }
    const parsedCode = normalizePairingCode(input.pairingCode);
    if (parsedCode === undefined) {
      return yield* tlsError("bootstrap_failed", "The pairing code format is invalid.");
    }

    const expectedPrevAlg =
      input.expectedEnvironmentId !== undefined
        ? Option.getOrUndefined(yield* getStoredPin(input.expectedEnvironmentId))?.pin.alg
        : undefined;
    const codeHash = DesktopPinnedTlsStore.hashPairingCodeForDeadline(parsedCode.normalized);

    const bootstrapped = yield* bootstrapKeyPin({
      baseUrl: remote.origin,
      credential: { kind: "pairing-code", code: input.pairingCode },
      ...(input.expectedEnvironmentId !== undefined
        ? { expectedEnvironmentId: input.expectedEnvironmentId }
        : {}),
      ...(expectedPrevAlg !== undefined ? { previousAlg: expectedPrevAlg } : {}),
      ...sharedBootstrapOpts(),
      onBeforeSendRequest: () => wrapAsInvalidPin(store.checkAndStartCodeDeadline(codeHash)),
      onAfterResponse: () => wrapAsInvalidPin(store.assertWithinCodeDeadline(codeHash)),
    }).pipe(
      Effect.mapError((cause) =>
        tlsError(
          cause.reason === "invalid_pin" && isDesktopPinnedTlsError(cause.cause)
            ? cause.cause.reason
            : cause.reason === "invalid_pin" && isStoreError(cause.cause)
              ? mapStoreError(cause.cause).reason
              : mapPinnedTlsErrorReason(cause),
          cause.message,
          cause,
        ),
      ),
    );

    const envId = bootstrapped.environmentId;
    if (wasForgottenOrClosed(envId)) {
      return yield* tlsError(
        "claim_invalid",
        "The environment was forgotten while pairing was in progress.",
      );
    }
    const existingOpt = yield* getStoredPin(envId);
    if (
      Option.isSome(existingOpt) &&
      isAlgorithmDowngrade(existingOpt.value.pin.alg, bootstrapped.pin.alg)
    ) {
      return yield* tlsError(
        "algorithm_downgrade",
        `Refusing to downgrade pinned TLS algorithm from ${existingOpt.value.pin.alg} to ${bootstrapped.pin.alg}. Remove the environment to re-pair.`,
      );
    }

    const claimState = { promoted: false };
    const contextRef = {
      current: buildContextForPin(envId, bootstrapped.pin),
    };
    let lastClaimHandshakeError: PinnedTlsError | undefined;
    const consumeHandshakeError = () => {
      const error = lastClaimHandshakeError;
      lastClaimHandshakeError = undefined;
      return error;
    };

    let forward: ManagedLoopbackServer | undefined;
    let registeredToken: string | undefined;
    const { descriptor, claim, boundForward } = yield* Effect.uninterruptibleMask((restore) =>
      Effect.gen(function* () {
        const started = yield* restore(
          inFlightForwardLock.withPermits(1)(
            Effect.uninterruptible(
              Effect.gen(function* () {
                if (wasForgottenOrClosed(envId)) {
                  return yield* tlsError(
                    "claim_invalid",
                    "The environment was forgotten while pairing was in progress.",
                  );
                }
                const bound = yield* startLoopbackForward({
                  remote,
                  getContext: () =>
                    claimState.promoted ? envContexts.get(envId) : contextRef.current,
                  onCertRejected: () =>
                    claimState.promoted
                      ? repinWithPinKey(envId, remote.origin)
                      : Promise.resolve(null),
                  onHandshakeError: (error) => {
                    if (!claimState.promoted && isPinnedTlsError(error))
                      lastClaimHandshakeError = error;
                  },
                });
                if (wasForgottenOrClosed(envId)) {
                  yield* closeManagedForward(bound);
                  return yield* tlsError(
                    "claim_invalid",
                    "The environment was forgotten while pairing was in progress.",
                  );
                }
                forward = bound;
                inFlightForwards.set(bound, envId);
                return bound;
              }),
            ),
          ),
        );

        const descriptor = yield* restore(
          fetchRemoteEnvironmentDescriptor({ httpBaseUrl: started.localHttpBaseUrl }).pipe(
            Effect.provideService(HttpClient.HttpClient, httpClient),
            Effect.mapError((cause) => {
              if (wasForgottenOrClosed(envId)) {
                return tlsError(
                  "claim_invalid",
                  "The environment was forgotten while pairing was in progress.",
                  cause,
                );
              }
              const hsErr = consumeHandshakeError();
              if (
                hsErr !== undefined &&
                (hsErr.reason === "pq_kem_required" || hsErr.reason === "psk_dhe_ke_required")
              ) {
                return tlsError("pq_kem_required", hsErr.message, hsErr);
              }
              return tlsError(
                "connect_failed",
                `Could not read environment descriptor over pinned TLS: ${cause.message}`,
                cause,
              );
            }),
          ),
        );
        if (descriptor.environmentId !== envId) {
          return yield* tlsError(
            "environment_mismatch",
            `Descriptor environment ${descriptor.environmentId} did not match authenticated pin environment ${envId}.`,
          );
        }

        const nextClaim = yield* restore(
          opLock.withPermits(1)(
            Effect.uninterruptible(
              Effect.gen(function* () {
                if (wasForgottenOrClosed(envId)) {
                  return yield* tlsError(
                    "claim_invalid",
                    "The environment changed or was forgotten while pairing was in progress.",
                  );
                }
                const latestStored = yield* getStoredPin(envId);
                if (
                  Option.isSome(latestStored) &&
                  isAlgorithmDowngrade(latestStored.value.pin.alg, contextRef.current.pin.alg)
                ) {
                  return yield* tlsError(
                    "algorithm_downgrade",
                    `Refusing to downgrade pinned TLS algorithm from ${latestStored.value.pin.alg} to ${contextRef.current.pin.alg}. Remove the environment to re-pair.`,
                  );
                }
                const token = (yield* random.uuidV4()).replace(/-/g, "");
                pendingSessions.set(token, {
                  claim: token,
                  environmentId: envId,
                  remote,
                  startForgetSeq,
                  startPinChangeSeq,
                  startEpoch: currentEpoch(envId),
                  startCloseGen,
                  contextRef,
                  consumeHandshakeError,
                  claimState,
                  forward: started,
                  redeeming: false,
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
        if (forward !== undefined) inFlightForwards.delete(forward);
        if (Exit.isSuccess(exit)) return Effect.void;
        if (registeredToken !== undefined)
          return finishForwardClaim(registeredToken, false).pipe(Effect.asVoid);
        return forward !== undefined
          ? closeManagedForward(forward).pipe(
              Effect.andThen(Effect.sync(() => contextRef.current.destroy())),
            )
          : Effect.sync(() => contextRef.current.destroy());
      }),
    );

    return {
      environmentId: envId,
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
    const pending = pendingSessions.get(input.forwardClaim);
    if (
      pending === undefined ||
      pending.redeemed !== undefined ||
      pending.redeeming ||
      isSessionStale(pending)
    ) {
      return yield* tlsError(
        "claim_invalid",
        "The pinned TLS pairing session is no longer active. Try pairing again.",
      );
    }

    pending.redeeming = true;
    const credential =
      normalizePairingCode(input.pairingCode)?.normalized ?? input.pairingCode.trim();
    return yield* Effect.gen(function* () {
      if (
        pendingSessions.get(input.forwardClaim) !== pending ||
        pending.redeemed !== undefined ||
        isSessionStale(pending)
      ) {
        return yield* tlsError(
          "claim_invalid",
          "The pinned TLS pairing session was cancelled before completion.",
        );
      }
      pending.consumeHandshakeError();
      const baseExchange = {
        httpBaseUrl: pending.forward.localHttpBaseUrl,
        credential,
        ...(input.clientMetadata !== undefined ? { clientMetadata: input.clientMetadata } : {}),
        capabilities: DESKTOP_CLIENT_CAPABILITIES,
      };
      const access = yield* (
        input.dpopProof !== undefined
          ? exchangeRemoteDpopAccessToken({ ...baseExchange, dpopProof: input.dpopProof })
          : bootstrapRemoteBearerSession(baseExchange)
      ).pipe(
        Effect.provideService(HttpClient.HttpClient, httpClient),
        Effect.mapError((cause) => {
          if (
            closeGeneration !== startCloseGen ||
            pendingSessions.get(input.forwardClaim) !== pending ||
            isSessionStale(pending)
          ) {
            return tlsError(
              "claim_invalid",
              "The pinned TLS pairing session was cancelled before completion.",
              cause,
            );
          }
          const hsErr = pending.consumeHandshakeError();
          if (
            cause._tag === "RemoteEnvironmentAuthFetchError" &&
            hsErr !== undefined &&
            (hsErr.reason === "pq_kem_required" || hsErr.reason === "psk_dhe_ke_required")
          ) {
            return tlsError("pq_kem_required", hsErr.message, hsErr);
          }
          return tlsError(mapAuthExchangeReason(cause), cause.message, cause);
        }),
      );

      const sessionId = sessionIdFromToken(access.access_token);
      // Keep redeemed state strictly in memory until `commitForwardClaim` / `finishForwardClaim(claim, true)` commits.
      const redeemedPin = yield* opLock.withPermits(1)(
        Effect.uninterruptible(
          Effect.gen(function* () {
            if (
              closeGeneration !== startCloseGen ||
              pendingSessions.get(input.forwardClaim) !== pending ||
              pending.redeemed !== undefined ||
              isSessionStale(pending)
            ) {
              return yield* tlsError(
                "claim_invalid",
                "The pinned TLS pairing session was cancelled before completion.",
              );
            }
            const currentPin = pending.contextRef.current.pin;
            const latestStored = yield* getStoredPin(pending.environmentId);
            if (
              Option.isSome(latestStored) &&
              isAlgorithmDowngrade(latestStored.value.pin.alg, currentPin.alg)
            ) {
              return yield* tlsError(
                "algorithm_downgrade",
                `Refusing to downgrade pinned TLS algorithm from ${latestStored.value.pin.alg} to ${currentPin.alg}. Remove the environment to re-pair.`,
              );
            }
            pending.redeemed = {
              pin: currentPin,
              ...(sessionId !== undefined ? { sessionId } : {}),
              ...(access.pinKey !== undefined ? { pinKey: access.pinKey } : {}),
            };
            return currentPin;
          }),
        ),
      );

      return {
        access_token: access.access_token,
        token_type: access.token_type,
        expires_in: access.expires_in,
        ...(sessionId !== undefined ? { session_id: sessionId } : {}),
        posture: postureOf(redeemedPin),
        ...(access.collaborator !== undefined ? { collaborator: access.collaborator } : {}),
      } satisfies DesktopPinnedTlsRedeemPairingResult;
    }).pipe(
      Effect.onExit(() =>
        Effect.sync(() => {
          pending.redeeming = false;
        }),
      ),
    );
  });

  const discardPendingSession = (pending: PendingOnboardingSession) =>
    closeManagedForward(pending.forward).pipe(
      Effect.andThen(Effect.sync(() => pending.contextRef.current.destroy())),
    );

  const validatePendingCommitUnlocked = Effect.fn(
    "desktop.pinnedTls.validatePendingCommitUnlocked",
  )(function* (pending: PendingOnboardingSession) {
    if (pending.redeemed === undefined || isSessionStale(pending)) {
      return { _tag: "Invalid" as const };
    }
    const envId = pending.environmentId;
    const { redeemed } = pending;
    const currentStoredRes = yield* Effect.result(store.getPin(envId));
    if (Result.isFailure(currentStoredRes)) {
      yield* Effect.logWarning("Could not read pinned TLS store before committing pairing.", {
        environmentId: envId,
        reason: currentStoredRes.failure.reason,
      });
      return { _tag: "Invalid" as const };
    }
    const existingStored = Option.getOrUndefined(currentStoredRes.success);
    if (
      existingStored !== undefined &&
      isAlgorithmDowngrade(existingStored.pin.alg, redeemed.pin.alg)
    ) {
      return { _tag: "Invalid" as const };
    }
    return {
      _tag: "Valid" as const,
      entryToSave: {
        pin: redeemed.pin,
        ...(redeemed.sessionId !== undefined ? { sessionId: redeemed.sessionId } : {}),
        ...(redeemed.pinKey !== undefined ? { pinKey: redeemed.pinKey } : {}),
      } satisfies DesktopPinnedTlsStore.StoredDesktopTlsPinEntry,
    };
  });

  const commitPendingUnlocked = Effect.fn("desktop.pinnedTls.commitPendingUnlocked")(function* (
    pending: PendingOnboardingSession,
  ) {
    pendingSessions.delete(pending.claim);
    const validation = yield* validatePendingCommitUnlocked(pending);
    if (validation._tag === "Invalid") {
      yield* discardPendingSession(pending);
      return false;
    }

    const envId = pending.environmentId;
    const saveRes = yield* Effect.result(
      store.savePin({
        environmentId: envId,
        entry: validation.entryToSave,
      }),
    );
    if (Result.isFailure(saveRes) || !saveRes.success) {
      yield* Effect.logWarning("Could not persist pinned TLS credentials on pairing commit.", {
        environmentId: envId,
        ...(Result.isFailure(saveRes) ? { reason: saveRes.failure.reason } : {}),
      });
      yield* discardPendingSession(pending);
      return false;
    }

    bumpEpoch(envId);
    pending.claimState.promoted = true;
    replaceContextForEnvironment(envId, pending.contextRef.current);

    const key = forwardMapKey(envId, pending.remote.origin);
    const previousForward = forwards.get(key);
    if (previousForward !== undefined && previousForward !== pending.forward) {
      yield* closeManagedForward(previousForward);
    }
    forwards.set(key, pending.forward);
    return true;
  });

  const finishForwardClaim: DesktopPinnedTlsForward["Service"]["finishForwardClaim"] = Effect.fn(
    "desktop.pinnedTls.finishForwardClaim",
  )(function* (claim, retain) {
    return yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          const pending = pendingSessions.get(claim);
          if (pending === undefined) return !retain;
          if (!retain) {
            pendingSessions.delete(claim);
            yield* discardPendingSession(pending);
            return true;
          }
          return yield* commitPendingUnlocked(pending);
        }),
      ),
    );
  });

  const commitForwardClaim: DesktopPinnedTlsForward["Service"]["commitForwardClaim"] = Effect.fn(
    "desktop.pinnedTls.commitForwardClaim",
  )(function* <E, R>(
    claim: string,
    writeCatalog: Effect.Effect<boolean | "stored" | "conflict" | "unavailable", E, R>,
  ) {
    return yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          const pending = pendingSessions.get(claim);
          if (pending === undefined) {
            return { saved: false, retryable: false };
          }
          const validation = yield* validatePendingCommitUnlocked(pending);
          if (validation._tag === "Invalid") {
            pendingSessions.delete(claim);
            yield* discardPendingSession(pending);
            return { saved: false, retryable: false };
          }
          const writeRes = yield* Effect.result(writeCatalog);
          if (Result.isFailure(writeRes)) {
            pendingSessions.delete(claim);
            yield* discardPendingSession(pending);
            return yield* Effect.fail(writeRes.failure);
          }
          if (writeRes.success === "conflict") {
            return { saved: false, retryable: true, conflict: true };
          }
          if (writeRes.success !== true && writeRes.success !== "stored") {
            pendingSessions.delete(claim);
            yield* discardPendingSession(pending);
            return { saved: false, retryable: false };
          }
          // Catalog succeeded: perform one atomic pin write and promote the forwarder. If the
          // rare mid-commit store write fails, surface failure instead of reporting `"stored"`.
          const committed = yield* commitPendingUnlocked(pending);
          return { saved: committed, retryable: false };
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
      return yield* tlsError(
        "invalid_url",
        `Pinned TLS forward requires an http:// address, got ${input.remoteHttpBaseUrl}.`,
      );
    }

    const readyOrUpgrade = yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          if (closeGeneration !== startCloseGen || isClosing()) {
            return yield* tlsError(
              "connect_failed",
              "Pinned TLS forward was closed before connecting.",
            );
          }
          if ((envForgetSeq.get(input.environmentId) ?? 0) > startForgetSeq) {
            return yield* tlsError(
              "pin_missing",
              `Environment ${input.environmentId} was forgotten before connecting.`,
            );
          }
          const startEpoch = currentEpoch(input.environmentId);
          const storedOpt = yield* getStoredPin(input.environmentId);
          if (Option.isSome(storedOpt)) {
            const managed = yield* ensureManagedForward(
              input.environmentId,
              remote,
              storedOpt.value.pin,
            );
            return {
              _tag: "Ready" as const,
              result: {
                localHttpBaseUrl: managed.localHttpBaseUrl,
                localWsBaseUrl: managed.localWsBaseUrl,
                posture: postureOf(
                  envContexts.get(input.environmentId)?.pin ?? storedOpt.value.pin,
                ),
              } satisfies DesktopPinnedTlsEnsureForwardResult,
            };
          }
          if (input.bearerToken === undefined) {
            return yield* tlsError(
              "pin_missing",
              `No pinned TLS certificate is stored for environment ${input.environmentId}. Re-add the environment to pair again.`,
            );
          }
          return { _tag: "NeedsUpgrade" as const, startEpoch, bearerToken: input.bearerToken };
        }),
      ),
    );
    if (readyOrUpgrade._tag === "Ready") return readyOrUpgrade.result;

    // Legacy pre-upgrade unpinned pairing: bootstrap via token claims outside opLock.
    const upgradeResult = yield* bootstrapKeyPin({
      baseUrl: remote.origin,
      credential: { kind: "token-claims", sessionToken: readyOrUpgrade.bearerToken },
      expectedEnvironmentId: input.environmentId,
      ...sharedBootstrapOpts(),
    }).pipe(Effect.result);

    return yield* opLock.withPermits(1)(
      Effect.uninterruptible(
        Effect.gen(function* () {
          if (closeGeneration !== startCloseGen || isClosing()) {
            return yield* tlsError(
              "connect_failed",
              "Pinned TLS forward was closed while upgrading to pinned TLS.",
            );
          }
          if ((envForgetSeq.get(input.environmentId) ?? 0) > startForgetSeq) {
            return yield* tlsError(
              "pin_missing",
              `Environment ${input.environmentId} was forgotten while upgrading to pinned TLS.`,
            );
          }
          const latestOpt = yield* getStoredPin(input.environmentId);
          let effectivePin: StoredTlsPin;
          if (Option.isSome(latestOpt)) {
            effectivePin = latestOpt.value.pin;
          } else if (Result.isFailure(upgradeResult)) {
            if (currentEpoch(input.environmentId) !== readyOrUpgrade.startEpoch) {
              return yield* tlsError(
                "pin_missing",
                `Environment ${input.environmentId} changed while upgrading to pinned TLS.`,
              );
            }
            return yield* tlsError(
              mapPinnedTlsErrorReason(upgradeResult.failure),
              upgradeResult.failure.message,
              upgradeResult.failure,
            );
          } else if (currentEpoch(input.environmentId) !== readyOrUpgrade.startEpoch) {
            return yield* tlsError(
              "pin_missing",
              `Environment ${input.environmentId} was removed while upgrading to pinned TLS.`,
            );
          } else {
            let persistedEntry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry = {
              pin: upgradeResult.success.pin,
            };
            yield* store
              .savePin({
                environmentId: input.environmentId,
                entry: persistedEntry,
                onPersisted: (entry) => {
                  persistedEntry = entry;
                },
              })
              .pipe(Effect.mapError(mapStoreError));
            bumpEpoch(input.environmentId);
            replaceContextForEnvironment(
              input.environmentId,
              buildContextForPin(input.environmentId, persistedEntry.pin),
            );
            effectivePin = persistedEntry.pin;
          }
          const managed = yield* ensureManagedForward(input.environmentId, remote, effectivePin);
          return {
            localHttpBaseUrl: managed.localHttpBaseUrl,
            localWsBaseUrl: managed.localWsBaseUrl,
            posture: postureOf(envContexts.get(input.environmentId)?.pin ?? effectivePin),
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
    if (isClosing()) return null;

    const readPinResult = () => Effect.result(store.getPin(input.environmentId));
    const currentPosture = () =>
      Effect.map(readPinResult(), (res) =>
        Result.isSuccess(res) && Option.isSome(res.success)
          ? postureOf(res.success.value.pin)
          : null,
      );

    if (input.reportedPins.length === 0) return yield* currentPosture();
    const supportedAlgorithms = canonicalizeTlsAlgorithms(
      options.supportedAlgorithms ?? detectNodeTlsCapabilities().supportedAlgorithms,
    );
    const targetAlg = highestMutualTlsAlgorithm(
      supportedAlgorithms,
      input.reportedPins.map((entry) => entry.alg),
    );
    if (targetAlg === undefined) return yield* currentPosture();
    const targetReported = input.reportedPins.find((entry) => entry.alg === targetAlg);
    if (targetReported === undefined) return null;

    const initial = yield* opLock.withPermits(1)(
      Effect.gen(function* () {
        if (closeGeneration !== startCloseGen || isClosing()) return null;
        return {
          startEpoch: currentEpoch(input.environmentId),
          pinResult: yield* readPinResult(),
        };
      }),
    );
    if (initial === null || Result.isFailure(initial.pinResult)) return null;

    const { startEpoch } = initial;
    const stored = Option.getOrUndefined(initial.pinResult.success);
    const probeTimeoutMs = Math.min(
      options.timeoutMs ?? SYNC_PROBE_TIMEOUT_MS,
      SYNC_PROBE_TIMEOUT_MS,
    );
    const parsedRemotes = input.remoteHttpBaseUrls
      .map(parseRemoteHttpOrigin)
      .filter((remote): remote is ParsedRemoteHttpOrigin => remote !== null);

    const readPostureOnFallback = Effect.fn("desktop.pinnedTls.syncReportedPins.fallbackPosture")(
      function* () {
        if (closeGeneration !== startCloseGen) return null;
        if (currentEpoch(input.environmentId) !== startEpoch) {
          return yield* opLock.withPermits(1)(
            closeGeneration !== startCloseGen ? Effect.succeed(null) : currentPosture(),
          );
        }
        return stored !== undefined ? postureOf(stored.pin) : null;
      },
    );

    if (input.viaTrustedHttps) {
      if (
        stored !== undefined &&
        ((stored.pin.alg === targetAlg && stored.pin.pin === targetReported.pin) ||
          isAlgorithmDowngrade(stored.pin.alg, targetAlg))
      ) {
        return postureOf(stored.pin);
      }
      if (parsedRemotes.length === 0) {
        return stored !== undefined ? postureOf(stored.pin) : null;
      }

      const verified = yield* Effect.raceAll(
        parsedRemotes.map((remote) =>
          fetchAndVerifyLearnedPin({
            baseUrl: remote.origin,
            reportedPins: [targetReported],
            supportedAlgorithms: [targetAlg],
            timeoutMs: probeTimeoutMs,
          }),
        ),
      ).pipe(Effect.option);

      if (closeGeneration !== startCloseGen || isClosing()) return null;
      if (Option.isNone(verified)) return yield* readPostureOnFallback();
      const verifiedPin = verified.value;

      return yield* opLock.withPermits(1)(
        Effect.uninterruptible(
          Effect.gen(function* () {
            if (
              closeGeneration !== startCloseGen ||
              isClosing() ||
              (envForgetSeq.get(input.environmentId) ?? 0) > startForgetSeq
            ) {
              return null;
            }
            const latestResult = yield* readPinResult();
            if (Result.isFailure(latestResult)) return null;
            const latest = latestResult.success;
            if (currentEpoch(input.environmentId) !== startEpoch) {
              return Option.isSome(latest) ? postureOf(latest.value.pin) : null;
            }
            const replacement = yield* Effect.result(
              store.retirePinKeyAndReplacePin({
                environmentId: input.environmentId,
                pin: verifiedPin,
              }),
            );
            if (Result.isFailure(replacement)) {
              return Option.isSome(latest) ? postureOf(latest.value.pin) : null;
            }
            const { replaced, pin: storedPin } = replacement.success;
            if (!replaced) return postureOf(storedPin);
            bumpEpoch(input.environmentId);
            replaceContextForEnvironment(
              input.environmentId,
              buildContextForPin(input.environmentId, storedPin),
            );
            return postureOf(storedPin);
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

    // Treat a stronger mutually-supported algorithm only as a hint to upgrade via pinKey.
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
      if (closeGeneration !== startCloseGen) return null;
      return Option.isSome(upgraded)
        ? postureOf(upgraded.value.pin)
        : yield* readPostureOnFallback();
    }

    return postureOf(stored.pin);
  });

  const closeForwardsUnlocked = Effect.fn("desktop.pinnedTls.closeForwardsUnlocked")(function* (
    input: DesktopPinnedTlsDisconnectInput,
  ) {
    const origin =
      input.remoteHttpBaseUrl === undefined
        ? null
        : (parseRemoteHttpOrigin(input.remoteHttpBaseUrl)?.origin ?? null);
    for (const [key, managed] of Array.from(forwards.entries())) {
      if (
        origin !== null
          ? key === forwardMapKey(input.environmentId, origin)
          : key.startsWith(`${input.environmentId}\0`)
      ) {
        forwards.delete(key);
        yield* closeManagedForward(managed);
      }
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
          bumpEpoch(environmentId);
          replaceContextForEnvironment(environmentId, null);
          for (const [claimId, pending] of Array.from(pendingSessions.entries())) {
            if (pending.environmentId === environmentId) {
              pendingSessions.delete(claimId);
              yield* closeManagedForward(pending.forward);
              pending.contextRef.current.destroy();
            }
          }
          for (const managed of inFlightToClose) yield* closeManagedForward(managed);
          yield* closeForwardsUnlocked({ environmentId });
          yield* store.deletePin(environmentId).pipe(Effect.mapError(mapStoreError));
        }),
      ),
    );
  });

  const getPosture: DesktopPinnedTlsForward["Service"]["getPosture"] = Effect.fn(
    "desktop.pinnedTls.getPosture",
  )(function* (environmentId) {
    if (isClosing()) {
      return yield* tlsError(
        "connect_failed",
        "Pinned TLS forward was closed before reading posture.",
      );
    }
    const live = envContexts.get(environmentId);
    if (live !== undefined) return postureOf(live.pin);
    const stored = yield* getStoredPin(environmentId);
    return Option.isSome(stored) ? postureOf(stored.value.pin) : null;
  });

  const closeAll: DesktopPinnedTlsForward["Service"]["closeAll"] = Effect.suspend(() => {
    closingCount += 1;
    closeGeneration += 1;
    return opLock
      .withPermits(1)(
        Effect.uninterruptible(
          Effect.gen(function* () {
            const drainedInFlight = yield* inFlightForwardLock.withPermits(1)(
              Effect.sync(() => {
                closeGeneration += 1;
                const drained = Array.from(inFlightForwards.keys());
                inFlightForwards.clear();
                return drained;
              }),
            );
            const forwardsToClose = new Set<ManagedLoopbackServer>([
              ...forwards.values(),
              ...drainedInFlight,
              ...Array.from(pendingSessions.values(), (p) => p.forward),
            ]);
            forwards.clear();
            yield* Effect.forEach(Array.from(forwardsToClose), closeManagedForward, {
              concurrency: "unbounded",
              discard: true,
            });
            for (const ctx of envContexts.values()) ctx.destroy();
            envContexts.clear();
            for (const pending of pendingSessions.values()) pending.contextRef.current.destroy();
            pendingSessions.clear();
            closeGeneration += 1;
          }),
        ),
      )
      .pipe(
        Effect.ensuring(
          Effect.sync(() => {
            closingCount = Math.max(0, closingCount - 1);
          }),
        ),
      );
  });

  yield* Effect.addFinalizer(() => closeAll.pipe(Effect.ignore));

  return DesktopPinnedTlsForward.of({
    bootstrapPairing,
    redeemPairing,
    finishForwardClaim,
    commitForwardClaim,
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
