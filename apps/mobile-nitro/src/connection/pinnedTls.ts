import {
  bootstrapRemoteBearerSession,
  exchangeRemoteDpopAccessToken,
} from "@t3tools/client-runtime/authorization";
import {
  clientCapabilities,
  ConnectionBlockedError,
  ConnectionTransientError,
  type ConnectionAttemptError,
} from "@t3tools/client-runtime/connection";
import { fetchRemoteEnvironmentDescriptor } from "@t3tools/client-runtime/environment";
import type { ClientCapabilities } from "@t3tools/client-runtime/platform";
import {
  AuthKeyPinRequest,
  AuthKeyPinResponse,
  classifyPairingCodePolicy,
  normalizePairingCode,
  type TlsIdentityAlgorithm,
} from "@t3tools/contracts/auth";
import type { AuthSessionId, EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type {
  DesktopPinnedTlsBootstrapPairingResult,
  DesktopPinnedTlsErrorReason,
  DesktopPinnedTlsPosture,
  DesktopPinnedTlsRedeemPairingResult,
} from "@t3tools/contracts/ipc";
import {
  canonicalizeTlsAlgorithms,
  computeCertPin,
  computeKeyPinCodeId,
  computeKeyPinMac,
  constantTimeEqualBase64Url,
  decodePinKey,
  deriveKeyPinKey,
  encodeKeyPinNonce,
  extractCertSpkiAlgorithm,
  highestMutualTlsAlgorithm,
  isAlgorithmDowngrade,
  isAlgorithmUpgrade,
  isHybridPqKemGroup,
  KEY_PIN_NONCE_BYTES,
  sessionIdFromToken,
  type StoredTlsPin,
} from "@t3tools/shared/keyPin";
import type {
  KeyPinProbeResponse,
  PinnedTlsCapabilities,
  StartForwarderResult,
} from "app-t3pinnedtls";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Base64 from "effect/encoding/Base64";
import * as HttpClient from "effect/http/HttpClient";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";

import {
  hashPairingCodeForDeadline,
  MobilePinnedTlsStoreError,
  type MobilePinnedTlsStore,
  type StoredMobileTlsPinEntry,
} from "./pinnedTlsStore.ts";

const PROBE_TIMEOUT_MS = 10_000;
const FORWARD_CONNECT_TIMEOUT_MS = 10_000;
const MOBILE_CLIENT_CAPABILITIES = clientCapabilities(false);

const encodeKeyPinRequest = Schema.encodeEffect(Schema.fromJsonString(AuthKeyPinRequest));
const decodeKeyPinResponse = Schema.decodeUnknownEffect(Schema.fromJsonString(AuthKeyPinResponse));

export interface PinnedTlsNativeBridge {
  readonly getCapabilities: () => PinnedTlsCapabilities;
  readonly probeKeyPin: (
    host: string,
    port: number,
    requestJson: string,
    expectedCertDerBase64: string,
    timeoutMs: number,
  ) => Promise<KeyPinProbeResponse>;
  readonly startForwarder: (
    forwardId: string,
    host: string,
    port: number,
    certDerBase64: string,
    timeoutMs: number,
  ) => Promise<StartForwarderResult>;
  readonly isForwarderAlive: (forwardId: string) => boolean;
  readonly consumeCertRejected: (forwardId: string) => boolean;
  readonly stopForwarder: (forwardId: string) => void;
  readonly stopAllForwarders: () => void;
}

interface ParsedHttpOrigin {
  readonly origin: string;
  readonly host: string;
  readonly port: number;
}

function parseRemoteHttpOrigin(rawUrl: string): ParsedHttpOrigin | null {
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

function postureOf(pin: StoredTlsPin): DesktopPinnedTlsPosture {
  return { mode: "pinned", alg: pin.alg, pin: pin.pin };
}

function isSupportedAlg(value: string): value is TlsIdentityAlgorithm {
  return value === "ml-dsa-65" || value === "p256";
}

function toConnectionError(
  reason: DesktopPinnedTlsErrorReason,
  detail: string,
): ConnectionAttemptError {
  switch (reason) {
    case "plaintext_opt_in_required":
      return new ConnectionBlockedError({
        reason: "configuration",
        failureCause: "plaintext_opt_in_required",
        detail,
      });
    case "invalid_url":
      return new ConnectionBlockedError({ reason: "configuration", detail });
    case "old_server":
      return new ConnectionBlockedError({
        reason: "configuration",
        failureCause: "pinned_tls_old_server",
        detail,
      });
    case "rate_limited":
    case "connect_failed":
    case "forward_failed":
    case "storage_unavailable":
      return new ConnectionTransientError({ reason: "remote-unavailable", detail });
    default:
      return new ConnectionBlockedError({ reason: "authentication", detail });
  }
}

function mapStoreError(error: MobilePinnedTlsStoreError): ConnectionAttemptError {
  switch (error.reason) {
    case "code_deadline_expired":
      return toConnectionError("code_deadline_expired", error.message);
    case "load_failed":
      return toConnectionError("store_corrupt", error.message);
    default:
      return toConnectionError("storage_unavailable", error.message);
  }
}

function mapProbeErrorReason(raw: string): DesktopPinnedTlsErrorReason {
  switch (raw) {
    case "pq_kem_required":
    case "psk_dhe_ke_required":
      return "pq_kem_required";
    case "certificate_rejected":
    case "pin_mismatch":
      return "certificate_rejected";
    case "not_direct_tls":
      return "not_direct_tls";
    default:
      return "connect_failed";
  }
}

interface ActiveForward {
  readonly forwardId: string;
  readonly environmentId: EnvironmentId;
  readonly origin: string;
  readonly pin: StoredTlsPin;
  readonly port: number;
  readonly localHttpBaseUrl: string;
  readonly localWsBaseUrl: string;
}

interface PendingPairingSession {
  readonly claim: string;
  readonly environmentId: EnvironmentId;
  readonly remote: ParsedHttpOrigin;
  readonly pin: StoredTlsPin;
  readonly forwardId: string;
  readonly port: number;
  readonly localHttpBaseUrl: string;
  readonly localWsBaseUrl: string;
  readonly startForgetSeq: number;
  readonly startPinChangeSeq: number;
  redeeming: boolean;
  redeemed?: {
    readonly sessionId?: AuthSessionId;
    readonly pinKey?: string;
  };
}

function forwardMapKey(environmentId: EnvironmentId, origin: string): string {
  return `${environmentId}\0${origin}`;
}

export interface MobilePinnedTlsGatewayService
  extends ClientCapabilities.PinnedTlsEnvironmentGatewayService {
  readonly commitForwardClaim: <A, E, R>(
    claim: string,
    writeCatalog: Effect.Effect<A, E, R>,
  ) => Effect.Effect<A, E | ConnectionAttemptError, R>;
}

export interface MobilePinnedTlsGatewayOptions {
  readonly native: PinnedTlsNativeBridge | null;
  readonly store: MobilePinnedTlsStore;
  readonly httpClient: HttpClient.HttpClient;
  readonly randomBytes: (length: number) => Uint8Array;
  readonly randomId: () => string;
}

export function createMobilePinnedTlsGateway(
  options: MobilePinnedTlsGatewayOptions,
): MobilePinnedTlsGatewayService {
  const { native, store, httpClient, randomBytes, randomId } = options;

  const capabilities: PinnedTlsCapabilities =
    native === null
      ? { available: false, supportedAlgorithms: [], opensslVersion: "" }
      : (() => {
          try {
            return native.getCapabilities();
          } catch {
            return { available: false, supportedAlgorithms: [], opensslVersion: "" };
          }
        })();

  const supportedAlgorithms = canonicalizeTlsAlgorithms(
    capabilities.supportedAlgorithms.filter(isSupportedAlg),
  );
  const isAvailable = native !== null && capabilities.available && supportedAlgorithms.length > 0;

  if (!isAvailable || native === null) {
    const unsupported = () =>
      Effect.fail(
        new ConnectionBlockedError({
          reason: "unsupported",
          detail: "Pinned direct TLS is not available in this build.",
        }),
      );
    return {
      isAvailable: false,
      bootstrapPairing: unsupported,
      redeemPairing: unsupported,
      commitForwardClaim: unsupported,
      releaseForwardClaim: () => Effect.void,
      ensureForward: unsupported,
      disconnect: () => Effect.void,
      forgetEnvironment: () => Effect.void,
      syncReportedPins: () => Effect.succeed(null),
      getPosture: () => Effect.succeed(null),
    };
  }

  const lock = Semaphore.makeUnsafe(1);
  const withLock = lock.withPermits(1);
  const activeForwards = new Map<string, ActiveForward>();
  const pendingSessions = new Map<string, PendingPairingSession>();
  const repinInFlight = new Map<string, Deferred.Deferred<StoredTlsPin | null>>();
  let forgetSeq = 0;
  let pinChangeSeq = 0;
  const envForgetSeq = new Map<EnvironmentId, number>();
  const envPinChangeSeq = new Map<EnvironmentId, number>();

  const stopForwardIdSafe = (forwardId: string) => {
    try {
      native.stopForwarder(forwardId);
    } catch {
      // Best-effort native cleanup.
    }
  };

  const stopEnvironmentForwards = (environmentId: EnvironmentId, onlyOrigin?: string) => {
    for (const [key, fwd] of activeForwards.entries()) {
      if (fwd.environmentId !== environmentId) continue;
      if (onlyOrigin !== undefined && fwd.origin !== onlyOrigin) continue;
      activeForwards.delete(key);
      stopForwardIdSafe(fwd.forwardId);
    }
  };

  const verifyKeyPinProbe = Effect.fn("mobile.pinnedTls.verifyKeyPinProbe")(function* (input: {
    readonly remote: ParsedHttpOrigin;
    readonly requestBody: string;
    readonly key: Uint8Array;
    readonly expectedCertDerBase64?: string;
    readonly expectedEnvironmentId?: EnvironmentId;
    readonly previousAlg?: TlsIdentityAlgorithm;
    readonly onAfterProbe?: () => Effect.Effect<void, MobilePinnedTlsStoreError>;
  }): Effect.fn.Return<
    {
      readonly environmentId: EnvironmentId;
      readonly pin: StoredTlsPin;
      readonly algorithms: ReadonlyArray<TlsIdentityAlgorithm>;
    },
    ConnectionAttemptError
  > {
    const probe = yield* Effect.tryPromise({
      try: () =>
        native.probeKeyPin(
          input.remote.host,
          input.remote.port,
          input.requestBody,
          input.expectedCertDerBase64 ?? "",
          PROBE_TIMEOUT_MS,
        ),
      catch: (cause) =>
        toConnectionError(
          "connect_failed",
          `Pinned TLS probe failed: ${cause instanceof Error ? cause.message : String(cause)}`,
        ),
    });

    if (input.onAfterProbe !== undefined) {
      yield* input.onAfterProbe().pipe(Effect.mapError(mapStoreError));
    }

    if (probe.status === 0) {
      return yield* toConnectionError(
        mapProbeErrorReason(probe.errorReason),
        probe.errorMessage || "Could not establish pinned PQ TLS 1.3 connection.",
      );
    }
    if (probe.status === 429) {
      return yield* toConnectionError(
        "rate_limited",
        "Too many key-pin attempts. Wait a moment and try again.",
      );
    }
    if (probe.status === 404 || probe.status === 405 || probe.status === 501) {
      return yield* toConnectionError(
        "old_server",
        "This server does not support encrypted direct connections on this port. Upgrade the server or connect over HTTPS.",
      );
    }
    if (probe.status === 421) {
      return yield* toConnectionError(
        "not_direct_tls",
        "Key pinning was refused because TLS did not terminate directly on the target server.",
      );
    }
    if (probe.status === 401 || probe.status === 403) {
      return yield* toConnectionError(
        "credential_rejected",
        "The server rejected the pairing credential.",
      );
    }
    if (probe.status !== 200) {
      return yield* toConnectionError(
        "bootstrap_failed",
        `Key-pin request failed with HTTP ${probe.status}.`,
      );
    }

    if (!isHybridPqKemGroup(probe.kemGroup)) {
      return yield* toConnectionError(
        "pq_kem_required",
        `Server negotiated ${probe.kemGroup || "unknown"} instead of a required hybrid post-quantum KEM.`,
      );
    }

    const certDerDecoded = Base64.decode(probe.certDerBase64);
    if (Result.isFailure(certDerDecoded) || certDerDecoded.success.byteLength === 0) {
      return yield* toConnectionError(
        "certificate_rejected",
        "Server certificate DER could not be decoded.",
      );
    }
    const certDer = certDerDecoded.success;
    const negotiatedAlg = extractCertSpkiAlgorithm(certDer);
    if (negotiatedAlg === undefined || !supportedAlgorithms.includes(negotiatedAlg)) {
      return yield* toConnectionError(
        "certificate_rejected",
        "Server presented an unsupported TLS certificate algorithm.",
      );
    }
    const computedPin = computeCertPin(certDer);

    const parsed = yield* decodeKeyPinResponse(probe.body).pipe(
      Effect.mapError(() =>
        toConnectionError("bootstrap_failed", "Server returned an invalid key-pin response."),
      ),
    );

    const canonicalAlgs = canonicalizeTlsAlgorithms(parsed.algorithms);
    if (canonicalAlgs.length === 0 || !canonicalAlgs.includes(negotiatedAlg)) {
      return yield* toConnectionError(
        "mac_mismatch",
        "Server key-pin response did not authorize the presented certificate algorithm.",
      );
    }

    const expectedMac = computeKeyPinMac({
      key: input.key,
      environmentId: parsed.environmentId,
      pin: computedPin,
      algorithms: canonicalAlgs,
    });
    if (expectedMac === undefined || !constantTimeEqualBase64Url(expectedMac, parsed.mac)) {
      return yield* toConnectionError(
        "mac_mismatch",
        "The server failed to prove ownership of its TLS certificate. Revoke the pairing code and get a new one.",
      );
    }

    // Prevent a CRQC holding a broken P-256 key from downgrading an ML-DSA-capable client.
    const expectedMutualAlg = highestMutualTlsAlgorithm(supportedAlgorithms, canonicalAlgs);
    if (expectedMutualAlg === undefined || expectedMutualAlg !== negotiatedAlg) {
      return yield* toConnectionError(
        "algorithm_downgrade",
        `Server negotiated ${negotiatedAlg} despite mutually supporting ${expectedMutualAlg ?? "none"}.`,
      );
    }

    if (
      input.expectedEnvironmentId !== undefined &&
      parsed.environmentId !== input.expectedEnvironmentId
    ) {
      return yield* toConnectionError(
        "environment_mismatch",
        "That address authenticated as a different machine. Add it as its own environment.",
      );
    }

    if (input.previousAlg !== undefined && isAlgorithmDowngrade(input.previousAlg, negotiatedAlg)) {
      return yield* toConnectionError(
        "algorithm_downgrade",
        `Refusing to downgrade pinned TLS algorithm from ${input.previousAlg} to ${negotiatedAlg}. Remove the environment to re-pair.`,
      );
    }

    return {
      environmentId: parsed.environmentId,
      pin: {
        certDerBase64: probe.certDerBase64,
        alg: negotiatedAlg,
        pin: computedPin,
      },
      algorithms: canonicalAlgs,
    };
  });

  const startNativeForwarder = Effect.fn("mobile.pinnedTls.startNativeForwarder")(function* (
    remote: ParsedHttpOrigin,
    certDerBase64: string,
  ): Effect.fn.Return<
    {
      readonly forwardId: string;
      readonly port: number;
      readonly localHttpBaseUrl: string;
      readonly localWsBaseUrl: string;
    },
    ConnectionAttemptError
  > {
    const forwardId = randomId();
    const started = yield* Effect.tryPromise({
      try: () =>
        native.startForwarder(
          forwardId,
          remote.host,
          remote.port,
          certDerBase64,
          FORWARD_CONNECT_TIMEOUT_MS,
        ),
      catch: (cause) =>
        toConnectionError(
          "forward_failed",
          `Could not start pinned TLS loopback forwarder: ${cause instanceof Error ? cause.message : String(cause)}`,
        ),
    });
    if (started.port <= 0) {
      return yield* toConnectionError(
        "forward_failed",
        started.errorMessage || "Could not bind loopback forwarder port.",
      );
    }
    return {
      forwardId,
      port: started.port,
      localHttpBaseUrl: `http://127.0.0.1:${started.port}`,
      localWsBaseUrl: `ws://127.0.0.1:${started.port}`,
    };
  });

  const executeRepinProbe = Effect.fn("mobile.pinnedTls.executeRepinProbe")(function* (
    environmentId: EnvironmentId,
    remote: ParsedHttpOrigin,
    stored: StoredMobileTlsPinEntry,
  ): Effect.fn.Return<StoredTlsPin | null> {
    const { sessionId, pinKey } = stored;
    if (sessionId === undefined || pinKey === undefined) return null;
    const pinKeyBytes = decodePinKey(pinKey);
    if (pinKeyBytes === undefined) return null;

    const startForget = forgetSeq;
    const startPinChange = pinChangeSeq;
    const nonce = randomBytes(KEY_PIN_NONCE_BYTES);
    const key = deriveKeyPinKey(pinKeyBytes, nonce);
    const requestBody = yield* encodeKeyPinRequest({
      v: 1,
      nonce: encodeKeyPinNonce(nonce),
      sessionId,
    }).pipe(Effect.orElseSucceed(() => null));
    if (requestBody === null) return null;

    const probed = yield* verifyKeyPinProbe({
      remote,
      requestBody,
      key,
      expectedEnvironmentId: environmentId,
      previousAlg: stored.pin.alg,
    }).pipe(Effect.option);
    if (Option.isNone(probed)) return null;

    return yield* withLock(
      Effect.gen(function* () {
        if (
          (envForgetSeq.get(environmentId) ?? 0) > startForget ||
          (envPinChangeSeq.get(environmentId) ?? 0) > startPinChange
        ) {
          return null;
        }
        const applied = yield* store
          .savePin({
            environmentId,
            entry: {
              pin: probed.value.pin,
              sessionId,
              pinKey,
            },
            expectedCurrentPin: stored.pin.pin,
            expectedPinKey: pinKey,
            expectedSessionId: sessionId,
          })
          .pipe(Effect.orElseSucceed(() => false));
        if (!applied) return null;
        pinChangeSeq += 1;
        envPinChangeSeq.set(environmentId, pinChangeSeq);
        stopEnvironmentForwards(environmentId);
        return probed.value.pin;
      }),
    );
  });

  /**
   * Runs `locked`, which may register a re-pin flight, and then `next` outside the lock. Only the
   * wait for the lock and what `next` restores can be interrupted, so a registered flight always
   * settles. The wait must be: `commitForwardClaim` holds the lock across a catalog write that can
   * stop the very fiber waiting here.
   */
  const withLockThen = <A, E, B>(
    locked: Effect.Effect<A, E>,
    next: (value: A, restore: <C>(wait: Effect.Effect<C>) => Effect.Effect<C>) => Effect.Effect<B>,
  ) =>
    Effect.uninterruptibleMask((restore) =>
      Effect.scoped(Effect.andThen(restore(lock.takeScoped(1)), locked)).pipe(
        Effect.flatMap((value) => next(value, restore)),
      ),
    );

  const settleRepin = (
    flightKey: string,
    deferred: Deferred.Deferred<StoredTlsPin | null>,
    probe: Effect.Effect<StoredTlsPin | null>,
  ): Effect.Effect<StoredTlsPin | null> =>
    probe.pipe(
      Effect.onExit((exit) =>
        Effect.suspend(() => {
          if (repinInFlight.get(flightKey) === deferred) {
            repinInFlight.delete(flightKey);
          }
          return Deferred.succeed(deferred, Exit.isSuccess(exit) ? exit.value : null);
        }),
      ),
    );

  const repinWithPinKey = Effect.fn("mobile.pinnedTls.repinWithPinKey")(function* (
    environmentId: EnvironmentId,
    remoteHttpBaseUrl: string,
    stored: StoredMobileTlsPinEntry,
  ): Effect.fn.Return<StoredTlsPin | null> {
    const remote = parseRemoteHttpOrigin(remoteHttpBaseUrl);
    if (remote === null) return null;

    const flightKey = forwardMapKey(environmentId, remote.origin);
    // Under the same lock as `ensureForward`, so the two can never register separate flights.
    return yield* withLockThen(
      Effect.gen(function* () {
        const existing = repinInFlight.get(flightKey);
        if (existing !== undefined) return { joined: true, deferred: existing };
        const deferred = yield* Deferred.make<StoredTlsPin | null>();
        repinInFlight.set(flightKey, deferred);
        return { joined: false, deferred };
      }),
      ({ joined, deferred }, restore) =>
        joined
          ? restore(Deferred.await(deferred))
          : settleRepin(
              flightKey,
              deferred,
              restore(executeRepinProbe(environmentId, remote, stored)),
            ),
    );
  });

  return {
    isAvailable: true,

    bootstrapPairing: Effect.fn("mobile.pinnedTls.bootstrapPairing")(function* (input) {
      const startForget = forgetSeq;
      const startPinChange = pinChangeSeq;
      const wasInvalidated = (envId: EnvironmentId) =>
        (envForgetSeq.get(envId) ?? 0) > startForget ||
        (envPinChangeSeq.get(envId) ?? 0) > startPinChange;

      const remote = parseRemoteHttpOrigin(input.remoteHttpBaseUrl);
      if (remote === null) {
        return yield* toConnectionError(
          "invalid_url",
          `Pinned TLS pairing requires an http:// address, got ${input.remoteHttpBaseUrl}.`,
        );
      }
      if (classifyPairingCodePolicy(input.pairingCode) !== "require-pin") {
        return yield* toConnectionError(
          "plaintext_opt_in_required",
          "This server uses an older pairing code and cannot encrypt direct HTTP connections. Upgrade the server or connect over HTTPS.",
        );
      }
      const parsedCode = normalizePairingCode(input.pairingCode);
      if (parsedCode === undefined) {
        return yield* toConnectionError("bootstrap_failed", "The pairing code format is invalid.");
      }

      const expectedPrevAlg =
        input.expectedEnvironmentId !== undefined
          ? Option.getOrUndefined(
              yield* store.getPin(input.expectedEnvironmentId).pipe(Effect.mapError(mapStoreError)),
            )?.pin.alg
          : undefined;

      const codeHash = hashPairingCodeForDeadline(parsedCode.normalized);
      yield* store.checkAndStartCodeDeadline(codeHash).pipe(Effect.mapError(mapStoreError));

      const nonce = randomBytes(KEY_PIN_NONCE_BYTES);
      const key = deriveKeyPinKey(parsedCode.normalized, nonce);
      const codeId = computeKeyPinCodeId(parsedCode.normalized, nonce);
      const requestBody = yield* encodeKeyPinRequest({
        v: 1,
        nonce: encodeKeyPinNonce(nonce),
        codeId,
      }).pipe(
        Effect.mapError(() =>
          toConnectionError("bootstrap_failed", "Could not encode key-pin request."),
        ),
      );

      const verified = yield* verifyKeyPinProbe({
        remote,
        requestBody,
        key,
        ...(input.expectedEnvironmentId !== undefined
          ? { expectedEnvironmentId: input.expectedEnvironmentId }
          : {}),
        ...(expectedPrevAlg !== undefined ? { previousAlg: expectedPrevAlg } : {}),
        onAfterProbe: () => store.assertWithinCodeDeadline(codeHash),
      });

      const envId = verified.environmentId;
      if (wasInvalidated(envId)) {
        return yield* toConnectionError(
          "claim_invalid",
          "The environment changed or was forgotten while pairing was in progress.",
        );
      }

      const existingOpt = yield* store.getPin(envId).pipe(Effect.mapError(mapStoreError));
      if (
        Option.isSome(existingOpt) &&
        isAlgorithmDowngrade(existingOpt.value.pin.alg, verified.pin.alg)
      ) {
        return yield* toConnectionError(
          "algorithm_downgrade",
          `Refusing to downgrade pinned TLS algorithm from ${existingOpt.value.pin.alg} to ${verified.pin.alg}. Remove the environment to re-pair.`,
        );
      }

      const bound = yield* startNativeForwarder(remote, verified.pin.certDerBase64);
      const descriptor = yield* fetchRemoteEnvironmentDescriptor({
        httpBaseUrl: bound.localHttpBaseUrl,
      }).pipe(
        Effect.provideService(HttpClient.HttpClient, httpClient),
        Effect.mapError((cause) =>
          toConnectionError(
            "connect_failed",
            `Could not read environment descriptor over pinned TLS: ${cause.message}`,
          ),
        ),
        Effect.onError(() => Effect.sync(() => stopForwardIdSafe(bound.forwardId))),
      );

      if (descriptor.environmentId !== envId) {
        stopForwardIdSafe(bound.forwardId);
        return yield* toConnectionError(
          "environment_mismatch",
          `Descriptor environment ${descriptor.environmentId} did not match authenticated pin environment ${envId}.`,
        );
      }

      const claim = yield* withLock(
        Effect.gen(function* () {
          if (wasInvalidated(envId)) {
            stopForwardIdSafe(bound.forwardId);
            return yield* toConnectionError(
              "claim_invalid",
              "The environment changed or was forgotten while pairing was in progress.",
            );
          }
          const nextClaim = randomId();
          pendingSessions.set(nextClaim, {
            claim: nextClaim,
            environmentId: envId,
            remote,
            pin: verified.pin,
            forwardId: bound.forwardId,
            port: bound.port,
            localHttpBaseUrl: bound.localHttpBaseUrl,
            localWsBaseUrl: bound.localWsBaseUrl,
            startForgetSeq: startForget,
            startPinChangeSeq: startPinChange,
            redeeming: false,
          });
          return nextClaim;
        }),
      );

      return {
        environmentId: envId,
        label: descriptor.label,
        descriptor,
        localHttpBaseUrl: bound.localHttpBaseUrl,
        localWsBaseUrl: bound.localWsBaseUrl,
        posture: postureOf(verified.pin),
        forwardClaim: claim,
      } satisfies DesktopPinnedTlsBootstrapPairingResult;
    }),

    redeemPairing: Effect.fn("mobile.pinnedTls.redeemPairing")(function* (input) {
      const pending = yield* withLock(
        Effect.gen(function* () {
          const entry = pendingSessions.get(input.forwardClaim);
          if (
            entry === undefined ||
            entry.redeeming ||
            entry.redeemed !== undefined ||
            (envForgetSeq.get(entry.environmentId) ?? 0) > entry.startForgetSeq ||
            (envPinChangeSeq.get(entry.environmentId) ?? 0) > entry.startPinChangeSeq
          ) {
            return yield* toConnectionError(
              "claim_invalid",
              "The pinned TLS pairing session is no longer active. Try pairing again.",
            );
          }
          entry.redeeming = true;
          return entry;
        }),
      );

      const credential =
        normalizePairingCode(input.pairingCode)?.normalized ?? input.pairingCode.trim();
      const baseExchange = {
        httpBaseUrl: pending.localHttpBaseUrl,
        credential,
        ...(input.clientMetadata !== undefined ? { clientMetadata: input.clientMetadata } : {}),
        capabilities: MOBILE_CLIENT_CAPABILITIES,
      };
      const access = yield* (
        input.dpopProof !== undefined
          ? exchangeRemoteDpopAccessToken({ ...baseExchange, dpopProof: input.dpopProof })
          : bootstrapRemoteBearerSession(baseExchange)
      ).pipe(
        Effect.provideService(HttpClient.HttpClient, httpClient),
        Effect.mapError((cause) => toConnectionError("redeem_failed", cause.message)),
        Effect.onError(() =>
          withLock(
            Effect.sync(() => {
              if (pendingSessions.get(input.forwardClaim) === pending) {
                pending.redeeming = false;
              }
            }),
          ),
        ),
      );

      const sessionId: AuthSessionId | undefined = sessionIdFromToken(access.access_token);
      // Keep redeemed state in memory until `commitForwardClaim` confirms catalog persistence.
      const stagedPin = yield* withLock(
        Effect.gen(function* () {
          pending.redeeming = false;
          if (
            pendingSessions.get(input.forwardClaim) !== pending ||
            (envForgetSeq.get(pending.environmentId) ?? 0) > pending.startForgetSeq ||
            (envPinChangeSeq.get(pending.environmentId) ?? 0) > pending.startPinChangeSeq
          ) {
            return yield* toConnectionError(
              "claim_invalid",
              "The pinned TLS pairing session was cancelled before completion.",
            );
          }
          const existingOpt = yield* store
            .getPin(pending.environmentId)
            .pipe(Effect.mapError(mapStoreError));
          if (
            Option.isSome(existingOpt) &&
            isAlgorithmDowngrade(existingOpt.value.pin.alg, pending.pin.alg)
          ) {
            return yield* toConnectionError(
              "algorithm_downgrade",
              `Refusing to downgrade pinned TLS algorithm from ${existingOpt.value.pin.alg} to ${pending.pin.alg}. Remove the environment to re-pair.`,
            );
          }
          pending.redeemed = {
            ...(sessionId !== undefined ? { sessionId } : {}),
            ...(access.pinKey !== undefined ? { pinKey: access.pinKey } : {}),
          };
          return pending.pin;
        }),
      );

      return {
        access_token: access.access_token,
        token_type: access.token_type,
        expires_in: access.expires_in,
        ...(sessionId !== undefined ? { session_id: sessionId } : {}),
        posture: postureOf(stagedPin),
        ...(access.collaborator !== undefined ? { collaborator: access.collaborator } : {}),
      } satisfies DesktopPinnedTlsRedeemPairingResult;
    }),

    commitForwardClaim: <A, E, R>(claim: string, writeCatalog: Effect.Effect<A, E, R>) =>
      withLock(
        Effect.uninterruptible(
          Effect.gen(function* () {
            const pending = pendingSessions.get(claim);
            if (
              pending === undefined ||
              pending.redeeming ||
              pending.redeemed === undefined ||
              (envForgetSeq.get(pending.environmentId) ?? 0) > pending.startForgetSeq ||
              (envPinChangeSeq.get(pending.environmentId) ?? 0) > pending.startPinChangeSeq
            ) {
              if (pending !== undefined) {
                pendingSessions.delete(claim);
                stopForwardIdSafe(pending.forwardId);
              }
              return yield* toConnectionError(
                "claim_invalid",
                "The pinned TLS pairing session is no longer active. Try pairing again.",
              );
            }

            const existingOpt = yield* store
              .getPin(pending.environmentId)
              .pipe(Effect.mapError(mapStoreError));
            if (
              Option.isSome(existingOpt) &&
              isAlgorithmDowngrade(existingOpt.value.pin.alg, pending.pin.alg)
            ) {
              pendingSessions.delete(claim);
              stopForwardIdSafe(pending.forwardId);
              return yield* toConnectionError(
                "algorithm_downgrade",
                `Refusing to downgrade pinned TLS algorithm from ${existingOpt.value.pin.alg} to ${pending.pin.alg}. Remove the environment to re-pair.`,
              );
            }

            const writeRes = yield* Effect.result(writeCatalog);
            if (Result.isFailure(writeRes)) {
              pendingSessions.delete(claim);
              stopForwardIdSafe(pending.forwardId);
              return yield* Effect.fail(writeRes.failure);
            }

            const saved = yield* store
              .savePin({
                environmentId: pending.environmentId,
                entry: {
                  pin: pending.pin,
                  ...(pending.redeemed.sessionId !== undefined
                    ? { sessionId: pending.redeemed.sessionId }
                    : {}),
                  ...(pending.redeemed.pinKey !== undefined
                    ? { pinKey: pending.redeemed.pinKey }
                    : {}),
                },
              })
              .pipe(
                Effect.mapError(mapStoreError),
                Effect.tapError(() =>
                  Effect.sync(() => {
                    pendingSessions.delete(claim);
                    stopForwardIdSafe(pending.forwardId);
                  }),
                ),
              );
            if (!saved) {
              pendingSessions.delete(claim);
              stopForwardIdSafe(pending.forwardId);
              return yield* toConnectionError(
                "algorithm_downgrade",
                "Could not store pinned TLS identity.",
              );
            }

            pendingSessions.delete(claim);
            pinChangeSeq += 1;
            envPinChangeSeq.set(pending.environmentId, pinChangeSeq);

            const key = forwardMapKey(pending.environmentId, pending.remote.origin);
            const prev = activeForwards.get(key);
            if (prev !== undefined && prev.forwardId !== pending.forwardId) {
              stopForwardIdSafe(prev.forwardId);
            }
            activeForwards.set(key, {
              forwardId: pending.forwardId,
              environmentId: pending.environmentId,
              origin: pending.remote.origin,
              pin: pending.pin,
              port: pending.port,
              localHttpBaseUrl: pending.localHttpBaseUrl,
              localWsBaseUrl: pending.localWsBaseUrl,
            });
            return writeRes.success;
          }),
        ),
      ),

    releaseForwardClaim: (claim) =>
      withLock(
        Effect.sync(() => {
          const pending = pendingSessions.get(claim);
          if (pending === undefined) return;
          pendingSessions.delete(claim);
          stopForwardIdSafe(pending.forwardId);
        }),
      ),

    ensureForward: Effect.fn("mobile.pinnedTls.ensureForward")(function* (input) {
      const remote = parseRemoteHttpOrigin(input.remoteHttpBaseUrl);
      if (remote === null) {
        return yield* toConnectionError(
          "invalid_url",
          `Pinned TLS forward requires an http:// address, got ${input.remoteHttpBaseUrl}.`,
        );
      }
      const key = forwardMapKey(input.environmentId, remote.origin);

      const initial = yield* withLockThen(
        Effect.gen(function* () {
          const storedOpt = yield* store
            .getPin(input.environmentId)
            .pipe(Effect.mapError(mapStoreError));
          if (Option.isNone(storedOpt)) {
            return yield* toConnectionError(
              "pin_missing",
              "No pinned TLS certificate is stored for this environment. Re-add it to pair again.",
            );
          }
          const stored = storedOpt.value;
          const existingFlight = repinInFlight.get(key);
          if (existingFlight !== undefined) {
            return { _tag: "WaitRepin" as const, deferred: existingFlight };
          }
          const existing = activeForwards.get(key);
          const certRejected =
            existing !== undefined && native.consumeCertRejected(existing.forwardId);
          if (
            existing !== undefined &&
            !certRejected &&
            existing.pin.pin === stored.pin.pin &&
            native.isForwarderAlive(existing.forwardId)
          ) {
            return {
              _tag: "Ready" as const,
              result: {
                localHttpBaseUrl: existing.localHttpBaseUrl,
                localWsBaseUrl: existing.localWsBaseUrl,
                posture: postureOf(existing.pin),
              },
            };
          }
          if (certRejected) {
            // Evict the rejected forwarder and register the single-flight Deferred under lock
            // so concurrent callers never observe a stale forwarder before repin starts.
            activeForwards.delete(key);
            stopForwardIdSafe(existing.forwardId);
            const deferred = yield* Deferred.make<StoredTlsPin | null>();
            repinInFlight.set(key, deferred);
            return {
              _tag: "RunRepin" as const,
              stored,
              deferred,
            };
          }
          if (existing !== undefined) {
            activeForwards.delete(key);
            stopForwardIdSafe(existing.forwardId);
          }

          const bound = yield* startNativeForwarder(remote, stored.pin.certDerBase64);
          activeForwards.set(key, {
            forwardId: bound.forwardId,
            environmentId: input.environmentId,
            origin: remote.origin,
            pin: stored.pin,
            port: bound.port,
            localHttpBaseUrl: bound.localHttpBaseUrl,
            localWsBaseUrl: bound.localWsBaseUrl,
          });
          return {
            _tag: "Ready" as const,
            result: {
              localHttpBaseUrl: bound.localHttpBaseUrl,
              localWsBaseUrl: bound.localWsBaseUrl,
              posture: postureOf(stored.pin),
            },
          };
        }),
        // Server cert mismatch: run or join single-flight pinKey-authenticated repin outside lock.
        (value, restore) =>
          Effect.gen(function* () {
            if (value._tag === "Ready") return value;
            const pin = yield* value._tag === "WaitRepin"
              ? restore(Deferred.await(value.deferred))
              : settleRepin(
                  key,
                  value.deferred,
                  restore(executeRepinProbe(input.environmentId, remote, value.stored)),
                );
            return { _tag: "Repinned" as const, pin };
          }),
      );

      if (initial._tag === "Ready") {
        return initial.result;
      }
      if (initial.pin === null) {
        return yield* toConnectionError(
          "certificate_rejected",
          "Server certificate did not match the pinned identity and could not be re-authenticated.",
        );
      }

      return yield* withLock(
        Effect.gen(function* () {
          const latestOpt = yield* store
            .getPin(input.environmentId)
            .pipe(Effect.mapError(mapStoreError));
          if (Option.isNone(latestOpt)) {
            return yield* toConnectionError(
              "pin_missing",
              "No pinned TLS certificate is stored for this environment. Re-add it to pair again.",
            );
          }
          const latestPin = latestOpt.value.pin;
          const current = activeForwards.get(key);
          if (
            current !== undefined &&
            current.pin.pin === latestPin.pin &&
            native.isForwarderAlive(current.forwardId)
          ) {
            return {
              localHttpBaseUrl: current.localHttpBaseUrl,
              localWsBaseUrl: current.localWsBaseUrl,
              posture: postureOf(current.pin),
            };
          }
          if (current !== undefined) {
            activeForwards.delete(key);
            stopForwardIdSafe(current.forwardId);
          }
          const bound = yield* startNativeForwarder(remote, latestPin.certDerBase64);
          activeForwards.set(key, {
            forwardId: bound.forwardId,
            environmentId: input.environmentId,
            origin: remote.origin,
            pin: latestPin,
            port: bound.port,
            localHttpBaseUrl: bound.localHttpBaseUrl,
            localWsBaseUrl: bound.localWsBaseUrl,
          });
          return {
            localHttpBaseUrl: bound.localHttpBaseUrl,
            localWsBaseUrl: bound.localWsBaseUrl,
            posture: postureOf(latestPin),
          };
        }),
      );
    }),

    disconnect: (input) =>
      withLock(
        Effect.sync(() => {
          const origin =
            input.remoteHttpBaseUrl !== undefined
              ? (parseRemoteHttpOrigin(input.remoteHttpBaseUrl)?.origin ?? undefined)
              : undefined;
          stopEnvironmentForwards(input.environmentId, origin);
        }),
      ),

    forgetEnvironment: (environmentId) =>
      withLock(
        Effect.gen(function* () {
          forgetSeq += 1;
          envForgetSeq.set(environmentId, forgetSeq);
          for (const [claim, pending] of pendingSessions.entries()) {
            if (pending.environmentId !== environmentId) continue;
            pendingSessions.delete(claim);
            stopForwardIdSafe(pending.forwardId);
          }
          stopEnvironmentForwards(environmentId);
          yield* store.deletePin(environmentId).pipe(Effect.mapError(mapStoreError));
        }),
      ),

    syncReportedPins: Effect.fn("mobile.pinnedTls.syncReportedPins")(function* (input) {
      const startForget = forgetSeq;
      const startPinChange = pinChangeSeq;

      if (input.reportedPins.length === 0) {
        const existing = yield* store
          .getPin(input.environmentId)
          .pipe(Effect.orElseSucceed(() => Option.none()));
        return Option.isSome(existing) ? postureOf(existing.value.pin) : null;
      }

      const storedOpt = yield* store
        .getPin(input.environmentId)
        .pipe(Effect.orElseSucceed(() => Option.none()));

      const supportedReported = input.reportedPins.filter((item) =>
        supportedAlgorithms.includes(item.alg),
      );
      const reportedAlgs = canonicalizeTlsAlgorithms(supportedReported.map((item) => item.alg));
      const bestAlg = highestMutualTlsAlgorithm(supportedAlgorithms, reportedAlgs);
      if (bestAlg === undefined) {
        return Option.isSome(storedOpt) ? postureOf(storedOpt.value.pin) : null;
      }

      if (input.viaTrustedHttps) {
        // Over CA-validated HTTPS: pick the highest mutually supported reported pin, verify
        // its actual cert DER via a fresh full handshake on a direct URL if available, or
        // upgrade/replace only when a valid cert DER is obtained — retiring any prior `pinKey`.
        const candidate = supportedReported.find((item) => item.alg === bestAlg);
        if (candidate === undefined || !candidate.pin.startsWith("sha256:")) {
          return Option.isSome(storedOpt) ? postureOf(storedOpt.value.pin) : null;
        }
        if (
          Option.isSome(storedOpt) &&
          isAlgorithmDowngrade(storedOpt.value.pin.alg, candidate.alg)
        ) {
          return postureOf(storedOpt.value.pin);
        }
        if (Option.isSome(storedOpt) && storedOpt.value.pin.pin === candidate.pin) {
          return postureOf(storedOpt.value.pin);
        }
        for (const candidateUrl of input.remoteHttpBaseUrls) {
          const remote = parseRemoteHttpOrigin(candidateUrl);
          if (remote === null) continue;
          const probe = yield* Effect.tryPromise({
            try: () => native.probeKeyPin(remote.host, remote.port, "{}", "", PROBE_TIMEOUT_MS),
            catch: () => null,
          }).pipe(Effect.orElseSucceed(() => null));
          if (probe === null || !probe.certDerBase64 || !isHybridPqKemGroup(probe.kemGroup)) {
            continue;
          }
          const der = Base64.decode(probe.certDerBase64);
          if (Result.isFailure(der)) continue;
          const alg = extractCertSpkiAlgorithm(der.success);
          const pin = computeCertPin(der.success);
          if (
            alg !== candidate.alg ||
            !pin.startsWith("sha256:") ||
            !constantTimeEqualBase64Url(pin.slice(7), candidate.pin.slice(7))
          ) {
            continue;
          }
          const learnedPin: StoredTlsPin = {
            certDerBase64: probe.certDerBase64,
            alg,
            pin,
          };
          const replaced = yield* withLock(
            Effect.gen(function* () {
              if (
                (envForgetSeq.get(input.environmentId) ?? 0) > startForget ||
                (envPinChangeSeq.get(input.environmentId) ?? 0) > startPinChange
              ) {
                return null;
              }
              const res = yield* store
                .retirePinKeyAndReplacePin({
                  environmentId: input.environmentId,
                  pin: learnedPin,
                })
                .pipe(Effect.orElseSucceed(() => null));
              if (res === null) return null;
              if (res.replaced) {
                pinChangeSeq += 1;
                envPinChangeSeq.set(input.environmentId, pinChangeSeq);
                stopEnvironmentForwards(input.environmentId);
              }
              return res.pin;
            }),
          );
          if (replaced !== null) {
            return postureOf(replaced);
          }
          if (
            (envForgetSeq.get(input.environmentId) ?? 0) > startForget ||
            (envPinChangeSeq.get(input.environmentId) ?? 0) > startPinChange
          ) {
            const latest = yield* store
              .getPin(input.environmentId)
              .pipe(Effect.orElseSucceed(() => Option.none()));
            return Option.isSome(latest) ? postureOf(latest.value.pin) : null;
          }
        }
        return Option.isSome(storedOpt) ? postureOf(storedOpt.value.pin) : null;
      }

      // Over a pinned route: ignore differing pins for the same algorithm; treat a strictly
      // stronger advertised algorithm only as a hint to run a pinKey-authenticated upgrade.
      if (Option.isNone(storedOpt)) return null;
      const stored = storedOpt.value;
      if (!isAlgorithmUpgrade(stored.pin.alg, bestAlg)) {
        return postureOf(stored.pin);
      }
      for (const candidateUrl of input.remoteHttpBaseUrls) {
        const upgraded = yield* repinWithPinKey(input.environmentId, candidateUrl, stored);
        if (upgraded !== null) {
          return postureOf(upgraded);
        }
      }
      return postureOf(stored.pin);
    }),

    getPosture: (environmentId) =>
      store.getPin(environmentId).pipe(
        Effect.mapError(mapStoreError),
        Effect.map((opt) => (Option.isSome(opt) ? postureOf(opt.value.pin) : null)),
      ),
  };
}
