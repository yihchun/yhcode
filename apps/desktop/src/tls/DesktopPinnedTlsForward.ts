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
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";

import * as DesktopPinnedTlsStore from "./DesktopPinnedTlsStore.ts";

export class DesktopPinnedTlsError extends Schema.TaggedError<DesktopPinnedTlsError>()(
  "DesktopPinnedTlsError",
  {
    reason: Schema.Literals([
      "invalid_url",
      "plaintext_opt_in_required",
      "code_deadline_expired",
      "pin_missing",
      "claim_invalid",
      "bootstrap_failed",
      "forward_failed",
      "redeem_failed",
      "environment_mismatch",
    ]),
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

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
    readonly finishForwardClaim: (claim: string, retain: boolean) => Effect.Effect<void>;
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
    ) => Effect.Effect<DesktopPinnedTlsPosture | null>;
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

interface PendingPairingClaim {
  readonly claim: string;
  readonly environmentId: EnvironmentId;
  readonly remote: ParsedRemoteHttpOrigin;
  readonly pin: StoredTlsPin;
  readonly context: PinnedTlsContext;
  readonly forward: ManagedLoopbackServer;
  readonly activatePromotedContext: () => void;
  readonly previousEntry: Option.Option<DesktopPinnedTlsStore.StoredDesktopTlsPinEntry>;
  redeemed: boolean;
}

function forwardMapKey(environmentId: EnvironmentId, remoteOrigin: string): string {
  return `${environmentId}\0${remoteOrigin}`;
}

const isPinnedTlsError = Schema.is(PinnedTlsError);

function isCertificateRejectedError(error: unknown): boolean {
  return isPinnedTlsError(error) && error.reason === "certificate_rejected";
}

export const make = Effect.fn("DesktopPinnedTlsForward.make")(function* (
  options: DesktopPinnedTlsForwardOptions = {},
) {
  const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
  const random = yield* SecureRandom.SecureRandom;
  const httpClient = yield* HttpClient.HttpClient;
  const runtimeServices = yield* Effect.context<never>();

  const envContexts = new Map<EnvironmentId, PinnedTlsContext>();
  const forwards = new Map<string, ManagedLoopbackServer>();
  const pendingClaims = new Map<string, PendingPairingClaim>();
  const repinInFlight = new Map<EnvironmentId, Promise<PinnedTlsContext | null>>();
  const opLock = yield* Semaphore.make(1);

  const runSyncEffect = Effect.runPromiseWith(runtimeServices);

  const buildContextForPin = (environmentId: EnvironmentId, pin: StoredTlsPin): PinnedTlsContext =>
    createPinnedTlsContext(pin, {
      ...(options.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: options.ecdhCurveOverride }
        : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      onPqKemRatcheted: () => {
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
    if (existing !== undefined && existing.pin.pin === pin.pin && existing.pin.alg === pin.alg) {
      return existing;
    }
    const created = buildContextForPin(environmentId, pin);
    replaceContextForEnvironment(environmentId, created);
    return created;
  };

  /**
   * Silently re-pins an environment using its stored 256-bit `pinKey` after a planned server
   * cert rotation or `p256 -> ml-dsa-65` capability upgrade. Single-flight per environment.
   */
  const repinWithPinKey = (
    environmentId: EnvironmentId,
    remoteOrigin: string,
  ): Promise<PinnedTlsContext | null> => {
    const existing = repinInFlight.get(environmentId);
    if (existing !== undefined) return existing;
    const promise = runSyncEffect(
      Effect.gen(function* () {
        const storedOpt = yield* store.getPin(environmentId);
        if (Option.isNone(storedOpt)) return null;
        const stored = storedOpt.value;
        if (stored.pinKey === undefined || stored.sessionId === undefined) return null;

        const repinned = yield* bootstrapKeyPin({
          baseUrl: remoteOrigin,
          credential: {
            kind: "pin-key",
            sessionId: stored.sessionId,
            pinKey: stored.pinKey,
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
          ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        }).pipe(Effect.option);
        if (Option.isNone(repinned)) return null;

        const applied = yield* store.savePin({
          environmentId,
          entry: {
            pin: repinned.value.pin,
            sessionId: stored.sessionId,
            pinKey: stored.pinKey,
          },
          // Abort if a trusted https:// pin replacement retired pinKey mid re-pin.
          expectedCurrentPin: stored.pin.pin,
        });
        if (!applied) return null;

        const nextContext = buildContextForPin(environmentId, repinned.value.pin);
        replaceContextForEnvironment(environmentId, nextContext);
        return nextContext;
      }),
    ).finally(() => {
      if (repinInFlight.get(environmentId) === promise) {
        repinInFlight.delete(environmentId);
      }
    });
    repinInFlight.set(environmentId, promise);
    return promise;
  };

  const startLoopbackForward = (input: {
    readonly remote: ParsedRemoteHttpOrigin;
    readonly getContext: () => PinnedTlsContext | undefined;
    readonly onCertRejected?: () => Promise<PinnedTlsContext | null>;
  }): Effect.Effect<ManagedLoopbackServer, DesktopPinnedTlsError> =>
    Effect.callback<ManagedLoopbackServer, DesktopPinnedTlsError>((resume) => {
      const activeSockets = new Set<NodeNet.Socket>();
      const establishedSockets = new Set<NodeNet.Socket>();
      let closed = false;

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

          if (closed || localSocket.destroyed) {
            tlsSocket.destroy();
            return;
          }

          tlsSocket.on("error", () => {
            localSocket.destroy();
            tlsSocket.destroy();
          });
          tlsSocket.once("close", () => {
            localSocket.destroy();
          });
          localSocket.once("close", () => {
            tlsSocket.destroy();
          });

          establishedSockets.add(localSocket);
          localSocket.pipe(tlsSocket);
          tlsSocket.pipe(localSocket);
        };

        void connectUpstream();
      });

      server.once("error", (cause) => {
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
    const codeHash = DesktopPinnedTlsStore.hashPairingCodeForDeadline(parsedCode.normalized);
    const bootstrapped = yield* bootstrapKeyPin({
      baseUrl: remote.origin,
      credential: { kind: "pairing-code", code: input.pairingCode },
      ...(input.expectedEnvironmentId !== undefined
        ? { expectedEnvironmentId: input.expectedEnvironmentId }
        : {}),
      ...(options.supportedAlgorithms !== undefined
        ? { supportedAlgorithms: options.supportedAlgorithms }
        : {}),
      ...(options.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: options.ecdhCurveOverride }
        : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      onBeforeSendRequest: () => store.checkAndStartCodeDeadline(codeHash),
      onAfterResponse: () => store.assertWithinCodeDeadline(codeHash),
    }).pipe(
      Effect.mapError(
        (cause) =>
          new DesktopPinnedTlsError({
            reason:
              cause.reason === "wrong_environment"
                ? "environment_mismatch"
                : cause.reason === "code_deadline_expired"
                  ? "code_deadline_expired"
                  : "bootstrap_failed",
            message: cause.message,
            cause,
          }),
      ),
    );

    const context = buildContextForPin(bootstrapped.environmentId, bootstrapped.pin);
    let promoted = false;
    const forward = yield* startLoopbackForward({
      remote,
      getContext: () => (promoted ? envContexts.get(bootstrapped.environmentId) : context),
      onCertRejected: () =>
        promoted
          ? repinWithPinKey(bootstrapped.environmentId, remote.origin)
          : Promise.resolve(null),
    }).pipe(Effect.tapError(() => Effect.sync(() => context.destroy())));

    const descriptor = yield* fetchRemoteEnvironmentDescriptor({
      httpBaseUrl: forward.localHttpBaseUrl,
    }).pipe(
      Effect.provideService(HttpClient.HttpClient, httpClient),
      Effect.mapError(
        (cause) =>
          new DesktopPinnedTlsError({
            reason: "bootstrap_failed",
            message: `Could not read environment descriptor over pinned TLS: ${cause.message}`,
            cause,
          }),
      ),
      Effect.tapError(() =>
        closeManagedForward(forward).pipe(Effect.andThen(Effect.sync(() => context.destroy()))),
      ),
    );

    if (descriptor.environmentId !== bootstrapped.environmentId) {
      yield* closeManagedForward(forward);
      context.destroy();
      return yield* new DesktopPinnedTlsError({
        reason: "environment_mismatch",
        message: `Descriptor environment ${descriptor.environmentId} did not match authenticated pin environment ${bootstrapped.environmentId}.`,
      });
    }

    const claim = (yield* random.uuidV4()).replace(/-/g, "");
    const previousEntry = yield* store.getPin(bootstrapped.environmentId);
    pendingClaims.set(claim, {
      claim,
      environmentId: bootstrapped.environmentId,
      remote,
      pin: bootstrapped.pin,
      context,
      forward,
      activatePromotedContext: () => {
        promoted = true;
      },
      previousEntry,
      redeemed: false,
    });

    return {
      environmentId: bootstrapped.environmentId,
      label: descriptor.label,
      descriptor,
      localHttpBaseUrl: forward.localHttpBaseUrl,
      localWsBaseUrl: forward.localWsBaseUrl,
      posture: postureOf(context.pin),
      forwardClaim: claim,
    } satisfies DesktopPinnedTlsBootstrapPairingResult;
  });

  const redeemPairing: DesktopPinnedTlsForward["Service"]["redeemPairing"] = Effect.fn(
    "desktop.pinnedTls.redeemPairing",
  )(function* (input) {
    const pending = pendingClaims.get(input.forwardClaim);
    if (pending === undefined || pending.redeemed) {
      return yield* new DesktopPinnedTlsError({
        reason: "claim_invalid",
        message: "The pinned TLS pairing session is no longer active. Try pairing again.",
      });
    }
    const parsedCode = normalizePairingCode(input.pairingCode);
    const credential = parsedCode?.normalized ?? input.pairingCode.trim();
    const access = yield* (
      input.dpopProof !== undefined
        ? exchangeRemoteDpopAccessToken({
            httpBaseUrl: pending.forward.localHttpBaseUrl,
            credential,
            ...(input.clientMetadata !== undefined ? { clientMetadata: input.clientMetadata } : {}),
            dpopProof: input.dpopProof,
          })
        : bootstrapRemoteBearerSession({
            httpBaseUrl: pending.forward.localHttpBaseUrl,
            credential,
            ...(input.clientMetadata !== undefined ? { clientMetadata: input.clientMetadata } : {}),
          })
    ).pipe(
      Effect.provideService(HttpClient.HttpClient, httpClient),
      Effect.mapError(
        (cause) =>
          new DesktopPinnedTlsError({
            reason: "redeem_failed",
            message: cause.message,
            cause,
          }),
      ),
    );

    const finalPin = pending.context.pin;
    const sessionId = sessionIdFromToken(access.access_token);
    // Persist pin + pinKey inside main's safeStorage; never expose pinKey to the renderer.
    yield* opLock.withPermits(1)(
      Effect.gen(function* () {
        yield* store.savePin({
          environmentId: pending.environmentId,
          entry: {
            pin: finalPin,
            ...(sessionId !== undefined ? { sessionId } : {}),
            ...(access.pinKey !== undefined ? { pinKey: access.pinKey } : {}),
          },
        });
        replaceContextForEnvironment(pending.environmentId, pending.context);
        pending.activatePromotedContext();
        const key = forwardMapKey(pending.environmentId, pending.remote.origin);
        const previousForward = forwards.get(key);
        if (previousForward !== undefined && previousForward !== pending.forward) {
          yield* closeManagedForward(previousForward);
        }
        forwards.set(key, pending.forward);
        pending.redeemed = true;
      }),
    );

    return {
      access_token: access.access_token,
      token_type: access.token_type,
      expires_in: access.expires_in,
      ...(sessionId !== undefined ? { session_id: sessionId } : {}),
      posture: postureOf(finalPin),
    } satisfies DesktopPinnedTlsRedeemPairingResult;
  });

  const finishForwardClaim: DesktopPinnedTlsForward["Service"]["finishForwardClaim"] = Effect.fn(
    "desktop.pinnedTls.finishForwardClaim",
  )(function* (claim, retain) {
    yield* opLock.withPermits(1)(
      Effect.gen(function* () {
        const pending = pendingClaims.get(claim);
        if (pending === undefined) return;
        pendingClaims.delete(claim);
        if (retain) return;
        const key = forwardMapKey(pending.environmentId, pending.remote.origin);
        if (forwards.get(key) === pending.forward) {
          forwards.delete(key);
        }
        yield* closeManagedForward(pending.forward);
        if (!pending.redeemed) {
          pending.context.destroy();
          return;
        }
        // Catalog save failed or window closed after redemption: roll back unretained pin state.
        if (Option.isSome(pending.previousEntry)) {
          yield* store.savePin({
            environmentId: pending.environmentId,
            entry: pending.previousEntry.value,
          });
          const restored = buildContextForPin(
            pending.environmentId,
            pending.previousEntry.value.pin,
          );
          replaceContextForEnvironment(pending.environmentId, restored);
        } else {
          yield* store.deletePin(pending.environmentId);
          replaceContextForEnvironment(pending.environmentId, null);
        }
      }),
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
    return yield* opLock.withPermits(1)(
      Effect.gen(function* () {
        const storedOpt = yield* store.getPin(input.environmentId);
        let stored: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry;
        if (Option.isSome(storedOpt)) {
          stored = storedOpt.value;
        } else {
          if (input.bearerToken === undefined) {
            return yield* new DesktopPinnedTlsError({
              reason: "pin_missing",
              message: `No pinned TLS certificate is stored for environment ${input.environmentId}. Re-add the environment to pair again.`,
            });
          }
          const upgraded = yield* bootstrapKeyPin({
            baseUrl: remote.origin,
            credential: { kind: "token-claims", sessionToken: input.bearerToken },
            expectedEnvironmentId: input.environmentId,
            ...(options.supportedAlgorithms !== undefined
              ? { supportedAlgorithms: options.supportedAlgorithms }
              : {}),
            ...(options.ecdhCurveOverride !== undefined
              ? { ecdhCurveOverride: options.ecdhCurveOverride }
              : {}),
            ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
          }).pipe(
            Effect.mapError(
              (cause) =>
                new DesktopPinnedTlsError({
                  reason: "bootstrap_failed",
                  message: cause.message,
                  cause,
                }),
            ),
          );
          // Token-claims upgrade never receives a pinKey.
          stored = { pin: upgraded.pin };
          yield* store.savePin({
            environmentId: input.environmentId,
            entry: stored,
          });
        }
        const managed = yield* ensureManagedForward(input.environmentId, remote, stored.pin);
        const ctx = envContexts.get(input.environmentId);
        return {
          localHttpBaseUrl: managed.localHttpBaseUrl,
          localWsBaseUrl: managed.localWsBaseUrl,
          posture: postureOf(ctx?.pin ?? stored.pin),
        } satisfies DesktopPinnedTlsEnsureForwardResult;
      }),
    );
  });

  const syncReportedPins: DesktopPinnedTlsForward["Service"]["syncReportedPins"] = Effect.fn(
    "desktop.pinnedTls.syncReportedPins",
  )(function* (input) {
    if (input.reportedPins.length === 0) {
      const stored = yield* store.getPin(input.environmentId);
      return Option.isSome(stored) ? postureOf(stored.value.pin) : null;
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
      const stored = yield* store.getPin(input.environmentId);
      return Option.isSome(stored) ? postureOf(stored.value.pin) : null;
    }
    const targetReported = input.reportedPins.find((entry) => entry.alg === targetAlg);
    if (targetReported === undefined) {
      return null;
    }

    const storedOpt = yield* store.getPin(input.environmentId);
    const stored = Option.getOrUndefined(storedOpt);

    if (input.viaTrustedHttps) {
      if (
        stored !== undefined &&
        stored.pin.alg === targetAlg &&
        stored.pin.pin === targetReported.pin
      ) {
        return postureOf(stored.pin);
      }
      // Trusted https:// report: verify certificate hash on a credential-free bootstrap TLS
      // connection, replace the pin, and retire any old pinKey.
      for (const candidateUrl of input.remoteHttpBaseUrls) {
        const remote = parseRemoteHttpOrigin(candidateUrl);
        if (remote === null) continue;
        const verified = yield* fetchAndVerifyLearnedPin({
          baseUrl: remote.origin,
          reportedPins: [targetReported],
          requirePqKem: stored?.pin.pqKem === true,
          supportedAlgorithms: [targetAlg],
          ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        }).pipe(Effect.option);
        if (Option.isNone(verified)) continue;
        return yield* opLock.withPermits(1)(
          Effect.gen(function* () {
            yield* store.retirePinKeyAndReplacePin({
              environmentId: input.environmentId,
              pin: verified.value,
            });
            const nextContext = buildContextForPin(input.environmentId, verified.value);
            replaceContextForEnvironment(input.environmentId, nextContext);
            return postureOf(verified.value);
          }),
        );
      }
      return stored !== undefined ? postureOf(stored.pin) : null;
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
      stored.sessionId !== undefined
    ) {
      for (const candidateUrl of input.remoteHttpBaseUrls) {
        const remote = parseRemoteHttpOrigin(candidateUrl);
        if (remote === null) continue;
        const upgraded = yield* Effect.promise(() =>
          repinWithPinKey(input.environmentId, remote.origin),
        );
        if (upgraded !== null) {
          return postureOf(upgraded.pin);
        }
      }
    }

    return postureOf(stored.pin);
  });

  const disconnect: DesktopPinnedTlsForward["Service"]["disconnect"] = Effect.fn(
    "desktop.pinnedTls.disconnect",
  )(function* (input) {
    yield* opLock.withPermits(1)(
      Effect.gen(function* () {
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
      }),
    );
  });

  const forgetEnvironment: DesktopPinnedTlsForward["Service"]["forgetEnvironment"] = Effect.fn(
    "desktop.pinnedTls.forgetEnvironment",
  )(function* (environmentId) {
    yield* disconnect({ environmentId });
    yield* opLock.withPermits(1)(
      Effect.gen(function* () {
        replaceContextForEnvironment(environmentId, null);
        yield* store.deletePin(environmentId);
      }),
    );
  });

  const getPosture: DesktopPinnedTlsForward["Service"]["getPosture"] = Effect.fn(
    "desktop.pinnedTls.getPosture",
  )(function* (environmentId) {
    const live = envContexts.get(environmentId);
    if (live !== undefined) return postureOf(live.pin);
    const stored = yield* store.getPin(environmentId);
    return Option.isSome(stored) ? postureOf(stored.value.pin) : null;
  });

  const closeAll: DesktopPinnedTlsForward["Service"]["closeAll"] = Effect.gen(function* () {
    const allForwards = new Set<ManagedLoopbackServer>();
    for (const managed of forwards.values()) allForwards.add(managed);
    for (const pending of pendingClaims.values()) {
      allForwards.add(pending.forward);
      pending.context.destroy();
    }
    forwards.clear();
    pendingClaims.clear();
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
