import type { ServerTlsPinInfo, TlsIdentityAlgorithm } from "@t3tools/contracts";
import { canonicalizeTlsAlgorithms, highestMutualTlsAlgorithm } from "@t3tools/shared/keyPin";
import {
  createPinnedTlsContext,
  detectNodeTlsCapabilities,
  fetchAndVerifyLearnedPin,
} from "@t3tools/shared/pinnedTlsClient";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";

import { makeLocalSocketOwnerCheck } from "../net/LocalSocketOwner.ts";
import {
  type LoopbackForwardUpstream,
  parseRemoteHttpOrigin,
  startLoopbackForward,
} from "../tls/PinnedLoopbackForward.ts";

export interface LocalBackendTlsForwarderOptions {
  readonly supportedAlgorithms?: ReadonlyArray<TlsIdentityAlgorithm>;
  readonly ecdhCurveOverride?: string;
  readonly timeoutMs?: number;
}

export class LocalBackendTlsForwardError extends Schema.TaggedError<LocalBackendTlsForwardError>()(
  "LocalBackendTlsForwardError",
  {
    reason: Schema.Literals([
      "invalid_url",
      "missing_pins",
      "unsupported_algorithm",
      "connect_failed",
      "pin_mismatch",
      "certificate_rejected",
      "not_direct_tls",
      "pq_kem_required",
      "context_failed",
      "verify_failed",
      "bind_failed",
      "closed",
    ]),
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

export type LocalBackendTlsForwardErrorReason = LocalBackendTlsForwardError["reason"];

export const isTransientLocalBackendTlsForwardError = (
  error: LocalBackendTlsForwardError,
): boolean => error.reason === "connect_failed";

function mapPinnedTlsVerifyReason(reason: string): LocalBackendTlsForwardErrorReason {
  switch (reason) {
    case "connect_failed":
      return "connect_failed";
    case "pin_mismatch":
      return "pin_mismatch";
    case "certificate_rejected":
    case "unsupported_certificate_algorithm":
      return "certificate_rejected";
    case "not_direct_tls":
    case "old_server":
      return "not_direct_tls";
    case "pq_kem_required":
    case "psk_dhe_ke_required":
      return "pq_kem_required";
    default:
      return "verify_failed";
  }
}

export interface LocalBackendTlsForwardHandle {
  /** Stable loopback URL (`http://127.0.0.1:<ephemeralPort>/`) owned by this backend instance. */
  readonly localHttpBaseUrl: URL;
  /**
   * Verifies `pins` credential-free against `rawHttpBaseUrl` and atomically arms the loopback
   * forwarder for that run. Until armed (and whenever disarmed), every incoming socket is closed.
   */
  readonly arm: (input: {
    readonly rawHttpBaseUrl: URL;
    readonly pins: ReadonlyArray<ServerTlsPinInfo>;
  }) => Effect.Effect<void, LocalBackendTlsForwardError>;
  /** Immediately stops forwarding, destroys piped sockets, and wipes the active TLS context. */
  readonly disarm: Effect.Effect<void>;
  /** Permanently closes the listening loopback socket and destroys any active TLS context. */
  readonly close: Effect.Effect<void>;
}

/**
 * Store-free pinned TLS forwarder for Desktop-managed local and WSL2 backends.
 *
 * Pins are learned solely from each backend launch's authenticated startup channel (`serverReady`
 * over `fd5` for native backends, HMAC-authenticated `/.well-known/t3/desktop-readiness` for WSL2)
 * and kept strictly in memory per backend run (never written to `DesktopPinnedTlsStore`).
 */
export class DesktopLocalBackendTlsForwarder extends Context.Service<
  DesktopLocalBackendTlsForwarder,
  {
    readonly create: (
      instanceId: string,
    ) => Effect.Effect<Option.Option<LocalBackendTlsForwardHandle>, LocalBackendTlsForwardError>;
  }
>()("@t3tools/desktop/backend/DesktopLocalBackendTlsForwarder") {}

function selectTargetPin(
  supportedAlgorithms: ReadonlyArray<TlsIdentityAlgorithm>,
  pins: ReadonlyArray<ServerTlsPinInfo>,
): ServerTlsPinInfo | null {
  const targetAlg = highestMutualTlsAlgorithm(
    supportedAlgorithms,
    pins.map((entry) => entry.alg),
  );
  if (targetAlg === undefined) return null;
  return pins.find((entry) => entry.alg === targetAlg) ?? null;
}

export const make = Effect.fn("desktop.backend.makeLocalTlsForwarder")(function* (
  options: LocalBackendTlsForwarderOptions = {},
) {
  const isOwnLocalSocket = yield* makeLocalSocketOwnerCheck;
  const capabilities = detectNodeTlsCapabilities();
  const supportedAlgorithms = canonicalizeTlsAlgorithms(
    options.supportedAlgorithms ?? capabilities.supportedAlgorithms,
  );

  return DesktopLocalBackendTlsForwarder.of({
    create: Effect.fn("desktop.backend.localTlsForward.create")(function* (instanceId) {
      let closed = false;
      let generation = 0;
      let pqKemRatcheted = false;
      let upstream: LoopbackForwardUpstream | undefined;

      const managed = yield* startLoopbackForward({
        originLabel: `local-backend:${instanceId}`,
        getUpstream: () => (closed ? undefined : upstream),
        isOwnLocalSocket,
      }).pipe(
        Effect.mapError(
          (cause) =>
            new LocalBackendTlsForwardError({
              reason: "bind_failed",
              message: cause.message,
              cause,
            }),
        ),
      );

      const disarmInternal = () => {
        generation += 1;
        const previous = upstream;
        upstream = undefined;
        managed.destroyConnections();
        previous?.context.destroy();
      };

      const handle: LocalBackendTlsForwardHandle = {
        localHttpBaseUrl: new URL(managed.localHttpBaseUrl),
        arm: Effect.fn("desktop.backend.localTlsForward.arm")(function* ({ rawHttpBaseUrl, pins }) {
          if (closed) {
            return yield* new LocalBackendTlsForwardError({
              reason: "closed",
              message: `Local backend TLS forwarder for ${instanceId} is closed.`,
            });
          }
          if (pins.length === 0) {
            return yield* new LocalBackendTlsForwardError({
              reason: "missing_pins",
              message: `Local backend ${instanceId} did not report any TLS identity pins.`,
            });
          }
          const remote = parseRemoteHttpOrigin(rawHttpBaseUrl.href);
          if (remote === null) {
            return yield* new LocalBackendTlsForwardError({
              reason: "invalid_url",
              message: `Local backend TLS forward requires an http:// address, got ${rawHttpBaseUrl.href}.`,
            });
          }
          const targetPin = selectTargetPin(supportedAlgorithms, pins);
          if (targetPin === null) {
            return yield* new LocalBackendTlsForwardError({
              reason: "unsupported_algorithm",
              message: `Local backend ${instanceId} reported no mutually supported TLS identity algorithm.`,
            });
          }

          const armGen = ++generation;
          const verified = yield* fetchAndVerifyLearnedPin({
            baseUrl: remote.origin,
            reportedPins: [targetPin],
            requirePqKem: pqKemRatcheted,
            supportedAlgorithms: [targetPin.alg],
            ...(options.ecdhCurveOverride !== undefined
              ? { ecdhCurveOverride: options.ecdhCurveOverride }
              : {}),
            ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
          }).pipe(
            Effect.mapError(
              (cause) =>
                new LocalBackendTlsForwardError({
                  reason: mapPinnedTlsVerifyReason(cause.reason),
                  message: cause.message,
                  cause,
                }),
            ),
          );

          if (closed || generation !== armGen) {
            return yield* new LocalBackendTlsForwardError({
              reason: "closed",
              message: `Local backend TLS forwarder for ${instanceId} was disarmed during verification.`,
            });
          }

          if (verified.pqKem) {
            pqKemRatcheted = true;
          }
          const nextContext = yield* Effect.try({
            try: () =>
              createPinnedTlsContext(
                pqKemRatcheted && !verified.pqKem ? { ...verified, pqKem: true } : verified,
                {
                  ...(options.ecdhCurveOverride !== undefined
                    ? { ecdhCurveOverride: options.ecdhCurveOverride }
                    : {}),
                  ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
                  onPqKemRatcheted: () => {
                    if (!closed) {
                      pqKemRatcheted = true;
                    }
                  },
                },
              ),
            catch: (cause) =>
              new LocalBackendTlsForwardError({
                reason: "context_failed",
                message:
                  cause instanceof Error
                    ? cause.message
                    : `Failed to initialize pinned TLS context for local backend ${instanceId}.`,
                cause,
              }),
          });
          const previous = upstream;
          upstream = { remote, context: nextContext };
          if (previous !== undefined) {
            managed.destroyConnections();
            previous.context.destroy();
          }
        }),
        disarm: Effect.sync(disarmInternal),
        close: Effect.suspend(() => {
          if (closed) return Effect.void;
          closed = true;
          disarmInternal();
          return Effect.promise(() => managed.close());
        }),
      };

      return Option.some(handle);
    }),
  });
});

export const layer = (options: LocalBackendTlsForwarderOptions = {}) =>
  Layer.effect(DesktopLocalBackendTlsForwarder, make(options));

/** Only for fake-process unit tests with no real TCP/TLS backend listener. */
export const layerPassthroughForTests = Layer.succeed(DesktopLocalBackendTlsForwarder, {
  create: Effect.fn("DesktopLocalBackendTlsForwarder.create")(function () {
    return Effect.succeedNone;
  }),
});
