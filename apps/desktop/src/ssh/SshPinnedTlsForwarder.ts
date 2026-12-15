import {
  type DesktopPinnedTlsErrorReason,
  formatDesktopPinnedTlsIpcError,
  type ServerTlsPinInfo,
  type TlsIdentityAlgorithm,
} from "@t3tools/contracts";
import {
  canonicalizeTlsAlgorithms,
  highestMutualTlsAlgorithm,
  isAlgorithmDowngrade,
  type StoredTlsPin,
} from "@t3tools/shared/keyPin";
import {
  createPinnedTlsContext,
  detectNodeTlsCapabilities,
  fetchAndVerifyLearnedPin,
  type PinnedTlsContext,
  PinnedTlsError,
} from "@t3tools/shared/pinnedTlsClient";
import { SshLaunchError } from "@t3tools/ssh/errors";
import type { SshTlsForwardFactory, SshTlsForwardHandle } from "@t3tools/ssh/tunnel";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";

import { makeLocalSocketOwnerCheck } from "../net/LocalSocketOwner.ts";
import { parseRemoteHttpOrigin, startLoopbackForward } from "../tls/PinnedLoopbackForward.ts";

export interface SshPinnedTlsForwarderOptions {
  readonly supportedAlgorithms?: ReadonlyArray<TlsIdentityAlgorithm>;
  readonly ecdhCurveOverride?: string;
  readonly timeoutMs?: number;
}

function mapPinnedTlsErrorReason(error: PinnedTlsError): DesktopPinnedTlsErrorReason {
  switch (error.reason) {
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

function pinnedSshLaunchError(
  reason: DesktopPinnedTlsErrorReason,
  message: string,
  cause?: unknown,
): SshLaunchError {
  return new SshLaunchError({
    message: formatDesktopPinnedTlsIpcError(reason, message),
    stdout: "",
    ...(cause !== undefined ? { cause } : {}),
  });
}

function selectTargetPin(
  supportedAlgorithms: ReadonlyArray<TlsIdentityAlgorithm>,
  pins: ReadonlyArray<ServerTlsPinInfo>,
): { readonly alg: TlsIdentityAlgorithm; readonly pin: ServerTlsPinInfo } | null {
  const targetAlg = highestMutualTlsAlgorithm(
    supportedAlgorithms,
    pins.map((entry) => entry.alg),
  );
  if (targetAlg === undefined) return null;
  const targetPin = pins.find((entry) => entry.alg === targetAlg);
  if (targetPin === undefined) return null;
  return { alg: targetAlg, pin: targetPin };
}

/**
 * Creates a store-free, per-SSH-tunnel pinned TLS forwarder factory.
 *
 * Pins are learned solely from the host-key-authenticated SSH exec channel and kept in memory
 * for the lifetime of that `SshTunnelEntry` (never persisted into `DesktopPinnedTlsStore`).
 */
export const makeSshTlsForwardFactory = Effect.fn("desktop.ssh.makeTlsForwardFactory")(function* (
  options: SshPinnedTlsForwarderOptions = {},
) {
  const isOwnLocalSocket = yield* makeLocalSocketOwnerCheck;
  const capabilities = detectNodeTlsCapabilities();
  const supportedAlgorithms = canonicalizeTlsAlgorithms(
    options.supportedAlgorithms ?? capabilities.supportedAlgorithms,
  );

  const verifyPin = (input: {
    readonly origin: string;
    readonly pin: ServerTlsPinInfo;
    readonly requirePqKem: boolean;
  }) =>
    fetchAndVerifyLearnedPin({
      baseUrl: input.origin,
      reportedPins: [input.pin],
      requirePqKem: input.requirePqKem,
      supportedAlgorithms: [input.pin.alg],
      ...(options.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: options.ecdhCurveOverride }
        : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    });

  return {
    create: Effect.fn("desktop.ssh.tlsForward.create")(function* ({ rawHttpBaseUrl, pins }) {
      const remote = parseRemoteHttpOrigin(rawHttpBaseUrl);
      if (remote === null) {
        return yield* pinnedSshLaunchError(
          "invalid_url",
          `SSH pinned TLS forward requires an http:// address, got ${rawHttpBaseUrl}.`,
        );
      }
      const selected = selectTargetPin(supportedAlgorithms, pins);
      if (selected === null) {
        return yield* pinnedSshLaunchError(
          "certificate_rejected",
          "No mutually supported TLS identity algorithm was reported by the remote SSH server.",
        );
      }
      const verified = yield* verifyPin({
        origin: remote.origin,
        pin: selected.pin,
        requirePqKem: false,
      }).pipe(
        Effect.mapError((cause) =>
          pinnedSshLaunchError(mapPinnedTlsErrorReason(cause), cause.message, cause),
        ),
      );

      let closed = false;
      let currentPin: StoredTlsPin = verified;
      const buildEphemeralContext = (pin: StoredTlsPin): PinnedTlsContext =>
        createPinnedTlsContext(pin, {
          ...(options.ecdhCurveOverride !== undefined
            ? { ecdhCurveOverride: options.ecdhCurveOverride }
            : {}),
          ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
          onPqKemRatcheted: () => {
            if (!closed && !currentPin.pqKem) {
              currentPin = { ...currentPin, pqKem: true };
            }
          },
        });
      let currentContext = buildEphemeralContext(currentPin);

      const managed = yield* startLoopbackForward({
        remote,
        getContext: () => (closed ? undefined : currentContext),
        isOwnLocalSocket,
      }).pipe(
        Effect.tapError(() =>
          Effect.sync(() => {
            closed = true;
            currentContext.destroy();
          }),
        ),
        Effect.mapError((cause) => pinnedSshLaunchError("forward_failed", cause.message, cause)),
      );

      const handle: SshTlsForwardHandle = {
        localHttpBaseUrl: managed.localHttpBaseUrl,
        localWsBaseUrl: managed.localWsBaseUrl,
        verifyCurrent: Effect.gen(function* () {
          if (closed) {
            return yield* pinnedSshLaunchError(
              "connect_failed",
              "SSH pinned TLS forwarder was closed.",
            );
          }
          const snapshotPin = currentPin;
          const result = yield* Effect.result(
            verifyPin({
              origin: remote.origin,
              pin: { alg: snapshotPin.alg, pin: snapshotPin.pin },
              requirePqKem: snapshotPin.pqKem,
            }),
          );
          if (Result.isFailure(result)) {
            if (
              result.failure.reason === "pin_mismatch" ||
              result.failure.reason === "certificate_rejected"
            ) {
              // Drop stale keep-alive loopback sockets now so HTTP clients evict them while
              // the SSH tls-pins refresh and re-verification run.
              managed.destroyConnections();
              return "mismatch" as const;
            }
            return yield* pinnedSshLaunchError(
              mapPinnedTlsErrorReason(result.failure),
              result.failure.message,
              result.failure,
            );
          }
          if (closed) {
            return yield* pinnedSshLaunchError(
              "connect_failed",
              "SSH pinned TLS forwarder was closed during verification.",
            );
          }
          if (result.success.pqKem && !currentPin.pqKem) {
            const ratchetedPin: StoredTlsPin = { ...currentPin, pqKem: true };
            const nextContext = buildEphemeralContext(ratchetedPin);
            const prevContext = currentContext;
            currentPin = ratchetedPin;
            currentContext = nextContext;
            managed.destroyConnections();
            prevContext.destroy();
          }
          return "ok" as const;
        }),
        refresh: Effect.fn("desktop.ssh.tlsForward.refresh")(function* (nextPins) {
          if (closed) {
            return yield* pinnedSshLaunchError(
              "connect_failed",
              "SSH pinned TLS forwarder was closed before refreshing.",
            );
          }
          const nextSelected = selectTargetPin(supportedAlgorithms, nextPins);
          if (nextSelected === null) {
            return yield* pinnedSshLaunchError(
              "certificate_rejected",
              "No mutually supported TLS identity algorithm was reported during SSH refresh.",
            );
          }
          if (isAlgorithmDowngrade(currentPin.alg, nextSelected.alg)) {
            return yield* pinnedSshLaunchError(
              "algorithm_downgrade",
              `Remote SSH server reported ${nextSelected.alg}, which downgrades pinned ${currentPin.alg}.`,
            );
          }
          managed.destroyConnections();
          const nextVerified = yield* verifyPin({
            origin: remote.origin,
            pin: nextSelected.pin,
            requirePqKem: currentPin.pqKem,
          }).pipe(
            Effect.mapError((cause) =>
              pinnedSshLaunchError(mapPinnedTlsErrorReason(cause), cause.message, cause),
            ),
          );
          if (closed) {
            return yield* pinnedSshLaunchError(
              "connect_failed",
              "SSH pinned TLS forwarder was closed while refreshing.",
            );
          }
          if (currentPin.pqKem && !nextVerified.pqKem) {
            return yield* pinnedSshLaunchError(
              "pq_kem_required",
              "Remote SSH server did not negotiate post-quantum key exchange after PQ ratchet.",
            );
          }
          if (isAlgorithmDowngrade(currentPin.alg, nextVerified.alg)) {
            return yield* pinnedSshLaunchError(
              "algorithm_downgrade",
              `Remote SSH server reported ${nextVerified.alg}, which downgrades pinned ${currentPin.alg}.`,
            );
          }
          const finalPin: StoredTlsPin =
            currentPin.pqKem && !nextVerified.pqKem
              ? { ...nextVerified, pqKem: true }
              : nextVerified;
          const nextContext = buildEphemeralContext(finalPin);
          const prevContext = currentContext;
          currentPin = finalPin;
          currentContext = nextContext;
          managed.destroyConnections();
          prevContext.destroy();
        }),
        close: Effect.suspend(() => {
          if (closed) return Effect.void;
          closed = true;
          const ctx = currentContext;
          return Effect.promise(() => managed.close()).pipe(
            Effect.ensuring(Effect.sync(() => ctx.destroy())),
          );
        }),
      };

      return handle;
    }),
  } satisfies SshTlsForwardFactory;
});
