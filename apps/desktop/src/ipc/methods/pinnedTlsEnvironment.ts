import {
  DesktopPinnedTlsBootstrapPairingInputSchema,
  DesktopPinnedTlsBootstrapPairingResultSchema,
  DesktopPinnedTlsDisconnectInputSchema,
  DesktopPinnedTlsEnsureForwardInputSchema,
  DesktopPinnedTlsEnsureForwardResultSchema,
  DesktopPinnedTlsPostureSchema,
  DesktopPinnedTlsRedeemPairingInputSchema,
  DesktopPinnedTlsRedeemPairingResultSchema,
  DesktopPinnedTlsSyncReportedPinsInputSchema,
  EnvironmentId,
  formatDesktopPinnedTlsIpcError,
} from "@t3tools/contracts";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import * as Electron from "electron";

import * as IpcChannels from "../channels.ts";
import * as DesktopIpc from "../DesktopIpc.ts";
import * as SshOnboardingClaims from "../SshOnboardingClaims.ts";
import * as DesktopPinnedTlsForward from "../../tls/DesktopPinnedTlsForward.ts";

const encodeIpcPinnedTlsError = (error: DesktopPinnedTlsForward.DesktopPinnedTlsError) =>
  new Error(formatDesktopPinnedTlsIpcError(error.reason, error.message));

export const bootstrapPinnedTlsPairing = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.PINNED_TLS_BOOTSTRAP_PAIRING_CHANNEL,
  payload: DesktopPinnedTlsBootstrapPairingInputSchema,
  result: DesktopPinnedTlsBootstrapPairingResultSchema,
  handler: Effect.fn("desktop.ipc.pinnedTls.bootstrapPairing")(function* (input, event) {
    const pinnedTls = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
    const renderer = event === undefined ? undefined : Electron.webContents.fromId(event.sender.id);
    const document =
      input.claimForward !== false && renderer !== undefined
        ? SshOnboardingClaims.watchDocument(renderer)
        : undefined;
    return yield* pinnedTls.bootstrapPairing(input).pipe(
      Effect.tap((bootstrapped) => {
        const claim = bootstrapped.forwardClaim;
        if (claim === undefined || input.claimForward === false) return Effect.void;
        const handlers: SshOnboardingClaims.ClaimHandlers = {
          finish: (retain) => pinnedTls.finishForwardClaim(claim, retain),
          save: (write) => pinnedTls.finalizeForwardClaim(claim, write),
        };
        return renderer === undefined || document === undefined
          ? handlers.finish(false).pipe(Effect.asVoid)
          : SshOnboardingClaims.track(renderer, document, claim, handlers);
      }),
      Effect.mapError(encodeIpcPinnedTlsError),
    );
  }),
});

export const redeemPinnedTlsPairing = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.PINNED_TLS_REDEEM_PAIRING_CHANNEL,
  payload: DesktopPinnedTlsRedeemPairingInputSchema,
  result: DesktopPinnedTlsRedeemPairingResultSchema,
  handler: Effect.fn("desktop.ipc.pinnedTls.redeemPairing")(function* (input) {
    const pinnedTls = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
    return yield* pinnedTls.redeemPairing(input).pipe(Effect.mapError(encodeIpcPinnedTlsError));
  }),
});

export const releasePinnedTlsForwardClaim = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.PINNED_TLS_RELEASE_FORWARD_CLAIM_CHANNEL,
  payload: Schema.String,
  result: Schema.Void,
  handler: Effect.fn("desktop.ipc.pinnedTls.releaseForwardClaim")(function* (claim, event) {
    const pinnedTls = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
    const renderer = event === undefined ? undefined : Electron.webContents.fromId(event.sender.id);
    const released =
      renderer !== undefined ? yield* SshOnboardingClaims.finish(renderer, claim) : true;
    const finalReleased = released ? yield* pinnedTls.finishForwardClaim(claim, false) : false;
    if (!finalReleased) {
      return yield* Effect.fail(
        encodeIpcPinnedTlsError(
          new DesktopPinnedTlsForward.DesktopPinnedTlsError({
            reason: "storage_unavailable",
            message: "Could not roll back the pending pinned TLS claim.",
          }),
        ),
      );
    }
  }),
});

export const ensurePinnedTlsForward = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.PINNED_TLS_ENSURE_FORWARD_CHANNEL,
  payload: DesktopPinnedTlsEnsureForwardInputSchema,
  result: DesktopPinnedTlsEnsureForwardResultSchema,
  handler: Effect.fn("desktop.ipc.pinnedTls.ensureForward")(function* (input) {
    const pinnedTls = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
    return yield* pinnedTls.ensureForward(input).pipe(Effect.mapError(encodeIpcPinnedTlsError));
  }),
});

export const disconnectPinnedTls = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.PINNED_TLS_DISCONNECT_CHANNEL,
  payload: DesktopPinnedTlsDisconnectInputSchema,
  result: Schema.Void,
  handler: Effect.fn("desktop.ipc.pinnedTls.disconnect")(function* (input) {
    const pinnedTls = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
    yield* pinnedTls.disconnect(input);
  }),
});

export const forgetPinnedTlsEnvironment = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.PINNED_TLS_FORGET_ENVIRONMENT_CHANNEL,
  payload: EnvironmentId,
  result: Schema.Void,
  handler: Effect.fn("desktop.ipc.pinnedTls.forgetEnvironment")(function* (environmentId) {
    const pinnedTls = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
    yield* pinnedTls
      .forgetEnvironment(environmentId)
      .pipe(Effect.mapError(encodeIpcPinnedTlsError));
  }),
});

export const syncPinnedTlsReportedPins = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.PINNED_TLS_SYNC_REPORTED_PINS_CHANNEL,
  payload: DesktopPinnedTlsSyncReportedPinsInputSchema,
  result: Schema.NullOr(DesktopPinnedTlsPostureSchema),
  handler: Effect.fn("desktop.ipc.pinnedTls.syncReportedPins")(function* (input) {
    const pinnedTls = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
    return yield* pinnedTls.syncReportedPins(input);
  }),
});

export const getPinnedTlsPosture = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.PINNED_TLS_GET_POSTURE_CHANNEL,
  payload: EnvironmentId,
  result: Schema.NullOr(DesktopPinnedTlsPostureSchema),
  handler: Effect.fn("desktop.ipc.pinnedTls.getPosture")(function* (environmentId) {
    const pinnedTls = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
    return yield* pinnedTls
      .getPosture(environmentId)
      .pipe(Effect.mapError(encodeIpcPinnedTlsError));
  }),
});
