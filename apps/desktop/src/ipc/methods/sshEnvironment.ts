import {
  bootstrapRemoteBearerSession,
  fetchRemoteSessionState,
  RemoteEnvironmentAuthUndeclaredStatusError,
  type RemoteEnvironmentAuthError,
} from "@t3tools/client-runtime/authorization";
import { fetchRemoteEnvironmentDescriptor } from "@t3tools/client-runtime/environment";
import {
  AuthAccessTokenResult,
  AuthSessionState,
  classifyPairingCodePolicy,
} from "@t3tools/contracts/auth";
import { ExecutionEnvironmentDescriptor } from "@t3tools/contracts/environment";
import { EnvironmentScopeRequiredError } from "@t3tools/contracts/environmentConnectHttp";
import {
  EnvironmentAuthInvalidError,
  EnvironmentInternalError,
  EnvironmentOperationForbiddenError,
  EnvironmentRequestInvalidError,
} from "@t3tools/contracts/environmentHttp";
import {
  DesktopDiscoveredSshHostSchema,
  DesktopSshBearerBootstrapInputSchema,
  DesktopSshBearerRequestInputSchema,
  DesktopSshEnvironmentEnsureInputSchema,
  DesktopSshEnvironmentEnsureResultSchema,
  DesktopSshEnvironmentTargetSchema,
  DesktopSshHttpBaseUrlInputSchema,
  DesktopSshPasswordPromptCancelledType,
  DesktopSshPasswordPromptResolutionInputSchema,
  formatDesktopPinnedTlsIpcError,
} from "@t3tools/contracts/ipc";
import { SshHttpBridgeError } from "@t3tools/ssh/errors";
import { resolveLoopbackSshHttpBaseUrl } from "@t3tools/ssh/tunnel";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import * as Electron from "electron";

import * as IpcChannels from "../channels.ts";
import * as DesktopIpc from "../DesktopIpc.ts";
import * as SshOnboardingClaims from "../SshOnboardingClaims.ts";
import * as DesktopSshEnvironment from "../../ssh/DesktopSshEnvironment.ts";
import * as DesktopSshPasswordPrompts from "../../ssh/DesktopSshPasswordPrompts.ts";
import { clientCapabilities } from "@t3tools/client-runtime/connection";
import * as Exit from "effect/Exit";
import * as DesktopPinnedTlsForward from "../../tls/DesktopPinnedTlsForward.ts";

const DesktopSshEnvironmentRequestOperation = Schema.Literals([
  "fetch-environment-descriptor",
  "bootstrap-bearer-session",
  "fetch-session-state",
]);
type DesktopSshEnvironmentRequestOperation = typeof DesktopSshEnvironmentRequestOperation.Type;

type DesktopSshEnvironmentRequestCause = RemoteEnvironmentAuthError | SshHttpBridgeError;

const isEnvironmentAuthInvalidError = Schema.is(EnvironmentAuthInvalidError);
const isEnvironmentInternalError = Schema.is(EnvironmentInternalError);
const isEnvironmentOperationForbiddenError = Schema.is(EnvironmentOperationForbiddenError);
const isEnvironmentRequestInvalidError = Schema.is(EnvironmentRequestInvalidError);
const isEnvironmentScopeRequiredError = Schema.is(EnvironmentScopeRequiredError);
const isRemoteEnvironmentAuthUndeclaredStatusError = Schema.is(
  RemoteEnvironmentAuthUndeclaredStatusError,
);
const isSshHttpBridgeError = Schema.is(SshHttpBridgeError);

function readSshHttpStatus(cause: DesktopSshEnvironmentRequestCause): number | null {
  if (isRemoteEnvironmentAuthUndeclaredStatusError(cause) || isSshHttpBridgeError(cause)) {
    return cause.status ?? null;
  }
  if (isEnvironmentRequestInvalidError(cause)) {
    return 400;
  }
  if (isEnvironmentAuthInvalidError(cause)) {
    return 401;
  }
  if (isEnvironmentScopeRequiredError(cause)) {
    return 403;
  }
  if (isEnvironmentOperationForbiddenError(cause)) {
    return 403;
  }
  if (isEnvironmentInternalError(cause)) {
    return 500;
  }
  return null;
}

export class DesktopSshEnvironmentRequestError extends Schema.TaggedError<DesktopSshEnvironmentRequestError>()(
  "DesktopSshEnvironmentRequestError",
  {
    operation: DesktopSshEnvironmentRequestOperation,
    cause: Schema.Defect(),
    sshHttpStatus: Schema.NullOr(Schema.Number),
  },
) {
  // The web client matches "[ssh_http:500]" to explain version-skewed SSH pairing.
  override get message() {
    const prefix = this.sshHttpStatus === null ? "" : `[ssh_http:${this.sshHttpStatus}] `;
    return `${prefix}SSH remote API request failed during ${this.operation}.`;
  }
}

const withLoopbackSshApi =
  <A, R>(
    operation: DesktopSshEnvironmentRequestOperation,
    use: (httpBaseUrl: string) => Effect.Effect<A, RemoteEnvironmentAuthError, R>,
  ) =>
  (httpBaseUrl: string): Effect.Effect<A, DesktopSshEnvironmentRequestError, R> =>
    resolveLoopbackSshHttpBaseUrl(httpBaseUrl).pipe(
      Effect.flatMap(use),
      Effect.mapError(
        (cause) =>
          new DesktopSshEnvironmentRequestError({
            operation,
            cause,
            sshHttpStatus: readSshHttpStatus(cause),
          }),
      ),
    );

export const discoverSshHosts = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.DISCOVER_SSH_HOSTS_CHANNEL,
  payload: Schema.Void,
  result: Schema.Array(DesktopDiscoveredSshHostSchema),
  handler: Effect.fn("desktop.ipc.sshEnvironment.discoverHosts")(function* () {
    const sshEnvironment = yield* DesktopSshEnvironment.DesktopSshEnvironment;
    return yield* sshEnvironment.discoverHosts();
  }),
});

export const resolveSshHost = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.RESOLVE_SSH_HOST_CHANNEL,
  payload: Schema.String,
  result: DesktopSshEnvironmentTargetSchema,
  handler: Effect.fn("desktop.ipc.sshEnvironment.resolveHost")(function* (alias) {
    const sshEnvironment = yield* DesktopSshEnvironment.DesktopSshEnvironment;
    return yield* sshEnvironment.resolveHost(alias);
  }),
});

const encodeIpcPinnedTlsError = (error: DesktopPinnedTlsForward.DesktopPinnedTlsError) =>
  new Error(formatDesktopPinnedTlsIpcError(error.reason, error.message));

export const ensureSshEnvironment = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.ENSURE_SSH_ENVIRONMENT_CHANNEL,
  payload: DesktopSshEnvironmentEnsureInputSchema,
  result: DesktopSshEnvironmentEnsureResultSchema,
  handler: Effect.fn("desktop.ipc.sshEnvironment.ensureEnvironment")(function* (
    { target, options },
    event,
  ) {
    const sshEnvironment = yield* DesktopSshEnvironment.DesktopSshEnvironment;
    const pinnedTls = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
    const renderer = event === undefined ? undefined : Electron.webContents.fromId(event.sender.id);
    const document =
      options?.claimTunnel === true && renderer !== undefined
        ? SshOnboardingClaims.watchDocument(renderer)
        : undefined;
    return yield* sshEnvironment.ensureEnvironment(target, options).pipe(
      Effect.flatMap((bootstrap) =>
        Effect.gen(function* () {
          if (
            options?.expectedEnvironmentId !== undefined &&
            bootstrap.environmentId !== options.expectedEnvironmentId
          ) {
            return yield* Effect.fail(
              encodeIpcPinnedTlsError(
                new DesktopPinnedTlsForward.DesktopPinnedTlsError({
                  reason: "environment_mismatch",
                  message: `SSH host reported environment ${bootstrap.environmentId ?? "unknown"}, expected ${options.expectedEnvironmentId}.`,
                }),
              ),
            );
          }
          if (bootstrap.pinnedTls === true) {
            return bootstrap;
          }
          if (bootstrap.tlsPins !== undefined && bootstrap.tlsPins.length > 0) {
            return yield* Effect.fail(
              encodeIpcPinnedTlsError(
                new DesktopPinnedTlsForward.DesktopPinnedTlsError({
                  reason: "certificate_rejected",
                  message:
                    "The remote SSH server reported TLS certificate pins, but no pinned TLS forward was established.",
                }),
              ),
            );
          }
          if (options?.expectedEnvironmentId !== undefined) {
            // Read-only fail-closed check: never downgrade an already-pinned environment to
            // unencrypted SSH loopback HTTP and never write SSH state into DesktopPinnedTlsStore.
            const existingPosture = yield* pinnedTls
              .getPosture(options.expectedEnvironmentId)
              .pipe(Effect.mapError(encodeIpcPinnedTlsError));
            if (existingPosture !== null) {
              return yield* Effect.fail(
                encodeIpcPinnedTlsError(
                  new DesktopPinnedTlsForward.DesktopPinnedTlsError({
                    reason: "certificate_rejected",
                    message:
                      "This environment is pinned to TLS and cannot connect over unencrypted SSH loopback HTTP.",
                  }),
                ),
              );
            }
          }
          if (
            bootstrap.pairingToken !== null &&
            classifyPairingCodePolicy(bootstrap.pairingToken) === "require-pin"
          ) {
            return yield* Effect.fail(
              encodeIpcPinnedTlsError(
                new DesktopPinnedTlsForward.DesktopPinnedTlsError({
                  reason: "certificate_rejected",
                  message:
                    "The remote SSH server issued a pinned-TLS pairing code, but did not provide a pinned TLS connection over SSH.",
                }),
              ),
            );
          }
          return bootstrap;
        }).pipe(
          Effect.onExit((exit) =>
            Exit.isFailure(exit) && bootstrap.tunnelClaim !== undefined
              ? sshEnvironment.finishTunnelClaim(bootstrap.tunnelClaim, false).pipe(Effect.ignore)
              : Effect.void,
          ),
          Effect.tap((pinnedBootstrap) => {
            const token = pinnedBootstrap.tunnelClaim;
            if (token === undefined) return Effect.void;
            const finish = (retain: boolean) => sshEnvironment.finishTunnelClaim(token, retain);
            return renderer === undefined || document === undefined
              ? finish(false)
              : SshOnboardingClaims.track(renderer, document, token, finish);
          }),
        ),
      ),
      Effect.catchIf(DesktopSshEnvironment.isDesktopSshPasswordPromptCancellation, (error) =>
        Effect.succeed({
          type: DesktopSshPasswordPromptCancelledType,
          message: error.message,
        }),
      ),
    );
  }),
});

export const releaseSshTunnelClaim = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.RELEASE_SSH_TUNNEL_CLAIM_CHANNEL,
  payload: Schema.String,
  result: Schema.Void,
  handler: Effect.fn("desktop.ipc.sshEnvironment.releaseTunnelClaim")(function* (claim, event) {
    const renderer = event === undefined ? undefined : Electron.webContents.fromId(event.sender.id);
    if (renderer !== undefined) yield* SshOnboardingClaims.finish(renderer, claim);
  }),
});

export const disconnectSshEnvironment = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.DISCONNECT_SSH_ENVIRONMENT_CHANNEL,
  payload: DesktopSshEnvironmentTargetSchema,
  result: Schema.Void,
  handler: Effect.fn("desktop.ipc.sshEnvironment.disconnectEnvironment")(function* (target) {
    const sshEnvironment = yield* DesktopSshEnvironment.DesktopSshEnvironment;
    yield* sshEnvironment.disconnectEnvironment(target);
  }),
});

export const fetchSshEnvironmentDescriptor = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.FETCH_SSH_ENVIRONMENT_DESCRIPTOR_CHANNEL,
  payload: DesktopSshHttpBaseUrlInputSchema,
  result: ExecutionEnvironmentDescriptor,
  handler: Effect.fn("desktop.ipc.sshEnvironment.fetchDescriptor")(function* ({ httpBaseUrl }) {
    return yield* withLoopbackSshApi("fetch-environment-descriptor", (resolvedHttpBaseUrl) =>
      fetchRemoteEnvironmentDescriptor({ httpBaseUrl: resolvedHttpBaseUrl }),
    )(httpBaseUrl);
  }),
});

export const bootstrapSshBearerSession = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.BOOTSTRAP_SSH_BEARER_SESSION_CHANNEL,
  payload: DesktopSshBearerBootstrapInputSchema,
  result: AuthAccessTokenResult,
  handler: Effect.fn("desktop.ipc.sshEnvironment.bootstrapBearerSession")(function* ({
    httpBaseUrl,
    credential,
  }) {
    return yield* withLoopbackSshApi("bootstrap-bearer-session", (resolvedHttpBaseUrl) =>
      bootstrapRemoteBearerSession({
        httpBaseUrl: resolvedHttpBaseUrl,
        credential,
        capabilities: clientCapabilities(true),
      }),
    )(httpBaseUrl);
  }),
});

export const fetchSshSessionState = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.FETCH_SSH_SESSION_STATE_CHANNEL,
  payload: DesktopSshBearerRequestInputSchema,
  result: AuthSessionState,
  handler: Effect.fn("desktop.ipc.sshEnvironment.fetchSessionState")(function* ({
    httpBaseUrl,
    bearerToken,
  }) {
    return yield* withLoopbackSshApi("fetch-session-state", (resolvedHttpBaseUrl) =>
      fetchRemoteSessionState({
        httpBaseUrl: resolvedHttpBaseUrl,
        bearerToken,
      }),
    )(httpBaseUrl);
  }),
});

export const resolveSshPasswordPrompt = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.RESOLVE_SSH_PASSWORD_PROMPT_CHANNEL,
  payload: DesktopSshPasswordPromptResolutionInputSchema,
  result: Schema.Void,
  handler: Effect.fn("desktop.ipc.sshEnvironment.resolvePasswordPrompt")(function* ({
    requestId,
    password,
  }) {
    const prompts = yield* DesktopSshPasswordPrompts.DesktopSshPasswordPrompts;
    yield* prompts.resolve({ requestId, password });
  }),
});
