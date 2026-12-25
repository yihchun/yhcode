import type { AuthEnvironmentScope, TlsIdentityAlgorithm } from "@t3tools/contracts/auth";
import { EnvironmentHttpApi } from "@t3tools/contracts/environmentHttp";
import { highestMutualTlsAlgorithm } from "@t3tools/shared/keyPin";
import {
  createPinnedTlsContext,
  detectNodeTlsCapabilities,
  type PinnedTlsContext,
} from "@t3tools/shared/pinnedTlsClient";
import * as Base64 from "effect/encoding/Base64";
import * as Cause from "effect/Cause";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientError from "effect/http/HttpClientError";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as HttpApiClient from "effect/http-api/HttpApiClient";

import * as ServerSecretStore from "../auth/ServerSecretStore.ts";
import * as ServerTlsIdentity from "../auth/ServerTlsIdentity.ts";
import * as ServerConfig from "../config.ts";
import * as ProcessRunner from "../processRunner.ts";
import * as ServerOwnership from "../serverOwnership.ts";
import {
  clearPersistedServerRuntimeState,
  readLiveServerRuntimeState,
} from "../serverRuntimeState.ts";

export class RunningServerUnreachableError extends Schema.TaggedError<RunningServerUnreachableError>()(
  "RunningServerUnreachableError",
  { origin: Schema.String, cause: Schema.Defect() },
) {
  override get message(): string {
    return `The YHcode server at ${this.origin} is running but refused the connection, so nothing was changed. Retry, or restart the server and retry.`;
  }
}

export class RunningServerNoReplyError extends Schema.TaggedError<RunningServerNoReplyError>()(
  "RunningServerNoReplyError",
  { origin: Schema.String, cause: Schema.Defect() },
) {
  override get message(): string {
    return `The YHcode server at ${this.origin} did not reply, so the change may or may not have been made. Check the current state before you retry.`;
  }
}

export class RunningServerTlsPinError extends Schema.TaggedError<RunningServerTlsPinError>()(
  "RunningServerTlsPinError",
  { origin: Schema.String, detail: Schema.String, cause: Schema.optionalKey(Schema.Defect()) },
) {
  override get message(): string {
    return `Could not pin TLS for the local YHcode server at ${this.origin}: ${this.detail}`;
  }
}

export type ServerClient = HttpApiClient.ForApi<typeof EnvironmentHttpApi>;

// The scope revokes the session; the TTL bounds it if that never runs.
const SESSION_TTL = Duration.minutes(2);
const REQUEST_TIMEOUT = Duration.seconds(30);

export const resolveLocalPinnedContext = Effect.fn("RunningServer.resolveLocalPinnedContext")(
  function* (
    origin: string,
    options?: {
      readonly tlsAlgorithms?: ReadonlyArray<TlsIdentityAlgorithm>;
    },
  ) {
    if (URL.parse(origin)?.protocol !== "http:") {
      return Option.none<PinnedTlsContext>();
    }
    const advertised = options?.tlsAlgorithms;
    const secretStore = yield* Effect.serviceOption(ServerSecretStore.ServerSecretStore);
    if (Option.isNone(secretStore)) {
      return yield* new RunningServerTlsPinError({
        origin,
        detail: "ServerSecretStore is unavailable for pinned local TLS.",
      });
    }
    const readIdentity = (alg: TlsIdentityAlgorithm) =>
      ServerTlsIdentity.readStoredTlsIdentity(alg).pipe(
        Effect.provideService(ServerSecretStore.ServerSecretStore, secretStore.value),
        Effect.mapError(
          (cause) =>
            new RunningServerTlsPinError({
              origin,
              detail: `Failed to read the stored ${alg} TLS identity.`,
              cause,
            }),
        ),
      );
    const supported = detectNodeTlsCapabilities().supportedAlgorithms;
    let identity: ServerTlsIdentity.LoadedTlsIdentity | undefined;
    if (advertised !== undefined) {
      const preferred = highestMutualTlsAlgorithm(supported, advertised);
      if (preferred === undefined) {
        return yield* new RunningServerTlsPinError({
          origin,
          detail:
            advertised.length > 0
              ? `Server advertises TLS algorithms [${advertised.join(", ")}], none of which are supported by this runtime.`
              : "Server advertises TLS algorithms that are not supported by this runtime.",
        });
      }
      const stored = yield* readIdentity(preferred);
      if (Option.isNone(stored)) {
        return yield* new RunningServerTlsPinError({
          origin,
          detail: `Stored ${preferred} TLS identity is missing while the running server advertises TLS.`,
        });
      }
      identity = stored.value;
    } else {
      for (const alg of supported) {
        const stored = yield* readIdentity(alg);
        if (Option.isSome(stored)) {
          identity = stored.value;
          break;
        }
      }
      if (identity === undefined) {
        return yield* new RunningServerTlsPinError({
          origin,
          detail: "No stored TLS identity is available; cleartext local HTTP is not allowed.",
        });
      }
    }
    const resolvedIdentity = identity;
    const pinnedContext = yield* Effect.acquireRelease(
      Effect.try({
        try: () =>
          createPinnedTlsContext({
            certDerBase64: Base64.encode(resolvedIdentity.certDer),
            alg: resolvedIdentity.alg,
            pin: resolvedIdentity.pin,
          }),
        catch: (cause) =>
          new RunningServerTlsPinError({
            origin,
            detail: `Stored ${resolvedIdentity.alg} TLS identity is invalid.`,
            cause,
          }),
      }),
      (ctx) => Effect.sync(() => ctx.destroy()),
    );
    return Option.some(pinnedContext);
  },
);

/** A pinned `fetch` implementation for local CLI connections to the running server at `origin`. */
export const resolveLocalPinnedFetch = Effect.fn("RunningServer.resolveLocalPinnedFetch")(
  function* (
    origin: string,
    options?: {
      readonly tlsAlgorithms?: ReadonlyArray<TlsIdentityAlgorithm>;
    },
  ) {
    const context = yield* resolveLocalPinnedContext(origin, options);
    return Option.map(context, (ctx) => ctx.fetch);
  },
);

/** A client of the server at `origin`, signed in as a short-lived session for the scope. */
export const serverClient = Effect.fn("RunningServer.serverClient")(function* (
  origin: string,
  scopes: ReadonlyArray<AuthEnvironmentScope>,
  options?: {
    readonly tlsAlgorithms?: ReadonlyArray<TlsIdentityAlgorithm>;
  },
) {
  // Loads the database code, which the help of thread commands never needs.
  const { EnvironmentAuth } = yield* Effect.promise(() => import("../auth/EnvironmentAuth.ts"));
  const environmentAuth = yield* EnvironmentAuth;
  const pinnedContext = yield* resolveLocalPinnedContext(origin, options);
  const session = yield* Effect.acquireRelease(
    environmentAuth.issueSession({ scopes, subject: "cli", label: "yhcode cli", ttl: SESSION_TTL }),
    ({ sessionId }) => environmentAuth.revokeSession(sessionId).pipe(Effect.ignore({ log: true })),
  );
  const makeClient = HttpApiClient.make(EnvironmentHttpApi, {
    baseUrl: origin,
    transformClient: HttpClient.mapRequest(HttpClientRequest.bearerToken(session.token)),
  });
  return Option.isSome(pinnedContext)
    ? yield* makeClient.pipe(
        Effect.provideService(HttpClient.HttpClient, pinnedContext.value.httpClient),
      )
    : yield* makeClient;
});

// The request never reached a server, so it changed nothing there.
const NOT_CONNECTED_CODES = new Set([
  "ECONNREFUSED",
  "ENOTFOUND",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "EADDRNOTAVAIL",
  "UND_ERR_CONNECT_TIMEOUT",
]);
const systemErrorCode = (error: unknown) =>
  [error, Predicate.hasProperty(error, "cause") ? error.cause : undefined]
    .map((candidate) => (Predicate.hasProperty(candidate, "code") ? candidate.code : undefined))
    .find(Predicate.isString);
const neverConnected = (cause: unknown) => {
  if (!HttpClientError.isHttpClientError(cause) || cause.reason._tag !== "TransportError") {
    return false;
  }
  const code = systemErrorCode(cause.reason.cause);
  return code !== undefined && NOT_CONNECTED_CODES.has(code);
};
const isUnanswered = (cause: unknown) =>
  Cause.isTimeoutError(cause) ||
  (HttpClientError.isHttpClientError(cause) && cause.response === undefined);

/**
 * Makes a change through the running server, so the server applies it and its clients see it.
 * With no server, makes it locally while holding the ownership lock, so none starts midway.
 */
export const changeState = Effect.fn("RunningServer.changeState")(function* <A, E, R, E2, R2>({
  scopes,
  viaServer,
  locally,
}: {
  readonly scopes: ReadonlyArray<AuthEnvironmentScope>;
  readonly viaServer: (client: ServerClient) => Effect.Effect<A, E, R>;
  readonly locally: Effect.Effect<A, E2, R2>;
}) {
  const { serverRuntimeStatePath } = yield* ServerConfig.ServerConfig;
  const changeLocally = <E3>(
    ifServerRuns: (error: ServerOwnership.ServerAlreadyRunningError) => Effect.Effect<never, E3>,
  ) =>
    ServerOwnership.acquireServerOwnership(serverRuntimeStatePath).pipe(
      Effect.provide(ProcessRunner.layer),
      Effect.catchTags({ ServerAlreadyRunningError: ifServerRuns }),
      Effect.andThen(locally),
      // The lock proves the recorded server is gone; drop its record once the change lands.
      Effect.tap(() => clearPersistedServerRuntimeState(serverRuntimeStatePath)),
      Effect.scoped,
    );

  const running = yield* readLiveServerRuntimeState(serverRuntimeStatePath);
  if (Option.isNone(running)) return yield* changeLocally(Effect.fail);
  const { origin, tlsAlgorithms } = running.value;
  return yield* serverClient(
    origin,
    scopes,
    tlsAlgorithms !== undefined ? { tlsAlgorithms } : undefined,
  ).pipe(
    Effect.flatMap(viaServer),
    Effect.timeout(REQUEST_TIMEOUT),
    Effect.scoped,
    // A refused connection reached no server, so the lock decides whether one still runs.
    Effect.catchIf(neverConnected, (cause) =>
      changeLocally(() => Effect.fail(new RunningServerUnreachableError({ origin, cause }))),
    ),
    // Once connected, the server may have made the change; writing it again could repeat it.
    Effect.catchIf(isUnanswered, (cause) =>
      Effect.fail(new RunningServerNoReplyError({ origin, cause })),
    ),
  );
});
