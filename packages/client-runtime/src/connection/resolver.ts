import { msg } from "gt-i18n";
import { translatableDetail } from "../errors/translatable.ts";
import type { ExecutionEnvironmentDescriptor } from "@t3tools/contracts/environment";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { withRelayClientTracing } from "@t3tools/shared/relayTracing";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as HttpClient from "effect/http/HttpClient";

import {
  appendClientAnalyticsParams,
  currentClientAnalyticsParams,
  rpcSocketUrl,
} from "../authorization/remote.ts";
import * as RemoteEnvironmentAuthorization from "../authorization/service.ts";
import * as ClientCapabilities from "../platform/capabilities.ts";
import * as Persistence from "../platform/persistence.ts";
import {
  BearerConnectionCredential,
  BearerConnectionProfile,
  type ConnectionCatalogEntry,
  PinnedTlsConnectionProfile,
  SshConnectionProfile,
} from "./catalog.ts";
import * as ConnectionCredentialStore from "./credentialStore.ts";
import {
  credentialMissingError,
  environmentMismatchError,
  mapRemoteEnvironmentError,
  profileMissingError,
} from "./errors.ts";
import {
  PullRequestRoutingPermissions,
  pullRequestRoutingConnectionKey,
} from "./pullRequestRoutingPermissions.ts";
import {
  type BearerConnectionTarget,
  ConnectionBlockedError,
  type ConnectionAttemptError,
  type ConnectionTarget,
  PinnedTlsConnectionTarget,
  type PreparedConnection,
  type PrimaryConnectionTarget,
  type RelayConnectionTarget,
  type SshConnectionTarget,
} from "./model.ts";
import * as ConnectionProfileStore from "./profileStore.ts";
import {
  appendOrchestrationProtocol,
  clientCapabilities,
  orchestrationProtocolCompatibilityError,
} from "./compatibility.ts";
import { credentialConnectionId } from "./routes.ts";
import { actorFields } from "./actor.ts";
import { fetchRemoteEnvironmentDescriptor } from "../environment/descriptor.ts";

export class ConnectionResolver extends Context.Service<
  ConnectionResolver,
  {
    readonly prepare: (
      entry: ConnectionCatalogEntry,
    ) => Effect.Effect<PreparedSocket, ConnectionAttemptError>;
    /**
     * Authorizes a socket without the orchestration protocol gate, for hosts
     * too old to connect normally. Only update RPCs may run over it.
     */
    readonly prepareForUpdate: (entry: ConnectionCatalogEntry) => Effect.Effect<
      {
        readonly prepared: PreparedConnection;
        readonly descriptor: ExecutionEnvironmentDescriptor;
      },
      ConnectionAttemptError
    >;
  }
>()("@t3tools/client-runtime/connection/resolver/ConnectionResolver") {}

type HeadersOrTicketOr<A> = A | RemoteEnvironmentAuthorization.HeadersOrTicket<A>;
export type PreparedSocket = HeadersOrTicketOr<PreparedConnection>;

/** What a broker authorized. `target` is set when it upgraded the saved route, as to pinned TLS. */
type AuthorizedRoute = Omit<PreparedConnection, "target"> & {
  readonly target?: ConnectionTarget;
};

const withRouteTarget = (
  socket: RemoteEnvironmentAuthorization.AuthorizedSocket,
  target: ConnectionTarget,
): HeadersOrTicketOr<AuthorizedRoute> =>
  "withTicket" in socket
    ? {
        withHeaders: Effect.map(socket.withHeaders, (authorized) => ({ ...authorized, target })),
        withTicket: Effect.map(socket.withTicket, (authorized) => ({ ...authorized, target })),
      }
    : { ...socket, target };

/** Prepares a socket the host is known to accept: its ticket request asks about the credential. */
export const withTicket = (socket: PreparedSocket) =>
  "withTicket" in socket ? socket.withTicket : Effect.succeed(socket);

const isBearerProfile = Schema.is(BearerConnectionProfile);
const isSshProfile = Schema.is(SshConnectionProfile);
const isPinnedTlsProfile = Schema.is(PinnedTlsConnectionProfile);
const isBearerCredential = Schema.is(BearerConnectionCredential);

const isDirectHttpUrl = (httpBaseUrl: string): boolean => {
  try {
    return new URL(httpBaseUrl).protocol === "http:";
  } catch {
    return false;
  }
};

type AssertNotRemoving = (
  environmentId: EnvironmentId,
) => Effect.Effect<void, ConnectionBlockedError>;

const makePrimaryBroker = Effect.fn("clientRuntime.connection.broker.makePrimary")(function* (
  assertNotRemoving: AssertNotRemoving,
) {
  const auth = yield* ClientCapabilities.PrimaryEnvironmentAuth;
  const presentation = yield* ClientCapabilities.ClientPresentation;
  const remote = yield* RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization;

  return Effect.fn("clientRuntime.connection.broker.primary")(function* (
    target: PrimaryConnectionTarget,
  ) {
    const bearerToken = yield* auth.bearerToken;
    yield* assertNotRemoving(target.environmentId);
    if (Option.isNone(bearerToken)) {
      const url = rpcSocketUrl(target.wsBaseUrl);
      yield* appendClientAnalyticsParams(url, presentation.metadata, "direct");
      return {
        environmentId: target.environmentId,
        label: target.label,
        httpBaseUrl: target.httpBaseUrl,
        socketUrl: url.toString(),
        httpAuthorization: null,
        target,
      } satisfies PreparedConnection;
    }

    const authorized = yield* remote.authorizeBearer({
      expectedEnvironmentId: target.environmentId,
      httpBaseUrl: target.httpBaseUrl,
      wsBaseUrl: target.wsBaseUrl,
      bearerToken: bearerToken.value,
      connectionMethod: "direct",
    });
    return {
      ...authorized,
      target,
    } satisfies PreparedConnection;
  });
});

const makeBearerBroker = Effect.fn("clientRuntime.connection.broker.makeBearer")(function* (
  pinnedTlsBroker: (
    entry: ConnectionCatalogEntry & { readonly target: PinnedTlsConnectionTarget },
  ) => Effect.Effect<HeadersOrTicketOr<AuthorizedRoute>, ConnectionAttemptError>,
  assertNotRemoving: AssertNotRemoving,
) {
  const credentials = yield* ConnectionCredentialStore.ConnectionCredentialStore;
  const remote = yield* RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization;
  const pinnedTls = yield* ClientCapabilities.PinnedTlsEnvironmentGateway;

  return Effect.fn("clientRuntime.connection.broker.bearer")(function* (
    entry: ConnectionCatalogEntry & { readonly target: BearerConnectionTarget },
  ) {
    const target = entry.target;
    const profile = yield* Effect.fromOption(entry.profile, () =>
      profileMissingError(target.connectionId),
    );
    // Recover seamlessly if a prior crash occurred between upgrading the profile and updating routes.
    if (isPinnedTlsProfile(profile)) {
      return yield* pinnedTlsBroker({
        ...entry,
        target: new PinnedTlsConnectionTarget({
          environmentId: target.environmentId,
          label: target.label,
          connectionId: target.connectionId,
          ...actorFields(target),
        }),
      });
    }
    if (!isBearerProfile(profile)) {
      return yield* new ConnectionBlockedError({
        reason: "configuration",
        ...translatableDetail(
          msg`Connection profile ${{ connectionId: target.connectionId }} is not a bearer connection.`,
        ),
      });
    }
    if (profile.environmentId !== target.environmentId) {
      return yield* environmentMismatchError({
        expected: target.environmentId,
        actual: profile.environmentId,
      });
    }
    // Desktop-managed local/WSL backends (`local:*`) already terminate on an ephemeral pinned TLS
    // forward owned by DesktopBackendPool; never double-wrap or persist them in DesktopPinnedTlsStore.
    const isDesktopManagedLocalBackend = target.connectionId.startsWith("local:");
    if (profile.authorization === "t3-connect") {
      let directHttpBaseUrl = profile.httpBaseUrl;
      let directWsBaseUrl = profile.wsBaseUrl;
      if (isDirectHttpUrl(profile.httpBaseUrl) && !isDesktopManagedLocalBackend) {
        if (!pinnedTls.isAvailable) {
          return yield* new ConnectionBlockedError({
            reason: "configuration",
            ...translatableDetail(
              msg(
                "Encrypted transport (HTTPS or desktop pinned TLS) is required for direct connections. Re-pair over HTTPS or use the desktop app.",
              ),
            ),
          });
        }
        const existingPosture = yield* pinnedTls.getPosture(target.environmentId);
        if (existingPosture === null) {
          return yield* new ConnectionBlockedError({
            reason: "configuration",
            ...translatableDetail(
              msg(
                "Encrypted transport (HTTPS or desktop pinned TLS) is required for direct connections. Re-pair over HTTPS or use the desktop app.",
              ),
            ),
          });
        }
        yield* assertNotRemoving(target.environmentId);
        const forward = yield* pinnedTls.ensureForward({
          environmentId: target.environmentId,
          remoteHttpBaseUrl: profile.httpBaseUrl,
        });
        directHttpBaseUrl = forward.localHttpBaseUrl;
        directWsBaseUrl = forward.localWsBaseUrl;
      }
      yield* assertNotRemoving(target.environmentId);
      const authorized = yield* remote.authorizeDpop({
        expectedEnvironmentId: target.environmentId,
        directEndpoint: { httpBaseUrl: directHttpBaseUrl, wsBaseUrl: directWsBaseUrl },
      });
      return authorized;
    }
    const credential = yield* credentials.get(credentialConnectionId(target.connectionId)).pipe(
      Effect.flatMap(
        Option.match({
          onNone: () => Effect.fail(credentialMissingError(target.connectionId)),
          onSome: Effect.succeed,
        }),
      ),
    );
    // Upgrade legacy unpinned direct HTTP pairings opportunistically on Desktop via token claims
    // (supporting both Bearer and DPoP tokens). Always fail closed on any error; never fall back
    // to unencrypted direct HTTP.
    let httpBaseUrl = profile.httpBaseUrl;
    let wsBaseUrl = profile.wsBaseUrl;
    let effectiveTarget: BearerConnectionTarget | PinnedTlsConnectionTarget = target;
    if (!isDesktopManagedLocalBackend && isDirectHttpUrl(profile.httpBaseUrl)) {
      if (!pinnedTls.isAvailable) {
        return yield* new ConnectionBlockedError({
          reason: "configuration",
          ...translatableDetail(
            msg(
              "Encrypted transport (HTTPS or desktop pinned TLS) is required for direct connections. Re-pair over HTTPS or use the desktop app.",
            ),
          ),
        });
      }
      const existingPosture = yield* pinnedTls.getPosture(target.environmentId);
      yield* assertNotRemoving(target.environmentId);
      const sessionToken =
        credential._tag === "DpopConnectionCredential" ? credential.accessToken : credential.token;
      const forward =
        existingPosture !== null
          ? yield* pinnedTls.ensureForward({
              environmentId: target.environmentId,
              remoteHttpBaseUrl: profile.httpBaseUrl,
            })
          : yield* pinnedTls.ensureForward({
              environmentId: target.environmentId,
              remoteHttpBaseUrl: profile.httpBaseUrl,
              bearerToken: sessionToken,
            });
      httpBaseUrl = forward.localHttpBaseUrl;
      wsBaseUrl = forward.localWsBaseUrl;
      effectiveTarget = new PinnedTlsConnectionTarget({
        environmentId: target.environmentId,
        label: target.label,
        connectionId: target.connectionId,
        ...actorFields(target),
      });
    }
    yield* assertNotRemoving(target.environmentId);
    const authorized =
      credential._tag === "DpopConnectionCredential"
        ? yield* remote.authorizeDirectDpop({
            expectedEnvironmentId: target.environmentId,
            connectionId: credentialConnectionId(target.connectionId),
            httpBaseUrl,
            wsBaseUrl,
          })
        : yield* remote.authorizeBearer({
            expectedEnvironmentId: target.environmentId,
            httpBaseUrl,
            wsBaseUrl,
            bearerToken: credential.token,
            connectionMethod: "direct",
          });
    return withRouteTarget(authorized, effectiveTarget);
  });
});

const makePinnedTlsBroker = Effect.fn("clientRuntime.connection.broker.makePinnedTls")(function* (
  assertNotRemoving: AssertNotRemoving,
) {
  const credentials = yield* ConnectionCredentialStore.ConnectionCredentialStore;
  const remote = yield* RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization;
  const pinnedTls = yield* ClientCapabilities.PinnedTlsEnvironmentGateway;

  return Effect.fn("clientRuntime.connection.broker.pinnedTls")(function* (
    entry: ConnectionCatalogEntry & { readonly target: PinnedTlsConnectionTarget },
  ) {
    const target = entry.target;
    const profile = yield* Effect.fromOption(entry.profile, () =>
      profileMissingError(target.connectionId),
    );
    if (!isPinnedTlsProfile(profile)) {
      return yield* new ConnectionBlockedError({
        reason: "configuration",
        ...translatableDetail(
          msg`Connection profile ${{ connectionId: target.connectionId }} is not a pinned TLS connection.`,
        ),
      });
    }
    if (profile.environmentId !== target.environmentId) {
      return yield* environmentMismatchError({
        expected: target.environmentId,
        actual: profile.environmentId,
      });
    }
    if (!pinnedTls.isAvailable) {
      return yield* new ConnectionBlockedError({
        reason: "unsupported",
        ...translatableDetail(
          msg("This pinned direct connection requires the desktop app's TLS forward."),
        ),
      });
    }
    const forward = yield* pinnedTls.ensureForward({
      environmentId: target.environmentId,
      remoteHttpBaseUrl: profile.httpBaseUrl,
    });
    yield* assertNotRemoving(target.environmentId);
    if (profile.authorization === "t3-connect") {
      const authorized = yield* remote.authorizeDpop({
        expectedEnvironmentId: target.environmentId,
        directEndpoint: {
          httpBaseUrl: forward.localHttpBaseUrl,
          wsBaseUrl: forward.localWsBaseUrl,
        },
      });
      return withRouteTarget(authorized, target);
    }
    const credential = yield* credentials.get(credentialConnectionId(target.connectionId)).pipe(
      Effect.flatMap(
        Option.match({
          onNone: () => Effect.fail(credentialMissingError(target.connectionId)),
          onSome: Effect.succeed,
        }),
      ),
    );
    yield* assertNotRemoving(target.environmentId);
    const authorized =
      credential._tag === "DpopConnectionCredential"
        ? yield* remote.authorizeDirectDpop({
            expectedEnvironmentId: target.environmentId,
            connectionId: credentialConnectionId(target.connectionId),
            httpBaseUrl: forward.localHttpBaseUrl,
            wsBaseUrl: forward.localWsBaseUrl,
          })
        : yield* remote.authorizeBearer({
            expectedEnvironmentId: target.environmentId,
            httpBaseUrl: forward.localHttpBaseUrl,
            wsBaseUrl: forward.localWsBaseUrl,
            bearerToken: credential.token,
            connectionMethod: "direct",
          });
    return withRouteTarget(authorized, target);
  });
});

const makeRelayBroker = Effect.fn("clientRuntime.connection.broker.makeRelay")(function* (
  assertNotRemoving: AssertNotRemoving,
) {
  const remote = yield* RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization;

  return Effect.fnUntraced(
    function* (target: RelayConnectionTarget) {
      yield* assertNotRemoving(target.environmentId);
      return yield* remote.authorizeDpop({ expectedEnvironmentId: target.environmentId });
    },
    Effect.withSpan("clientRuntime.connection.broker.relay"),
    withRelayClientTracing,
  );
});

const makeSshBroker = Effect.fn("clientRuntime.connection.broker.makeSsh")(function* (
  assertNotRemoving: AssertNotRemoving,
) {
  const profiles = yield* ConnectionProfileStore.ConnectionProfileStore;
  const credentials = yield* ConnectionCredentialStore.ConnectionCredentialStore;
  const ssh = yield* ClientCapabilities.SshEnvironmentGateway;
  const pinnedTls = yield* ClientCapabilities.PinnedTlsEnvironmentGateway;
  const remote = yield* RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization;

  return Effect.fn("clientRuntime.connection.broker.ssh")(function* (
    entry: ConnectionCatalogEntry & { readonly target: SshConnectionTarget },
  ) {
    const target = entry.target;
    const profile = yield* Effect.fromOption(entry.profile, () =>
      profileMissingError(target.connectionId),
    );
    if (!isSshProfile(profile)) {
      return yield* new ConnectionBlockedError({
        reason: "configuration",
        ...translatableDetail(
          msg`Connection profile ${{ connectionId: target.connectionId }} is not an SSH connection.`,
        ),
      });
    }
    if (profile.environmentId !== target.environmentId) {
      return yield* environmentMismatchError({
        expected: target.environmentId,
        actual: profile.environmentId,
      });
    }
    // Each pairing adds a session on the host, so connects reuse the saved token.
    const saved = Option.getOrUndefined(yield* credentials.get(target.connectionId));
    const savedToken = saved !== undefined && isBearerCredential(saved) ? saved.token : undefined;
    yield* assertNotRemoving(target.environmentId);
    const prepared = yield* ssh.prepare({
      connectionId: target.connectionId,
      expectedEnvironmentId: target.environmentId,
      target: profile.target,
      ...(savedToken === undefined ? {} : { bearerToken: savedToken }),
    });
    yield* assertNotRemoving(target.environmentId);
    if (prepared.bearerToken !== savedToken) {
      yield* credentials.put(
        target.connectionId,
        new BearerConnectionCredential({ token: prepared.bearerToken }),
      );
    }
    const preparedProfile = new SshConnectionProfile({
      connectionId: profile.connectionId,
      environmentId: profile.environmentId,
      label: profile.label,
      target: prepared.bootstrap.target,
    });
    if (
      pullRequestRoutingConnectionKey(entry) !==
      pullRequestRoutingConnectionKey({ ...entry, profile: Option.some(preparedProfile) })
    ) {
      const permissions = yield* PullRequestRoutingPermissions;
      yield* permissions.forget(target.environmentId);
    }
    yield* profiles.put(preparedProfile);
    yield* assertNotRemoving(target.environmentId);
    const httpBaseUrl = prepared.bootstrap.httpBaseUrl;
    const wsBaseUrl = prepared.bootstrap.wsBaseUrl;
    // SSH tunnels own their own ephemeral pinned TLS forwarder (never writing to
    // DesktopPinnedTlsStore). If an SSH bootstrap arrived without pinnedTls yet this
    // environment already has a stored pin, fail closed rather than downgrading to plaintext.
    if (prepared.bootstrap.pinnedTls !== true && pinnedTls.isAvailable) {
      const existingPosture = yield* pinnedTls.getPosture(target.environmentId);
      yield* assertNotRemoving(target.environmentId);
      if (existingPosture !== null) {
        return yield* new ConnectionBlockedError({
          reason: "authentication",
          ...translatableDetail(
            msg(
              "This environment is pinned to TLS and cannot connect over an unencrypted SSH tunnel.",
            ),
          ),
        });
      }
    }
    const authorized = yield* remote.authorizeBearer({
      expectedEnvironmentId: target.environmentId,
      httpBaseUrl,
      wsBaseUrl,
      bearerToken: prepared.bearerToken,
      connectionMethod: "ssh",
    });
    return {
      ...authorized,
      target,
    } satisfies PreparedConnection;
  });
});

/** @public */
export const make = Effect.gen(function* () {
  const capabilities = clientCapabilities(
    (yield* ClientCapabilities.ClientPresentation).collaboratorAccess,
  );
  const targetStore = Option.getOrUndefined(
    yield* Effect.serviceOption(Persistence.ConnectionTargetStore),
  );
  const assertNotRemoving: AssertNotRemoving = Effect.fn(
    "clientRuntime.connection.broker.assertNotRemoving",
  )(function* (environmentId: EnvironmentId) {
    if (targetStore === undefined) return;
    const removing = yield* targetStore.listRemoving.pipe(
      Effect.mapError(
        (cause) =>
          new ConnectionBlockedError({
            reason: "configuration",
            detail: cause.message,
          }),
      ),
    );
    if (removing.includes(environmentId)) {
      return yield* new ConnectionBlockedError({
        reason: "configuration",
        ...translatableDetail(
          msg(
            "This environment is being removed and cannot be connected. Finish removing it or pair it again.",
          ),
        ),
      });
    }
  });
  const primary = yield* makePrimaryBroker(assertNotRemoving);
  const pinnedTls = yield* makePinnedTlsBroker(assertNotRemoving);
  const bearer = yield* makeBearerBroker(pinnedTls, assertNotRemoving);
  const relay = yield* makeRelayBroker(assertNotRemoving);
  const ssh = yield* makeSshBroker(assertNotRemoving);
  const httpClient = yield* HttpClient.HttpClient;

  const authorize = Effect.fn("clientRuntime.connection.broker.authorize")(function* (
    entry: ConnectionCatalogEntry,
  ): Effect.fn.Return<HeadersOrTicketOr<AuthorizedRoute>, ConnectionAttemptError> {
    const target: ConnectionTarget = entry.target;
    yield* Effect.annotateCurrentSpan({
      "connection.environment.id": target.environmentId,
      "connection.target.kind": target._tag,
    });
    yield* assertNotRemoving(target.environmentId);
    return yield* (() => {
      switch (target._tag) {
        case "PrimaryConnectionTarget":
          return primary(target);
        case "BearerConnectionTarget":
          return bearer({ ...entry, target });
        case "PinnedTlsConnectionTarget":
          return pinnedTls({ ...entry, target });
        case "RelayConnectionTarget":
          return relay(target);
        case "SshConnectionTarget":
          return ssh({ ...entry, target });
      }
    })();
  });

  const complete = Effect.fnUntraced(function* (
    target: ConnectionTarget,
    authorized: AuthorizedRoute,
  ) {
    const { descriptor: authorizedDescriptor, ...prepared } = authorized;
    const descriptor =
      authorizedDescriptor ??
      (yield* fetchRemoteEnvironmentDescriptor({
        httpBaseUrl: prepared.httpBaseUrl,
      }).pipe(
        Effect.mapError(mapRemoteEnvironmentError),
        Effect.provideService(HttpClient.HttpClient, httpClient),
      ));
    if (descriptor.environmentId !== target.environmentId) {
      return yield* environmentMismatchError({
        expected: target.environmentId,
        actual: descriptor.environmentId,
      });
    }
    yield* assertNotRemoving(target.environmentId);
    // The descriptor fetch takes time, and the user can turn telemetry off during it.
    const socketUrl = yield* currentClientAnalyticsParams(prepared.socketUrl);
    return { prepared: { target, ...prepared, socketUrl }, descriptor };
  });

  const completeForOrchestration = Effect.fnUntraced(function* (
    target: ConnectionTarget,
    authorized: AuthorizedRoute,
  ) {
    const { prepared, descriptor } = yield* complete(target, authorized);
    const compatibilityError = orchestrationProtocolCompatibilityError(descriptor);
    if (compatibilityError !== null) {
      return yield* compatibilityError;
    }
    return {
      ...prepared,
      descriptor,
      socketUrl: appendOrchestrationProtocol(prepared.socketUrl, capabilities),
    };
  });

  const prepare = Effect.fn("clientRuntime.connection.broker.prepare")(function* (
    entry: ConnectionCatalogEntry,
  ) {
    const authorized = yield* authorize(entry);
    const finish = (socket: AuthorizedRoute) => completeForOrchestration(entry.target, socket);
    return "withTicket" in authorized
      ? {
          withHeaders: Effect.flatMap(authorized.withHeaders, finish),
          withTicket: Effect.flatMap(authorized.withTicket, finish),
        }
      : yield* finish(authorized);
  });

  return ConnectionResolver.of({
    prepare,
    // The updater opens one socket and has no second attempt for a refused upgrade.
    prepareForUpdate: Effect.fnUntraced(function* (entry) {
      const authorized = yield* authorize(entry);
      return yield* complete(
        entry.target,
        "withTicket" in authorized ? yield* authorized.withTicket : authorized,
      );
    }),
  });
});

export const layer = Layer.effect(ConnectionResolver, make);
