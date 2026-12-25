import { msg } from "gt-i18n";
import { detailFromError, translatableDetail } from "../errors/translatable.ts";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ExecutionEnvironmentDescriptor } from "@t3tools/contracts/environment";
import type { DesktopSshEnvironmentTarget } from "@t3tools/contracts/ipc";
import type { CollaboratorId } from "@t3tools/contracts/collaborator";
import { classifyPairingCodePolicy } from "@t3tools/contracts/auth";
import { resolveRemotePairingTarget } from "@t3tools/shared/remote";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as SubscriptionRef from "effect/SubscriptionRef";
import * as HttpClient from "effect/http/HttpClient";

import {
  bootstrapRemoteBearerSession,
  exchangeRemoteDpopAccessToken,
} from "../authorization/remote.ts";
import {
  deriveWsBaseUrl,
  environmentEndpointUrl,
  normalizeHttpBaseUrl,
} from "../environment/endpoint.ts";
import { fetchRemoteEnvironmentDescriptor } from "../environment/descriptor.ts";
import * as ClientCapabilities from "../platform/capabilities.ts";
import * as ManagedRelay from "../relay/managedRelay.ts";
import {
  BearerConnectionCredential,
  BearerConnectionProfile,
  BearerConnectionRegistration,
  type ConnectionCatalogEntry,
  type ConnectionCredential,
  DpopConnectionCredential,
  PinnedTlsConnectionProfile,
  PinnedTlsConnectionRegistration,
  SshConnectionProfile,
  SshConnectionRegistration,
} from "./catalog.ts";
import * as ConnectionCredentialStore from "./credentialStore.ts";
import { mapRemoteDpopEnvironmentError, mapRemoteEnvironmentError } from "./errors.ts";
import {
  BearerConnectionTarget,
  ConnectionBlockedError,
  PinnedTlsConnectionTarget,
  ConnectionTransientError,
  SshConnectionTarget,
  type ConnectionAttemptError,
} from "./model.ts";
import * as Persistence from "../platform/persistence.ts";
import * as EnvironmentRegistry from "./registry.ts";
import { actorFields } from "./actor.ts";
import * as EnvironmentSupervisor from "./supervisor.ts";
import { executeConnectedEnvironmentHttpRequest } from "../state/environmentHttpAuth.ts";
import { clientCapabilities, orchestrationProtocolCompatibilityError } from "./compatibility.ts";
import {
  connectionRouteId,
  connectionRoutes,
  isRelayLearnedRoute,
  routeEntry,
  savedEditableBearerRoute,
  signsInThroughConnect,
  sshTargetKey,
} from "./routes.ts";

export interface PairingConnectionInput {
  readonly pairingUrl?: string;
  readonly host?: string;
  readonly pairingCode?: string;
  readonly expectedEnvironmentId?: EnvironmentId;
}

export interface SshConnectionInput {
  readonly target: DesktopSshEnvironmentTarget;
  readonly label?: string;
  readonly expectedEnvironmentId?: EnvironmentId;
}

export interface DirectPairingInput {
  readonly environmentId: EnvironmentId;
  /** A route T3 Connect found (`isRelayLearnedRoute`). */
  readonly routeId: string;
}

export interface BearerConnectionUpdateInput {
  readonly environmentId: EnvironmentId;
  readonly httpBaseUrl: string;
}

export class ConnectionOnboarding extends Context.Service<
  ConnectionOnboarding,
  {
    readonly registerPairing: (
      input: PairingConnectionInput,
    ) => Effect.Effect<
      EnvironmentId,
      ConnectionAttemptError | Persistence.ConnectionPersistenceError
    >;
    readonly registerSsh: (
      input: SshConnectionInput,
    ) => Effect.Effect<
      EnvironmentId,
      ConnectionAttemptError | Persistence.ConnectionPersistenceError
    >;
    /**
     * Pairs this device with an address T3 Connect found, using a code the host mints over the
     * live Connect session and binds to this device's key. The host lists the new session like
     * any paired device; a T3 Connect sign-out removes it from this device.
     */
    readonly pairDirectly: (
      input: DirectPairingInput,
    ) => Effect.Effect<void, ConnectionAttemptError | Persistence.ConnectionPersistenceError>;
    readonly updateBearer: (
      input: BearerConnectionUpdateInput,
    ) => Effect.Effect<void, ConnectionAttemptError | Persistence.ConnectionPersistenceError>;
    /** Whether `host` answers this device as `environmentId`. Nothing is sent but the question. */
    readonly reaches: (input: {
      readonly host: string;
      readonly environmentId: EnvironmentId;
    }) => Effect.Effect<boolean>;
  }
>()("@t3tools/client-runtime/connection/onboarding/ConnectionOnboarding") {}

const resolvePairingTarget = Effect.fn("clientRuntime.connection.onboarding.resolvePairingTarget")(
  function* (input: PairingConnectionInput) {
    return yield* Effect.try({
      try: () => resolveRemotePairingTarget(input),
      catch: (cause) =>
        new ConnectionBlockedError({
          reason: "configuration",
          ...(cause instanceof Error
            ? detailFromError(cause)
            : translatableDetail(msg("The pairing details are invalid."))),
        }),
    });
  },
);

function bearerConnectionId(environmentId: EnvironmentId, httpBaseUrl: string): string {
  return `bearer:${environmentId}:${new URL(httpBaseUrl).origin}`;
}

function pinnedTlsConnectionId(environmentId: EnvironmentId, httpBaseUrl: string): string {
  return `pinned-tls:${environmentId}:${new URL(httpBaseUrl).origin}`;
}

function isDirectHttpUrl(httpBaseUrl: string): boolean {
  try {
    return new URL(httpBaseUrl).protocol === "http:";
  } catch {
    return false;
  }
}

/** A paired route's target, naming the collaborator the host says the code signed in as. */
function withCollaborator<Target extends BearerConnectionTarget | PinnedTlsConnectionTarget>(
  target: Target,
  collaborator: { readonly id: CollaboratorId } | undefined,
): Target {
  if (collaborator === undefined) return target;
  const fields = {
    environmentId: target.environmentId,
    label: target.label,
    connectionId: target.connectionId,
    collaboratorId: collaborator.id,
  };
  return (
    target._tag === "BearerConnectionTarget"
      ? new BearerConnectionTarget(fields)
      : new PinnedTlsConnectionTarget(fields)
  ) as Target;
}

function differentMachineError(label: string) {
  return new ConnectionBlockedError({
    reason: "configuration",
    ...translatableDetail(
      msg`That address reaches ${{ host: label }}, a different machine. Add it as its own environment instead.`,
    ),
  });
}

const preparePairingRegistrationWithClaim = Effect.fn(
  "clientRuntime.connection.onboarding.preparePairingRegistrationWithClaim",
)(function* (input: PairingConnectionInput) {
  const target = yield* resolvePairingTarget(input);
  const presentation = yield* ClientCapabilities.ClientPresentation;
  const pinnedTls = yield* ClientCapabilities.PinnedTlsEnvironmentGateway;

  // Browsers (and mobile before native pinning lands) cannot pin self-signed TLS certificates, so
  // only platforms with a pinned TLS forward enforce the code-length pinning policy on direct HTTP
  // (including loopback / ssh -L routes on shared hosts).
  if (pinnedTls.isAvailable && isDirectHttpUrl(target.httpBaseUrl)) {
    const policy = classifyPairingCodePolicy(target.credential);
    if (policy !== "require-pin") {
      return yield* new ConnectionBlockedError({
        reason: "configuration",
        ...translatableDetail(
          msg(
            "This server uses an older pairing code and cannot encrypt direct HTTP connections. Upgrade the server or connect over HTTPS.",
          ),
        ),
      });
    } else {
      const bootstrapped = yield* pinnedTls.bootstrapPairing({
        remoteHttpBaseUrl: target.httpBaseUrl,
        pairingCode: target.credential,
        ...(input.expectedEnvironmentId !== undefined
          ? { expectedEnvironmentId: input.expectedEnvironmentId }
          : {}),
      });
      const claim = bootstrapped.forwardClaim;
      return yield* Effect.gen(function* () {
        const descriptor = bootstrapped.descriptor;
        if (
          input.expectedEnvironmentId !== undefined &&
          descriptor.environmentId !== input.expectedEnvironmentId
        ) {
          return yield* differentMachineError(descriptor.label);
        }
        const connectionId = pinnedTlsConnectionId(descriptor.environmentId, target.httpBaseUrl);
        const route = {
          target: new PinnedTlsConnectionTarget({
            environmentId: descriptor.environmentId,
            label: descriptor.label,
            connectionId,
          }),
          profile: new PinnedTlsConnectionProfile({
            connectionId,
            environmentId: descriptor.environmentId,
            label: descriptor.label,
            httpBaseUrl: target.httpBaseUrl,
            wsBaseUrl: target.wsBaseUrl,
          }),
        };
        if (input.expectedEnvironmentId === undefined) {
          const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
          yield* registry.assertKnownAddress({ ...route, profile: Option.some(route.profile) });
        }
        const compatibilityError = orchestrationProtocolCompatibilityError(descriptor);
        if (compatibilityError !== null && compatibilityError.serverUpdateRequired !== true) {
          return yield* compatibilityError;
        }
        const signer = yield* Effect.serviceOption(ManagedRelay.ManagedRelayDpopSigner);
        const dpopProof =
          descriptor.capabilities.accessTokenRenewal === true && Option.isSome(signer)
            ? yield* signer.value
                .createProof({
                  method: "POST",
                  url: environmentEndpointUrl(bootstrapped.localHttpBaseUrl, "/oauth/token"),
                })
                .pipe(Effect.option)
            : Option.none<string>();
        const redeemed = yield* pinnedTls.redeemPairing({
          forwardClaim: claim,
          pairingCode: target.credential,
          clientMetadata: presentation.metadata,
          ...(Option.isSome(dpopProof) ? { dpopProof: dpopProof.value } : {}),
        });
        const credential: ConnectionCredential =
          redeemed.token_type === "DPoP"
            ? new DpopConnectionCredential({
                accessToken: redeemed.access_token,
                expiresAtEpochMs: (yield* Clock.currentTimeMillis) + redeemed.expires_in * 1_000,
              })
            : new BearerConnectionCredential({ token: redeemed.access_token });
        return {
          registration: new PinnedTlsConnectionRegistration({
            ...route,
            target: withCollaborator(route.target, redeemed.collaborator),
            credential,
          }),
          forwardClaim: claim,
        };
      }).pipe(Effect.onError(() => pinnedTls.releaseForwardClaim(claim)));
    }
  }

  if (isDirectHttpUrl(target.httpBaseUrl)) {
    return yield* new ConnectionBlockedError({
      reason: "configuration",
      ...translatableDetail(
        msg(
          "Encrypted transport (HTTPS or desktop pinned TLS) is required for direct connections. Re-pair over HTTPS or use the desktop app.",
        ),
      ),
    });
  }

  const descriptor = yield* fetchRemoteEnvironmentDescriptor({
    httpBaseUrl: target.httpBaseUrl,
  }).pipe(Effect.mapError(mapRemoteEnvironmentError));
  // Checked before redeeming the one-time code, so a wrong link is not spent.
  if (
    input.expectedEnvironmentId !== undefined &&
    descriptor.environmentId !== input.expectedEnvironmentId
  ) {
    return yield* differentMachineError(descriptor.label);
  }
  const connectionId = bearerConnectionId(descriptor.environmentId, target.httpBaseUrl);
  const route = {
    target: new BearerConnectionTarget({
      environmentId: descriptor.environmentId,
      label: descriptor.label,
      connectionId,
    }),
    profile: new BearerConnectionProfile({
      connectionId,
      environmentId: descriptor.environmentId,
      label: descriptor.label,
      httpBaseUrl: target.httpBaseUrl,
      wsBaseUrl: target.wsBaseUrl,
    }),
  };
  // The registry checks again under its lease; this early check keeps a refused code unspent.
  if (input.expectedEnvironmentId === undefined) {
    const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
    yield* registry.assertKnownAddress({ ...route, profile: Option.some(route.profile) });
  }
  const compatibilityError = orchestrationProtocolCompatibilityError(descriptor);
  // An outdated server is still saved so it can be updated from this client.
  if (compatibilityError !== null && compatibilityError.serverUpdateRequired !== true) {
    return yield* compatibilityError;
  }
  // A key-bound session renews itself, but only on a host that can renew it. The proof is made
  // before the one-time code is sent, so a device that cannot sign keeps the code for bearer.
  const signer = yield* Effect.serviceOption(ManagedRelay.ManagedRelayDpopSigner);
  const dpopProof =
    descriptor.capabilities.accessTokenRenewal === true && Option.isSome(signer)
      ? yield* signer.value
          .createProof({
            method: "POST",
            url: environmentEndpointUrl(target.httpBaseUrl, "/oauth/token"),
          })
          .pipe(Effect.option)
      : Option.none<string>();
  if (Option.isSome(dpopProof)) {
    const access = yield* exchangeRemoteDpopAccessToken({
      httpBaseUrl: target.httpBaseUrl,
      credential: target.credential,
      clientMetadata: presentation.metadata,
      capabilities: clientCapabilities(presentation.collaboratorAccess),
      dpopProof: dpopProof.value,
    }).pipe(
      // A rejected pairing code carries no DPoP reason; only a reported DPoP failure gets its hint.
      Effect.mapError((error) =>
        error._tag === "EnvironmentAuthInvalidError" && error.dpopFailureReason !== undefined
          ? mapRemoteDpopEnvironmentError(error, "direct")
          : mapRemoteEnvironmentError(error),
      ),
    );
    return {
      registration: new BearerConnectionRegistration({
        ...route,
        target: withCollaborator(route.target, access.collaborator),
        credential: new DpopConnectionCredential({
          accessToken: access.access_token,
          expiresAtEpochMs: (yield* Clock.currentTimeMillis) + access.expires_in * 1_000,
        }),
      }),
      forwardClaim: undefined,
    };
  }
  const access = yield* bootstrapRemoteBearerSession({
    httpBaseUrl: target.httpBaseUrl,
    credential: target.credential,
    clientMetadata: presentation.metadata,
    capabilities: clientCapabilities(presentation.collaboratorAccess),
  }).pipe(Effect.mapError(mapRemoteEnvironmentError));

  return {
    registration: new BearerConnectionRegistration({
      ...route,
      target: withCollaborator(route.target, access.collaborator),
      credential: new BearerConnectionCredential({
        token: access.access_token,
      }),
    }),
    forwardClaim: undefined,
  };
});

export const preparePairingRegistration = Effect.fn(
  "clientRuntime.connection.onboarding.preparePairingRegistration",
)(function* (input: PairingConnectionInput) {
  const pinnedTls = yield* ClientCapabilities.PinnedTlsEnvironmentGateway;
  const { registration, forwardClaim } = yield* preparePairingRegistrationWithClaim(input);
  if (forwardClaim !== undefined) {
    // Callers using `preparePairingRegistration` do not receive `forwardClaim` to commit or release it.
    yield* pinnedTls.releaseForwardClaim(forwardClaim);
  }
  return registration;
});

const registerPairingConnection = Effect.fn(
  "clientRuntime.connection.onboarding.registerPairingConnection",
)(function* (input: PairingConnectionInput) {
  const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
  const pinnedTls = yield* ClientCapabilities.PinnedTlsEnvironmentGateway;
  return yield* Effect.uninterruptibleMask((restore) =>
    Effect.gen(function* () {
      const { registration, forwardClaim } = yield* restore(
        preparePairingRegistrationWithClaim(input),
      );
      const knownAddressOnly = input.expectedEnvironmentId === undefined;
      const registered = yield* registry
        .register(registration, {
          knownAddressOnly,
          ...(forwardClaim === undefined ? {} : { sshTunnelClaim: forwardClaim }),
        })
        .pipe(
          Effect.onExit((exit) =>
            forwardClaim !== undefined && !(Exit.isSuccess(exit) && exit.value)
              ? pinnedTls.releaseForwardClaim(forwardClaim)
              : Effect.void,
          ),
        );
      if (!registered) {
        return registration.target.environmentId;
      }
      yield* registry.setCompatibility(registration.target.environmentId, null);
      yield* registry
        .setEnabled(registration.target.environmentId, true)
        .pipe(Effect.catchTags({ EnvironmentNotRegisteredError: () => Effect.void }));
      return registration.target.environmentId;
    }),
  );
});

const DIRECT_PAIRING_REQUEST_TIMEOUT_MS = 8_000;

/** Whether a host can bind a pairing code to this device's key and renew what it redeems. */
export function supportsDirectPairing(
  descriptor: Pick<ExecutionEnvironmentDescriptor, "capabilities"> | undefined,
): boolean {
  return (
    descriptor?.capabilities.sessionKeyPairing === true &&
    descriptor.capabilities.accessTokenRenewal === true
  );
}

const directPairingError = (detail: string) =>
  new ConnectionBlockedError({ reason: "configuration", ...translatableDetail(detail) });

const pairDirectlyConnection = Effect.fn("clientRuntime.connection.onboarding.pairDirectly")(
  function* (input: DirectPairingInput) {
    const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
    const generation = yield* registry.relayGeneration;
    const saved = (yield* SubscriptionRef.get(registry.entries)).get(input.environmentId);
    const savedRoutes = saved === undefined ? [] : connectionRoutes(saved);
    const route = savedRoutes.find(
      (candidate) => connectionRouteId(candidate.target) === input.routeId,
    );
    const learned = route === undefined ? null : Option.getOrNull(route.profile);
    if (
      route === undefined ||
      !isRelayLearnedRoute(route) ||
      learned?._tag !== "BearerConnectionProfile"
    ) {
      return yield* directPairingError(
        msg("Only an address T3 Connect found can be paired directly."),
      );
    }
    const mintCode = Effect.gen(function* () {
      const supervisor = yield* EnvironmentSupervisor.EnvironmentSupervisor;
      const prepared = Option.getOrNull(yield* SubscriptionRef.get(supervisor.prepared));
      if (prepared === null) {
        return yield* new ConnectionTransientError({
          reason: "endpoint-unavailable",
          ...translatableDetail(msg("Connect to this environment before pairing directly.")),
        });
      }
      const active = savedRoutes.find(
        (candidate) => connectionRouteId(candidate.target) === connectionRouteId(prepared.target),
      );
      if (!signsInThroughConnect(active)) {
        return yield* directPairingError(
          msg("Connect to this environment through T3 Connect before pairing directly."),
        );
      }
      if (!supportsDirectPairing(prepared.descriptor)) {
        return yield* directPairingError(
          msg("Update YHcode on this environment to pair directly."),
        );
      }
      return yield* executeConnectedEnvironmentHttpRequest({
        group: "auth",
        method: "POST",
        url: (urls) => urls.pairingCredential(),
        timeoutMs: DIRECT_PAIRING_REQUEST_TIMEOUT_MS,
        request: ({ client, headers }) =>
          client.pairingCredential({ headers, payload: { bindToSessionKey: true } }),
      }).pipe(
        Effect.mapError(
          (cause) =>
            new ConnectionTransientError({
              reason: "remote-unavailable",
              ...translatableDetail(
                msg`The environment could not issue a pairing code: ${{ cause: cause.message }}`,
              ),
            }),
        ),
      );
    });
    const issued = yield* registry.run(input.environmentId, mintCode).pipe(
      Effect.catchTags({
        EnvironmentNotRegisteredError: () =>
          Effect.fail(directPairingError(msg("This environment is no longer saved."))),
      }),
    );
    const revokeUnusedCode = registry
      .run(
        input.environmentId,
        executeConnectedEnvironmentHttpRequest({
          group: "auth",
          method: "POST",
          url: (urls) => urls.revokePairingLink(),
          timeoutMs: DIRECT_PAIRING_REQUEST_TIMEOUT_MS,
          request: ({ client, headers }) =>
            client.revokePairingLink({ headers, payload: { id: issued.id } }),
        }),
      )
      .pipe(Effect.ignore);
    // The code is redeemed only after the address answers as this environment.
    const paired = yield* preparePairingRegistration({
      host: learned.httpBaseUrl,
      pairingCode: issued.credential,
      expectedEnvironmentId: input.environmentId,
    }).pipe(Effect.tapError(() => revokeUnusedCode));
    if (
      paired._tag !== "BearerConnectionRegistration" ||
      paired.credential._tag !== "DpopConnectionCredential"
    ) {
      return yield* directPairingError(msg("This device could not sign the pairing request."));
    }
    const registration = new BearerConnectionRegistration({
      target: paired.target,
      credential: paired.credential,
      profile: new BearerConnectionProfile({
        ...paired.profile,
        ...(learned.network === undefined ? {} : { network: learned.network }),
        pairedOver: "t3-connect",
      }),
    });
    const directPairing = { generation, routeId: input.routeId };
    if (!(yield* registry.register(registration, { directPairing }))) {
      return yield* directPairingError(msg("You signed out of T3 Connect while pairing."));
    }
  },
);

const REACHABILITY_TIMEOUT_MS = 6_000;

const reachesEnvironment = Effect.fn("clientRuntime.connection.onboarding.reachesEnvironment")(
  function* (input: { readonly host: string; readonly environmentId: EnvironmentId }) {
    const httpBaseUrl = yield* Effect.try({
      try: () => normalizeHttpBaseUrl(input.host),
      catch: () =>
        new ConnectionBlockedError({
          reason: "configuration",
          ...translatableDetail(msg("The environment URL is invalid.")),
        }),
    });
    const descriptor = yield* fetchRemoteEnvironmentDescriptor({
      httpBaseUrl,
      timeoutMs: REACHABILITY_TIMEOUT_MS,
    });
    return descriptor.environmentId === input.environmentId;
  },
  Effect.orElseSucceed(() => false),
);

const isBearerProfile = Schema.is(BearerConnectionProfile);
const isPinnedTlsProfile = Schema.is(PinnedTlsConnectionProfile);

const updateBearerConnection = Effect.fn(
  "clientRuntime.connection.onboarding.updateBearerConnection",
)(function* (input: BearerConnectionUpdateInput) {
  const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
  const credentials = yield* ConnectionCredentialStore.ConnectionCredentialStore;
  const saved = (yield* SubscriptionRef.get(registry.entries)).get(input.environmentId);
  const route = saved === undefined ? undefined : savedEditableBearerRoute(saved);
  const entry = saved === undefined || route === undefined ? saved : routeEntry(saved, route);
  const credential =
    entry?.target._tag === "BearerConnectionTarget" ||
    entry?.target._tag === "PinnedTlsConnectionTarget"
      ? yield* credentials.get(entry.target.connectionId)
      : Option.none();
  const registration = yield* prepareBearerConnectionUpdate({
    input,
    entry: Option.fromUndefinedOr(entry),
    credential,
  });
  yield* registry.register(registration);
});

export const prepareBearerConnectionUpdate = Effect.fn(
  "clientRuntime.connection.onboarding.prepareBearerConnectionUpdate",
)(function* (options: {
  readonly input: BearerConnectionUpdateInput;
  readonly entry: Option.Option<ConnectionCatalogEntry>;
  readonly credential: Option.Option<ConnectionCredential>;
}) {
  const entry = Option.getOrNull(options.entry);
  const isEditableBearer =
    entry !== undefined &&
    entry !== null &&
    entry.target._tag === "BearerConnectionTarget" &&
    Option.isSome(entry.profile) &&
    isBearerProfile(entry.profile.value);
  const isEditablePinnedTls =
    entry !== undefined &&
    entry !== null &&
    entry.target._tag === "PinnedTlsConnectionTarget" &&
    Option.isSome(entry.profile) &&
    isPinnedTlsProfile(entry.profile.value);
  if (!isEditableBearer && !isEditablePinnedTls) {
    return yield* new ConnectionBlockedError({
      reason: "configuration",
      ...translatableDetail(msg("Only saved bearer environments can be edited.")),
    });
  }

  const credential = options.credential;
  if (Option.isNone(credential)) {
    return yield* new ConnectionBlockedError({
      reason: "authentication",
      ...translatableDetail(msg("The saved bearer credential is unavailable.")),
    });
  }

  // The server names itself, so a new address keeps the saved name.
  const label = entry.target.label;
  const httpBaseUrl = yield* Effect.try({
    try: () => normalizeHttpBaseUrl(options.input.httpBaseUrl),
    catch: (cause) =>
      new ConnectionBlockedError({
        reason: "configuration",
        ...(cause instanceof Error
          ? detailFromError(cause)
          : translatableDetail(msg("The environment URL is invalid."))),
      }),
  });
  const connectionId = entry.target.connectionId;
  if (isEditablePinnedTls && isDirectHttpUrl(httpBaseUrl)) {
    return new PinnedTlsConnectionRegistration({
      target: new PinnedTlsConnectionTarget({
        environmentId: options.input.environmentId,
        label,
        connectionId,
        ...actorFields(entry.target),
      }),
      profile: new PinnedTlsConnectionProfile({
        connectionId,
        environmentId: options.input.environmentId,
        label,
        httpBaseUrl,
        wsBaseUrl: deriveWsBaseUrl(httpBaseUrl),
      }),
      credential: credential.value,
    });
  }
  return new BearerConnectionRegistration({
    target: new BearerConnectionTarget({
      environmentId: options.input.environmentId,
      label,
      connectionId,
      ...actorFields(entry.target),
    }),
    profile: new BearerConnectionProfile({
      connectionId,
      environmentId: options.input.environmentId,
      label,
      httpBaseUrl,
      wsBaseUrl: deriveWsBaseUrl(httpBaseUrl),
      ...(entry.profile.value._tag !== "BearerConnectionProfile" ||
      entry.profile.value.pairedOver === undefined
        ? {}
        : { pairedOver: entry.profile.value.pairedOver }),
    }),
    credential: credential.value,
  });
});

const provisionSshRegistration = Effect.fn(
  "clientRuntime.connection.onboarding.prepareSshRegistration",
)(function* (input: SshConnectionInput) {
  const gateway = yield* ClientCapabilities.SshEnvironmentGateway;
  const provisioned = yield* gateway.provision(input.target, input.expectedEnvironmentId);
  const connectionId = `ssh:${provisioned.environmentId}:${sshTargetKey(provisioned.bootstrap.target)}`;
  const label = input.label?.trim() || provisioned.label || provisioned.bootstrap.target.alias;

  const registration = new SshConnectionRegistration({
    target: new SshConnectionTarget({
      environmentId: provisioned.environmentId,
      label,
      connectionId,
    }),
    profile: new SshConnectionProfile({
      connectionId,
      environmentId: provisioned.environmentId,
      label,
      target: provisioned.bootstrap.target,
    }),
    credential: new BearerConnectionCredential({ token: provisioned.bearerToken }),
  });
  return {
    registration,
    finishTunnelClaim: provisioned.finishTunnelClaim,
    sshTunnelClaim: provisioned.bootstrap.tunnelClaim,
  };
});

const registerSshConnection = Effect.fn(
  "clientRuntime.connection.onboarding.registerSshConnection",
)(function* (input: SshConnectionInput) {
  const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
  return yield* Effect.uninterruptibleMask((restore) =>
    Effect.gen(function* () {
      const { registration, finishTunnelClaim, sshTunnelClaim } = yield* restore(
        provisionSshRegistration(input),
      );
      const { environmentId, label } = registration.target;
      // Once the write starts, its outcome must decide whether the tunnel is retained.
      const registered = yield* Effect.gen(function* () {
        if (
          input.expectedEnvironmentId !== undefined &&
          environmentId !== input.expectedEnvironmentId
        ) {
          return yield* differentMachineError(label);
        }
        return yield* registry.register(registration, {
          knownAddressOnly: input.expectedEnvironmentId === undefined,
          ...(sshTunnelClaim === undefined ? {} : { sshTunnelClaim }),
        });
      }).pipe(
        Effect.onExit(
          (exit) => finishTunnelClaim?.(Exit.isSuccess(exit) && exit.value) ?? Effect.void,
        ),
      );
      if (registered) {
        yield* registry.setCompatibility(environmentId, null);
        yield* registry
          .setEnabled(environmentId, true)
          .pipe(Effect.catchTags({ EnvironmentNotRegisteredError: () => Effect.void }));
      }
      return environmentId;
    }),
  );
});

/** @public */
export const make = Effect.gen(function* () {
  const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
  const presentation = yield* ClientCapabilities.ClientPresentation;
  const httpClient = yield* HttpClient.HttpClient;
  const ssh = yield* ClientCapabilities.SshEnvironmentGateway;
  const pinnedTls = yield* ClientCapabilities.PinnedTlsEnvironmentGateway;
  const credentials = yield* ConnectionCredentialStore.ConnectionCredentialStore;

  // Provisioning retains the delegated onboarding operation spans.
  return ConnectionOnboarding.of({
    registerPairing: Effect.fnUntraced(
      function* (input) {
        return yield* registerPairingConnection(input);
      },
      Effect.provideService(EnvironmentRegistry.EnvironmentRegistry, registry),
      Effect.provideService(ClientCapabilities.ClientPresentation, presentation),
      Effect.provideService(ClientCapabilities.PinnedTlsEnvironmentGateway, pinnedTls),
      Effect.provideService(HttpClient.HttpClient, httpClient),
    ),
    pairDirectly: Effect.fnUntraced(
      function* (input) {
        return yield* pairDirectlyConnection(input);
      },
      Effect.provideService(EnvironmentRegistry.EnvironmentRegistry, registry),
      Effect.provideService(ClientCapabilities.ClientPresentation, presentation),
      Effect.provideService(ClientCapabilities.PinnedTlsEnvironmentGateway, pinnedTls),
      Effect.provideService(HttpClient.HttpClient, httpClient),
    ),
    registerSsh: Effect.fnUntraced(
      function* (input) {
        return yield* registerSshConnection(input);
      },
      Effect.provideService(EnvironmentRegistry.EnvironmentRegistry, registry),
      Effect.provideService(ClientCapabilities.SshEnvironmentGateway, ssh),
    ),
    updateBearer: Effect.fnUntraced(
      function* (input) {
        return yield* updateBearerConnection(input);
      },
      Effect.provideService(EnvironmentRegistry.EnvironmentRegistry, registry),
      Effect.provideService(ConnectionCredentialStore.ConnectionCredentialStore, credentials),
    ),
    reaches: Effect.fnUntraced(
      function* (input) {
        return yield* reachesEnvironment(input);
      },
      Effect.provideService(HttpClient.HttpClient, httpClient),
    ),
  });
});

export const layer = Layer.effect(ConnectionOnboarding, make);
