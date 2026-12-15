import {
  EnvironmentId,
  ORCHESTRATION_PROTOCOL_VERSION,
  type DesktopPinnedTlsPosture,
  type DesktopSshEnvironmentTarget,
} from "@t3tools/contracts";
import { describe, expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Deferred from "effect/Deferred";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Ref from "effect/Ref";

import * as ConnectionResolver from "./resolver.ts";
import * as ClientCapabilities from "../platform/capabilities.ts";
import * as Persistence from "../platform/persistence.ts";
import * as RemoteEnvironmentAuthorization from "../authorization/service.ts";
import {
  BearerConnectionCredential,
  BearerConnectionProfile,
  DpopConnectionCredential,
  PinnedTlsConnectionProfile,
  type ConnectionCatalogEntry,
  SshConnectionProfile,
  type ConnectionCredential,
  type ConnectionProfile,
} from "./catalog.ts";
import * as ConnectionCredentialStore from "./credentialStore.ts";
import {
  BearerConnectionTarget,
  ConnectionBlockedError,
  ConnectionTransientError,
  PinnedTlsConnectionTarget,
  PrimaryConnectionTarget,
  SshConnectionTarget,
  type ConnectionTarget,
} from "./model.ts";
import * as ConnectionProfileStore from "./profileStore.ts";
import * as RpcHttp from "../rpc/http.ts";
import {
  PullRequestRoutingPermissions,
  pullRequestRoutingConnectionKey,
  makePullRequestRoutingPermissions,
} from "./pullRequestRoutingPermissions.ts";

const ENVIRONMENT_ID = EnvironmentId.make("environment-1");
const ENDPOINT = {
  httpBaseUrl: "https://environment.example.test",
  wsBaseUrl: "wss://environment.example.test",
};
const SSH_TARGET: DesktopSshEnvironmentTarget = {
  alias: "development",
  hostname: "development.example.test",
  username: "developer",
  port: 22,
};

function catalogEntry(
  target: ConnectionTarget,
  profile: Option.Option<ConnectionProfile> = Option.none(),
): ConnectionCatalogEntry {
  return { target, profile, enabled: true };
}

const makeDependencies = Effect.fn("TestConnectionResolver.makeDependencies")((options?: {
  readonly profiles?: ReadonlyArray<ConnectionProfile>;
  readonly profileStore?: ConnectionProfileStore.ConnectionProfileStore["Service"];
  readonly credentials?: ReadonlyArray<readonly [string, ConnectionCredential]>;
  readonly authorizeBearer?: RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization["Service"]["authorizeBearer"];
  readonly authorizeDpop?: RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization["Service"]["authorizeDpop"];
  readonly authorizeDirectDpop?: RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization["Service"]["authorizeDirectDpop"];
  readonly primaryBearerToken?: string;
  readonly prepareSsh?: ClientCapabilities.SshEnvironmentGateway["Service"]["prepare"];
  readonly pinnedTls?: Partial<ClientCapabilities.PinnedTlsEnvironmentGatewayService>;
  readonly targetStore?: Layer.Layer<Persistence.ConnectionTargetStore>;
  readonly descriptorProtocolVersion?: number | null | undefined;
}) => {
  const profiles = new Map(
    (options?.profiles ?? []).map((profile) => [profile.connectionId, profile]),
  );
  const credentials = new Map(options?.credentials ?? []);

  const profileStore = ConnectionProfileStore.ConnectionProfileStore.of({
    get: (connectionId) => Effect.succeed(Option.fromNullishOr(profiles.get(connectionId))),
    put: (profile) => Effect.sync(() => void profiles.set(profile.connectionId, profile)),
    remove: (connectionId) => Effect.sync(() => void profiles.delete(connectionId)),
  });
  const credentialStore = ConnectionCredentialStore.ConnectionCredentialStore.of({
    get: (connectionId) => Effect.succeed(Option.fromNullishOr(credentials.get(connectionId))),
    put: (connectionId, credential) =>
      Effect.sync(() => void credentials.set(connectionId, credential)),
    remove: (connectionId) => Effect.sync(() => void credentials.delete(connectionId)),
  });
  const remote = RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization.of({
    authorizeBearer:
      options?.authorizeBearer ??
      ((input) =>
        Effect.succeed({
          environmentId: input.expectedEnvironmentId,
          label: "Authorized bearer environment",
          httpBaseUrl: input.httpBaseUrl,
          socketUrl: "wss://authorized.example.test/ws?wsTicket=bearer",
          httpAuthorization: {
            _tag: "Bearer" as const,
            token: input.bearerToken,
          },
        })),
    authorizeDpop:
      options?.authorizeDpop ??
      ((input) =>
        Effect.succeed({
          environmentId: input.expectedEnvironmentId,
          label: "Authorized relay environment",
          httpBaseUrl: ENDPOINT.httpBaseUrl,
          socketUrl: "wss://authorized.example.test/ws?wsTicket=dpop",
          httpAuthorization: {
            _tag: "Dpop" as const,
            accessToken: "dpop-access-token",
            expiresAtEpochMs: Number.MAX_SAFE_INTEGER,
          },
        })),
    authorizeDpopHttp: () => Effect.die("unused"),
    authorizeDirectDpop:
      options?.authorizeDirectDpop ??
      ((input) =>
        Effect.succeed({
          environmentId: input.expectedEnvironmentId,
          label: "Authorized direct DPoP environment",
          httpBaseUrl: input.httpBaseUrl,
          socketUrl: `${input.wsBaseUrl}/ws?wsTicket=direct-dpop`,
          httpAuthorization: {
            _tag: "Dpop" as const,
            accessToken: "dpop-access-token",
            expiresAtEpochMs: Number.MAX_SAFE_INTEGER,
          },
        })),
    authorizeDirectDpopHttp: () => Effect.die("unused"),
    rememberCheckedDescriptor: () => Effect.void,
    renewDpopBeforeExpiry: () => Effect.die("unused"),
  });
  const ssh = ClientCapabilities.SshEnvironmentGateway.of({
    provision: () => Effect.die("unused"),
    prepare:
      options?.prepareSsh ??
      (() =>
        Effect.succeed({
          bootstrap: {
            target: SSH_TARGET,
            httpBaseUrl: "http://127.0.0.1:4010",
            wsBaseUrl: "ws://127.0.0.1:4010",
            pairingToken: null,
          },
          bearerToken: "ssh-bearer",
        })),
    disconnect: () => Effect.void,
  });

  const layerDependencies = Layer.mergeAll(
    RpcHttp.layerRemoteHttpClient((() =>
      Promise.resolve(
        Response.json({
          environmentId: ENVIRONMENT_ID,
          label: "Compatible environment",
          platform: { os: "linux", arch: "x64" },
          serverVersion: "0.0.0-test",
          ...(options?.descriptorProtocolVersion === undefined
            ? { orchestrationProtocolVersion: ORCHESTRATION_PROTOCOL_VERSION }
            : options.descriptorProtocolVersion === null
              ? {}
              : { orchestrationProtocolVersion: options.descriptorProtocolVersion }),
          capabilities: { repositoryIdentity: true },
        }),
      )) satisfies typeof fetch),
    Layer.succeed(
      ConnectionProfileStore.ConnectionProfileStore,
      options?.profileStore ?? profileStore,
    ),
    Layer.succeed(ConnectionCredentialStore.ConnectionCredentialStore, credentialStore),
    Layer.succeed(
      ClientCapabilities.PrimaryEnvironmentAuth,
      ClientCapabilities.PrimaryEnvironmentAuth.of({
        bearerToken: Effect.succeed(Option.fromNullishOr(options?.primaryBearerToken)),
      }),
    ),
    Layer.succeed(
      ClientCapabilities.ClientPresentation,
      ClientCapabilities.ClientPresentation.of({
        metadata: { label: "Test Client", deviceType: "desktop", surface: "web" },
        collaboratorAccess: true,
      }),
    ),
    Layer.succeed(RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization, remote),
    Layer.succeed(ClientCapabilities.SshEnvironmentGateway, ssh),
    ...(options?.pinnedTls !== undefined
      ? [
          Layer.succeed(ClientCapabilities.PinnedTlsEnvironmentGateway, {
            isAvailable: true,
            bootstrapPairing: () => Effect.die("unused"),
            redeemPairing: () => Effect.die("unused"),
            releaseForwardClaim: () => Effect.void,
            ensureForward: () => Effect.die("unused"),
            disconnect: () => Effect.void,
            forgetEnvironment: () => Effect.void,
            syncReportedPins: () => Effect.succeed(null),
            getPosture: () => Effect.succeed(null),
            ...options.pinnedTls,
          }),
        ]
      : []),
    ...(options?.targetStore !== undefined ? [options.targetStore] : []),
  );

  return Effect.succeed(ConnectionResolver.layer.pipe(Layer.provide(layerDependencies)));
});

describe("ConnectionResolver", () => {
  it.effect("blocks an old host during discovery before opening orchestration RPC", () =>
    Effect.gen(function* () {
      const layerBroker = yield* makeDependencies({ descriptorProtocolVersion: null });
      const broker = yield* ConnectionResolver.ConnectionResolver.pipe(Effect.provide(layerBroker));
      const target = new PrimaryConnectionTarget({
        environmentId: ENVIRONMENT_ID,
        label: "Primary",
        httpBaseUrl: "http://127.0.0.1:3777",
        wsBaseUrl: "ws://127.0.0.1:3777",
      });

      const error = yield* Effect.flip(broker.prepare(catalogEntry(target)));

      expect(error).toMatchObject({ reason: "unsupported" });
      expect(error.message).toContain("Update YHcode on Compatible environment");
    }),
  );

  it.effect("prepares a primary environment without remote capabilities", () =>
    Effect.gen(function* () {
      const layerBroker = yield* makeDependencies();
      const broker = yield* ConnectionResolver.ConnectionResolver.pipe(Effect.provide(layerBroker));
      const target = new PrimaryConnectionTarget({
        environmentId: ENVIRONMENT_ID,
        label: "Primary",
        httpBaseUrl: "http://127.0.0.1:3777",
        wsBaseUrl: "ws://127.0.0.1:3777",
      });

      expect(yield* broker.prepare(catalogEntry(target))).toEqual({
        environmentId: ENVIRONMENT_ID,
        label: "Primary",
        httpBaseUrl: "http://127.0.0.1:3777",
        socketUrl:
          "ws://127.0.0.1:3777/ws?clientSurface=web&clientDeviceType=desktop&connectionMethod=direct&orchestrationProtocol=2&clientCapabilities=settingsSecretReferences%2ChttpUsageLimitSources%2Ccollaborator-access-v1",
        httpAuthorization: null,
        target,
        // The shell reads the server's build and shell flags here before the socket opens.
        descriptor: {
          environmentId: ENVIRONMENT_ID,
          label: "Compatible environment",
          platform: { os: "linux", arch: "x64" },
          serverVersion: "0.0.0-test",
          orchestrationProtocolVersion: ORCHESTRATION_PROTOCOL_VERSION,
          capabilities: { repositoryIdentity: true },
        },
      });
    }),
  );

  it.effect("offers the saved SSH token on each connect and saves the one it gets back", () =>
    Effect.gen(function* () {
      const offeredTokens = yield* Ref.make<ReadonlyArray<string | undefined>>([]);
      const target = new SshConnectionTarget({
        environmentId: ENVIRONMENT_ID,
        label: "SSH",
        connectionId: "ssh-1",
      });
      const profile = new SshConnectionProfile({
        connectionId: "ssh-1",
        environmentId: ENVIRONMENT_ID,
        label: "SSH",
        target: SSH_TARGET,
      });
      const layerBroker = yield* makeDependencies({
        credentials: [["ssh-1", new BearerConnectionCredential({ token: "revoked-token" })]],
        // The host accepts only the token it paired last; anything else pairs again.
        prepareSsh: (input) =>
          Ref.update(offeredTokens, (tokens) => [...tokens, input.bearerToken]).pipe(
            Effect.as({
              bootstrap: {
                target: input.target,
                httpBaseUrl: "http://127.0.0.1:4010",
                wsBaseUrl: "ws://127.0.0.1:4010",
                pairingToken: null,
              },
              bearerToken: "paired-token",
            }),
          ),
      });
      const broker = yield* ConnectionResolver.ConnectionResolver.pipe(Effect.provide(layerBroker));
      const entry = catalogEntry(target, Option.some(profile));

      const first = yield* broker.prepare(entry);
      const second = yield* broker.prepare(entry);

      expect(yield* Ref.get(offeredTokens)).toEqual(["revoked-token", "paired-token"]);
      expect(first.httpAuthorization).toMatchObject({ token: "paired-token" });
      expect(second.httpAuthorization).toMatchObject({ token: "paired-token" });
    }),
  );

  it.effect.each(["unchanged", "changed", "revocation-failed"] as const)(
    "handles %s SSH routing consent before saving or authorizing",
    (scenario) =>
      Effect.gen(function* () {
        const calls: string[] = [];
        const target = new SshConnectionTarget({
          environmentId: ENVIRONMENT_ID,
          label: "SSH",
          connectionId: "ssh-1",
        });
        const profile = new SshConnectionProfile({
          connectionId: target.connectionId,
          environmentId: ENVIRONMENT_ID,
          label: "SSH",
          target: SSH_TARGET,
        });
        const entry = catalogEntry(target, Option.some(profile));
        const preparedTarget =
          scenario === "unchanged"
            ? SSH_TARGET
            : { ...SSH_TARGET, hostname: "replacement.example.test" };
        const failure = new ConnectionTransientError({
          reason: "remote-unavailable",
          detail: "Could not persist routing consent.",
        });
        const permissions = yield* makePullRequestRoutingPermissions({
          read: Effect.succeed([
            {
              environmentId: ENVIRONMENT_ID,
              connectionKey: pullRequestRoutingConnectionKey(entry)!,
              permission: "read-write",
            },
          ]),
          write: () =>
            Effect.sync(() => {
              calls.push("revoke");
            }).pipe(
              Effect.andThen(scenario === "revocation-failed" ? Effect.fail(failure) : Effect.void),
            ),
        });
        let savedProfile: ConnectionProfile = profile;
        const layerBroker = yield* makeDependencies({
          profileStore: {
            get: () => Effect.sync(() => Option.some(savedProfile)),
            put: (value) =>
              Effect.sync(() => {
                calls.push("profile");
                savedProfile = value;
              }),
            remove: () => Effect.die("unused"),
          },
          prepareSsh: () =>
            Effect.succeed({
              bootstrap: {
                target: preparedTarget,
                httpBaseUrl: "http://127.0.0.1:4010",
                wsBaseUrl: "ws://127.0.0.1:4010",
                pairingToken: null,
              },
              bearerToken: "ssh-bearer",
            }),
          authorizeBearer: (input) =>
            Effect.sync(() => {
              calls.push("authorize");
              return {
                environmentId: input.expectedEnvironmentId,
                label: "SSH",
                httpBaseUrl: input.httpBaseUrl,
                socketUrl: "ws://127.0.0.1:4010/ws?wsTicket=ssh",
                httpAuthorization: { _tag: "Bearer" as const, token: input.bearerToken },
              };
            }),
        });
        const broker = yield* ConnectionResolver.ConnectionResolver.pipe(
          Effect.provide(layerBroker),
        );
        const prepare = broker
          .prepare(entry)
          .pipe(Effect.provideService(PullRequestRoutingPermissions, permissions));
        if (scenario === "revocation-failed") {
          expect(yield* Effect.flip(prepare)).toBe(failure);
          expect(savedProfile).toBe(profile);
          expect(calls).toEqual(["revoke"]);
        } else {
          expect((yield* prepare).socketUrl).toContain("wsTicket=ssh");
          expect(savedProfile).toMatchObject({ target: preparedTarget });
          expect(calls).toEqual(
            scenario === "unchanged"
              ? ["profile", "authorize"]
              : ["revoke", "profile", "authorize"],
          );
        }
        expect(yield* permissions.get(entry)).toBe(scenario === "changed" ? "off" : "read-write");
      }),
  );

  it.effect(
    "fails closed on pinned TLS store/transport errors during legacy bearer resolution and falls back only on pinned_tls_old_server",
    () =>
      Effect.gen(function* () {
        const target = new BearerConnectionTarget({
          environmentId: ENVIRONMENT_ID,
          label: "LAN Box",
          connectionId: "lan-1",
        });
        const profile = new BearerConnectionProfile({
          connectionId: "lan-1",
          environmentId: ENVIRONMENT_ID,
          label: "LAN Box",
          httpBaseUrl: "http://10.0.0.5:3773",
          wsBaseUrl: "ws://10.0.0.5:3773",
        });
        const entry = catalogEntry(target, Option.some(profile));

        // 1. Store unavailable on getPosture MUST fail loudly with zero plain-HTTP calls.
        const authCalls1: Array<string> = [];
        const storageUnavailable = new ConnectionTransientError({
          reason: "remote-unavailable",
          detail: "OS secure storage unavailable",
        });
        const layer1 = yield* makeDependencies({
          credentials: [["lan-1", new BearerConnectionCredential({ token: "legacy-bearer" })]],
          authorizeBearer: (input) => {
            authCalls1.push(input.httpBaseUrl);
            return Effect.die("must not send plaintext bearer");
          },
          pinnedTls: {
            getPosture: () => Effect.fail(storageUnavailable),
          },
        });
        const broker1 = yield* ConnectionResolver.ConnectionResolver.pipe(Effect.provide(layer1));
        expect(yield* Effect.flip(broker1.prepare(entry))).toBe(storageUnavailable);
        expect(authCalls1).toEqual([]);

        // 2. Non-old_server failure on ensureForward (e.g. connect_failed or certificate_rejected) MUST NOT fall back.
        const certRejected = new ConnectionBlockedError({
          reason: "authentication",
          detail: "Certificate mismatch",
        });
        const layer2 = yield* makeDependencies({
          credentials: [["lan-1", new BearerConnectionCredential({ token: "legacy-bearer" })]],
          authorizeBearer: () => Effect.die("must not send plaintext bearer"),
          pinnedTls: {
            getPosture: () => Effect.succeed(null),
            ensureForward: () => Effect.fail(certRejected),
          },
        });
        const broker2 = yield* ConnectionResolver.ConnectionResolver.pipe(Effect.provide(layer2));
        expect(yield* Effect.flip(broker2.prepare(entry))).toBe(certRejected);

        // 3. Explicit pinned_tls_old_server falls back to plain HTTP for pre-upgrade legacy servers.
        const authCalls3: Array<string> = [];
        const oldServerError = new ConnectionBlockedError({
          reason: "configuration",
          failureCause: "pinned_tls_old_server",
          detail: "Old server",
        });
        const layer3 = yield* makeDependencies({
          credentials: [["lan-1", new BearerConnectionCredential({ token: "legacy-bearer" })]],
          authorizeBearer: (input) =>
            Effect.sync(() => {
              authCalls3.push(input.httpBaseUrl);
              return {
                environmentId: input.expectedEnvironmentId,
                label: "LAN Box",
                httpBaseUrl: input.httpBaseUrl,
                socketUrl: `${input.wsBaseUrl}/ws?wsTicket=legacy`,
                httpAuthorization: { _tag: "Bearer" as const, token: input.bearerToken },
              };
            }),
          pinnedTls: {
            getPosture: () => Effect.succeed(null),
            ensureForward: () => Effect.fail(oldServerError),
          },
        });
        const broker3 = yield* ConnectionResolver.ConnectionResolver.pipe(Effect.provide(layer3));
        const fallback = yield* broker3.prepare(entry);
        expect(fallback.target._tag).toBe("BearerConnectionTarget");
        expect(authCalls3).toEqual(["http://10.0.0.5:3773"]);

        // 4. Legacy DPoP credential upgrades to PinnedTlsConnectionTarget via ensureForward.
        const dpopForwardCalls: Array<string | undefined> = [];
        const layer4 = yield* makeDependencies({
          credentials: [
            [
              "lan-1",
              new DpopConnectionCredential({
                accessToken: "dpop-legacy-token",
                expiresAtEpochMs: 1,
              }),
            ],
          ],
          pinnedTls: {
            getPosture: () => Effect.succeed(null),
            ensureForward: (input) => {
              dpopForwardCalls.push(input.bearerToken);
              return Effect.succeed({
                localHttpBaseUrl: "http://127.0.0.1:49999",
                localWsBaseUrl: "ws://127.0.0.1:49999",
                posture: { mode: "pinned", alg: "ml-dsa-65", pqKem: true, pin: "sha256:abc" },
              });
            },
          },
        });
        const broker4 = yield* ConnectionResolver.ConnectionResolver.pipe(Effect.provide(layer4));
        const upgraded = yield* broker4.prepare(entry);
        expect(upgraded.target).toEqual(
          new PinnedTlsConnectionTarget({
            environmentId: ENVIRONMENT_ID,
            label: "LAN Box",
            connectionId: "lan-1",
          }),
        );
        expect(upgraded.httpBaseUrl).toBe("http://127.0.0.1:49999");
        expect(dpopForwardCalls).toEqual(["dpop-legacy-token"]);

        // 5. Crash resilience: BearerConnectionTarget with already-upgraded PinnedTlsConnectionProfile
        // delegates to the pinned TLS broker instead of failing with a configuration error.
        const upgradedProfile = new PinnedTlsConnectionProfile({
          connectionId: "lan-1",
          environmentId: ENVIRONMENT_ID,
          label: "LAN Box",
          httpBaseUrl: "http://10.0.0.5:3773",
          wsBaseUrl: "ws://10.0.0.5:3773",
        });
        const layer5 = yield* makeDependencies({
          credentials: [["lan-1", new BearerConnectionCredential({ token: "legacy-bearer" })]],
          pinnedTls: {
            ensureForward: () =>
              Effect.succeed({
                localHttpBaseUrl: "http://127.0.0.1:48888",
                localWsBaseUrl: "ws://127.0.0.1:48888",
                posture: { mode: "pinned", alg: "ml-dsa-65", pqKem: true, pin: "sha256:abc" },
              }),
          },
        });
        const broker5 = yield* ConnectionResolver.ConnectionResolver.pipe(Effect.provide(layer5));
        const healed = yield* broker5.prepare(catalogEntry(target, Option.some(upgradedProfile)));
        expect(healed.target._tag).toBe("PinnedTlsConnectionTarget");
        expect(healed.httpBaseUrl).toBe("http://127.0.0.1:48888");

        // 6. R14-B1: Removing environments are blocked BEFORE pinnedTls/bearer resolution
        // (never falling back to plaintext HTTP even if the pin is already deleted).
        const removingStore = Layer.mock(Persistence.ConnectionTargetStore)({
          listRemoving: Effect.succeed([ENVIRONMENT_ID]),
        });
        const layerRemoving = yield* makeDependencies({
          credentials: [["lan-1", new BearerConnectionCredential({ token: "legacy-bearer" })]],
          authorizeBearer: () => Effect.die("must not connect a removing environment"),
          pinnedTls: {
            getPosture: () => Effect.succeed(null),
            ensureForward: () => Effect.die("must not probe a removing environment"),
          },
          targetStore: removingStore,
        });
        const brokerRemoving = yield* ConnectionResolver.ConnectionResolver.pipe(
          Effect.provide(layerRemoving),
        );
        const removingErr = yield* Effect.flip(brokerRemoving.prepare(entry));
        expect(removingErr._tag).toBe("ConnectionBlockedError");

        const failingRemovingStore = Layer.mock(Persistence.ConnectionTargetStore)({
          listRemoving: Effect.fail(
            new Persistence.ConnectionPersistenceError({
              operation: "list-targets",
              message: "catalog unreadable",
            }),
          ),
        });
        const layerFailingRemoving = yield* makeDependencies({
          credentials: [["lan-1", new BearerConnectionCredential({ token: "legacy-bearer" })]],
          authorizeBearer: () => Effect.die("must not connect when listRemoving fails"),
          pinnedTls: {
            getPosture: () => Effect.succeed(null),
            ensureForward: () => Effect.die("must not probe when listRemoving fails"),
          },
          targetStore: failingRemovingStore,
        });
        const brokerFailingRemoving = yield* ConnectionResolver.ConnectionResolver.pipe(
          Effect.provide(layerFailingRemoving),
        );
        const storeErr = yield* Effect.flip(brokerFailingRemoving.prepare(entry));
        expect(storeErr._tag).toBe("ConnectionBlockedError");

        // 7. R15-B2: Removal starting mid-flight while getPosture or ensureForward (old_server) is
        // in flight blocks BOTH prepareForUpdate and prepare before calling authorizeBearer.
        const removingListRef = yield* Ref.make<ReadonlyArray<EnvironmentId>>([]);
        const postureEntered = yield* Deferred.make<void>();
        const releasePosture = yield* Deferred.make<void>();
        let bearerAuthCalls = 0;
        let ensureForwardCalls = 0;
        const dynamicRemovingStore = Layer.mock(Persistence.ConnectionTargetStore)({
          listRemoving: Ref.get(removingListRef),
        });
        const layerInFlightPosture = yield* makeDependencies({
          credentials: [["lan-1", new BearerConnectionCredential({ token: "legacy-bearer" })]],
          authorizeBearer: () =>
            Effect.sync(() => {
              bearerAuthCalls += 1;
            }).pipe(Effect.andThen(Effect.die("must not authorize a removing environment"))),
          pinnedTls: {
            getPosture: () =>
              Deferred.succeed(postureEntered, undefined).pipe(
                Effect.andThen(Deferred.await(releasePosture)),
                Effect.as(null),
              ),
            ensureForward: () =>
              Effect.sync(() => {
                ensureForwardCalls += 1;
              }).pipe(
                Effect.andThen(
                  Effect.fail(
                    new ConnectionBlockedError({
                      reason: "configuration",
                      detail: "old server",
                      failureCause: "pinned_tls_old_server",
                    }),
                  ),
                ),
              ),
          },
          targetStore: dynamicRemovingStore,
        });
        const brokerInFlightPosture = yield* ConnectionResolver.ConnectionResolver.pipe(
          Effect.provide(layerInFlightPosture),
        );
        const updateFiber = yield* Effect.forkChild(brokerInFlightPosture.prepareForUpdate(entry), {
          startImmediately: true,
        });
        yield* Deferred.await(postureEntered);
        yield* Ref.set(removingListRef, [ENVIRONMENT_ID]);
        yield* Deferred.succeed(releasePosture, undefined);
        const updateErr = yield* Fiber.join(updateFiber).pipe(Effect.flip);
        expect(updateErr._tag).toBe("ConnectionBlockedError");
        expect(ensureForwardCalls).toBe(0);
        expect(bearerAuthCalls).toBe(0);

        // Also when removal starts while ensureForward is returning pinned_tls_old_server.
        yield* Ref.set(removingListRef, []);
        const forwardEntered = yield* Deferred.make<void>();
        const releaseForward = yield* Deferred.make<void>();
        const layerInFlightForward = yield* makeDependencies({
          credentials: [["lan-1", new BearerConnectionCredential({ token: "legacy-bearer" })]],
          authorizeBearer: () =>
            Effect.sync(() => {
              bearerAuthCalls += 1;
            }).pipe(Effect.andThen(Effect.die("must not fall back to plaintext HTTP"))),
          pinnedTls: {
            getPosture: () => Effect.succeed(null),
            ensureForward: () =>
              Deferred.succeed(forwardEntered, undefined).pipe(
                Effect.andThen(Deferred.await(releaseForward)),
                Effect.andThen(
                  Effect.fail(
                    new ConnectionBlockedError({
                      reason: "configuration",
                      detail: "old server",
                      failureCause: "pinned_tls_old_server",
                    }),
                  ),
                ),
              ),
          },
          targetStore: dynamicRemovingStore,
        });
        const brokerInFlightForward = yield* ConnectionResolver.ConnectionResolver.pipe(
          Effect.provide(layerInFlightForward),
        );
        const prepareFiber = yield* Effect.forkChild(brokerInFlightForward.prepare(entry), {
          startImmediately: true,
        });
        yield* Deferred.await(forwardEntered);
        yield* Ref.set(removingListRef, [ENVIRONMENT_ID]);
        yield* Deferred.succeed(releaseForward, undefined);
        const prepareErr = yield* Fiber.join(prepareFiber).pipe(Effect.flip);
        expect(prepareErr._tag).toBe("ConnectionBlockedError");
        expect(bearerAuthCalls).toBe(0);

        // 8. Loopback HTTP routes pin via pinnedTls; SSH tunnels already pinned by
        // ensureSshEnvironment (pinnedTls: true) avoid double-wrapping, while legacy SSH
        // bootstraps with an existing stored pin fail closed without falling back.
        const loopbackTarget = new BearerConnectionTarget({
          environmentId: ENVIRONMENT_ID,
          label: "Loopback Box",
          connectionId: "loopback-1",
        });
        const loopbackProfile = new BearerConnectionProfile({
          connectionId: "loopback-1",
          environmentId: ENVIRONMENT_ID,
          label: "Loopback Box",
          httpBaseUrl: "http://127.0.0.1:4773",
          wsBaseUrl: "ws://127.0.0.1:4773",
        });
        const sshTarget = new SshConnectionTarget({
          environmentId: ENVIRONMENT_ID,
          label: "SSH Box",
          connectionId: "ssh-pin-1",
        });
        const sshProfile = new SshConnectionProfile({
          connectionId: "ssh-pin-1",
          environmentId: ENVIRONMENT_ID,
          label: "SSH Box",
          target: { alias: "devbox", hostname: "example.com", username: "dev", port: 22 },
        });
        const pinnedRemoteUrls: Array<string> = [];
        const authorizedUrls: Array<string> = [];
        let sshBootstrapPinned = true;
        let storedSshPosture: DesktopPinnedTlsPosture | null = null;
        const layerLoopbackPin = yield* makeDependencies({
          credentials: [
            ["loopback-1", new BearerConnectionCredential({ token: "loopback-bearer" })],
            ["ssh-pin-1", new BearerConnectionCredential({ token: "ssh-bearer" })],
            ["local:wsl:Ubuntu", new BearerConnectionCredential({ token: "wsl-local-bearer" })],
          ],
          prepareSsh: (input) =>
            Effect.succeed({
              bootstrap: {
                target: input.target,
                httpBaseUrl: sshBootstrapPinned
                  ? "http://127.0.0.1:48888"
                  : "http://127.0.0.1:4010",
                wsBaseUrl: sshBootstrapPinned ? "ws://127.0.0.1:48888" : "ws://127.0.0.1:4010",
                pairingToken: null,
                ...(sshBootstrapPinned ? { pinnedTls: true } : {}),
              },
              bearerToken: input.bearerToken ?? "ssh-bearer",
            }),
          authorizeBearer: (input) =>
            Effect.sync(() => {
              authorizedUrls.push(input.httpBaseUrl);
              return {
                environmentId: input.expectedEnvironmentId,
                label: "Pinned Box",
                httpBaseUrl: input.httpBaseUrl,
                socketUrl: `${input.wsBaseUrl}/ws?wsTicket=pinned`,
                httpAuthorization: { _tag: "Bearer" as const, token: input.bearerToken },
              };
            }),
          pinnedTls: {
            getPosture: () => Effect.succeed(storedSshPosture),
            ensureForward: (input) => {
              pinnedRemoteUrls.push(input.remoteHttpBaseUrl);
              return Effect.succeed({
                localHttpBaseUrl: "http://127.0.0.1:47777",
                localWsBaseUrl: "ws://127.0.0.1:47777",
                posture: { mode: "pinned", alg: "ml-dsa-65", pqKem: true, pin: "sha256:loop" },
              });
            },
          },
        });
        const brokerLoopback = yield* ConnectionResolver.ConnectionResolver.pipe(
          Effect.provide(layerLoopbackPin),
        );
        const preparedLoopback = yield* brokerLoopback.prepare(
          catalogEntry(loopbackTarget, Option.some(loopbackProfile)),
        );
        expect(preparedLoopback.target._tag).toBe("PinnedTlsConnectionTarget");
        expect(preparedLoopback.httpBaseUrl).toBe("http://127.0.0.1:47777");

        // Pre-pinned SSH bootstrap passes straight through without double-wrapping.
        const preparedSshPinned = yield* brokerLoopback.prepare(
          catalogEntry(sshTarget, Option.some(sshProfile)),
        );
        expect(preparedSshPinned.target._tag).toBe("SshConnectionTarget");
        expect(preparedSshPinned.httpBaseUrl).toBe("http://127.0.0.1:48888");
        expect(pinnedRemoteUrls).toEqual(["http://127.0.0.1:4773"]);

        // Desktop-managed local/WSL backends (`local:*`) already run behind DesktopBackendPool's
        // ephemeral pinned TLS forward and must not be double-wrapped or stored in DesktopPinnedTlsStore.
        const localWslTarget = new BearerConnectionTarget({
          environmentId: ENVIRONMENT_ID,
          label: "WSL (Ubuntu)",
          connectionId: "local:wsl:Ubuntu",
        });
        const localWslProfile = new BearerConnectionProfile({
          connectionId: "local:wsl:Ubuntu",
          environmentId: ENVIRONMENT_ID,
          label: "WSL (Ubuntu)",
          httpBaseUrl: "http://127.0.0.1:49999",
          wsBaseUrl: "ws://127.0.0.1:49999",
        });
        const preparedLocalWsl = yield* brokerLoopback.prepare(
          catalogEntry(localWslTarget, Option.some(localWslProfile)),
        );
        expect(preparedLocalWsl.target._tag).toBe("BearerConnectionTarget");
        expect(preparedLocalWsl.httpBaseUrl).toBe("http://127.0.0.1:49999");
        expect(pinnedRemoteUrls).toEqual(["http://127.0.0.1:4773"]);

        // Unpinned SSH bootstrap when a stored pin already exists fails closed (never downgrades
        // to plaintext and never calls pinnedTls.ensureForward for SSH).
        sshBootstrapPinned = false;
        storedSshPosture = { mode: "pinned", alg: "p256", pqKem: true, pin: "sha256:saved" };
        const downgradeErr = yield* brokerLoopback
          .prepare(catalogEntry(sshTarget, Option.some(sshProfile)))
          .pipe(Effect.flip);
        expect(downgradeErr._tag).toBe("ConnectionBlockedError");
        expect(pinnedRemoteUrls).toEqual(["http://127.0.0.1:4773"]);
        expect(authorizedUrls).toEqual([
          "http://127.0.0.1:47777",
          "http://127.0.0.1:48888",
          "http://127.0.0.1:49999",
        ]);
      }),
  );
});
