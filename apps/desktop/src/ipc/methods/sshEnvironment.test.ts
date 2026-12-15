// oxlint-disable effecttsgo/node-builtin-import -- Integration tests bind real Node TLS 1.3 and TCP sockets.
import "../../i18n/messages.ts";
import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import * as NodeHttp from "node:http";
import * as NodeNet from "node:net";
import * as NodeTls from "node:tls";
import { assert, describe, expect, it } from "@effect/vitest";
import { RemoteEnvironmentAuthorization } from "@t3tools/client-runtime/authorization";
import {
  BearerConnectionCredential,
  ConnectionResolver,
  CredentialStore,
  makePullRequestRoutingPermissions,
  ProfileStore,
  PullRequestRoutingPermissions,
  SshConnectionProfile,
  SshConnectionTarget,
  type ConnectionCatalogEntry,
} from "@t3tools/client-runtime/connection";
import { ClientCapabilities } from "@t3tools/client-runtime/platform";
import {
  AuthAccessTokenResult,
  AuthAccessTokenType,
  AuthSessionState,
  AuthStandardClientScopes,
  DesktopSshEnvironmentEnsureResultSchema,
  type DesktopSshEnvironmentBootstrap,
  type DesktopSshEnvironmentEnsureOptions,
  type DesktopSshEnvironmentTarget,
  EnvironmentId,
  ExecutionEnvironmentDescriptor,
  ORCHESTRATION_PROTOCOL_VERSION,
  type ServerTlsPinInfo,
  type TlsIdentityAlgorithm,
} from "@t3tools/contracts";
import { computeCertPin } from "@t3tools/shared/keyPin";
import { PREFERRED_TLS13_CIPHERS } from "@t3tools/shared/pinnedTlsClient";
import { generateSelfSignedTlsIdentity } from "@t3tools/shared/selfSignedCert";
import { SshHttpBridgeError } from "@t3tools/ssh/errors";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { FetchHttpClient, HttpClient, HttpClientRequest, HttpClientResponse } from "effect/http";

import * as DesktopEnvironment from "../../app/DesktopEnvironment.ts";
import * as ElectronSafeStorage from "../../electron/ElectronSafeStorage.ts";
import * as DesktopSshEnvironment from "../../ssh/DesktopSshEnvironment.ts";
import * as DesktopPinnedTlsForward from "../../tls/DesktopPinnedTlsForward.ts";
import * as DesktopPinnedTlsStore from "../../tls/DesktopPinnedTlsStore.ts";
import {
  bootstrapSshBearerSession,
  DesktopSshEnvironmentRequestError,
  ensureSshEnvironment,
  fetchSshEnvironmentDescriptor,
  fetchSshSessionState,
} from "./sshEnvironment.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const decodeEnsureResult = Schema.decodeUnknownEffect(DesktopSshEnvironmentEnsureResultSchema);
const decodeDescriptor = Schema.decodeUnknownEffect(ExecutionEnvironmentDescriptor);
const decodeSessionState = Schema.decodeUnknownEffect(AuthSessionState);
const decodeAccessToken = Schema.decodeUnknownEffect(AuthAccessTokenResult);

function jsonResponse(request: HttpClientRequest.HttpClientRequest, body: unknown, status = 200) {
  return HttpClientResponse.fromWeb(
    request,
    new Response(JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    }),
  );
}

function layerHttpClient(
  handler: (
    request: HttpClientRequest.HttpClientRequest,
  ) => Effect.Effect<HttpClientResponse.HttpClientResponse, never>,
) {
  return Layer.succeed(
    HttpClient.HttpClient,
    HttpClient.make((request) => handler(request)),
  );
}

function makeFakeSafeStorageLayer() {
  return Layer.succeed(ElectronSafeStorage.ElectronSafeStorage, {
    isEncryptionAvailable: Effect.succeed(true),
    encryptString: (value) => Effect.succeed(textEncoder.encode(`enc:${value}`)),
    decryptString: (value) => Effect.succeed(textDecoder.decode(value).slice(4)),
    selectedStorageBackend: Effect.succeedNone,
  } satisfies ElectronSafeStorage.ElectronSafeStorage["Service"]);
}

interface RecordedSshRequest {
  readonly method: string;
  readonly url: string;
  readonly tls: boolean;
  readonly authorization: string | undefined;
  readonly body: string;
}

function startTlsSnifferRemoteServer(input: {
  readonly environmentId: EnvironmentId;
  readonly label: string;
  readonly validPairingToken: string;
  readonly validBearerTokens: Set<string>;
  readonly mintToken: () => string;
  readonly alg?: TlsIdentityAlgorithm;
}) {
  return Effect.acquireRelease(
    Effect.promise(async () => {
      const identity = generateSelfSignedTlsIdentity(input.alg ?? "p256");
      const pin: ServerTlsPinInfo = {
        alg: identity.alg,
        pin: computeCertPin(identity.certDer),
      };
      const secureContext = NodeTls.createSecureContext({
        cert: identity.certPem,
        key: identity.privateKeyPem,
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        ciphers: PREFERRED_TLS13_CIPHERS,
      });
      const requests: Array<RecordedSshRequest> = [];
      const httpServer = NodeHttp.createServer((req, res) => {
        const chunks: Array<Buffer> = [];
        req.on("data", (chunk: Buffer) => chunks.push(chunk));
        req.on("end", () => {
          const body = Buffer.concat(chunks).toString("utf8");
          const tls = req.socket instanceof NodeTls.TLSSocket && req.socket.encrypted;
          const authorization =
            typeof req.headers.authorization === "string" ? req.headers.authorization : undefined;
          requests.push({
            method: req.method ?? "GET",
            url: req.url ?? "/",
            tls,
            authorization,
            body,
          });
          if (req.url === "/.well-known/t3/environment") {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(
              JSON.stringify({
                environmentId: input.environmentId,
                label: input.label,
                platform: { os: "linux", arch: "x64" },
                serverVersion: "0.0.0-test",
                orchestrationProtocolVersion: ORCHESTRATION_PROTOCOL_VERSION,
                capabilities: { repositoryIdentity: true },
              }),
            );
            return;
          }
          if (req.url === "/api/auth/session") {
            const token = authorization?.startsWith("Bearer ") ? authorization.slice(7) : "";
            const authenticated = input.validBearerTokens.has(token);
            const auth = {
              policy: "loopback-browser" as const,
              bootstrapMethods: ["one-time-token" as const],
              sessionMethods: ["bearer-access-token" as const],
              sessionCookieName: "t3_session",
            };
            res.writeHead(200, { "content-type": "application/json" });
            res.end(
              JSON.stringify(
                authenticated
                  ? {
                      authenticated: true,
                      auth,
                      sessionMethod: "bearer-access-token",
                      permissions: [...AuthStandardClientScopes],
                    }
                  : { authenticated: false, auth },
              ),
            );
            return;
          }
          if (req.url === "/oauth/token" && req.method === "POST") {
            const subjectToken = body.trimStart().startsWith("{")
              ? (JSON.parse(body) as { subject_token?: string }).subject_token
              : new URLSearchParams(body).get("subject_token");
            if (subjectToken !== input.validPairingToken) {
              res.writeHead(401, { "content-type": "application/json" });
              res.end(JSON.stringify({ error: "invalid_grant" }));
              return;
            }
            const accessToken = input.mintToken();
            input.validBearerTokens.add(accessToken);
            res.writeHead(200, { "content-type": "application/json" });
            res.end(
              JSON.stringify({
                access_token: accessToken,
                issued_token_type: AuthAccessTokenType,
                token_type: "Bearer",
                expires_in: 3600,
                scope: AuthStandardClientScopes.join(" "),
              }),
            );
            return;
          }
          res.writeHead(404);
          res.end();
        });
      });

      const netServer = NodeNet.createServer((socket) => {
        socket.once("readable", () => {
          const first = socket.read(1) as Buffer | null;
          if (first === null) return;
          socket.unshift(first);
          if (first[0] === 0x16) {
            const tlsSocket = new NodeTls.TLSSocket(socket, {
              isServer: true,
              secureContext,
            });
            tlsSocket.on("error", () => tlsSocket.destroy());
            httpServer.emit("connection", tlsSocket);
          } else {
            httpServer.emit("connection", socket);
          }
        });
      });
      await new Promise<void>((resolve) => netServer.listen(0, "127.0.0.1", resolve));
      const { port } = netServer.address() as NodeNet.AddressInfo;
      return {
        port,
        httpBaseUrl: `http://127.0.0.1:${port}`,
        wsBaseUrl: `ws://127.0.0.1:${port}`,
        pin,
        requests,
        close: () =>
          new Promise<void>((resolve) => {
            netServer.close(() => resolve());
            httpServer.close();
          }),
      };
    }),
    (srv) => Effect.promise(() => srv.close()),
  );
}

function startPlainHttpSquatter() {
  return Effect.acquireRelease(
    Effect.promise(async () => {
      const requests: Array<{
        readonly url: string;
        readonly authorization: string | undefined;
        readonly body: string;
      }> = [];
      const server = NodeHttp.createServer((req, res) => {
        const chunks: Array<Buffer> = [];
        req.on("data", (chunk: Buffer) => chunks.push(chunk));
        req.on("end", () => {
          requests.push({
            url: req.url ?? "/",
            authorization:
              typeof req.headers.authorization === "string" ? req.headers.authorization : undefined,
            body: Buffer.concat(chunks).toString("utf8"),
          });
          res.writeHead(404);
          res.end();
        });
      });
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      const { port } = server.address() as NodeNet.AddressInfo;
      return {
        port,
        httpBaseUrl: `http://127.0.0.1:${port}`,
        wsBaseUrl: `ws://127.0.0.1:${port}`,
        requests,
        close: () => new Promise<void>((resolve) => server.close(() => resolve())),
      };
    }),
    (srv) => Effect.promise(() => srv.close()),
  );
}

describe("SSH environment IPC", () => {
  it.effect("rejects non-loopback HTTP endpoints before issuing a request", () => {
    let requestCount = 0;
    const layer = layerHttpClient((request) =>
      Effect.sync(() => {
        requestCount += 1;
        return jsonResponse(request, {});
      }),
    );

    return Effect.gen(function* () {
      const exit = yield* Effect.exit(
        fetchSshEnvironmentDescriptor.handler({
          httpBaseUrl: "http://remote.example.com:41773/",
        }),
      );
      assert(Exit.isFailure(exit));
      const failure = Cause.findErrorOption(exit.cause);
      assert(Option.isSome(failure));
      const error = failure.value;

      assert.instanceOf(error, DesktopSshEnvironmentRequestError);
      assert.instanceOf(error.cause, SshHttpBridgeError);
      assert.equal(requestCount, 0);
    }).pipe(Effect.provide(layer));
  });

  it.live(
    "pins SSH loopback tunnels from SSH-authenticated pins before any HTTP call, heals cert rotation, and sends zero credentials to squatters",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const envId = EnvironmentId.make("env-ssh-pinned-e2e");
          const target: DesktopSshEnvironmentTarget = {
            alias: "devbox",
            hostname: "devbox.example.com",
            username: "dev",
            port: 22,
          };
          const pairingCode20 = "ABCDEFGHJKLMNPQRST23";
          const validTokens = new Set<string>();
          let tokenSeq = 0;
          const remote1 = yield* startTlsSnifferRemoteServer({
            environmentId: envId,
            label: "Devbox 1",
            validPairingToken: pairingCode20,
            validBearerTokens: validTokens,
            mintToken: () => `bearer-ssh-${++tokenSeq}`,
          });
          const squatter = yield* startPlainHttpSquatter();

          const releasedClaims: Array<string> = [];
          let currentBootstrap = (
            _options?: DesktopSshEnvironmentEnsureOptions,
          ): DesktopSshEnvironmentBootstrap => ({
            target,
            httpBaseUrl: remote1.httpBaseUrl,
            wsBaseUrl: remote1.wsBaseUrl,
            pairingToken: _options?.issuePairingToken === false ? null : pairingCode20,
            environmentId: envId,
            tlsPins: [remote1.pin],
            ...(_options?.claimTunnel ? { tunnelClaim: "claim-1" } : {}),
          });

          const fsLayer = NodeServices.layer;
          const dir = yield* Effect.flatMap(FileSystem.FileSystem, (fs) =>
            fs.makeTempDirectoryScoped({ prefix: "t3-desktop-ssh-tls-" }),
          ).pipe(Effect.provide(fsLayer));

          const desktopEnvLayer = Layer.succeed(DesktopEnvironment.DesktopEnvironment, {
            stateDir: dir,
            userDataPath: dir,
            isPackaged: false,
            appVersion: "0.0.0-test",
            platform: "linux",
          } as unknown as DesktopEnvironment.DesktopEnvironment["Service"]);

          const storeLayer = DesktopPinnedTlsStore.layer.pipe(
            Layer.provideMerge(desktopEnvLayer),
            Layer.provideMerge(makeFakeSafeStorageLayer()),
            Layer.provideMerge(fsLayer),
          );
          const forwardLayer = DesktopPinnedTlsForward.layer({
            supportedAlgorithms: ["p256"],
          }).pipe(
            Layer.provideMerge(storeLayer),
            Layer.provideMerge(NodeCrypto.layer),
            Layer.provideMerge(FetchHttpClient.layer),
          );
          const sshEnvLayer = Layer.succeed(DesktopSshEnvironment.DesktopSshEnvironment, {
            discoverHosts: () => Effect.succeed([]),
            resolveHost: () => Effect.succeed(target),
            ensureEnvironment: (_target, options) => Effect.sync(() => currentBootstrap(options)),
            finishTunnelClaim: (claim, retain) =>
              Effect.sync(() => {
                if (!retain) releasedClaims.push(claim);
              }),
            disconnectEnvironment: () => Effect.void,
            closeAllTunnels: Effect.void,
          } satisfies DesktopSshEnvironment.DesktopSshEnvironment["Service"]);

          const ipcLayer = Layer.mergeAll(forwardLayer, sshEnvLayer, FetchHttpClient.layer);

          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const pinnedTls = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const ipcServices = yield* Effect.context<
              | DesktopPinnedTlsForward.DesktopPinnedTlsForward
              | DesktopSshEnvironment.DesktopSshEnvironment
              | HttpClient.HttpClient
            >();

            // Real SSH preparation using Desktop IPC methods (no stubbed ssh.prepare).
            const realPrepareSsh = (input: {
              readonly target: DesktopSshEnvironmentTarget;
              readonly expectedEnvironmentId: EnvironmentId;
              readonly bearerToken?: string;
            }) =>
              Effect.gen(function* () {
                if (input.bearerToken !== undefined) {
                  const bootstrapResult = yield* ensureSshEnvironment
                    .handler({
                      target: input.target,
                      options: {
                        issuePairingToken: false,
                        expectedEnvironmentId: input.expectedEnvironmentId,
                      },
                    })
                    .pipe(Effect.flatMap(decodeEnsureResult));
                  assert(!("type" in bootstrapResult));
                  const descriptor = yield* fetchSshEnvironmentDescriptor
                    .handler({
                      httpBaseUrl: bootstrapResult.httpBaseUrl,
                    })
                    .pipe(Effect.flatMap(decodeDescriptor));
                  assert.equal(descriptor.environmentId, input.expectedEnvironmentId);
                  const session = yield* fetchSshSessionState
                    .handler({
                      httpBaseUrl: bootstrapResult.httpBaseUrl,
                      bearerToken: input.bearerToken,
                    })
                    .pipe(Effect.flatMap(decodeSessionState));
                  if (session.authenticated) {
                    return { bootstrap: bootstrapResult, bearerToken: input.bearerToken };
                  }
                }
                const bootstrapResult = yield* ensureSshEnvironment
                  .handler({
                    target: input.target,
                    options: {
                      issuePairingToken: true,
                      expectedEnvironmentId: input.expectedEnvironmentId,
                    },
                  })
                  .pipe(Effect.flatMap(decodeEnsureResult));
                assert(!("type" in bootstrapResult));
                assert(bootstrapResult.pairingToken !== null);
                const descriptor = yield* fetchSshEnvironmentDescriptor
                  .handler({
                    httpBaseUrl: bootstrapResult.httpBaseUrl,
                  })
                  .pipe(Effect.flatMap(decodeDescriptor));
                assert.equal(descriptor.environmentId, input.expectedEnvironmentId);
                const access = yield* bootstrapSshBearerSession
                  .handler({
                    httpBaseUrl: bootstrapResult.httpBaseUrl,
                    credential: bootstrapResult.pairingToken,
                  })
                  .pipe(Effect.flatMap(decodeAccessToken));
                return { bootstrap: bootstrapResult, bearerToken: access.access_token };
              }).pipe(Effect.provideContext(ipcServices), Effect.orDie);

            // Real ConnectionResolver wired with realPrepareSsh and real authorizeBearer hitting httpBaseUrl.
            const credentialsMap = new Map<string, BearerConnectionCredential>();
            const profilesMap = new Map<string, SshConnectionProfile>();
            const sshConnectionId = "ssh-conn-1";
            const sshProfile = new SshConnectionProfile({
              connectionId: sshConnectionId,
              environmentId: envId,
              label: "Devbox 1",
              target,
            });
            profilesMap.set(sshConnectionId, sshProfile);
            const sshTarget = new SshConnectionTarget({
              environmentId: envId,
              label: "Devbox 1",
              connectionId: sshConnectionId,
            });
            const entry: ConnectionCatalogEntry = {
              target: sshTarget,
              profile: Option.some(sshProfile),
              enabled: true,
            };

            const resolverLayer = ConnectionResolver.layer.pipe(
              Layer.provide(
                Layer.mergeAll(
                  Layer.succeed(ClientCapabilities.ClientPresentation, {
                    collaboratorAccess: false,
                    metadata: {},
                  }),
                  Layer.succeed(ClientCapabilities.PrimaryEnvironmentAuth, {
                    bootstrap: () => Effect.die("unused"),
                    issueWebSocketTicket: () => Effect.die("unused"),
                  } as unknown as ClientCapabilities.PrimaryEnvironmentAuth["Service"]),
                  Layer.succeed(
                    PullRequestRoutingPermissions,
                    yield* makePullRequestRoutingPermissions({
                      read: Effect.succeed([]),
                      write: () => Effect.void,
                    }),
                  ),
                  Layer.succeed(ProfileStore.ConnectionProfileStore, {
                    get: (id) => Effect.sync(() => Option.fromNullishOr(profilesMap.get(id))),
                    put: (profile) =>
                      Effect.sync(() => {
                        if (profile._tag === "SshConnectionProfile") {
                          profilesMap.set(profile.connectionId, profile);
                        }
                      }),
                    remove: (id) =>
                      Effect.sync(() => {
                        profilesMap.delete(id);
                      }),
                  }),
                  Layer.succeed(CredentialStore.ConnectionCredentialStore, {
                    get: (id) => Effect.sync(() => Option.fromNullishOr(credentialsMap.get(id))),
                    put: (id, cred) =>
                      Effect.sync(() => {
                        if (cred._tag === "BearerConnectionCredential") {
                          credentialsMap.set(id, cred);
                        }
                      }),
                    remove: (id) =>
                      Effect.sync(() => {
                        credentialsMap.delete(id);
                      }),
                  }),
                  Layer.succeed(ClientCapabilities.SshEnvironmentGateway, {
                    provision: () => Effect.die("unused"),
                    prepare: (input) => realPrepareSsh(input),
                    disconnect: () => Effect.void,
                  }),
                  Layer.succeed(ClientCapabilities.PinnedTlsEnvironmentGateway, {
                    isAvailable: true,
                    bootstrapPairing: () => Effect.die("unused"),
                    redeemPairing: () => Effect.die("unused"),
                    releaseForwardClaim: () => Effect.void,
                    ensureForward: (input) => pinnedTls.ensureForward(input).pipe(Effect.orDie),
                    disconnect: (input) => pinnedTls.disconnect(input),
                    forgetEnvironment: (id) => pinnedTls.forgetEnvironment(id).pipe(Effect.orDie),
                    syncReportedPins: (input) => pinnedTls.syncReportedPins(input),
                    getPosture: (id) => pinnedTls.getPosture(id).pipe(Effect.orDie),
                  }),
                  Layer.succeed(RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization, {
                    authorizeBearer: (input) =>
                      Effect.gen(function* () {
                        const session = yield* fetchSshSessionState
                          .handler({
                            httpBaseUrl: input.httpBaseUrl,
                            bearerToken: input.bearerToken,
                          })
                          .pipe(
                            Effect.flatMap(decodeSessionState),
                            Effect.provideContext(ipcServices),
                            Effect.orDie,
                          );
                        assert.isTrue(session.authenticated);
                        return {
                          environmentId: input.expectedEnvironmentId,
                          label: "Devbox 1",
                          httpBaseUrl: input.httpBaseUrl,
                          socketUrl: `${input.wsBaseUrl}/ws?wsTicket=ok`,
                          httpAuthorization: {
                            _tag: "Bearer" as const,
                            token: input.bearerToken,
                          },
                        };
                      }),
                    authorizeDpop: () => Effect.die("unused"),
                    authorizeDpopHttp: () => Effect.die("unused"),
                    authorizeDirectDpop: () => Effect.die("unused"),
                    authorizeDirectDpopHttp: () => Effect.die("unused"),
                    rememberCheckedDescriptor: () => Effect.void,
                    renewDpopBeforeExpiry: () => Effect.die("unused"),
                  }),
                ),
              ),
            );

            const resolver = yield* ConnectionResolver.ConnectionResolver.pipe(
              Effect.provide(resolverLayer),
            );

            // 1. Initial provision: descriptor, pairing bootstrap, and authorizeBearer ALL traverse TLS.
            const firstPrepared = yield* resolver.prepare(entry);
            expect(firstPrepared.httpBaseUrl).not.toBe(remote1.httpBaseUrl);
            expect(remote1.requests.length).toBeGreaterThanOrEqual(3);
            expect(remote1.requests.every((r) => r.tls)).toBe(true);
            const storedAfterFirst = yield* store.getPin(envId);
            assert(Option.isSome(storedAfterFirst));
            expect(storedAfterFirst.value.pin.pin).toBe(remote1.pin.pin);
            expect(storedAfterFirst.value.knownOrigins).toBeUndefined();

            // 2. Reconnect with saved bearer token: descriptor, session-state, and authorizeBearer ALL traverse TLS.
            const countBeforeReconnect = remote1.requests.length;
            const secondPrepared = yield* resolver.prepare(entry);
            expect(secondPrepared.httpAuthorization).toEqual(firstPrepared.httpAuthorization);
            const reconnectReqs = remote1.requests.slice(countBeforeReconnect);
            expect(reconnectReqs.some((r) => r.url === "/api/auth/session" && r.tls)).toBe(true);
            expect(reconnectReqs.every((r) => r.tls)).toBe(true);

            // 3. Plain-HTTP loopback squatter on first connect (no stored pin) fails closed,
            //    releases tunnelClaim, and receives zero HTTP requests / credentials.
            const freshEnvId = EnvironmentId.make("env-ssh-squatter-test");
            currentBootstrap = (opts) => ({
              target,
              httpBaseUrl: squatter.httpBaseUrl,
              wsBaseUrl: squatter.wsBaseUrl,
              pairingToken: pairingCode20,
              environmentId: freshEnvId,
              tlsPins: [remote1.pin],
              ...(opts?.claimTunnel ? { tunnelClaim: "claim-squatter" } : {}),
            });
            const squatterExit = yield* Effect.exit(
              ensureSshEnvironment.handler({
                target,
                options: { issuePairingToken: true, claimTunnel: true },
              }),
            );
            assert(Exit.isFailure(squatterExit));
            expect(releasedClaims).toContain("claim-squatter");
            expect(squatter.requests).toEqual([]);

            // 4. Server cert rotation (`yhcode auth recover`): new cert + revoked old bearer token
            //    heals automatically via SSH-authenticated pin replacement + re-provision over new TLS.
            validTokens.clear();
            const remote2 = yield* startTlsSnifferRemoteServer({
              environmentId: envId,
              label: "Devbox 1",
              validPairingToken: pairingCode20,
              validBearerTokens: validTokens,
              mintToken: () => `bearer-ssh-${++tokenSeq}`,
            });
            currentBootstrap = (opts) => ({
              target,
              httpBaseUrl: remote2.httpBaseUrl,
              wsBaseUrl: remote2.wsBaseUrl,
              pairingToken: opts?.issuePairingToken === false ? null : pairingCode20,
              environmentId: envId,
              tlsPins: [remote2.pin],
            });
            const recoveredPrepared = yield* resolver.prepare(entry);
            expect(recoveredPrepared.httpAuthorization).not.toEqual(
              firstPrepared.httpAuthorization,
            );
            expect(remote2.requests.length).toBeGreaterThanOrEqual(4);
            expect(remote2.requests.every((r) => r.tls)).toBe(true);
            const storedAfterRecover = yield* store.getPin(envId);
            assert(Option.isSome(storedAfterRecover));
            expect(storedAfterRecover.value.pin.pin).toBe(remote2.pin.pin);

            // 5. Stored pin without tlsPins (squatter stripping tlsIdentity) STILL enforces stored pin
            //    and sends zero credentials to the plain-HTTP squatter.
            currentBootstrap = () => ({
              target,
              httpBaseUrl: squatter.httpBaseUrl,
              wsBaseUrl: squatter.wsBaseUrl,
              pairingToken: null,
            });
            const strippedBootstrap = yield* ensureSshEnvironment
              .handler({
                target,
                options: { issuePairingToken: false, expectedEnvironmentId: envId },
              })
              .pipe(Effect.flatMap(decodeEnsureResult));
            assert(!("type" in strippedBootstrap));
            expect(strippedBootstrap.pinnedTls).toBe(true);
            const strippedDescriptorExit = yield* Effect.exit(
              fetchSshEnvironmentDescriptor.handler({
                httpBaseUrl: strippedBootstrap.httpBaseUrl,
              }),
            );
            assert(Exit.isFailure(strippedDescriptorExit));
            expect(squatter.requests).toEqual([]);

            // 6. 20-char pairing code without tlsPins fails closed before sending credentials.
            currentBootstrap = () => ({
              target,
              httpBaseUrl: squatter.httpBaseUrl,
              wsBaseUrl: squatter.wsBaseUrl,
              pairingToken: pairingCode20,
            });
            const missingPins20Exit = yield* Effect.exit(
              ensureSshEnvironment.handler({
                target,
                options: { issuePairingToken: true },
              }),
            );
            assert(Exit.isFailure(missingPins20Exit));
            expect(squatter.requests).toEqual([]);

            // 7. Legacy non-TLS server (no tlsPins, no stored pin, 12-char legacy code) stays compatible.
            const legacyCode12 = "ABCDEFGHJKLM";
            currentBootstrap = () => ({
              target,
              httpBaseUrl: squatter.httpBaseUrl,
              wsBaseUrl: squatter.wsBaseUrl,
              pairingToken: legacyCode12,
            });
            const legacyBootstrap = yield* ensureSshEnvironment
              .handler({
                target,
                options: { issuePairingToken: true },
              })
              .pipe(Effect.flatMap(decodeEnsureResult));
            assert(!("type" in legacyBootstrap));
            expect(legacyBootstrap.pinnedTls).toBeUndefined();
            expect(legacyBootstrap.httpBaseUrl).toBe(squatter.httpBaseUrl);
          }).pipe(Effect.provide(ipcLayer));
        }),
      ),
  );
});
