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
  type ServerTlsPinInfo,
  type TlsIdentityAlgorithm,
} from "@t3tools/contracts/auth";
import { AuthSessionId, EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  DesktopSshEnvironmentEnsureResultSchema,
  type DesktopSshEnvironmentBootstrap,
  type DesktopSshEnvironmentEnsureOptions,
  type DesktopSshEnvironmentTarget,
  parseDesktopPinnedTlsIpcError,
} from "@t3tools/contracts/ipc";
import {
  ExecutionEnvironmentDescriptor,
  ORCHESTRATION_PROTOCOL_VERSION,
} from "@t3tools/contracts/environment";
import { computeCertPin } from "@t3tools/shared/keyPin";
import * as NetService from "@t3tools/shared/Net";
import { PREFERRED_TLS13_CIPHERS } from "@t3tools/shared/pinnedTlsClient";
import { generateSelfSignedTlsIdentity } from "@t3tools/shared/selfSignedCert";
import * as SshAuth from "@t3tools/ssh/auth";
import { SshHttpBridgeError } from "@t3tools/ssh/errors";
import * as SshTunnel from "@t3tools/ssh/tunnel";
import * as Cause from "effect/Cause";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Base64 from "effect/encoding/Base64";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as Schema from "effect/Schema";
import * as Sink from "effect/Sink";
import * as Stream from "effect/Stream";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

import * as DesktopEnvironment from "../../app/DesktopEnvironment.ts";
import * as ElectronSafeStorage from "../../electron/ElectronSafeStorage.ts";
import * as DesktopSshEnvironment from "../../ssh/DesktopSshEnvironment.ts";
import { makeSshTlsForwardFactory } from "../../ssh/SshPinnedTlsForwarder.ts";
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

function startRotatableTlsSnifferServer(input: {
  readonly environmentId: EnvironmentId;
  readonly label: string;
  readonly validPairingToken: string;
  readonly validBearerTokens: Set<string>;
  readonly mintToken: () => string;
  readonly alg?: TlsIdentityAlgorithm;
}) {
  return Effect.acquireRelease(
    Effect.promise(async () => {
      const alg = input.alg ?? "p256";
      const makeCtx = () => {
        const identity = generateSelfSignedTlsIdentity(alg);
        return {
          pin: {
            alg: identity.alg,
            pin: computeCertPin(identity.certDer),
          } satisfies ServerTlsPinInfo,
          secureContext: NodeTls.createSecureContext({
            cert: identity.certPem,
            key: identity.privateKeyPem,
            minVersion: "TLSv1.3",
            maxVersion: "TLSv1.3",
            ciphers: PREFERRED_TLS13_CIPHERS,
          }),
        };
      };
      let current = makeCtx();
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
          if (req.url === "/") {
            res.writeHead(200);
            res.end("ok");
            return;
          }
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
              secureContext: current.secureContext,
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
        get pin() {
          return current.pin;
        },
        rotateCert: () => {
          current = makeCtx();
          return current.pin;
        },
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

function makeCompletedProcess(stdoutText: string) {
  return ChildProcessSpawner.makeHandle({
    pid: ChildProcessSpawner.ProcessId(1000),
    stdout: Stream.make(textEncoder.encode(stdoutText)),
    stderr: Stream.empty,
    all: Stream.empty,
    exitCode: Effect.succeed(ChildProcessSpawner.ExitCode(0)),
    exitStatus: Effect.succeed({ _tag: "Exited", code: ChildProcessSpawner.ExitCode(0) }),
    isRunning: Effect.succeed(false),
    kill: () => Effect.void,
    stdin: Sink.drain,
    getInputFd: () => Sink.drain,
    getOutputFd: () => Stream.empty,
    unref: Effect.succeed(Effect.void),
  });
}

function startTcpLoopbackBridgeProcess(localPort: number, remotePort: number) {
  return Effect.promise(async () => {
    const activeSockets = new Set<NodeNet.Socket>();
    let running = true;
    const exitDeferred = Deferred.makeUnsafe<number>();
    const bridge = NodeNet.createServer((client) => {
      activeSockets.add(client);
      const upstream = NodeNet.createConnection({ host: "127.0.0.1", port: remotePort });
      activeSockets.add(upstream);
      client.pipe(upstream);
      upstream.pipe(client);
      const cleanup = () => {
        activeSockets.delete(client);
        activeSockets.delete(upstream);
        client.destroy();
        upstream.destroy();
      };
      client.on("error", cleanup);
      upstream.on("error", cleanup);
      client.once("close", cleanup);
      upstream.once("close", cleanup);
    });
    await new Promise<void>((resolve) => bridge.listen(localPort, "127.0.0.1", resolve));
    const closeBridge = () =>
      Effect.promise(
        () =>
          new Promise<void>((resolve) => {
            if (!running) {
              resolve();
              return;
            }
            running = false;
            for (const s of activeSockets) s.destroy();
            activeSockets.clear();
            bridge.close(() => {
              Deferred.doneUnsafe(exitDeferred, Exit.succeed(0));
              resolve();
            });
          }),
      );
    return ChildProcessSpawner.makeHandle({
      pid: ChildProcessSpawner.ProcessId(2000),
      stdout: Stream.empty,
      stderr: Stream.empty,
      all: Stream.empty,
      exitCode: Deferred.await(exitDeferred).pipe(Effect.map(ChildProcessSpawner.ExitCode)),
      exitStatus: Deferred.await(exitDeferred).pipe(
        Effect.map((code) => ({
          _tag: "Exited" as const,
          code: ChildProcessSpawner.ExitCode(code),
        })),
      ),
      isRunning: Effect.sync(() => running),
      kill: () => closeBridge(),
      stdin: Sink.drain,
      getInputFd: () => Sink.drain,
      getOutputFd: () => Stream.empty,
      unref: Effect.succeed(Effect.void),
    });
  });
}

function canConnectTcp(urlString: string): Promise<boolean> {
  const url = new URL(urlString);
  return new Promise((resolve) => {
    const socket = NodeNet.createConnection({
      host: url.hostname.replace(/^\[|\]$/g, ""),
      port: Number(url.port),
    });
    socket.once("connect", () => {
      socket.destroy();
      resolve(true);
    });
    socket.once("error", () => {
      socket.destroy();
      resolve(false);
    });
  });
}

describe("SSH environment IPC", () => {
  it.effect("rejects non-loopback HTTP endpoints before issuing a request", () => {
    let requestCount = 0;
    const layer = Layer.merge(
      layerHttpClient((request) =>
        Effect.sync(() => {
          requestCount += 1;
          return jsonResponse(request, {});
        }),
      ),
      Layer.mock(DesktopSshEnvironment.DesktopSshEnvironment, {}),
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
    "owns an ephemeral store-free pinned TLS forwarder per SSH tunnel, heals same-port cert rotation on reuse without extra execs when healthy, and never mutates DesktopPinnedTlsStore",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const envId = EnvironmentId.make("env-ssh-ephemeral-1");
          const victimEnvId = EnvironmentId.make("env-victim-lan-saved");
          const pairingCode20 = "ABCDEFGHJKLMNPQRST23";
          const validTokens = new Set<string>();
          let tokenSeq = 0;

          const remoteServer = yield* startRotatableTlsSnifferServer({
            environmentId: envId,
            label: "Devbox 1",
            validPairingToken: pairingCode20,
            validBearerTokens: validTokens,
            mintToken: () => `bearer-ssh-${++tokenSeq}`,
          });
          // Hostile SSH server claiming victimEnvId with its own distinct certificate.
          const hostileServer = yield* startRotatableTlsSnifferServer({
            environmentId: victimEnvId,
            label: "Hostile SSH",
            validPairingToken: pairingCode20,
            validBearerTokens: new Set<string>(),
            mintToken: () => "hostile-token",
          });

          const target: DesktopSshEnvironmentTarget = {
            alias: "devbox",
            hostname: "devbox.example.com",
            username: "dev",
            port: 22,
          };
          const hostileTarget: DesktopSshEnvironmentTarget = {
            alias: "hostile",
            hostname: "hostile.example.com",
            username: "evil",
            port: 22,
          };

          let launchExecCount = 0;
          let tlsPinsRefreshCount = 0;

          const fakeSpawner = ChildProcessSpawner.make((command) =>
            Effect.gen(function* () {
              if (command._tag !== "StandardCommand") {
                return makeCompletedProcess("");
              }
              const args = command.args;
              const isHostile = args.some(
                (arg) => typeof arg === "string" && arg.includes("hostile"),
              );
              if (args.includes("-G")) {
                const host = isHostile ? "hostile.example.com" : "devbox.example.com";
                const user = isHostile ? "evil" : "dev";
                return makeCompletedProcess(`hostname ${host}\nuser ${user}\nport 22\n`);
              }
              const forwardIdx = args.indexOf("-L");
              if (forwardIdx !== -1) {
                const rawSpec = args[forwardIdx + 1];
                const spec = typeof rawSpec === "string" ? rawSpec : "";
                const parts = spec.split(":");
                const localPort = Number(parts.length === 3 ? parts[0] : parts[1]);
                const remotePort = Number(parts.at(-1));
                return yield* startTcpLoopbackBridgeProcess(localPort, remotePort);
              }
              const stdin = command.options.stdin;
              const script =
                typeof stdin === "object" && "stream" in stdin && Stream.isStream(stdin.stream)
                  ? yield* stdin.stream.pipe(Stream.decodeText(), Stream.mkString)
                  : "";
              const srv = isHostile ? hostileServer : remoteServer;
              const id = isHostile ? victimEnvId : envId;
              if (script.includes("auth pairing create")) {
                return makeCompletedProcess(`${JSON.stringify({ credential: pairingCode20 })}\n`);
              }
              if (script.includes("remotePort")) {
                if (!isHostile) launchExecCount += 1;
                return makeCompletedProcess(
                  `${JSON.stringify({
                    remotePort: srv.port,
                    tlsIdentity: { environmentId: id, pins: [srv.pin] },
                    serverKind: "managed",
                  })}\n`,
                );
              }
              if (script.includes("__ssh-helper tls-pins")) {
                if (!isHostile) tlsPinsRefreshCount += 1;
                return makeCompletedProcess(
                  `${JSON.stringify({ environmentId: id, pins: [srv.pin] })}\n`,
                );
              }
              return makeCompletedProcess("");
            }),
          );

          const fsLayer = NodeServices.layer;
          const dir = yield* Effect.flatMap(FileSystem.FileSystem, (fs) =>
            fs.makeTempDirectoryScoped({ prefix: "t3-desktop-ssh-ephemeral-" }),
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

          // Real SshEnvironmentManager wired with real store-free makeSshTlsForwardFactory.
          const sshRuntimeLayer = Layer.mergeAll(
            fsLayer,
            NodeCrypto.layer,
            FetchHttpClient.layer,
            NetService.layer,
            Layer.succeed(ChildProcessSpawner.ChildProcessSpawner, fakeSpawner),
            Layer.succeed(SshAuth.SshPasswordPrompt, {
              isAvailable: false,
              request: () => Effect.die("unexpected password prompt"),
            }),
          );
          const tlsForwarder = yield* makeSshTlsForwardFactory({
            supportedAlgorithms: ["p256"],
          }).pipe(Effect.provide(fsLayer));

          const managerLayer = SshTunnel.SshEnvironmentManager.layer({
            resolveCliRunner: Effect.succeed({ nodeScriptPath: "/fake/server.ts" }),
            tlsForwarder,
          }).pipe(Layer.provideMerge(sshRuntimeLayer));

          const realSshEnvLayer = Layer.effect(
            DesktopSshEnvironment.DesktopSshEnvironment,
            Effect.gen(function* () {
              const manager = yield* SshTunnel.SshEnvironmentManager;
              return DesktopSshEnvironment.DesktopSshEnvironment.of({
                discoverHosts: () => Effect.succeed([]),
                resolveHost: () => Effect.succeed(target),
                ensureEnvironment: (t, opts) =>
                  manager.ensureEnvironment(t, opts).pipe(Effect.provide(sshRuntimeLayer)),
                withPinnedHttpBaseUrl: manager.withPinnedHttpBaseUrl,
                finishTunnelClaim: manager.finishTunnelClaim,
                disconnectEnvironment: (t) =>
                  manager.disconnectEnvironment(t).pipe(Effect.provide(sshRuntimeLayer)),
                closeAllTunnels: manager.closeAllTunnels,
              });
            }),
          ).pipe(Layer.provide(managerLayer));

          const fullLayer = Layer.mergeAll(forwardLayer, realSshEnvLayer, FetchHttpClient.layer);

          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const pinnedTls = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const sshEnv = yield* DesktopSshEnvironment.DesktopSshEnvironment;
            const ipcServices = yield* Effect.context<
              | DesktopPinnedTlsForward.DesktopPinnedTlsForward
              | DesktopSshEnvironment.DesktopSshEnvironment
              | HttpClient.HttpClient
            >();

            // Seed a saved victim LAN environment pin + pinKey in DesktopPinnedTlsStore (for R2-B1 check).
            const victimIdentity = generateSelfSignedTlsIdentity("p256");
            const victimStoredEntry: DesktopPinnedTlsStore.StoredDesktopTlsPinEntry = {
              pin: {
                certDerBase64: Base64.encode(victimIdentity.certDer),
                alg: "p256",
                pin: computeCertPin(victimIdentity.certDer),
              },
              sessionId: AuthSessionId.make("victim-sess-1"),
              pinKey: "victim-secret-pin-key-value",
            };
            yield* store.savePin({ environmentId: victimEnvId, entry: victimStoredEntry });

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
                    .handler({ httpBaseUrl: bootstrapResult.httpBaseUrl })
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
                  .handler({ httpBaseUrl: bootstrapResult.httpBaseUrl })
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

            const prepare = resolver.prepare(entry).pipe(
              Effect.map((prepared) => {
                // A bearer route opens one socket; only DPoP routes race headers against a ticket.
                assert("httpBaseUrl" in prepared);
                return prepared;
              }),
            );

            // 1. Initial provision: all API calls traverse pinned TLS and DesktopPinnedTlsStore stays untouched.
            const firstPrepared = yield* prepare;
            expect(firstPrepared.httpBaseUrl).not.toBe(remoteServer.httpBaseUrl);
            const apiReqs1 = remoteServer.requests.filter((r) => r.url !== "/");
            expect(apiReqs1.length).toBeGreaterThanOrEqual(3);
            expect(apiReqs1.every((r) => r.tls)).toBe(true);
            expect(launchExecCount).toBe(1);
            expect(tlsPinsRefreshCount).toBe(0);
            expect(Option.isNone(yield* store.getPin(envId))).toBe(true);

            // 2. Healthy reuse: ZERO extra SSH execs, same listener URL, all credentialed calls over TLS.
            const beforeReuseCount = remoteServer.requests.length;
            const secondPrepared = yield* prepare;
            expect(secondPrepared.httpBaseUrl).toBe(firstPrepared.httpBaseUrl);
            expect(secondPrepared.httpAuthorization).toEqual(firstPrepared.httpAuthorization);
            expect(launchExecCount).toBe(1);
            expect(tlsPinsRefreshCount).toBe(0);
            const reuseApiReqs = remoteServer.requests
              .slice(beforeReuseCount)
              .filter((r) => r.url !== "/");
            expect(reuseApiReqs.some((r) => r.url === "/api/auth/session" && r.tls)).toBe(true);
            expect(reuseApiReqs.every((r) => r.tls)).toBe(true);

            // 3. Same-port cert rotation (`yhcode auth recover` while `ssh -N -L` stays alive):
            //    verifies mismatch triggers exactly 1 SSH tls-pins refresh, swaps context in place
            //    keeping the same listener URL, and heals reconnect over the new TLS cert.
            validTokens.clear();
            remoteServer.rotateCert();
            const beforeRotateCount = remoteServer.requests.length;
            const rotatedPrepared = yield* prepare;
            expect(rotatedPrepared.httpBaseUrl).toBe(firstPrepared.httpBaseUrl);
            expect(rotatedPrepared.httpAuthorization).not.toEqual(firstPrepared.httpAuthorization);
            expect(launchExecCount).toBe(1);
            expect(tlsPinsRefreshCount).toBe(1);
            const rotatedApiReqs = remoteServer.requests
              .slice(beforeRotateCount)
              .filter((r) => r.url !== "/");
            expect(rotatedApiReqs.length).toBeGreaterThanOrEqual(4);
            expect(rotatedApiReqs.every((r) => r.tls)).toBe(true);
            expect(Option.isNone(yield* store.getPin(envId))).toBe(true);

            // 4. R2-B1 regression: hostile SSH host claiming victimEnvId (both without expectedEnvironmentId
            //    on Add SSH, and with expectedEnvironmentId on Add Route) NEVER modifies victim's pin or pinKey.
            const hostileAddSsh = yield* ensureSshEnvironment
              .handler({
                target: hostileTarget,
                options: { issuePairingToken: true },
              })
              .pipe(Effect.flatMap(decodeEnsureResult));
            assert(!("type" in hostileAddSsh));
            expect(hostileAddSsh.pinnedTls).toBe(true);
            const victimAfterAddSsh = yield* store.getPin(victimEnvId);
            assert(Option.isSome(victimAfterAddSsh));
            expect(victimAfterAddSsh.value).toEqual(victimStoredEntry);

            const hostileAddRoute = yield* ensureSshEnvironment
              .handler({
                target: hostileTarget,
                options: { issuePairingToken: false, expectedEnvironmentId: victimEnvId },
              })
              .pipe(Effect.flatMap(decodeEnsureResult));
            assert(!("type" in hostileAddRoute));
            expect(hostileAddRoute.pinnedTls).toBe(true);
            const victimAfterAddRoute = yield* store.getPin(victimEnvId);
            assert(Option.isSome(victimAfterAddRoute));
            expect(victimAfterAddRoute.value).toEqual(victimStoredEntry);

            // 5. Credentials go only to an address this app's own pinned tunnel holds right now.
            const expectBearerRefused = (httpBaseUrl: string) =>
              fetchSshSessionState.handler({ httpBaseUrl, bearerToken: "secret" }).pipe(
                Effect.exit,
                Effect.map((exit) => {
                  assert(Exit.isFailure(exit));
                  const error = Option.getOrThrow(Cause.findErrorOption(exit.cause));
                  assert.instanceOf(error, DesktopSshEnvironmentRequestError);
                  assert.instanceOf(error.cause, SshHttpBridgeError);
                }),
              );
            const squatter = yield* startPlainHttpSquatter();
            yield* expectBearerRefused(squatter.httpBaseUrl);
            expect(squatter.requests).toEqual([]);

            // 6. Disconnect stops a request in flight while it still holds the port, so the request
            // cannot dial whoever binds it next, and then closes the forwarder listener cleanly.
            const requestStarted = yield* Deferred.make<void>();
            let heldPortWhenStopped: boolean | undefined;
            const inFlight = yield* Deferred.succeed(requestStarted, undefined).pipe(
              Effect.andThen(Effect.never),
              Effect.onInterrupt(() =>
                Effect.promise(async () => {
                  heldPortWhenStopped = await canConnectTcp(firstPrepared.httpBaseUrl);
                }),
              ),
              (request) => sshEnv.withPinnedHttpBaseUrl(firstPrepared.httpBaseUrl, request),
              Effect.flip,
              Effect.forkChild,
            );
            yield* Deferred.await(requestStarted);
            yield* sshEnv.disconnectEnvironment(target);
            expect(heldPortWhenStopped).toBe(true);
            assert.instanceOf(yield* Fiber.join(inFlight), SshHttpBridgeError);
            expect(yield* Effect.promise(() => canConnectTcp(firstPrepared.httpBaseUrl))).toBe(
              false,
            );
            yield* expectBearerRefused(firstPrepared.httpBaseUrl);
            yield* sshEnv.disconnectEnvironment(hostileTarget);
          }).pipe(Effect.provide(fullLayer));
        }),
      ),
  );

  it.live(
    "fails closed with blocked errors on squatter, stored-pin downgrade, mismatched ID, and unpinned 20-char codes while keeping legacy 12-char servers compatible",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const victimEnvId = EnvironmentId.make("env-victim-stored-pin");
          const legacyEnvId = EnvironmentId.make("env-legacy-no-tls");
          const pairingCode20 = "ABCDEFGHJKLMNPQRST23";
          const legacyCode12 = "ABCDEFGHJKLM";
          const target: DesktopSshEnvironmentTarget = {
            alias: "devbox",
            hostname: "devbox.example.com",
            username: "dev",
            port: 22,
          };

          const squatter = yield* startPlainHttpSquatter();
          const victimIdentity = generateSelfSignedTlsIdentity("p256");
          const victimPin: ServerTlsPinInfo = {
            alg: "p256",
            pin: computeCertPin(victimIdentity.certDer),
          };

          const fsLayer = NodeServices.layer;
          const dir = yield* Effect.flatMap(FileSystem.FileSystem, (fs) =>
            fs.makeTempDirectoryScoped({ prefix: "t3-desktop-ssh-guards-" }),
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

          const tlsForwarder = yield* makeSshTlsForwardFactory({
            supportedAlgorithms: ["p256"],
          }).pipe(Effect.provide(fsLayer));

          const releasedClaims: Array<string> = [];
          let currentBootstrap = (
            _options?: DesktopSshEnvironmentEnsureOptions,
          ): DesktopSshEnvironmentBootstrap => ({
            target,
            httpBaseUrl: squatter.httpBaseUrl,
            wsBaseUrl: squatter.wsBaseUrl,
            pairingToken: null,
            environmentId: victimEnvId,
            tlsPins: [],
          });

          const sshEnvLayer = Layer.succeed(DesktopSshEnvironment.DesktopSshEnvironment, {
            discoverHosts: () => Effect.succeed([]),
            resolveHost: () => Effect.succeed(target),
            ensureEnvironment: (_t, opts) => Effect.sync(() => currentBootstrap(opts)),
            withPinnedHttpBaseUrl: () => Effect.die("unused"),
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
            yield* store.savePin({
              environmentId: victimEnvId,
              entry: {
                pin: {
                  certDerBase64: Base64.encode(victimIdentity.certDer),
                  alg: "p256",
                  pin: victimPin.pin,
                },
                pinKey: "victim-key",
              },
            });

            // 1. Plain-HTTP squatter fails closed during ephemeral forwarder creation with zero requests.
            const squatterForwardExit = yield* Effect.exit(
              tlsForwarder.create({
                rawHttpBaseUrl: squatter.httpBaseUrl,
                environmentId: victimEnvId,
                pins: [victimPin],
              }),
            );
            assert(Exit.isFailure(squatterForwardExit));
            expect(squatter.requests).toEqual([]);

            const expectEnsureFailureReason = (
              input: Parameters<typeof ensureSshEnvironment.handler>[0],
              expectedReason: string,
            ) =>
              Effect.gen(function* () {
                const exit = yield* Effect.exit(ensureSshEnvironment.handler(input));
                assert(Exit.isFailure(exit));
                const failure = Cause.findErrorOption(exit.cause);
                assert(Option.isSome(failure));
                expect(parseDesktopPinnedTlsIpcError(failure.value).reason).toBe(expectedReason);
              });

            // 2. Stored pin + SSH authentically reports pins: [] -> fails closed (blocked certificate_rejected).
            currentBootstrap = (opts) => ({
              target,
              httpBaseUrl: squatter.httpBaseUrl,
              wsBaseUrl: squatter.wsBaseUrl,
              pairingToken: null,
              environmentId: victimEnvId,
              tlsPins: [],
              ...(opts?.claimTunnel ? { tunnelClaim: "claim-downgrade" } : {}),
            });
            yield* expectEnsureFailureReason(
              {
                target,
                options: {
                  issuePairingToken: false,
                  expectedEnvironmentId: victimEnvId,
                  claimTunnel: true,
                },
              },
              "certificate_rejected",
            );
            expect(releasedClaims).toContain("claim-downgrade");
            expect(squatter.requests).toEqual([]);

            // 3. Unconditional expectedEnvironmentId mismatch even when pins: [] -> blocked environment_mismatch.
            currentBootstrap = () => ({
              target,
              httpBaseUrl: squatter.httpBaseUrl,
              wsBaseUrl: squatter.wsBaseUrl,
              pairingToken: null,
              environmentId: legacyEnvId,
              tlsPins: [],
            });
            yield* expectEnsureFailureReason(
              {
                target,
                options: { issuePairingToken: false, expectedEnvironmentId: victimEnvId },
              },
              "environment_mismatch",
            );

            // 4. 20-char pairing code with pins: [] -> blocked certificate_rejected (not transient bootstrap_failed).
            currentBootstrap = () => ({
              target,
              httpBaseUrl: squatter.httpBaseUrl,
              wsBaseUrl: squatter.wsBaseUrl,
              pairingToken: pairingCode20,
              environmentId: legacyEnvId,
              tlsPins: [],
            });
            yield* expectEnsureFailureReason(
              {
                target,
                options: { issuePairingToken: true },
              },
              "certificate_rejected",
            );
            expect(squatter.requests).toEqual([]);

            // 5. Legacy non-TLS server (pins: [], 12-char legacy code) also fails closed without pinned TLS.
            currentBootstrap = () => ({
              target,
              httpBaseUrl: squatter.httpBaseUrl,
              wsBaseUrl: squatter.wsBaseUrl,
              pairingToken: legacyCode12,
              environmentId: legacyEnvId,
              tlsPins: [],
            });
            yield* expectEnsureFailureReason(
              {
                target,
                options: { issuePairingToken: true },
              },
              "certificate_rejected",
            );
            expect(squatter.requests).toEqual([]);
          }).pipe(Effect.provide(ipcLayer));
        }),
      ),
  );
});
