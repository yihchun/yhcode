// oxlint-disable effecttsgo/node-builtin-import -- real TLS-sniffer test server and loopback TCP probe use node:crypto, node:http, node:net, and node:tls.
import * as NodeCrypto from "node:crypto";
import * as NodeHttp from "node:http";
import * as NodeNet from "node:net";
import * as NodeTls from "node:tls";

import * as PlatformNodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { DesktopTelemetryControlMessage } from "@t3tools/contracts/resourceTelemetry";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { PRIMARY_LOCAL_ENVIRONMENT_ID } from "@t3tools/contracts/ipc";
import type { ServerTlsPinInfo } from "@t3tools/contracts/auth";
import {
  DESKTOP_READINESS_CHALLENGE_PARAM,
  DESKTOP_READINESS_PROOF_PATH,
  DESKTOP_READINESS_TLS_PARAM,
  verifyDesktopReadinessTlsProof,
} from "@t3tools/shared/desktopReadinessProof";
import { computeCertPin } from "@t3tools/shared/keyPin";
import * as NetService from "@t3tools/shared/Net";
import { PREFERRED_TLS13_CIPHERS } from "@t3tools/shared/pinnedTlsClient";
import { generateSelfSignedTlsIdentity } from "@t3tools/shared/selfSignedCert";
import { assert, describe, it } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Mac from "effect/crypto/Mac";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as Scope from "effect/Scope";
import * as Sink from "effect/Sink";
import * as Stream from "effect/Stream";
import * as TestClock from "effect/testing/TestClock";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

import * as DesktopConfig from "../app/DesktopConfig.ts";
import * as DesktopEnvironment from "../app/DesktopEnvironment.ts";
import * as DesktopObservability from "../app/DesktopObservability.ts";
import * as ElectronSafeStorage from "../electron/ElectronSafeStorage.ts";
import { getLocalEnvironmentBootstraps } from "../ipc/methods/window.ts";
import * as DesktopBrowserHost from "../preview/DesktopBrowserHost.ts";
import * as DesktopTelemetryPublisher from "../telemetry/DesktopTelemetryPublisher.ts";
import * as DesktopPinnedTlsStore from "../tls/DesktopPinnedTlsStore.ts";
import * as DesktopWslEnvironment from "../wsl/DesktopWslEnvironment.ts";
import * as DesktopBackendConfiguration from "./DesktopBackendConfiguration.ts";
import * as DesktopBackendManager from "./DesktopBackendManager.ts";
import * as DesktopBackendPool from "./DesktopBackendPool.ts";
import * as DesktopLocalBackendTlsForwarder from "./DesktopLocalBackendTlsForwarder.ts";
import * as DesktopLocalEnvironmentAuth from "./DesktopLocalEnvironmentAuth.ts";

const encodeControl = Schema.encodeSync(Schema.fromJsonString(DesktopTelemetryControlMessage));

interface RecordedRequest {
  readonly method: string;
  readonly url: string;
  readonly tls: boolean;
  readonly body: string;
}

interface TestBackendServer {
  readonly port: number;
  readonly httpBaseUrl: URL;
  readonly pin: ServerTlsPinInfo;
  readonly requests: Array<RecordedRequest>;
  readonly close: () => Promise<void>;
}

async function startTlsSnifferBackend(options?: {
  readonly mode?: "tls-sniffer" | "plain-only";
  readonly readinessSecret?: string;
  readonly accessToken?: string;
}): Promise<TestBackendServer> {
  const mode = options?.mode ?? "tls-sniffer";
  const identity = generateSelfSignedTlsIdentity("p256");
  const pin: ServerTlsPinInfo = { alg: "p256", pin: computeCertPin(identity.certDer) };
  const requests: Array<RecordedRequest> = [];
  const accessToken = options?.accessToken ?? "pinned-local-bearer-token";

  const httpServer = NodeHttp.createServer((req, res) => {
    const chunks: Array<Buffer> = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", async () => {
      const body = Buffer.concat(chunks).toString("utf8");
      const tls = Boolean((req.socket as NodeTls.TLSSocket).encrypted);
      const reqUrl = req.url ?? "/";
      requests.push({ method: req.method ?? "GET", url: reqUrl, tls, body });

      const parsed = new URL(reqUrl, "http://127.0.0.1");
      if (parsed.pathname === "/oauth/token" && req.method === "POST") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            access_token: accessToken,
            issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
            token_type: "Bearer",
            expires_in: 3600,
            scope: "orchestration:read orchestration:operate",
          }),
        );
        return;
      }
      if (
        parsed.pathname === DESKTOP_READINESS_PROOF_PATH &&
        options?.readinessSecret !== undefined &&
        parsed.searchParams.get(DESKTOP_READINESS_TLS_PARAM) === "1"
      ) {
        const challenge = parsed.searchParams.get(DESKTOP_READINESS_CHALLENGE_PARAM) ?? "";
        const proof = NodeCrypto.createHmac("sha256", options.readinessSecret)
          .update(`t3-desktop-readiness-v2:${challenge}:${pin.alg}:${pin.pin}`)
          .digest("hex");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ v: 2, pins: [pin], proof }));
        return;
      }
      if (parsed.pathname === "/dev-proxy-health") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, tls }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, tls }));
    });
  });

  const tlsServer =
    mode === "tls-sniffer"
      ? NodeTls.createServer(
          {
            key: identity.privateKeyPem,
            cert: identity.certPem,
            minVersion: "TLSv1.3",
            maxVersion: "TLSv1.3",
            ciphers: PREFERRED_TLS13_CIPHERS,
          },
          (tlsSocket) => {
            tlsSocket.on("error", () => {});
            httpServer.emit("connection", tlsSocket);
          },
        )
      : null;

  const activeSockets = new Set<NodeNet.Socket>();
  const tcpServer = NodeNet.createServer((socket) => {
    activeSockets.add(socket);
    socket.once("close", () => activeSockets.delete(socket));
    socket.on("error", () => {});
    if (tlsServer === null) {
      httpServer.emit("connection", socket);
      return;
    }
    const onReadable = () => {
      const first = socket.read(1) as Buffer | null;
      if (first === null) return;
      socket.removeListener("readable", onReadable);
      socket.unshift(first);
      if (first[0] === 0x16) {
        tlsServer.emit("connection", socket);
      } else {
        httpServer.emit("connection", socket);
      }
    };
    socket.on("readable", onReadable);
    onReadable();
  });

  await new Promise<void>((resolve, reject) => {
    tcpServer.once("error", reject);
    tcpServer.listen(0, "127.0.0.1", () => resolve());
  });
  const address = tcpServer.address();
  if (address === null || typeof address === "string") {
    throw new Error("Could not resolve test server port");
  }
  const port = address.port;
  return {
    port,
    httpBaseUrl: new URL(`http://127.0.0.1:${port}`),
    pin,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of activeSockets) socket.destroy();
        activeSockets.clear();
        tlsServer?.close();
        httpServer.close();
        tcpServer.close(() => resolve());
      }),
  };
}

function probeTcpConnectErrorCode(url: URL): Promise<string | null> {
  return new Promise((resolve) => {
    const socket = NodeNet.connect({ host: url.hostname, port: Number(url.port) });
    socket.once("connect", () => {
      socket.destroy();
      resolve(null);
    });
    socket.once("error", (err: NodeJS.ErrnoException) => {
      resolve(err.code ?? "ERR");
    });
  });
}

function makeStartConfig(input: {
  readonly port: number;
  readonly controlFd?: boolean;
  readonly readinessProbe?: Effect.Effect<DesktopBackendManager.BackendReadinessProbe>;
}): DesktopBackendManager.DesktopBackendStartConfig {
  const useControlFd = input.controlFd ?? true;
  return {
    executablePath: "/electron",
    args: ["/server/bin.mjs"],
    entryPath: "/server/bin.mjs",
    cwd: "/server",
    env: {},
    extendEnv: true,
    bootstrap: {
      mode: "desktop",
      noBrowser: true,
      port: input.port,
      t3Home: "/tmp/t3",
      host: "127.0.0.1",
      desktopBootstrapToken: "desktop-bootstrap-token",
      desktopBootstrapSecret: "desktop-bootstrap-secret-0123456789abcdef",
      tailscaleServeEnabled: false,
      tailscaleServePort: 443,
      ...(useControlFd ? { desktopTelemetryFd: 4, desktopTelemetryControlFd: 5 } : {}),
    },
    bootstrapDelivery: useControlFd ? "fd3" : "stdin",
    httpBaseUrl: new URL(`http://127.0.0.1:${input.port}`),
    captureOutput: false,
    preflightFailure: Option.none(),
    ...(input.readinessProbe !== undefined ? { readinessProbe: input.readinessProbe } : {}),
  };
}

function makeFakeSafeStorageLayer() {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  return Layer.succeed(ElectronSafeStorage.ElectronSafeStorage, {
    isEncryptionAvailable: Effect.succeed(true),
    encryptString: (value) => Effect.succeed(encoder.encode(`enc:${value}`)),
    decryptString: (value) => Effect.succeed(decoder.decode(value).slice(4)),
    selectedStorageBackend: Effect.succeedNone,
  } satisfies ElectronSafeStorage.ElectronSafeStorage["Service"]);
}

function makeInstanceRuntimeLayer(
  spawner: ChildProcessSpawner.ChildProcessSpawner["Service"],
  options?: {
    readonly onPersistFailureSnapshot?: (details: string) => void;
  },
) {
  return Layer.mergeAll(
    FileSystem.layerNoop({ exists: () => Effect.succeed(true) }),
    Layer.succeed(ChildProcessSpawner.ChildProcessSpawner, spawner),
    FetchHttpClient.layer,
    NetService.layer,
    Layer.succeed(DesktopObservability.DesktopBackendOutputLogFactory, {
      forInstance: () =>
        Effect.succeed({
          beginSession: () => Effect.void,
          writeOutputChunk: () => Effect.void,
          persistFailureSnapshot: ({ details }) =>
            Effect.sync(() => {
              options?.onPersistFailureSnapshot?.(details);
            }),
          persistFailure: () => Effect.void,
          discardSession: Effect.void,
        }),
    }),
    Layer.succeed(DesktopTelemetryPublisher.DesktopTelemetryPublisher, {
      latest: Effect.succeedNone,
      changes: Stream.empty,
      encoded: Stream.empty,
      handleControlForSource: () => Effect.void,
      removeControlSource: () => Effect.void,
      publishUpdateReport: () => Effect.void,
      updateRequests: Stream.empty,
      updateCommits: Stream.empty,
      updateCancellations: Stream.empty,
    }),
    DesktopBrowserHost.layer,
    DesktopWslEnvironment.layerTest(),
  );
}

describe("DesktopLocalBackendTlsForwarder", () => {
  it.live(
    "pins primary DesktopLocalEnvironmentAuth and renderer bootstrap without writing DesktopPinnedTlsStore, while keeping plain HTTP for dev proxy",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const backend = yield* Effect.acquireRelease(
            Effect.promise(() => startTlsSnifferBackend({ accessToken: "tok-primary-tls" })),
            (srv) => Effect.promise(() => srv.close()),
          );

          const fs = yield* FileSystem.FileSystem;
          const tempHome = yield* fs.makeTempDirectoryScoped({ prefix: "t3-local-tls-store-" });
          const pinStoreLayer = DesktopPinnedTlsStore.layer.pipe(
            Layer.provide(
              Layer.mergeAll(
                NodeServices.layer,
                PlatformNodeCrypto.layer,
                makeFakeSafeStorageLayer(),
                DesktopEnvironment.layer({
                  dirname: "/repo/apps/desktop/src",
                  homeDirectory: tempHome,
                  platform: "linux",
                  processArch: "x64",
                  appVersion: "1.2.3",
                  appPath: "/repo",
                  isPackaged: true,
                  resourcesPath: "/missing/resources",
                  runningUnderArm64Translation: false,
                }).pipe(
                  Layer.provide(
                    Layer.mergeAll(Path.layer, DesktopConfig.layerTest({ T3CODE_HOME: tempHome })),
                  ),
                  Layer.orDie,
                ),
              ),
            ),
          );
          const pinStore = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore.pipe(
            Effect.provide(pinStoreLayer),
          );

          const tlsForwarder = yield* DesktopLocalBackendTlsForwarder.make({
            supportedAlgorithms: ["p256"],
          }).pipe(Effect.provide(NodeServices.layer));

          const exited = yield* Deferred.make<ChildProcessSpawner.ExitCode>();
          const spawner = ChildProcessSpawner.make(() =>
            Effect.gen(function* () {
              yield* Effect.addFinalizer(() =>
                Deferred.succeed(exited, ChildProcessSpawner.ExitCode(0)).pipe(Effect.asVoid),
              );
              const readyLine = encodeControl({
                version: 1,
                type: "serverReady",
                tlsPins: [backend.pin],
              });
              return ChildProcessSpawner.makeHandle({
                pid: ChildProcessSpawner.ProcessId(401),
                stdout: Stream.empty,
                stderr: Stream.empty,
                all: Stream.empty,
                stdin: Sink.drain,
                getInputFd: () => Sink.drain,
                getOutputFd: (fd) =>
                  fd === 5 ? Stream.encodeText(Stream.make(`${readyLine}\n`)) : Stream.empty,
                exitCode: Deferred.await(exited),
                exitStatus: Effect.map(Deferred.await(exited), (code) => ({
                  _tag: "Exited",
                  code,
                })),
                isRunning: Effect.succeed(true),
                kill: () =>
                  Deferred.succeed(exited, ChildProcessSpawner.ExitCode(0)).pipe(Effect.asVoid),
                unref: Effect.succeed(Effect.void),
              });
            }),
          );

          const instance = yield* DesktopBackendManager.makeBackendInstance({
            id: DesktopBackendManager.PRIMARY_INSTANCE_ID,
            label: Effect.succeed("Local environment"),
            configResolve: Effect.succeed(makeStartConfig({ port: backend.port })),
            tlsForwarder,
          }).pipe(Effect.provide(makeInstanceRuntimeLayer(spawner)));

          yield* instance.start;
          const isReady = yield* instance.waitForReady(Duration.seconds(5));
          assert.isTrue(isReady);

          const clientUrl = Option.getOrThrow(yield* instance.clientHttpBaseUrl);
          assert.notEqual(
            Number(clientUrl.port),
            backend.port,
            "client URL must point at the ephemeral loopback forwarder, not the raw backend port",
          );

          // Renderer bootstrap exposes the pinned loopback forwarder URL, never the raw backend port.
          const bootstraps = yield* getLocalEnvironmentBootstraps.handler().pipe(
            Effect.provide(
              Layer.merge(
                DesktopBackendPool.layerTest([instance]),
                Layer.succeed(DesktopBackendConfiguration.DesktopBackendConfiguration, {
                  resolvePrimary: Effect.die("unused"),
                  resolvePrimaryLabel: Effect.succeed("Local environment"),
                  resolveWsl: () => Effect.die("unused"),
                  currentBootstrapToken: Effect.succeed("current-window-token"),
                }),
              ),
            ),
          );
          assert.deepEqual(bootstraps, [
            {
              id: PRIMARY_LOCAL_ENVIRONMENT_ID,
              label: "Local environment",
              runningDistro: null,
              httpBaseUrl: clientUrl.href,
              wsBaseUrl: `ws://127.0.0.1:${clientUrl.port}/`,
              bootstrapToken: "current-window-token",
            },
          ]);

          // DesktopLocalEnvironmentAuth sends the bootstrap token through pinned TLS.
          const bearerToken = yield* Effect.gen(function* () {
            const auth = yield* DesktopLocalEnvironmentAuth.DesktopLocalEnvironmentAuth;
            return yield* auth.getBearerToken;
          }).pipe(
            Effect.provide(
              DesktopLocalEnvironmentAuth.layer.pipe(
                Layer.provide(
                  Layer.mergeAll(
                    DesktopBackendPool.layerTest([instance]),
                    FetchHttpClient.layer,
                    PlatformNodeCrypto.layerMac,
                  ),
                ),
              ),
            ),
          );
          assert.equal(bearerToken, "tok-primary-tls");
          const oauthReqs = backend.requests.filter((req) => req.url === "/oauth/token");
          assert.equal(oauthReqs.length, 1);
          assert.isTrue(oauthReqs[0]?.tls, "/oauth/token must traverse pinned TLS 1.3");
          assert.equal(
            backend.requests.filter((req) => !req.tls).length,
            0,
            "zero plaintext HTTP requests should be sent by Desktop",
          );

          // DesktopPinnedTlsStore stays completely untouched (zero writes to pin store).
          const storedPin = yield* pinStore.getPin(
            EnvironmentId.make(PRIMARY_LOCAL_ENVIRONMENT_ID),
          );
          assert.isTrue(Option.isNone(storedPin));
          const tempEntries = yield* fs.readDirectory(tempHome);
          assert.equal(tempEntries.length, 0);

          // Dev-mode Vite proxy plain HTTP still works on the real backend port concurrently.
          const http = yield* HttpClient.HttpClient.pipe(Effect.provide(FetchHttpClient.layer));
          const devProxyRes = yield* http.get(`${backend.httpBaseUrl.href}dev-proxy-health`);
          const devProxyBody = (yield* devProxyRes.json) as {
            ok: boolean;
            tls: boolean;
          };
          assert.equal(devProxyRes.status, 200);
          assert.isTrue(devProxyBody.ok);
          assert.isFalse(devProxyBody.tls);

          yield* instance.stop();
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "rejects wrong-cert TLS and plain-HTTP port-squatters before sending any credentials",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const honestIdentity = generateSelfSignedTlsIdentity("p256");
          const honestPin: ServerTlsPinInfo = {
            alg: "p256",
            pin: computeCertPin(honestIdentity.certDer),
          };
          const wrongCertSquatter = yield* Effect.acquireRelease(
            Effect.promise(() => startTlsSnifferBackend({ mode: "tls-sniffer" })),
            (srv) => Effect.promise(() => srv.close()),
          );
          const plainSquatter = yield* Effect.acquireRelease(
            Effect.promise(() => startTlsSnifferBackend({ mode: "plain-only" })),
            (srv) => Effect.promise(() => srv.close()),
          );
          const tlsForwarder = yield* DesktopLocalBackendTlsForwarder.make({
            supportedAlgorithms: ["p256"],
          }).pipe(Effect.provide(NodeServices.layer));

          for (const squatter of [wrongCertSquatter, plainSquatter]) {
            const exited = yield* Deferred.make<ChildProcessSpawner.ExitCode>();
            const readinessFailed =
              yield* Deferred.make<DesktopBackendManager.BackendStartupFailure>();
            const spawner = ChildProcessSpawner.make(() =>
              Effect.gen(function* () {
                yield* Effect.addFinalizer(() =>
                  Deferred.succeed(exited, ChildProcessSpawner.ExitCode(0)).pipe(Effect.asVoid),
                );
                const readyLine = encodeControl({
                  version: 1,
                  type: "serverReady",
                  tlsPins: [honestPin],
                });
                return ChildProcessSpawner.makeHandle({
                  pid: ChildProcessSpawner.ProcessId(402),
                  stdout: Stream.empty,
                  stderr: Stream.empty,
                  all: Stream.empty,
                  stdin: Sink.drain,
                  getInputFd: () => Sink.drain,
                  getOutputFd: (fd) =>
                    fd === 5 ? Stream.encodeText(Stream.make(`${readyLine}\n`)) : Stream.empty,
                  exitCode: Deferred.await(exited),
                  exitStatus: Effect.map(Deferred.await(exited), (code) => ({
                    _tag: "Exited",
                    code,
                  })),
                  isRunning: Effect.succeed(true),
                  kill: () =>
                    Deferred.succeed(exited, ChildProcessSpawner.ExitCode(0)).pipe(Effect.asVoid),
                  unref: Effect.succeed(Effect.void),
                });
              }),
            );

            const instance = yield* DesktopBackendManager.makeBackendInstance({
              id: DesktopBackendManager.PRIMARY_INSTANCE_ID,
              label: Effect.succeed("Local environment"),
              configResolve: Effect.succeed(makeStartConfig({ port: squatter.port })),
              tlsForwarder,
              onStartupFailure: (failure) =>
                Deferred.succeed(readinessFailed, failure).pipe(Effect.asVoid),
            }).pipe(Effect.provide(makeInstanceRuntimeLayer(spawner)));

            yield* instance.start;
            const startupFailure = yield* Deferred.await(readinessFailed);
            assert.isFalse((yield* instance.snapshot).ready);
            assert.isTrue(
              startupFailure.reason.includes("Local backend TLS verification failed"),
              `expected TLS verification reason, got: ${startupFailure.reason}`,
            );
            assert.isFalse(
              startupFailure.reason.includes("did not become ready in time"),
              `must not mask TLS failure as readiness timeout: ${startupFailure.reason}`,
            );

            // Even if a caller hits the forwarder port directly while disarmed, zero bytes reach the squatter.
            const http = yield* HttpClient.HttpClient.pipe(Effect.provide(FetchHttpClient.layer));
            const clientUrl = Option.getOrThrow(yield* instance.clientHttpBaseUrl);
            const disarmedResult = yield* http
              .execute(
                HttpClientRequest.post(`${clientUrl.href}oauth/token`).pipe(
                  HttpClientRequest.bodyText("subject_token=leaked-secret"),
                ),
              )
              .pipe(Effect.result);
            assert.equal(disarmedResult._tag, "Failure");
            assert.equal(
              squatter.requests.length,
              0,
              "squatter must receive zero HTTP requests or credentials",
            );

            yield* instance.stop();
          }
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "disarms on backend stop, transparently re-arms with rotated cert on restart, and closes listener on scope exit",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const run1Backend = yield* Effect.acquireRelease(
            Effect.promise(() => startTlsSnifferBackend({ accessToken: "tok-run-1" })),
            (srv) => Effect.promise(() => srv.close()),
          );
          const run2Backend = yield* Effect.acquireRelease(
            Effect.promise(() => startTlsSnifferBackend({ accessToken: "tok-run-2" })),
            (srv) => Effect.promise(() => srv.close()),
          );
          assert.notEqual(run1Backend.pin.pin, run2Backend.pin.pin);

          const tlsForwarder = yield* DesktopLocalBackendTlsForwarder.make({
            supportedAlgorithms: ["p256"],
          }).pipe(Effect.provide(NodeServices.layer));

          const activeBackendRef = yield* Ref.make(run1Backend);
          const spawner = ChildProcessSpawner.make(() =>
            Effect.gen(function* () {
              const current = yield* Ref.get(activeBackendRef);
              const exited = yield* Deferred.make<ChildProcessSpawner.ExitCode>();
              yield* Effect.addFinalizer(() =>
                Deferred.succeed(exited, ChildProcessSpawner.ExitCode(0)).pipe(Effect.asVoid),
              );
              const readyLine = encodeControl({
                version: 1,
                type: "serverReady",
                tlsPins: [current.pin],
              });
              return ChildProcessSpawner.makeHandle({
                pid: ChildProcessSpawner.ProcessId(403),
                stdout: Stream.empty,
                stderr: Stream.empty,
                all: Stream.empty,
                stdin: Sink.drain,
                getInputFd: () => Sink.drain,
                getOutputFd: (fd) =>
                  fd === 5 ? Stream.encodeText(Stream.make(`${readyLine}\n`)) : Stream.empty,
                exitCode: Deferred.await(exited),
                exitStatus: Effect.map(Deferred.await(exited), (code) => ({
                  _tag: "Exited",
                  code,
                })),
                isRunning: Effect.succeed(true),
                kill: () =>
                  Deferred.succeed(exited, ChildProcessSpawner.ExitCode(0)).pipe(Effect.asVoid),
                unref: Effect.succeed(Effect.void),
              });
            }),
          );

          const instanceScope = yield* Scope.make("sequential");
          const instance = yield* DesktopBackendManager.makeBackendInstance({
            id: DesktopBackendManager.PRIMARY_INSTANCE_ID,
            label: Effect.succeed("Local environment"),
            configResolve: Effect.map(Ref.get(activeBackendRef), (b) =>
              makeStartConfig({ port: b.port }),
            ),
            tlsForwarder,
          }).pipe(Scope.provide(instanceScope), Effect.provide(makeInstanceRuntimeLayer(spawner)));

          // Run 1: armed to cert A.
          yield* instance.start;
          assert.isTrue(yield* instance.waitForReady(Duration.seconds(5)));
          const clientUrl = Option.getOrThrow(yield* instance.clientHttpBaseUrl);

          const http = yield* HttpClient.HttpClient.pipe(Effect.provide(FetchHttpClient.layer));
          const res1 = (yield* http
            .post(`${clientUrl.href}oauth/token`)
            .pipe(Effect.flatMap((response) => response.json))) as { access_token: string };
          assert.equal(res1.access_token, "tok-run-1");
          assert.isTrue(run1Backend.requests.at(-1)?.tls);

          // Stop Run 1: forwarder must immediately disarm.
          yield* instance.stop();
          const stoppedResult = yield* http
            .post(`${clientUrl.href}oauth/token`)
            .pipe(Effect.result);
          assert.equal(stoppedResult._tag, "Failure");

          // Restart Run 2 on a new port with rotated cert B: same clientUrl heals seamlessly.
          yield* Ref.set(activeBackendRef, run2Backend);
          yield* instance.start;
          assert.isTrue(yield* instance.waitForReady(Duration.seconds(5)));
          assert.equal(Option.getOrThrow(yield* instance.clientHttpBaseUrl).href, clientUrl.href);

          const res2 = (yield* http
            .post(`${clientUrl.href}oauth/token`)
            .pipe(Effect.flatMap((response) => response.json))) as { access_token: string };
          assert.equal(res2.access_token, "tok-run-2");
          assert.isTrue(run2Backend.requests.at(-1)?.tls);

          // Closing the instance scope tears down the listening loopback port completely.
          yield* Scope.close(instanceScope, Exit.void);
          const connectError = yield* Effect.promise(() => probeTcpConnectErrorCode(clientUrl));
          assert.equal(connectError, "ECONNREFUSED");
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live("pins WSL2 backends via HMAC-authenticated desktop-readiness proof without fd5", () =>
    Effect.scoped(
      Effect.gen(function* () {
        const readinessSecret = "wsl-launch-readiness-secret";
        const wslBackend = yield* Effect.acquireRelease(
          Effect.promise(() =>
            startTlsSnifferBackend({ readinessSecret, accessToken: "tok-wsl-tls" }),
          ),
          (srv) => Effect.promise(() => srv.close()),
        );
        const tlsForwarder = yield* DesktopLocalBackendTlsForwarder.make({
          supportedAlgorithms: ["p256"],
        }).pipe(Effect.provide(NodeServices.layer));

        const mac = yield* Mac.Mac;
        const verifiedPinsRef = yield* Ref.make(Option.none<ReadonlyArray<ServerTlsPinInfo>>());
        const readinessProbe: Effect.Effect<DesktopBackendManager.BackendReadinessProbe> =
          Effect.succeed({
            path: `${DESKTOP_READINESS_PROOF_PATH}?${DESKTOP_READINESS_CHALLENGE_PARAM}=wsl-challenge-1&${DESKTOP_READINESS_TLS_PARAM}=1`,
            accept: (body: string) =>
              verifyDesktopReadinessTlsProof(readinessSecret, "wsl-challenge-1", body).pipe(
                Effect.provideService(Mac.Mac, mac),
                Effect.tap((pins) =>
                  Option.isSome(pins) ? Ref.set(verifiedPinsRef, pins) : Effect.void,
                ),
                Effect.map(Option.isSome),
              ),
            verifiedTlsPins: Ref.get(verifiedPinsRef),
          });

        const exited = yield* Deferred.make<ChildProcessSpawner.ExitCode>();
        const spawner = ChildProcessSpawner.make(() =>
          Effect.gen(function* () {
            yield* Effect.addFinalizer(() =>
              Deferred.succeed(exited, ChildProcessSpawner.ExitCode(0)).pipe(Effect.asVoid),
            );
            return ChildProcessSpawner.makeHandle({
              pid: ChildProcessSpawner.ProcessId(404),
              stdout: Stream.empty,
              stderr: Stream.empty,
              all: Stream.empty,
              stdin: Sink.drain,
              getInputFd: () => Sink.drain,
              getOutputFd: () => Stream.empty,
              exitCode: Deferred.await(exited),
              exitStatus: Effect.map(Deferred.await(exited), (code) => ({
                _tag: "Exited",
                code,
              })),
              isRunning: Effect.succeed(true),
              kill: () =>
                Deferred.succeed(exited, ChildProcessSpawner.ExitCode(0)).pipe(Effect.asVoid),
              unref: Effect.succeed(Effect.void),
            });
          }),
        );

        const instance = yield* DesktopBackendManager.makeBackendInstance({
          id: DesktopBackendManager.BackendInstanceId("wsl:Ubuntu"),
          label: Effect.succeed("WSL (Ubuntu)"),
          configResolve: Effect.succeed(
            makeStartConfig({ port: wslBackend.port, controlFd: false, readinessProbe }),
          ),
          tlsForwarder,
        }).pipe(Effect.provide(makeInstanceRuntimeLayer(spawner)));

        yield* instance.start;
        assert.isTrue(yield* instance.waitForReady(Duration.seconds(5)));
        const clientUrl = Option.getOrThrow(yield* instance.clientHttpBaseUrl);
        assert.notEqual(Number(clientUrl.port), wslBackend.port);

        const http = yield* HttpClient.HttpClient.pipe(Effect.provide(FetchHttpClient.layer));
        const tokenRes = (yield* http
          .post(`${clientUrl.href}oauth/token`)
          .pipe(Effect.flatMap((response) => response.json))) as { access_token: string };
        assert.equal(tokenRes.access_token, "tok-wsl-tls");
        const oauthReqs = wslBackend.requests.filter((req) => req.url === "/oauth/token");
        assert.equal(oauthReqs.length, 1);
        assert.isTrue(oauthReqs[0]?.tls);

        yield* instance.stop();
      }).pipe(Effect.provide(Layer.merge(NodeServices.layer, PlatformNodeCrypto.layerMac))),
    ),
  );

  it.effect(
    "fails closed once without spinning when a live child emits serverReady without tlsPins",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const tlsForwarder = yield* DesktopLocalBackendTlsForwarder.make({
            supportedAlgorithms: ["p256"],
          }).pipe(Effect.provide(NodeServices.layer));

          const startupFailures: Array<DesktopBackendManager.BackendStartupFailure> = [];
          const snapshotDetails: Array<string> = [];
          const firstFailureSeen = yield* Deferred.make<void>();
          const killRequested = yield* Deferred.make<void>();
          const allowChildExit = yield* Deferred.make<ChildProcessSpawner.ExitCode>();
          let killCount = 0;

          const spawner = ChildProcessSpawner.make(() =>
            Effect.gen(function* () {
              yield* Effect.addFinalizer(() =>
                Deferred.succeed(allowChildExit, ChildProcessSpawner.ExitCode(0)).pipe(
                  Effect.asVoid,
                ),
              );
              // Live child emits serverReady with NO tlsPins and stays alive until released.
              const readyLine = encodeControl({ version: 1, type: "serverReady" });
              return ChildProcessSpawner.makeHandle({
                pid: ChildProcessSpawner.ProcessId(405),
                stdout: Stream.empty,
                stderr: Stream.empty,
                all: Stream.empty,
                stdin: Sink.drain,
                getInputFd: () => Sink.drain,
                getOutputFd: (fd) =>
                  fd === 5 ? Stream.encodeText(Stream.make(`${readyLine}\n`)) : Stream.empty,
                exitCode: Deferred.await(allowChildExit),
                exitStatus: Effect.map(Deferred.await(allowChildExit), (code) => ({
                  _tag: "Exited",
                  code,
                })),
                isRunning: Effect.succeed(true),
                kill: () =>
                  Effect.sync(() => {
                    killCount += 1;
                  }).pipe(
                    Effect.andThen(Deferred.succeed(killRequested, undefined)),
                    Effect.asVoid,
                  ),
                unref: Effect.succeed(Effect.void),
              });
            }),
          );

          const instance = yield* DesktopBackendManager.makeBackendInstance({
            id: DesktopBackendManager.PRIMARY_INSTANCE_ID,
            label: Effect.succeed("Local environment"),
            configResolve: Effect.succeed(makeStartConfig({ port: 3773 })),
            tlsForwarder,
            onStartupFailure: (failure) =>
              Effect.sync(() => {
                startupFailures.push(failure);
              }).pipe(Effect.andThen(Deferred.succeed(firstFailureSeen, undefined)), Effect.asVoid),
          }).pipe(
            Effect.provide(
              makeInstanceRuntimeLayer(spawner, {
                onPersistFailureSnapshot: (details) => snapshotDetails.push(details),
              }),
            ),
          );

          yield* instance.start;
          yield* Deferred.await(firstFailureSeen);
          yield* Deferred.await(killRequested);
          // Even across 10 s while the child has not yet exited, the readiness loop must have stopped.
          yield* TestClock.adjust(Duration.seconds(10));

          assert.isFalse((yield* instance.snapshot).ready);
          assert.equal(killCount, 1);
          assert.equal(
            snapshotDetails.length,
            1,
            "failure snapshot must be persisted at most once per run",
          );
          assert.equal(
            startupFailures.length,
            1,
            "permanent TLS failure must not spin onReadinessFailure",
          );
          assert.isTrue(
            startupFailures[0]!.reason.includes("missing_pins"),
            `expected missing_pins in startup failure, got: ${startupFailures[0]!.reason}`,
          );
          assert.isFalse(
            startupFailures[0]!.reason.includes("180000"),
            `must not report a fake 180 s timeout: ${startupFailures[0]!.reason}`,
          );
          assert.isTrue(
            snapshotDetails[0]!.includes("missing_pins"),
            `expected missing_pins in snapshot details, got: ${snapshotDetails[0]!}`,
          );

          // Forwarder stays disarmed and refuses connections.
          const http = yield* HttpClient.HttpClient.pipe(Effect.provide(FetchHttpClient.layer));
          const clientUrl = Option.getOrThrow(yield* instance.clientHttpBaseUrl);
          const disarmedResult = yield* http
            .post(`${clientUrl.href}oauth/token`)
            .pipe(Effect.result);
          assert.equal(disarmedResult._tag, "Failure");

          yield* Deferred.succeed(allowChildExit, ChildProcessSpawner.ExitCode(1));
          yield* instance.stop();
        }).pipe(Effect.provide(Layer.merge(NodeServices.layer, TestClock.layer()))),
      ),
  );
});
