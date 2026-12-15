// oxlint-disable effecttsgo/node-builtin-import -- Adversarial desktop forward tests bind real Node TLS 1.3 and TCP sockets.
// Sets GT up, as the app entry does: pairing errors resolve marked text to English.
import "../i18n/messages.ts";
import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import * as NodeHttp from "node:http";
import * as NodeNet from "node:net";
import * as NodeTls from "node:tls";
import { assert, describe, expect, it } from "@effect/vitest";
import {
  AUTH_KEY_PIN_PATH,
  AuthSessionId,
  EnvironmentId,
  ORCHESTRATION_PROTOCOL_VERSION,
  type TlsIdentityAlgorithm,
} from "@t3tools/contracts";
import {
  computeCertPin,
  computeKeyPinCodeId,
  computeKeyPinMac,
  constantTimeEqualBase64Url,
  decodeKeyPinNonce,
  deriveKeyPinKey,
  deriveSessionPinKey,
  encodePinKey,
  type StoredTlsPin,
} from "@t3tools/shared/keyPin";
import {
  CLASSICAL_ECDH_CURVE,
  OPENSSL_HYBRID_PQ_ECDH_CURVE,
  PREFERRED_TLS13_CIPHERS,
} from "@t3tools/shared/pinnedTlsClient";
import { generateSelfSignedTlsIdentity } from "@t3tools/shared/selfSignedCert";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as TestClock from "effect/testing/TestClock";

import * as DesktopConfig from "../app/DesktopConfig.ts";
import * as DesktopConnectionCatalogStore from "../app/DesktopConnectionCatalogStore.ts";
import * as DesktopEnvironment from "../app/DesktopEnvironment.ts";
import * as ElectronSafeStorage from "../electron/ElectronSafeStorage.ts";
import * as DesktopPinnedTlsForward from "./DesktopPinnedTlsForward.ts";
import * as DesktopPinnedTlsStore from "./DesktopPinnedTlsStore.ts";

const textDecoder = new TextDecoder();
const textEncoder = new TextEncoder();

function makeSignedToken(sessionId: AuthSessionId): string {
  const claims = Buffer.from(
    JSON.stringify({
      sid: sessionId,
      sub: "one-time-token",
      method: "dpop-access-token",
      exp: 4_102_444_800_000,
    }),
    "utf8",
  ).toString("base64url");
  return `${claims}.fake-signature-for-test`;
}

function makeFakeDpopProof(htu: string): string {
  const header = Buffer.from(JSON.stringify({ typ: "dpop+jwt", alg: "ES256" })).toString(
    "base64url",
  );
  const payload = Buffer.from(JSON.stringify({ htm: "POST", htu, jti: "test-jti" })).toString(
    "base64url",
  );
  return `${header}.${payload}.sig`;
}

function layerSafeStorageFor(available: boolean, decryptFails = false) {
  return Layer.succeed(ElectronSafeStorage.ElectronSafeStorage, {
    isEncryptionAvailable: Effect.succeed(available),
    encryptString: (value) => Effect.succeed(textEncoder.encode(`enc:${value}`)),
    decryptString: (value) => {
      if (decryptFails) {
        return Effect.fail(
          new ElectronSafeStorage.ElectronSafeStorageDecryptError({
            cause: new Error("keychain access denied"),
          }),
        );
      }
      const decoded = textDecoder.decode(value);
      if (!decoded.startsWith("enc:")) {
        return Effect.fail(
          new ElectronSafeStorage.ElectronSafeStorageDecryptError({
            cause: new Error("invalid ciphertext"),
          }),
        );
      }
      return Effect.succeed(decoded.slice(4));
    },
    selectedStorageBackend: Effect.succeedNone,
  } satisfies ElectronSafeStorage.ElectronSafeStorage["Service"]);
}

function probeTcpConnectErrorCode(httpBaseUrl: string): Promise<string | null> {
  const parsed = new URL(httpBaseUrl);
  const host = parsed.hostname.replace(/^\[|\]$/g, "");
  const port = Number(parsed.port || 80);
  return new Promise((resolve) => {
    const socket = NodeNet.createConnection({ host, port });
    socket.once("connect", () => {
      socket.destroy();
      resolve(null);
    });
    socket.once("error", (error: NodeJS.ErrnoException) => {
      socket.destroy();
      resolve(error.code ?? "ERROR");
    });
  });
}

function makeDesktopLayers(
  baseDir: string,
  options?: DesktopPinnedTlsForward.DesktopPinnedTlsForwardOptions & {
    readonly encryptionAvailable?: boolean;
    readonly decryptFails?: boolean;
    readonly catalogStore?: DesktopConnectionCatalogStore.DesktopConnectionCatalogStore["Service"];
    readonly wrapStore?: (
      store: DesktopPinnedTlsStore.DesktopPinnedTlsStore["Service"],
    ) => DesktopPinnedTlsStore.DesktopPinnedTlsStore["Service"];
  },
) {
  const layerEnvironment = DesktopEnvironment.layer({
    dirname: "/repo/apps/desktop/src",
    homeDirectory: baseDir,
    platform: "darwin",
    processArch: "arm64",
    appVersion: "1.2.3",
    appPath: "/repo",
    isPackaged: true,
    resourcesPath: "/missing/resources",
    runningUnderArm64Translation: false,
  }).pipe(
    Layer.provide(
      Layer.mergeAll(NodeServices.layer, DesktopConfig.layerTest({ T3CODE_HOME: baseDir })),
    ),
  );
  const catalogLayer =
    options?.catalogStore !== undefined
      ? Layer.succeed(
          DesktopConnectionCatalogStore.DesktopConnectionCatalogStore,
          options.catalogStore,
        )
      : Layer.empty;
  const baseDeps = Layer.mergeAll(
    layerEnvironment,
    layerSafeStorageFor(options?.encryptionAvailable ?? true, options?.decryptFails ?? false),
    NodeServices.layer,
    NodeCrypto.layer,
    FetchHttpClient.layer,
    catalogLayer,
  );
  const baseStoreLayer = DesktopPinnedTlsStore.layer.pipe(Layer.provideMerge(baseDeps));
  const storeLayer =
    options?.wrapStore === undefined
      ? baseStoreLayer
      : Layer.effect(
          DesktopPinnedTlsStore.DesktopPinnedTlsStore,
          Effect.map(DesktopPinnedTlsStore.DesktopPinnedTlsStore, options.wrapStore),
        ).pipe(Layer.provide(baseStoreLayer), Layer.provideMerge(baseDeps));
  return Layer.effect(
    DesktopPinnedTlsForward.DesktopPinnedTlsForward,
    DesktopPinnedTlsForward.make(options ?? {}),
  ).pipe(Layer.provideMerge(storeLayer));
}

interface MockRemoteBoxOptions {
  readonly environmentId: EnvironmentId;
  readonly label?: string;
  readonly identities: ReadonlyArray<ReturnType<typeof generateSelfSignedTlsIdentity>>;
  readonly pairingCode?: string;
  readonly onDescriptorRequest?: (hostHeader: string | undefined) => Promise<void>;
  readonly onKeyPinRequest?: () => Promise<void>;
  readonly onTokenRequest?: () => Promise<void>;
  readonly sessionId?: AuthSessionId;
  readonly sessionToken?: string;
  readonly signingSecret?: Uint8Array;
  readonly ecdhCurve?: string;
}

async function startMockRemoteBox(options: MockRemoteBoxOptions) {
  const signingSecret = options.signingSecret ?? Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  const sessionId = options.sessionId ?? AuthSessionId.make("sess-desktop-pin-1");
  const expectedPinKeyBytes = deriveSessionPinKey(signingSecret, sessionId);
  const expectedPinKey = encodePinKey(expectedPinKeyBytes);

  let currentIdentities = options.identities;
  let currentPairingCode = options.pairingCode;
  let receivedTotalBytes = 0;
  let receivedNonKeyPinRequests = 0;
  let receivedKeyPinRequests = 0;
  let receivedTokenRequests = 0;
  const observedDpopRequests: Array<{
    readonly host: string | undefined;
    readonly htu: string | undefined;
    readonly rebuiltUrl: string;
  }> = [];
  const serverHandshakes: Array<{ readonly resumed: boolean }> = [];

  const httpServer = NodeHttp.createServer((req, res) => {
    if (req.url === AUTH_KEY_PIN_PATH) {
      receivedKeyPinRequests += 1;
    } else {
      receivedNonKeyPinRequests += 1;
    }
    if (req.url === "/oauth/token") {
      receivedTokenRequests += 1;
    }
    if (req.method === "GET" && req.url === "/.well-known/t3/environment") {
      const sendDescriptor = () => {
        if (res.destroyed || req.destroyed) return;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            environmentId: options.environmentId,
            label: options.label ?? "Remote Box",
            platform: { os: "linux", arch: "x64" },
            serverVersion: "0.1.13",
            orchestrationProtocolVersion: ORCHESTRATION_PROTOCOL_VERSION,
            capabilities: { repositoryIdentity: true },
          }),
        );
      };
      if (options.onDescriptorRequest !== undefined) {
        void options.onDescriptorRequest(req.headers.host).then(sendDescriptor, () => {
          res.destroy();
        });
      } else {
        sendDescriptor();
      }
      return;
    }

    if (req.method === "POST" && req.url === AUTH_KEY_PIN_PATH) {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const respond = () => {
          if (res.destroyed || res.writableEnded) return;
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
            readonly nonce?: string;
            readonly codeId?: string;
            readonly sessionId?: string;
            readonly tokenClaims?: string;
          };
          const nonceBytes =
            typeof body.nonce === "string" ? decodeKeyPinNonce(body.nonce) : undefined;
          if (nonceBytes === undefined) {
            res.writeHead(400);
            res.end();
            return;
          }
          let key: Uint8Array | undefined;
          if (typeof body.codeId === "string" && currentPairingCode !== undefined) {
            const expectedId = computeKeyPinCodeId(currentPairingCode, nonceBytes);
            if (constantTimeEqualBase64Url(expectedId, body.codeId)) {
              key = deriveKeyPinKey(currentPairingCode, nonceBytes);
            }
          } else if (body.sessionId === sessionId) {
            key = deriveKeyPinKey(expectedPinKeyBytes, nonceBytes);
          } else if (
            typeof body.tokenClaims === "string" &&
            options.sessionToken !== undefined &&
            options.sessionToken.startsWith(`${body.tokenClaims}.`)
          ) {
            key = deriveKeyPinKey(options.sessionToken, nonceBytes);
          }
          if (key === undefined) {
            res.writeHead(401);
            res.end();
            return;
          }
          const tlsSocket = req.socket as NodeTls.TLSSocket;
          const srvCert = tlsSocket.getCertificate();
          const certRaw =
            srvCert && "raw" in srvCert && Buffer.isBuffer(srvCert.raw)
              ? Uint8Array.from(srvCert.raw)
              : currentIdentities[0]!.certDer;
          const pin = computeCertPin(certRaw);
          const algorithms = currentIdentities.map((id) => id.alg);
          const mac = computeKeyPinMac({
            key,
            environmentId: options.environmentId,
            pin,
            algorithms,
          })!;
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ environmentId: options.environmentId, algorithms, mac }));
        };
        if (options.onKeyPinRequest !== undefined) {
          void options.onKeyPinRequest().then(respond, () => {
            res.destroy();
          });
        } else {
          respond();
        }
      });
      return;
    }

    if (req.method === "POST" && req.url === "/oauth/token") {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const respond = () => {
          if (res.destroyed || res.writableEnded) return;
          const dpopHeader = typeof req.headers.dpop === "string" ? req.headers.dpop : undefined;
          let htu: string | undefined;
          if (dpopHeader !== undefined) {
            const parts = dpopHeader.split(".");
            if (parts.length === 3) {
              const payload = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as {
                readonly htu?: string;
              };
              htu = payload.htu;
            }
          }
          const rebuiltUrl = `http://${req.headers.host}${req.url}`;
          observedDpopRequests.push({ host: req.headers.host, htu, rebuiltUrl });
          if (dpopHeader !== undefined && htu !== rebuiltUrl) {
            res.writeHead(401, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: "dpop_htu_mismatch", htu, rebuiltUrl }));
            return;
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              access_token: makeSignedToken(sessionId),
              issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
              token_type: dpopHeader !== undefined ? "DPoP" : "Bearer",
              expires_in: 3600,
              scope: "orchestration:read orchestration:operate",
              pinKey: expectedPinKey,
            }),
          );
        };
        if (options.onTokenRequest !== undefined) {
          void options.onTokenRequest().then(respond, () => {
            res.destroy();
          });
        } else {
          respond();
        }
      });
      return;
    }

    if (req.method === "GET" && req.url === "/ping") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, host: req.headers.host }));
      return;
    }

    res.writeHead(404);
    res.end();
  });

  httpServer.on("upgrade", (req, socket) => {
    if (req.url === "/ws") {
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
      );
      socket.on("data", (chunk: Buffer) => {
        socket.write(chunk);
      });
      return;
    }
    socket.destroy();
  });

  const defaultEcdhCurve = options.ecdhCurve ?? OPENSSL_HYBRID_PQ_ECDH_CURVE;
  const tlsServer = NodeTls.createServer(
    {
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      ecdhCurve: defaultEcdhCurve,
      ciphers: PREFERRED_TLS13_CIPHERS,
      cert: currentIdentities.map((id) => id.certPem),
      key: currentIdentities.map((id) => id.privateKeyPem),
    },
    (tlsSocket) => {
      serverHandshakes.push({ resumed: tlsSocket.isSessionReused() });
      tlsSocket.on("data", (chunk: Buffer) => {
        receivedTotalBytes += chunk.byteLength;
      });
      httpServer.emit("connection", tlsSocket);
    },
  );

  await new Promise<void>((resolve) => tlsServer.listen(0, "127.0.0.1", resolve));
  const address = tlsServer.address() as NodeNet.AddressInfo;

  return {
    origin: `http://127.0.0.1:${address.port}`,
    port: address.port,
    sessionId,
    expectedPinKey,
    observedDpopRequests,
    serverHandshakes,
    getReceivedTotalBytes: () => receivedTotalBytes,
    getReceivedNonKeyPinRequests: () => receivedNonKeyPinRequests,
    getReceivedKeyPinRequests: () => receivedKeyPinRequests,
    getReceivedTokenRequests: () => receivedTokenRequests,
    replaceIdentities: (
      next: ReadonlyArray<ReturnType<typeof generateSelfSignedTlsIdentity>>,
      ecdhCurve = defaultEcdhCurve,
    ) => {
      currentIdentities = next;
      // Same tlsServer instance retains session ticket keys, proving client ticket clearing on rotation.
      tlsServer.setSecureContext({
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        ecdhCurve,
        ciphers: PREFERRED_TLS13_CIPHERS,
        cert: next.map((id) => id.certPem),
        key: next.map((id) => id.privateKeyPem),
      });
    },
    close: async () => {
      await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
      httpServer.close();
    },
  };
}

function rawHttpGet(
  localHttpBaseUrl: string,
  path: string,
): Promise<{ status: number; body: string }> {
  const url = new URL(path, localHttpBaseUrl);
  return new Promise((resolve, reject) => {
    const req = NodeHttp.get(url, { agent: false }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }),
      );
    });
    req.on("error", reject);
  });
}

function rawWebSocketEcho(localHttpBaseUrl: string, payload: string): Promise<string> {
  const url = new URL(localHttpBaseUrl);
  return new Promise((resolve, reject) => {
    const sock = NodeNet.connect({ host: url.hostname, port: Number(url.port) }, () => {
      sock.write(
        `GET /ws HTTP/1.1\r\nHost: ${url.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n`,
      );
    });
    let upgraded = false;
    let headerBuf = "";
    let echoed = "";
    sock.on("data", (chunk: Buffer) => {
      if (!upgraded) {
        headerBuf += chunk.toString("utf8");
        const idx = headerBuf.indexOf("\r\n\r\n");
        if (idx !== -1) {
          if (!headerBuf.startsWith("HTTP/1.1 101")) {
            sock.destroy();
            reject(new Error(`Expected 101 Switching Protocols, got: ${headerBuf.slice(0, 64)}`));
            return;
          }
          upgraded = true;
          const remainder = headerBuf.slice(idx + 4);
          if (remainder.length > 0) echoed += remainder;
          sock.write(payload);
        }
        return;
      }
      echoed += chunk.toString("utf8");
      if (echoed.length >= payload.length) {
        sock.destroy();
        resolve(echoed);
      }
    });
    sock.on("error", reject);
  });
}

describe("DesktopPinnedTlsForward", () => {
  it.live(
    "holds onboarding strictly in memory until commit, enforces DPoP htu parity, keeps pinKey out of IPC, and forwards HTTP + WebSocket over PQ TLS 1.3",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-pinned-tls-" });
          const envId = EnvironmentId.make("env-desktop-pair");
          const code = "ABCDEFGHJKLMNPQRSTUV";
          const mldsa = generateSelfSignedTlsIdentity("ml-dsa-65");
          const p256 = generateSelfSignedTlsIdentity("p256");

          const box = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [mldsa, p256],
                pairingCode: code,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          const handshakes: Array<{
            readonly environmentId: EnvironmentId;
            readonly resumed: boolean;
            readonly kemGroup: string;
            readonly pqKem: boolean;
          }> = [];

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            const bootstrapped = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: "abcd-efgh-jklm-npqr-stuv",
            });
            expect(bootstrapped.environmentId).toBe(envId);
            expect(bootstrapped.label).toBe("Remote Box");
            expect(bootstrapped.posture).toEqual({
              mode: "pinned",
              alg: "ml-dsa-65",
              pqKem: true,
              pin: computeCertPin(mldsa.certDer),
            });
            expect(bootstrapped.localHttpBaseUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/$/);
            // Zero pin writes during bootstrapPairing.
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));

            const expectedTokenUrl = new URL("/oauth/token", bootstrapped.localHttpBaseUrl).href;
            const redeemed = yield* forward.redeemPairing({
              forwardClaim: bootstrapped.forwardClaim,
              pairingCode: code,
              dpopProof: makeFakeDpopProof(expectedTokenUrl),
            });
            expect(redeemed.token_type).toBe("DPoP");
            expect(redeemed.session_id).toBe(box.sessionId);
            expect(redeemed.posture).toEqual({
              mode: "pinned",
              alg: "ml-dsa-65",
              pqKem: true,
              pin: computeCertPin(mldsa.certDer),
            });
            expect("pinKey" in redeemed).toBe(false);
            expect(box.observedDpopRequests).toHaveLength(1);
            expect(box.observedDpopRequests[0]?.htu).toBe(expectedTokenUrl);
            expect(box.observedDpopRequests[0]?.rebuiltUrl).toBe(expectedTokenUrl);

            // Zero pin writes during redeemPairing until commit!
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));
            expect(yield* forward.getPosture(envId)).toBeNull();

            // Commit performs one atomic store write and promotes the live forwarder.
            expect(yield* forward.finishForwardClaim(bootstrapped.forwardClaim, true)).toBe(true);
            const stored = Option.getOrThrow(yield* store.getPin(envId));
            expect(stored.pin.alg).toBe("ml-dsa-65");
            expect(stored.pin.pqKem).toBe(true);
            expect(stored.sessionId).toBe(box.sessionId);
            expect(stored.pinKey).toBe(box.expectedPinKey);

            // ensureForward reuses the promoted loopback forwarder for HTTP and WebSocket upgrades.
            const ensured = yield* forward.ensureForward({
              environmentId: envId,
              remoteHttpBaseUrl: box.origin,
            });
            expect(ensured.localHttpBaseUrl).toBe(bootstrapped.localHttpBaseUrl);

            const httpRes = yield* Effect.promise(() =>
              rawHttpGet(ensured.localHttpBaseUrl, "/ping"),
            );
            expect(httpRes.status).toBe(200);
            expect(JSON.parse(httpRes.body)).toMatchObject({ ok: true });

            const wsReply = yield* Effect.promise(() =>
              rawWebSocketEcho(ensured.localHttpBaseUrl, "hello-pqc-ws"),
            );
            expect(wsReply).toBe("hello-pqc-ws");
            expect(handshakes.some((h) => h.pqKem)).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                onHandshake: (info) => handshakes.push(info),
              }),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "leaves disk store untouched on cancel before commit, preserves existing pin on re-pair cancel, and refuses mismatched certs with zero application bytes",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const baseDir = yield* fs.makeTempDirectoryScoped({
            prefix: "t3-desktop-pinned-cancel-",
          });
          const envId = EnvironmentId.make("env-desktop-refuse");
          const code = "CDEFGHJKLMNPQRSTUVWX";
          const realId = generateSelfSignedTlsIdentity("ml-dsa-65");
          const altId = generateSelfSignedTlsIdentity("ml-dsa-65");
          const rogueId = generateSelfSignedTlsIdentity("ml-dsa-65");

          const realBox = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [realId],
                pairingCode: code,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );
          const altBox = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [altId],
                pairingCode: code,
                sessionId: AuthSessionId.make("sess-alt-repair"),
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );
          const rogueBox = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [rogueId],
                signingSecret: Uint8Array.from({ length: 32 }, (_, i) => 0xfe - i),
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          let savePinCalls = 0;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // 1. New pairing cancelled before commit: zero savePin calls, store untouched, listener closed.
            const canceled = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: realBox.origin,
              pairingCode: code,
            });
            yield* forward.redeemPairing({
              forwardClaim: canceled.forwardClaim,
              pairingCode: code,
            });
            expect(savePinCalls).toBe(0);
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));
            expect(yield* forward.finishForwardClaim(canceled.forwardClaim, false)).toBe(true);
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));
            expect(yield* forward.getPosture(envId)).toBeNull();
            expect(
              yield* Effect.promise(() => probeTcpConnectErrorCode(canceled.localHttpBaseUrl)),
            ).toBe("ECONNREFUSED");

            // 2. Pair and commit realId, then start a re-pair with altId and cancel before commit.
            const paired = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: realBox.origin,
              pairingCode: code,
            });
            yield* forward.redeemPairing({
              forwardClaim: paired.forwardClaim,
              pairingCode: code,
            });
            expect(yield* forward.finishForwardClaim(paired.forwardClaim, true)).toBe(true);
            expect(savePinCalls).toBe(1);
            const committedPin = Option.getOrThrow(yield* store.getPin(envId));

            const repair = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: altBox.origin,
              pairingCode: code,
              expectedEnvironmentId: envId,
            });
            yield* forward.redeemPairing({
              forwardClaim: repair.forwardClaim,
              pairingCode: code,
            });
            // Still zero writes during re-pair!
            expect(savePinCalls).toBe(1);
            expect(Option.getOrThrow(yield* store.getPin(envId))).toEqual(committedPin);
            expect(yield* forward.finishForwardClaim(repair.forwardClaim, false)).toBe(true);
            // Existing pin and live forward remain untouched.
            expect(Option.getOrThrow(yield* store.getPin(envId))).toEqual(committedPin);
            expect(
              (yield* Effect.promise(() => rawHttpGet(paired.localHttpBaseUrl, "/ping"))).status,
            ).toBe(200);

            // 3. Mismatched server certificate sends zero application bytes and keeps pin on realId.
            const rogueForward = yield* forward.ensureForward({
              environmentId: envId,
              remoteHttpBaseUrl: rogueBox.origin,
            });
            const failed = yield* Effect.tryPromise({
              try: () => rawHttpGet(rogueForward.localHttpBaseUrl, "/ping"),
              catch: (error) => String(error),
            }).pipe(Effect.flip);
            expect(failed).toBeDefined();
            expect(rogueBox.getReceivedNonKeyPinRequests()).toBe(0);
            expect(Option.getOrThrow(yield* store.getPin(envId)).pin.pin).toBe(
              computeCertPin(realId.certDer),
            );

            // 4. Without pinKey (e.g. after trusted HTTPS retirement), zero bytes at all reach rogue server.
            yield* store.retirePinKeyAndReplacePin({
              environmentId: envId,
              pin: Option.getOrThrow(yield* store.getPin(envId)).pin,
            });
            const bytesBefore = rogueBox.getReceivedTotalBytes();
            const failedNoPinKey = yield* Effect.tryPromise({
              try: () => rawHttpGet(rogueForward.localHttpBaseUrl, "/ping"),
              catch: (error) => String(error),
            }).pipe(Effect.flip);
            expect(failedNoPinKey).toBeDefined();
            expect(rogueBox.getReceivedTotalBytes()).toBe(bytesBefore);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                wrapStore: (real) => ({
                  ...real,
                  savePin: (input) => {
                    savePinCalls += 1;
                    return real.savePin(input);
                  },
                }),
              }),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "silently re-pins via pinKey without resuming old tickets, upgrades p256->ml-dsa-65, rejects algorithm downgrades, and retires pinKey over trusted HTTPS even mid-re-pin",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-pinned-rot-" });
          const envId = EnvironmentId.make("env-desktop-rotate");
          const code = "DEFGHJKLMNPQRSTUVWXY";
          const mldsa1 = generateSelfSignedTlsIdentity("ml-dsa-65");
          const mldsa2 = generateSelfSignedTlsIdentity("ml-dsa-65");
          const p256_1 = generateSelfSignedTlsIdentity("p256");
          const p256_2 = generateSelfSignedTlsIdentity("p256");

          let holdKeyPinResolve: (() => void) | undefined;
          let keyPinEnteredResolve: (() => void) | undefined;
          let shouldHoldKeyPin = false;

          const box = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [mldsa1, p256_1],
                pairingCode: code,
                onKeyPinRequest: async () => {
                  if (!shouldHoldKeyPin) return;
                  keyPinEnteredResolve?.();
                  await new Promise<void>((resolve) => {
                    holdKeyPinResolve = resolve;
                  });
                },
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          // Phase 1: P-256-only client pairs, caches ticket, rotates, and silently re-pins via pinKey.
          const p256Handshakes: Array<{ readonly resumed: boolean }> = [];
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            const bootstrapped = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
            });
            expect(bootstrapped.posture.alg).toBe("p256");
            yield* forward.redeemPairing({
              forwardClaim: bootstrapped.forwardClaim,
              pairingCode: code,
            });
            expect(yield* forward.finishForwardClaim(bootstrapped.forwardClaim, true)).toBe(true);

            expect(
              (yield* Effect.promise(() => rawHttpGet(bootstrapped.localHttpBaseUrl, "/ping")))
                .status,
            ).toBe(200);

            box.replaceIdentities([mldsa1, p256_2]);
            const beforeRot = p256Handshakes.length;
            expect(
              (yield* Effect.promise(() => rawHttpGet(bootstrapped.localHttpBaseUrl, "/ping")))
                .status,
            ).toBe(200);

            const postRot = p256Handshakes.slice(beforeRot);
            expect(postRot.length).toBeGreaterThanOrEqual(1);
            expect(postRot[0]?.resumed).toBe(false);
            expect(Option.getOrThrow(yield* store.getPin(envId)).pin.pin).toBe(
              computeCertPin(p256_2.certDer),
            );
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                onHandshake: (info) => p256Handshakes.push({ resumed: info.resumed }),
              }),
            ),
          );

          // Phase 2: Upgraded ML-DSA client upgrades via pinKey, rejects downgrades, and retires pinKey mid-re-pin.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // Silent p256 -> ml-dsa-65 upgrade via pinKey.
            const upgraded = yield* forward.syncReportedPins({
              environmentId: envId,
              reportedPins: [
                { alg: "ml-dsa-65", pin: computeCertPin(mldsa1.certDer) },
                { alg: "p256", pin: computeCertPin(p256_2.certDer) },
              ],
              remoteHttpBaseUrls: [box.origin],
              viaTrustedHttps: false,
            });
            expect(upgraded?.alg).toBe("ml-dsa-65");
            expect(upgraded?.pin).toBe(computeCertPin(mldsa1.certDer));

            // Hold a pinKey re-pin mid-flight while trusted HTTPS replaces the pin and retires pinKey.
            const ensured = yield* forward.ensureForward({
              environmentId: envId,
              remoteHttpBaseUrl: box.origin,
            });
            box.replaceIdentities([mldsa2, p256_2]);
            const keyPinEntered = new Promise<void>((resolve) => {
              keyPinEnteredResolve = resolve;
            });
            shouldHoldKeyPin = true;
            const repinReq = Effect.promise(() =>
              rawHttpGet(ensured.localHttpBaseUrl, "/ping").catch(() => null),
            );
            const repinFiber = yield* Effect.forkChild(repinReq, { startImmediately: true });
            yield* Effect.promise(() => keyPinEntered);

            const trustedPosture = yield* forward.syncReportedPins({
              environmentId: envId,
              reportedPins: [{ alg: "ml-dsa-65", pin: computeCertPin(mldsa2.certDer) }],
              remoteHttpBaseUrls: [box.origin],
              viaTrustedHttps: true,
            });
            expect(trustedPosture?.pin).toBe(computeCertPin(mldsa2.certDer));
            expect(Option.getOrThrow(yield* store.getPin(envId)).pinKey).toBeUndefined();

            // Release held in-flight pinKey re-pin: it MUST NOT restore old pinKey.
            shouldHoldKeyPin = false;
            holdKeyPinResolve?.();
            yield* Fiber.join(repinFiber);
            const afterRace = Option.getOrThrow(yield* store.getPin(envId));
            expect(afterRace.pin.pin).toBe(computeCertPin(mldsa2.certDer));
            expect(afterRace.pinKey).toBeUndefined();

            // Reject ml-dsa-65 -> p256 downgrade across syncReportedPins (pinned + trusted HTTPS),
            // bootstrapPairing re-pair, and store.savePin.
            box.replaceIdentities([p256_2]);
            expect(
              (yield* forward.syncReportedPins({
                environmentId: envId,
                reportedPins: [{ alg: "p256", pin: computeCertPin(p256_2.certDer) }],
                remoteHttpBaseUrls: [box.origin],
                viaTrustedHttps: false,
              }))?.alg,
            ).toBe("ml-dsa-65");
            expect(
              (yield* forward.syncReportedPins({
                environmentId: envId,
                reportedPins: [{ alg: "p256", pin: computeCertPin(p256_2.certDer) }],
                remoteHttpBaseUrls: [box.origin],
                viaTrustedHttps: true,
              }))?.alg,
            ).toBe("ml-dsa-65");

            const repairDowngradeErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: box.origin,
                pairingCode: code,
                expectedEnvironmentId: envId,
              })
              .pipe(Effect.flip);
            expect(repairDowngradeErr.reason).toBe("algorithm_downgrade");

            const storeDowngradeSaved = yield* store.savePin({
              environmentId: envId,
              entry: {
                pin: {
                  certDerBase64: Buffer.from(p256_2.certDer).toString("base64"),
                  alg: "p256",
                  pin: computeCertPin(p256_2.certDer),
                  pqKem: true,
                },
              },
            });
            expect(storeDowngradeSaved).toBe(false);
            expect(Option.getOrThrow(yield* store.getPin(envId)).pin.alg).toBe("ml-dsa-65");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: [
                  "ml-dsa-65",
                  "p256",
                ] satisfies ReadonlyArray<TlsIdentityAlgorithm>,
              }),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "persists PQ KEM ratchet on upgrade and refuses classical ECDHE downgrades across restart, re-pair, and syncReportedPins",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-pinned-pq-" });
          const envId = EnvironmentId.make("env-desktop-pq");
          const code = "FGHJKLMNPQRSTUVWX234";
          const p256 = generateSelfSignedTlsIdentity("p256");
          const p256Alt = generateSelfSignedTlsIdentity("p256");

          const box = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [p256],
                pairingCode: code,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          // Phase 1: Pair classical, then server upgrades to hybrid PQ -> ratchet persists to disk.
          const pqPersisted = yield* Deferred.make<void>();
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
            });
            expect(boot.posture.pqKem).toBe(false);
            yield* forward.redeemPairing({ forwardClaim: boot.forwardClaim, pairingCode: code });
            expect(yield* forward.finishForwardClaim(boot.forwardClaim, true)).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envId)).pin.pqKem).toBe(false);

            // Server enables hybrid PQ; next request triggers onPqKemRatcheted -> persists pqKem: true.
            box.replaceIdentities([p256], OPENSSL_HYBRID_PQ_ECDH_CURVE);
            expect(
              (yield* Effect.promise(() => rawHttpGet(boot.localHttpBaseUrl, "/ping"))).status,
            ).toBe(200);
            expect((yield* forward.getPosture(envId))?.pqKem).toBe(true);
            yield* Deferred.await(pqPersisted);
            expect(Option.getOrThrow(yield* store.getPin(envId)).pin.pqKem).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  markPqKemRatcheted: (input) =>
                    real
                      .markPqKemRatcheted(input)
                      .pipe(Effect.tap(() => Deferred.succeed(pqPersisted, undefined))),
                }),
              }),
            ),
          );

          // Phase 2: Server downgrades back to classical ECDHE; restarted client refuses everywhere.
          box.replaceIdentities([p256], CLASSICAL_ECDH_CURVE);
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            const keyPinBefore = box.getReceivedKeyPinRequests();
            // Re-pair (without expectedEnvironmentId) refuses classical ECDHE BEFORE /api/auth/key-pin.
            const bootErr = yield* forward
              .bootstrapPairing({ remoteHttpBaseUrl: box.origin, pairingCode: code })
              .pipe(Effect.flip);
            expect(bootErr.reason).toBe("pq_kem_required");
            expect(box.getReceivedKeyPinRequests()).toBe(keyPinBefore);

            // Live ensureForward refuses classical ECDHE.
            const ensured = yield* forward.ensureForward({
              environmentId: envId,
              remoteHttpBaseUrl: box.origin,
            });
            const reqErr = yield* Effect.tryPromise({
              try: () => rawHttpGet(ensured.localHttpBaseUrl, "/ping"),
              catch: (e) => String(e),
            }).pipe(Effect.flip);
            expect(reqErr).toBeDefined();

            // Store savePin (with and without expectedCurrentPin) and retirePinKeyAndReplacePin refuse classical downgrade.
            const existing = Option.getOrThrow(yield* store.getPin(envId));
            const classicalPin: StoredTlsPin = {
              certDerBase64: Buffer.from(p256Alt.certDer).toString("base64"),
              alg: "p256",
              pin: computeCertPin(p256Alt.certDer),
              pqKem: false,
            };
            expect(
              yield* store.savePin({
                environmentId: envId,
                entry: { pin: classicalPin },
                expectedCurrentPin: existing.pin.pin,
              }),
            ).toBe(false);
            expect(
              yield* store.savePin({
                environmentId: envId,
                entry: { pin: classicalPin },
              }),
            ).toBe(false);
            expect(
              (yield* store.retirePinKeyAndReplacePin({
                environmentId: envId,
                pin: classicalPin,
              })).replaced,
            ).toBe(false);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir, { supportedAlgorithms: ["p256"] })));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "fences stale onboarding sessions across trusted HTTPS replacement and concurrent commits (B1), coordinates catalog commit failures (B2), rejects classical sessions colliding with concurrent PQ ratchets (B3), and covers legacy token-claims upgrade + forget during in-flight pinKey re-pin",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-b1-b3-" });
          const envId = EnvironmentId.make("env-desktop-b1-b3");
          const code = "HJKLMNPQRSTUVWXYZ234";
          const mldsa1 = generateSelfSignedTlsIdentity("ml-dsa-65");
          const mldsa2 = generateSelfSignedTlsIdentity("ml-dsa-65");
          const mldsa3 = generateSelfSignedTlsIdentity("ml-dsa-65");

          let holdKeyPinResolve: (() => void) | undefined;
          let keyPinEnteredResolve: (() => void) | undefined;
          let holdKeyPin = false;

          const box = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [mldsa1],
                pairingCode: code,
                onKeyPinRequest: async () => {
                  if (!holdKeyPin) return;
                  keyPinEnteredResolve?.();
                  await new Promise<void>((resolve) => {
                    holdKeyPinResolve = resolve;
                  });
                },
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          // B1 + B2: trusted HTTPS replacement fences pending sessions at redeem and commit,
          // sibling sessions cannot clobber each other, and commitForwardClaim handles CAS conflict + failures.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // Initial pair with CAS conflict retry via commitForwardClaim.
            const initialBoot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
            });
            yield* forward.redeemPairing({
              forwardClaim: initialBoot.forwardClaim,
              pairingCode: code,
            });
            const conflictRes = yield* forward.commitForwardClaim(
              initialBoot.forwardClaim,
              Effect.succeed("conflict" as const),
            );
            expect(conflictRes).toEqual({ saved: false, retryable: true, conflict: true });
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));

            const retryRes = yield* forward.commitForwardClaim(
              initialBoot.forwardClaim,
              Effect.succeed("stored" as const),
            );
            expect(retryRes).toEqual({ saved: true, retryable: false });
            expect(Option.getOrThrow(yield* store.getPin(envId)).pin.pin).toBe(
              computeCertPin(mldsa1.certDer),
            );

            // B1(a): trusted HTTPS replaces cert1 -> cert2 (retiring pinKey) between bootstrap and redeem.
            const staleBeforeRedeem = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
              expectedEnvironmentId: envId,
            });
            // B1(b): second session redeems before trusted HTTPS replaces cert1 -> cert2.
            const staleBeforeCommit = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
              expectedEnvironmentId: envId,
            });
            yield* forward.redeemPairing({
              forwardClaim: staleBeforeCommit.forwardClaim,
              pairingCode: code,
            });

            box.replaceIdentities([mldsa2]);
            const synced = yield* forward.syncReportedPins({
              environmentId: envId,
              reportedPins: [{ alg: "ml-dsa-65", pin: computeCertPin(mldsa2.certDer) }],
              remoteHttpBaseUrls: [box.origin],
              viaTrustedHttps: true,
            });
            expect(synced?.pin).toBe(computeCertPin(mldsa2.certDer));
            expect(Option.getOrThrow(yield* store.getPin(envId)).pinKey).toBeUndefined();

            // Stale session (a) rejected at redeemPairing.
            const redeemStaleErr = yield* forward
              .redeemPairing({ forwardClaim: staleBeforeRedeem.forwardClaim, pairingCode: code })
              .pipe(Effect.flip);
            expect(redeemStaleErr.reason).toBe("claim_invalid");

            // Stale session (b) rejected BEFORE writeCatalog and never resurrects pinKey or cert1.
            let staleWriteCalls = 0;
            const staleCommit = yield* forward.commitForwardClaim(
              staleBeforeCommit.forwardClaim,
              Effect.sync(() => {
                staleWriteCalls += 1;
                return "stored" as const;
              }),
            );
            expect(staleCommit).toEqual({ saved: false, retryable: false });
            expect(staleWriteCalls).toBe(0);
            const afterStale = Option.getOrThrow(yield* store.getPin(envId));
            expect(afterStale.pin.pin).toBe(computeCertPin(mldsa2.certDer));
            expect(afterStale.pinKey).toBeUndefined();

            // Two concurrent pending sessions: committing A fences B so B cannot overwrite A.
            const siblingA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
              expectedEnvironmentId: envId,
            });
            const siblingB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
              expectedEnvironmentId: envId,
            });
            yield* forward.redeemPairing({
              forwardClaim: siblingA.forwardClaim,
              pairingCode: code,
            });
            yield* forward.redeemPairing({
              forwardClaim: siblingB.forwardClaim,
              pairingCode: code,
            });
            expect(yield* forward.finishForwardClaim(siblingA.forwardClaim, true)).toBe(true);
            expect(yield* forward.finishForwardClaim(siblingB.forwardClaim, true)).toBe(false);

            // forgetEnvironment during in-flight pinKey re-pin aborts re-pin and never resurrects pin.
            box.replaceIdentities([mldsa3]);
            const keyPinEntered = new Promise<void>((resolve) => {
              keyPinEnteredResolve = resolve;
            });
            holdKeyPin = true;
            const repinFiber = yield* Effect.forkChild(
              Effect.promise(() =>
                rawHttpGet(siblingA.localHttpBaseUrl, "/ping").catch(() => null),
              ),
              { startImmediately: true },
            );
            yield* Effect.promise(() => keyPinEntered);
            yield* forward.forgetEnvironment(envId);
            holdKeyPin = false;
            holdKeyPinResolve?.();
            yield* Fiber.join(repinFiber);
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // B2: savePin failure mid-commit surfaces `{ saved: false, retryable: false }` instead of `"stored"`.
          const failSaveDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-b2-fail-" });
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
            });
            yield* forward.redeemPairing({ forwardClaim: boot.forwardClaim, pairingCode: code });
            const res = yield* forward.commitForwardClaim(
              boot.forwardClaim,
              Effect.succeed("stored" as const),
            );
            expect(res).toEqual({ saved: false, retryable: false });
            expect(
              yield* Effect.promise(() => probeTcpConnectErrorCode(boot.localHttpBaseUrl)),
            ).toBe("ECONNREFUSED");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(failSaveDir, {
                wrapStore: (real) => ({
                  ...real,
                  savePin: () =>
                    Effect.fail(
                      new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                        reason: "storage_unavailable",
                        message: "Simulated keychain lock during commit.",
                      }),
                    ),
                }),
              }),
            ),
          );

          // B3: classical onboarding colliding with a concurrent PQ ratchet fails closed everywhere.
          const pqRaceDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-b3-pq-" });
          const pqEnvId = EnvironmentId.make("env-desktop-b3-pq");
          const p256 = generateSelfSignedTlsIdentity("p256");
          const pqBox = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: pqEnvId,
                identities: [p256],
                pairingCode: code,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // Pair & commit classical baseline.
            const baseBoot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: pqBox.origin,
              pairingCode: code,
            });
            yield* forward.redeemPairing({
              forwardClaim: baseBoot.forwardClaim,
              pairingCode: code,
            });
            expect(yield* forward.finishForwardClaim(baseBoot.forwardClaim, true)).toBe(true);

            // Start two classical re-pair sessions: one paused before redeem, one already redeemed.
            const classicalBeforeRedeem = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: pqBox.origin,
              pairingCode: code,
              expectedEnvironmentId: pqEnvId,
            });
            const classicalBeforeCommit = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: pqBox.origin,
              pairingCode: code,
              expectedEnvironmentId: pqEnvId,
            });
            yield* forward.redeemPairing({
              forwardClaim: classicalBeforeCommit.forwardClaim,
              pairingCode: code,
            });

            // Now the environment ratchets to PQ KEM on disk (without bumping epoch).
            expect(yield* store.markPqKemRatcheted({ environmentId: pqEnvId })).toBe(true);

            // Classical session before redeem must fail with pq_kem_required (never stamp pqKem: true).
            const redeemErr = yield* forward
              .redeemPairing({
                forwardClaim: classicalBeforeRedeem.forwardClaim,
                pairingCode: code,
              })
              .pipe(Effect.flip);
            expect(redeemErr.reason).toBe("pq_kem_required");

            // Classical session before commit must fail closed before writeCatalog.
            let pqWriteCalls = 0;
            const commitRes = yield* forward.commitForwardClaim(
              classicalBeforeCommit.forwardClaim,
              Effect.sync(() => {
                pqWriteCalls += 1;
                return "stored" as const;
              }),
            );
            expect(commitRes).toEqual({ saved: false, retryable: false });
            expect(pqWriteCalls).toBe(0);
            expect(Option.getOrThrow(yield* store.getPin(pqEnvId)).pin.pqKem).toBe(true);
          }).pipe(Effect.provide(makeDesktopLayers(pqRaceDir, { supportedAlgorithms: ["p256"] })));

          // Legacy ensureForward token-claims upgrade installs pin without pinKey and forwards HTTP.
          const legacyUpgradeDir = yield* fs.makeTempDirectoryScoped({
            prefix: "t3-desktop-token-upgrade-",
          });
          const upgradeEnvId = EnvironmentId.make("env-desktop-upgrade");
          const upgradeSessionId = AuthSessionId.make("sess-legacy-upgrade");
          const upgradeToken = makeSignedToken(upgradeSessionId);
          const upgradeBox = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: upgradeEnvId,
                identities: [mldsa3],
                sessionId: upgradeSessionId,
                sessionToken: upgradeToken,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const upgraded = yield* forward.ensureForward({
              environmentId: upgradeEnvId,
              remoteHttpBaseUrl: upgradeBox.origin,
              bearerToken: upgradeToken,
            });
            expect(upgraded.posture.alg).toBe("ml-dsa-65");
            expect(
              (yield* Effect.promise(() => rawHttpGet(upgraded.localHttpBaseUrl, "/ping"))).status,
            ).toBe(200);
            const stored = Option.getOrThrow(yield* store.getPin(upgradeEnvId));
            expect(stored.pin.pin).toBe(computeCertPin(mldsa3.certDer));
            expect(stored.pinKey).toBeUndefined();
          }).pipe(Effect.provide(makeDesktopLayers(legacyUpgradeDir)));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.effect(
    "enforces durable 15-minute pairing-code deadlines, blocks 12-char codes, guards safeStorage/corrupt stores, and strips legacy pendingRollback on load",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-pinned-dl-" });
          const envId = EnvironmentId.make("env-desktop-dl");
          const code = "EFGHJKLMNPQRSTUVWXYZ";
          const mldsa = generateSelfSignedTlsIdentity("ml-dsa-65");

          const box = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({ environmentId: envId, identities: [mldsa], pairingCode: code }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          // 1. 12-char legacy code fails closed without touching network.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const err = yield* forward
              .bootstrapPairing({ remoteHttpBaseUrl: box.origin, pairingCode: "Q8RZ-3NWD-5KTC" })
              .pipe(Effect.flip);
            expect(err.reason).toBe("plaintext_opt_in_required");
            expect(box.getReceivedKeyPinRequests()).toBe(0);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // 2. Durable 15-minute pairing-code deadline persists across restarts.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
            });
            yield* forward.finishForwardClaim(boot.forwardClaim, false);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          yield* TestClock.adjust(Duration.minutes(16));
          const keyPinCountBeforeExpiry = box.getReceivedKeyPinRequests();
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const expired = yield* forward
              .bootstrapPairing({ remoteHttpBaseUrl: box.origin, pairingCode: code })
              .pipe(Effect.flip);
            expect(expired.reason).toBe("code_deadline_expired");
            expect(box.getReceivedKeyPinRequests()).toBe(keyPinCountBeforeExpiry);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // 3. No plaintext writes when safeStorage is unavailable.
          const noStorageDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-no-safestorage-" });
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const err = yield* store
              .savePin({
                environmentId: envId,
                entry: {
                  pin: {
                    certDerBase64: Buffer.from(mldsa.certDer).toString("base64"),
                    alg: "ml-dsa-65",
                    pin: computeCertPin(mldsa.certDer),
                    pqKem: true,
                  },
                },
              })
              .pipe(Effect.flip);
            expect(err.reason).toBe("storage_unavailable");
            assert.isFalse(
              yield* fs.exists(path.join(noStorageDir, "userdata", "pinned-tls-pins.json")),
            );
          }).pipe(Effect.provide(makeDesktopLayers(noStorageDir, { encryptionAvailable: false })));

          // 4. Legacy store file containing `pendingRollback` loads cleanly and strips the legacy field.
          const legacyDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-legacy-store-" });
          const legacyStorePath = path.join(legacyDir, "userdata", "pinned-tls-pins.json");
          const legacyPayload = JSON.stringify({
            version: 1,
            pins: {
              [envId]: {
                pin: {
                  certDerBase64: Buffer.from(mldsa.certDer).toString("base64"),
                  alg: "ml-dsa-65",
                  pin: computeCertPin(mldsa.certDer),
                  pqKem: true,
                },
                sessionId: box.sessionId,
                pinKey: box.expectedPinKey,
                knownOrigins: [box.origin],
                pendingRollback: {
                  claimId: "legacy-claim-1",
                  baseline: null,
                  stagedBaselines: [],
                },
              },
            },
            codeDeadlines: {},
          });
          yield* fs.makeDirectory(path.dirname(legacyStorePath), { recursive: true });
          yield* fs.writeFileString(
            legacyStorePath,
            JSON.stringify({
              version: 1,
              encryptedPayload: Buffer.from(`enc:${legacyPayload}`, "utf8").toString("base64"),
            }),
          );

          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const loaded = Option.getOrThrow(yield* store.getPin(envId));
            expect(loaded.pin.pin).toBe(computeCertPin(mldsa.certDer));
            expect(loaded.pinKey).toBe(box.expectedPinKey);
            expect("pendingRollback" in loaded).toBe(false);
            expect((yield* forward.getPosture(envId))?.pin).toBe(computeCertPin(mldsa.certDer));

            // Subsequent write cleanly omits `pendingRollback` from disk.
            yield* store.recordKnownOrigin({
              environmentId: envId,
              origin: "http://127.0.0.1:9999",
            });
            const persistedEnvelope = JSON.parse(yield* fs.readFileString(legacyStorePath)) as {
              readonly encryptedPayload: string;
            };
            const decrypted = Buffer.from(persistedEnvelope.encryptedPayload, "base64").toString(
              "utf8",
            );
            expect(decrypted.includes("pendingRollback")).toBe(false);
          }).pipe(Effect.provide(makeDesktopLayers(legacyDir)));

          // 5. Transient keychain decrypt denials preserve stored pins; blank/corrupt stores classify as store_corrupt.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const denied = yield* forward.getPosture(envId).pipe(Effect.flip);
            expect(denied.reason).toBe("storage_unavailable");
          }).pipe(Effect.provide(makeDesktopLayers(legacyDir, { decryptFails: true })));

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            expect((yield* forward.getPosture(envId))?.pin).toBe(computeCertPin(mldsa.certDer));
          }).pipe(Effect.provide(makeDesktopLayers(legacyDir)));

          const corruptDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-corrupt-store-" });
          const corruptPath = path.join(corruptDir, "userdata", "pinned-tls-pins.json");
          yield* fs.makeDirectory(path.dirname(corruptPath), { recursive: true });
          yield* fs.writeFileString(corruptPath, "   ");
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const err = yield* forward.getPosture(envId).pipe(Effect.flip);
            expect(err.reason).toBe("store_corrupt");
            assert.isTrue(yield* fs.exists(corruptPath));
          }).pipe(Effect.provide(makeDesktopLayers(corruptDir)));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "fences forgetEnvironment against in-flight bootstrap, redeem, commit, and syncReportedPins, and fails closed on originless PQ pin with unreadable catalog",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-fence-" });
          const envId = EnvironmentId.make("env-desktop-fence");
          const code = "GHJKLMNPQRSTUVWXYZ23";
          const mldsa = generateSelfSignedTlsIdentity("ml-dsa-65");

          let descriptorHoldResolve: (() => void) | undefined;
          let descriptorEnteredResolve: (() => void) | undefined;
          let holdDescriptor = false;

          let tokenHoldResolve: (() => void) | undefined;
          let tokenEnteredResolve: (() => void) | undefined;
          let holdToken = false;

          const box = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [mldsa],
                pairingCode: code,
                onDescriptorRequest: async () => {
                  if (!holdDescriptor) return;
                  descriptorEnteredResolve?.();
                  await new Promise<void>((r) => {
                    descriptorHoldResolve = r;
                  });
                },
                onTokenRequest: async () => {
                  if (!holdToken) return;
                  tokenEnteredResolve?.();
                  await new Promise<void>((r) => {
                    tokenHoldResolve = r;
                  });
                },
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // 1. forgetEnvironment during in-flight bootstrapPairing (without expectedEnvironmentId).
            const descEntered = new Promise<void>((r) => {
              descriptorEnteredResolve = r;
            });
            holdDescriptor = true;
            const bootFiber = yield* Effect.forkChild(
              forward
                .bootstrapPairing({ remoteHttpBaseUrl: box.origin, pairingCode: code })
                .pipe(Effect.flip),
              { startImmediately: true },
            );
            yield* Effect.promise(() => descEntered);
            yield* forward.forgetEnvironment(envId);
            holdDescriptor = false;
            descriptorHoldResolve?.();
            const bootErr = yield* Fiber.join(bootFiber);
            expect(bootErr.reason).toBe("claim_invalid");
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));

            // 2. forgetEnvironment during in-flight redeemPairing.
            const boot2 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
            });
            const tokEntered = new Promise<void>((r) => {
              tokenEnteredResolve = r;
            });
            holdToken = true;
            const redeemFiber = yield* Effect.forkChild(
              forward
                .redeemPairing({ forwardClaim: boot2.forwardClaim, pairingCode: code })
                .pipe(Effect.flip),
              { startImmediately: true },
            );
            yield* Effect.promise(() => tokEntered);
            yield* forward.forgetEnvironment(envId);
            holdToken = false;
            tokenHoldResolve?.();
            const redeemErr = yield* Fiber.join(redeemFiber);
            expect(redeemErr.reason).toBe("claim_invalid");
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));
            expect(
              yield* Effect.promise(() => probeTcpConnectErrorCode(boot2.localHttpBaseUrl)),
            ).toBe("ECONNREFUSED");

            // 3. forgetEnvironment between redeemPairing and finishForwardClaim(claim, true) cannot resurrect.
            const boot3 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
            });
            yield* forward.redeemPairing({ forwardClaim: boot3.forwardClaim, pairingCode: code });
            yield* forward.forgetEnvironment(envId);
            expect(yield* forward.finishForwardClaim(boot3.forwardClaim, true)).toBe(false);
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));

            // 4. forgetEnvironment during in-flight syncReportedPins (outside opLock) cannot resurrect.
            let syncProbeEnteredResolve: (() => void) | undefined;
            const syncProbeEntered = new Promise<void>((resolve) => {
              syncProbeEnteredResolve = resolve;
            });
            let releaseSyncProbeResolve: (() => void) | undefined;
            const releaseSyncProbe = new Promise<void>((resolve) => {
              releaseSyncProbeResolve = resolve;
            });
            const pausingProxy = yield* Effect.acquireRelease(
              Effect.promise(
                () =>
                  new Promise<{ readonly origin: string; readonly close: () => Promise<void> }>(
                    (resolve) => {
                      const sockets = new Set<NodeNet.Socket>();
                      const srv = NodeNet.createServer((clientSock) => {
                        sockets.add(clientSock);
                        clientSock.pause();
                        syncProbeEnteredResolve?.();
                        void releaseSyncProbe.then(() => {
                          if (clientSock.destroyed) return;
                          const up = NodeNet.connect({ host: "127.0.0.1", port: box.port });
                          sockets.add(up);
                          clientSock.pipe(up);
                          up.pipe(clientSock);
                        });
                      });
                      srv.listen(0, "127.0.0.1", () => {
                        const addr = srv.address() as NodeNet.AddressInfo;
                        resolve({
                          origin: `http://127.0.0.1:${addr.port}`,
                          close: () =>
                            new Promise<void>((done) => {
                              for (const s of sockets) s.destroy();
                              srv.close(() => done());
                            }),
                        });
                      });
                    },
                  ),
              ),
              (p) => Effect.promise(() => p.close()),
            );
            const syncFiber = yield* Effect.forkChild(
              forward.syncReportedPins({
                environmentId: envId,
                reportedPins: [{ alg: "ml-dsa-65", pin: computeCertPin(mldsa.certDer) }],
                remoteHttpBaseUrls: [pausingProxy.origin],
                viaTrustedHttps: true,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => syncProbeEntered);
            yield* forward.forgetEnvironment(envId);
            releaseSyncProbeResolve?.();
            expect(yield* Fiber.join(syncFiber)).toBeNull();
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));

            // 5. closeAll closes pending forwarders and prevents later commit.
            const boot4 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
            });
            yield* forward.redeemPairing({ forwardClaim: boot4.forwardClaim, pairingCode: code });
            yield* forward.closeAll;
            expect(yield* forward.finishForwardClaim(boot4.forwardClaim, true)).toBe(false);
            expect(
              yield* Effect.promise(() => probeTcpConnectErrorCode(boot4.localHttpBaseUrl)),
            ).toBe("ECONNREFUSED");
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // 5. forgetEnvironment propagates store.deletePin errors directly under opLock.
          const delFailDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-del-fail-" });
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const err = yield* forward.forgetEnvironment(envId).pipe(Effect.flip);
            expect(err.reason).toBe("storage_unavailable");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(delFailDir, {
                wrapStore: (real) => ({
                  ...real,
                  deletePin: () =>
                    Effect.fail(
                      new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                        reason: "storage_unavailable",
                        message: "Simulated keychain lock on delete.",
                      }),
                    ),
                }),
              }),
            ),
          );

          // 6. Originless legacy PQ pin with unreadable catalog fails closed before /api/auth/key-pin.
          const originlessDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-originless-pq-" });
          const unreadableCatalog: DesktopConnectionCatalogStore.DesktopConnectionCatalogStore["Service"] =
            {
              get: Effect.succeedNone,
              readStatus: Effect.succeed({ _tag: "unreadable", reason: "storage_unavailable" }),
              set: () => Effect.succeed(false),
              compareAndSet: () => Effect.succeed("unavailable"),
            };
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            yield* store.savePin({
              environmentId: envId,
              entry: {
                pin: {
                  certDerBase64: Buffer.from(mldsa.certDer).toString("base64"),
                  alg: "ml-dsa-65",
                  pin: computeCertPin(mldsa.certDer),
                  pqKem: true,
                },
              },
            });
            const keyPinBefore = box.getReceivedKeyPinRequests();
            const err = yield* forward
              .bootstrapPairing({ remoteHttpBaseUrl: box.origin, pairingCode: code })
              .pipe(Effect.flip);
            expect(err.reason).toBe("storage_unavailable");
            expect(box.getReceivedKeyPinRequests()).toBe(keyPinBefore);
          }).pipe(
            Effect.provide(makeDesktopLayers(originlessDir, { catalogStore: unreadableCatalog })),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "refuses local loopback connections from another OS user on Linux/macOS before touching upstream",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const platform = yield* HostProcess.Platform;
          if (platform !== "linux" && platform !== "darwin") {
            return;
          }
          const currentUid = (yield* HostProcess.UserId) ?? 0;
          const fs = yield* FileSystem.FileSystem;
          const dir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-owner-" });
          const envId = EnvironmentId.make("env-owner-check");
          const p256 = generateSelfSignedTlsIdentity("p256");
          const code = "ABCD23456789EFGHJKLM";
          const server = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                label: "Owner Check Box",
                identities: [p256],
                pairingCode: code,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: server.origin,
              pairingCode: code,
              expectedEnvironmentId: envId,
            });
            yield* forward.redeemPairing({ forwardClaim: boot.forwardClaim, pairingCode: code });
            expect(yield* forward.finishForwardClaim(boot.forwardClaim, true)).toBe(true);
          }).pipe(Effect.provide(makeDesktopLayers(dir, { supportedAlgorithms: ["p256"] })));

          const handshakesBefore = server.serverHandshakes.length;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const ensured = yield* forward.ensureForward({
              environmentId: envId,
              remoteHttpBaseUrl: server.origin,
            });
            const localPort = Number(new URL(ensured.localHttpBaseUrl).port);
            const closedWithoutResponse = yield* Effect.promise(
              () =>
                new Promise<boolean>((resolve) => {
                  let received = 0;
                  const sock = NodeNet.connect({ host: "127.0.0.1", port: localPort }, () => {
                    sock.write(
                      "GET /.well-known/t3/environment HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                    );
                  });
                  sock.on("data", (chunk) => {
                    received += chunk.byteLength;
                  });
                  sock.once("close", () => resolve(received === 0));
                  sock.on("error", () => {});
                }),
            );
            expect(closedWithoutResponse).toBe(true);
            expect(server.serverHandshakes.length).toBe(handshakesBefore);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dir, { supportedAlgorithms: ["p256"] }).pipe(
                Layer.provideMerge(Layer.succeed(HostProcess.UserId, currentUid + 1)),
              ),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );
});
