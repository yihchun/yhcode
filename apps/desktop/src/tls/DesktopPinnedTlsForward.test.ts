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
  decodeConnectionCatalogDocumentRecoverable,
  EMPTY_CONNECTION_CATALOG_DOCUMENT,
} from "@t3tools/client-runtime/platform";
import {
  AUTH_KEY_PIN_PATH,
  AuthSessionId,
  type DesktopPinnedTlsBootstrapPairingResult,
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
import * as DesktopSavedEnvironments from "../settings/DesktopSavedEnvironments.ts";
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
    readonly catalogJson?: string;
    readonly catalogStore?: DesktopConnectionCatalogStore.DesktopConnectionCatalogStore["Service"];
    readonly realCatalogSafeStorage?: {
      readonly encryptionAvailable?: boolean;
      readonly decryptFails?: boolean;
    };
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
  const realCatalogDeps = Layer.mergeAll(
    layerEnvironment,
    layerSafeStorageFor(
      options?.realCatalogSafeStorage?.encryptionAvailable ?? options?.encryptionAvailable ?? true,
      options?.realCatalogSafeStorage?.decryptFails ?? options?.decryptFails ?? false,
    ),
    NodeServices.layer,
    NodeCrypto.layer,
  );
  const catalogLayer =
    options?.realCatalogSafeStorage !== undefined
      ? DesktopConnectionCatalogStore.layer.pipe(
          Layer.provide(DesktopSavedEnvironments.layer.pipe(Layer.provideMerge(realCatalogDeps))),
          Layer.provide(realCatalogDeps),
        )
      : options?.catalogStore !== undefined
        ? Layer.succeed(
            DesktopConnectionCatalogStore.DesktopConnectionCatalogStore,
            options.catalogStore,
          )
        : options?.catalogJson === undefined
          ? Layer.empty
          : Layer.succeed(DesktopConnectionCatalogStore.DesktopConnectionCatalogStore, {
              get: Effect.succeedSome(options.catalogJson),
              readStatus: Effect.succeed({ _tag: "ok" as const, raw: options.catalogJson }),
              set: () => Effect.succeed(true),
              compareAndSet: () => Effect.succeed("stored" as const),
            });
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
  const forwardLayer = Layer.effect(
    DesktopPinnedTlsForward.DesktopPinnedTlsForward,
    DesktopPinnedTlsForward.make(options ?? {}),
  ).pipe(Layer.provideMerge(storeLayer));
  return forwardLayer;
}

interface MockRemoteBoxOptions {
  readonly environmentId: EnvironmentId;
  readonly label?: string;
  readonly identities: ReadonlyArray<ReturnType<typeof generateSelfSignedTlsIdentity>>;
  readonly pairingCode?: string;
  readonly singleUsePairingCode?: boolean;
  readonly onDescriptorRequest?: (hostHeader: string | undefined) => Promise<void>;
  readonly onDescriptorSocketClosed?: () => void;
  readonly onKeyPinRequest?: () => Promise<void>;
  readonly onKeyPinResponseSent?: () => void;
  readonly onTokenRequest?: () => Promise<void>;
  readonly sessionId?: AuthSessionId;
  readonly sessionToken?: string;
  readonly keyPinStatusOverride?: number;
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
  const redeemedPairingCodes = new Set<string>();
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
      if (options.onDescriptorSocketClosed !== undefined) {
        req.socket.once("close", options.onDescriptorSocketClosed);
      }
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
          if (options.keyPinStatusOverride !== undefined) {
            res.writeHead(options.keyPinStatusOverride);
            res.end();
            return;
          }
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
          res.end(
            JSON.stringify({
              environmentId: options.environmentId,
              algorithms,
              mac,
            }),
          );
          options.onKeyPinResponseSent?.();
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
          const bodyText = Buffer.concat(chunks).toString("utf8");
          if (options.singleUsePairingCode) {
            const subjectToken = new URLSearchParams(bodyText).get("subject_token");
            if (subjectToken === null || redeemedPairingCodes.has(subjectToken)) {
              res.writeHead(401, { "content-type": "application/json" });
              res.end(JSON.stringify({ error: "pairing_code_already_consumed" }));
              return;
            }
            redeemedPairingCodes.add(subjectToken);
          }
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
    setPairingCode: (nextCode: string) => {
      currentPairingCode = nextCode;
    },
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
    "pairs in main with DPoP htu parity, keeps pinKey out of IPC, and forwards HTTP + WebSocket over PQ TLS 1.3",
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
            const expectedTokenUrl = new URL("/oauth/token", bootstrapped.localHttpBaseUrl).href;

            // Renderer signs DPoP proof for the local loopback URL; main forwards it with matching Host.
            const forwardClaim = bootstrapped.forwardClaim!;
            const dpopProof = makeFakeDpopProof(expectedTokenUrl);
            const redeemed = yield* forward.redeemPairing({
              forwardClaim,
              pairingCode: code,
              dpopProof,
            });
            expect(redeemed.token_type).toBe("DPoP");
            expect(redeemed.session_id).toBe(box.sessionId);
            expect(redeemed.posture).toEqual({
              mode: "pinned",
              alg: "ml-dsa-65",
              pqKem: true,
              pin: computeCertPin(mldsa.certDer),
            });
            // pinKey must NEVER cross IPC to the renderer.
            expect("pinKey" in redeemed).toBe(false);

            // Verify server saw DPoP htu === reconstructed http://127.0.0.1:<localPort>/oauth/token.
            expect(box.observedDpopRequests).toHaveLength(1);
            expect(box.observedDpopRequests[0]?.htu).toBe(expectedTokenUrl);
            expect(box.observedDpopRequests[0]?.rebuiltUrl).toBe(expectedTokenUrl);

            // Verify pin + pinKey persisted in DesktopPinnedTlsStore (main safeStorage).
            const stored = Option.getOrThrow(yield* store.getPin(envId));
            expect(stored.pin.alg).toBe("ml-dsa-65");
            expect(stored.pin.pqKem).toBe(true);
            expect(stored.sessionId).toBe(box.sessionId);
            expect(stored.pinKey).toBe(box.expectedPinKey);

            yield* forward.finishForwardClaim(forwardClaim, true);

            // ensureForward reuses the active loopback forward for HTTP and WebSocket upgrades.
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
    "refuses a mismatched server certificate with zero application bytes and rolls back unretained claims",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const baseDir = yield* fs.makeTempDirectoryScoped({
            prefix: "t3-desktop-pinned-refuse-",
          });
          const envId = EnvironmentId.make("env-desktop-refuse");
          const code = "CDEFGHJKLMNPQRSTUVWX";
          const realId = generateSelfSignedTlsIdentity("ml-dsa-65");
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

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // 1. Pair and then cancel (retain = false): pin and forward must roll back.
            const canceled = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: realBox.origin,
              pairingCode: code,
            });
            const canceledClaim = canceled.forwardClaim!;
            yield* forward.redeemPairing({
              forwardClaim: canceledClaim,
              pairingCode: code,
            });
            assert.isTrue(Option.isSome(yield* store.getPin(envId)));
            yield* forward.finishForwardClaim(canceledClaim, false);
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));
            expect(yield* forward.getPosture(envId)).toBeNull();

            // 2. Pair and retain, then point ensureForward at the rogue server (different signingSecret).
            const paired = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: realBox.origin,
              pairingCode: code,
            });
            const pairedClaim = paired.forwardClaim!;
            yield* forward.redeemPairing({
              forwardClaim: pairedClaim,
              pairingCode: code,
            });
            yield* forward.finishForwardClaim(pairedClaim, true);

            const rogueForward = yield* forward.ensureForward({
              environmentId: envId,
              remoteHttpBaseUrl: rogueBox.origin,
            });
            const failed = yield* Effect.tryPromise({
              try: () => rawHttpGet(rogueForward.localHttpBaseUrl, "/ping"),
              catch: (error) => String(error),
            }).pipe(Effect.flip);
            expect(failed).toBeDefined();
            // No application request (/ping) ever reached the rogue server, and the pin stayed on realId.
            expect(rogueBox.getReceivedNonKeyPinRequests()).toBe(0);
            expect(Option.getOrThrow(yield* store.getPin(envId)).pin.pin).toBe(
              computeCertPin(realId.certDer),
            );

            // 3. Without a pinKey (e.g. after trusted HTTPS retirement), zero bytes at all reach the rogue server.
            yield* store.retirePinKeyAndReplacePin({
              environmentId: envId,
              pin: Option.getOrThrow(yield* store.getPin(envId)).pin,
            });
            const bytesBeforeNoPinKey = rogueBox.getReceivedTotalBytes();
            const failedNoPinKey = yield* Effect.tryPromise({
              try: () => rawHttpGet(rogueForward.localHttpBaseUrl, "/ping"),
              catch: (error) => String(error),
            }).pipe(Effect.flip);
            expect(failedNoPinKey).toBeDefined();
            expect(rogueBox.getReceivedTotalBytes()).toBe(bytesBeforeNoPinKey);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "silently re-pins on rotation without resuming old tickets, upgrades p256->ml-dsa-65, refuses downgrade, and retires pinKey on trusted HTTPS",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-pinned-rot-" });
          const envId = EnvironmentId.make("env-desktop-rotate");
          const code = "DEFGHJKLMNPQRSTUVWXY";
          const mldsa1 = generateSelfSignedTlsIdentity("ml-dsa-65");
          const p256_1 = generateSelfSignedTlsIdentity("p256");
          const p256_2 = generateSelfSignedTlsIdentity("p256");
          const mldsa2 = generateSelfSignedTlsIdentity("ml-dsa-65");

          const box = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [mldsa1, p256_1],
                pairingCode: code,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          // Phase 1: P-256-only client pairs and warms a connection (acquiring a TLS 1.3 session ticket).
          const p256Handshakes: Array<{ readonly resumed: boolean }> = [];
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            const bootstrapped = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
            });
            expect(bootstrapped.posture).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: true,
              pin: computeCertPin(p256_1.certDer),
            });
            const rotateClaim = bootstrapped.forwardClaim!;
            yield* forward.redeemPairing({
              forwardClaim: rotateClaim,
              pairingCode: code,
            });
            yield* forward.finishForwardClaim(rotateClaim, true);

            // Warm connection so a TLS 1.3 session ticket is cached on the old context.
            const firstPing = yield* Effect.promise(() =>
              rawHttpGet(bootstrapped.localHttpBaseUrl, "/ping"),
            );
            expect(firstPing.status).toBe(200);

            // Rotate server P-256 identity on the SAME tls.Server (tickets remain server-valid).
            box.replaceIdentities([mldsa1, p256_2]);
            const handshakesBeforeRotation = p256Handshakes.length;

            // Next request hits PINNED_CERT_REJECTED, silently re-pins via pinKey, and succeeds
            // on a fresh non-resumed handshake.
            const afterRotate = yield* Effect.promise(() =>
              rawHttpGet(bootstrapped.localHttpBaseUrl, "/ping"),
            );
            expect(afterRotate.status).toBe(200);

            const postRotationHandshakes = p256Handshakes.slice(handshakesBeforeRotation);
            expect(postRotationHandshakes.length).toBeGreaterThanOrEqual(1);
            expect(postRotationHandshakes[0]?.resumed).toBe(false);

            const storedRotated = Option.getOrThrow(yield* store.getPin(envId));
            expect(storedRotated.pin.pin).toBe(computeCertPin(p256_2.certDer));
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                onHandshake: (info) => p256Handshakes.push({ resumed: info.resumed }),
              }),
            ),
          );

          // Phase 2: Upgraded client (supports ml-dsa-65 + p256) loads the SAME store on restart.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // Silent upgrade p256 -> ml-dsa-65 via syncReportedPins (non-trusted channel).
            const upgradedPosture = yield* forward.syncReportedPins({
              environmentId: envId,
              reportedPins: [
                { alg: "ml-dsa-65", pin: computeCertPin(mldsa1.certDer) },
                { alg: "p256", pin: computeCertPin(p256_2.certDer) },
              ],
              remoteHttpBaseUrls: [box.origin],
              viaTrustedHttps: false,
            });
            expect(upgradedPosture).toEqual({
              mode: "pinned",
              alg: "ml-dsa-65",
              pqKem: true,
              pin: computeCertPin(mldsa1.certDer),
            });

            // Refuses ml-dsa-65 -> p256 downgrade even if reported pins list only p256.
            const downgradeAttempt = yield* forward.syncReportedPins({
              environmentId: envId,
              reportedPins: [{ alg: "p256", pin: computeCertPin(p256_2.certDer) }],
              remoteHttpBaseUrls: [box.origin],
              viaTrustedHttps: false,
            });
            expect(downgradeAttempt).toEqual({
              mode: "pinned",
              alg: "ml-dsa-65",
              pqKem: true,
              pin: computeCertPin(mldsa1.certDer),
            });

            // Trusted HTTPS pin replacement rotates to mldsa2 AND retires pinKey.
            box.replaceIdentities([mldsa2, p256_2]);
            const replacedPosture = yield* forward.syncReportedPins({
              environmentId: envId,
              reportedPins: [{ alg: "ml-dsa-65", pin: computeCertPin(mldsa2.certDer) }],
              remoteHttpBaseUrls: [box.origin],
              viaTrustedHttps: true,
            });
            expect(replacedPosture).toEqual({
              mode: "pinned",
              alg: "ml-dsa-65",
              pqKem: true,
              pin: computeCertPin(mldsa2.certDer),
            });

            const afterTrusted = Option.getOrThrow(yield* store.getPin(envId));
            expect(afterTrusted.pin.pin).toBe(computeCertPin(mldsa2.certDer));
            expect(afterTrusted.pinKey).toBeUndefined();

            // Trusted HTTPS must also refuse ml-dsa-65 -> p256 algorithm downgrade.
            box.replaceIdentities([p256_2]);
            const trustedDowngradeAttempt = yield* forward.syncReportedPins({
              environmentId: envId,
              reportedPins: [{ alg: "p256", pin: computeCertPin(p256_2.certDer) }],
              remoteHttpBaseUrls: [box.origin],
              viaTrustedHttps: true,
            });
            expect(trustedDowngradeAttempt).toEqual({
              mode: "pinned",
              alg: "ml-dsa-65",
              pqKem: true,
              pin: computeCertPin(mldsa2.certDer),
            });
            const afterTrustedDowngrade = Option.getOrThrow(yield* store.getPin(envId));
            expect(afterTrustedDowngrade.pin.alg).toBe("ml-dsa-65");
            expect(afterTrustedDowngrade.pin.pin).toBe(computeCertPin(mldsa2.certDer));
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

  it.effect(
    "enforces durable 15-minute pairing-code deadlines across restarts, skips writes without safeStorage, and clears on forgetEnvironment",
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
              startMockRemoteBox({
                environmentId: envId,
                identities: [mldsa],
                pairingCode: code,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );
          const wrongBox = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: EnvironmentId.make("env-other"),
                identities: [generateSelfSignedTlsIdentity("ml-dsa-65")],
                pairingCode: "ZZZZZZZZZZZZZZZZZZZZ",
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          // Instance 1: refused port starts no clock; wrongBox sends key-pin and starts 15m deadline.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // Closed port: fails connect_failed before key-pin is sent -> does not start deadline.
            const closedErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: "http://127.0.0.1:2",
                pairingCode: code,
              })
              .pipe(Effect.flip);
            expect(closedErr.reason).toBe("connect_failed");

            // Now hit wrongBox: sends key-pin, gets 401, starts durable 15-minute deadline.
            const wrongErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: wrongBox.origin,
                pairingCode: code,
              })
              .pipe(Effect.flip);
            expect(wrongErr.reason).toBe("credential_rejected");

            // Confirm the code deadline is still valid right now.
            yield* store.assertWithinCodeDeadline(
              DesktopPinnedTlsStore.hashPairingCodeForDeadline(code),
            );
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // Advance TestClock past 15 minutes and construct fresh store/forward on the SAME baseDir.
          yield* TestClock.adjust(Duration.minutes(16));

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const expiredErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: box.origin,
                pairingCode: code,
              })
              .pipe(Effect.flip);
            expect(expiredErr.reason).toBe("code_deadline_expired");

            // Confirm forgetEnvironment deletes pins and posture.
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envId,
              entry: {
                pin: {
                  certDerBase64: Buffer.from(mldsa.certDer).toString("base64"),
                  alg: "ml-dsa-65",
                  pin: computeCertPin(mldsa.certDer),
                  pqKem: true,
                },
                pinKey: "secret-pin-key",
              },
            });
            expect(yield* forward.getPosture(envId)).toEqual({
              mode: "pinned",
              alg: "ml-dsa-65",
              pqKem: true,
              pin: computeCertPin(mldsa.certDer),
            });
            yield* forward.forgetEnvironment(envId);
            expect(yield* forward.getPosture(envId)).toBeNull();
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // Without OS safeStorage encryption, DesktopPinnedTlsStore fails loudly and never writes unencrypted pinKey to disk.
          const unencryptedDir = yield* fs.makeTempDirectoryScoped({
            prefix: "t3-desktop-pinned-noenc-",
          });
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const saveErr = yield* store
              .savePin({
                environmentId: envId,
                entry: {
                  pin: {
                    certDerBase64: Buffer.from(mldsa.certDer).toString("base64"),
                    alg: "ml-dsa-65",
                    pin: computeCertPin(mldsa.certDer),
                    pqKem: true,
                  },
                  pinKey: "must-not-write-unencrypted",
                },
              })
              .pipe(Effect.flip);
            expect(saveErr.reason).toBe("storage_unavailable");
          }).pipe(
            Effect.provide(makeDesktopLayers(unencryptedDir, { encryptionAvailable: false })),
          );
          const unencryptedStorePath = path.join(
            unencryptedDir,
            "userdata",
            "pinned-tls-pins.json",
          );
          expect(yield* fs.exists(unencryptedStorePath)).toBe(false);
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.effect(
    "preserves stored pins across transient safeStorage/decrypt failures, blocks CAS PQ/pinKey regressions, and rejects cancelled in-flight redemptions",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-pinned-store-" });
          const envA = EnvironmentId.make("env-preserve-a");
          const envB = EnvironmentId.make("env-preserve-b");
          const certA = generateSelfSignedTlsIdentity("ml-dsa-65");
          const certB = generateSelfSignedTlsIdentity("ml-dsa-65");
          const pinA = {
            certDerBase64: Buffer.from(certA.certDer).toString("base64"),
            alg: "ml-dsa-65" as const,
            pin: computeCertPin(certA.certDer),
            pqKem: false,
          };
          const pinB = {
            certDerBase64: Buffer.from(certB.certDer).toString("base64"),
            alg: "ml-dsa-65" as const,
            pin: computeCertPin(certB.certDer),
            pqKem: true,
          };

          // 1. Seed envA on disk, then simulate transient safeStorage unavailability on a fresh store instance.
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            expect(
              yield* store.savePin({
                environmentId: envA,
                entry: { pin: pinA, sessionId: AuthSessionId.make("sess-a"), pinKey: "key-a" },
              }),
            ).toBe(true);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // Fresh store with safeStorage transiently locked: load and save MUST fail, never wiping envA.
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const loadErr = yield* store.getPin(envA).pipe(Effect.flip);
            expect(loadErr.reason).toBe("storage_unavailable");
            const saveErr = yield* store
              .savePin({ environmentId: envB, entry: { pin: pinB } })
              .pipe(Effect.flip);
            expect(saveErr.reason).toBe("storage_unavailable");
          }).pipe(Effect.provide(makeDesktopLayers(baseDir, { encryptionAvailable: false })));

          // Keychain unlocked again: envA is completely intact AND CAS guards prevent pqKem / pinKey regressions.
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const loadedA = Option.getOrThrow(yield* store.getPin(envA));
            expect(loadedA.pin.pin).toBe(pinA.pin);
            expect(loadedA.pinKey).toBe("key-a");

            // Ratchet pqKem false -> true; a stale re-pin with pqKem: false MUST be rejected by CAS.
            yield* store.markPqKemRatcheted({ environmentId: envA, expectedPin: pinA.pin });
            expect(
              yield* store.savePin({
                environmentId: envA,
                entry: {
                  pin: { ...pinA, pqKem: false },
                  sessionId: AuthSessionId.make("sess-a"),
                  pinKey: "key-a",
                },
                expectedCurrentPin: pinA.pin,
                expectedPinKey: "key-a",
                expectedSessionId: AuthSessionId.make("sess-a"),
              }),
            ).toBe(false);
            expect(Option.getOrThrow(yield* store.getPin(envA)).pin.pqKem).toBe(true);

            // Retire pinKey for the SAME fingerprint; stale re-pin MUST NOT resurrect retired pinKey!
            yield* store.retirePinKeyAndReplacePin({ environmentId: envA, pin: pinA });
            const afterRetire = Option.getOrThrow(yield* store.getPin(envA));
            expect(afterRetire.pinKey).toBeUndefined();
            expect(afterRetire.pin.pqKem).toBe(true);
            expect(
              yield* store.savePin({
                environmentId: envA,
                entry: {
                  pin: { ...pinA, pqKem: true },
                  sessionId: AuthSessionId.make("sess-a"),
                  pinKey: "key-a",
                },
                expectedCurrentPin: pinA.pin,
                expectedPinKey: "key-a",
              }),
            ).toBe(false);
            expect(Option.getOrThrow(yield* store.getPin(envA)).pinKey).toBeUndefined();
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // 2. Cancelling finishForwardClaim(claim, false) while redeemPairing is cancelled fails claim_invalid cleanly.
          const code = "QRSTUVWX23456789ABCD";
          const box = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB,
                identities: [certB],
                pairingCode: code,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const bootstrapped = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
              claimForward: true,
            });
            yield* forward.finishForwardClaim(bootstrapped.forwardClaim!, false);
            const redeemErr = yield* forward
              .redeemPairing({
                forwardClaim: bootstrapped.forwardClaim!,
                pairingCode: code,
              })
              .pipe(Effect.flip);
            expect(redeemErr.reason).toBe("claim_invalid");
            assert.isTrue(Option.isNone(yield* store.getPin(envB)));
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.effect(
    "classifies blank/corrupt stores separately from keychain decrypt denials without auto-quarantining",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const baseDir = yield* fs.makeTempDirectoryScoped({
            prefix: "t3-desktop-pinned-corrupt-",
          });
          const userdataDir = path.join(baseDir, "userdata");
          const storePath = path.join(userdataDir, "pinned-tls-pins.json");
          const envId = EnvironmentId.make("env-corrupt-store");
          const code = "CDEFGHJK23456789MNPR";
          const cert = generateSelfSignedTlsIdentity("ml-dsa-65");
          const box = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [cert],
                pairingCode: code,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          // 1. Seed a valid encrypted store first, then simulate transient OS keychain decrypt denial.
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envId,
              entry: {
                pin: {
                  certDerBase64: Buffer.from(cert.certDer).toString("base64"),
                  alg: "ml-dsa-65",
                  pin: computeCertPin(cert.certDer),
                  pqKem: true,
                },
              },
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            // Keychain decrypt denial while isEncryptionAvailable=true is storage_unavailable, NOT store_corrupt.
            const postureErr = yield* forward.getPosture(envId).pipe(Effect.flip);
            expect(postureErr.reason).toBe("storage_unavailable");
            expect(yield* fs.exists(storePath)).toBe(true);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir, { decryptFails: true })));

          // 2. Existing zero-byte (truncated) file fails closed as store_corrupt, never empty healthy state.
          yield* fs.writeFileString(storePath, "");
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            expect((yield* forward.getPosture(envId).pipe(Effect.flip)).reason).toBe(
              "store_corrupt",
            );
            expect((yield* store.getPin(envId).pipe(Effect.flip)).reason).toBe("load_failed");
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // 3. Corrupt JSON file: reads, forgetEnvironment, and pre-auth bootstrapPairing MUST NOT auto-quarantine.
          yield* fs.writeFileString(storePath, "{corrupt json\n");
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            expect((yield* forward.getPosture(envId).pipe(Effect.flip)).reason).toBe(
              "store_corrupt",
            );
            expect(
              (yield* forward
                .ensureForward({ environmentId: envId, remoteHttpBaseUrl: box.origin })
                .pipe(Effect.flip)).reason,
            ).toBe("store_corrupt");

            // Single-env forgetEnvironment propagates store_corrupt while preserving the corrupt file on disk.
            expect((yield* forward.forgetEnvironment(envId).pipe(Effect.flip)).reason).toBe(
              "store_corrupt",
            );
            expect(yield* fs.exists(storePath)).toBe(true);
            expect(
              (yield* forward
                .bootstrapPairing({
                  remoteHttpBaseUrl: box.origin,
                  pairingCode: code,
                  claimForward: false,
                })
                .pipe(Effect.flip)).reason,
            ).toBe("store_corrupt");
            expect(yield* fs.exists(storePath)).toBe(true);

            // 4. Removing the corrupt store file manually restores a clean store and lets pairing succeed.
            yield* fs.remove(storePath);
            expect(yield* forward.getPosture(envId)).toBeNull();
            assert.isTrue(Option.isNone(yield* store.getPin(envId)));

            const bootstrapped = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: code,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: bootstrapped.forwardClaim!,
              pairingCode: code,
            });
            const saved = Option.getOrThrow(yield* store.getPin(envId));
            expect(saved.pin.pin).toBe(computeCertPin(cert.certDer));
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.effect(
    "guards interleaved claim rollback, forgetEnvironment during in-flight syncReportedPins, and multi-origin p256 -> ml-dsa-65 upgrades",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const baseDir = yield* fs.makeTempDirectoryScoped({
            prefix: "t3-desktop-pinned-races-",
          });

          // 1. Interleaved claims A & B on same environment: releasing claim A MUST NOT erase claim B.
          const envInterleaved = EnvironmentId.make("env-interleaved-claims");
          const codeInterleaved = "EFGHJKLM23456789QRST";
          const certA = generateSelfSignedTlsIdentity("ml-dsa-65");
          const certB = generateSelfSignedTlsIdentity("ml-dsa-65");
          const box = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envInterleaved,
                identities: [certA],
                pairingCode: codeInterleaved,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            const claimA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: codeInterleaved,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: claimA.forwardClaim!,
              pairingCode: codeInterleaved,
            });

            // Rotate cert and pair claim B, retaining claim B.
            box.replaceIdentities([certB]);
            const claimB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: box.origin,
              pairingCode: codeInterleaved,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: claimB.forwardClaim!,
              pairingCode: codeInterleaved,
            });
            yield* forward.finishForwardClaim(claimB.forwardClaim!, true);

            // Releasing stale claim A afterwards MUST leave claim B's pin and context intact.
            yield* forward.finishForwardClaim(claimA.forwardClaim!, false);
            const expectedPinB = computeCertPin(certB.certDer);
            expect((yield* forward.getPosture(envInterleaved))?.pin).toBe(expectedPinB);
            expect(Option.getOrThrow(yield* store.getPin(envInterleaved)).pin.pin).toBe(
              expectedPinB,
            );
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // 2. forgetEnvironment while syncReportedPins({ viaTrustedHttps: true }) is probing MUST NOT resurrect pin.
          const envRace = EnvironmentId.make("env-sync-forget-race");
          const certRace = generateSelfSignedTlsIdentity("ml-dsa-65");
          const pinRace = computeCertPin(certRace.certDer);
          let markConnArrived!: () => void;
          const connArrived = new Promise<void>((resolve) => {
            markConnArrived = resolve;
          });
          let releaseHandshake!: () => void;
          const handshakeGate = new Promise<void>((resolve) => {
            releaseHandshake = resolve;
          });
          const gatedTlsContext = NodeTls.createSecureContext({
            minVersion: "TLSv1.3",
            maxVersion: "TLSv1.3",
            ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
            ciphers: PREFERRED_TLS13_CIPHERS,
            cert: certRace.certPem,
            key: certRace.privateKeyPem,
          });
          const gatedServer = yield* Effect.acquireRelease(
            Effect.promise(async () => {
              const srv = NodeNet.createServer((rawSocket) => {
                rawSocket.pause();
                markConnArrived();
                void handshakeGate.then(() => {
                  if (rawSocket.destroyed) return;
                  const tlsSocket = new NodeTls.TLSSocket(rawSocket, {
                    isServer: true,
                    secureContext: gatedTlsContext,
                  });
                  tlsSocket.on("error", () => {});
                  rawSocket.resume();
                });
              });
              await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
              const port = (srv.address() as NodeNet.AddressInfo).port;
              return {
                origin: `http://127.0.0.1:${port}`,
                close: () => new Promise<void>((resolve) => srv.close(() => resolve())),
              };
            }),
            (srv) => Effect.promise(() => srv.close()),
          );

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const syncFiber = yield* Effect.forkChild(
              forward.syncReportedPins({
                environmentId: envRace,
                remoteHttpBaseUrls: [gatedServer.origin],
                reportedPins: [{ alg: "ml-dsa-65", pin: pinRace }],
                viaTrustedHttps: true,
              }),
            );
            yield* Effect.promise(() => connArrived);
            yield* forward.forgetEnvironment(envRace);
            releaseHandshake();
            const syncResult = yield* Fiber.join(syncFiber);
            expect(syncResult).toBeNull();
            expect(yield* forward.getPosture(envRace)).toBeNull();
            assert.isTrue(Option.isNone(yield* store.getPin(envRace)));
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // 3. Multi-origin syncReportedPins p256 -> ml-dsa-65 upgrade with an unreachable first URL
          // succeeds via the reachable second URL.
          const envMulti = EnvironmentId.make("env-multi-origin-upgrade");
          const codeMulti = "FGHJKLMN23456789STUV";
          const mldsa = generateSelfSignedTlsIdentity("ml-dsa-65");
          const p256 = generateSelfSignedTlsIdentity("p256");
          const dualBox = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envMulti,
                identities: [mldsa, p256],
                pairingCode: codeMulti,
                sessionId: AuthSessionId.make("sess-multi-upgrade"),
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );
          const closedPort = yield* Effect.promise(async () => {
            const srv = NodeNet.createServer();
            await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
            const port = (srv.address() as NodeNet.AddressInfo).port;
            await new Promise<void>((resolve) => srv.close(() => resolve()));
            return port;
          });
          const unreachableOrigin = `http://127.0.0.1:${closedPort}`;

          // Pair as P-256-only first to persist P-256 pin + pinKey.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const bootstrapped = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: dualBox.origin,
              pairingCode: codeMulti,
              claimForward: false,
            });
            expect(bootstrapped.posture.alg).toBe("p256");
            yield* forward.redeemPairing({
              forwardClaim: bootstrapped.forwardClaim!,
              pairingCode: codeMulti,
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir, { supportedAlgorithms: ["p256"] })));

          // Upgrade runtime to ML-DSA-65 + P-256 and pass [unreachableOrigin, dualBox.origin].
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const upgraded = yield* forward.syncReportedPins({
              environmentId: envMulti,
              remoteHttpBaseUrls: [unreachableOrigin, dualBox.origin],
              reportedPins: [
                { alg: "ml-dsa-65", pin: computeCertPin(mldsa.certDer) },
                { alg: "p256", pin: computeCertPin(p256.certDer) },
              ],
              viaTrustedHttps: false,
            });
            expect(upgraded?.alg).toBe("ml-dsa-65");
            expect(upgraded?.pin).toBe(computeCertPin(mldsa.certDer));
            expect(Option.getOrThrow(yield* store.getPin(envMulti)).pin.alg).toBe("ml-dsa-65");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, { supportedAlgorithms: ["ml-dsa-65", "p256"] }),
            ),
          );

          // 4. Two consecutive failed catalog saves restore the last RETAINED pin (never an abandoned claim),
          // and forgetEnvironment invalidates outstanding unredeemed pendingClaims.
          const envDoubleFail = EnvironmentId.make("env-double-fail-claims");
          const codeDouble = "GHJKLMNP23456789TUVW";
          const certInitial = generateSelfSignedTlsIdentity("ml-dsa-65");
          const certClaimA = generateSelfSignedTlsIdentity("ml-dsa-65");
          const certClaimB = generateSelfSignedTlsIdentity("ml-dsa-65");
          const doubleBox = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envDoubleFail,
                identities: [certInitial],
                pairingCode: codeDouble,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // Establish retained baseline P0.
            const initialPin = computeCertPin(certInitial.certDer);
            const initClaim = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: doubleBox.origin,
              pairingCode: codeDouble,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: initClaim.forwardClaim!,
              pairingCode: codeDouble,
            });
            expect((yield* forward.getPosture(envDoubleFail))?.pin).toBe(initialPin);

            // Claim A redeems (unretained), then Claim B redeems (unretained), then BOTH fail catalog save.
            doubleBox.replaceIdentities([certClaimA]);
            const claimA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: doubleBox.origin,
              pairingCode: codeDouble,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: claimA.forwardClaim!,
              pairingCode: codeDouble,
            });
            doubleBox.replaceIdentities([certClaimB]);
            const claimB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: doubleBox.origin,
              pairingCode: codeDouble,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: claimB.forwardClaim!,
              pairingCode: codeDouble,
            });

            yield* forward.finishForwardClaim(claimA.forwardClaim!, false);
            yield* forward.finishForwardClaim(claimB.forwardClaim!, false);
            // MUST restore retained baseline P0, never abandoned Claim A.
            expect((yield* forward.getPosture(envDoubleFail))?.pin).toBe(initialPin);
            expect(Option.getOrThrow(yield* store.getPin(envDoubleFail)).pin.pin).toBe(initialPin);

            // forgetEnvironment invalidates an outstanding unredeemed claim so redeemPairing fails claim_invalid.
            const dangling = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: doubleBox.origin,
              pairingCode: codeDouble,
              claimForward: true,
            });
            yield* forward.forgetEnvironment(envDoubleFail);
            const danglingErr = yield* forward
              .redeemPairing({
                forwardClaim: dangling.forwardClaim!,
                pairingCode: codeDouble,
              })
              .pipe(Effect.flip);
            expect(danglingErr.reason).toBe("claim_invalid");
            expect(yield* forward.getPosture(envDoubleFail)).toBeNull();
            assert.isTrue(Option.isNone(yield* store.getPin(envDoubleFail)));
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // 5. In-flight legacy ensureForward probe against a plain-HTTP server that fails old_server
          // MUST adopt a pin installed concurrently while the probe was pending (never return old_server).
          const envConcurrentPin = EnvironmentId.make("env-concurrent-ensure-pin");
          const concurrentCert = generateSelfSignedTlsIdentity("ml-dsa-65");
          const concurrentPin = computeCertPin(concurrentCert.certDer);
          let markPlainProbeArrived!: () => void;
          const plainProbeArrived = new Promise<void>((resolve) => {
            markPlainProbeArrived = resolve;
          });
          let releasePlainProbe!: () => void;
          const plainProbeGate = new Promise<void>((resolve) => {
            releasePlainProbe = resolve;
          });
          const gatedPlainServer = yield* Effect.acquireRelease(
            Effect.promise(async () => {
              const sockets = new Set<NodeNet.Socket>();
              const srv = NodeNet.createServer((socket) => {
                sockets.add(socket);
                socket.on("error", () => {});
                socket.resume();
                socket.once("close", () => sockets.delete(socket));
                markPlainProbeArrived();
                void plainProbeGate.then(() => {
                  if (socket.destroyed) return;
                  // Reply with plain HTTP bytes so the TLS client classifies the socket as old_server.
                  socket.end("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                });
              });
              await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
              const port = (srv.address() as NodeNet.AddressInfo).port;
              return {
                origin: `http://127.0.0.1:${port}`,
                close: () => {
                  for (const s of sockets) s.destroy();
                  return new Promise<void>((resolve) => srv.close(() => resolve()));
                },
              };
            }),
            (srv) => Effect.promise(() => srv.close()),
          );

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensureFiber = yield* Effect.forkChild(
              forward.ensureForward({
                environmentId: envConcurrentPin,
                remoteHttpBaseUrl: gatedPlainServer.origin,
                bearerToken: makeSignedToken(AuthSessionId.make("sess-legacy-race")),
              }),
            );
            yield* Effect.promise(() => plainProbeArrived);
            // Concurrent pairing installs a pin while legacy ensureForward is still probing.
            yield* store.savePin({
              environmentId: envConcurrentPin,
              entry: {
                pin: {
                  certDerBase64: Buffer.from(concurrentCert.certDer).toString("base64"),
                  alg: "ml-dsa-65",
                  pin: concurrentPin,
                  pqKem: true,
                },
              },
            });
            releasePlainProbe();
            const ensured = yield* Fiber.join(ensureFiber);
            expect(ensured.posture.pin).toBe(concurrentPin);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // 6. Mixed-order concurrent claims:
          // (a) B fails then A retains -> A is restored cleanly on disk and in memory.
          // (b) A retains over an already-ratcheted pqKem:true pin, then B fails ->
          //     A is restored with pqKem:true preserved (never cleared to false).
          const envMixed = EnvironmentId.make("env-mixed-claims");
          const codeMixed = "HJKLMNPQ23456789UVWX";
          const certM0 = generateSelfSignedTlsIdentity("ml-dsa-65");
          const certMA = generateSelfSignedTlsIdentity("ml-dsa-65");
          const certMB = generateSelfSignedTlsIdentity("ml-dsa-65");
          const mixedBox = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envMixed,
                identities: [certM0],
                pairingCode: codeMixed,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          // Interleaved claim retention/rollback against a pqKem:true baseline preserves pqKem:true over PQ TLS.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // Seed retained pqKem:true pin M0.
            yield* store.savePin({
              environmentId: envMixed,
              entry: {
                pin: {
                  certDerBase64: Buffer.from(certM0.certDer).toString("base64"),
                  alg: "ml-dsa-65",
                  pin: computeCertPin(certM0.certDer),
                  pqKem: true,
                },
              },
            });

            // (a) Claim A redeems, Claim B redeems, B rolls back FIRST, then A retains -> A wins with pqKem:true.
            mixedBox.replaceIdentities([certMA]);
            const claimA1 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: mixedBox.origin,
              pairingCode: codeMixed,
              claimForward: true,
            });
            const redeemedA1 = yield* forward.redeemPairing({
              forwardClaim: claimA1.forwardClaim!,
              pairingCode: codeMixed,
            });
            expect(redeemedA1.posture.pqKem).toBe(true);

            mixedBox.replaceIdentities([certMB]);
            const claimB1 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: mixedBox.origin,
              pairingCode: codeMixed,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: claimB1.forwardClaim!,
              pairingCode: codeMixed,
            });

            yield* forward.finishForwardClaim(claimB1.forwardClaim!, false);
            yield* forward.finishForwardClaim(claimA1.forwardClaim!, true);
            const pinMA = computeCertPin(certMA.certDer);
            expect(yield* forward.getPosture(envMixed)).toMatchObject({
              pin: pinMA,
              pqKem: true,
            });
            expect(Option.getOrThrow(yield* store.getPin(envMixed)).pin).toMatchObject({
              pin: pinMA,
              pqKem: true,
            });

            // (b) Claim A2 redeems, Claim B2 redeems, A2 retains while B2 is pending, then B2 rolls back -> A2 wins with pqKem:true.
            mixedBox.replaceIdentities([certM0]);
            const claimA2 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: mixedBox.origin,
              pairingCode: codeMixed,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: claimA2.forwardClaim!,
              pairingCode: codeMixed,
            });

            mixedBox.replaceIdentities([certMB]);
            const claimB2 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: mixedBox.origin,
              pairingCode: codeMixed,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: claimB2.forwardClaim!,
              pairingCode: codeMixed,
            });

            yield* forward.finishForwardClaim(claimA2.forwardClaim!, true);
            yield* forward.finishForwardClaim(claimB2.forwardClaim!, false);
            const pinM0 = computeCertPin(certM0.certDer);
            expect(yield* forward.getPosture(envMixed)).toMatchObject({
              pin: pinM0,
              pqKem: true,
            });
            expect(Option.getOrThrow(yield* store.getPin(envMixed)).pin).toMatchObject({
              pin: pinM0,
              pqKem: true,
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // 7. In-flight legacy ensureForward probe fails old_server after concurrent forgetEnvironment
          // bumps epoch -> MUST fail closed with pin_missing (never return old_server).
          const envEpochRace = EnvironmentId.make("env-ensure-epoch-race");
          let markEpochProbeArrived!: () => void;
          const epochProbeArrived = new Promise<void>((resolve) => {
            markEpochProbeArrived = resolve;
          });
          let releaseEpochProbe!: () => void;
          const epochProbeGate = new Promise<void>((resolve) => {
            releaseEpochProbe = resolve;
          });
          const gatedEpochPlainServer = yield* Effect.acquireRelease(
            Effect.promise(async () => {
              const sockets = new Set<NodeNet.Socket>();
              const srv = NodeNet.createServer((socket) => {
                sockets.add(socket);
                socket.on("error", () => {});
                socket.resume();
                socket.once("close", () => sockets.delete(socket));
                markEpochProbeArrived();
                void epochProbeGate.then(() => {
                  if (socket.destroyed) return;
                  socket.end("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                });
              });
              await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
              const port = (srv.address() as NodeNet.AddressInfo).port;
              return {
                origin: `http://127.0.0.1:${port}`,
                close: () => {
                  for (const s of sockets) s.destroy();
                  return new Promise<void>((resolve) => srv.close(() => resolve()));
                },
              };
            }),
            (srv) => Effect.promise(() => srv.close()),
          );

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const fiber = yield* Effect.forkChild(
              forward.ensureForward({
                environmentId: envEpochRace,
                remoteHttpBaseUrl: gatedEpochPlainServer.origin,
                bearerToken: makeSignedToken(AuthSessionId.make("sess-epoch-race")),
              }),
            );
            yield* Effect.promise(() => epochProbeArrived);
            yield* forward.forgetEnvironment(envEpochRace);
            releaseEpochProbe();
            const err = yield* Fiber.join(fiber).pipe(Effect.flip);
            expect(err.reason).toBe("pin_missing");
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "enforces atomic algorithm and PQ KEM monotonicity across retirePinKeyAndReplacePin, transient getPin errors, and concurrent ratchets",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const baseDir = yield* fs.makeTempDirectoryScoped({
            prefix: "t3-desktop-pinned-tls-atomic-",
          });
          const mldsa1 = generateSelfSignedTlsIdentity("ml-dsa-65", {
            commonName: "atomic-mldsa-1",
          });
          const mldsa2 = generateSelfSignedTlsIdentity("ml-dsa-65", {
            commonName: "atomic-mldsa-2",
          });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "atomic-p256-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "atomic-p256-2" });

          // 1. Store-level atomic guards on retirePinKeyAndReplacePin.
          const envStore = EnvironmentId.make("env-atomic-store");
          const storedMldsaPin: StoredTlsPin = {
            certDerBase64: Buffer.from(mldsa1.certDer).toString("base64"),
            alg: "ml-dsa-65",
            pin: computeCertPin(mldsa1.certDer),
            pqKem: true,
          };
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envStore,
              entry: { pin: storedMldsaPin },
            });

            // Rejects ml-dsa-65 -> p256 downgrade atomically.
            const algDowngrade = yield* store.retirePinKeyAndReplacePin({
              environmentId: envStore,
              pin: {
                certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
                alg: "p256",
                pin: computeCertPin(p256_1.certDer),
                pqKem: true,
              },
            });
            expect(algDowngrade).toEqual({ replaced: false, pin: storedMldsaPin });

            // Rejects pqKem: true -> pqKem: false regression atomically.
            const pqDowngrade = yield* store.retirePinKeyAndReplacePin({
              environmentId: envStore,
              pin: {
                certDerBase64: Buffer.from(mldsa2.certDer).toString("base64"),
                alg: "ml-dsa-65",
                pin: computeCertPin(mldsa2.certDer),
                pqKem: false,
              },
            });
            expect(pqDowngrade).toEqual({ replaced: false, pin: storedMldsaPin });

            // Disk still holds the original ml-dsa-65 pqKem: true pin.
            expect(Option.getOrThrow(yield* store.getPin(envStore)).pin).toEqual(storedMldsaPin);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // 2. Transient getPin read error in syncReportedPins aborts without probing or overwriting.
          const envReadErr = EnvironmentId.make("env-transient-read-err");
          const boxP256 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({ environmentId: envReadErr, identities: [p256_1] }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let retireCallsOnReadErr = 0;
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envReadErr,
              entry: { pin: storedMldsaPin },
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const posture = yield* forward.syncReportedPins({
              environmentId: envReadErr,
              reportedPins: [{ alg: "p256", pin: computeCertPin(p256_1.certDer) }],
              remoteHttpBaseUrls: [boxP256.origin],
              viaTrustedHttps: true,
            });
            expect(posture).toBeNull();
            expect(retireCallsOnReadErr).toBe(0);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                wrapStore: (real) => ({
                  ...real,
                  getPin: () =>
                    Effect.fail(
                      new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                        reason: "load_failed",
                        message: "transient keychain failure",
                      }),
                    ),
                  retirePinKeyAndReplacePin: (arg) => {
                    retireCallsOnReadErr += 1;
                    return real.retirePinKeyAndReplacePin(arg);
                  },
                }),
              }),
            ),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            expect(Option.getOrThrow(yield* store.getPin(envReadErr)).pin).toEqual(storedMldsaPin);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          // 3a. Concurrent disk PQ KEM ratchet between latest getPin and retirePinKeyAndReplacePin:
          // replacement refuses pqKem regression and upgrades the live context to enforce PQ KEM.
          const envDiskRatchet = EnvironmentId.make("env-disk-pq-ratchet");
          const boxClassicalA = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envDiskRatchet,
                identities: [p256_1],
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const pin1Classical: StoredTlsPin = {
            certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
            alg: "p256",
            pin: computeCertPin(p256_1.certDer),
            pqKem: false,
          };
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envDiskRatchet,
              entry: { pin: pin1Classical },
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const ensured = yield* forward.ensureForward({
              environmentId: envDiskRatchet,
              remoteHttpBaseUrl: boxClassicalA.origin,
              bearerToken: makeSignedToken(AuthSessionId.make("sess-disk-ratchet")),
            });
            expect(ensured.posture).toMatchObject({ pin: pin1Classical.pin, pqKem: false });
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);

            // Rotate classical box to p256_2 so syncReportedPins probes a pqKem: false replacement.
            boxClassicalA.replaceIdentities([p256_2], CLASSICAL_ECDH_CURVE);
            const posture = yield* forward.syncReportedPins({
              environmentId: envDiskRatchet,
              reportedPins: [{ alg: "p256", pin: computeCertPin(p256_2.certDer) }],
              remoteHttpBaseUrls: [boxClassicalA.origin],
              viaTrustedHttps: true,
            });
            expect(posture).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: true,
              pin: pin1Classical.pin,
            });

            // Live context was upgraded to pqKem: true and now rejects classical-only ECDHE.
            boxClassicalA.replaceIdentities([p256_1], CLASSICAL_ECDH_CURVE);
            const rejected = yield* Effect.promise(() =>
              rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment").then(
                () => false,
                () => true,
              ),
            );
            expect(rejected).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  retirePinKeyAndReplacePin: (arg) =>
                    real
                      .markPqKemRatcheted({
                        environmentId: envDiskRatchet,
                        expectedPin: pin1Classical.pin,
                      })
                      .pipe(Effect.andThen(real.retirePinKeyAndReplacePin(arg))),
                }),
              }),
            ),
          );

          // 3b. Pre-write live-context PQ KEM ratchet aborts a pqKem: false replacement and keeps
          // pqKem: true on disk and in memory without calling retirePinKeyAndReplacePin.
          const envLiveRatchet = EnvironmentId.make("env-live-pq-ratchet");
          const boxOldLive = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envLiveRatchet,
                identities: [p256_1],
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxNewClassical = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envLiveRatchet,
                identities: [p256_2],
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envLiveRatchet,
              entry: { pin: pin1Classical },
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
          let liveForwardUrl = "";
          let liveGetPinCalls = 0;
          let liveMarkPqCalls = 0;
          let liveRetireCalls = 0;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensured = yield* forward.ensureForward({
              environmentId: envLiveRatchet,
              remoteHttpBaseUrl: boxOldLive.origin,
              bearerToken: makeSignedToken(AuthSessionId.make("sess-live-ratchet")),
            });
            liveForwardUrl = ensured.localHttpBaseUrl;
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(liveForwardUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);
            expect((yield* forward.getPosture(envLiveRatchet))?.pqKem).toBe(false);

            const posture = yield* forward.syncReportedPins({
              environmentId: envLiveRatchet,
              reportedPins: [{ alg: "p256", pin: computeCertPin(p256_2.certDer) }],
              remoteHttpBaseUrls: [boxNewClassical.origin],
              viaTrustedHttps: true,
            });
            expect(liveRetireCalls).toBe(0);
            expect(posture).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: true,
              pin: pin1Classical.pin,
            });
            expect(Option.getOrThrow(yield* store.getPin(envLiveRatchet)).pin).toMatchObject({
              pin: pin1Classical.pin,
              pqKem: true,
            });

            // Live context still enforces pqKem: true and rejects classical-only ECDHE.
            boxOldLive.replaceIdentities([p256_1], CLASSICAL_ECDH_CURVE);
            const classicalRejected = yield* Effect.promise(() =>
              rawHttpGet(liveForwardUrl, "/.well-known/t3/environment").then(
                () => false,
                () => true,
              ),
            );
            expect(classicalRejected).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  markPqKemRatcheted: (arg) => {
                    liveMarkPqCalls += 1;
                    // Drop the first background fire-and-forget ratchet write so disk still holds
                    // pqKem: false when syncReportedPins enters opLock, proving the live-context check.
                    if (liveMarkPqCalls === 1) return Effect.succeed(false);
                    return real.markPqKemRatcheted(arg);
                  },
                  getPin: (envId) =>
                    Effect.gen(function* () {
                      const res = yield* real.getPin(envId);
                      if (envId === envLiveRatchet) {
                        liveGetPinCalls += 1;
                        // Call #1 is ensureForward, call #2 is initial opLock in syncReportedPins,
                        // call #3 is the post-probe opLock read before retirePinKeyAndReplacePin.
                        if (liveGetPinCalls === 3) {
                          yield* Effect.promise(async () => {
                            boxOldLive.replaceIdentities([p256_1], OPENSSL_HYBRID_PQ_ECDH_CURVE);
                            await rawHttpGet(liveForwardUrl, "/.well-known/t3/environment");
                          });
                        }
                      }
                      return res;
                    }),
                  retirePinKeyAndReplacePin: (arg) => {
                    liveRetireCalls += 1;
                    return real.retirePinKeyAndReplacePin(arg);
                  },
                }),
              }),
            ),
          );

          // 3c. Once the durable pin write begins for a pqKem: false candidate, the old live context
          // is already destroyed so a concurrent handshake on the old forwarder cannot silently
          // ratchet past the single durable write.
          const envQuiesce = EnvironmentId.make("env-quiesce-before-write");
          const boxQuiesceOld = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envQuiesce,
                identities: [p256_1],
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxQuiesceNew = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envQuiesce,
                identities: [p256_2],
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envQuiesce,
              entry: { pin: pin1Classical },
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
          let quiesceForwardUrl = "";
          let midWriteHandshakeRejected = false;
          let quiesceMarkPqCalls = 0;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensured = yield* forward.ensureForward({
              environmentId: envQuiesce,
              remoteHttpBaseUrl: boxQuiesceOld.origin,
              bearerToken: makeSignedToken(AuthSessionId.make("sess-quiesce")),
            });
            quiesceForwardUrl = ensured.localHttpBaseUrl;
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(quiesceForwardUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);

            const posture = yield* forward.syncReportedPins({
              environmentId: envQuiesce,
              reportedPins: [{ alg: "p256", pin: computeCertPin(p256_2.certDer) }],
              remoteHttpBaseUrls: [boxQuiesceNew.origin],
              viaTrustedHttps: true,
            });
            expect(midWriteHandshakeRejected).toBe(true);
            expect(quiesceMarkPqCalls).toBe(0);
            expect(posture).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: false,
              pin: computeCertPin(p256_2.certDer),
            });
            expect(Option.getOrThrow(yield* store.getPin(envQuiesce)).pin).toMatchObject({
              pin: computeCertPin(p256_2.certDer),
              pqKem: false,
            });
            expect(yield* forward.getPosture(envQuiesce)).toEqual(posture);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  markPqKemRatcheted: (arg) => {
                    quiesceMarkPqCalls += 1;
                    return real.markPqKemRatcheted(arg);
                  },
                  retirePinKeyAndReplacePin: (arg) =>
                    Effect.promise(async () => {
                      // Flip old box to hybrid PQ KEM once the write begins; the old live context
                      // must already be destroyed so this handshake fails and cannot ratchet.
                      boxQuiesceOld.replaceIdentities([p256_1], OPENSSL_HYBRID_PQ_ECDH_CURVE);
                      midWriteHandshakeRejected = await rawHttpGet(
                        quiesceForwardUrl,
                        "/.well-known/t3/environment",
                      ).then(
                        () => false,
                        () => true,
                      );
                    }).pipe(Effect.andThen(real.retirePinKeyAndReplacePin(arg))),
                }),
              }),
            ),
          );

          // 4a. Once an environment has ratcheted to PQ KEM (even in memory only with background
          // markPqKemRatcheted dropped), re-pairing (bootstrapPairing and redeemPairing) against a
          // classical-only replacement server fails closed without exchanging credentials, while a
          // PQ-capable replacement server succeeds over hybrid PQ TLS and persists pqKem: true.
          const envRedeemRatchet = EnvironmentId.make("env-redeem-live-ratchet");
          const redeemCode1 = "ABCDEFGHJKMNPQRSTV23";
          const redeemCode1Retry = "BCDEFGHJKMNPQRSTVW24";
          const boxRedeemOld = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRedeemRatchet,
                identities: [p256_1],
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxRedeemNew = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRedeemRatchet,
                identities: [p256_2],
                pairingCode: redeemCode1,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envRedeemRatchet,
              entry: { pin: pin1Classical },
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensured = yield* forward.ensureForward({
              environmentId: envRedeemRatchet,
              remoteHttpBaseUrl: boxRedeemOld.origin,
              bearerToken: makeSignedToken(AuthSessionId.make("sess-redeem-old")),
            });
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);

            // Bootstrap a classical re-pair against a new certificate before the old context ratchets.
            const bootstrapped = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxRedeemNew.origin,
              pairingCode: redeemCode1,
              expectedEnvironmentId: envRedeemRatchet,
            });
            expect(bootstrapped.posture).toMatchObject({
              pin: computeCertPin(p256_2.certDer),
              pqKem: false,
            });

            // Ratchet the old installed context in memory (with background markPqKemRatcheted dropped).
            boxRedeemOld.replaceIdentities([p256_1], OPENSSL_HYBRID_PQ_ECDH_CURVE);
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);
            expect(Option.getOrThrow(yield* store.getPin(envRedeemRatchet)).pin.pqKem).toBe(false);

            // Live ratchet on the installed context immediately upgrades open pending claims'
            // forward to require PQ KEM, before redeemPairing is even called.
            const pendingForwardClassicalRejected = yield* Effect.promise(() =>
              rawHttpGet(bootstrapped.localHttpBaseUrl, "/.well-known/t3/environment").then(
                () => false,
                () => true,
              ),
            );
            expect(pendingForwardClassicalRejected).toBe(true);

            // New bootstrapPairing (with or without expectedEnvironmentId, on either known origin)
            // against classical-only fails closed BEFORE sending /api/auth/key-pin.
            const newBoxKeyPinBefore = boxRedeemNew.getReceivedKeyPinRequests();
            const oldBoxKeyPinBefore = boxRedeemOld.getReceivedKeyPinRequests();
            const bootstrapWithExpectedErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxRedeemNew.origin,
                pairingCode: redeemCode1,
                expectedEnvironmentId: envRedeemRatchet,
              })
              .pipe(Effect.flip);
            expect(bootstrapWithExpectedErr.reason).toBe("pq_kem_required");

            const bootstrapWithoutExpectedErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxRedeemNew.origin,
                pairingCode: redeemCode1,
              })
              .pipe(Effect.flip);
            expect(bootstrapWithoutExpectedErr.reason).toBe("pq_kem_required");
            expect(boxRedeemNew.getReceivedKeyPinRequests()).toBe(newBoxKeyPinBefore);

            boxRedeemOld.replaceIdentities([p256_1], CLASSICAL_ECDH_CURVE);
            const bootstrapKnownForwardOriginErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxRedeemOld.origin,
                pairingCode: redeemCode1,
              })
              .pipe(Effect.flip);
            expect(bootstrapKnownForwardOriginErr.reason).toBe("pq_kem_required");
            expect(boxRedeemOld.getReceivedKeyPinRequests()).toBe(oldBoxKeyPinBefore);

            // redeemPairing on the pre-ratchet classical claim MUST reject classical-only BEFORE
            // sending pairing credentials over the forward.
            assert(bootstrapped.forwardClaim !== undefined);
            const redeemClassicalErr = yield* forward
              .redeemPairing({
                forwardClaim: bootstrapped.forwardClaim,
                pairingCode: redeemCode1,
              })
              .pipe(Effect.flip);
            expect(redeemClassicalErr.reason).toBe("pq_kem_required");
            expect(boxRedeemNew.getReceivedTokenRequests()).toBe(0);
            expect(Option.getOrThrow(yield* store.getPin(envRedeemRatchet)).pin.pin).toBe(
              pin1Classical.pin,
            );

            // Once the replacement server speaks hybrid PQ KEM, redeemPairing succeeds and persists pqKem: true.
            boxRedeemNew.replaceIdentities([p256_2], OPENSSL_HYBRID_PQ_ECDH_CURVE);
            const redeemed = yield* forward.redeemPairing({
              forwardClaim: bootstrapped.forwardClaim,
              pairingCode: redeemCode1,
            });
            expect(boxRedeemNew.getReceivedTokenRequests()).toBe(1);
            expect(redeemed.posture).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: true,
              pin: computeCertPin(p256_2.certDer),
            });
            expect(Option.getOrThrow(yield* store.getPin(envRedeemRatchet)).pin).toMatchObject({
              pin: computeCertPin(p256_2.certDer),
              pqKem: true,
            });

            // Now with pqKem: true persisted on disk, a classical-only bootstrapPairing still fails closed.
            boxRedeemNew.replaceIdentities([p256_2], CLASSICAL_ECDH_CURVE);
            const persistedClassicalErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxRedeemNew.origin,
                pairingCode: redeemCode1Retry,
                expectedEnvironmentId: envRedeemRatchet,
              })
              .pipe(Effect.flip);
            expect(persistedClassicalErr.reason).toBe("pq_kem_required");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  markPqKemRatcheted: () => Effect.succeed(false),
                }),
              }),
            ),
          );

          // 4b. redeemPairing quiesces an existing classical context before savePin begins so a
          // concurrent handshake on the old forwarder cannot silently ratchet past savePin.
          const envRedeemQuiesce = EnvironmentId.make("env-redeem-quiesce");
          const redeemCode2 = "WXYZ23456789ABCDEFGH";
          const boxRedeemQuiesceOld = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRedeemQuiesce,
                identities: [p256_1],
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxRedeemQuiesceNew = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRedeemQuiesce,
                identities: [p256_2],
                pairingCode: redeemCode2,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envRedeemQuiesce,
              entry: { pin: pin1Classical },
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
          let redeemOldForwardUrl = "";
          let redeemMidWriteRejected = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensured = yield* forward.ensureForward({
              environmentId: envRedeemQuiesce,
              remoteHttpBaseUrl: boxRedeemQuiesceOld.origin,
              bearerToken: makeSignedToken(AuthSessionId.make("sess-redeem-quiesce")),
            });
            redeemOldForwardUrl = ensured.localHttpBaseUrl;
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(redeemOldForwardUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);

            const bootstrapped = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxRedeemQuiesceNew.origin,
              pairingCode: redeemCode2,
              expectedEnvironmentId: envRedeemQuiesce,
            });
            assert(bootstrapped.forwardClaim !== undefined);
            const redeemed = yield* forward.redeemPairing({
              forwardClaim: bootstrapped.forwardClaim,
              pairingCode: redeemCode2,
            });
            expect(redeemMidWriteRejected).toBe(true);
            expect(redeemed.posture).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: false,
              pin: computeCertPin(p256_2.certDer),
            });
            expect(Option.getOrThrow(yield* store.getPin(envRedeemQuiesce)).pin).toMatchObject({
              pin: computeCertPin(p256_2.certDer),
              pqKem: false,
            });
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  savePin: (arg) =>
                    Effect.promise(async () => {
                      if (arg.environmentId === envRedeemQuiesce && redeemOldForwardUrl !== "") {
                        boxRedeemQuiesceOld.replaceIdentities(
                          [p256_1],
                          OPENSSL_HYBRID_PQ_ECDH_CURVE,
                        );
                        redeemMidWriteRejected = await rawHttpGet(
                          redeemOldForwardUrl,
                          "/.well-known/t3/environment",
                        ).then(
                          () => false,
                          () => true,
                        );
                      }
                    }).pipe(Effect.andThen(real.savePin(arg))),
                }),
              }),
            ),
          );

          // 4c. redeemPairing quiesces claimContext before its single durable savePin so a concurrent
          // handshake on the pending forward cannot ratchet past savePin, and a failing savePin
          // leaves disk and live context unchanged while keeping the claim retryable.
          const envPendingQuiesce = EnvironmentId.make("env-pending-ctx-quiesce");
          const redeemCode3 = "CDEFGHJKMNPQRSTVW234";
          const redeemCode3Retry = "CDEFGHJKMNPQRSTVW235";
          const boxPendingOld = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envPendingQuiesce,
                identities: [p256_1],
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxPendingNew = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envPendingQuiesce,
                identities: [p256_2],
                pairingCode: redeemCode3,
                singleUsePairingCode: true,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envPendingQuiesce,
              entry: { pin: pin1Classical },
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
          let pendingForwardUrl = "";
          let pendingMidWriteRejected = false;
          let failNextPendingSave = true;
          let pendingSaveCalls = 0;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensured = yield* forward.ensureForward({
              environmentId: envPendingQuiesce,
              remoteHttpBaseUrl: boxPendingOld.origin,
              bearerToken: makeSignedToken(AuthSessionId.make("sess-pending-quiesce")),
            });
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);

            const bootstrapped = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxPendingNew.origin,
              pairingCode: redeemCode3,
              expectedEnvironmentId: envPendingQuiesce,
            });
            pendingForwardUrl = bootstrapped.localHttpBaseUrl;
            expect(bootstrapped.posture.pqKem).toBe(false);
            assert(bootstrapped.forwardClaim !== undefined);

            // First redeem attempt fails during savePin: disk and previous live context stay intact.
            const failedRedeem = yield* forward
              .redeemPairing({
                forwardClaim: bootstrapped.forwardClaim,
                pairingCode: redeemCode3,
              })
              .pipe(Effect.flip);
            expect(failedRedeem.reason).toBe("storage_unavailable");
            expect(pendingMidWriteRejected).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envPendingQuiesce)).pin).toMatchObject({
              pin: pin1Classical.pin,
              pqKem: false,
            });
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);

            // Re-bootstrap with a fresh single-use pairing code and succeed in a single savePin write.
            // Reusing the already-consumed pairing code against singleUsePairingCode must fail.
            boxPendingNew.replaceIdentities([p256_2], CLASSICAL_ECDH_CURVE);
            const reusedCodeErr = yield* forward
              .redeemPairing({
                forwardClaim: bootstrapped.forwardClaim,
                pairingCode: redeemCode3,
              })
              .pipe(Effect.flip);
            expect(reusedCodeErr.reason).toBe("redeem_failed");
            yield* forward.finishForwardClaim(bootstrapped.forwardClaim, false);
            boxPendingNew.setPairingCode(redeemCode3Retry);
            const bootstrappedRetry = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxPendingNew.origin,
              pairingCode: redeemCode3Retry,
              expectedEnvironmentId: envPendingQuiesce,
            });
            pendingForwardUrl = bootstrappedRetry.localHttpBaseUrl;
            assert(bootstrappedRetry.forwardClaim !== undefined);
            pendingMidWriteRejected = false;
            pendingSaveCalls = 0;
            const redeemed = yield* forward.redeemPairing({
              forwardClaim: bootstrappedRetry.forwardClaim,
              pairingCode: redeemCode3Retry,
            });
            expect(pendingSaveCalls).toBe(1);
            expect(pendingMidWriteRejected).toBe(true);
            expect(redeemed.posture).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: false,
              pin: computeCertPin(p256_2.certDer),
            });
            expect(Option.getOrThrow(yield* store.getPin(envPendingQuiesce)).pin).toMatchObject({
              pin: computeCertPin(p256_2.certDer),
              pqKem: false,
            });
            // Promoted context is live and serves traffic over the forward.
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(pendingForwardUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  savePin: (arg) => {
                    if (arg.environmentId !== envPendingQuiesce || pendingForwardUrl === "") {
                      return real.savePin(arg);
                    }
                    pendingSaveCalls += 1;
                    return Effect.promise(async () => {
                      boxPendingNew.replaceIdentities([p256_2], OPENSSL_HYBRID_PQ_ECDH_CURVE);
                      pendingMidWriteRejected = await rawHttpGet(
                        pendingForwardUrl,
                        "/.well-known/t3/environment",
                      ).then(
                        () => false,
                        () => true,
                      );
                    }).pipe(
                      Effect.andThen(
                        failNextPendingSave
                          ? Effect.suspend(() => {
                              failNextPendingSave = false;
                              return Effect.fail(
                                new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                                  reason: "persist_failed",
                                  message: "Simulated transient savePin failure",
                                }),
                              );
                            })
                          : real.savePin(arg),
                      ),
                    );
                  },
                }),
              }),
            ),
          );

          // 4d. Overlapping claims in finishForwardClaim preserve a PQ KEM ratchet observed on
          // Claim 1 after redemption across BOTH finish orderings (retain-then-rollback and rollback-then-retain).
          const runOverlapPqTest = (reverseOrder: boolean) =>
            Effect.gen(function* () {
              const envOverlap = EnvironmentId.make(
                reverseOrder ? "env-overlap-pq-reverse" : "env-overlap-pq-forward",
              );
              const code1 = reverseOrder ? "DEFGHJKMNPQRSTVW2345" : "EFGHJKMNPQRSTVW23456";
              const code2 = reverseOrder ? "FGHJKMNPQRSTVW234567" : "GHJKMNPQRSTVW2345678";
              const box1 = yield* Effect.acquireRelease(
                Effect.promise(() =>
                  startMockRemoteBox({
                    environmentId: envOverlap,
                    identities: [p256_1],
                    pairingCode: code1,
                    ecdhCurve: CLASSICAL_ECDH_CURVE,
                  }),
                ),
                (b) => Effect.promise(() => b.close()),
              );
              const box2 = yield* Effect.acquireRelease(
                Effect.promise(() =>
                  startMockRemoteBox({
                    environmentId: envOverlap,
                    identities: [p256_2],
                    pairingCode: code2,
                    ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                  }),
                ),
                (b) => Effect.promise(() => b.close()),
              );

              yield* Effect.gen(function* () {
                const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
                const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

                // Claim 1 redeems classical (claimForward: true).
                const boot1 = yield* forward.bootstrapPairing({
                  remoteHttpBaseUrl: box1.origin,
                  pairingCode: code1,
                  claimForward: true,
                });
                assert(boot1.forwardClaim !== undefined);
                const redeemed1 = yield* forward.redeemPairing({
                  forwardClaim: boot1.forwardClaim,
                  pairingCode: code1,
                });
                expect(redeemed1.posture.pqKem).toBe(false);

                // Claim 1's promoted context ratchets to PQ KEM after redemption.
                box1.replaceIdentities([p256_1], OPENSSL_HYBRID_PQ_ECDH_CURVE);
                expect(
                  (yield* Effect.promise(() =>
                    rawHttpGet(boot1.localHttpBaseUrl, "/.well-known/t3/environment"),
                  )).status,
                ).toBe(200);
                expect((yield* forward.getPosture(envOverlap))?.pqKem).toBe(true);

                // Claim 2 redeems on top (claimForward: true) over hybrid PQ TLS.
                const boot2 = yield* forward.bootstrapPairing({
                  remoteHttpBaseUrl: box2.origin,
                  pairingCode: code2,
                  expectedEnvironmentId: envOverlap,
                  claimForward: true,
                });
                assert(boot2.forwardClaim !== undefined);
                yield* forward.redeemPairing({
                  forwardClaim: boot2.forwardClaim,
                  pairingCode: code2,
                });

                if (reverseOrder) {
                  yield* forward.finishForwardClaim(boot2.forwardClaim, false);
                  yield* forward.finishForwardClaim(boot1.forwardClaim, true);
                } else {
                  yield* forward.finishForwardClaim(boot1.forwardClaim, true);
                  yield* forward.finishForwardClaim(boot2.forwardClaim, false);
                }

                // Both disk and live context MUST remain on Claim 1's pin with pqKem: true.
                expect(Option.getOrThrow(yield* store.getPin(envOverlap)).pin).toMatchObject({
                  pin: computeCertPin(p256_1.certDer),
                  pqKem: true,
                });
                expect(yield* forward.getPosture(envOverlap)).toEqual({
                  mode: "pinned",
                  alg: "p256",
                  pqKem: true,
                  pin: computeCertPin(p256_1.certDer),
                });

                box1.replaceIdentities([p256_1], CLASSICAL_ECDH_CURVE);
                const classicalRejected = yield* Effect.promise(() =>
                  rawHttpGet(boot1.localHttpBaseUrl, "/.well-known/t3/environment").then(
                    () => false,
                    () => true,
                  ),
                );
                expect(classicalRejected).toBe(true);

                // Re-enabling hybrid PQ KEM proves rejection was PQ enforcement, not a closed forward.
                box1.replaceIdentities([p256_1], OPENSSL_HYBRID_PQ_ECDH_CURVE);
                expect(
                  (yield* Effect.promise(() =>
                    rawHttpGet(boot1.localHttpBaseUrl, "/.well-known/t3/environment"),
                  )).status,
                ).toBe(200);
              }).pipe(
                Effect.provide(makeDesktopLayers(baseDir, { supportedAlgorithms: ["p256"] })),
              );
            });

          yield* runOverlapPqTest(false);
          yield* runOverlapPqTest(true);

          // 4e. finishForwardClaim lastRollbackEpoch restore quiesces outgoing prevCtx before
          // savePin, keeps failed restores retryable (restoring prevCtx), and installs the exact
          // persisted pin from onPersisted on retry.
          const envRestoreQuiesce = EnvironmentId.make("env-finish-restore-quiesce");
          const restoreCode1 = "HJKMNPQRSTVW23456789";
          const restoreCode2 = "JKMNPQRSTVW23456789A";
          const p256_3 = generateSelfSignedTlsIdentity("p256");
          const boxRestoreBase = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRestoreQuiesce,
                identities: [p256_1],
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxRestore1 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRestoreQuiesce,
                identities: [p256_2],
                pairingCode: restoreCode1,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxRestore2 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRestoreQuiesce,
                identities: [p256_3],
                pairingCode: restoreCode2,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envRestoreQuiesce,
              entry: { pin: pin1Classical },
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
          let restoreBaseUrl = "";
          let interceptRestoreSave = false;
          let failNextRestoreSave = true;
          let restoreMidWriteRejected = false;
          let upgradeDiskDuringRestore = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensured = yield* forward.ensureForward({
              environmentId: envRestoreQuiesce,
              remoteHttpBaseUrl: boxRestoreBase.origin,
              bearerToken: makeSignedToken(AuthSessionId.make("sess-restore-base")),
            });
            restoreBaseUrl = ensured.localHttpBaseUrl;

            const boot1 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxRestore1.origin,
              pairingCode: restoreCode1,
              expectedEnvironmentId: envRestoreQuiesce,
              claimForward: true,
            });
            assert(boot1.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: boot1.forwardClaim,
              pairingCode: restoreCode1,
            });

            const boot2 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxRestore2.origin,
              pairingCode: restoreCode2,
              expectedEnvironmentId: envRestoreQuiesce,
              claimForward: true,
            });
            assert(boot2.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: boot2.forwardClaim,
              pairingCode: restoreCode2,
            });

            // Roll back Claim 2 so envRestoreQuiesce sits on baseline p256_1 at lastRollbackEpoch.
            yield* forward.finishForwardClaim(boot2.forwardClaim, false);
            expect(Option.getOrThrow(yield* store.getPin(envRestoreQuiesce)).pin.pin).toBe(
              pin1Classical.pin,
            );

            // First finishForwardClaim(claim1, true) fails savePin transiently: prevCtx must be
            // quiesced during savePin, then restored on failure, keeping claim1 retryable.
            interceptRestoreSave = true;
            expect(yield* forward.finishForwardClaim(boot1.forwardClaim, true)).toBe(false);
            expect(restoreMidWriteRejected).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envRestoreQuiesce)).pin.pin).toBe(
              pin1Classical.pin,
            );
            boxRestoreBase.replaceIdentities([p256_1], CLASSICAL_ECDH_CURVE);
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(restoreBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);

            // Retry finishForwardClaim(claim1, true); simulate disk already having pqKem: true
            // right before savePin persists so onPersisted surfaces pqKem: true into memory.
            upgradeDiskDuringRestore = true;
            expect(yield* forward.finishForwardClaim(boot1.forwardClaim, true)).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envRestoreQuiesce)).pin).toMatchObject({
              pin: computeCertPin(p256_2.certDer),
              pqKem: true,
            });
            expect(yield* forward.getPosture(envRestoreQuiesce)).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: true,
              pin: computeCertPin(p256_2.certDer),
            });

            // Installed context matches persisted pqKem: true (rejects classical, accepts PQ).
            boxRestore1.replaceIdentities([p256_2], CLASSICAL_ECDH_CURVE);
            const restoreClassicalRejected = yield* Effect.promise(() =>
              rawHttpGet(boot1.localHttpBaseUrl, "/.well-known/t3/environment").then(
                () => false,
                () => true,
              ),
            );
            expect(restoreClassicalRejected).toBe(true);
            boxRestore1.replaceIdentities([p256_2], OPENSSL_HYBRID_PQ_ECDH_CURVE);
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(boot1.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  savePin: (arg) => {
                    if (arg.environmentId !== envRestoreQuiesce || !interceptRestoreSave) {
                      return real.savePin(arg);
                    }
                    return Effect.promise(async () => {
                      if (failNextRestoreSave) {
                        boxRestoreBase.replaceIdentities([p256_1], OPENSSL_HYBRID_PQ_ECDH_CURVE);
                        restoreMidWriteRejected = await rawHttpGet(
                          restoreBaseUrl,
                          "/.well-known/t3/environment",
                        ).then(
                          () => false,
                          () => true,
                        );
                      }
                    }).pipe(
                      Effect.andThen(
                        failNextRestoreSave
                          ? Effect.suspend(() => {
                              failNextRestoreSave = false;
                              return Effect.fail(
                                new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                                  reason: "persist_failed",
                                  message: "Simulated restore savePin failure",
                                }),
                              );
                            })
                          : upgradeDiskDuringRestore
                            ? real
                                .markPqKemRatcheted({
                                  environmentId: envRestoreQuiesce,
                                  expectedPin: pin1Classical.pin,
                                })
                                .pipe(Effect.andThen(real.savePin(arg)))
                            : real.savePin(arg),
                      ),
                    );
                  },
                }),
              }),
            ),
          );

          // 4f. R8-B2: (1) a live PQ ratchet engaging during checkAndStartCodeDeadline aborts
          // classical bootstrap BEFORE /api/auth/key-pin is sent, and (2) persisted knownOrigins
          // enforce pq_kem_required without expectedEnvironmentId after a fresh restart.
          const envDeadlineRatchet = EnvironmentId.make("env-deadline-ratchet");
          const deadlineCode1 = "KMNPQRSTVW23456789AB";
          const deadlineCode2 = "MNPQRSTVW23456789ABC";
          const boxDeadline = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envDeadlineRatchet,
                identities: [p256_1],
                pairingCode: deadlineCode1,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxDeadlineTarget = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envDeadlineRatchet,
                identities: [p256_2],
                pairingCode: deadlineCode1,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envDeadlineRatchet,
              entry: { pin: pin1Classical },
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));

          let deadlineForwardUrl = "";
          let triggerRatchetInDeadline = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const ensured = yield* forward.ensureForward({
              environmentId: envDeadlineRatchet,
              remoteHttpBaseUrl: boxDeadline.origin,
              bearerToken: makeSignedToken(AuthSessionId.make("sess-deadline-ratchet")),
            });
            deadlineForwardUrl = ensured.localHttpBaseUrl;
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(deadlineForwardUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);

            // Ratchet during checkAndStartCodeDeadline I/O: must fail BEFORE sending /api/auth/key-pin.
            triggerRatchetInDeadline = true;
            const keyPinBefore = boxDeadlineTarget.getReceivedKeyPinRequests();
            const deadlineErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxDeadlineTarget.origin,
                pairingCode: deadlineCode1,
                expectedEnvironmentId: envDeadlineRatchet,
              })
              .pipe(Effect.flip);
            expect(deadlineErr.reason).toBe("pq_kem_required");
            expect(boxDeadlineTarget.getReceivedKeyPinRequests()).toBe(keyPinBefore);
            expect((yield* forward.getPosture(envDeadlineRatchet))?.pqKem).toBe(true);
            // Flush the fire-and-forget markPqKemRatcheted write deterministically before simulating restart.
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.markPqKemRatcheted({
              environmentId: envDeadlineRatchet,
              expectedPin: pin1Classical.pin,
            });
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  checkAndStartCodeDeadline: (hash) =>
                    real.checkAndStartCodeDeadline(hash).pipe(
                      Effect.tap(() =>
                        Effect.promise(async () => {
                          if (triggerRatchetInDeadline && deadlineForwardUrl !== "") {
                            triggerRatchetInDeadline = false;
                            boxDeadline.replaceIdentities([p256_1], OPENSSL_HYBRID_PQ_ECDH_CURVE);
                            await rawHttpGet(deadlineForwardUrl, "/.well-known/t3/environment");
                          }
                        }),
                      ),
                    ),
                }),
              }),
            ),
          );

          // Simulate restart: brand-new DesktopPinnedTlsForward instance with empty in-memory maps
          // still enforces pq_kem_required on boxDeadline.origin WITHOUT expectedEnvironmentId.
          boxDeadline.replaceIdentities([p256_1], CLASSICAL_ECDH_CURVE);
          boxDeadline.setPairingCode(deadlineCode2);
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            expect(Option.getOrThrow(yield* store.getPin(envDeadlineRatchet)).pin.pqKem).toBe(true);
            const keyPinBeforeRestart = boxDeadline.getReceivedKeyPinRequests();
            const restartErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxDeadline.origin,
                pairingCode: deadlineCode2,
              })
              .pipe(Effect.flip);
            expect(restartErr.reason).toBe("pq_kem_required");
            expect(boxDeadline.getReceivedKeyPinRequests()).toBe(keyPinBeforeRestart);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir, { supportedAlgorithms: ["p256"] })));

          // 4g. R8-B3: sibling pending claim cannot reopen a quiesced forward or ratchet past
          // redeemPairing's savePin.
          const envSiblingQuiesce = EnvironmentId.make("env-sibling-quiesce");
          const siblingCode1 = "NPQRSTVW23456789ABCD";
          const siblingCode2 = "PQRSTVW23456789ABCDE";
          const boxSib1 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envSiblingQuiesce,
                identities: [p256_1],
                pairingCode: siblingCode1,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxSib2 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envSiblingQuiesce,
                identities: [p256_2],
                pairingCode: siblingCode2,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let sib1Url = "";
          let sib2Url = "";
          let sib1BlockedMidSave = false;
          let sib2BlockedMidSave = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot1 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxSib1.origin,
              pairingCode: siblingCode1,
              expectedEnvironmentId: envSiblingQuiesce,
            });
            const boot2 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxSib2.origin,
              pairingCode: siblingCode2,
              expectedEnvironmentId: envSiblingQuiesce,
            });
            sib1Url = boot1.localHttpBaseUrl;
            sib2Url = boot2.localHttpBaseUrl;
            assert(boot1.forwardClaim !== undefined);
            assert(boot2.forwardClaim !== undefined);

            const redeemed = yield* forward.redeemPairing({
              forwardClaim: boot1.forwardClaim,
              pairingCode: siblingCode1,
            });
            expect(sib1BlockedMidSave).toBe(true);
            expect(sib2BlockedMidSave).toBe(true);
            expect(redeemed.posture).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: false,
              pin: computeCertPin(p256_1.certDer),
            });
            expect(Option.getOrThrow(yield* store.getPin(envSiblingQuiesce)).pin.pqKem).toBe(false);

            // After savePin completes, sibling forward is rebuilt and usable again.
            expect(
              (yield* Effect.promise(() => rawHttpGet(sib2Url, "/.well-known/t3/environment")))
                .status,
            ).toBe(200);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  savePin: (arg) => {
                    if (
                      arg.environmentId !== envSiblingQuiesce ||
                      sib1Url === "" ||
                      sib2Url === ""
                    ) {
                      return real.savePin(arg);
                    }
                    return Effect.promise(async () => {
                      boxSib1.replaceIdentities([p256_1], OPENSSL_HYBRID_PQ_ECDH_CURVE);
                      boxSib2.replaceIdentities([p256_2], OPENSSL_HYBRID_PQ_ECDH_CURVE);
                      sib1BlockedMidSave = await rawHttpGet(
                        sib1Url,
                        "/.well-known/t3/environment",
                      ).then(
                        () => false,
                        () => true,
                      );
                      sib2BlockedMidSave = await rawHttpGet(
                        sib2Url,
                        "/.well-known/t3/environment",
                      ).then(
                        () => false,
                        () => true,
                      );
                    }).pipe(Effect.andThen(real.savePin(arg)));
                  },
                }),
              }),
            ),
          );

          // 4h. R8-B4: interrupting a redeemPairing fiber while savePin is in flight completes
          // the critical section uninterruptibly so disk and live envContexts stay consistent.
          const envInterrupt = EnvironmentId.make("env-interrupt-save");
          const interruptCode = "QRSTVW23456789ABCDEF";
          const boxInterrupt = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envInterrupt,
                identities: [p256_2],
                pairingCode: interruptCode,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const interruptSaveEntered = yield* Deferred.make<void>();
          const releaseInterruptSave = yield* Deferred.make<void>();
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxInterrupt.origin,
              pairingCode: interruptCode,
              expectedEnvironmentId: envInterrupt,
            });
            assert(boot.forwardClaim !== undefined);

            const redeemFiber = yield* Effect.forkChild(
              forward.redeemPairing({
                forwardClaim: boot.forwardClaim,
                pairingCode: interruptCode,
              }),
              { startImmediately: true },
            );
            yield* Deferred.await(interruptSaveEntered);
            const interruptFiber = yield* Effect.forkChild(Fiber.interrupt(redeemFiber), {
              startImmediately: true,
            });
            yield* Deferred.succeed(releaseInterruptSave, undefined);
            yield* Fiber.join(interruptFiber);

            expect(Option.getOrThrow(yield* store.getPin(envInterrupt)).pin.pin).toBe(
              computeCertPin(p256_2.certDer),
            );
            expect(yield* forward.getPosture(envInterrupt)).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: false,
              pin: computeCertPin(p256_2.certDer),
            });
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(boot.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  savePin: (arg) => {
                    if (arg.environmentId !== envInterrupt) return real.savePin(arg);
                    return Deferred.succeed(interruptSaveEntered, undefined).pipe(
                      Effect.andThen(Deferred.await(releaseInterruptSave)),
                      Effect.andThen(real.savePin(arg)),
                    );
                  },
                }),
              }),
            ),
          );

          // 4i. R8-B5 & R8-B6: finalizeForwardClaim serializes catalog writes with pin state,
          // prevents stale-claim catalog overwrites, and keeps failed restores/rollbacks retryable.
          const envFinalize = EnvironmentId.make("env-finalize-claims");
          const finCodeA = "RSTVW23456789ABCDEFG";
          const finCodeB = "STVW23456789ABCDEFGH";
          const finCodeC = "TVW23456789ABCDEFGHJ";
          const finCodeD = "VW23456789ABCDEFGHJK";
          const boxFinA = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envFinalize,
                identities: [p256_1],
                pairingCode: finCodeA,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxFinB = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envFinalize,
                identities: [p256_2],
                pairingCode: finCodeB,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let failNextFinalizeSave = false;
          let failNextFinalizeDelete = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // (1) Failed pin restore during finalizeForwardClaim does NOT write catalog and stays retryable.
            const bootA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxFinA.origin,
              pairingCode: finCodeA,
              expectedEnvironmentId: envFinalize,
              claimForward: true,
            });
            assert(bootA.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootA.forwardClaim,
              pairingCode: finCodeA,
            });
            const bootB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxFinB.origin,
              pairingCode: finCodeB,
              expectedEnvironmentId: envFinalize,
              claimForward: true,
            });
            assert(bootB.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootB.forwardClaim,
              pairingCode: finCodeB,
            });

            // (2) Failed rollback on finishForwardClaim(claim, false) returns false and keeps claim retryable.
            failNextFinalizeDelete = true;
            expect(yield* forward.finishForwardClaim(bootB.forwardClaim, false)).toBe(false);
            expect(Option.getOrThrow(yield* store.getPin(envFinalize)).pin.pin).toBe(
              computeCertPin(p256_2.certDer),
            );
            expect(yield* forward.finishForwardClaim(bootB.forwardClaim, false)).toBe(true);
            expect(Option.isNone(yield* store.getPin(envFinalize))).toBe(true);

            // Now envFinalize sits at lastRollbackEpoch; fail savePin transiently on finalizeForwardClaim(A).
            let catalogWritesA = 0;
            const writeCatalogA = Effect.sync(() => {
              catalogWritesA += 1;
              return true;
            });
            failNextFinalizeSave = true;
            expect(yield* forward.finalizeForwardClaim(bootA.forwardClaim, writeCatalogA)).toEqual({
              saved: false,
              retryable: true,
            });
            expect(catalogWritesA).toBe(0);
            expect(Option.isNone(yield* store.getPin(envFinalize))).toBe(true);

            // Retry succeeds: restores pin A, writes catalog once, installs live context A.
            expect(yield* forward.finalizeForwardClaim(bootA.forwardClaim, writeCatalogA)).toEqual({
              saved: true,
              retryable: false,
            });
            expect(catalogWritesA).toBe(1);
            expect(Option.getOrThrow(yield* store.getPin(envFinalize)).pin.pin).toBe(
              computeCertPin(p256_1.certDer),
            );
            expect((yield* forward.getPosture(envFinalize))?.pin).toBe(
              computeCertPin(p256_1.certDer),
            );

            // (3) R8-B6: Overlapping C-redeems -> D-redeems -> D-saves -> C-saves rejects stale C
            // BEFORE writeCatalog runs, leaving catalog, disk, and live posture consistently on D.
            boxFinA.setPairingCode(finCodeC);
            boxFinB.setPairingCode(finCodeD);
            const bootC = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxFinA.origin,
              pairingCode: finCodeC,
              expectedEnvironmentId: envFinalize,
              claimForward: true,
            });
            assert(bootC.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootC.forwardClaim,
              pairingCode: finCodeC,
            });
            const bootD = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxFinB.origin,
              pairingCode: finCodeD,
              expectedEnvironmentId: envFinalize,
              claimForward: true,
            });
            assert(bootD.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootD.forwardClaim,
              pairingCode: finCodeD,
            });

            let activeCatalogOwner = "";
            let staleWritesC = 0;
            expect(
              yield* forward.finalizeForwardClaim(
                bootD.forwardClaim,
                Effect.sync(() => {
                  activeCatalogOwner = "D";
                  return true;
                }),
              ),
            ).toEqual({ saved: true, retryable: false });
            expect(
              yield* forward.finalizeForwardClaim(
                bootC.forwardClaim,
                Effect.sync(() => {
                  staleWritesC += 1;
                  activeCatalogOwner = "C";
                  return true;
                }),
              ),
            ).toEqual({ saved: false, retryable: false });
            expect(staleWritesC).toBe(0);
            expect(activeCatalogOwner).toBe("D");
            expect(Option.getOrThrow(yield* store.getPin(envFinalize)).pin.pin).toBe(
              computeCertPin(p256_2.certDer),
            );
            expect((yield* forward.getPosture(envFinalize))?.pin).toBe(
              computeCertPin(p256_2.certDer),
            );
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  savePin: (arg) => {
                    if (arg.environmentId === envFinalize && failNextFinalizeSave) {
                      failNextFinalizeSave = false;
                      return Effect.fail(
                        new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                          reason: "persist_failed",
                          message: "Simulated finalize savePin failure",
                        }),
                      );
                    }
                    return real.savePin(arg);
                  },
                  deletePin: (envId) => {
                    if (envId === envFinalize && failNextFinalizeDelete) {
                      failNextFinalizeDelete = false;
                      return Effect.fail(
                        new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                          reason: "persist_failed",
                          message: "Simulated rollback deletePin failure",
                        }),
                      );
                    }
                    return real.deletePin(envId);
                  },
                }),
              }),
            ),
          );

          // 4j. R9-B3: (1) first-time PQ pin from trusted-HTTPS syncReportedPins persists knownOrigins,
          // (2) ensureForward propagates recordKnownOrigin failures, and (3) pre-upgrade pins without
          // knownOrigins match saved catalog routes to enforce pq_kem_required without expectedEnvironmentId.
          const envSyncOrigin = EnvironmentId.make("env-sync-known-origin");
          const syncCode1 = "W23456789ABCDEFGHJKM";
          const boxSyncOrigin = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envSyncOrigin,
                identities: [p256_1],
                pairingCode: syncCode1,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const synced = yield* forward.syncReportedPins({
              environmentId: envSyncOrigin,
              reportedPins: [{ alg: "p256", pin: computeCertPin(p256_1.certDer) }],
              remoteHttpBaseUrls: [boxSyncOrigin.origin],
              viaTrustedHttps: true,
            });
            expect(synced).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: true,
              pin: computeCertPin(p256_1.certDer),
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir, { supportedAlgorithms: ["p256"] })));

          // Fresh restart: boxSyncOrigin switches to classical-only; bootstrap without expectedEnvironmentId fails closed.
          boxSyncOrigin.replaceIdentities([p256_1], CLASSICAL_ECDH_CURVE);
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const keyPinBefore = boxSyncOrigin.getReceivedKeyPinRequests();
            const restartErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxSyncOrigin.origin,
                pairingCode: syncCode1,
              })
              .pipe(Effect.flip);
            expect(restartErr.reason).toBe("pq_kem_required");
            expect(boxSyncOrigin.getReceivedKeyPinRequests()).toBe(keyPinBefore);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir, { supportedAlgorithms: ["p256"] })));

          // ensureForward propagates recordKnownOrigin failures instead of swallowing them.
          const boxNewOrigin = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envSyncOrigin,
                identities: [p256_1],
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const recordErr = yield* forward
              .ensureForward({
                environmentId: envSyncOrigin,
                remoteHttpBaseUrl: boxNewOrigin.origin,
              })
              .pipe(Effect.flip);
            expect(recordErr.reason).toBe("storage_unavailable");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  recordKnownOrigin: () =>
                    Effect.fail(
                      new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                        reason: "persist_failed",
                        message: "Simulated recordKnownOrigin failure",
                      }),
                    ),
                }),
              }),
            ),
          );

          // Pre-upgrade pin on disk without knownOrigins matched via saved DesktopConnectionCatalogStore.
          const envPreUpgrade = EnvironmentId.make("env-preupgrade-catalog");
          const preUpgradeCode = "X23456789ABCDEFGHJKM";
          const boxPreUpgrade = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envPreUpgrade,
                identities: [p256_1],
                pairingCode: preUpgradeCode,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envPreUpgrade,
              entry: { pin: { ...pin1Classical, pqKem: true } },
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
          const preUpgradeCatalogJson = JSON.stringify({
            schemaVersion: 1,
            targets: [
              {
                _tag: "PinnedTlsConnectionTarget",
                environmentId: envPreUpgrade,
                label: "Legacy Box",
                connectionId: "conn-legacy-1",
              },
            ],
            profiles: [
              {
                _tag: "PinnedTlsConnectionProfile",
                connectionId: "conn-legacy-1",
                environmentId: envPreUpgrade,
                label: "Legacy Box",
                httpBaseUrl: `${boxPreUpgrade.origin}/`,
                wsBaseUrl: `${boxPreUpgrade.origin.replace(/^http:/, "ws:")}/`,
              },
            ],
            credentials: [],
            remoteDpopTokens: [],
            disabledEnvironmentIds: [],
            pinnedEnvironmentIds: [],
          });
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const keyPinBefore = boxPreUpgrade.getReceivedKeyPinRequests();
            const preUpgradeErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxPreUpgrade.origin,
                pairingCode: preUpgradeCode,
              })
              .pipe(Effect.flip);
            expect(preUpgradeErr.reason).toBe("pq_kem_required");
            expect(boxPreUpgrade.getReceivedKeyPinRequests()).toBe(keyPinBefore);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                catalogJson: preUpgradeCatalogJson,
              }),
            ),
          );

          // 4k. R9-B4: an in-flight PQ bootstrapPairing completing while a classical redeemPairing's
          // savePin is suspended marks the classical write ratcheted so disk and memory end up pqKem: true.
          const envInFlightPq = EnvironmentId.make("env-inflight-pq-bootstrap");
          const inflightCodeClassical = "Y23456789ABCDEFGHJKM";
          const inflightCodePq = "Z23456789ABCDEFGHJKM";
          const boxInFlightClassical = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envInFlightPq,
                identities: [p256_1],
                pairingCode: inflightCodeClassical,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let resolvePqDescriptorEntered: (() => void) | undefined;
          const pqDescriptorEntered = new Promise<void>((resolve) => {
            resolvePqDescriptorEntered = resolve;
          });
          const boxInFlightPq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envInFlightPq,
                identities: [p256_2],
                pairingCode: inflightCodePq,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onDescriptorRequest: async () => {
                  resolvePqDescriptorEntered?.();
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const classicalSaveEntered = yield* Deferred.make<void>();
          const releaseClassicalSave = yield* Deferred.make<void>();
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const bootClassical = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxInFlightClassical.origin,
              pairingCode: inflightCodeClassical,
              expectedEnvironmentId: envInFlightPq,
            });
            assert(bootClassical.forwardClaim !== undefined);

            const redeemFiber = yield* Effect.forkChild(
              forward.redeemPairing({
                forwardClaim: bootClassical.forwardClaim,
                pairingCode: inflightCodeClassical,
              }),
              { startImmediately: true },
            );
            yield* Deferred.await(classicalSaveEntered);

            // While classical savePin is paused, a concurrent PQ bootstrap negotiates PQ KEM.
            const pqBootFiber = yield* Effect.forkChild(
              forward.bootstrapPairing({
                remoteHttpBaseUrl: boxInFlightPq.origin,
                pairingCode: inflightCodePq,
                expectedEnvironmentId: envInFlightPq,
              }),
              { startImmediately: true },
            );
            // Wait deterministically until the PQ bootstrap has completed key-pin and reached descriptor fetch.
            yield* Effect.promise(() => pqDescriptorEntered);
            yield* Deferred.succeed(releaseClassicalSave, undefined);

            const redeemed = yield* Fiber.join(redeemFiber);
            const pqBoot = yield* Fiber.join(pqBootFiber);
            expect(pqBoot.posture.pqKem).toBe(true);
            expect(redeemed.posture.pqKem).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envInFlightPq)).pin.pqKem).toBe(true);
            expect((yield* forward.getPosture(envInFlightPq))?.pqKem).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(baseDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  savePin: (arg) => {
                    if (arg.environmentId !== envInFlightPq) return real.savePin(arg);
                    return Deferred.succeed(classicalSaveEntered, undefined).pipe(
                      Effect.andThen(Deferred.await(releaseClassicalSave)),
                      Effect.andThen(real.savePin(arg)),
                    );
                  },
                }),
              }),
            ),
          );

          // 4l. R9-B5: re-pairing a retained classical pin with the same certificate over hybrid PQ
          // and rolling back on catalog failure restores the old session/pinKey while preserving pqKem: true.
          const envRollbackPq = EnvironmentId.make("env-rollback-preserve-pq");
          const rollbackPqCode = "23456789ABCDEFGHJKMN";
          const oldSessionId = AuthSessionId.make("sess-retained-old");
          const oldPinKey = "retained-old-pin-key-value";
          const boxRollbackPq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRollbackPq,
                identities: [p256_1],
                pairingCode: rollbackPqCode,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envRollbackPq,
              entry: {
                pin: pin1Classical,
                sessionId: oldSessionId,
                pinKey: oldPinKey,
                knownOrigins: [boxRollbackPq.origin],
              },
            });
          }).pipe(Effect.provide(makeDesktopLayers(baseDir)));
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxRollbackPq.origin,
              pairingCode: rollbackPqCode,
              expectedEnvironmentId: envRollbackPq,
              claimForward: true,
            });
            assert(boot.forwardClaim !== undefined);
            const redeemed = yield* forward.redeemPairing({
              forwardClaim: boot.forwardClaim,
              pairingCode: rollbackPqCode,
            });
            expect(redeemed.posture.pqKem).toBe(true);

            // Catalog save fails -> rollback restores old session/pinKey while keeping pqKem: true!
            expect(
              yield* forward.finalizeForwardClaim(boot.forwardClaim, Effect.succeed(false)),
            ).toEqual({ saved: false, retryable: false });
            const restored = Option.getOrThrow(yield* store.getPin(envRollbackPq));
            expect(restored.sessionId).toBe(oldSessionId);
            expect(restored.pinKey).toBe(oldPinKey);
            expect(restored.pin.pin).toBe(pin1Classical.pin);
            expect(restored.pin.pqKem).toBe(true);
            expect(yield* forward.getPosture(envRollbackPq)).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: true,
              pin: pin1Classical.pin,
            });

            // Re-ensured forward rejects classical-only ECDHE and accepts hybrid PQ KEM.
            const ensured = yield* forward.ensureForward({
              environmentId: envRollbackPq,
              remoteHttpBaseUrl: boxRollbackPq.origin,
            });
            boxRollbackPq.replaceIdentities([p256_1], CLASSICAL_ECDH_CURVE);
            const classicalRejected = yield* Effect.promise(() =>
              rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment").then(
                () => false,
                () => true,
              ),
            );
            expect(classicalRejected).toBe(true);
            boxRollbackPq.replaceIdentities([p256_1], OPENSSL_HYBRID_PQ_ECDH_CURVE);
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);
          }).pipe(Effect.provide(makeDesktopLayers(baseDir, { supportedAlgorithms: ["p256"] })));

          // 4m. R9-B6: interrupting bootstrapPairing while descriptor fetch is in flight closes
          // the temporary loopback listener and leaves no leaked server.
          const envInterruptBootstrap = EnvironmentId.make("env-interrupt-bootstrap");
          const interruptBootCode = "3456789ABCDEFGHJKMNP";
          let resolveDescriptorGate: (() => void) | undefined;
          let resolveDescriptorEntered: (() => void) | undefined;
          let resolveDescriptorClosed: (() => void) | undefined;
          const descriptorEntered = new Promise<void>((resolve) => {
            resolveDescriptorEntered = resolve;
          });
          const descriptorClosed = new Promise<void>((resolve) => {
            resolveDescriptorClosed = resolve;
          });
          const descriptorGate = new Promise<void>((resolve) => {
            resolveDescriptorGate = resolve;
          });
          let capturedInterruptHost: string | undefined;
          const boxInterruptBoot = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envInterruptBootstrap,
                identities: [p256_1],
                pairingCode: interruptBootCode,
                onDescriptorRequest: async (hostHeader) => {
                  capturedInterruptHost = hostHeader;
                  resolveDescriptorEntered?.();
                  await descriptorGate;
                },
                onDescriptorSocketClosed: () => {
                  resolveDescriptorClosed?.();
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const bootFiber = yield* Effect.forkChild(
              forward.bootstrapPairing({
                remoteHttpBaseUrl: boxInterruptBoot.origin,
                pairingCode: interruptBootCode,
                expectedEnvironmentId: envInterruptBootstrap,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => descriptorEntered);
            assert(capturedInterruptHost !== undefined);
            yield* Fiber.interrupt(bootFiber);
            // Upstream TLS socket and temporary loopback forward close immediately BEFORE gate release.
            yield* Effect.promise(() => descriptorClosed);
            expect(
              yield* Effect.promise(() =>
                probeTcpConnectErrorCode(`http://${capturedInterruptHost}/`),
              ),
            ).toBe("ECONNREFUSED");
            resolveDescriptorGate?.();
            yield* forward.closeAll;
          }).pipe(Effect.provide(makeDesktopLayers(baseDir, { supportedAlgorithms: ["p256"] })));

          // 4n. R9-B8 & R9-B9: lastRetainedEpoch permanently rejects stale claim A even after a
          // later claim C creates a new retainedEntryBaseline or lastRollbackEpoch, AND closes A's listener.
          const envStaleEpoch = EnvironmentId.make("env-stale-retained-epoch");
          const staleCodeA1 = "456789ABCDEFGHJKMNPQ";
          const staleCodeA2 = "56789ABCDEFGHJKMNPQR";
          const staleCodeB = "6789ABCDEFGHJKMNPQRS";
          const staleCodeC = "789ABCDEFGHJKMNPQRST";
          const boxStaleA1 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envStaleEpoch,
                identities: [p256_1],
                pairingCode: staleCodeA1,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxStaleA2 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envStaleEpoch,
                identities: [p256_1],
                pairingCode: staleCodeA2,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxStaleB = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envStaleEpoch,
                identities: [p256_2],
                pairingCode: staleCodeB,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxStaleC = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envStaleEpoch,
                identities: [p256_3],
                pairingCode: staleCodeC,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            const bootA1 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxStaleA1.origin,
              pairingCode: staleCodeA1,
              expectedEnvironmentId: envStaleEpoch,
              claimForward: true,
            });
            assert(bootA1.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootA1.forwardClaim,
              pairingCode: staleCodeA1,
            });

            const bootA2 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxStaleA2.origin,
              pairingCode: staleCodeA2,
              expectedEnvironmentId: envStaleEpoch,
              claimForward: true,
            });
            assert(bootA2.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootA2.forwardClaim,
              pairingCode: staleCodeA2,
            });

            const bootB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxStaleB.origin,
              pairingCode: staleCodeB,
              expectedEnvironmentId: envStaleEpoch,
              claimForward: true,
            });
            assert(bootB.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootB.forwardClaim,
              pairingCode: staleCodeB,
            });
            // B retains -> sets lastRetainedEpoch to B's epoch.
            expect(
              yield* forward.finalizeForwardClaim(bootB.forwardClaim, Effect.succeed(true)),
            ).toEqual({
              saved: true,
              retryable: false,
            });

            // C redeems on top (re-creating retainedEntryBaseline): stale A1 MUST still be rejected!
            const bootC = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxStaleC.origin,
              pairingCode: staleCodeC,
              expectedEnvironmentId: envStaleEpoch,
              claimForward: true,
            });
            assert(bootC.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootC.forwardClaim,
              pairingCode: staleCodeC,
            });

            let writesA1 = 0;
            expect(
              yield* forward.finalizeForwardClaim(
                bootA1.forwardClaim,
                Effect.sync(() => {
                  writesA1 += 1;
                  return true;
                }),
              ),
            ).toEqual({ saved: false, retryable: false });
            expect(writesA1).toBe(0);
            // R9-B9: A1's listener on origin 1 MUST be closed before closeAll runs.
            expect(
              yield* Effect.promise(() => probeTcpConnectErrorCode(bootA1.localHttpBaseUrl)),
            ).toBe("ECONNREFUSED");

            // Now C rolls back (setting lastRollbackEpoch): stale A2 MUST ALSO still be rejected!
            expect(yield* forward.finishForwardClaim(bootC.forwardClaim, false)).toBe(true);
            let writesA2 = 0;
            expect(
              yield* forward.finalizeForwardClaim(
                bootA2.forwardClaim,
                Effect.sync(() => {
                  writesA2 += 1;
                  return true;
                }),
              ),
            ).toEqual({ saved: false, retryable: false });
            expect(writesA2).toBe(0);
            // R9-B9: A2's listener on origin 2 MUST be closed before closeAll runs, and B remains intact.
            expect(
              yield* Effect.promise(() => probeTcpConnectErrorCode(bootA2.localHttpBaseUrl)),
            ).toBe("ECONNREFUSED");
            expect(Option.getOrThrow(yield* store.getPin(envStaleEpoch)).pin.pin).toBe(
              computeCertPin(p256_2.certDer),
            );
            expect((yield* forward.getPosture(envStaleEpoch))?.pin).toBe(
              computeCertPin(p256_2.certDer),
            );
          }).pipe(Effect.provide(makeDesktopLayers(baseDir, { supportedAlgorithms: ["p256"] })));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R10-B1: fails closed before /api/auth/key-pin when originless PQ pin exists and catalog is unreadable or corrupt",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r10-b1-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r10-b1" });
          const pin1Classical: StoredTlsPin = {
            certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
            alg: "p256",
            pin: computeCertPin(p256_1.certDer),
            pqKem: false,
          };

          // 1. R10-B1: Originless legacy PQ pin + failing/corrupt/partially-corrupt catalog fails closed
          // BEFORE sending /api/auth/key-pin when expectedEnvironmentId is omitted.
          const r10b1Dir = path.join(rootDir, "r10-b1");
          const envOriginless = EnvironmentId.make("env-r10-originless-pq");
          const codeB1 = "23456789ABCDEFGHJKMP";
          const boxB1 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envOriginless,
                identities: [p256_1],
                pairingCode: codeB1,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envOriginless,
              entry: { pin: { ...pin1Classical, pqKem: true } },
            });
          }).pipe(Effect.provide(makeDesktopLayers(r10b1Dir)));

          // (a) Failing catalogStore.get -> storage_unavailable, 0 key-pin requests.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const err = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxB1.origin,
                pairingCode: codeB1,
              })
              .pipe(Effect.flip);
            expect(err.reason).toBe("storage_unavailable");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(r10b1Dir, {
                supportedAlgorithms: ["p256"],
                catalogStore: {
                  get: Effect.fail(
                    new DesktopConnectionCatalogStore.DesktopConnectionCatalogStoreReadError({
                      catalogPath: "/tmp/fake-catalog.json",
                      cause: new Error("EACCES"),
                    }),
                  ),
                  readStatus: Effect.succeed({
                    _tag: "unreadable" as const,
                    reason: "storage_unavailable" as const,
                    cause: new Error("EACCES"),
                  }),
                  set: () => Effect.succeed(true),
                  compareAndSet: () => Effect.succeed("unavailable" as const),
                },
              }),
            ),
          );
          expect(boxB1.getReceivedKeyPinRequests()).toBe(0);

          // (b) Corrupt catalog JSON -> store_corrupt, 0 key-pin requests.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const err = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxB1.origin,
                pairingCode: codeB1,
              })
              .pipe(Effect.flip);
            expect(err.reason).toBe("store_corrupt");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(r10b1Dir, {
                supportedAlgorithms: ["p256"],
                catalogJson: "{not-valid-json",
              }),
            ),
          );
          expect(boxB1.getReceivedKeyPinRequests()).toBe(0);

          // (c) Catalog JSON with dropped unreadable profile entry (R11-NB2) -> store_corrupt, 0 key-pin requests.
          const partialCorruptCatalog = JSON.stringify({
            ...EMPTY_CONNECTION_CATALOG_DOCUMENT,
            profiles: [{ _tag: "FutureUnknownConnectionProfile", broken: true }],
          });
          const verifiedPartialDecode =
            yield* decodeConnectionCatalogDocumentRecoverable(partialCorruptCatalog);
          expect(verifiedPartialDecode.droppedUnknownEntries).toBe(true);
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const err = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxB1.origin,
                pairingCode: codeB1,
              })
              .pipe(Effect.flip);
            expect(err.reason).toBe("store_corrupt");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(r10b1Dir, {
                supportedAlgorithms: ["p256"],
                catalogJson: partialCorruptCatalog,
              }),
            ),
          );
          expect(boxB1.getReceivedKeyPinRequests()).toBe(0);
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R10-B2: upgrades live classical forward and disk pin on cancelled PQ bootstrap and preserves observedPq while sibling claims remain",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r10-b2-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r10-b2-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r10-b2-2" });
          const pin1Classical: StoredTlsPin = {
            certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
            alg: "p256",
            pin: computeCertPin(p256_1.certDer),
            pqKem: false,
          };

          // 2. R10-B2: Retained classical forward + cancelled hybrid PQ bootstrapPairing immediately
          // upgrades live forward to PQ-only AND durably persists pqKem: true on disk; also rollback
          // without baseline keeps observedPqEnvironments while another claim for envId is pending.
          const r10b2Dir = path.join(rootDir, "r10-b2");
          const envB2 = EnvironmentId.make("env-r10-b2-live-upgrade");
          const codeB2 = "3456789ABCDEFGHJKMPQ";
          const boxB2Live = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB2,
                identities: [p256_1],
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB2Pq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB2,
                identities: [p256_2],
                pairingCode: codeB2,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envB2,
              entry: { pin: pin1Classical, knownOrigins: [boxB2Live.origin] },
            });
          }).pipe(Effect.provide(makeDesktopLayers(r10b2Dir)));

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensured = yield* forward.ensureForward({
              environmentId: envB2,
              remoteHttpBaseUrl: boxB2Live.origin,
              bearerToken: makeSignedToken(AuthSessionId.make("sess-r10-b2")),
            });
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);

            // Hybrid PQ bootstrapPairing cancelled immediately after bootstrap.
            const pqBoot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB2Pq.origin,
              pairingCode: codeB2,
              expectedEnvironmentId: envB2,
              claimForward: true,
            });
            assert(pqBoot.forwardClaim !== undefined);
            expect(yield* forward.finishForwardClaim(pqBoot.forwardClaim, false)).toBe(true);

            // Retained disk entry MUST now have pqKem: true.
            expect(Option.getOrThrow(yield* store.getPin(envB2)).pin.pqKem).toBe(true);
            // Already-installed classical forward MUST reject classical-only TLS immediately.
            const classicalRejected = yield* Effect.promise(() =>
              rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment").then(
                () => false,
                () => true,
              ),
            );
            expect(classicalRejected).toBe(true);
            // And succeed once the server speaks hybrid PQ.
            boxB2Live.replaceIdentities([p256_1], OPENSSL_HYBRID_PQ_ECDH_CURVE);
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);
          }).pipe(Effect.provide(makeDesktopLayers(r10b2Dir, { supportedAlgorithms: ["p256"] })));

          // Also check rollbackClaimUnlocked with Option.none() baseline preserves observedPqEnvironments
          // while an earlier promoted claim A is still pending in pendingClaims.
          const envB2Rollback = EnvironmentId.make("env-r10-b2-keep-observed");
          const codeB2A = "456789ABCDEFGHJKMPQR";
          const codeB2B = "56789ABCDEFGHJKMPQRS";
          const codeB2C = "6789ABCDEFGHJKMPQRST";
          const boxB2A = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB2Rollback,
                identities: [p256_1],
                pairingCode: codeB2A,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB2B = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB2Rollback,
                identities: [p256_2],
                pairingCode: codeB2B,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB2C = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB2Rollback,
                identities: [p256_2],
                pairingCode: codeB2C,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const bootA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB2A.origin,
              pairingCode: codeB2A,
              expectedEnvironmentId: envB2Rollback,
              claimForward: true,
            });
            assert(bootA.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootA.forwardClaim,
              pairingCode: codeB2A,
            });
            const bootB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB2B.origin,
              pairingCode: codeB2B,
              expectedEnvironmentId: envB2Rollback,
              claimForward: true,
            });
            assert(bootB.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootB.forwardClaim,
              pairingCode: codeB2B,
            });
            // Roll back B (baseline is None); A is still in pendingClaims so observedPq must remain set.
            expect(yield* forward.finishForwardClaim(bootB.forwardClaim, false)).toBe(true);
            const classicalErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxB2C.origin,
                pairingCode: codeB2C,
                expectedEnvironmentId: envB2Rollback,
              })
              .pipe(Effect.flip);
            expect(classicalErr.reason).toBe("pq_kem_required");
            expect(yield* forward.finishForwardClaim(bootA.forwardClaim, false)).toBe(true);
          }).pipe(Effect.provide(makeDesktopLayers(r10b2Dir, { supportedAlgorithms: ["p256"] })));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R10-B3: surfaces and durably retries post-write markPqKemRatcheted failures in rollback and redeem",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r10-b3-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r10-b3-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r10-b3-2" });
          const pin1Classical: StoredTlsPin = {
            certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
            alg: "p256",
            pin: computeCertPin(p256_1.certDer),
            pqKem: false,
          };

          // 3. R10-B3: markPqKemRatcheted failing after concurrent PQ observation during BOTH
          // rollbackClaimUnlocked and redeemPairing keeps live context PQ-only, surfaces/retries
          // failure, and durably persists pqKem: true once storage recovers.
          const r10b3Dir = path.join(rootDir, "r10-b3");
          const envB3Rollback = EnvironmentId.make("env-r10-b3-rollback");
          const codeB3Claim = "789ABCDEFGHJKMPQRSTV";
          const codeB3Pq = "89ABCDEFGHJKMPQRSTVW";
          const boxB3Old = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3Rollback,
                identities: [p256_1],
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB3New = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3Rollback,
                identities: [p256_2],
                pairingCode: codeB3Claim,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const b3PqDescEntered = Promise.withResolvers<void>();
          const releaseB3PqDesc = Promise.withResolvers<void>();
          const boxB3Pq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3Rollback,
                identities: [p256_2],
                pairingCode: codeB3Pq,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onDescriptorRequest: async () => {
                  b3PqDescEntered.resolve();
                  await releaseB3PqDesc.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envB3Rollback,
              entry: { pin: pin1Classical, knownOrigins: [boxB3Old.origin] },
            });
          }).pipe(Effect.provide(makeDesktopLayers(r10b3Dir)));

          const rollbackSaveEntered = yield* Deferred.make<void>();
          const releaseRollbackSave = yield* Deferred.make<void>();
          let interceptRollbackSave = false;
          let failRollbackMarkPq = true;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensuredOld = yield* forward.ensureForward({
              environmentId: envB3Rollback,
              remoteHttpBaseUrl: boxB3Old.origin,
              bearerToken: makeSignedToken(AuthSessionId.make("sess-r10-b3-old")),
            });
            const bootNew = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB3New.origin,
              pairingCode: codeB3Claim,
              expectedEnvironmentId: envB3Rollback,
              claimForward: true,
            });
            assert(bootNew.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootNew.forwardClaim,
              pairingCode: codeB3Claim,
            });

            interceptRollbackSave = true;
            const rollbackFiber = yield* Effect.forkChild(
              forward.finishForwardClaim(bootNew.forwardClaim, false),
              { startImmediately: true },
            );
            yield* Deferred.await(rollbackSaveEntered);
            // Concurrent PQ bootstrap observes hybrid PQ while rollback savePin is paused.
            const pqBootFiber = yield* Effect.forkChild(
              forward.bootstrapPairing({
                remoteHttpBaseUrl: boxB3Pq.origin,
                pairingCode: codeB3Pq,
                expectedEnvironmentId: envB3Rollback,
                claimForward: true,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => b3PqDescEntered.promise);
            yield* Deferred.succeed(releaseRollbackSave, undefined);
            // markPqKemRatcheted fails -> rollback MUST return false (retryable), NOT true!
            expect(yield* Fiber.join(rollbackFiber)).toBe(false);
            releaseB3PqDesc.resolve();
            const pqBoot = yield* Fiber.join(pqBootFiber);
            assert(pqBoot.forwardClaim !== undefined);
            expect(yield* forward.finishForwardClaim(pqBoot.forwardClaim, false)).toBe(true);

            // Live context MUST already be PQ-only while disk still waits on retry.
            expect(Option.getOrThrow(yield* store.getPin(envB3Rollback)).pin.pqKem).toBe(false);
            const classicalBlocked = yield* Effect.promise(() =>
              rawHttpGet(ensuredOld.localHttpBaseUrl, "/.well-known/t3/environment").then(
                () => false,
                () => true,
              ),
            );
            expect(classicalBlocked).toBe(true);
            boxB3Old.replaceIdentities([p256_1], OPENSSL_HYBRID_PQ_ECDH_CURVE);
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(ensuredOld.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);

            // Once storage recovers, retrying finishForwardClaim succeeds and persists pqKem: true.
            failRollbackMarkPq = false;
            expect(yield* forward.finishForwardClaim(bootNew.forwardClaim, false)).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envB3Rollback)).pin.pqKem).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(r10b3Dir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  savePin: (arg) => {
                    if (
                      arg.environmentId === envB3Rollback &&
                      interceptRollbackSave &&
                      arg.entry.pin.pin === pin1Classical.pin
                    ) {
                      interceptRollbackSave = false;
                      return Deferred.succeed(rollbackSaveEntered, undefined).pipe(
                        Effect.andThen(Deferred.await(releaseRollbackSave)),
                        Effect.andThen(real.savePin(arg)),
                      );
                    }
                    return real.savePin(arg);
                  },
                  markPqKemRatcheted: (arg) =>
                    arg.environmentId === envB3Rollback && failRollbackMarkPq
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated markPqKemRatcheted failure during rollback",
                          }),
                        )
                      : real.markPqKemRatcheted(arg),
                }),
              }),
            ),
          );

          // Part 2 of R10-B3: redeemPairing fails when post-write markPqKemRatcheted fails, keeps
          // live context PQ-only, and durable retry loop persists pqKem: true once storage recovers.
          const envB3Redeem = EnvironmentId.make("env-r10-b3-redeem");
          const codeB3Redeem = "9ABCDEFGHJKMPQRSTVW2";
          const codeB3RedeemPq = "ABCDEFGHJKMPQRSTVW23";
          const boxB3RedeemClassical = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3Redeem,
                identities: [p256_1],
                pairingCode: codeB3Redeem,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const redeemPqDescEntered = Promise.withResolvers<void>();
          const releaseRedeemPqDesc = Promise.withResolvers<void>();
          const boxB3RedeemPq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3Redeem,
                identities: [p256_2],
                pairingCode: codeB3RedeemPq,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onDescriptorRequest: async () => {
                  redeemPqDescEntered.resolve();
                  await releaseRedeemPqDesc.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const redeemSaveEntered = yield* Deferred.make<void>();
          const releaseRedeemSave = yield* Deferred.make<void>();
          const durablePqPersisted = yield* Deferred.make<void>();
          let failRedeemMarkPq = true;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB3RedeemClassical.origin,
              pairingCode: codeB3Redeem,
              expectedEnvironmentId: envB3Redeem,
              claimForward: false,
            });
            assert(boot.forwardClaim !== undefined);
            const redeemFiber = yield* Effect.forkChild(
              forward.redeemPairing({
                forwardClaim: boot.forwardClaim,
                pairingCode: codeB3Redeem,
              }),
              { startImmediately: true },
            );
            yield* Deferred.await(redeemSaveEntered);
            const pqBootFiber = yield* Effect.forkChild(
              forward.bootstrapPairing({
                remoteHttpBaseUrl: boxB3RedeemPq.origin,
                pairingCode: codeB3RedeemPq,
                expectedEnvironmentId: envB3Redeem,
                claimForward: true,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => redeemPqDescEntered.promise);
            yield* Deferred.succeed(releaseRedeemSave, undefined);
            const redeemErr = yield* Fiber.join(redeemFiber).pipe(Effect.flip);
            expect(redeemErr.reason).toBe("storage_unavailable");
            releaseRedeemPqDesc.resolve();
            const pqBoot = yield* Fiber.join(pqBootFiber);
            assert(pqBoot.forwardClaim !== undefined);
            expect(yield* forward.finishForwardClaim(pqBoot.forwardClaim, false)).toBe(true);

            // Live forward MUST already reject classical-only TLS while disk waits on durable retry.
            expect(Option.getOrThrow(yield* store.getPin(envB3Redeem)).pin.pqKem).toBe(false);
            const classicalBlocked = yield* Effect.promise(() =>
              rawHttpGet(boot.localHttpBaseUrl, "/.well-known/t3/environment").then(
                () => false,
                () => true,
              ),
            );
            expect(classicalBlocked).toBe(true);
            boxB3RedeemClassical.replaceIdentities([p256_1], OPENSSL_HYBRID_PQ_ECDH_CURVE);
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(boot.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);

            // Once storage recovers, background durable retry persists pqKem: true without manual retry.
            failRedeemMarkPq = false;
            yield* Deferred.await(durablePqPersisted);
            expect(Option.getOrThrow(yield* store.getPin(envB3Redeem)).pin.pqKem).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(r10b3Dir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  savePin: (arg) =>
                    arg.environmentId === envB3Redeem
                      ? Deferred.succeed(redeemSaveEntered, undefined).pipe(
                          Effect.andThen(Deferred.await(releaseRedeemSave)),
                          Effect.andThen(real.savePin(arg)),
                        )
                      : real.savePin(arg),
                  markPqKemRatcheted: (arg) => {
                    if (arg.environmentId !== envB3Redeem) return real.markPqKemRatcheted(arg);
                    if (failRedeemMarkPq) {
                      return Effect.fail(
                        new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                          reason: "storage_unavailable",
                          message: "Simulated markPqKemRatcheted failure during redeem",
                        }),
                      );
                    }
                    return real
                      .markPqKemRatcheted(arg)
                      .pipe(Effect.tap(() => Deferred.succeed(durablePqPersisted, undefined)));
                  },
                }),
              }),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R10-B4 and R10-B5: cleans up bootstrapPairing on registration-lock interrupt and concurrent forgetEnvironment",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r10-b45-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r10-b45" });

          // 4. R10-B4: Interrupting bootstrapPairing inside the uninterruptible registration opLock
          // still rolls back the newly registered claim and closes its loopback listener.
          const r10b4Dir = path.join(rootDir, "r10-b4");
          const envB4 = EnvironmentId.make("env-r10-b4-interrupt-reg");
          const codeB4 = "BCDEFGHJKMPQRSTVW234";
          let capturedRegHost: string | undefined;
          const boxB4 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB4,
                identities: [p256_1],
                pairingCode: codeB4,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
                onDescriptorRequest: async (hostHeader) => {
                  capturedRegHost = hostHeader;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const regEntered = yield* Deferred.make<void>();
          const releaseReg = yield* Deferred.make<void>();
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const bootFiber = yield* Effect.forkChild(
              forward.bootstrapPairing({
                remoteHttpBaseUrl: boxB4.origin,
                pairingCode: codeB4,
                expectedEnvironmentId: envB4,
              }),
              { startImmediately: true },
            );
            yield* Deferred.await(regEntered);
            assert(capturedRegHost !== undefined);
            const interruptFiber = yield* Effect.forkChild(Fiber.interrupt(bootFiber), {
              startImmediately: true,
            });
            yield* Deferred.succeed(releaseReg, undefined);
            yield* Fiber.join(interruptFiber);
            // Loopback listener MUST be closed (ECONNREFUSED) BEFORE closeAll runs.
            expect(
              yield* Effect.promise(() => probeTcpConnectErrorCode(`http://${capturedRegHost}/`)),
            ).toBe("ECONNREFUSED");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(r10b4Dir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  getPin: (envId) =>
                    envId === envB4 && capturedRegHost !== undefined
                      ? Deferred.succeed(regEntered, undefined).pipe(
                          Effect.andThen(Deferred.await(releaseReg)),
                          Effect.andThen(real.getPin(envId)),
                        )
                      : real.getPin(envId),
                }),
              }),
            ),
          );

          // 5. R10-B5: Calling forgetEnvironment while bootstrapPairing's descriptor fetch is in
          // flight rejects registration with claim_invalid and closes the loopback listener.
          const r10b5Dir = path.join(rootDir, "r10-b5");
          const envB5 = EnvironmentId.make("env-r10-b5-forget-race");
          const codeB5 = "CDEFGHJKMPQRSTVW2345";
          let capturedForgetHost: string | undefined;
          const forgetDescEntered = Promise.withResolvers<void>();
          const releaseForgetDesc = Promise.withResolvers<void>();
          const boxB5 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB5,
                identities: [p256_1],
                pairingCode: codeB5,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
                onDescriptorRequest: async (hostHeader) => {
                  capturedForgetHost = hostHeader;
                  forgetDescEntered.resolve();
                  await releaseForgetDesc.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const bootFiber = yield* Effect.forkChild(
              forward.bootstrapPairing({
                remoteHttpBaseUrl: boxB5.origin,
                pairingCode: codeB5,
                expectedEnvironmentId: envB5,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => forgetDescEntered.promise);
            assert(capturedForgetHost !== undefined);
            yield* forward.forgetEnvironment(envB5);
            releaseForgetDesc.resolve();
            const bootErr = yield* Fiber.join(bootFiber).pipe(Effect.flip);
            expect(bootErr.reason).toBe("claim_invalid");
            expect(
              yield* Effect.promise(() =>
                probeTcpConnectErrorCode(`http://${capturedForgetHost}/`),
              ),
            ).toBe("ECONNREFUSED");
          }).pipe(Effect.provide(makeDesktopLayers(r10b5Dir, { supportedAlgorithms: ["p256"] })));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R10-B7: recovers persisted pendingRollback markers on startup after storage-unavailable shutdown",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r10-b7-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r10-b7-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r10-b7-2" });
          const pin1Classical: StoredTlsPin = {
            certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
            alg: "p256",
            pin: computeCertPin(p256_1.certDer),
            pqKem: false,
          };

          // 6. R10-B7: Startup recoverPendingRollbacks rolls back unretained redeemed claims left on
          // disk if desktop quits/crashes while storage is unavailable, preserving PQ ratchets,
          // dropping cancelled claim origins, deleting pins with no baseline, and honoring baselines
          // advanced by an earlier retained claim beneath an unretained claim.
          const r10b7Dir = path.join(rootDir, "r10-b7");
          const envRecBaseline = EnvironmentId.make("env-r10-b7-baseline");
          const envRecNone = EnvironmentId.make("env-r10-b7-none");
          const envRecAdvance = EnvironmentId.make("env-r10-b7-advance");
          const oldRecSession = AuthSessionId.make("sess-r10-b7-old");
          const oldRecPinKey = "r10-b7-old-pin-key";
          const codeB7Base = "DEFGHJKMPQRSTVW23456";
          const codeB7None = "EFGHJKMPQRSTVW234567";
          const codeB7AdvA = "FGHJKMPQRSTVW2345678";
          const codeB7AdvB = "GHJKMPQRSTVW23456789";
          const boxB7Base = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRecBaseline,
                identities: [p256_2],
                pairingCode: codeB7Base,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB7None = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRecNone,
                identities: [p256_2],
                pairingCode: codeB7None,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB7AdvA = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRecAdvance,
                identities: [p256_1],
                pairingCode: codeB7AdvA,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB7AdvB = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRecAdvance,
                identities: [p256_2],
                pairingCode: codeB7AdvB,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );

          const priorOrigin = "http://127.0.0.1:49991";
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envRecBaseline,
              entry: {
                pin: pin1Classical,
                sessionId: oldRecSession,
                pinKey: oldRecPinKey,
                knownOrigins: [priorOrigin],
              },
            });
          }).pipe(Effect.provide(makeDesktopLayers(r10b7Dir)));

          // Redeem unretained claims, then simulate storage outage during shutdown (closeAll).
          let failStorageAtShutdown = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const boot1 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB7Base.origin,
              pairingCode: codeB7Base,
              expectedEnvironmentId: envRecBaseline,
              claimForward: true,
            });
            assert(boot1.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: boot1.forwardClaim,
              pairingCode: codeB7Base,
            });

            const boot2 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB7None.origin,
              pairingCode: codeB7None,
              expectedEnvironmentId: envRecNone,
              claimForward: true,
            });
            assert(boot2.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: boot2.forwardClaim,
              pairingCode: codeB7None,
            });

            const bootAdvA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB7AdvA.origin,
              pairingCode: codeB7AdvA,
              expectedEnvironmentId: envRecAdvance,
              claimForward: true,
            });
            assert(bootAdvA.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootAdvA.forwardClaim,
              pairingCode: codeB7AdvA,
            });
            const bootAdvB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB7AdvB.origin,
              pairingCode: codeB7AdvB,
              expectedEnvironmentId: envRecAdvance,
              claimForward: true,
            });
            assert(bootAdvB.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootAdvB.forwardClaim,
              pairingCode: codeB7AdvB,
            });
            // Retain A while unretained B sits on top -> disk pendingRollback.baseline advances to A.
            expect(
              yield* forward.finalizeForwardClaim(bootAdvA.forwardClaim, Effect.succeed(true)),
            ).toEqual({ saved: true, retryable: false });

            failStorageAtShutdown = true;
          }).pipe(
            Effect.provide(
              makeDesktopLayers(r10b7Dir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  savePin: (arg) =>
                    failStorageAtShutdown
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Storage locked during shutdown",
                          }),
                        )
                      : real.savePin(arg),
                  deletePin: (envId) =>
                    failStorageAtShutdown
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Storage locked during shutdown",
                          }),
                        )
                      : real.deletePin(envId),
                }),
              }),
            ),
          );

          // Fresh desktop startup recovers all pendingRollbacks automatically.
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const recoveredBaseline = Option.getOrThrow(yield* store.getPin(envRecBaseline));
            expect(recoveredBaseline.pin.pin).toBe(computeCertPin(p256_1.certDer));
            expect(recoveredBaseline.pin.pqKem).toBe(true);
            expect(recoveredBaseline.sessionId).toBe(oldRecSession);
            expect(recoveredBaseline.pinKey).toBe(oldRecPinKey);
            expect(recoveredBaseline.knownOrigins).toEqual([priorOrigin, boxB7Base.origin]);
            expect(recoveredBaseline.pendingRollback).toBeUndefined();

            expect(Option.isNone(yield* store.getPin(envRecNone))).toBe(true);

            const recoveredAdvanced = Option.getOrThrow(yield* store.getPin(envRecAdvance));
            expect(recoveredAdvanced.pin.pin).toBe(computeCertPin(p256_1.certDer));
            expect(recoveredAdvanced.knownOrigins).toEqual([boxB7AdvA.origin]);
            expect(recoveredAdvanced.pendingRollback).toBeUndefined();
          }).pipe(Effect.provide(makeDesktopLayers(r10b7Dir, { supportedAlgorithms: ["p256"] })));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R11-B1: real DesktopConnectionCatalogStore fails closed on undecryptable or unavailable catalog when originless PQ pin exists",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r11-b1-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b1" });
          const envOriginless = EnvironmentId.make("env-r11-b1-originless");
          const code = "23456789ABCDEFGHJKMR";
          const box = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envOriginless,
                identities: [p256_1],
                pairingCode: code,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );

          // Persist an originless legacy PQ pin AND a real encrypted connection catalog.
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const catalogStore = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
            yield* store.savePin({
              environmentId: envOriginless,
              entry: {
                pin: {
                  certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
                  alg: "p256",
                  pin: computeCertPin(p256_1.certDer),
                  pqKem: true,
                },
              },
            });
            expect(yield* catalogStore.set(JSON.stringify(EMPTY_CONNECTION_CATALOG_DOCUMENT))).toBe(
              true,
            );
          }).pipe(
            Effect.provide(
              makeDesktopLayers(rootDir, {
                supportedAlgorithms: ["p256"],
                realCatalogSafeStorage: { encryptionAvailable: true, decryptFails: false },
              }),
            ),
          );

          // (a) Real DesktopConnectionCatalogStore with decryptFails: true -> store_corrupt, 0 key-pin requests.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const err = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: box.origin,
                pairingCode: code,
              })
              .pipe(Effect.flip);
            expect(err.reason).toBe("store_corrupt");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(rootDir, {
                supportedAlgorithms: ["p256"],
                realCatalogSafeStorage: { encryptionAvailable: true, decryptFails: true },
              }),
            ),
          );
          expect(box.getReceivedKeyPinRequests()).toBe(0);

          // (b) Real DesktopConnectionCatalogStore with encryptionAvailable: false -> storage_unavailable, 0 key-pin requests.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const err = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: box.origin,
                pairingCode: code,
              })
              .pipe(Effect.flip);
            expect(err.reason).toBe("storage_unavailable");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(rootDir, {
                supportedAlgorithms: ["p256"],
                realCatalogSafeStorage: { encryptionAvailable: false, decryptFails: false },
              }),
            ),
          );
          expect(box.getReceivedKeyPinRequests()).toBe(0);
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R11-B2: ensureForward and repinWithPinKey enforce in-memory observedPqEnvironments before disk PQ retry completes",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r11-b2-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b2-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b2-2" });
          const envId = EnvironmentId.make("env-r11-b2-observed-pq");
          const codePq = "3456789ABCDEFGHJKMRS";
          const sessionId = AuthSessionId.make("sess-r11-b2");
          const boxLive = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [p256_1],
                sessionId,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxPq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [p256_2],
                pairingCode: codePq,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );

          // Seed classical retained pin with pinKey + sessionId on disk (no live context yet).
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envId,
              entry: {
                pin: {
                  certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
                  alg: "p256",
                  pin: computeCertPin(p256_1.certDer),
                  pqKem: false,
                },
                sessionId,
                pinKey: boxLive.expectedPinKey,
                knownOrigins: [boxLive.origin],
              },
            });
          }).pipe(Effect.provide(makeDesktopLayers(rootDir)));

          // Fail markPqKemRatcheted so disk keeps pqKem: false while observedPqEnvironments has envId.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const pqBoot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxPq.origin,
              pairingCode: codePq,
              expectedEnvironmentId: envId,
              claimForward: true,
            });
            assert(pqBoot.forwardClaim !== undefined);
            expect(yield* forward.finishForwardClaim(pqBoot.forwardClaim, false)).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envId)).pin.pqKem).toBe(false);

            // 1. Newly opened forward via ensureForward MUST enforce PQ immediately.
            const ensured = yield* forward.ensureForward({
              environmentId: envId,
              remoteHttpBaseUrl: boxLive.origin,
            });
            expect(ensured.posture.pqKem).toBe(true);
            const classicalBlocked = yield* Effect.promise(() =>
              rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment").then(
                () => false,
                () => true,
              ),
            );
            expect(classicalBlocked).toBe(true);

            // 2. Planned rotation on classical-only TLS: repinWithPinKey MUST refuse classical downgrade.
            boxLive.replaceIdentities([p256_2], CLASSICAL_ECDH_CURVE);
            const classicalRepinRejected = yield* Effect.promise(() =>
              rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment").then(
                () => false,
                () => true,
              ),
            );
            expect(classicalRepinRejected).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envId)).pin.pin).toBe(
              computeCertPin(p256_1.certDer),
            );

            // Once server speaks hybrid PQ, repinWithPinKey succeeds and upgrades disk pin with pqKem: true.
            boxLive.replaceIdentities([p256_2], OPENSSL_HYBRID_PQ_ECDH_CURVE);
            expect(
              (yield* Effect.promise(() =>
                rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment"),
              )).status,
            ).toBe(200);
            const rotated = Option.getOrThrow(yield* store.getPin(envId));
            expect(rotated.pin.pin).toBe(computeCertPin(p256_2.certDer));
            expect(rotated.pin.pqKem).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(rootDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  markPqKemRatcheted: () =>
                    Effect.fail(
                      new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                        reason: "storage_unavailable",
                        message: "Simulated PQ ratchet write failure",
                      }),
                    ),
                }),
              }),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R11-B3: markPqKemRatcheted returns false on pin mismatch without cancelling stored pin retry and closeAll flushes ready durable tasks",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r11-b3-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b3-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b3-2" });
          const envId = EnvironmentId.make("env-r11-b3-flush");
          const codePq = "456789ABCDEFGHJKMRST";
          const pin1Classical: StoredTlsPin = {
            certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
            alg: "p256",
            pin: computeCertPin(p256_1.certDer),
            pqKem: false,
          };
          const boxPq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [p256_2],
                pairingCode: codePq,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );

          // 1. Unit check: markPqKemRatcheted returns false for missing env or mismatched expectedPin, true when persisted.
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            expect(
              yield* store.markPqKemRatcheted({
                environmentId: envId,
                expectedPin: pin1Classical.pin,
              }),
            ).toBe(false);
            yield* store.savePin({
              environmentId: envId,
              entry: { pin: pin1Classical },
            });
            expect(
              yield* store.markPqKemRatcheted({
                environmentId: envId,
                expectedPin: computeCertPin(p256_2.certDer),
              }),
            ).toBe(false);
            expect(Option.getOrThrow(yield* store.getPin(envId)).pin.pqKem).toBe(false);
          }).pipe(Effect.provide(makeDesktopLayers(rootDir)));

          // 2. Queue a PQ persistence task while storage fails, restore storage, and immediately
          // call closeAll (before the 25ms retry timer fires) -> closeAll flushes pqKem: true to disk.
          let failMarkPq = true;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const pqBoot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxPq.origin,
              pairingCode: codePq,
              expectedEnvironmentId: envId,
              claimForward: true,
            });
            assert(pqBoot.forwardClaim !== undefined);
            expect(yield* forward.finishForwardClaim(pqBoot.forwardClaim, false)).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envId)).pin.pqKem).toBe(false);
            // Restore storage and call closeAll immediately (0ms, before 25ms backoff timer).
            failMarkPq = false;
            yield* forward.closeAll;
            expect(Option.getOrThrow(yield* store.getPin(envId)).pin.pqKem).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(rootDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  markPqKemRatcheted: (arg) =>
                    failMarkPq
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated transient markPqKemRatcheted failure",
                          }),
                        )
                      : real.markPqKemRatcheted(arg),
                }),
              }),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R11-B4: partial rollback advances epoch to lastRollbackEpoch so finalizeForwardClaim re-writes pin before writeCatalog",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r11-b4-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b4-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b4-2" });
          const pin1Classical: StoredTlsPin = {
            certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
            alg: "p256",
            pin: computeCertPin(p256_1.certDer),
            pqKem: false,
          };
          const envId = EnvironmentId.make("env-r11-b4-partial-rollback");
          const codeClaim = "56789ABCDEFGHJKMRSTV";
          const codePq = "6789ABCDEFGHJKMRSTVW";
          const boxNew = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [p256_2],
                pairingCode: codeClaim,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const pqDescEntered = Promise.withResolvers<void>();
          const releasePqDesc = Promise.withResolvers<void>();
          const boxPq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [p256_2],
                pairingCode: codePq,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onDescriptorRequest: async () => {
                  pqDescEntered.resolve();
                  await releasePqDesc.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envId,
              entry: { pin: pin1Classical },
            });
          }).pipe(Effect.provide(makeDesktopLayers(rootDir)));

          const rollbackSaveEntered = yield* Deferred.make<void>();
          const releaseRollbackSave = yield* Deferred.make<void>();
          let interceptBaselineSave = false;
          let failMarkPq = true;
          let pinOnDiskDuringWriteCatalog: string | undefined;
          let pqOnDiskDuringWriteCatalog: boolean | undefined;

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxNew.origin,
              pairingCode: codeClaim,
              expectedEnvironmentId: envId,
              claimForward: true,
            });
            assert(boot.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: boot.forwardClaim,
              pairingCode: codeClaim,
            });

            // Trigger partial rollback: savePin(baseline) succeeds, follow-up markPqKemRatcheted fails.
            interceptBaselineSave = true;
            const rollbackFiber = yield* Effect.forkChild(
              forward.finishForwardClaim(boot.forwardClaim, false),
              { startImmediately: true },
            );
            yield* Deferred.await(rollbackSaveEntered);
            const pqBootFiber = yield* Effect.forkChild(
              forward.bootstrapPairing({
                remoteHttpBaseUrl: boxPq.origin,
                pairingCode: codePq,
                expectedEnvironmentId: envId,
                claimForward: true,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => pqDescEntered.promise);
            yield* Deferred.succeed(releaseRollbackSave, undefined);
            expect(yield* Fiber.join(rollbackFiber)).toBe(false);
            releasePqDesc.resolve();
            const pqBoot = yield* Fiber.join(pqBootFiber);
            assert(pqBoot.forwardClaim !== undefined);
            expect(yield* forward.finishForwardClaim(pqBoot.forwardClaim, false)).toBe(true);

            // Disk now holds baseline p256_1. Calling finalizeForwardClaim MUST NOT take the
            // committedEpoch === epoch shortcut: it MUST restore p256_2 with pqKem: true BEFORE writeCatalog.
            failMarkPq = false;
            const finalized = yield* forward.finalizeForwardClaim(
              boot.forwardClaim,
              Effect.gen(function* () {
                const stored = Option.getOrThrow(yield* store.getPin(envId));
                pinOnDiskDuringWriteCatalog = stored.pin.pin;
                pqOnDiskDuringWriteCatalog = stored.pin.pqKem;
                return true;
              }),
            );
            expect(finalized).toEqual({ saved: true, retryable: false });
            expect(pinOnDiskDuringWriteCatalog).toBe(computeCertPin(p256_2.certDer));
            expect(pqOnDiskDuringWriteCatalog).toBe(true);
            const finalStored = Option.getOrThrow(yield* store.getPin(envId));
            expect(finalStored.pin.pin).toBe(computeCertPin(p256_2.certDer));
            expect(finalStored.pin.pqKem).toBe(true);
            expect(finalStored.pendingRollback).toBeUndefined();
          }).pipe(
            Effect.provide(
              makeDesktopLayers(rootDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  savePin: (arg) => {
                    if (
                      arg.environmentId === envId &&
                      interceptBaselineSave &&
                      arg.entry.pin.pin === pin1Classical.pin
                    ) {
                      interceptBaselineSave = false;
                      return Deferred.succeed(rollbackSaveEntered, undefined).pipe(
                        Effect.andThen(Deferred.await(releaseRollbackSave)),
                        Effect.andThen(real.savePin(arg)),
                      );
                    }
                    return real.savePin(arg);
                  },
                  markPqKemRatcheted: (arg) =>
                    arg.environmentId === envId && failMarkPq
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated markPqKemRatcheted failure",
                          }),
                        )
                      : real.markPqKemRatcheted(arg),
                }),
              }),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R11-B5: forgetEnvironment (without expectedEnvironmentId) and closeAll abort and close in-flight bootstrapPairing listeners",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r11-b5-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b5" });

          // 1. forgetEnvironment while bootstrapPairing WITHOUT expectedEnvironmentId is paused at /descriptor.
          const envForget = EnvironmentId.make("env-r11-b5-forget");
          const codeForget = "789ABCDEFGHJKMRSTVW2";
          let capturedForgetHost: string | undefined;
          const forgetDescEntered = Promise.withResolvers<void>();
          const releaseForgetDesc = Promise.withResolvers<void>();
          const boxForget = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envForget,
                identities: [p256_1],
                pairingCode: codeForget,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
                onDescriptorRequest: async (hostHeader) => {
                  capturedForgetHost = hostHeader;
                  forgetDescEntered.resolve();
                  await releaseForgetDesc.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const bootFiber = yield* Effect.forkChild(
              forward.bootstrapPairing({
                remoteHttpBaseUrl: boxForget.origin,
                pairingCode: codeForget,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => forgetDescEntered.promise);
            assert(capturedForgetHost !== undefined);
            yield* forward.forgetEnvironment(envForget);
            // R12-B6: Provisional listener MUST already be closed (ECONNREFUSED) before releaseForgetDesc.
            expect(
              yield* Effect.promise(() =>
                probeTcpConnectErrorCode(`http://${capturedForgetHost}/`),
              ),
            ).toBe("ECONNREFUSED");
            releaseForgetDesc.resolve();
            const bootErr = yield* Fiber.join(bootFiber).pipe(Effect.flip);
            expect(bootErr.reason).toBe("claim_invalid");
          }).pipe(Effect.provide(makeDesktopLayers(rootDir, { supportedAlgorithms: ["p256"] })));

          // 2. closeAll while bootstrapPairing is paused at /descriptor immediately closes its provisional listener.
          const envClose = EnvironmentId.make("env-r11-b5-close");
          const codeClose = "89ABCDEFGHJKMRSTVW23";
          let capturedCloseHost: string | undefined;
          const closeDescEntered = Promise.withResolvers<void>();
          const releaseCloseDesc = Promise.withResolvers<void>();
          const boxClose = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envClose,
                identities: [p256_1],
                pairingCode: codeClose,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
                onDescriptorRequest: async (hostHeader) => {
                  capturedCloseHost = hostHeader;
                  closeDescEntered.resolve();
                  await releaseCloseDesc.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const bootFiber = yield* Effect.forkChild(
              forward.bootstrapPairing({
                remoteHttpBaseUrl: boxClose.origin,
                pairingCode: codeClose,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => closeDescEntered.promise);
            assert(capturedCloseHost !== undefined);
            yield* forward.closeAll;
            // Provisional listener MUST already be closed (ECONNREFUSED) before releaseCloseDesc.
            expect(
              yield* Effect.promise(() => probeTcpConnectErrorCode(`http://${capturedCloseHost}/`)),
            ).toBe("ECONNREFUSED");
            releaseCloseDesc.resolve();
            const bootErr = yield* Fiber.join(bootFiber).pipe(Effect.flip);
            expect(["connect_failed", "claim_invalid"]).toContain(bootErr.reason);
          }).pipe(Effect.provide(makeDesktopLayers(rootDir, { supportedAlgorithms: ["p256"] })));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R11-B7: failed startup recovery fails closed on getPosture and ensureForward and retries automatically once storage unlocks",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r11-b7-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b7-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b7-2" });
          const envId = EnvironmentId.make("env-r11-b7-lazy-recovery");
          const baselinePin: StoredTlsPin = {
            certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
            alg: "p256",
            pin: computeCertPin(p256_1.certDer),
            pqKem: false,
          };
          const uncommittedPin: StoredTlsPin = {
            certDerBase64: Buffer.from(p256_2.certDer).toString("base64"),
            alg: "p256",
            pin: computeCertPin(p256_2.certDer),
            pqKem: true,
          };
          const box = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envId,
                identities: [p256_1],
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );

          // Persist an entry with an unresolved pendingRollback marker directly to disk.
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envId,
              entry: {
                pin: uncommittedPin,
                sessionId: AuthSessionId.make("sess-uncommitted-b7"),
                knownOrigins: [box.origin],
                pendingRollback: {
                  claimId: "claim-uncommitted-b7",
                  baseline: {
                    pin: baselinePin,
                    sessionId: AuthSessionId.make("sess-baseline-b7"),
                    knownOrigins: [box.origin],
                  },
                },
              },
            });
          }).pipe(Effect.provide(makeDesktopLayers(rootDir)));

          // Start service while storage is initially unavailable: construction succeeds softly,
          // but getPosture & ensureForward fail closed until storage becomes readable, then recover.
          let storageLocked = true;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            const postureErr = yield* forward.getPosture(envId).pipe(Effect.flip);
            expect(postureErr.reason).toBe("storage_unavailable");

            const forwardErr = yield* forward
              .ensureForward({
                environmentId: envId,
                remoteHttpBaseUrl: box.origin,
              })
              .pipe(Effect.flip);
            expect(forwardErr.reason).toBe("storage_unavailable");

            // Unlock storage -> next operation automatically runs recovery and serves recovered baseline (with pqKem: true!).
            storageLocked = false;
            const posture = yield* forward.getPosture(envId);
            expect(posture).toEqual({
              mode: "pinned",
              alg: "p256",
              pqKem: true,
              pin: baselinePin.pin,
            });
            const stored = Option.getOrThrow(yield* store.getPin(envId));
            expect(stored.pin.pin).toBe(baselinePin.pin);
            expect(stored.pin.pqKem).toBe(true);
            expect(stored.pendingRollback).toBeUndefined();
          }).pipe(
            Effect.provide(
              makeDesktopLayers(rootDir, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  hasPendingRollbacks: Effect.suspend(() =>
                    storageLocked
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Keychain locked before app ready",
                          }),
                        )
                      : real.hasPendingRollbacks,
                  ),
                }),
              }),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R11-B8 and R11-B9: reconciles pendingRollback against committed catalog sessions and guards markers by claimId",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r11-b89-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b89-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b89-2" });
          const p256_3 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r11-b89-3" });

          const makeCatalogJsonForSessions = (
            entries: ReadonlyArray<{
              readonly environmentId: EnvironmentId;
              readonly connectionId: string;
              readonly origin: string;
              readonly sessionId: AuthSessionId;
            }>,
          ) =>
            JSON.stringify({
              ...EMPTY_CONNECTION_CATALOG_DOCUMENT,
              targets: entries.map((item) => ({
                _tag: "PinnedTlsConnectionTarget",
                environmentId: item.environmentId,
                label: "Box",
                connectionId: item.connectionId,
              })),
              profiles: entries.map((item) => ({
                _tag: "PinnedTlsConnectionProfile",
                connectionId: item.connectionId,
                environmentId: item.environmentId,
                label: "Box",
                httpBaseUrl: `${item.origin}/`,
                wsBaseUrl: `${item.origin.replace(/^http:/, "ws:")}/`,
              })),
              credentials: entries.map((item) => ({
                connectionId: item.connectionId,
                credential: {
                  _tag: "BearerConnectionCredential",
                  token: makeSignedToken(item.sessionId),
                },
              })),
            });

          // (a) Top entry committed in catalog (crash between writeCatalog and clearPendingRollback) -> commits/retains.
          const dirTopCommit = path.join(rootDir, "top-commit");
          const envTop = EnvironmentId.make("env-r11-b8-top-commit");
          const sessTop = AuthSessionId.make("sess-r11-b8-top");
          const codeTop = "9ABCDEFGHJKMRSTVW234";
          const boxTop = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envTop,
                identities: [p256_2],
                pairingCode: codeTop,
                sessionId: sessTop,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let committedCatalogTop = JSON.stringify(EMPTY_CONNECTION_CATALOG_DOCUMENT);
          let failClearTop = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxTop.origin,
              pairingCode: codeTop,
              expectedEnvironmentId: envTop,
              claimForward: true,
            });
            assert(boot.forwardClaim !== undefined);
            yield* forward.redeemPairing({ forwardClaim: boot.forwardClaim, pairingCode: codeTop });
            failClearTop = true;
            // Catalog save commits sessTop, while clearPendingRollback fails transiently before crash.
            expect(
              yield* forward.finalizeForwardClaim(
                boot.forwardClaim,
                Effect.sync(() => {
                  committedCatalogTop = makeCatalogJsonForSessions([
                    {
                      environmentId: envTop,
                      connectionId: "conn-top",
                      origin: boxTop.origin,
                      sessionId: sessTop,
                    },
                  ]);
                  return true;
                }),
              ),
            ).toEqual({ saved: true, retryable: false });
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirTopCommit, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  clearPendingRollback: (arg) =>
                    failClearTop
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated crash before clearPendingRollback",
                          }),
                        )
                      : real.clearPendingRollback(arg),
                }),
              }),
            ),
          );
          // Restart with committed catalog -> recovery retains p256_2 and drops pendingRollback!
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const stored = Option.getOrThrow(yield* store.getPin(envTop));
            expect(stored.pin.pin).toBe(computeCertPin(p256_2.certDer));
            expect(stored.sessionId).toBe(sessTop);
            expect(stored.pendingRollback).toBeUndefined();
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirTopCommit, {
                supportedAlgorithms: ["p256"],
                catalogJson: committedCatalogTop,
              }),
            ),
          );

          // (b) Staged sibling baseline committed in catalog (crash between sibling A's writeCatalog
          // and updatePendingRollbackBaseline on top claim B) -> recovery restores A!
          const dirSibling = path.join(rootDir, "sibling-staged");
          const envSib = EnvironmentId.make("env-r11-b8-sibling");
          const sessA = AuthSessionId.make("sess-r11-b8-sib-a");
          const sessB = AuthSessionId.make("sess-r11-b8-sib-b");
          const codeA = "ABCDEFGHJKMRSTVW2345";
          const codeB = "BCDEFGHJKMRSTVW23456";
          const boxSibA = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envSib,
                identities: [p256_1],
                pairingCode: codeA,
                sessionId: sessA,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxSibB = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envSib,
                identities: [p256_2],
                pairingCode: codeB,
                sessionId: sessB,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let committedCatalogSib = JSON.stringify(EMPTY_CONNECTION_CATALOG_DOCUMENT);
          let failSiblingPromoteAndShutdown = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const bootA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxSibA.origin,
              pairingCode: codeA,
              expectedEnvironmentId: envSib,
              claimForward: true,
            });
            assert(bootA.forwardClaim !== undefined);
            yield* forward.redeemPairing({ forwardClaim: bootA.forwardClaim, pairingCode: codeA });
            const bootB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxSibB.origin,
              pairingCode: codeB,
              expectedEnvironmentId: envSib,
              claimForward: true,
            });
            assert(bootB.forwardClaim !== undefined);
            yield* forward.redeemPairing({ forwardClaim: bootB.forwardClaim, pairingCode: codeB });

            // Finalize sibling A: stagePendingRollbackBaseline succeeds BEFORE writeCatalog,
            // writeCatalog commits sessA, then updatePendingRollbackBaseline & shutdown rollback fail.
            failSiblingPromoteAndShutdown = true;
            expect(
              yield* forward.finalizeForwardClaim(
                bootA.forwardClaim,
                Effect.sync(() => {
                  committedCatalogSib = makeCatalogJsonForSessions([
                    {
                      environmentId: envSib,
                      connectionId: "conn-sib-a",
                      origin: boxSibA.origin,
                      sessionId: sessA,
                    },
                  ]);
                  return true;
                }),
              ),
            ).toEqual({ saved: true, retryable: false });
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirSibling, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  updatePendingRollbackBaseline: (arg) =>
                    failSiblingPromoteAndShutdown
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated crash before updatePendingRollbackBaseline",
                          }),
                        )
                      : real.updatePendingRollbackBaseline(arg),
                  savePin: (arg) =>
                    failSiblingPromoteAndShutdown
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Storage locked at shutdown",
                          }),
                        )
                      : real.savePin(arg),
                  deletePin: (id) =>
                    failSiblingPromoteAndShutdown
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Storage locked at shutdown",
                          }),
                        )
                      : real.deletePin(id),
                }),
              }),
            ),
          );
          // Restart with committed catalog containing sessA -> recovery restores A (preserving PQ from B)!
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const stored = Option.getOrThrow(yield* store.getPin(envSib));
            expect(stored.pin.pin).toBe(computeCertPin(p256_1.certDer));
            expect(stored.pin.pqKem).toBe(true);
            expect(stored.sessionId).toBe(sessA);
            expect(stored.knownOrigins).toEqual([boxSibA.origin, boxSibB.origin]);
            expect(stored.pendingRollback).toBeUndefined();
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirSibling, {
                supportedAlgorithms: ["p256"],
                catalogJson: committedCatalogSib,
              }),
            ),
          );

          // (c) lastRollbackEpoch restore writes pendingRollback BEFORE writeCatalog so crashing
          // before writeCatalog rolls back, and crashing after writeCatalog retains.
          const dirRestore = path.join(rootDir, "restore-2pc");
          const envRestore = EnvironmentId.make("env-r11-b8-restore");
          const sessResA = AuthSessionId.make("sess-r11-b8-res-a");
          const sessResB = AuthSessionId.make("sess-r11-b8-res-b");
          const codeResA = "CDEFGHJKMRSTVW234567";
          const codeResB = "DEFGHJKMRSTVW2345678";
          const boxResA = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRestore,
                identities: [p256_1],
                pairingCode: codeResA,
                sessionId: sessResA,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxResB = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRestore,
                identities: [p256_3],
                pairingCode: codeResB,
                sessionId: sessResB,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let markerObservedBeforeWriteCatalog = false;
          let failRevertOnRestoreCrash = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const bootA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxResA.origin,
              pairingCode: codeResA,
              expectedEnvironmentId: envRestore,
              claimForward: true,
            });
            assert(bootA.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootA.forwardClaim,
              pairingCode: codeResA,
            });
            const bootB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxResB.origin,
              pairingCode: codeResB,
              expectedEnvironmentId: envRestore,
              claimForward: true,
            });
            assert(bootB.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootB.forwardClaim,
              pairingCode: codeResB,
            });
            // Roll back B -> envRestore enters lastRollbackEpoch (disk pin deleted).
            expect(yield* forward.finishForwardClaim(bootB.forwardClaim, false)).toBe(true);
            // Finalize A: check pendingRollback exists on disk BEFORE writeCatalog completes, then simulate crash.
            const res = yield* forward.finalizeForwardClaim(
              bootA.forwardClaim,
              Effect.gen(function* () {
                const storedBefore = Option.getOrThrow(yield* store.getPin(envRestore));
                markerObservedBeforeWriteCatalog =
                  storedBefore.pendingRollback?.claimId === bootA.forwardClaim &&
                  storedBefore.pendingRollback?.baseline === null;
                failRevertOnRestoreCrash = true;
                return false;
              }),
            );
            expect(res).toEqual({ saved: false, retryable: true });
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirRestore, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  deletePin: (id) =>
                    failRevertOnRestoreCrash
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated crash before revert",
                          }),
                        )
                      : real.deletePin(id),
                }),
              }),
            ),
          );
          expect(markerObservedBeforeWriteCatalog).toBe(true);
          // Restart with empty catalog (writeCatalog did NOT commit) -> recovery deletes uncommitted pin!
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            expect(Option.isNone(yield* store.getPin(envRestore))).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirRestore, {
                supportedAlgorithms: ["p256"],
                catalogJson: JSON.stringify(EMPTY_CONNECTION_CATALOG_DOCUMENT),
              }),
            ),
          );

          // (d) R11-B9: expectedClaimId guard prevents claim A from clearing/updating claim B's
          // pendingRollback even when both claims share the exact same server certificate pin.
          const dirClaimGuard = path.join(rootDir, "claim-id-guard");
          const envGuard = EnvironmentId.make("env-r11-b9-claim-guard");
          const sharedPin: StoredTlsPin = {
            certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
            alg: "p256",
            pin: computeCertPin(p256_1.certDer),
            pqKem: true,
          };
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envGuard,
              entry: {
                pin: sharedPin,
                sessionId: AuthSessionId.make("sess-claim-b"),
                pendingRollback: {
                  claimId: "claim-b",
                  baseline: null,
                },
              },
            });
            // Stale clear/update from claim-a with matching pin MUST be ignored!
            yield* store.clearPendingRollback({
              environmentId: envGuard,
              expectedClaimId: "claim-a",
              expectedPin: sharedPin.pin,
            });
            yield* store.updatePendingRollbackBaseline({
              environmentId: envGuard,
              expectedClaimId: "claim-a",
              baseline: { pin: sharedPin, sessionId: AuthSessionId.make("sess-claim-a") },
            });
            const afterStale = Option.getOrThrow(yield* store.getPin(envGuard));
            expect(afterStale.pendingRollback).toEqual({
              claimId: "claim-b",
              baseline: null,
            });
            // Matching expectedClaimId clears it cleanly.
            yield* store.clearPendingRollback({
              environmentId: envGuard,
              expectedClaimId: "claim-b",
              expectedPin: sharedPin.pin,
            });
            expect(
              Option.getOrThrow(yield* store.getPin(envGuard)).pendingRollback,
            ).toBeUndefined();
          }).pipe(Effect.provide(makeDesktopLayers(dirClaimGuard)));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R12-B1, R12-B3, R12-B4, R12-B8: preserves live PQ ratchets across legacy ensureForward, provisional observations, rollback finalization, and originless pins",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r12-pq-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r12-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r12-2" });
          const p256_3 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r12-3" });

          // 1. R12-B1: Legacy ensureForward token-claims probe MUST fail with pq_kem_required
          // (never old_server) when a live PQ observation occurs before or during the probe.
          const dirB1 = path.join(rootDir, "r12-b1");
          const envB1 = EnvironmentId.make("env-r12-b1");
          const codeB1 = "23456789ABCDEFGHJKMR";
          const plainArrived = Promise.withResolvers<void>();
          const releasePlain = Promise.withResolvers<void>();
          const gatedPlain = yield* Effect.acquireRelease(
            Effect.promise(async () => {
              const sockets = new Set<NodeNet.Socket>();
              const srv = NodeNet.createServer((socket) => {
                sockets.add(socket);
                socket.on("error", () => {});
                socket.resume();
                socket.once("close", () => sockets.delete(socket));
                plainArrived.resolve();
                void releasePlain.promise.then(() => {
                  if (socket.destroyed) return;
                  socket.end("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                });
              });
              await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
              const port = (srv.address() as NodeNet.AddressInfo).port;
              return {
                origin: `http://127.0.0.1:${port}`,
                close: () => {
                  for (const s of sockets) s.destroy();
                  return new Promise<void>((resolve) => srv.close(() => resolve()));
                },
              };
            }),
            (srv) => Effect.promise(() => srv.close()),
          );
          const pqBoxB1 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB1,
                identities: [p256_1],
                pairingCode: codeB1,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const classicalBoxB1 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB1,
                identities: [p256_2],
                pairingCode: codeB1,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensureFiber = yield* Effect.forkChild(
              forward.ensureForward({
                environmentId: envB1,
                remoteHttpBaseUrl: gatedPlain.origin,
                bearerToken: makeSignedToken(AuthSessionId.make("sess-r12-b1")),
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => plainArrived.promise);
            // Unredeemed PQ bootstrap observes PQ in memory without saving any pin on disk.
            const bootPq = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: pqBoxB1.origin,
              pairingCode: codeB1,
              expectedEnvironmentId: envB1,
            });
            assert(bootPq.forwardClaim !== undefined);
            expect(Option.isNone(yield* store.getPin(envB1))).toBe(true);
            releasePlain.resolve();
            const plainErr = yield* Fiber.join(ensureFiber).pipe(Effect.flip);
            expect(plainErr.reason).toBe("pq_kem_required");

            // A subsequent legacy ensureForward against a classical-only TLS host also fails
            // pq_kem_required without sending /api/auth/key-pin.
            const classicalErr = yield* forward
              .ensureForward({
                environmentId: envB1,
                remoteHttpBaseUrl: classicalBoxB1.origin,
                bearerToken: makeSignedToken(AuthSessionId.make("sess-r12-b1-classic")),
              })
              .pipe(Effect.flip);
            expect(classicalErr.reason).toBe("pq_kem_required");
            expect(classicalBoxB1.getReceivedKeyPinRequests()).toBe(0);
            expect(yield* forward.finishForwardClaim(bootPq.forwardClaim, false)).toBe(true);
          }).pipe(Effect.provide(makeDesktopLayers(dirB1, { supportedAlgorithms: ["p256"] })));

          // 2. R12-B3: Socket-level PQ observation on a provisional context persists pqKem: true
          // onto a different retained classical pin on disk even if /descriptor fails and no live
          // context exists; a cancelled brand-new pairing with no pin on disk cleans up cleanly.
          const dirB3 = path.join(rootDir, "r12-b3");
          const envB3 = EnvironmentId.make("env-r12-b3");
          const envB3New = EnvironmentId.make("env-r12-b3-new");
          const codeB3Old = "3456789ABCDEFGHJKMRS";
          const codeB3New = "456789ABCDEFGHJKMRST";
          const boxB3Old = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3,
                identities: [p256_1],
                pairingCode: codeB3Old,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB3Old.origin,
              pairingCode: codeB3Old,
              expectedEnvironmentId: envB3,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot.forwardClaim!,
              pairingCode: codeB3Old,
            });
            expect(Option.getOrThrow(yield* store.getPin(envB3)).pin.pqKem).toBe(false);
          }).pipe(Effect.provide(makeDesktopLayers(dirB3, { supportedAlgorithms: ["p256"] })));

          // Restart service so envB3 has a retained classical pin on disk and NO live envContext.
          const boxB3Rotated = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3,
                identities: [p256_2],
                pairingCode: codeB3New,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
                onKeyPinResponseSent: () => {
                  boxB3Rotated.replaceIdentities([p256_2], OPENSSL_HYBRID_PQ_ECDH_CURVE);
                },
                onDescriptorRequest: () => Promise.reject(new Error("abort descriptor after PQ")),
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB3BrandNew = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3New,
                identities: [p256_3],
                pairingCode: codeB3New,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
                onKeyPinResponseSent: () => {
                  boxB3BrandNew.replaceIdentities([p256_3], OPENSSL_HYBRID_PQ_ECDH_CURVE);
                },
                onDescriptorRequest: () => Promise.reject(new Error("abort brand-new descriptor")),
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const errExisting = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxB3Rotated.origin,
                pairingCode: codeB3New,
                expectedEnvironmentId: envB3,
              })
              .pipe(Effect.flip);
            expect(errExisting.reason).toBe("connect_failed");
            const errBrandNew = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxB3BrandNew.origin,
                pairingCode: codeB3New,
                expectedEnvironmentId: envB3New,
              })
              .pipe(Effect.flip);
            expect(errBrandNew.reason).toBe("connect_failed");
            // Flush queued pq-env tasks deterministically on shutdown.
            yield* forward.closeAll;
            const retainedAfter = Option.getOrThrow(yield* store.getPin(envB3));
            expect(retainedAfter.pin.pin).toBe(computeCertPin(p256_1.certDer));
            expect(retainedAfter.pin.pqKem).toBe(true);
            expect(Option.isNone(yield* store.getPin(envB3New))).toBe(true);
          }).pipe(Effect.provide(makeDesktopLayers(dirB3, { supportedAlgorithms: ["p256"] })));

          // 3. R12-B4: finalizeForwardClaim lastRollbackEpoch path preserves a PQ observation that
          // arrives while clearPendingRollback is executing.
          const dirB4 = path.join(rootDir, "r12-b4");
          const envB4 = EnvironmentId.make("env-r12-b4");
          const codeB4A = "56789ABCDEFGHJKMRSTV";
          const codeB4B = "6789ABCDEFGHJKMRSTVW";
          const codeB4Pq = "789ABCDEFGHJKMRSTVW2";
          const boxB4A = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB4,
                identities: [p256_1],
                pairingCode: codeB4A,
                sessionId: AuthSessionId.make("sess-r12-b4-a"),
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB4B = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB4,
                identities: [p256_2],
                pairingCode: codeB4B,
                sessionId: AuthSessionId.make("sess-r12-b4-b"),
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const pqDescEntered = Promise.withResolvers<void>();
          const releasePqDesc = Promise.withResolvers<void>();
          const boxB4Pq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB4,
                identities: [p256_3],
                pairingCode: codeB4Pq,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onDescriptorRequest: async () => {
                  pqDescEntered.resolve();
                  await releasePqDesc.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const clearEntered = yield* Deferred.make<void>();
          const releaseClear = yield* Deferred.make<void>();
          let pauseClearPendingRollback = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const bootA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB4A.origin,
              pairingCode: codeB4A,
              expectedEnvironmentId: envB4,
              claimForward: true,
            });
            assert(bootA.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootA.forwardClaim,
              pairingCode: codeB4A,
            });
            const bootB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB4B.origin,
              pairingCode: codeB4B,
              expectedEnvironmentId: envB4,
              claimForward: true,
            });
            assert(bootB.forwardClaim !== undefined);
            yield* forward.redeemPairing({
              forwardClaim: bootB.forwardClaim,
              pairingCode: codeB4B,
            });
            expect(yield* forward.finishForwardClaim(bootB.forwardClaim, false)).toBe(true);

            pauseClearPendingRollback = true;
            const finalizeFiber = yield* Effect.forkChild(
              forward.finalizeForwardClaim(bootA.forwardClaim, Effect.succeed(true)),
              { startImmediately: true },
            );
            yield* Deferred.await(clearEntered);
            // Trigger a live PQ observation while clearPendingRollback is suspended under opLock.
            const pqBootFiber = yield* Effect.forkChild(
              forward.bootstrapPairing({
                remoteHttpBaseUrl: boxB4Pq.origin,
                pairingCode: codeB4Pq,
                expectedEnvironmentId: envB4,
              }),
              { startImmediately: true },
            );
            // Reaching /descriptor proves recordObservedPqForEnv already marked activeClassicalWrites.
            yield* Effect.promise(() => pqDescEntered.promise);
            yield* Deferred.succeed(releaseClear, undefined);
            expect(yield* Fiber.join(finalizeFiber)).toEqual({ saved: true, retryable: false });
            releasePqDesc.resolve();
            const pqBoot = yield* Fiber.join(pqBootFiber);
            assert(pqBoot.forwardClaim !== undefined);
            expect(yield* forward.finishForwardClaim(pqBoot.forwardClaim, false)).toBe(true);

            expect(Option.getOrThrow(yield* store.getPin(envB4)).pin.pqKem).toBe(true);
            expect((yield* forward.getPosture(envB4))?.pqKem).toBe(true);
            const ensured = yield* forward.ensureForward({
              environmentId: envB4,
              remoteHttpBaseUrl: boxB4A.origin,
            });
            expect(ensured.posture.pqKem).toBe(true);
            const pingRes = yield* Effect.tryPromise({
              try: () => rawHttpGet(ensured.localHttpBaseUrl, "/ping"),
              catch: (cause) => String(cause),
            }).pipe(Effect.result);
            expect(pingRes._tag).toBe("Failure");
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB4, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  clearPendingRollback: (input) =>
                    pauseClearPendingRollback
                      ? Effect.gen(function* () {
                          pauseClearPendingRollback = false;
                          yield* Deferred.succeed(clearEntered, undefined);
                          yield* Deferred.await(releaseClear);
                          return yield* real.clearPendingRollback(input);
                        })
                      : real.clearPendingRollback(input),
                }),
              }),
            ),
          );

          // 4. R12-B8: Unreadable catalog with an originless classical disk pin whose PQ ratchet
          // is only in memory (markPqKemRatcheted failed) still fails closed before /api/auth/key-pin.
          const dirB8 = path.join(rootDir, "r12-b8");
          const envB8 = EnvironmentId.make("env-r12-b8");
          const codeB8Pq = "89ABCDEFGHJKMRSTVW23";
          const codeB8Classic = "9ABCDEFGHJKMRSTVW234";
          const boxB8Pq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB8,
                identities: [p256_2],
                pairingCode: codeB8Pq,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB8Classic = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB8,
                identities: [p256_3],
                pairingCode: codeB8Classic,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envB8,
              entry: {
                pin: {
                  certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
                  alg: "p256",
                  pin: computeCertPin(p256_1.certDer),
                  pqKem: false,
                },
              },
            });
            // Observe PQ in memory while markPqKemRatcheted fails so disk still has pqKem: false.
            const bootPq = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB8Pq.origin,
              pairingCode: codeB8Pq,
              expectedEnvironmentId: envB8,
            });
            assert(bootPq.forwardClaim !== undefined);
            expect(yield* forward.finishForwardClaim(bootPq.forwardClaim, false)).toBe(true);
            const diskPin = Option.getOrThrow(yield* store.getPin(envB8));
            expect(diskPin.pin.pqKem).toBe(false);
            expect(diskPin.knownOrigins).toBeUndefined();

            // Origin-scoped bootstrapPairing (without expectedEnvironmentId) MUST fail closed
            // due to the unreadable catalog before sending a single /api/auth/key-pin byte.
            const blockedErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxB8Classic.origin,
                pairingCode: codeB8Classic,
              })
              .pipe(Effect.flip);
            expect(blockedErr.reason).toBe("storage_unavailable");
            expect(boxB8Classic.getReceivedKeyPinRequests()).toBe(0);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB8, {
                supportedAlgorithms: ["p256"],
                catalogStore: {
                  get: Effect.succeedNone,
                  readStatus: Effect.succeed({
                    _tag: "unreadable" as const,
                    reason: "storage_unavailable" as const,
                  }),
                  set: () => Effect.succeed(false),
                  compareAndSet: () => Effect.succeed("unavailable" as const),
                },
                wrapStore: (real) => ({
                  ...real,
                  markPqKemRatcheted: () =>
                    Effect.fail(
                      new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                        reason: "storage_unavailable",
                        message: "Simulated keychain lock blocking PQ persistence",
                      }),
                    ),
                }),
              }),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R12-B5, R12-B7, R12-NB1: enforces closeGeneration after I/O, propagates failed forgetEnvironment deletions, and re-arms startup recovery after closeAll",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r12-ops-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r12-ops-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r12-ops-2" });

          // 1. R12-B5: closeAll aborts in-flight legacy ensureForward, redeemPairing,
          // syncReportedPins({ viaTrustedHttps: true }), and repinWithPinKey before any write.
          const dirB5 = path.join(rootDir, "r12-b5");
          const envEnsure = EnvironmentId.make("env-r12-b5-ensure");
          const ensureArrived = Promise.withResolvers<void>();
          const releaseEnsure = Promise.withResolvers<void>();
          const gatedEnsurePlain = yield* Effect.acquireRelease(
            Effect.promise(async () => {
              const sockets = new Set<NodeNet.Socket>();
              const srv = NodeNet.createServer((socket) => {
                sockets.add(socket);
                socket.on("error", () => {});
                socket.resume();
                socket.once("close", () => sockets.delete(socket));
                ensureArrived.resolve();
                void releaseEnsure.promise.then(() => {
                  if (socket.destroyed) return;
                  socket.end("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                });
              });
              await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
              const port = (srv.address() as NodeNet.AddressInfo).port;
              return {
                origin: `http://127.0.0.1:${port}`,
                close: () => {
                  for (const s of sockets) s.destroy();
                  return new Promise<void>((resolve) => srv.close(() => resolve()));
                },
              };
            }),
            (srv) => Effect.promise(() => srv.close()),
          );

          const envRedeem = EnvironmentId.make("env-r12-b5-redeem");
          const codeRedeem = "23456789ABCDEFGHJKMR";
          const tokenArrived = Promise.withResolvers<void>();
          const releaseToken = Promise.withResolvers<void>();
          const boxRedeem = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRedeem,
                identities: [p256_1],
                pairingCode: codeRedeem,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
                onTokenRequest: async () => {
                  tokenArrived.resolve();
                  await releaseToken.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );

          const envSync = EnvironmentId.make("env-r12-b5-sync");
          const boxSync = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envSync,
                identities: [p256_1],
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const syncConnected = Promise.withResolvers<void>();
          const releaseSync = Promise.withResolvers<void>();
          const gatedSyncProxy = yield* Effect.acquireRelease(
            Effect.promise(async () => {
              const sockets = new Set<NodeNet.Socket>();
              const srv = NodeNet.createServer((clientSocket) => {
                sockets.add(clientSocket);
                clientSocket.pause();
                clientSocket.on("error", () => {});
                clientSocket.once("close", () => sockets.delete(clientSocket));
                syncConnected.resolve();
                void releaseSync.promise.then(() => {
                  if (clientSocket.destroyed) return;
                  const upstream = NodeNet.connect({ host: "127.0.0.1", port: boxSync.port });
                  sockets.add(upstream);
                  upstream.on("error", () => clientSocket.destroy());
                  upstream.once("close", () => sockets.delete(upstream));
                  clientSocket.pipe(upstream);
                  upstream.pipe(clientSocket);
                  clientSocket.resume();
                });
              });
              await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
              const port = (srv.address() as NodeNet.AddressInfo).port;
              return {
                origin: `http://127.0.0.1:${port}`,
                close: () => {
                  for (const s of sockets) s.destroy();
                  return new Promise<void>((resolve) => srv.close(() => resolve()));
                },
              };
            }),
            (srv) => Effect.promise(() => srv.close()),
          );

          const envRepin = EnvironmentId.make("env-r12-b5-repin");
          const codeRepin = "3456789ABCDEFGHJKMRS";
          let gateRepinKeyPin = false;
          const repinArrived = Promise.withResolvers<void>();
          const releaseRepin = Promise.withResolvers<void>();
          const repinSent = Promise.withResolvers<void>();
          const boxRepin = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envRepin,
                identities: [p256_1],
                pairingCode: codeRepin,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onKeyPinRequest: async () => {
                  if (!gateRepinKeyPin) return;
                  repinArrived.resolve();
                  await releaseRepin.promise;
                },
                onKeyPinResponseSent: () => {
                  if (gateRepinKeyPin) {
                    repinSent.resolve();
                  }
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );

          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // Prepare envRepin with p256_1 retained, then rotate server to p256_2 with gated key-pin.
            const bootRepin = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxRepin.origin,
              pairingCode: codeRepin,
              expectedEnvironmentId: envRepin,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: bootRepin.forwardClaim!,
              pairingCode: codeRepin,
            });
            const ensuredRepin = yield* forward.ensureForward({
              environmentId: envRepin,
              remoteHttpBaseUrl: boxRepin.origin,
            });
            boxRepin.replaceIdentities([p256_2], OPENSSL_HYBRID_PQ_ECDH_CURVE);
            gateRepinKeyPin = true;

            // Prepare envRedeem bootstrap claim.
            const bootRedeem = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxRedeem.origin,
              pairingCode: codeRedeem,
              expectedEnvironmentId: envRedeem,
              claimForward: false,
            });

            // Launch all four in-flight operations concurrently before closeAll.
            const ensureFiber = yield* Effect.forkChild(
              forward.ensureForward({
                environmentId: envEnsure,
                remoteHttpBaseUrl: gatedEnsurePlain.origin,
                bearerToken: makeSignedToken(AuthSessionId.make("sess-r12-b5-ensure")),
              }),
              { startImmediately: true },
            );
            const redeemFiber = yield* Effect.forkChild(
              forward.redeemPairing({
                forwardClaim: bootRedeem.forwardClaim!,
                pairingCode: codeRedeem,
              }),
              { startImmediately: true },
            );
            const syncFiber = yield* Effect.forkChild(
              forward.syncReportedPins({
                environmentId: envSync,
                remoteHttpBaseUrls: [gatedSyncProxy.origin],
                reportedPins: [{ alg: "p256", pin: computeCertPin(p256_1.certDer) }],
                viaTrustedHttps: true,
              }),
              { startImmediately: true },
            );
            const repinReqFiber = yield* Effect.forkChild(
              Effect.tryPromise({
                try: () => rawHttpGet(ensuredRepin.localHttpBaseUrl, "/ping"),
                catch: (cause) => String(cause),
              }).pipe(Effect.result),
              { startImmediately: true },
            );

            yield* Effect.promise(() =>
              Promise.all([
                ensureArrived.promise,
                tokenArrived.promise,
                syncConnected.promise,
                repinArrived.promise,
              ]),
            );

            yield* forward.closeAll;

            // Release all four network gates AFTER closeAll finished.
            releaseEnsure.resolve();
            releaseToken.resolve();
            releaseSync.resolve();
            releaseRepin.resolve();

            const ensureErr = yield* Fiber.join(ensureFiber).pipe(Effect.flip);
            expect(ensureErr.reason).toBe("connect_failed");
            const redeemErr = yield* Fiber.join(redeemFiber).pipe(Effect.flip);
            expect(redeemErr.reason).toBe("claim_invalid");
            expect(yield* Fiber.join(syncFiber)).toBeNull();
            yield* Fiber.join(repinReqFiber);
            yield* Effect.promise(() => repinSent.promise);
            // Serialize behind opLock so any post-key-pin repin continuation has finished.
            expect(yield* forward.getPosture(envEnsure)).toBeNull();
            expect(Option.isNone(yield* store.getPin(envEnsure))).toBe(true);
            expect(Option.isNone(yield* store.getPin(envRedeem))).toBe(true);
            expect(Option.isNone(yield* store.getPin(envSync))).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envRepin)).pin.pin).toBe(
              computeCertPin(p256_1.certDer),
            );
          }).pipe(Effect.provide(makeDesktopLayers(dirB5, { supportedAlgorithms: ["p256"] })));

          // 2. R12-B7: forgetEnvironment propagates store.deletePin failure and gates all
          // operations fail-closed until deletion succeeds.
          const dirB7 = path.join(rootDir, "r12-b7");
          const envB7 = EnvironmentId.make("env-r12-b7");
          const codeB7 = "456789ABCDEFGHJKMRST";
          const boxB7 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB7,
                identities: [p256_1],
                pairingCode: codeB7,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let failDeletePinB7 = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB7.origin,
              pairingCode: codeB7,
              expectedEnvironmentId: envB7,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot.forwardClaim!,
              pairingCode: codeB7,
            });

            failDeletePinB7 = true;
            expect((yield* forward.forgetEnvironment(envB7).pipe(Effect.flip)).reason).toBe(
              "storage_unavailable",
            );
            // While deletion is pending, every operation MUST fail closed and never reuse the old pin.
            expect((yield* forward.getPosture(envB7).pipe(Effect.flip)).reason).toBe(
              "storage_unavailable",
            );
            expect(
              (yield* forward
                .ensureForward({ environmentId: envB7, remoteHttpBaseUrl: boxB7.origin })
                .pipe(Effect.flip)).reason,
            ).toBe("storage_unavailable");
            expect(
              (yield* forward
                .bootstrapPairing({
                  remoteHttpBaseUrl: boxB7.origin,
                  pairingCode: codeB7,
                  expectedEnvironmentId: envB7,
                })
                .pipe(Effect.flip)).reason,
            ).toBe("storage_unavailable");
            expect(
              (yield* forward
                .bootstrapPairing({
                  remoteHttpBaseUrl: boxB7.origin,
                  pairingCode: codeB7,
                })
                .pipe(Effect.flip)).reason,
            ).toBe("storage_unavailable");
            expect(
              yield* forward.syncReportedPins({
                environmentId: envB7,
                remoteHttpBaseUrls: [boxB7.origin],
                reportedPins: [{ alg: "p256", pin: computeCertPin(p256_1.certDer) }],
                viaTrustedHttps: false,
              }),
            ).toBeNull();

            // Once storage recovers, pending deletion drains cleanly and re-pairing succeeds.
            failDeletePinB7 = false;
            expect(yield* forward.getPosture(envB7)).toBeNull();
            expect(Option.isNone(yield* store.getPin(envB7))).toBe(true);
            const repaired = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB7.origin,
              pairingCode: codeB7,
              expectedEnvironmentId: envB7,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: repaired.forwardClaim!,
              pairingCode: codeB7,
            });
            expect(Option.getOrThrow(yield* store.getPin(envB7)).pin.pin).toBe(
              computeCertPin(p256_1.certDer),
            );
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB7, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  deletePin: (id) =>
                    failDeletePinB7
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated safeStorage lock on deletePin",
                          }),
                        )
                      : real.deletePin(id),
                }),
              }),
            ),
          );

          // 3. R12-NB1: closeAll resets startupRecoveryComplete = false so a subsequent operation
          // on the same service instance reconciles pendingRollback once storage unlocks.
          const dirNb1 = path.join(rootDir, "r12-nb1");
          const envNb1 = EnvironmentId.make("env-r12-nb1");
          const codeNb1 = "56789ABCDEFGHJKMRSTV";
          const boxNb1 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envNb1,
                identities: [p256_1],
                pairingCode: codeNb1,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let failDeletePinNb1 = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxNb1.origin,
              pairingCode: codeNb1,
              expectedEnvironmentId: envNb1,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot.forwardClaim!,
              pairingCode: codeNb1,
            });
            failDeletePinNb1 = true;
            yield* forward.closeAll;
            // Rollback during closeAll failed, leaving pendingRollback on disk.
            expect(Option.getOrThrow(yield* store.getPin(envNb1)).pendingRollback?.claimId).toBe(
              boot.forwardClaim,
            );

            // Unlock storage and call getPosture on the SAME instance -> startup recovery runs!
            failDeletePinNb1 = false;
            expect(yield* forward.getPosture(envNb1)).toBeNull();
            expect(Option.isNone(yield* store.getPin(envNb1))).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirNb1, {
                supportedAlgorithms: ["p256"],
                catalogJson: JSON.stringify(EMPTY_CONNECTION_CATALOG_DOCUMENT),
                wrapStore: (real) => ({
                  ...real,
                  deletePin: (id) =>
                    failDeletePinNb1
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated lock during closeAll rollback",
                          }),
                        )
                      : real.deletePin(id),
                }),
              }),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R13-B2, R13-B3, R13-B4, R13-NB1: preserves PQ across concurrent legacy upgrade, failed provisional origin, atomic rollback clear, and non-downgrade errors",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r13-pq-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r13-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r13-2" });
          const p256_3 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r13-3" });

          // 1. R13-B2: Legacy ensureForward PQ probe succeeding while a concurrent classical pin
          // is installed records & persists pqKem: true onto the concurrently installed pin identity.
          const dirB2 = path.join(rootDir, "r13-b2");
          const envB2 = EnvironmentId.make("env-r13-b2");
          const tokenB2 = makeSignedToken(AuthSessionId.make("sess-r13-b2"));
          const codeB2Classic = "23456789ABCDEFGHJKMR";
          const upgradeArrived = Promise.withResolvers<void>();
          const releaseUpgrade = Promise.withResolvers<void>();
          const boxB2Pq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB2,
                identities: [p256_2],
                sessionToken: tokenB2,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onKeyPinRequest: async () => {
                  upgradeArrived.resolve();
                  await releaseUpgrade.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB2Classic = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB2,
                identities: [p256_1],
                pairingCode: codeB2Classic,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensureFiber = yield* Effect.forkChild(
              forward.ensureForward({
                environmentId: envB2,
                remoteHttpBaseUrl: boxB2Pq.origin,
                bearerToken: tokenB2,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => upgradeArrived.promise);
            // Concurrently install a classical pin for envB2 (p256_1) before legacy PQ probe returns.
            const bootClassic = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB2Classic.origin,
              pairingCode: codeB2Classic,
              expectedEnvironmentId: envB2,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: bootClassic.forwardClaim!,
              pairingCode: codeB2Classic,
            });
            expect(Option.getOrThrow(yield* store.getPin(envB2)).pin.pqKem).toBe(false);

            releaseUpgrade.resolve();
            const ensured = yield* Fiber.join(ensureFiber);
            // Preserves concurrently installed p256_1 identity while persisting pqKem: true from the PQ probe.
            expect(ensured.posture.pin).toBe(computeCertPin(p256_1.certDer));
            expect(ensured.posture.pqKem).toBe(true);
            const storedAfter = Option.getOrThrow(yield* store.getPin(envB2));
            expect(storedAfter.pin.pin).toBe(computeCertPin(p256_1.certDer));
            expect(storedAfter.pin.pqKem).toBe(true);
          }).pipe(Effect.provide(makeDesktopLayers(dirB2, { supportedAlgorithms: ["p256"] })));

          // 2. R13-B3: Failed provisional pairing that observed PQ retains its origin so a later
          // bootstrapPairing to the same origin WITHOUT expectedEnvironmentId enforces PQ pre-send.
          const dirB3 = path.join(rootDir, "r13-b3");
          const envB3 = EnvironmentId.make("env-r13-b3");
          const codeB3 = "3456789ABCDEFGHJKMRS";
          let abortB3Desc = true;
          const boxB3 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3,
                identities: [p256_1],
                pairingCode: codeB3,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onDescriptorRequest: () =>
                  abortB3Desc
                    ? Promise.reject(new Error("fail descriptor before pendingClaims.set"))
                    : Promise.resolve(),
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const firstErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxB3.origin,
                pairingCode: codeB3,
              })
              .pipe(Effect.flip);
            expect(firstErr.reason).toBe("connect_failed");
            expect(Option.isNone(yield* store.getPin(envB3))).toBe(true);
            expect(boxB3.getReceivedKeyPinRequests()).toBe(1);

            // Server downgrades to classical ECDHE; subsequent pairing WITHOUT expectedEnvironmentId
            // MUST fail closed with pq_kem_required before sending /api/auth/key-pin.
            abortB3Desc = false;
            boxB3.replaceIdentities([p256_1], CLASSICAL_ECDH_CURVE);
            const secondErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxB3.origin,
                pairingCode: codeB3,
              })
              .pipe(Effect.flip);
            expect(secondErr.reason).toBe("pq_kem_required");
            expect(boxB3.getReceivedKeyPinRequests()).toBe(1);
          }).pipe(Effect.provide(makeDesktopLayers(dirB3, { supportedAlgorithms: ["p256"] })));

          // 3. R13-B4: clearPendingRollback atomically writes pqKem: true while clearing
          // pendingRollback when PQ is observed during writeCatalog (zero classical-without-marker window).
          const dirB4 = path.join(rootDir, "r13-b4");
          const envB4 = EnvironmentId.make("env-r13-b4");
          const codeB4A = "456789ABCDEFGHJKMRST";
          const codeB4B = "56789ABCDEFGHJKMRSTV";
          const codeB4Pq = "6789ABCDEFGHJKMRSTVW";
          const boxB4A = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB4,
                identities: [p256_1],
                pairingCode: codeB4A,
                sessionId: AuthSessionId.make("sess-r13-b4-a"),
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB4B = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB4,
                identities: [p256_2],
                pairingCode: codeB4B,
                sessionId: AuthSessionId.make("sess-r13-b4-b"),
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const pqDescEnteredB4 = Promise.withResolvers<void>();
          const releasePqDescB4 = Promise.withResolvers<void>();
          const boxB4Pq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB4,
                identities: [p256_3],
                pairingCode: codeB4Pq,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onDescriptorRequest: async () => {
                  pqDescEnteredB4.resolve();
                  await releasePqDescB4.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const clearCalls: Array<{
            readonly ratchetPq: boolean | undefined;
            readonly diskPqAfter: boolean;
            readonly diskPendingAfter: boolean;
          }> = [];
          let markRatchetCallsDuringFinalize = 0;
          let countMarkRatchet = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const bootA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB4A.origin,
              pairingCode: codeB4A,
              expectedEnvironmentId: envB4,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: bootA.forwardClaim!,
              pairingCode: codeB4A,
            });
            const bootB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB4B.origin,
              pairingCode: codeB4B,
              expectedEnvironmentId: envB4,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: bootB.forwardClaim!,
              pairingCode: codeB4B,
            });
            expect(yield* forward.finishForwardClaim(bootB.forwardClaim!, false)).toBe(true);

            let pqBootFiber:
              | Fiber.Fiber<
                  DesktopPinnedTlsBootstrapPairingResult,
                  DesktopPinnedTlsForward.DesktopPinnedTlsError
                >
              | undefined;
            countMarkRatchet = true;
            const finalized = yield* forward.finalizeForwardClaim(
              bootA.forwardClaim!,
              Effect.gen(function* () {
                // Observe PQ during writeCatalog (before clearPendingRollback executes).
                pqBootFiber = yield* Effect.forkChild(
                  forward.bootstrapPairing({
                    remoteHttpBaseUrl: boxB4Pq.origin,
                    pairingCode: codeB4Pq,
                    expectedEnvironmentId: envB4,
                  }),
                  { startImmediately: true },
                );
                yield* Effect.promise(() => pqDescEnteredB4.promise);
                return true;
              }),
            );
            countMarkRatchet = false;
            expect(finalized).toEqual({ saved: true, retryable: false });
            releasePqDescB4.resolve();
            assert(pqBootFiber !== undefined);
            const pqBoot = yield* Fiber.join(pqBootFiber);
            expect(yield* forward.finishForwardClaim(pqBoot.forwardClaim!, false)).toBe(true);

            // Exactly one clearPendingRollback call with ratchetPq: true atomically cleared
            // pendingRollback AND set pqKem: true without any follow-up markPqKemRatcheted call.
            expect(clearCalls).toEqual([
              { ratchetPq: true, diskPqAfter: true, diskPendingAfter: false },
            ]);
            expect(markRatchetCallsDuringFinalize).toBe(0);
            const storedFinal = Option.getOrThrow(yield* store.getPin(envB4));
            expect(storedFinal.pin.pqKem).toBe(true);
            expect(storedFinal.pendingRollback).toBeUndefined();
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB4, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  clearPendingRollback: (input) =>
                    Effect.gen(function* () {
                      const res = yield* real.clearPendingRollback(input);
                      const after = Option.getOrThrow(yield* real.getPin(input.environmentId));
                      clearCalls.push({
                        ratchetPq: input.ratchetPq,
                        diskPqAfter: after.pin.pqKem,
                        diskPendingAfter: after.pendingRollback !== undefined,
                      });
                      return res;
                    }),
                  markPqKemRatcheted: (input) => {
                    if (countMarkRatchet) {
                      markRatchetCallsDuringFinalize += 1;
                    }
                    return real.markPqKemRatcheted(input);
                  },
                }),
              }),
            ),
          );

          // 4. R13-NB1: Legacy ensureForward with live PQ observation preserves non-downgrade
          // errors (rate_limited, connect_failed) while still converting old_server to pq_kem_required.
          const dirNb1 = path.join(rootDir, "r13-nb1");
          const envNb1 = EnvironmentId.make("env-r13-nb1");
          const codeNb1 = "789ABCDEFGHJKMRSTVW2";
          const boxNb1Pq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envNb1,
                identities: [p256_1],
                pairingCode: codeNb1,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxNb1RateLimited = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envNb1,
                identities: [p256_2],
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                keyPinStatusOverride: 429,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const closedPort = yield* Effect.promise(async () => {
            const srv = NodeNet.createServer();
            await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
            const port = (srv.address() as NodeNet.AddressInfo).port;
            await new Promise<void>((resolve) => srv.close(() => resolve()));
            return port;
          });
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const bootPq = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxNb1Pq.origin,
              pairingCode: codeNb1,
              expectedEnvironmentId: envNb1,
            });
            const rateLimitedErr = yield* forward
              .ensureForward({
                environmentId: envNb1,
                remoteHttpBaseUrl: boxNb1RateLimited.origin,
                bearerToken: makeSignedToken(AuthSessionId.make("sess-r13-nb1-429")),
              })
              .pipe(Effect.flip);
            expect(rateLimitedErr.reason).toBe("rate_limited");

            const connectFailedErr = yield* forward
              .ensureForward({
                environmentId: envNb1,
                remoteHttpBaseUrl: `http://127.0.0.1:${closedPort}`,
                bearerToken: makeSignedToken(AuthSessionId.make("sess-r13-nb1-closed")),
              })
              .pipe(Effect.flip);
            expect(connectFailedErr.reason).toBe("connect_failed");

            expect(yield* forward.finishForwardClaim(bootPq.forwardClaim!, false)).toBe(true);
          }).pipe(Effect.provide(makeDesktopLayers(dirNb1, { supportedAlgorithms: ["p256"] })));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R13-B5, R13-B6, R13-B7: preserves unresolved PQ on failed closeAll, serializes forgetEnvironment vs provisional bind, and rejects stale syncReportedPins fallback",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r13-ops-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r13-ops-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r13-ops-2" });

          // 1. R13-B5: Failed closeAll flush propagates DesktopPinnedTlsError, preserves unresolved
          // PQ obligations across service reuse, and flushes cleanly once storage unlocks.
          const dirB5 = path.join(rootDir, "r13-b5");
          const envB5 = EnvironmentId.make("env-r13-b5");
          const codeB5 = "23456789ABCDEFGHJKMR";
          const boxB5Classic = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB5,
                identities: [p256_1],
                pairingCode: codeB5,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB5Pq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB5,
                identities: [p256_2],
                pairingCode: codeB5,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let failRatchetB5 = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB5Classic.origin,
              pairingCode: codeB5,
              expectedEnvironmentId: envB5,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot.forwardClaim!,
              pairingCode: codeB5,
            });

            // Observe PQ while markPqKemRatcheted fails -> disk stays classical, pq task queued.
            failRatchetB5 = true;
            const bootPq = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB5Pq.origin,
              pairingCode: codeB5,
              expectedEnvironmentId: envB5,
            });
            expect(yield* forward.finishForwardClaim(bootPq.forwardClaim!, false)).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envB5)).pin.pqKem).toBe(false);

            // closeAll MUST fail with storage_unavailable while preserving unresolved PQ obligation.
            const closeErr = yield* forward.closeAll.pipe(Effect.flip);
            expect(closeErr.reason).toBe("storage_unavailable");

            // While storage is still failing, reusing the service fails closed (never classical).
            expect((yield* forward.getPosture(envB5).pipe(Effect.flip)).reason).toBe(
              "storage_unavailable",
            );
            expect(
              (yield* forward
                .ensureForward({ environmentId: envB5, remoteHttpBaseUrl: boxB5Classic.origin })
                .pipe(Effect.flip)).reason,
            ).toBe("storage_unavailable");

            // Once storage unlocks, ensureRecovered flushes the preserved PQ task and enforces PQ.
            failRatchetB5 = false;
            const posture = yield* forward.getPosture(envB5);
            expect(posture?.pqKem).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envB5)).pin.pqKem).toBe(true);
            const ensured = yield* forward.ensureForward({
              environmentId: envB5,
              remoteHttpBaseUrl: boxB5Classic.origin,
            });
            expect(ensured.posture.pqKem).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB5, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  markPqKemRatcheted: (input) =>
                    failRatchetB5
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated keychain lock during closeAll flush",
                          }),
                        )
                      : real.markPqKemRatcheted(input),
                }),
              }),
            ),
          );

          // 2. R13-B6 & R14-NB1: forgetEnvironment serialized against provisional bind+registration
          // leaves zero open listeners, verified deterministically via an unconditional ECONNREFUSED check.
          const dirB6 = path.join(rootDir, "r13-b6");
          const envB6 = EnvironmentId.make("env-r13-b6");
          const codeB6 = "3456789ABCDEFGHJKMRS";
          const descEnteredB6 = Promise.withResolvers<void>();
          const releaseDescB6 = Promise.withResolvers<void>();
          let capturedB6Host: string | undefined;
          const boxB6 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB6,
                identities: [p256_1],
                pairingCode: codeB6,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
                onDescriptorRequest: async (hostHeader) => {
                  capturedB6Host = hostHeader;
                  descEnteredB6.resolve();
                  await releaseDescB6.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const bootFiber = yield* Effect.forkChild(
              forward.bootstrapPairing({
                remoteHttpBaseUrl: boxB6.origin,
                pairingCode: codeB6,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => descEnteredB6.promise);
            assert(capturedB6Host !== undefined);
            yield* forward.forgetEnvironment(envB6);
            expect(
              yield* Effect.promise(() => probeTcpConnectErrorCode(`http://${capturedB6Host}/`)),
            ).toBe("ECONNREFUSED");
            releaseDescB6.resolve();
            const bootErr = yield* Fiber.join(bootFiber).pipe(Effect.flip);
            expect(bootErr.reason).toBe("claim_invalid");
          }).pipe(Effect.provide(makeDesktopLayers(dirB6, { supportedAlgorithms: ["p256"] })));

          // 3. R13-B7: syncReportedPins({ viaTrustedHttps: true }) whose probe fails (Option.none)
          // MUST return null (not stale pre-probe posture) after forgetEnvironment or closeAll.
          const dirB7 = path.join(rootDir, "r13-b7");
          const envB7 = EnvironmentId.make("env-r13-b7");
          const codeB7 = "456789ABCDEFGHJKMRST";
          const boxB7 = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB7,
                identities: [p256_1],
                pairingCode: codeB7,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const makeGatedDropServer = () =>
            Effect.acquireRelease(
              Effect.promise(async () => {
                const connected = Promise.withResolvers<void>();
                const release = Promise.withResolvers<void>();
                const sockets = new Set<NodeNet.Socket>();
                const srv = NodeNet.createServer((socket) => {
                  sockets.add(socket);
                  socket.on("error", () => {});
                  socket.once("close", () => sockets.delete(socket));
                  connected.resolve();
                  void release.promise.then(() => socket.destroy());
                });
                await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
                const port = (srv.address() as NodeNet.AddressInfo).port;
                return {
                  origin: `http://127.0.0.1:${port}`,
                  connected: connected.promise,
                  release: () => release.resolve(),
                  close: () => {
                    release.resolve();
                    for (const s of sockets) s.destroy();
                    return new Promise<void>((resolve) => srv.close(() => resolve()));
                  },
                };
              }),
              (srv) => Effect.promise(() => srv.close()),
            );

          const dropAfterForget = yield* makeGatedDropServer();
          const dropAfterClose = yield* makeGatedDropServer();
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            // (a) forgetEnvironment during failing trusted-HTTPS probe -> returns null.
            const boot1 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB7.origin,
              pairingCode: codeB7,
              expectedEnvironmentId: envB7,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot1.forwardClaim!,
              pairingCode: codeB7,
            });
            const syncForgetFiber = yield* Effect.forkChild(
              forward.syncReportedPins({
                environmentId: envB7,
                remoteHttpBaseUrls: [dropAfterForget.origin],
                reportedPins: [{ alg: "p256", pin: computeCertPin(p256_2.certDer) }],
                viaTrustedHttps: true,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => dropAfterForget.connected);
            yield* forward.forgetEnvironment(envB7);
            dropAfterForget.release();
            expect(yield* Fiber.join(syncForgetFiber)).toBeNull();

            // (b) closeAll during failing trusted-HTTPS probe -> returns null.
            const boot2 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB7.origin,
              pairingCode: codeB7,
              expectedEnvironmentId: envB7,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot2.forwardClaim!,
              pairingCode: codeB7,
            });
            const syncCloseFiber = yield* Effect.forkChild(
              forward.syncReportedPins({
                environmentId: envB7,
                remoteHttpBaseUrls: [dropAfterClose.origin],
                reportedPins: [{ alg: "p256", pin: computeCertPin(p256_2.certDer) }],
                viaTrustedHttps: true,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => dropAfterClose.connected);
            yield* forward.closeAll;
            dropAfterClose.release();
            expect(yield* Fiber.join(syncCloseFiber)).toBeNull();
          }).pipe(Effect.provide(makeDesktopLayers(dirB7, { supportedAlgorithms: ["p256"] })));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R14-B2, R14-B3: aborts stale ensureForward across forgetEnvironment and persists PQ ratchets on store failures",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r14-b2b3-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r14-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r14-2" });

          // 1. R14-B2(a): ensureForward queued behind forgetEnvironment fails pin_missing without
          //    re-bootstrapping from its stale bearerToken.
          const dirB2a = path.join(rootDir, "r14-b2a");
          const envB2a = EnvironmentId.make("env-r14-b2a");
          const envHold = EnvironmentId.make("env-r14-hold");
          const codeB2a = "23456789ABCDEFGHJKMT";
          const tokenB2a = makeSignedToken(AuthSessionId.make("sess-r14-b2a"));
          const boxB2a = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB2a,
                identities: [p256_1],
                pairingCode: codeB2a,
                sessionToken: tokenB2a,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const holdEntered = yield* Deferred.make<void>();
          const releaseHold = yield* Deferred.make<void>();
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB2a.origin,
              pairingCode: codeB2a,
              expectedEnvironmentId: envB2a,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot.forwardClaim!,
              pairingCode: codeB2a,
            });
            const keyPinBefore = boxB2a.getReceivedKeyPinRequests();

            // Hold opLock with an unrelated env so forgetEnvironment and ensureForward queue behind it
            // with ensureForward capturing startForgetSeq before forgetEnvironment increments envForgetSeq.
            const holdFiber = yield* Effect.forkChild(
              forward
                .ensureForward({
                  environmentId: envHold,
                  remoteHttpBaseUrl: boxB2a.origin,
                })
                .pipe(Effect.ignore),
              { startImmediately: true },
            );
            yield* Deferred.await(holdEntered);
            const forgetFiber = yield* Effect.forkChild(forward.forgetEnvironment(envB2a), {
              startImmediately: true,
            });
            yield* Effect.yieldNow;
            const ensureFiber = yield* Effect.forkChild(
              forward.ensureForward({
                environmentId: envB2a,
                remoteHttpBaseUrl: boxB2a.origin,
                bearerToken: tokenB2a,
              }),
              { startImmediately: true },
            );
            yield* Effect.yieldNow;
            yield* Deferred.succeed(releaseHold, undefined);
            yield* Fiber.join(holdFiber);
            yield* Fiber.join(forgetFiber);
            const ensureErr = yield* Fiber.join(ensureFiber).pipe(Effect.flip);
            expect(ensureErr.reason).toBe("pin_missing");
            expect(Option.isNone(yield* store.getPin(envB2a))).toBe(true);
            expect(boxB2a.getReceivedKeyPinRequests()).toBe(keyPinBefore);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB2a, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  getPin: (environmentId) =>
                    environmentId === envHold
                      ? Effect.gen(function* () {
                          yield* Deferred.succeed(holdEntered, undefined);
                          yield* Deferred.await(releaseHold);
                          return yield* real.getPin(environmentId);
                        })
                      : real.getPin(environmentId),
                }),
              }),
            ),
          );

          // 2. R14-B2(b): forgetEnvironment during legacy PQ ensureForward probe fails pin_missing
          //    and does NOT restore observedPqEnvironments (a fresh classical pairing still succeeds).
          const dirB2b = path.join(rootDir, "r14-b2b");
          const envB2b = EnvironmentId.make("env-r14-b2b");
          const codeB2b = "3456789ABCDEFGHJKMTV";
          const tokenB2b = makeSignedToken(AuthSessionId.make("sess-r14-b2b"));
          const keyPinEnteredB2b = Promise.withResolvers<void>();
          const releaseKeyPinB2b = Promise.withResolvers<void>();
          const boxB2bPq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB2b,
                identities: [p256_1],
                sessionToken: tokenB2b,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onKeyPinRequest: async () => {
                  keyPinEnteredB2b.resolve();
                  await releaseKeyPinB2b.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB2bClassic = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB2b,
                identities: [p256_2],
                pairingCode: codeB2b,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensureFiber = yield* Effect.forkChild(
              forward.ensureForward({
                environmentId: envB2b,
                remoteHttpBaseUrl: boxB2bPq.origin,
                bearerToken: tokenB2b,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => keyPinEnteredB2b.promise);
            yield* forward.forgetEnvironment(envB2b);
            releaseKeyPinB2b.resolve();
            const ensureErr = yield* Fiber.join(ensureFiber).pipe(Effect.flip);
            expect(ensureErr.reason).toBe("pin_missing");
            expect(Option.isNone(yield* store.getPin(envB2b))).toBe(true);

            // Re-pairing the same environmentId classically succeeds with pqKem: false.
            const freshBoot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB2bClassic.origin,
              pairingCode: codeB2b,
              expectedEnvironmentId: envB2b,
              claimForward: false,
            });
            const redeemed = yield* forward.redeemPairing({
              forwardClaim: freshBoot.forwardClaim!,
              pairingCode: codeB2b,
            });
            expect(redeemed.posture.pqKem).toBe(false);
            expect(Option.getOrThrow(yield* store.getPin(envB2b)).pin.pqKem).toBe(false);
          }).pipe(Effect.provide(makeDesktopLayers(dirB2b, { supportedAlgorithms: ["p256"] })));

          // 3. R14-B3(a): legacy ensureForward PQ probe preserves pqKem: true + origin even when
          //    post-probe store.getPin fails with storage_unavailable, flushing once unlocked.
          const dirB3a = path.join(rootDir, "r14-b3a");
          const envB3a = EnvironmentId.make("env-r14-b3a");
          const codeB3a = "456789ABCDEFGHJKMTVW";
          const tokenB3a = makeSignedToken(AuthSessionId.make("sess-r14-b3a"));
          const keyPinEnteredB3a = Promise.withResolvers<void>();
          const releaseKeyPinB3a = Promise.withResolvers<void>();
          const boxB3aClassic = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3a,
                identities: [p256_1],
                pairingCode: codeB3a,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB3aPq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3a,
                identities: [p256_2],
                sessionToken: tokenB3a,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onKeyPinRequest: async () => {
                  keyPinEnteredB3a.resolve();
                  await releaseKeyPinB3a.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let failGetPinB3a = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const ensureFiber = yield* Effect.forkChild(
              forward.ensureForward({
                environmentId: envB3a,
                remoteHttpBaseUrl: boxB3aPq.origin,
                bearerToken: tokenB3a,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => keyPinEnteredB3a.promise);
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB3aClassic.origin,
              pairingCode: codeB3a,
              expectedEnvironmentId: envB3a,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot.forwardClaim!,
              pairingCode: codeB3a,
            });
            expect(Option.getOrThrow(yield* store.getPin(envB3a)).pin.pqKem).toBe(false);

            failGetPinB3a = true;
            releaseKeyPinB3a.resolve();
            const ensureErr = yield* Fiber.join(ensureFiber).pipe(Effect.flip);
            expect(ensureErr.reason).toBe("storage_unavailable");

            failGetPinB3a = false;
            yield* forward.closeAll;

            const stored = Option.getOrThrow(yield* store.getPin(envB3a));
            expect(stored.pin.pqKem).toBe(true);
            expect(stored.knownOrigins).toContain(boxB3aPq.origin);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB3a, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  getPin: (environmentId) =>
                    failGetPinB3a && environmentId === envB3a
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated post-probe getPin failure",
                          }),
                        )
                      : real.getPin(environmentId),
                }),
              }),
            ),
          );

          // 4. R14-B3(b): repinWithPinKey observing hybrid PQ persists pqKem: true onto the
          //    retained pin even when store.savePin fails.
          const dirB3b = path.join(rootDir, "r14-b3b");
          const envB3b = EnvironmentId.make("env-r14-b3b");
          const codeB3b = "56789ABCDEFGHJKMTVW2";
          const boxB3b = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3b,
                identities: [p256_1],
                pairingCode: codeB3b,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let failSavePinB3b = false;
          const ratchetPersistedB3b = Promise.withResolvers<void>();
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB3b.origin,
              pairingCode: codeB3b,
              expectedEnvironmentId: envB3b,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot.forwardClaim!,
              pairingCode: codeB3b,
            });
            const ensured = yield* forward.ensureForward({
              environmentId: envB3b,
              remoteHttpBaseUrl: boxB3b.origin,
            });
            expect(
              (yield* Effect.promise(() => rawHttpGet(ensured.localHttpBaseUrl, "/ping"))).status,
            ).toBe(200);

            boxB3b.replaceIdentities([p256_2], OPENSSL_HYBRID_PQ_ECDH_CURVE);
            failSavePinB3b = true;
            const pingErr = yield* Effect.tryPromise({
              try: () => rawHttpGet(ensured.localHttpBaseUrl, "/ping"),
              catch: (cause) => String(cause),
            }).pipe(Effect.flip);
            expect(pingErr.length).toBeGreaterThan(0);
            yield* Effect.promise(() => ratchetPersistedB3b.promise);

            const retained = Option.getOrThrow(yield* store.getPin(envB3b));
            expect(retained.pin.pin).toBe(computeCertPin(p256_1.certDer));
            expect(retained.pin.pqKem).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB3b, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  savePin: (input) =>
                    failSavePinB3b
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated savePin failure during repinWithPinKey",
                          }),
                        )
                      : real.savePin(input),
                  markPqKemRatcheted: (input) =>
                    real.markPqKemRatcheted(input).pipe(
                      Effect.tap((persisted) =>
                        Effect.sync(() => {
                          if (persisted && failSavePinB3b) {
                            ratchetPersistedB3b.resolve();
                          }
                        }),
                      ),
                    ),
                }),
              }),
            ),
          );

          // 5. R14-B3(c): syncReportedPins({ viaTrustedHttps: true }) observing hybrid PQ persists
          //    pqKem: true onto the retained pin even when retirePinKeyAndReplacePin fails.
          const dirB3c = path.join(rootDir, "r14-b3c");
          const envB3c = EnvironmentId.make("env-r14-b3c");
          const codeB3c = "6789ABCDEFGHJKMTVW23";
          const boxB3c = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB3c,
                identities: [p256_1],
                pairingCode: codeB3c,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let failRetireReplaceB3c = false;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB3c.origin,
              pairingCode: codeB3c,
              expectedEnvironmentId: envB3c,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot.forwardClaim!,
              pairingCode: codeB3c,
            });
            expect(Option.getOrThrow(yield* store.getPin(envB3c)).pin.pqKem).toBe(false);

            boxB3c.replaceIdentities([p256_2], OPENSSL_HYBRID_PQ_ECDH_CURVE);
            failRetireReplaceB3c = true;
            const posture = yield* forward.syncReportedPins({
              environmentId: envB3c,
              remoteHttpBaseUrls: [boxB3c.origin],
              reportedPins: [{ alg: "p256", pin: computeCertPin(p256_2.certDer) }],
              viaTrustedHttps: true,
            });
            expect(posture?.pqKem).toBe(true);
            const retained = Option.getOrThrow(yield* store.getPin(envB3c));
            expect(retained.pin.pin).toBe(computeCertPin(p256_1.certDer));
            expect(retained.pin.pqKem).toBe(true);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB3c, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  retirePinKeyAndReplacePin: (input) =>
                    failRetireReplaceB3c
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated retirePinKeyAndReplacePin failure",
                          }),
                        )
                      : real.retirePinKeyAndReplacePin(input),
                }),
              }),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R14-B4, R14-B5, R14-B6: persists alternate PQ origins across restarts, closes forwards before shutdown flush, and guards no-op clearPendingRollback",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r14-b456-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r14-b4-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r14-b4-2" });

          // 1. R14-B4: Alternate origin observed over PQ is merged into knownOrigins even when
          //    existing.pin.pqKem is already true, and blocks classical downgrade after restart.
          const dirB4 = path.join(rootDir, "r14-b4");
          const envB4 = EnvironmentId.make("env-r14-b4");
          const codeB4 = "789ABCDEFGHJKMTVW234";
          const boxB4A = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB4,
                identities: [p256_1],
                pairingCode: codeB4,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let failDescB4B = true;
          const boxB4B = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB4,
                identities: [p256_2],
                pairingCode: codeB4,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onDescriptorRequest: () =>
                  failDescB4B
                    ? Promise.reject(new Error("abort descriptor before pendingClaims.set"))
                    : Promise.resolve(),
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const bootA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB4A.origin,
              pairingCode: codeB4,
              expectedEnvironmentId: envB4,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: bootA.forwardClaim!,
              pairingCode: codeB4,
            });
            expect(Option.getOrThrow(yield* store.getPin(envB4)).pin.pqKem).toBe(true);

            // Provisional PQ bootstrap at alternate origin B fails during /descriptor.
            const bootBErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxB4B.origin,
                pairingCode: codeB4,
              })
              .pipe(Effect.flip);
            expect(bootBErr.reason).toBe("connect_failed");

            const stored = Option.getOrThrow(yield* store.getPin(envB4));
            expect(stored.pin.pqKem).toBe(true);
            expect(stored.knownOrigins).toContain(boxB4A.origin);
            expect(stored.knownOrigins).toContain(boxB4B.origin);
          }).pipe(Effect.provide(makeDesktopLayers(dirB4, { supportedAlgorithms: ["p256"] })));

          // Restart service fresh, downgrade origin B to classical, and attempt unhinted bootstrapPairing.
          failDescB4B = false;
          boxB4B.replaceIdentities([p256_2], CLASSICAL_ECDH_CURVE);
          const keyPinCountBeforeDowngrade = boxB4B.getReceivedKeyPinRequests();
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const downgradeErr = yield* forward
              .bootstrapPairing({
                remoteHttpBaseUrl: boxB4B.origin,
                pairingCode: codeB4,
              })
              .pipe(Effect.flip);
            expect(downgradeErr.reason).toBe("pq_kem_required");
            expect(boxB4B.getReceivedKeyPinRequests()).toBe(keyPinCountBeforeDowngrade);
          }).pipe(Effect.provide(makeDesktopLayers(dirB4, { supportedAlgorithms: ["p256"] })));

          // 2. R14-B5: closeAll closes all open forwards BEFORE flushing durable tasks, and a
          //    non-PQ pendingRollback clear failure does NOT fail closeAll.
          const dirB5 = path.join(rootDir, "r14-b5");
          const envB5 = EnvironmentId.make("env-r14-b5");
          const envB5NonPq = EnvironmentId.make("env-r14-b5-nonpq");
          const codeB5 = "89ABCDEFGHJKMTVW2345";
          const codeB5NonPq = "9ABCDEFGHJKMTVW23456";
          const boxB5Classic = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB5,
                identities: [p256_1],
                pairingCode: codeB5,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB5Pq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB5,
                identities: [p256_2],
                pairingCode: codeB5,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB5NonPq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB5NonPq,
                identities: [p256_1],
                pairingCode: codeB5NonPq,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let failRatchetB5 = false;
          let failClearNonPqB5 = false;
          let probeUrlDuringCloseFlush: string | undefined;
          let probeResultDuringCloseFlush: string | null | undefined;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB5Classic.origin,
              pairingCode: codeB5,
              expectedEnvironmentId: envB5,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot.forwardClaim!,
              pairingCode: codeB5,
            });
            const ensured = yield* forward.ensureForward({
              environmentId: envB5,
              remoteHttpBaseUrl: boxB5Classic.origin,
            });
            expect(
              (yield* Effect.promise(() => rawHttpGet(ensured.localHttpBaseUrl, "/ping"))).status,
            ).toBe(200);

            // Queue a PQ durable task while keeping the classical forward open.
            failRatchetB5 = true;
            const bootPq = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB5Pq.origin,
              pairingCode: codeB5,
              expectedEnvironmentId: envB5,
            });
            expect(yield* forward.finishForwardClaim(bootPq.forwardClaim!, false)).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envB5)).pin.pqKem).toBe(false);

            // Also queue a non-PQ pendingRollback clear failure for envB5NonPq.
            const bootNonPq = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB5NonPq.origin,
              pairingCode: codeB5NonPq,
              expectedEnvironmentId: envB5NonPq,
            });
            yield* forward.redeemPairing({
              forwardClaim: bootNonPq.forwardClaim!,
              pairingCode: codeB5NonPq,
            });
            failClearNonPqB5 = true;
            expect(
              yield* forward.finalizeForwardClaim(bootNonPq.forwardClaim!, Effect.succeed(true)),
            ).toEqual({ saved: true, retryable: false });

            // Now allow PQ flush to succeed, keep non-PQ clear failing, and verify the live
            // forward is already closed (ECONNREFUSED) before markPqKemRatcheted executes.
            failRatchetB5 = false;
            probeUrlDuringCloseFlush = ensured.localHttpBaseUrl;
            yield* forward.closeAll;

            expect(probeResultDuringCloseFlush).toBe("ECONNREFUSED");
            expect(Option.getOrThrow(yield* store.getPin(envB5)).pin.pqKem).toBe(true);
            expect(
              Option.getOrThrow(yield* store.getPin(envB5NonPq)).pendingRollback,
            ).toBeDefined();
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB5, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  markPqKemRatcheted: (input) =>
                    failRatchetB5
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated markPqKemRatcheted failure before closeAll",
                          }),
                        )
                      : Effect.gen(function* () {
                          if (
                            probeUrlDuringCloseFlush !== undefined &&
                            input.environmentId === envB5
                          ) {
                            probeResultDuringCloseFlush = yield* Effect.promise(() =>
                              probeTcpConnectErrorCode(probeUrlDuringCloseFlush!),
                            );
                          }
                          return yield* real.markPqKemRatcheted(input);
                        }),
                  clearPendingRollback: (input) =>
                    failClearNonPqB5 && input.environmentId === envB5NonPq
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated non-PQ pendingRollback clear failure",
                          }),
                        )
                      : real.clearPendingRollback(input),
                }),
              }),
            ),
          );

          // 3. R14-B6: A no-op clearPendingRollback retry ({ cleared: false, pqKemDurable: false })
          //    while disk is still classical MUST NOT drop the PQ persistence obligation.
          const dirB6 = path.join(rootDir, "r14-b6");
          const envB6 = EnvironmentId.make("env-r14-b6");
          const codeB6A = "ABCDEFGHJKMTVW234567";
          const codeB6B = "CDEFGHJKMTVW23456789";
          const codeB6Pq = "BCDEFGHJKMTVW2345678";
          const boxB6A = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB6,
                identities: [p256_1],
                pairingCode: codeB6A,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB6B = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB6,
                identities: [p256_2],
                pairingCode: codeB6B,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const pqDescEnteredB6 = Promise.withResolvers<void>();
          const releasePqDescB6 = Promise.withResolvers<void>();
          const boxB6Pq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB6,
                identities: [p256_2],
                pairingCode: codeB6Pq,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                onDescriptorRequest: async () => {
                  pqDescEnteredB6.resolve();
                  await releasePqDescB6.promise;
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let clearModeB6: "fail" | "noop" | "real" = "fail";
          let failRatchetB6 = true;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const bootA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB6A.origin,
              pairingCode: codeB6A,
              expectedEnvironmentId: envB6,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: bootA.forwardClaim!,
              pairingCode: codeB6A,
            });
            const bootB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB6B.origin,
              pairingCode: codeB6B,
              expectedEnvironmentId: envB6,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: bootB.forwardClaim!,
              pairingCode: codeB6B,
            });
            expect(yield* forward.finishForwardClaim(bootB.forwardClaim!, false)).toBe(true);

            let pqBootFiber:
              | Fiber.Fiber<
                  DesktopPinnedTlsBootstrapPairingResult,
                  DesktopPinnedTlsForward.DesktopPinnedTlsError
                >
              | undefined;
            expect(
              yield* forward.finalizeForwardClaim(
                bootA.forwardClaim!,
                Effect.gen(function* () {
                  pqBootFiber = yield* Effect.forkChild(
                    forward.bootstrapPairing({
                      remoteHttpBaseUrl: boxB6Pq.origin,
                      pairingCode: codeB6Pq,
                      expectedEnvironmentId: envB6,
                    }),
                    { startImmediately: true },
                  );
                  yield* Effect.promise(() => pqDescEnteredB6.promise);
                  return true;
                }),
              ),
            ).toEqual({ saved: true, retryable: false });
            releasePqDescB6.resolve();
            const pqBoot = yield* Fiber.join(pqBootFiber!);
            expect(yield* forward.finishForwardClaim(pqBoot.forwardClaim!, false)).toBe(true);
            expect(Option.getOrThrow(yield* store.getPin(envB6)).pin.pqKem).toBe(false);

            // Simulate clearPendingRollback retry returning { cleared: false, pqKemDurable: false }
            // while disk is still classical, and unlock markPqKemRatcheted.
            clearModeB6 = "noop";
            failRatchetB6 = false;
            yield* forward.closeAll;

            // Despite the no-op clearPendingRollback retry, closeAll enqueued and flushed pq-env,
            // persisting pqKem: true + both origins onto disk.
            const persisted = Option.getOrThrow(yield* store.getPin(envB6));
            expect(persisted.pin.pqKem).toBe(true);
            expect(persisted.knownOrigins).toContain(boxB6Pq.origin);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB6, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  clearPendingRollback: (input) => {
                    if (clearModeB6 === "fail") {
                      return Effect.fail(
                        new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                          reason: "storage_unavailable",
                          message: "Simulated initial clearPendingRollback failure",
                        }),
                      );
                    }
                    if (clearModeB6 === "noop") {
                      return Effect.succeed({ cleared: false, pqKemDurable: false });
                    }
                    return real.clearPendingRollback(input);
                  },
                  markPqKemRatcheted: (input) =>
                    failRatchetB6
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated markPqKemRatcheted failure during finalize",
                          }),
                        )
                      : real.markPqKemRatcheted(input),
                }),
              }),
            ),
          );
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R15-B1, R15-B4, R15-B5: preserves claims on CAS conflict, persists failed initial PQ pin writes, and retains alternate PQ origins across crash recovery",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r15-b145-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r15-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r15-2" });

          // 1. R15-B1: finalizeForwardClaim preserves the claim on CAS "conflict" without rolling
          //    back (both top-claim and lastRollbackEpoch restore branches), then commits on retry.
          const dirB1 = path.join(rootDir, "r15-b1");
          const envB1Top = EnvironmentId.make("env-r15-b1-top");
          const envB1Restore = EnvironmentId.make("env-r15-b1-restore");
          const codeB1Top = "23456789ABCDEFGHJKMX";
          const codeB1A = "3456789ABCDEFGHJKMXY";
          const codeB1B = "456789ABCDEFGHJKMXYZ";
          const boxB1Top = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB1Top,
                identities: [p256_1],
                pairingCode: codeB1Top,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB1A = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB1Restore,
                identities: [p256_1],
                pairingCode: codeB1A,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB1B = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB1Restore,
                identities: [p256_2],
                pairingCode: codeB1B,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // (a) Top-claim branch: CAS conflict keeps pin & forward live; retry stores cleanly.
            const bootTop = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB1Top.origin,
              pairingCode: codeB1Top,
              expectedEnvironmentId: envB1Top,
            });
            yield* forward.redeemPairing({
              forwardClaim: bootTop.forwardClaim!,
              pairingCode: codeB1Top,
            });
            expect(
              yield* forward.finalizeForwardClaim(
                bootTop.forwardClaim!,
                Effect.succeed("conflict" as const),
              ),
            ).toEqual({ saved: false, retryable: true, conflict: true });
            expect(Option.getOrThrow(yield* store.getPin(envB1Top)).pendingRollback).toBeDefined();
            expect(
              (yield* Effect.promise(() => rawHttpGet(bootTop.localHttpBaseUrl, "/ping"))).status,
            ).toBe(200);
            expect(
              yield* forward.finalizeForwardClaim(
                bootTop.forwardClaim!,
                Effect.succeed("stored" as const),
              ),
            ).toEqual({ saved: true, retryable: false });
            expect(
              Option.getOrThrow(yield* store.getPin(envB1Top)).pendingRollback,
            ).toBeUndefined();

            // (b) lastRollbackEpoch restore branch: CAS conflict promotes to active commit without
            // reverting disk, and retry clears pendingRollback cleanly.
            const bootA = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB1A.origin,
              pairingCode: codeB1A,
              expectedEnvironmentId: envB1Restore,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: bootA.forwardClaim!,
              pairingCode: codeB1A,
            });
            const bootB = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB1B.origin,
              pairingCode: codeB1B,
              expectedEnvironmentId: envB1Restore,
              claimForward: true,
            });
            yield* forward.redeemPairing({
              forwardClaim: bootB.forwardClaim!,
              pairingCode: codeB1B,
            });
            expect(yield* forward.finishForwardClaim(bootB.forwardClaim!, false)).toBe(true);
            expect(
              yield* forward.finalizeForwardClaim(
                bootA.forwardClaim!,
                Effect.succeed("conflict" as const),
              ),
            ).toEqual({ saved: false, retryable: true, conflict: true });
            const duringConflict = Option.getOrThrow(yield* store.getPin(envB1Restore));
            expect(duringConflict.pin.pin).toBe(computeCertPin(p256_1.certDer));
            expect(duringConflict.pendingRollback).toBeDefined();
            expect(
              yield* forward.finalizeForwardClaim(
                bootA.forwardClaim!,
                Effect.succeed("stored" as const),
              ),
            ).toEqual({ saved: true, retryable: false });
            const afterRetry = Option.getOrThrow(yield* store.getPin(envB1Restore));
            expect(afterRetry.pin.pin).toBe(computeCertPin(p256_1.certDer));
            expect(afterRetry.pendingRollback).toBeUndefined();
          }).pipe(Effect.provide(makeDesktopLayers(dirB1, { supportedAlgorithms: ["p256"] })));

          // 2. R15-B4: Failed initial trusted-HTTPS and legacy-upgrade hybrid PQ pin writes do NOT
          //    lose the PQ observation — ensurePqPin persists the verified PQ pin once unlocked.
          const dirB4 = path.join(rootDir, "r15-b4");
          const envB4Sync = EnvironmentId.make("env-r15-b4-sync");
          const envB4Legacy = EnvironmentId.make("env-r15-b4-legacy");
          const tokenB4Legacy = makeSignedToken(AuthSessionId.make("sess-r15-b4-legacy"));
          const boxB4Sync = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB4Sync,
                identities: [p256_1],
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB4Legacy = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB4Legacy,
                identities: [p256_2],
                sessionToken: tokenB4Legacy,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let failWritesB4 = true;
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;

            // (a) Trusted-HTTPS syncReportedPins with NO pin on disk yet; initial replace fails.
            const posture = yield* forward.syncReportedPins({
              environmentId: envB4Sync,
              remoteHttpBaseUrls: [boxB4Sync.origin],
              reportedPins: [{ alg: "p256", pin: computeCertPin(p256_1.certDer) }],
              viaTrustedHttps: true,
            });
            expect(posture).toBeNull();
            expect(Option.isNone(yield* store.getPin(envB4Sync))).toBe(true);

            // (b) Legacy ensureForward with NO pin on disk yet; initial savePin fails.
            const ensureErr = yield* forward
              .ensureForward({
                environmentId: envB4Legacy,
                remoteHttpBaseUrl: boxB4Legacy.origin,
                bearerToken: tokenB4Legacy,
              })
              .pipe(Effect.flip);
            expect(ensureErr.reason).toBe("storage_unavailable");
            expect(Option.isNone(yield* store.getPin(envB4Legacy))).toBe(true);

            // While storage is still locked, closeAll MUST fail closed (never silently drop pq-init).
            const closeLockedErr = yield* forward.closeAll.pipe(Effect.flip);
            expect(closeLockedErr.reason).toBe("storage_unavailable");

            // Once storage unlocks, closeAll flushes both pq-init tasks via ensurePqPin.
            failWritesB4 = false;
            yield* forward.closeAll;

            const savedSync = Option.getOrThrow(yield* store.getPin(envB4Sync));
            expect(savedSync.pin.pin).toBe(computeCertPin(p256_1.certDer));
            expect(savedSync.pin.pqKem).toBe(true);
            expect(savedSync.knownOrigins).toContain(boxB4Sync.origin);

            const savedLegacy = Option.getOrThrow(yield* store.getPin(envB4Legacy));
            expect(savedLegacy.pin.pin).toBe(computeCertPin(p256_2.certDer));
            expect(savedLegacy.pin.pqKem).toBe(true);
            expect(savedLegacy.knownOrigins).toContain(boxB4Legacy.origin);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB4, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  retirePinKeyAndReplacePin: (input) =>
                    failWritesB4
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated initial retirePinKeyAndReplacePin failure",
                          }),
                        )
                      : real.retirePinKeyAndReplacePin(input),
                  savePin: (input) =>
                    failWritesB4
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated initial savePin failure",
                          }),
                        )
                      : real.savePin(input),
                  ensurePqPin: (input) =>
                    failWritesB4
                      ? Effect.fail(
                          new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                            reason: "storage_unavailable",
                            message: "Simulated ensurePqPin failure while locked",
                          }),
                        )
                      : real.ensurePqPin(input),
                }),
              }),
            ),
          );

          // 3. R15-B5: recoverPendingRollbacks preserves alternate PQ origins recorded via
          //    markPqKemRatcheted in both Case 2 (staged sibling) and Case 3 (baseline rollback).
          const dirB5 = path.join(rootDir, "r15-b5");
          const envB5Staged = EnvironmentId.make("env-r15-b5-staged");
          const envB5Base = EnvironmentId.make("env-r15-b5-base");
          const originBase = "http://127.0.0.1:41001";
          const originStaged = "http://127.0.0.1:41002";
          const originTop = "http://127.0.0.1:41003";
          const originAltPq = "http://127.0.0.1:41004";
          const stagedSession = AuthSessionId.make("sess-r15-b5-staged");
          const topSession = AuthSessionId.make("sess-r15-b5-top");
          const pin1Classical: StoredTlsPin = {
            alg: "p256",
            pin: computeCertPin(p256_1.certDer),
            certDerBase64: Buffer.from(p256_1.certDer).toString("base64"),
            pqKem: false,
          };
          const pin2Classical: StoredTlsPin = {
            alg: "p256",
            pin: computeCertPin(p256_2.certDer),
            certDerBase64: Buffer.from(p256_2.certDer).toString("base64"),
            pqKem: false,
          };
          yield* Effect.gen(function* () {
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            yield* store.savePin({
              environmentId: envB5Staged,
              entry: {
                pin: pin2Classical,
                sessionId: topSession,
                knownOrigins: [originTop],
                pendingRollback: {
                  claimId: "claim-staged-top",
                  baseline: { pin: pin1Classical, knownOrigins: [originBase] },
                  stagedBaselines: [
                    {
                      pin: pin1Classical,
                      sessionId: stagedSession,
                      knownOrigins: [originStaged],
                    },
                  ],
                },
              },
            });
            yield* store.savePin({
              environmentId: envB5Base,
              entry: {
                pin: pin2Classical,
                sessionId: topSession,
                knownOrigins: [originTop],
                pendingRollback: {
                  claimId: "claim-base-top",
                  baseline: { pin: pin1Classical, knownOrigins: [originBase] },
                },
              },
            });
            // Record alternate PQ origin while both entries have pendingRollback.
            expect(
              yield* store.markPqKemRatcheted({
                environmentId: envB5Staged,
                origins: [originAltPq],
              }),
            ).toBe(true);
            expect(
              yield* store.markPqKemRatcheted({
                environmentId: envB5Base,
                origins: [originAltPq],
              }),
            ).toBe(true);

            // Simulate crash recovery: stagedSession is committed for envB5Staged (Case 2),
            // nothing is committed for envB5Base (Case 3).
            yield* store.recoverPendingRollbacks({
              isSessionCommitted: (envId, sid) => envId === envB5Staged && sid === stagedSession,
            });

            const recoveredStaged = Option.getOrThrow(yield* store.getPin(envB5Staged));
            expect(recoveredStaged.pin.pqKem).toBe(true);
            expect(recoveredStaged.sessionId).toBe(stagedSession);
            expect(recoveredStaged.knownOrigins).toContain(originStaged);
            expect(recoveredStaged.knownOrigins).toContain(originAltPq);

            const recoveredBase = Option.getOrThrow(yield* store.getPin(envB5Base));
            expect(recoveredBase.pin.pqKem).toBe(true);
            expect(recoveredBase.pin.pin).toBe(pin1Classical.pin);
            expect(recoveredBase.knownOrigins).toContain(originBase);
            expect(recoveredBase.knownOrigins).toContain(originAltPq);
          }).pipe(Effect.provide(makeDesktopLayers(dirB5, { supportedAlgorithms: ["p256"] })));
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.live(
    "R15-B6, R15-B7: flushes PQ probes queued behind opLock during closeAll and blocks ensureForward started during a failing shutdown flush",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const rootDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-tls-r15-b67-" });
          const p256_1 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r15-67-1" });
          const p256_2 = generateSelfSignedTlsIdentity("p256", { commonName: "desktop-r15-67-2" });

          // 1. R15-B6: A completed hybrid PQ probe waiting for opLock when closeAll runs MUST
          //    still be recorded and flushed to disk by closeAll (not discarded).
          const dirB6 = path.join(rootDir, "r15-b6");
          const envB6 = EnvironmentId.make("env-r15-b6");
          const envB6Hold = EnvironmentId.make("env-r15-b6-hold");
          const codeB6 = "56789ABCDEFGHJKMXYZ2";
          const descEnteredB6 = Promise.withResolvers<void>();
          const releaseDescB6 = Promise.withResolvers<void>();
          const descSocketClosedB6 = Promise.withResolvers<void>();
          let gateDescB6 = false;
          const boxB6Classic = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB6,
                identities: [p256_1],
                pairingCode: codeB6,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
                onDescriptorRequest: async () => {
                  if (!gateDescB6) return;
                  descEnteredB6.resolve();
                  await releaseDescB6.promise;
                },
                onDescriptorSocketClosed: () => {
                  if (gateDescB6) descSocketClosedB6.resolve();
                },
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB6Pq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB6,
                identities: [p256_2],
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const proxyB6 = yield* Effect.acquireRelease(
            Effect.promise(async () => {
              const connected = Promise.withResolvers<void>();
              const release = Promise.withResolvers<void>();
              const sockets = new Set<NodeNet.Socket>();
              const srv = NodeNet.createServer((client) => {
                sockets.add(client);
                client.on("error", () => {});
                client.once("close", () => sockets.delete(client));
                connected.resolve();
                void release.promise.then(() => {
                  if (client.destroyed) return;
                  const upstream = NodeNet.connect({ host: "127.0.0.1", port: boxB6Pq.port });
                  sockets.add(upstream);
                  upstream.on("error", () => client.destroy());
                  upstream.once("close", () => sockets.delete(upstream));
                  client.pipe(upstream);
                  upstream.pipe(client);
                });
              });
              await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
              const port = (srv.address() as NodeNet.AddressInfo).port;
              return {
                origin: `http://127.0.0.1:${port}`,
                connected: connected.promise,
                release: () => release.resolve(),
                close: () => {
                  release.resolve();
                  for (const s of sockets) s.destroy();
                  return new Promise<void>((resolve) => srv.close(() => resolve()));
                },
              };
            }),
            (p) => Effect.promise(() => p.close()),
          );
          const holdEnteredB6 = yield* Deferred.make<void>();
          const releaseHoldB6 = yield* Deferred.make<void>();
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const store = yield* DesktopPinnedTlsStore.DesktopPinnedTlsStore;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB6Classic.origin,
              pairingCode: codeB6,
              expectedEnvironmentId: envB6,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot.forwardClaim!,
              pairingCode: codeB6,
            });
            const ensured = yield* forward.ensureForward({
              environmentId: envB6,
              remoteHttpBaseUrl: boxB6Classic.origin,
            });
            expect(Option.getOrThrow(yield* store.getPin(envB6)).pin.pqKem).toBe(false);

            // Open an active request through the classical forward so recordObservedPqForEnv
            // destroying its socket signals deterministically that the PQ probe completed pre-opLock.
            gateDescB6 = true;
            const canaryReq = Effect.tryPromise({
              try: () => rawHttpGet(ensured.localHttpBaseUrl, "/.well-known/t3/environment"),
              catch: (cause) => String(cause),
            }).pipe(Effect.ignore);
            const canaryFiber = yield* Effect.forkChild(canaryReq, { startImmediately: true });
            yield* Effect.promise(() => descEnteredB6.promise);

            // Start syncReportedPins({ viaTrustedHttps: true }) and pause its TLS probe in proxyB6
            // AFTER its initial opLock read, then hold opLock via envB6Hold.
            const syncFiber = yield* Effect.forkChild(
              forward.syncReportedPins({
                environmentId: envB6,
                remoteHttpBaseUrls: [proxyB6.origin],
                reportedPins: [{ alg: "p256", pin: computeCertPin(p256_2.certDer) }],
                viaTrustedHttps: true,
              }),
              { startImmediately: true },
            );
            yield* Effect.promise(() => proxyB6.connected);

            const holdFiber = yield* Effect.forkChild(
              forward
                .ensureForward({
                  environmentId: envB6Hold,
                  remoteHttpBaseUrl: boxB6Classic.origin,
                })
                .pipe(Effect.ignore),
              { startImmediately: true },
            );
            yield* Deferred.await(holdEnteredB6);

            // Release the PQ probe while opLock is held; wait deterministically until
            // recordObservedPqForEnv destroys the canary socket and enqueues pq-env pre-opLock.
            proxyB6.release();
            yield* Effect.promise(() => descSocketClosedB6.promise);

            // Trigger closeAll while opLock is still held -> bumps closeGeneration immediately so
            // syncReportedPins aborts after opLock, while closeAll flushes pq-env to disk!
            const closeFiber = yield* Effect.forkChild(forward.closeAll, {
              startImmediately: true,
            });
            yield* Effect.yieldNow;
            yield* Deferred.succeed(releaseHoldB6, undefined);
            yield* Fiber.join(holdFiber);
            yield* Fiber.join(closeFiber);
            expect(yield* Fiber.join(syncFiber)).toBeNull();
            releaseDescB6.resolve();
            yield* Fiber.join(canaryFiber);

            const persisted = Option.getOrThrow(yield* store.getPin(envB6));
            expect(persisted.pin.pqKem).toBe(true);
            expect(persisted.knownOrigins).toContain(proxyB6.origin);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB6, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  getPin: (environmentId) =>
                    environmentId === envB6Hold
                      ? Effect.gen(function* () {
                          yield* Deferred.succeed(holdEnteredB6, undefined);
                          yield* Deferred.await(releaseHoldB6);
                          return yield* real.getPin(environmentId);
                        })
                      : real.getPin(environmentId),
                }),
              }),
            ),
          );

          // 2. R15-B7: ensureForward arriving during a failing closeAll flush MUST NOT open a
          //    forward after closeAll fails (even if storage recovers right after closeAll fails).
          const dirB7 = path.join(rootDir, "r15-b7");
          const envB7Pq = EnvironmentId.make("env-r15-b7-pq");
          const envB7Open = EnvironmentId.make("env-r15-b7-open");
          const codeB7Pq = "6789ABCDEFGHJKMXYZ23";
          const codeB7Open = "789ABCDEFGHJKMXYZ234";
          const boxB7Classic = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB7Pq,
                identities: [p256_1],
                pairingCode: codeB7Pq,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB7Pq = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB7Pq,
                identities: [p256_2],
                pairingCode: codeB7Pq,
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          const boxB7Open = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockRemoteBox({
                environmentId: envB7Open,
                identities: [p256_1],
                pairingCode: codeB7Open,
                ecdhCurve: CLASSICAL_ECDH_CURVE,
              }),
            ),
            (b) => Effect.promise(() => b.close()),
          );
          let failRatchetB7 = false;
          let pauseNextRatchetB7 = false;
          const flushEnteredB7 = yield* Deferred.make<void>();
          const releaseFlushB7 = yield* Deferred.make<void>();
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const boot1 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB7Classic.origin,
              pairingCode: codeB7Pq,
              expectedEnvironmentId: envB7Pq,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot1.forwardClaim!,
              pairingCode: codeB7Pq,
            });
            const boot2 = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB7Open.origin,
              pairingCode: codeB7Open,
              expectedEnvironmentId: envB7Open,
              claimForward: false,
            });
            yield* forward.redeemPairing({
              forwardClaim: boot2.forwardClaim!,
              pairingCode: codeB7Open,
            });

            // Queue a failing PQ task for envB7Pq.
            failRatchetB7 = true;
            const bootPq = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: boxB7Pq.origin,
              pairingCode: codeB7Pq,
              expectedEnvironmentId: envB7Pq,
            });
            expect(yield* forward.finishForwardClaim(bootPq.forwardClaim!, false)).toBe(true);

            // Start closeAll and pause inside markPqKemRatcheted during flush.
            pauseNextRatchetB7 = true;
            const closeFiber = yield* Effect.forkChild(forward.closeAll, {
              startImmediately: true,
            });
            yield* Deferred.await(flushEnteredB7);

            // Start ensureForward for envB7Open while closeAll is mid-flush.
            const ensureFiber = yield* Effect.forkChild(
              forward.ensureForward({
                environmentId: envB7Open,
                remoteHttpBaseUrl: boxB7Open.origin,
              }),
              { startImmediately: true },
            );
            yield* Effect.yieldNow;

            // Fail closeAll's flush; ensureForward MUST fail (never open a listener across closeAll).
            yield* Deferred.succeed(releaseFlushB7, undefined);
            const closeErr = yield* Fiber.join(closeFiber).pipe(Effect.flip);
            expect(closeErr.reason).toBe("storage_unavailable");

            const ensureErr = yield* Fiber.join(ensureFiber).pipe(Effect.flip);
            expect(["connect_failed", "storage_unavailable"]).toContain(ensureErr.reason);
          }).pipe(
            Effect.provide(
              makeDesktopLayers(dirB7, {
                supportedAlgorithms: ["p256"],
                wrapStore: (real) => ({
                  ...real,
                  markPqKemRatcheted: (input) =>
                    Effect.gen(function* () {
                      if (pauseNextRatchetB7 && input.environmentId === envB7Pq) {
                        pauseNextRatchetB7 = false;
                        yield* Deferred.succeed(flushEnteredB7, undefined);
                        yield* Deferred.await(releaseFlushB7);
                      }
                      if (failRatchetB7 && input.environmentId === envB7Pq) {
                        return yield* new DesktopPinnedTlsStore.DesktopPinnedTlsStoreError({
                          reason: "storage_unavailable",
                          message: "Simulated failing flush during closeAll",
                        });
                      }
                      return yield* real.markPqKemRatcheted(input);
                    }),
                }),
              }),
            ),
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

          // Pair with the real OS user so the pin is saved, then open the forward with a
          // mismatched HostProcess.UserId to simulate a co-tenant OS user connecting to loopback.
          yield* Effect.gen(function* () {
            const forward = yield* DesktopPinnedTlsForward.DesktopPinnedTlsForward;
            const boot = yield* forward.bootstrapPairing({
              remoteHttpBaseUrl: server.origin,
              pairingCode: code,
              expectedEnvironmentId: envId,
              claimForward: false,
            });
            yield* forward.redeemPairing({ forwardClaim: boot.forwardClaim!, pairingCode: code });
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
