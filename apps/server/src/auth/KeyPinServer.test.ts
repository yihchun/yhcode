// oxlint-disable effecttsgo/node-builtin-import, effecttsgo/global-fetch-in-effect, effecttsgo/global-timers -- Integration tests bind real TLS/HTTP sockets and probe plain HTTP with fetch.
import {
  AUTH_KEY_PIN_PATH,
  AuthAccessReadScope,
  AuthEnvironmentBootstrapTokenType,
  AuthAccessTokenType,
  AuthTokenExchangeGrantType,
  LONG_LIVED_PAIRING_CODE_LENGTH,
  PAIRING_CODE_LENGTH,
} from "@t3tools/contracts/auth";
import { EnvironmentHttpApi } from "@t3tools/contracts/environmentHttp";
import {
  computeCertPin,
  computeKeyPinCodeId,
  computeKeyPinMac,
  decodePinKey,
  deriveKeyPinKey,
  encodeKeyPinNonce,
  extractCertSpkiAlgorithm,
  highestMutualTlsAlgorithm,
} from "@t3tools/shared/keyPin";
import {
  bootstrapKeyPin,
  CLASSICAL_ECDH_CURVE,
  createPinnedTlsContext,
  detectNodeTlsCapabilities,
  OPENSSL_HYBRID_PQ_ECDH_CURVE,
} from "@t3tools/shared/pinnedTlsClient";
import * as NetService from "@t3tools/shared/Net";
import * as NodeCrypto from "node:crypto";
import * as NodeHttp from "node:http";
import * as NodeNet from "node:net";
import * as NodeTls from "node:tls";
import * as NodeFileSystem from "@effect/platform-node/NodeFileSystem";
import * as NodeHttpServer from "@effect/platform-node/NodeHttpServer";
import * as NodeServices from "@effect/platform-node/NodeServices";
import * as NodeCryptoLayer from "@effect/platform-node/NodeCrypto";
import { describe, expect, it } from "@effect/vitest";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as HttpApi from "effect/http-api/HttpApi";
import * as HttpApiBuilder from "effect/http-api/HttpApiBuilder";
import * as HttpRouter from "effect/http/HttpRouter";
import * as HttpServer from "effect/http/HttpServer";
import * as HttpServerRequest from "effect/http/HttpServerRequest";
import * as HttpServerResponse from "effect/http/HttpServerResponse";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as TestClock from "effect/testing/TestClock";
import * as GlobalFlag from "effect/cli/GlobalFlag";

import * as RunningServer from "../cli/runningServer.ts";
import { withThreadTools } from "../cli/thread.ts";
import {
  makePersistedServerRuntimeState,
  persistServerRuntimeState,
} from "../serverRuntimeState.ts";

import * as CloudLink from "../cloud/CloudLink.ts";
import * as ServerConfig from "../config.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import * as AuthPairingLinks from "../persistence/AuthPairingLinks.ts";
import * as SqlitePersistence from "../persistence/Sqlite.ts";
import * as ManagedPolicy from "../policy/ManagedPolicy.ts";
import { requestUrl } from "../requestUrl.ts";
import { closeNonPrivateNetworkConnections } from "../startupAccess.ts";
import { attachTlsSniffer, getDirectTlsSocketInfo } from "../tlsSniffer.ts";
import * as EnvironmentAuth from "./EnvironmentAuth.ts";
import * as AuthHttp from "./http.ts";
import * as KeyPinHttp from "./keyPinHttp.ts";
import * as KeyPinService from "./KeyPinService.ts";
import * as McpOAuth from "./McpOAuth.ts";
import * as McpOAuthHttp from "./mcpOAuthHttp.ts";
import * as PairingGrantStore from "./PairingGrantStore.ts";
import * as ServerRecovery from "./ServerRecovery.ts";
import * as ServerSecretStore from "./ServerSecretStore.ts";
import * as ServerTlsIdentity from "./ServerTlsIdentity.ts";
import * as SessionStore from "./SessionStore.ts";
import * as ServerSettings from "../serverSettings.ts";

function makeTestConfigLayer(baseDir: string) {
  return ServerConfig.layerTest(baseDir, baseDir);
}

function makeTempDir() {
  return Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem;
    return yield* fs.makeTempDirectoryScoped({ prefix: "t3-keypin-test-" });
  }).pipe(Effect.provide(NodeFileSystem.layer));
}

function makeAuthServerStack(
  baseDir: string,
  options?: {
    readonly keyPinConfig?: KeyPinService.KeyPinServiceConfig;
    readonly extraRoutes?: Layer.Layer<never, never, HttpRouter.HttpRouter>;
    readonly onRequest?: (req: NodeHttp.IncomingMessage) => void;
  },
) {
  const platformLayer = Layer.mergeAll(NodeServices.layer, NodeCryptoLayer.layer);
  const configLayer = makeTestConfigLayer(baseDir).pipe(Layer.provideMerge(platformLayer));
  const secretsLayer = ServerSecretStore.layer.pipe(Layer.provideMerge(configLayer));
  const tlsIdentityLayer = ServerTlsIdentity.layer.pipe(Layer.provideMerge(secretsLayer));
  const settingsLayer = ServerSettings.layerTest().pipe(Layer.provideMerge(configLayer));
  const envLayer = ServerEnvironment.layer.pipe(
    Layer.provideMerge(secretsLayer),
    Layer.provideMerge(settingsLayer),
  );
  const sqliteLayer = SqlitePersistence.layerConfig.pipe(Layer.provideMerge(configLayer));
  const authLayer = EnvironmentAuth.layer.pipe(
    Layer.provideMerge(sqliteLayer),
    Layer.provideMerge(envLayer),
    Layer.provideMerge(secretsLayer),
    Layer.provideMerge(ManagedPolicy.layerTest()),
  );
  const keyPinLayer = (
    options?.keyPinConfig
      ? KeyPinService.layerWithConfig(options.keyPinConfig)
      : KeyPinService.layer
  ).pipe(Layer.provideMerge(authLayer), Layer.provideMerge(tlsIdentityLayer));

  const httpServerLayer = Layer.unwrap(
    Effect.gen(function* () {
      const tlsIdentity = yield* ServerTlsIdentity.ServerTlsIdentity;
      return NodeHttpServer.layer(
        () => {
          const server = NodeHttp.createServer();
          if (options?.onRequest !== undefined) {
            server.on("request", options.onRequest);
          }
          attachTlsSniffer(server, tlsIdentity.tlsOptions);
          return server;
        },
        { host: "127.0.0.1", port: 0, gracefulShutdownTimeout: 50 },
      );
    }),
  ).pipe(Layer.provideMerge(tlsIdentityLayer));

  const inspectUrlRoute = HttpRouter.add(
    "GET",
    "/__test/request-url",
    Effect.gen(function* () {
      const req = yield* HttpServerRequest.HttpServerRequest;
      const url = requestUrl(req);
      const tlsInfo = getDirectTlsSocketInfo(req);
      return yield* HttpServerResponse.json({
        url: Option.match(url, { onNone: () => null, onSome: (u) => u.href }),
        directTls: tlsInfo !== undefined,
        alg: tlsInfo?.alg ?? null,
        sessionReused: tlsInfo?.sessionReused ?? false,
      });
    }),
  );

  const testApi = HttpApi.make("environment")
    .add(EnvironmentHttpApi.groups.auth)
    .add(EnvironmentHttpApi.groups.mcpOAuth);

  const cloudLinkMock = Layer.mock(CloudLink.CloudLink)({
    linkState: () =>
      Effect.succeed({
        linked: false,
        cloudUserId: null,
        relayUrl: null,
        relayIssuer: null,
        publishAgentActivity: false,
      }),
  });

  const routes = Layer.mergeAll(
    HttpApiBuilder.layer(testApi).pipe(
      Layer.provide(AuthHttp.layer),
      Layer.provide(
        McpOAuthHttp.layer.pipe(
          Layer.provide(McpOAuth.layer),
          Layer.provide(settingsLayer),
          Layer.provide(cloudLinkMock),
        ),
      ),
      Layer.provide(AuthHttp.layerAuthenticatedAuth),
      Layer.provide(authLayer),
    ),
    KeyPinHttp.layer.pipe(Layer.provide(keyPinLayer)),
    inspectUrlRoute,
    ...(options?.extraRoutes ? [options.extraRoutes] : []),
  );

  const served = HttpRouter.serve(routes, { disableLogger: true }).pipe(
    Layer.provideMerge(httpServerLayer),
    Layer.provideMerge(keyPinLayer),
    Layer.provideMerge(authLayer),
    Layer.provideMerge(tlsIdentityLayer),
    Layer.provideMerge(envLayer),
    Layer.provideMerge(secretsLayer),
    Layer.provideMerge(sqliteLayer),
    Layer.provideMerge(configLayer),
  );

  return { served };
}

describe("Step 1 server: TLS 1.3 sniffer, key-pin, pinKey, code policy, and recovery", () => {
  it.live(
    "multiplexes plain HTTP and dual-cert PQ TLS 1.3, preserves http:// URLs, and handles split ClientHellos",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const dir = yield* makeTempDir();
          const { served } = makeAuthServerStack(dir);
          yield* Effect.gen(function* () {
            const httpServer = yield* HttpServer.HttpServer;
            const tlsIdentity = yield* ServerTlsIdentity.ServerTlsIdentity;
            const address = httpServer.address;
            if (typeof address === "string" || !("port" in address)) {
              throw new Error("Expected TCP server address");
            }
            const port = address.port;
            const baseUrl = `http://127.0.0.1:${port}`;

            // 1. Plain HTTP works unchanged on the same port.
            const plainRes = yield* Effect.promise(() => fetch(`${baseUrl}/__test/request-url`));
            expect(plainRes.status).toBe(200);
            const plainBody = (yield* Effect.promise(() => plainRes.json())) as {
              url: string;
              directTls: boolean;
            };
            expect(plainBody.url).toBe(`${baseUrl}/__test/request-url`);
            expect(plainBody.directTls).toBe(false);

            // 2. X-Forwarded-Proto: https still yields https:// for TLS-terminating proxies.
            const proxiedRes = yield* Effect.promise(() =>
              fetch(`${baseUrl}/__test/request-url`, {
                headers: { "x-forwarded-proto": "https" },
              }),
            );
            const proxiedBody = (yield* Effect.promise(() => proxiedRes.json())) as {
              url: string;
              directTls: boolean;
            };
            expect(proxiedBody.url).toBe(`https://127.0.0.1:${port}/__test/request-url`);
            expect(proxiedBody.directTls).toBe(false);

            // 3. Direct TLS 1.3 with ML-DSA-65 + hybrid PQ KEM preserves http:// URL invariant.
            expect(tlsIdentity.algorithms).toEqual(["ml-dsa-65", "p256"]);
            const mldsaPin = tlsIdentity.pins.find((p) => p.alg === "ml-dsa-65")!;
            const p256Pin = tlsIdentity.pins.find((p) => p.alg === "p256")!;

            // Verify TLS 1.2 is rejected.
            const tls12Rejected = yield* Effect.promise(
              () =>
                new Promise<boolean>((resolve) => {
                  const s = NodeTls.connect({
                    host: "127.0.0.1",
                    port,
                    minVersion: "TLSv1.2",
                    maxVersion: "TLSv1.2",
                    rejectUnauthorized: false,
                  });
                  s.once("secureConnect", () => {
                    s.destroy();
                    resolve(false);
                  });
                  s.once("error", () => {
                    s.destroy();
                    resolve(true);
                  });
                }),
            );
            expect(tls12Rejected).toBe(true);

            // Verify all 3 hybrid PQ KEM groups + AES-256-GCM on OpenSSL 3.5+, plus P-256 client fallback.
            for (const group of ["X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768"]) {
              const negotiated = yield* Effect.promise(
                () =>
                  new Promise<{
                    readonly group: string | undefined;
                    readonly cipher: string | undefined;
                    readonly alg: string | undefined;
                    readonly pin: string;
                  }>((resolve, reject) => {
                    const s = NodeTls.connect(
                      {
                        host: "127.0.0.1",
                        port,
                        minVersion: "TLSv1.3",
                        maxVersion: "TLSv1.3",
                        ecdhCurve: group,
                        rejectUnauthorized: false,
                      },
                      () => {
                        const raw = Uint8Array.from(s.getPeerCertificate(true).raw);
                        const eph = s.getEphemeralKeyInfo();
                        resolve({
                          group: eph && "name" in eph ? eph.name : undefined,
                          cipher: s.getCipher().name,
                          alg: extractCertSpkiAlgorithm(raw),
                          pin: computeCertPin(raw),
                        });
                        s.destroy();
                      },
                    );
                    s.once("error", reject);
                  }),
              );
              expect(negotiated.group).toBe(group);
              expect(negotiated.cipher).toBe("TLS_AES_256_GCM_SHA384");
              expect(negotiated.alg).toBe("ml-dsa-65");
              expect(negotiated.pin).toBe(mldsaPin.pin);
            }

            // P-256-only client gets P-256 certificate.
            const p256Negotiated = yield* Effect.promise(
              () =>
                new Promise<{ readonly alg: string | undefined; readonly pin: string }>(
                  (resolve, reject) => {
                    const s = NodeTls.connect(
                      {
                        host: "127.0.0.1",
                        port,
                        minVersion: "TLSv1.3",
                        maxVersion: "TLSv1.3",
                        sigalgs: "ecdsa_secp256r1_sha256",
                        rejectUnauthorized: false,
                      },
                      () => {
                        const raw = Uint8Array.from(s.getPeerCertificate(true).raw);
                        resolve({ alg: extractCertSpkiAlgorithm(raw), pin: computeCertPin(raw) });
                        s.destroy();
                      },
                    );
                    s.once("error", reject);
                  },
                ),
            );
            expect(p256Negotiated.alg).toBe("p256");
            expect(p256Negotiated.pin).toBe(p256Pin.pin);

            // Split X25519MLKEM768 ClientHello delivered 1 byte at a time via a local chunking proxy.
            const chunkProxy = NodeNet.createServer((clientSide) => {
              const upstream = NodeNet.connect({ host: "127.0.0.1", port });
              upstream.setNoDelay(true);
              let firstPacketSplit = false;
              clientSide.on("data", (data: Buffer) => {
                if (!firstPacketSplit) {
                  firstPacketSplit = true;
                  // Deliver byte 0 (0x16) first, then split the rest of the ~1.5 KB ClientHello.
                  upstream.write(data.subarray(0, 1));
                  setTimeout(() => {
                    let offset = 1;
                    while (offset < data.byteLength) {
                      const end = Math.min(offset + 64, data.byteLength);
                      upstream.write(data.subarray(offset, end));
                      offset = end;
                    }
                  }, 5);
                } else {
                  upstream.write(data);
                }
              });
              upstream.pipe(clientSide);
              clientSide.on("error", () => upstream.destroy());
              upstream.on("error", () => clientSide.destroy());
            });
            yield* Effect.promise(
              () => new Promise<void>((resolve) => chunkProxy.listen(0, "127.0.0.1", resolve)),
            );
            const proxyPort = (chunkProxy.address() as NodeNet.AddressInfo).port;
            try {
              const splitResult = yield* Effect.promise(
                () =>
                  new Promise<{ readonly url: string; readonly directTls: boolean }>(
                    (resolve, reject) => {
                      const tlsSocket = NodeTls.connect(
                        {
                          host: "127.0.0.1",
                          port: proxyPort,
                          minVersion: "TLSv1.3",
                          maxVersion: "TLSv1.3",
                          ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                          rejectUnauthorized: false,
                        },
                        () => {
                          tlsSocket.write(
                            `GET /__test/request-url HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`,
                          );
                        },
                      );
                      const chunks: Buffer[] = [];
                      tlsSocket.on("data", (c: Buffer) => chunks.push(c));
                      tlsSocket.on("end", () => {
                        const raw = Buffer.concat(chunks).toString("utf8");
                        const bodyStr = raw.slice(raw.indexOf("\r\n\r\n") + 4);
                        resolve(JSON.parse(bodyStr) as { url: string; directTls: boolean });
                      });
                      tlsSocket.on("error", reject);
                    },
                  ),
              );
              // Invariant: direct TLS keeps http:// URL.
              expect(splitResult.url).toBe(`${baseUrl}/__test/request-url`);
              expect(splitResult.directTls).toBe(true);
            } finally {
              yield* Effect.promise(
                () => new Promise<void>((resolve) => chunkProxy.close(() => resolve())),
              );
            }
          }).pipe(Effect.provide(served));
        }),
      ),
  );

  it.live(
    "answers key-pin for all 3 credential kinds, enforces 421/401/400, excludes 12-char codes, and issues pinKey only on direct TLS",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const dir = yield* makeTempDir();
          const { served } = makeAuthServerStack(dir);
          yield* Effect.gen(function* () {
            const httpServer = yield* HttpServer.HttpServer;
            const auth = yield* EnvironmentAuth.EnvironmentAuth;
            const pairingLinksRepo = yield* AuthPairingLinks.AuthPairingLinkRepository;
            const pairingGrants = yield* PairingGrantStore.PairingGrantStore;
            const serverEnv = yield* ServerEnvironment.ServerEnvironment;
            const expectedEnvId = yield* serverEnv.getEnvironmentId;
            const address = httpServer.address;
            if (typeof address === "string" || !("port" in address)) {
              throw new Error("Expected TCP server address");
            }
            const baseUrl = `http://127.0.0.1:${address.port}`;

            // 1. Default pairing code is 20 chars; >15m code is 28 chars; >30d is refused.
            const code20 = yield* auth.createPairingLink({ ttl: Duration.minutes(5) });
            expect(code20.credential.length).toBe(PAIRING_CODE_LENGTH);

            const code28 = yield* auth.createPairingLink({ ttl: Duration.hours(24) });
            expect(code28.credential.length).toBe(LONG_LIVED_PAIRING_CODE_LENGTH);

            const overCap = yield* Effect.flip(
              pairingGrants.issueOneTimeToken({ ttl: Duration.days(31) }),
            );
            expect(overCap._tag).toBe("PairingCredentialTtlExceededError");

            // 2. 421 on plain HTTP even with forged X-Forwarded-Proto: https.
            const nonce = encodeKeyPinNonce(Uint8Array.from(NodeCrypto.randomBytes(16)));
            const plain421 = yield* Effect.promise(() =>
              fetch(`${baseUrl}${AUTH_KEY_PIN_PATH}`, {
                method: "POST",
                headers: {
                  "content-type": "application/json",
                  "x-forwarded-proto": "https",
                },
                body: JSON.stringify({
                  v: 1,
                  nonce,
                  codeId: computeKeyPinCodeId(
                    code20.credential,
                    Uint8Array.from(NodeCrypto.randomBytes(16)),
                  ),
                }),
              }),
            );
            expect(plain421.status).toBe(421);

            // 3. 12-char legacy code stored in DB NEVER matches on key-pin.
            const now = yield* DateTime.now;
            yield* pairingLinksRepo.create({
              id: "legacy-12-id",
              credential: "Q8RZ3NWD5KTC",
              method: "one-time-token",
              scopes: ["orchestration:read"],
              subject: "one-time-token",
              label: "legacy",
              proofKeyThumbprint: null,
              createdAt: now,
              expiresAt: DateTime.add(now, { minutes: 10 }),
            });
            const legacyNonce = Uint8Array.from(NodeCrypto.randomBytes(16));
            const legacyStatus = yield* Effect.promise(
              () =>
                new Promise<number>((resolve, reject) => {
                  const s = NodeTls.connect(
                    { host: "127.0.0.1", port: address.port, rejectUnauthorized: false },
                    () => {
                      const body = JSON.stringify({
                        v: 1,
                        nonce: encodeKeyPinNonce(legacyNonce),
                        codeId: computeKeyPinCodeId("Q8RZ3NWD5KTC", legacyNonce),
                      });
                      s.write(
                        `POST ${AUTH_KEY_PIN_PATH} HTTP/1.1\r\nHost: 127.0.0.1:${address.port}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
                      );
                    },
                  );
                  let raw = "";
                  s.on("data", (d: Buffer) => {
                    raw += d.toString("utf8");
                  });
                  s.on("end", () => resolve(Number(raw.split(" ")[1])));
                  s.on("error", reject);
                }),
            );
            expect(legacyStatus).toBe(401);

            // 4. Bootstrap with 20-char dashed lowercase code -> ML-DSA-65 pin, does not consume code!
            const dashedLower = code20.credential.toLowerCase().replace(/(.{4})(?=.)/g, "$1-");
            const pinned = yield* bootstrapKeyPin({
              baseUrl,
              credential: { kind: "pairing-code", code: dashedLower },
              expectedEnvironmentId: expectedEnvId,
            });
            expect(pinned.environmentId).toBe(expectedEnvId);
            expect(pinned.pin.alg).toBe("ml-dsa-65");

            // Also verify P-256-only client receives P-256 cert with matching MAC over ["ml-dsa-65", "p256"].
            const pinnedP256 = yield* bootstrapKeyPin({
              baseUrl,
              credential: { kind: "pairing-code", code: code28.credential },
              supportedAlgorithms: ["p256"],
            });
            expect(pinnedP256.pin.alg).toBe("p256");
            expect(pinnedP256.serverAlgorithms).toEqual(["ml-dsa-65", "p256"]);

            // Server itself rejects a classical-only ECDHE client (mandatory hybrid PQ KEM).
            const classicalClientErr = yield* Effect.flip(
              bootstrapKeyPin({
                baseUrl,
                credential: { kind: "pairing-code", code: code28.credential },
                ecdhCurveOverride: CLASSICAL_ECDH_CURVE,
              }),
            );
            expect(classicalClientErr._tag).toBe("PinnedTlsError");
            expect(classicalClientErr.reason).toBe("tls_handshake_failed");

            // 5. Plain HTTP /oauth/token does NOT return pinKey (even with forged X-Forwarded-Proto).
            const plainExchangeRes = yield* Effect.promise(() =>
              fetch(`${baseUrl}/oauth/token`, {
                method: "POST",
                headers: {
                  "content-type": "application/x-www-form-urlencoded",
                  "x-forwarded-proto": "https",
                },
                body: new URLSearchParams({
                  grant_type: AuthTokenExchangeGrantType,
                  subject_token: code28.credential,
                  subject_token_type: AuthEnvironmentBootstrapTokenType,
                  requested_token_type: AuthAccessTokenType,
                }).toString(),
              }),
            );
            expect(plainExchangeRes.status).toBe(200);
            const plainTokenBody = (yield* Effect.promise(() => plainExchangeRes.json())) as {
              access_token: string;
              pinKey?: string;
            };
            expect(plainTokenBody.pinKey).toBeUndefined();

            // 6. Token-claims key-pin works for the pre-upgrade/unpinned token.
            const upgradedPin = yield* bootstrapKeyPin({
              baseUrl,
              credential: { kind: "token-claims", sessionToken: plainTokenBody.access_token },
            });
            expect(upgradedPin.pin.pin).toBe(pinned.pin.pin);

            // 7. Direct TLS /oauth/token returns a 256-bit pinKey, which authenticates sessionId key-pin!
            const ctx = createPinnedTlsContext(pinned.pin);
            try {
              const form = new URLSearchParams({
                grant_type: AuthTokenExchangeGrantType,
                subject_token: code20.credential,
                subject_token_type: AuthEnvironmentBootstrapTokenType,
                requested_token_type: AuthAccessTokenType,
              }).toString();
              const tlsExchangeRes = yield* ctx.httpClient.execute(
                HttpClientRequest.post(`${baseUrl}/oauth/token`).pipe(
                  HttpClientRequest.bodyUint8Array(
                    new TextEncoder().encode(form),
                    "application/x-www-form-urlencoded",
                  ),
                ),
              );
              expect(tlsExchangeRes.status).toBe(200);
              const tlsTokenBody = (yield* tlsExchangeRes.json) as {
                access_token: string;
                pinKey?: string;
              };
              expect(tlsTokenBody.pinKey).toBeDefined();
              expect(decodePinKey(tlsTokenBody.pinKey!)).toBeDefined();

              // Decode sessionId from access_token claims and verify pinKey authenticates key-pin!
              const claimsJson = Buffer.from(
                tlsTokenBody.access_token.split(".")[0]!,
                "base64url",
              ).toString("utf8");
              const sessionId = (JSON.parse(claimsJson) as { sid: string }).sid;

              const repinned = yield* bootstrapKeyPin({
                baseUrl,
                credential: {
                  kind: "pin-key",
                  sessionId: sessionId as never,
                  pinKey: tlsTokenBody.pinKey!,
                },
              });
              expect(repinned.environmentId).toBe(expectedEnvId);
              expect(repinned.pin.pin).toBe(pinned.pin.pin);

              // Consumed code20 now fails key-pin with 401.
              const consumedErr = yield* Effect.flip(
                bootstrapKeyPin({
                  baseUrl,
                  credential: { kind: "pairing-code", code: code20.credential },
                }),
              );
              expect(consumedErr.reason).toBe("credential_rejected");

              // Revoked session fails both sessionId and tokenClaims key-pin with 401.
              yield* auth.revokeSession(sessionId as never);
              const revokedSessionErr = yield* Effect.flip(
                bootstrapKeyPin({
                  baseUrl,
                  credential: {
                    kind: "pin-key",
                    sessionId: sessionId as never,
                    pinKey: tlsTokenBody.pinKey!,
                  },
                }),
              );
              expect(revokedSessionErr.reason).toBe("credential_rejected");

              const revokedTokenErr = yield* Effect.flip(
                bootstrapKeyPin({
                  baseUrl,
                  credential: { kind: "token-claims", sessionToken: tlsTokenBody.access_token },
                }),
              );
              expect(revokedTokenErr.reason).toBe("credential_rejected");
            } finally {
              ctx.destroy();
            }
          }).pipe(Effect.provide(served));
        }),
      ),
  );

  it.effect(
    "enforces per-address key-pin rate limits with a separate bounded loopback bucket",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const dir = yield* makeTempDir();
          const platformLayer = Layer.mergeAll(NodeServices.layer, NodeCryptoLayer.layer);
          const configLayer = makeTestConfigLayer(dir).pipe(Layer.provideMerge(platformLayer));
          const secretsLayer = ServerSecretStore.layer.pipe(Layer.provideMerge(configLayer));
          const tlsIdentityLayer = ServerTlsIdentity.layer.pipe(Layer.provideMerge(secretsLayer));
          const settingsLayer = ServerSettings.layerTest().pipe(Layer.provideMerge(configLayer));
          const envLayer = ServerEnvironment.layer.pipe(
            Layer.provideMerge(secretsLayer),
            Layer.provideMerge(settingsLayer),
          );
          const sqliteLayer = SqlitePersistence.layerConfig.pipe(Layer.provideMerge(configLayer));
          const authLayer = EnvironmentAuth.layer.pipe(
            Layer.provideMerge(sqliteLayer),
            Layer.provideMerge(envLayer),
            Layer.provideMerge(secretsLayer),
            Layer.provideMerge(ManagedPolicy.layerTest()),
          );
          const keyPinLayer = KeyPinService.layerWithConfig({
            rateLimitMaxRequests: 2,
            loopbackRateLimitMaxRequests: 6,
            rateLimitWindowMs: 60_000,
          }).pipe(Layer.provideMerge(authLayer), Layer.provideMerge(tlsIdentityLayer));

          yield* Effect.gen(function* () {
            const auth = yield* EnvironmentAuth.EnvironmentAuth;
            const keyPin = yield* KeyPinService.KeyPinService;
            const tlsIdentity = yield* ServerTlsIdentity.ServerTlsIdentity;
            const code = yield* auth.createPairingLink({});
            const certPin = tlsIdentity.pins[0]!.pin;

            const makeParsed = () => {
              const nonceBytes = Uint8Array.from(NodeCrypto.randomBytes(16));
              return {
                selector: "codeId" as const,
                nonceBytes,
                codeId: computeKeyPinCodeId(code.credential, nonceBytes),
              };
            };

            // Remote LAN address hits rate limit on 3rd attempt within 60s.
            yield* keyPin.answer({ parsed: makeParsed(), certPin, remoteAddress: "192.168.1.50" });
            yield* keyPin.answer({ parsed: makeParsed(), certPin, remoteAddress: "192.168.1.50" });
            const limited = yield* Effect.flip(
              keyPin.answer({ parsed: makeParsed(), certPin, remoteAddress: "192.168.1.50" }),
            );
            expect(limited._tag).toBe("KeyPinRateLimitedError");

            // Loopback shares a higher-ceiling bucket across IPv4/IPv6 loopback spellings (for ssh -L)
            // and still enforces its ceiling against local co-tenant abuse.
            for (let i = 0; i < 2; i += 1) {
              yield* keyPin.answer({ parsed: makeParsed(), certPin, remoteAddress: "127.0.0.1" });
              yield* keyPin.answer({ parsed: makeParsed(), certPin, remoteAddress: "::1" });
              yield* keyPin.answer({
                parsed: makeParsed(),
                certPin,
                remoteAddress: "::ffff:127.0.0.1",
              });
            }
            const loopbackLimited = yield* Effect.flip(
              keyPin.answer({ parsed: makeParsed(), certPin, remoteAddress: "127.0.0.2" }),
            );
            expect(loopbackLimited._tag).toBe("KeyPinRateLimitedError");

            // Advancing TestClock past the window clears both the LAN and loopback buckets.
            yield* TestClock.adjust(Duration.seconds(61));
            yield* keyPin.answer({ parsed: makeParsed(), certPin, remoteAddress: "192.168.1.50" });
            yield* keyPin.answer({ parsed: makeParsed(), certPin, remoteAddress: "127.0.0.1" });
          }).pipe(Effect.provide(keyPinLayer));
        }),
      ),
  );

  it.effect(
    "parseKeyPinBody rejects malformed, oversized, wrong-version, wrong-nonce, and multi-selector payloads",
    () =>
      Effect.sync(() => {
        const validNonce = encodeKeyPinNonce(Uint8Array.from(NodeCrypto.randomBytes(16)));
        const enc = (obj: unknown) => new TextEncoder().encode(JSON.stringify(obj));

        expect(
          KeyPinService.parseKeyPinBody(enc({ v: 1, nonce: validNonce, codeId: "abc" })),
        ).toBeDefined();
        expect(
          KeyPinService.parseKeyPinBody(enc({ v: 2, nonce: validNonce, codeId: "abc" })),
        ).toBeUndefined();
        expect(
          KeyPinService.parseKeyPinBody(enc({ v: 1, nonce: "too-short", codeId: "abc" })),
        ).toBeUndefined();
        expect(
          KeyPinService.parseKeyPinBody(
            enc({ v: 1, nonce: validNonce, codeId: "abc", sessionId: "s1" }),
          ),
        ).toBeUndefined();
        expect(
          KeyPinService.parseKeyPinBody(
            enc({ v: 1, nonce: validNonce, codeId: "abc", extra: true }),
          ),
        ).toBeUndefined();
        expect(
          KeyPinService.parseKeyPinBody(enc({ v: 1, nonce: validNonce, tokenClaims: "a.b" })),
        ).toBeUndefined();
        expect(
          KeyPinService.parseKeyPinBody(
            new Uint8Array(KeyPinService.KEY_PIN_MAX_BODY_BYTES + 1).fill(0x20),
          ),
        ).toBeUndefined();
        expect(
          KeyPinService.parseKeyPinBody(new TextEncoder().encode("{bad json")),
        ).toBeUndefined();
      }),
  );

  it.live("private-network filter runs before TLS sniffer and drops non-private connections", () =>
    Effect.scoped(
      Effect.gen(function* () {
        const dir = yield* makeTempDir();
        const platformLayer = Layer.mergeAll(NodeServices.layer, NodeCryptoLayer.layer);
        const configLayer = makeTestConfigLayer(dir).pipe(Layer.provideMerge(platformLayer));
        const identity = yield* ServerTlsIdentity.make.pipe(
          Effect.provide(ServerSecretStore.layer.pipe(Layer.provide(configLayer))),
        );

        const server = NodeHttp.createServer();
        attachTlsSniffer(server, identity.tlsOptions);
        yield* closeNonPrivateNetworkConnections(server);

        const fakePublicSocket = new NodeNet.Socket();
        Object.defineProperty(fakePublicSocket, "localAddress", { value: "192.168.1.10" });
        Object.defineProperty(fakePublicSocket, "remoteAddress", { value: "203.0.113.42" });
        server.emit("connection", fakePublicSocket);
        expect(fakePublicSocket.destroyed).toBe(true);
        server.close();
      }),
    ),
  );

  it.live(
    "offline recovery revokes all codes, rotates signing secret and TLS certs, and preserves T3 Connect keys",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const dir = yield* makeTempDir();
          const platformLayer = Layer.mergeAll(NodeServices.layer, NodeCryptoLayer.layer);
          const baseLayer = makeTestConfigLayer(dir).pipe(Layer.provideMerge(platformLayer));
          const makeRuntimeLayer = () => {
            const secrets = ServerSecretStore.layer.pipe(Layer.provideMerge(baseLayer));
            const sqlite = SqlitePersistence.layerConfig.pipe(Layer.provideMerge(baseLayer));
            const settings = ServerSettings.layerTest().pipe(Layer.provideMerge(baseLayer));
            const env = ServerEnvironment.layer.pipe(
              Layer.provideMerge(secrets),
              Layer.provideMerge(settings),
            );
            const tls = ServerTlsIdentity.layer.pipe(Layer.provideMerge(secrets));
            const auth = EnvironmentAuth.layer.pipe(
              Layer.provideMerge(sqlite),
              Layer.provideMerge(env),
              Layer.provideMerge(secrets),
              Layer.provideMerge(ManagedPolicy.layerTest()),
            );
            return Layer.mergeAll(auth, tls, secrets, baseLayer);
          };

          // Phase 1: create code, session, TLS identity, and simulated T3 Connect key.
          const before = yield* Effect.gen(function* () {
            const auth = yield* EnvironmentAuth.EnvironmentAuth;
            const tls = yield* ServerTlsIdentity.ServerTlsIdentity;
            const secrets = yield* ServerSecretStore.ServerSecretStore;
            const sessions = yield* SessionStore.SessionStore;

            const connectKey = Uint8Array.from({ length: 32 }, (_, i) => 0xa0 + i);
            yield* secrets.set("cloud-link-ed25519-key-pair", connectKey);

            const code = yield* auth.createPairingLink({ label: "before-recovery" });
            const session = yield* auth.issueSession({ label: "existing" });
            const pinKey = yield* sessions.derivePinKeyForIssuedSession(session.sessionId);
            return {
              code: code.credential,
              token: session.token,
              sessionId: session.sessionId,
              pinKey,
              pins: tls.pins,
              connectKey,
            };
          }).pipe(Effect.provide(makeRuntimeLayer()));

          // Phase 2: run offline recovery.
          const recovered = yield* ServerRecovery.recoverOffline().pipe(
            Effect.provide(makeRuntimeLayer()),
          );
          expect(recovered.revokedPairingLinks).toBeGreaterThanOrEqual(1);
          expect(recovered.rotatedSigningSecret).toBe(true);
          expect(recovered.p256Pin).not.toBe(before.pins.find((p) => p.alg === "p256")?.pin);
          expect(recovered.mlDsa65Pin).not.toBe(
            before.pins.find((p) => p.alg === "ml-dsa-65")?.pin,
          );

          // Phase 3: fresh startup after recovery rejects old code, old session token, old pinKey,
          // presents new TLS pins, and preserves the T3 Connect secret.
          yield* Effect.gen(function* () {
            const auth = yield* EnvironmentAuth.EnvironmentAuth;
            const tls = yield* ServerTlsIdentity.ServerTlsIdentity;
            const secrets = yield* ServerSecretStore.ServerSecretStore;
            const sessions = yield* SessionStore.SessionStore;

            // T3 Connect key preserved verbatim.
            const connectKeyAfter = yield* secrets.get("cloud-link-ed25519-key-pair");
            expect(Option.getOrUndefined(connectKeyAfter)).toEqual(before.connectKey);

            // New TLS pins loaded.
            expect(tls.pins.find((p) => p.alg === "p256")?.pin).toBe(recovered.p256Pin);
            expect(tls.pins.find((p) => p.alg === "ml-dsa-65")?.pin).toBe(recovered.mlDsa65Pin);

            // Old pairing code revoked.
            const codeErr = yield* Effect.flip(
              auth.exchangeBootstrapCredentialForAccessToken(before.code, undefined, {
                deviceType: "unknown",
              }),
            );
            expect(codeErr._tag).toBe("ServerAuthInvalidCredentialError");

            // Old session token signature invalid under rotated signing secret.
            const verifyErr = yield* Effect.flip(sessions.verify(before.token));
            expect(verifyErr._tag).toBe("InvalidSessionTokenSignatureError");

            // Old pinKey no longer matches the new derived pinKey.
            const newPinKeyAfter = yield* sessions.deriveActiveSessionPinKey(before.sessionId);
            if (Option.isSome(newPinKeyAfter)) {
              const nonce = Uint8Array.from(NodeCrypto.randomBytes(16));
              const oldMac = computeKeyPinMac({
                key: deriveKeyPinKey(decodePinKey(before.pinKey)!, nonce),
                environmentId: "env",
                pin: recovered.p256Pin,
                algorithms: tls.algorithms,
              });
              const newMac = computeKeyPinMac({
                key: deriveKeyPinKey(newPinKeyAfter.value, nonce),
                environmentId: "env",
                pin: recovered.p256Pin,
                algorithms: tls.algorithms,
              });
              expect(oldMac).not.toBe(newMac);
            }

            // Fresh pairing code still works after recovery.
            const freshCode = yield* auth.createPairingLink({ label: "after-recovery" });
            const freshToken = yield* auth.exchangeBootstrapCredentialForAccessToken(
              freshCode.credential,
              undefined,
              { deviceType: "unknown" },
              { directTls: true },
            );
            expect(freshToken.pinKey).toBeDefined();
          }).pipe(Effect.provide(makeRuntimeLayer()));
        }),
      ),
  );

  it.live(
    "issues pinKey on /oauth/mcp/token only over direct TLS, rejects resumed TLS on key-pin, enforces concurrency cap, and survives malformed sniffer inputs",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const baseDir = yield* makeTempDir();
          const { served } = makeAuthServerStack(baseDir, {
            keyPinConfig: { maxConcurrent: 1 },
          });

          yield* Effect.gen(function* () {
            const auth = yield* EnvironmentAuth.EnvironmentAuth;
            const server = yield* HttpServer.HttpServer;
            const address = server.address;
            if (address._tag === "UnixPathAddress") throw new Error("expected TCP address");
            const port = address.port;
            const baseUrl = `http://127.0.0.1:${port}`;

            // 1. /oauth/mcp/token: direct TLS gets pinKey; plain HTTP + X-Forwarded-Proto gets no pinKey.
            const bootstrapCode = yield* auth.createPairingLink({ label: "pin-setup" });
            const bootstrapped = yield* bootstrapKeyPin({
              baseUrl,
              credential: { kind: "pairing-code", code: bootstrapCode.credential },
            });
            const pinnedCtx = createPinnedTlsContext(bootstrapped.pin);
            yield* Effect.addFinalizer(() => Effect.sync(() => pinnedCtx.destroy()));

            const runMcpFlow = (usePinnedTls: boolean, extraHeaders?: Record<string, string>) =>
              Effect.gen(function* () {
                const pairing = yield* auth.createPairingLink({
                  label: "mcp-direct-tls-test",
                });
                const verifier = NodeCrypto.randomBytes(32).toString("base64url");
                const challenge = NodeCrypto.createHash("sha256")
                  .update(verifier)
                  .digest("base64url");
                const redirectUri = "http://127.0.0.1:41234/callback";

                const postJson = (path: string, body: unknown) =>
                  usePinnedTls
                    ? pinnedCtx.httpClient
                        .execute(
                          HttpClientRequest.post(`${baseUrl}${path}`).pipe(
                            HttpClientRequest.setHeaders(extraHeaders ?? {}),
                            HttpClientRequest.bodyJsonUnsafe(body),
                          ),
                        )
                        .pipe(Effect.flatMap((r) => r.json))
                    : Effect.promise(() =>
                        fetch(`${baseUrl}${path}`, {
                          method: "POST",
                          headers: {
                            "content-type": "application/json",
                            connection: "close",
                            ...extraHeaders,
                          },
                          body: JSON.stringify(body),
                        }).then((r) => r.json()),
                      );

                const reg = (yield* postJson("/oauth/mcp/register", {
                  client_name: "Test MCP Client",
                  redirect_uris: [redirectUri],
                  token_endpoint_auth_method: "none",
                })) as { client_id: string };

                const resource = `${
                  !usePinnedTls && extraHeaders?.["x-forwarded-proto"] === "https"
                    ? baseUrl.replace("http://", "https://")
                    : baseUrl
                }/mcp`;
                const approval = (yield* postJson("/oauth/mcp/decision", {
                  authorization: {
                    response_type: "code",
                    client_id: reg.client_id,
                    redirect_uri: redirectUri,
                    code_challenge: challenge,
                    code_challenge_method: "S256",
                    state: "test-state",
                    resource,
                  },
                  decision: {
                    _tag: "pairing-code",
                    access: "auto",
                    code: pairing.credential,
                  },
                })) as { redirectTo: string };

                const authCode = new URL(approval.redirectTo).searchParams.get("code")!;
                const form = new URLSearchParams({
                  grant_type: "authorization_code",
                  code: authCode,
                  redirect_uri: redirectUri,
                  client_id: reg.client_id,
                  code_verifier: verifier,
                  resource,
                }).toString();

                const tokenJson = (
                  usePinnedTls
                    ? yield* pinnedCtx.httpClient
                        .execute(
                          HttpClientRequest.post(`${baseUrl}/oauth/mcp/token`).pipe(
                            HttpClientRequest.bodyUint8Array(
                              new TextEncoder().encode(form),
                              "application/x-www-form-urlencoded",
                            ),
                          ),
                        )
                        .pipe(Effect.flatMap((r) => r.json))
                    : yield* Effect.promise(() =>
                        fetch(`${baseUrl}/oauth/mcp/token`, {
                          method: "POST",
                          headers: {
                            "content-type": "application/x-www-form-urlencoded",
                            connection: "close",
                            ...extraHeaders,
                          },
                          body: form,
                        }).then((r) => r.json()),
                      )
                ) as { access_token?: string; pinKey?: string };
                return tokenJson;
              });

            const mcpOverTls = yield* runMcpFlow(true);
            expect(mcpOverTls.access_token).toBeDefined();
            expect(mcpOverTls.pinKey).toBeDefined();

            const mcpOverPlain = yield* runMcpFlow(false, { "x-forwarded-proto": "https" });
            expect(mcpOverPlain.access_token).toBeDefined();
            expect(mcpOverPlain.pinKey).toBeUndefined();

            // 2. Resumed TLS 1.3 session is rejected with HTTP 421 on /api/auth/key-pin.
            const resumedStatus = yield* Effect.promise(
              () =>
                new Promise<number>((resolve, reject) => {
                  let ticket: Buffer | undefined;
                  const first = NodeTls.connect({
                    host: "127.0.0.1",
                    port,
                    minVersion: "TLSv1.3",
                    maxVersion: "TLSv1.3",
                    rejectUnauthorized: false,
                    ALPNProtocols: ["http/1.1"],
                  });
                  first.once("error", reject);
                  first.once("secureConnect", () => {
                    first.resume();
                    first.write(
                      `GET /.well-known/t3/environment HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`,
                    );
                  });
                  first.on("session", (sess) => {
                    if (ticket !== undefined) return;
                    ticket = sess;
                    first.destroy();
                    const second = NodeTls.connect({
                      host: "127.0.0.1",
                      port,
                      minVersion: "TLSv1.3",
                      maxVersion: "TLSv1.3",
                      rejectUnauthorized: false,
                      ALPNProtocols: ["http/1.1"],
                      session: ticket,
                    });
                    second.once("error", reject);
                    second.once("secureConnect", () => {
                      if (!second.isSessionReused()) {
                        second.destroy();
                        reject(new Error("Expected TLS 1.3 session resumption"));
                        return;
                      }
                      const nonce = encodeKeyPinNonce(Uint8Array.from(NodeCrypto.randomBytes(16)));
                      const body = JSON.stringify({ v: 1, nonce, codeId: "abc" });
                      second.write(
                        `POST ${AUTH_KEY_PIN_PATH} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
                      );
                      let buf = "";
                      second.on("data", (chunk: Buffer) => {
                        buf += chunk.toString("utf8");
                      });
                      second.on("end", () => {
                        const match = /^HTTP\/1\.1 (\d+)/.exec(buf);
                        resolve(match ? Number.parseInt(match[1]!, 10) : 0);
                      });
                    });
                  });
                }),
            );
            expect(resumedStatus).toBe(421);

            // 3. Malformed / fuzzed sniffer inputs never crash the listener or block valid requests.
            yield* Effect.promise(async () => {
              const sendRaw = (chunks: ReadonlyArray<Buffer>) =>
                new Promise<void>((resolve) => {
                  const sock = NodeNet.connect({ host: "127.0.0.1", port }, () => {
                    sock.resume();
                    for (const chunk of chunks) sock.write(chunk);
                    sock.end();
                  });
                  sock.on("error", () => resolve());
                  sock.on("close", () => resolve());
                });
              await sendRaw([]); // immediate 0-byte close
              await sendRaw([Buffer.from([0x16])]); // truncated 1-byte TLS record header
              await sendRaw([Buffer.from([0x16, 0x03, 0x01, 0x00, 0x05, 0xff, 0xff])]); // bogus TLS record
              await sendRaw([Buffer.from([0x00, 0xde, 0xad, 0xbe, 0xef])]); // non-TLS garbage
            });

            // Listener remains completely healthy after fuzzing.
            const healthyRes = yield* pinnedCtx.httpClient.get(`${baseUrl}/__test/request-url`);
            expect(healthyRes.status).toBe(200);
          }).pipe(Effect.provide(served));

          // 4. Global concurrency cap (maxConcurrent: 1) returns KeyPinRateLimitedError on concurrent call.
          const entered = yield* Deferred.make<void>();
          const release = yield* Deferred.make<void>();
          const blockedPairingStore = Layer.mock(PairingGrantStore.PairingGrantStore)({
            listActivePinCredentials: () =>
              Deferred.succeed(entered, undefined).pipe(
                Effect.andThen(Deferred.await(release)),
                Effect.as([]),
              ),
          });
          const keyPinContext = yield* KeyPinService.layerWithConfig({ maxConcurrent: 1 }).pipe(
            Layer.provide(blockedPairingStore),
            Layer.provide(
              Layer.mock(SessionStore.SessionStore)({
                cookieName: "t3-session",
                legacyCookieName: undefined,
              }),
            ),
            Layer.provide(
              Layer.mock(ServerEnvironment.ServerEnvironment)({
                getEnvironmentId: Effect.succeed("env-cap-test" as never),
              }),
            ),
            Layer.provide(
              Layer.mock(ServerTlsIdentity.ServerTlsIdentity)({
                algorithms: ["ml-dsa-65", "p256"],
                pins: [],
                identities: [],
                tlsOptions: {},
              }),
            ),
            Layer.build,
          );
          const kp = Context.get(keyPinContext, KeyPinService.KeyPinService);
          const parsed = KeyPinService.parseKeyPinBody(
            new TextEncoder().encode(
              JSON.stringify({
                v: 1,
                nonce: encodeKeyPinNonce(Uint8Array.from(NodeCrypto.randomBytes(16))),
                codeId: "abc",
              }),
            ),
          )!;
          const firstCall = yield* kp
            .answer({ parsed, certPin: "sha256:test", remoteAddress: "127.0.0.1" })
            .pipe(Effect.result, Effect.forkScoped);
          yield* Deferred.await(entered);
          const secondErr = yield* kp
            .answer({ parsed, certPin: "sha256:test", remoteAddress: "127.0.0.1" })
            .pipe(Effect.flip);
          expect(secondErr._tag).toBe("KeyPinRateLimitedError");
          yield* Deferred.succeed(release, undefined);
          const firstRes = yield* Fiber.join(firstCall);
          expect(firstRes._tag).toBe("Failure");

          // 5. Recovery fails loudly if ML-DSA-65 is unavailable and removing the old key errors.
          const failingRemoveStore = Layer.mock(ServerSecretStore.ServerSecretStore)({
            set: () => Effect.void,
            remove: () =>
              Effect.fail(
                new ServerSecretStore.SecretStoreRemoveError({
                  resource: "tls-identity-mldsa65",
                  cause: new Error("EACCES"),
                }),
              ),
          });
          const removeErr = yield* ServerTlsIdentity.rotateServerTlsIdentities({
            allowMlDsa: false,
          }).pipe(Effect.provide(failingRemoveStore), Effect.flip);
          expect(removeErr._tag).toBe("ServerTlsIdentityLoadError");
        }),
      ),
  );

  it.live(
    "RunningServer.serverClient pins the local server TLS identity and sends zero tokens to a plain-HTTP squatter",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const dir = yield* makeTempDir();
          const platformLayer = Layer.mergeAll(
            NodeServices.layer,
            NodeCryptoLayer.layer,
            FetchHttpClient.layer,
          );
          const configLayer = makeTestConfigLayer(dir).pipe(Layer.provideMerge(platformLayer));
          const secretsLayer = ServerSecretStore.layer.pipe(Layer.provideMerge(configLayer));
          const tlsIdentityLayer = ServerTlsIdentity.layer.pipe(Layer.provideMerge(secretsLayer));
          const settingsLayer = ServerSettings.layerTest().pipe(Layer.provideMerge(configLayer));
          const envLayer = ServerEnvironment.layer.pipe(
            Layer.provideMerge(secretsLayer),
            Layer.provideMerge(settingsLayer),
          );
          const sqliteLayer = SqlitePersistence.layerConfig.pipe(Layer.provideMerge(configLayer));
          const authLayer = EnvironmentAuth.layer.pipe(
            Layer.provideMerge(sqliteLayer),
            Layer.provideMerge(envLayer),
            Layer.provideMerge(secretsLayer),
            Layer.provideMerge(ManagedPolicy.layerTest()),
          );

          const fullLayer = Layer.mergeAll(authLayer, tlsIdentityLayer);
          yield* Effect.scoped(
            Effect.gen(function* () {
              const tlsIdentity = yield* ServerTlsIdentity.ServerTlsIdentity;
              let receivedAuthHeader: string | undefined;
              const squatter = yield* Effect.acquireRelease(
                Effect.promise(async () => {
                  const srv = NodeHttp.createServer((req, res) => {
                    receivedAuthHeader = req.headers.authorization;
                    res.writeHead(200, { "content-type": "application/json" });
                    res.end("{}");
                  });
                  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
                  return srv;
                }),
                (srv) =>
                  Effect.promise(() => new Promise<void>((resolve) => srv.close(() => resolve()))),
              );
              const squatterPort = (squatter.address() as NodeNet.AddressInfo).port;
              const client = yield* RunningServer.serverClient(
                `http://127.0.0.1:${squatterPort}`,
                [AuthAccessReadScope],
                { tlsAlgorithms: tlsIdentity.algorithms },
              );
              const err = yield* client.auth.session({ headers: {} }).pipe(Effect.flip);
              expect(err).toBeDefined();
              expect(receivedAuthHeader).toBeUndefined();
            }),
          ).pipe(Effect.provide(fullLayer));
        }),
      ),
  );

  it.live(
    "RunningServer.changeState and serverClient succeed over pinned TLS using persisted server-runtime.json and fail closed when TLS identity is unavailable",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const dir = yield* makeTempDir();
          const observedTls: Array<{ readonly directTls: boolean; readonly alg: string | null }> =
            [];
          const { served } = makeAuthServerStack(dir, {
            onRequest: (req) => {
              if (req.url?.startsWith("/api/auth/session")) {
                const isTls = req.socket instanceof NodeTls.TLSSocket && req.socket.encrypted;
                const cert = isTls ? (req.socket as NodeTls.TLSSocket).getCertificate() : undefined;
                const alg =
                  cert !== null &&
                  cert !== undefined &&
                  typeof cert === "object" &&
                  "raw" in cert &&
                  Buffer.isBuffer(cert.raw)
                    ? (extractCertSpkiAlgorithm(Uint8Array.from(cert.raw)) ?? null)
                    : null;
                observedTls.push({ directTls: isTls, alg });
              }
            },
          });

          yield* Effect.gen(function* () {
            const server = yield* HttpServer.HttpServer;
            const config = yield* ServerConfig.ServerConfig;
            const tlsIdentity = yield* ServerTlsIdentity.ServerTlsIdentity;
            const addr = server.address;
            if (typeof addr === "string" || !("port" in addr)) {
              throw new Error("Expected TCP address");
            }
            const expectedAlg = highestMutualTlsAlgorithm(
              detectNodeTlsCapabilities().supportedAlgorithms,
              tlsIdentity.algorithms,
            );

            // 1. Positive dual-cert / highest-mutual-algorithm test through RunningServer.changeState
            //    reading persisted server-runtime.json.
            yield* persistServerRuntimeState({
              path: config.serverRuntimeStatePath,
              state: yield* makePersistedServerRuntimeState({
                config: { host: "127.0.0.1", devUrl: undefined },
                port: addr.port,
                tlsAlgorithms: tlsIdentity.algorithms,
              }),
            });
            const session = yield* RunningServer.changeState({
              scopes: [AuthAccessReadScope],
              viaServer: (client) => client.auth.session({ headers: {} }),
              locally: Effect.die("changeState must route through the running TLS server"),
            }).pipe(Effect.provide(FetchHttpClient.layer));
            expect(session.authenticated).toBe(true);
            expect(observedTls.at(-1)).toEqual({
              directTls: true,
              alg: expectedAlg ?? null,
            });

            // 2. Positive P-256-only selection when server advertises ["p256"].
            const p256Session = yield* Effect.scoped(
              RunningServer.serverClient(`http://127.0.0.1:${addr.port}`, [AuthAccessReadScope], {
                tlsAlgorithms: ["p256"],
              }).pipe(
                Effect.flatMap((client) => client.auth.session({ headers: {} })),
                Effect.provide(FetchHttpClient.layer),
              ),
            );
            expect(p256Session.authenticated).toBe(true);
            expect(observedTls.at(-1)).toEqual({ directTls: true, alg: "p256" });

            // 3. Legacy server-runtime.json without tlsAlgorithms pins the strongest stored cert when present.
            yield* persistServerRuntimeState({
              path: config.serverRuntimeStatePath,
              state: yield* makePersistedServerRuntimeState({
                config: { host: "127.0.0.1", devUrl: undefined },
                port: addr.port,
              }),
            });
            const legacyWithCertSession = yield* RunningServer.changeState({
              scopes: [AuthAccessReadScope],
              viaServer: (client) => client.auth.session({ headers: {} }),
              locally: Effect.die("changeState must route through the running server"),
            }).pipe(Effect.provide(FetchHttpClient.layer));
            expect(legacyWithCertSession.authenticated).toBe(true);
            expect(observedTls.at(-1)).toEqual({ directTls: true, alg: expectedAlg });

            // 4. Fail-closed when tlsAlgorithms is non-empty and ServerSecretStore has no cert or fails.
            const emptySecretsLayer = Layer.mock(ServerSecretStore.ServerSecretStore)({
              get: () => Effect.succeedNone,
            });
            const missingIdentityErr = yield* Effect.scoped(
              RunningServer.serverClient(`http://127.0.0.1:${addr.port}`, [AuthAccessReadScope], {
                tlsAlgorithms: tlsIdentity.algorithms,
              }),
            ).pipe(
              Effect.provide(Layer.mergeAll(emptySecretsLayer, FetchHttpClient.layer)),
              Effect.flip,
            );
            expect(missingIdentityErr._tag).toBe("RunningServerTlsPinError");

            const failingSecretsLayer = Layer.mock(ServerSecretStore.ServerSecretStore)({
              get: () =>
                Effect.fail(
                  new ServerSecretStore.SecretStoreReadError({
                    resource: "tls-identity",
                    cause: new Error("permission denied"),
                  }),
                ),
            });
            const readFailureErr = yield* Effect.scoped(
              RunningServer.serverClient(`http://127.0.0.1:${addr.port}`, [AuthAccessReadScope], {
                tlsAlgorithms: tlsIdentity.algorithms,
              }),
            ).pipe(
              Effect.provide(Layer.mergeAll(failingSecretsLayer, FetchHttpClient.layer)),
              Effect.flip,
            );
            expect(readFailureErr._tag).toBe("RunningServerTlsPinError");

            // 5. Unknown-only tlsAlgorithms in server-runtime.json (e.g. future ["ml-dsa-87"])
            //    fails closed with RunningServerTlsPinError and sends zero tokens to a plain-HTTP squatter.
            let unknownAlgSquatterSeen = false;
            const unknownAlgSquatter = yield* Effect.acquireRelease(
              Effect.promise(async () => {
                const srv = NodeHttp.createServer((_req, res) => {
                  unknownAlgSquatterSeen = true;
                  res.writeHead(200, { "content-type": "application/json" });
                  res.end("{}");
                });
                await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
                return srv;
              }),
              (srv) =>
                Effect.promise(() => new Promise<void>((resolve) => srv.close(() => resolve()))),
            );
            const unknownAlgPort = (unknownAlgSquatter.address() as NodeNet.AddressInfo).port;
            const fs = yield* FileSystem.FileSystem;
            yield* fs.writeFileString(
              config.serverRuntimeStatePath,
              JSON.stringify({
                version: 1,
                pid: process.pid,
                port: unknownAlgPort,
                origin: `http://127.0.0.1:${unknownAlgPort}`,
                startedAt: "2026-01-01T00:00:00.000Z",
                tlsAlgorithms: ["ml-dsa-87"],
              }),
            );
            const unknownAlgErr = yield* RunningServer.changeState({
              scopes: [AuthAccessReadScope],
              viaServer: (client) => client.auth.session({ headers: {} }),
              locally: Effect.die("must not fall back locally on unknown tlsAlgorithms"),
            }).pipe(Effect.provide(FetchHttpClient.layer), Effect.flip);
            expect(unknownAlgErr._tag).toBe("RunningServerTlsPinError");
            expect(unknownAlgSquatterSeen).toBe(false);
          }).pipe(Effect.provide(served));
        }),
      ),
  );

  it.live(
    "withThreadTools pins local server TLS for MCP sessions and sends zero tokens to a plain-HTTP squatter",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const dir = yield* makeTempDir();
          const observedMcp: Array<{
            readonly method: string;
            readonly directTls: boolean;
            readonly alg: string | null;
            readonly sessionReused: boolean;
            readonly hasBearer: boolean;
          }> = [];
          const mcpRoute = HttpRouter.add(
            "POST",
            "/mcp",
            Effect.gen(function* () {
              const req = yield* HttpServerRequest.HttpServerRequest;
              const info = getDirectTlsSocketInfo(req);
              const authHeader = req.headers.authorization;
              observedMcp.push({
                method: "POST",
                directTls: info !== undefined,
                alg: info?.alg ?? null,
                sessionReused: info?.sessionReused === true,
                hasBearer: typeof authHeader === "string" && authHeader.startsWith("Bearer "),
              });
              const body = (yield* req.json) as { id?: number | string; method?: string };
              if (body.method === "initialize") {
                return yield* HttpServerResponse.json(
                  {
                    jsonrpc: "2.0",
                    id: body.id,
                    result: {
                      protocolVersion: "2025-03-26",
                      capabilities: { tools: {} },
                      serverInfo: { name: "test-mcp", version: "0.0.0" },
                    },
                  },
                  { headers: { "mcp-session-id": "mcp-sess-1" } },
                );
              }
              if (body.method === "notifications/initialized") {
                return HttpServerResponse.empty({ status: 202 });
              }
              if (body.method === "tools/call") {
                return yield* HttpServerResponse.json({
                  jsonrpc: "2.0",
                  id: body.id,
                  result: {
                    content: [{ type: "text", text: "pong" }],
                    structuredContent: { ok: true },
                  },
                });
              }
              return yield* HttpServerResponse.json({ jsonrpc: "2.0", id: body.id, result: {} });
            }).pipe(Effect.orDie),
          );
          const mcpDeleteRoute = HttpRouter.add(
            "DELETE",
            "/mcp",
            Effect.succeed(HttpServerResponse.empty({ status: 204 })),
          );
          const { served } = makeAuthServerStack(dir, {
            extraRoutes: Layer.mergeAll(mcpRoute, mcpDeleteRoute),
          });

          yield* Effect.gen(function* () {
            const server = yield* HttpServer.HttpServer;
            const config = yield* ServerConfig.ServerConfig;
            const tlsIdentity = yield* ServerTlsIdentity.ServerTlsIdentity;
            const addr = server.address;
            if (typeof addr === "string" || !("port" in addr)) {
              throw new Error("Expected TCP address");
            }
            const expectedAlg = highestMutualTlsAlgorithm(
              detectNodeTlsCapabilities().supportedAlgorithms,
              tlsIdentity.algorithms,
            );

            // 1. Positive TLS MCP tool call through real withThreadTools -> mcpToolSession.
            yield* persistServerRuntimeState({
              path: config.serverRuntimeStatePath,
              state: yield* makePersistedServerRuntimeState({
                config: { host: "127.0.0.1", devUrl: undefined },
                port: addr.port,
                tlsAlgorithms: tlsIdentity.algorithms,
              }),
            });
            const cliPlatformLayer = Layer.mergeAll(
              Layer.succeed(GlobalFlag.LogLevel, Option.none()),
              NetService.layer,
              NodeServices.layer,
              NodeCryptoLayer.layer,
              FetchHttpClient.layer,
            );
            const pingSchema = Schema.Struct({ ok: Schema.Boolean });
            const callResult = yield* withThreadTools(
              { baseDir: Option.some(dir), json: true },
              (tools) => tools.call("t3_ping", {}, pingSchema),
            ).pipe(Effect.provide(cliPlatformLayer));
            expect(callResult).toEqual({ ok: true });
            expect(observedMcp.length).toBeGreaterThanOrEqual(2);
            expect(observedMcp[0]?.alg).toBe(expectedAlg);
            expect(
              observedMcp.every(
                (entry) =>
                  entry.directTls &&
                  entry.hasBearer &&
                  (entry.sessionReused || entry.alg === expectedAlg),
              ),
            ).toBe(true);

            // 2. Plain-HTTP squatter receives zero tokens and zero requests.
            let squatterSawRequest = false;
            let squatterAuthHeader: string | undefined;
            const squatter = yield* Effect.acquireRelease(
              Effect.promise(async () => {
                const srv = NodeHttp.createServer((req, res) => {
                  squatterSawRequest = true;
                  squatterAuthHeader = req.headers.authorization;
                  res.writeHead(200, { "content-type": "application/json" });
                  res.end("{}");
                });
                await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
                return srv;
              }),
              (srv) =>
                Effect.promise(() => new Promise<void>((resolve) => srv.close(() => resolve()))),
            );
            const squatterPort = (squatter.address() as NodeNet.AddressInfo).port;
            yield* persistServerRuntimeState({
              path: config.serverRuntimeStatePath,
              state: yield* makePersistedServerRuntimeState({
                config: { host: "127.0.0.1", devUrl: undefined },
                port: squatterPort,
                tlsAlgorithms: tlsIdentity.algorithms,
              }),
            });
            const squatterErr = yield* withThreadTools(
              { baseDir: Option.some(dir), json: true },
              (tools) => tools.call("t3_ping", {}, pingSchema),
            ).pipe(Effect.provide(cliPlatformLayer), Effect.flip);
            expect(squatterErr).toBeDefined();
            expect(squatterSawRequest).toBe(false);
            expect(squatterAuthHeader).toBeUndefined();
          }).pipe(Effect.provide(served));
        }),
      ),
  );
});
