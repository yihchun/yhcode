// oxlint-disable effecttsgo/node-builtin-import -- Pinned TLS client tests bind a real Node TLS/HTTP server.
import * as NodeCrypto from "node:crypto";
import * as NodeHttp from "node:http";
import * as NodeNet from "node:net";
import * as NodeTls from "node:tls";
import { AUTH_KEY_PIN_PATH, EnvironmentId, type TlsIdentityAlgorithm } from "@t3tools/contracts";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as Schema from "effect/Schema";
import { describe, expect, it } from "@effect/vitest";

import {
  computeCertPin,
  computeKeyPinMac,
  decodeKeyPinNonce,
  deriveKeyPinKey,
  deriveSessionPinKey,
  encodePinKey,
} from "./keyPin.ts";
import {
  bootstrapKeyPin,
  CLASSICAL_ECDH_CURVE,
  createPinnedTlsContext,
  detectNodeTlsCapabilities,
  fetchAndVerifyLearnedPin,
  OPENSSL_HYBRID_PQ_ECDH_CURVE,
  PinnedTlsError,
  PREFERRED_TLS13_CIPHERS,
} from "./pinnedTlsClient.ts";
import { generateSelfSignedTlsIdentity } from "./selfSignedCert.ts";

const isPinnedTlsError = Schema.is(PinnedTlsError);

interface MockTlsServerOptions {
  readonly environmentId: EnvironmentId;
  readonly identities: ReadonlyArray<ReturnType<typeof generateSelfSignedTlsIdentity>>;
  readonly advertisedAlgorithms?: ReadonlyArray<TlsIdentityAlgorithm>;
  readonly ecdhCurve?: string;
  readonly ticketKeys?: Buffer;
  readonly secretForRequest?: (body: Record<string, unknown>) => Uint8Array | string | undefined;
  readonly onHttpRequest?: (req: NodeHttp.IncomingMessage) => void;
  readonly customKeyPinStatus?: number;
}

async function startMockTlsHttpServer(options: MockTlsServerOptions) {
  const receivedApplicationBytes: { count: number } = { count: 0 };
  const handshakes: Array<{ readonly resumed: boolean; readonly bytesAfterHandshake: number }> = [];
  let currentCerts = options.identities;

  const httpServer = NodeHttp.createServer((req, res) => {
    options.onHttpRequest?.(req);
    if (req.method === "POST" && req.url === AUTH_KEY_PIN_PATH) {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        if (options.customKeyPinStatus !== undefined) {
          res.writeHead(options.customKeyPinStatus);
          res.end();
          return;
        }
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
        const secret = options.secretForRequest?.(body);
        const nonceBytes =
          typeof body.nonce === "string" ? decodeKeyPinNonce(body.nonce) : undefined;
        if (secret === undefined || nonceBytes === undefined) {
          res.writeHead(401);
          res.end();
          return;
        }
        const tlsSocket = req.socket as NodeTls.TLSSocket;
        const srvCert = tlsSocket.getCertificate();
        const certRaw =
          srvCert && "raw" in srvCert && Buffer.isBuffer(srvCert.raw)
            ? Uint8Array.from(srvCert.raw)
            : currentCerts[0]!.certDer;
        const pin = computeCertPin(certRaw);
        const algorithms =
          options.advertisedAlgorithms ?? currentCerts.map((identity) => identity.alg);
        const mac = computeKeyPinMac({
          key: deriveKeyPinKey(secret, nonceBytes),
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
      });
      return;
    }

    res.writeHead(200, { "content-type": "application/json" });
    res.end(
      JSON.stringify({ host: req.headers.host, url: req.url, auth: req.headers.authorization }),
    );
  });

  const tlsServer = NodeTls.createServer(
    {
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      ecdhCurve: options.ecdhCurve ?? OPENSSL_HYBRID_PQ_ECDH_CURVE,
      ciphers: PREFERRED_TLS13_CIPHERS,
      cert: currentCerts.map((item) => item.certPem),
      key: currentCerts.map((item) => item.privateKeyPem),
      ...(options.ticketKeys !== undefined ? { ticketKeys: options.ticketKeys } : {}),
    },
    (tlsSocket) => {
      const entry = { resumed: tlsSocket.isSessionReused(), bytesAfterHandshake: 0 };
      handshakes.push(entry);
      tlsSocket.on("data", (chunk: Buffer) => {
        entry.bytesAfterHandshake += chunk.byteLength;
        receivedApplicationBytes.count += chunk.byteLength;
      });
      httpServer.emit("connection", tlsSocket);
    },
  );

  await new Promise<void>((resolve) => tlsServer.listen(0, "127.0.0.1", resolve));
  const address = tlsServer.address() as NodeNet.AddressInfo;
  const baseUrl = `http://127.0.0.1:${address.port}`;

  return {
    baseUrl,
    port: address.port,
    handshakes,
    receivedApplicationBytes,
    replaceIdentities: (next: ReadonlyArray<ReturnType<typeof generateSelfSignedTlsIdentity>>) => {
      currentCerts = next;
      // Keeping the same tlsServer keeps accepting the old pin's session tickets, matching the
      // adversarial test requirement in docs/link-security.md.
      tlsServer.setSecureContext({
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        ecdhCurve: options.ecdhCurve ?? OPENSSL_HYBRID_PQ_ECDH_CURVE,
        ciphers: PREFERRED_TLS13_CIPHERS,
        cert: next.map((item) => item.certPem),
        key: next.map((item) => item.privateKeyPem),
      });
    },
    close: async () => {
      await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
      httpServer.close();
    },
  };
}

describe("pinnedTlsClient", () => {
  it.live(
    "bootstraps dual-cert server on ML-DSA-65 with hybrid PQ KEM and preserves http:// URLs",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const caps = detectNodeTlsCapabilities();
          expect(caps.supportsMlDsaTls).toBe(true);
          expect(caps.supportsHybridPqKem).toBe(true);

          const envId = EnvironmentId.make("env-dual");
          const code = "ABCDEFGHJKLMNPQRSTUV";
          const mldsa = generateSelfSignedTlsIdentity("ml-dsa-65");
          const p256 = generateSelfSignedTlsIdentity("p256");

          const server = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockTlsHttpServer({
                environmentId: envId,
                identities: [mldsa, p256],
                secretForRequest: () => code,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          const bootstrapped = yield* bootstrapKeyPin({
            baseUrl: server.baseUrl,
            credential: { kind: "pairing-code", code: "abcd-efgh-jklm-npqr-stuv" },
          });
          expect(bootstrapped.environmentId).toBe(envId);
          expect(bootstrapped.pin.alg).toBe("ml-dsa-65");
          expect(bootstrapped.pin.pqKem).toBe(true);
          expect(bootstrapped.pin.pin).toBe(computeCertPin(mldsa.certDer));

          const ctx = yield* Effect.acquireRelease(
            Effect.sync(() => createPinnedTlsContext(bootstrapped.pin)),
            (pinned) => Effect.sync(() => pinned.destroy()),
          );
          const response = yield* ctx.httpClient
            .execute(
              HttpClientRequest.get(`${server.baseUrl}/hello`).pipe(
                HttpClientRequest.bearerToken("secret-token"),
              ),
            )
            .pipe(Effect.flatMap((res) => res.json));
          expect(response).toEqual({
            host: `127.0.0.1:${server.port}`,
            url: "/hello",
            auth: "Bearer secret-token",
          });
        }),
      ),
  );

  it.live("refuses wrong or expired certificates before sending a single application byte", () =>
    Effect.scoped(
      Effect.gen(function* () {
        const envId = EnvironmentId.make("env-refuse");
        const realIdentity = generateSelfSignedTlsIdentity("ml-dsa-65");
        const wrongIdentity = generateSelfSignedTlsIdentity("ml-dsa-65");
        const expiredIdentity = generateSelfSignedTlsIdentity("p256", {
          notBefore: DateTime.toDate(DateTime.makeUnsafe("2020-01-01T00:00:00Z")),
          notAfter: DateTime.toDate(DateTime.makeUnsafe("2020-01-02T00:00:00Z")),
        });

        const wrongServer = yield* Effect.acquireRelease(
          Effect.promise(() =>
            startMockTlsHttpServer({
              environmentId: envId,
              identities: [wrongIdentity],
            }),
          ),
          (srv) => Effect.promise(() => srv.close()),
        );
        const expiredServer = yield* Effect.acquireRelease(
          Effect.promise(() =>
            startMockTlsHttpServer({
              environmentId: envId,
              identities: [expiredIdentity],
            }),
          ),
          (srv) => Effect.promise(() => srv.close()),
        );

        const realCtx = yield* Effect.acquireRelease(
          Effect.sync(() =>
            createPinnedTlsContext({
              certDerBase64: Buffer.from(realIdentity.certDer).toString("base64"),
              alg: "ml-dsa-65",
              pin: computeCertPin(realIdentity.certDer),
              pqKem: true,
            }),
          ),
          (pinned) => Effect.sync(() => pinned.destroy()),
        );
        const expiredCtx = yield* Effect.acquireRelease(
          Effect.sync(() =>
            createPinnedTlsContext({
              certDerBase64: Buffer.from(expiredIdentity.certDer).toString("base64"),
              alg: "p256",
              pin: computeCertPin(expiredIdentity.certDer),
              pqKem: false,
            }),
          ),
          (pinned) => Effect.sync(() => pinned.destroy()),
        );

        const wrongErr = yield* realCtx.httpClient
          .execute(
            HttpClientRequest.get(`${wrongServer.baseUrl}/secret`).pipe(
              HttpClientRequest.bearerToken("never-leak-me"),
            ),
          )
          .pipe(Effect.flip);
        expect(wrongErr).toBeDefined();
        expect(wrongServer.receivedApplicationBytes.count).toBe(0);

        const expiredErr = yield* expiredCtx.httpClient
          .execute(
            HttpClientRequest.get(`${expiredServer.baseUrl}/secret`).pipe(
              HttpClientRequest.bearerToken("never-leak-me"),
            ),
          )
          .pipe(Effect.flip);
        expect(expiredErr).toBeDefined();
        expect(expiredServer.receivedApplicationBytes.count).toBe(0);
      }),
    ),
  );

  it.live("never offers an old pin's session ticket after pin replacement", () =>
    Effect.scoped(
      Effect.gen(function* () {
        const envId = EnvironmentId.make("env-tickets");
        const idA = generateSelfSignedTlsIdentity("ml-dsa-65");
        const idB = generateSelfSignedTlsIdentity("ml-dsa-65");

        const server = yield* Effect.acquireRelease(
          Effect.promise(() =>
            startMockTlsHttpServer({
              environmentId: envId,
              identities: [idA],
            }),
          ),
          (srv) => Effect.promise(() => srv.close()),
        );

        const ctxA = yield* Effect.acquireRelease(
          Effect.sync(() =>
            createPinnedTlsContext({
              certDerBase64: Buffer.from(idA.certDer).toString("base64"),
              alg: "ml-dsa-65",
              pin: computeCertPin(idA.certDer),
              pqKem: true,
            }),
          ),
          (pinned) => Effect.sync(() => pinned.destroy()),
        );

        // First request under pin A gets a session ticket; second confirms resumption works within pin A.
        const res1 = yield* ctxA.httpClient.execute(HttpClientRequest.get(`${server.baseUrl}/one`));
        expect(res1.status).toBe(200);
        yield* res1.text;

        // Force a second socket under pin A to exercise resumption.
        const s2 = yield* Effect.promise(() =>
          ctxA.openSocket({ host: "127.0.0.1", port: server.port }),
        );
        expect(s2.isSessionReused()).toBe(true);
        s2.destroy();

        // Rotate server to idB (same tlsServer still accepts idA's tickets!).
        server.replaceIdentities([idB]);
        const handshakesBeforeReplace = server.handshakes.length;

        // Replace pin A with new context B, destroying ctxA.
        ctxA.destroy();
        const ctxB = yield* Effect.acquireRelease(
          Effect.sync(() =>
            createPinnedTlsContext({
              certDerBase64: Buffer.from(idB.certDer).toString("base64"),
              alg: "ml-dsa-65",
              pin: computeCertPin(idB.certDer),
              pqKem: true,
            }),
          ),
          (pinned) => Effect.sync(() => pinned.destroy()),
        );

        const resB = yield* ctxB.httpClient.execute(HttpClientRequest.get(`${server.baseUrl}/two`));
        expect(resB.status).toBe(200);
        yield* resB.text;

        // The first handshake after replacement MUST be a full handshake, never resumed with pin A's ticket.
        const postReplace = server.handshakes.slice(handshakesBeforeReplace);
        expect(postReplace.length).toBeGreaterThanOrEqual(1);
        expect(postReplace[0]!.resumed).toBe(false);
      }),
    ),
  );

  it.live(
    "aborts algorithm downgrade when dual-cert server is forced to P-256, and enforces ml-dsa-65 -> p256 ratchet",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const envId = EnvironmentId.make("env-alg");
          const code = "ABCDEFGHJKLMNPQRSTUV";
          const p256 = generateSelfSignedTlsIdentity("p256");

          // Server serves only P-256 on the socket, while MAC authenticates algorithms: ["ml-dsa-65", "p256"].
          const downgradedServer = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockTlsHttpServer({
                environmentId: envId,
                identities: [p256],
                advertisedAlgorithms: ["ml-dsa-65", "p256"],
                secretForRequest: () => code,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );
          // Legitimate P-256-only server (e.g. Electron/BoringSSL) authenticates algorithms: ["p256"].
          const p256OnlyServer = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockTlsHttpServer({
                environmentId: envId,
                identities: [p256],
                advertisedAlgorithms: ["p256"],
                secretForRequest: () => code,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          const downgradeErr = yield* Effect.flip(
            bootstrapKeyPin({
              baseUrl: downgradedServer.baseUrl,
              credential: { kind: "pairing-code", code },
              supportedAlgorithms: ["ml-dsa-65", "p256"],
            }),
          );
          expect(downgradeErr._tag).toBe("PinnedTlsError");
          expect(downgradeErr.reason).toBe("algorithm_downgrade");

          // Against an authentic P-256-only server, ML-DSA-capable client accepts P-256.
          const ok = yield* bootstrapKeyPin({
            baseUrl: p256OnlyServer.baseUrl,
            credential: { kind: "pairing-code", code },
            supportedAlgorithms: ["ml-dsa-65", "p256"],
          });
          expect(ok.pin.alg).toBe("p256");

          // Once pinned to ml-dsa-65, re-pinning to p256 is refused even with a valid pinKey MAC.
          const signingSecret = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
          const pinKey = encodePinKey(deriveSessionPinKey(signingSecret, "sess-1"));
          const p256RepinServer = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockTlsHttpServer({
                environmentId: envId,
                identities: [p256],
                advertisedAlgorithms: ["p256"],
                secretForRequest: () => deriveSessionPinKey(signingSecret, "sess-1"),
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );
          const ratchetErr = yield* Effect.flip(
            bootstrapKeyPin({
              baseUrl: p256RepinServer.baseUrl,
              credential: { kind: "pin-key", sessionId: "sess-1" as never, pinKey },
              previousAlg: "ml-dsa-65",
            }),
          );
          expect(ratchetErr.reason).toBe("algorithm_downgrade");
        }),
      ),
  );

  it.live(
    "ratchets KEM from classical ECDHE to PQ, discards classical tickets, and refuses later classical ECDHE",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const envId = EnvironmentId.make("env-kem-ratchet");
          const identity = generateSelfSignedTlsIdentity("p256");
          const sharedTicketKeys = NodeCrypto.randomBytes(48);

          const classicalServer = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockTlsHttpServer({
                environmentId: envId,
                identities: [identity],
                ecdhCurve: CLASSICAL_ECDH_CURVE,
                ticketKeys: sharedTicketKeys,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );
          const pqServer = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockTlsHttpServer({
                environmentId: envId,
                identities: [identity],
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                ticketKeys: sharedTicketKeys,
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          let ratchetedCount = 0;
          const handshakes: Array<{
            readonly resumed: boolean;
            readonly kemGroup: string;
            readonly pqKem: boolean;
          }> = [];
          const ctx = yield* Effect.acquireRelease(
            Effect.sync(() =>
              createPinnedTlsContext(
                {
                  certDerBase64: Buffer.from(identity.certDer).toString("base64"),
                  alg: "p256",
                  pin: computeCertPin(identity.certDer),
                  pqKem: false,
                },
                {
                  onPqKemRatcheted: () => {
                    ratchetedCount += 1;
                  },
                  onHandshake: (info) => {
                    handshakes.push(info);
                  },
                },
              ),
            ),
            (pinned) => Effect.sync(() => pinned.destroy()),
          );

          // 1. Connect to classical-only server first and wait for its TLS 1.3 NewSessionTicket.
          const s1 = yield* Effect.promise(() =>
            ctx.openSocket({ host: "127.0.0.1", port: classicalServer.port }),
          );
          yield* Effect.promise(
            () =>
              new Promise<void>((resolve) => {
                s1.once("session", () => resolve());
                s1.resume();
              }),
          );
          expect(ctx.pin.pqKem).toBe(false);
          s1.destroy();

          // 2. Connect to PQ server sharing the same STEK -> MUST NOT resume the classical ticket,
          // must ratchet via a full certificate-authenticated PQ handshake, and then cache PQ tickets.
          const s2 = yield* Effect.promise(() =>
            ctx.openSocket({ host: "127.0.0.1", port: pqServer.port }),
          );
          yield* Effect.promise(
            () =>
              new Promise<void>((resolve) => {
                s2.once("session", () => resolve());
                s2.resume();
              }),
          );
          expect(ctx.pin.pqKem).toBe(true);
          expect(ratchetedCount).toBe(1);
          expect(pqServer.handshakes[0]?.resumed).toBe(false);
          expect(handshakes.at(-1)?.resumed).toBe(false);
          expect(handshakes.at(-1)?.pqKem).toBe(true);
          s2.destroy();

          // 3. Subsequent PQ connection DOES resume the PQ ticket via psk_dhe_ke.
          const s3 = yield* Effect.promise(() =>
            ctx.openSocket({ host: "127.0.0.1", port: pqServer.port }),
          );
          expect(s3.isSessionReused()).toBe(true);
          expect(handshakes.at(-1)?.resumed).toBe(true);
          expect(handshakes.at(-1)?.pqKem).toBe(true);
          s3.destroy();

          // 4. Later connection back to classical-only server MUST fail before sending any bytes.
          const bytesBefore = classicalServer.receivedApplicationBytes.count;
          const classicalErr = yield* ctx.httpClient
            .execute(
              HttpClientRequest.get(`${classicalServer.baseUrl}/secret`).pipe(
                HttpClientRequest.bearerToken("must-not-send"),
              ),
            )
            .pipe(Effect.flip);
          expect(classicalErr).toBeDefined();
          expect(classicalServer.receivedApplicationBytes.count).toBe(bytesBefore);
        }),
      ),
  );

  it.live(
    "verifies learned pins from trusted https:// reports using highest mutually supported algorithm",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const envId = EnvironmentId.make("env-learned");
          const mldsa = generateSelfSignedTlsIdentity("ml-dsa-65");
          const p256 = generateSelfSignedTlsIdentity("p256");

          const server = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockTlsHttpServer({
                environmentId: envId,
                identities: [mldsa, p256],
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );

          const learned = yield* fetchAndVerifyLearnedPin({
            baseUrl: server.baseUrl,
            reportedPins: [
              { alg: "ml-dsa-65", pin: computeCertPin(mldsa.certDer) },
              { alg: "p256", pin: computeCertPin(p256.certDer) },
            ],
          });
          expect(learned.alg).toBe("ml-dsa-65");
          expect(learned.pin).toBe(computeCertPin(mldsa.certDer));
          expect(learned.pqKem).toBe(true);

          const mismatch = yield* Effect.flip(
            fetchAndVerifyLearnedPin({
              baseUrl: server.baseUrl,
              reportedPins: [{ alg: "ml-dsa-65", pin: "sha256:wrongpin" }],
            }),
          );
          expect(mismatch.reason).toBe("pin_mismatch");
        }),
      ),
  );

  it.live("detects an old plain-HTTP server cleanly without falling back", () =>
    Effect.scoped(
      Effect.gen(function* () {
        const plainServer = yield* Effect.acquireRelease(
          Effect.promise(async () => {
            const srv = NodeHttp.createServer((_req, res) => {
              res.writeHead(200);
              res.end("ok");
            });
            await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
            return srv;
          }),
          (srv) => Effect.promise(() => new Promise<void>((resolve) => srv.close(() => resolve()))),
        );
        const port = (plainServer.address() as NodeNet.AddressInfo).port;
        const err = yield* Effect.flip(
          bootstrapKeyPin({
            baseUrl: `http://127.0.0.1:${port}`,
            credential: { kind: "pairing-code", code: "ABCDEFGHJKLMNPQRSTUV" },
          }),
        );
        expect(err.reason).toBe("old_server");
      }),
    ),
  );

  it.live(
    "handles TCP reset after TLS handshake during onBeforeSendRequest and fetchAndVerifyLearnedPin without crashing",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const identity = generateSelfSignedTlsIdentity("ml-dsa-65");
          const secureContext = NodeTls.createSecureContext({
            minVersion: "TLSv1.3",
            maxVersion: "TLSv1.3",
            ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
            cert: identity.certPem,
            key: identity.privateKeyPem,
          });
          let markRstSent!: () => void;
          const rstSent = new Promise<void>((resolve) => {
            markRstSent = resolve;
          });
          const rstServer = yield* Effect.acquireRelease(
            Effect.promise(async () => {
              const srv = NodeNet.createServer((rawSocket) => {
                const tlsSocket = new NodeTls.TLSSocket(rawSocket, {
                  isServer: true,
                  secureContext,
                });
                rawSocket.on("error", () => {});
                tlsSocket.on("error", () => {});
                tlsSocket.once("secure", () => {
                  // Send a real TCP RST immediately after TLS handshake completes.
                  rawSocket.resetAndDestroy();
                  markRstSent();
                });
              });
              await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
              return srv;
            }),
            (srv) =>
              Effect.promise(() => new Promise<void>((resolve) => srv.close(() => resolve()))),
          );
          const port = (rstServer.address() as NodeNet.AddressInfo).port;
          const baseUrl = `http://127.0.0.1:${port}`;

          const bootstrapErr = yield* Effect.flip(
            bootstrapKeyPin({
              baseUrl,
              credential: { kind: "pairing-code", code: "ABCDEFGHJKLMNPQRSTUV" },
              onBeforeSendRequest: () =>
                Effect.promise(() => rstSent).pipe(Effect.andThen(Effect.yieldNow)),
            }),
          );
          expect(bootstrapErr.reason).toBe("connect_failed");

          // fetchAndVerifyLearnedPin may observe the cert before RST or fail connect_failed,
          // and in either case must NEVER crash with an unhandled socket error.
          const learnedResult = yield* Effect.result(
            fetchAndVerifyLearnedPin({
              baseUrl,
              reportedPins: [{ alg: "ml-dsa-65", pin: computeCertPin(identity.certDer) }],
            }),
          );
          if (learnedResult._tag === "Success") {
            expect(learnedResult.success.pin).toBe(computeCertPin(identity.certDer));
          } else {
            expect(learnedResult.failure.reason).toBe("connect_failed");
          }
        }),
      ),
  );

  it.live(
    "classifies ml-dsa-65 pinned socket against a P-256-only server as algorithm_downgrade and HTTP 500 during bootstrap as connect_failed",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const envId = EnvironmentId.make("env-classify");
          const mldsa = generateSelfSignedTlsIdentity("ml-dsa-65");
          const p256 = generateSelfSignedTlsIdentity("p256");

          // 1. Client pinned to ml-dsa-65 connecting to a P-256-only server (e.g. Electron/BoringSSL)
          // fails TLS handshake with algorithm_downgrade.
          const p256OnlyServer = yield* Effect.acquireRelease(
            Effect.promise(() =>
              startMockTlsHttpServer({
                environmentId: envId,
                identities: [p256],
                advertisedAlgorithms: ["p256"],
              }),
            ),
            (srv) => Effect.promise(() => srv.close()),
          );
          const ctx = yield* Effect.acquireRelease(
            Effect.sync(() =>
              createPinnedTlsContext({
                certDerBase64: Buffer.from(mldsa.certDer).toString("base64"),
                alg: "ml-dsa-65",
                pin: computeCertPin(mldsa.certDer),
                pqKem: true,
              }),
            ),
            (pinned) => Effect.sync(() => pinned.destroy()),
          );
          const handshakeErr = yield* Effect.tryPromise({
            try: () => ctx.openSocket({ host: "127.0.0.1", port: p256OnlyServer.port }),
            catch: (cause) =>
              isPinnedTlsError(cause)
                ? cause
                : new PinnedTlsError({
                    reason: "tls_handshake_failed",
                    message: String(cause),
                  }),
          }).pipe(Effect.flip);
          expect(handshakeErr).toMatchObject({
            _tag: "PinnedTlsError",
            reason: "algorithm_downgrade",
          });

          // 2. HTTP 500 on POST /api/auth/key-pin is classified as transient connect_failed, not old_server.
          const server500 = yield* Effect.acquireRelease(
            Effect.promise(async () => {
              const httpSrv = NodeHttp.createServer((_req, res) => {
                res.writeHead(500);
                res.end("internal error");
              });
              const tlsSrv = NodeTls.createServer(
                {
                  minVersion: "TLSv1.3",
                  maxVersion: "TLSv1.3",
                  ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                  ciphers: PREFERRED_TLS13_CIPHERS,
                  cert: mldsa.certPem,
                  key: mldsa.privateKeyPem,
                },
                (tlsSocket) => {
                  httpSrv.emit("connection", tlsSocket);
                },
              );
              await new Promise<void>((resolve) => tlsSrv.listen(0, "127.0.0.1", resolve));
              const port = (tlsSrv.address() as NodeNet.AddressInfo).port;
              return {
                baseUrl: `http://127.0.0.1:${port}`,
                close: async () => {
                  await new Promise<void>((resolve) => tlsSrv.close(() => resolve()));
                  httpSrv.close();
                },
              };
            }),
            (srv) => Effect.promise(() => srv.close()),
          );
          const err500 = yield* Effect.flip(
            bootstrapKeyPin({
              baseUrl: server500.baseUrl,
              credential: { kind: "pairing-code", code: "ABCDEFGHJKLMNPQRSTUV" },
            }),
          );
          expect(err500.reason).toBe("connect_failed");

          // 3. HTTP 400 and malformed 200 JSON on /api/auth/key-pin return invalid_response, NOT old_server.
          let replyMode: "status-400" | "bad-json-200" = "status-400";
          const malformedServer = yield* Effect.acquireRelease(
            Effect.promise(async () => {
              const httpSrv = NodeHttp.createServer((_req, res) => {
                if (replyMode === "status-400") {
                  res.writeHead(400);
                  res.end("bad request");
                } else {
                  res.writeHead(200, { "content-type": "application/json" });
                  res.end('{"unexpected":true}');
                }
              });
              const tlsSrv = NodeTls.createServer(
                {
                  minVersion: "TLSv1.3",
                  maxVersion: "TLSv1.3",
                  ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                  ciphers: PREFERRED_TLS13_CIPHERS,
                  cert: mldsa.certPem,
                  key: mldsa.privateKeyPem,
                },
                (tlsSocket) => {
                  httpSrv.emit("connection", tlsSocket);
                },
              );
              await new Promise<void>((resolve) => tlsSrv.listen(0, "127.0.0.1", resolve));
              const port = (tlsSrv.address() as NodeNet.AddressInfo).port;
              return {
                baseUrl: `http://127.0.0.1:${port}`,
                close: async () => {
                  await new Promise<void>((resolve) => tlsSrv.close(() => resolve()));
                  httpSrv.close();
                },
              };
            }),
            (srv) => Effect.promise(() => srv.close()),
          );
          const err400 = yield* Effect.flip(
            bootstrapKeyPin({
              baseUrl: malformedServer.baseUrl,
              credential: { kind: "pairing-code", code: "ABCDEFGHJKLMNPQRSTUV" },
            }),
          );
          expect(err400.reason).toBe("invalid_response");

          replyMode = "bad-json-200";
          const errBadJson = yield* Effect.flip(
            bootstrapKeyPin({
              baseUrl: malformedServer.baseUrl,
              credential: { kind: "pairing-code", code: "ABCDEFGHJKLMNPQRSTUV" },
            }),
          );
          expect(errBadJson.reason).toBe("invalid_response");

          // 4. Interrupting bootstrapKeyPin against a black-holed TCP server cancels immediately
          // without waiting for timeoutMs.
          let markAccepted!: () => void;
          const accepted = new Promise<void>((resolve) => {
            markAccepted = resolve;
          });
          let markClientClosed!: () => void;
          const clientClosed = new Promise<void>((resolve) => {
            markClientClosed = resolve;
          });
          const blackholeServer = yield* Effect.acquireRelease(
            Effect.promise(async () => {
              const sockets = new Set<NodeNet.Socket>();
              const srv = NodeNet.createServer((socket) => {
                sockets.add(socket);
                socket.on("error", () => {});
                socket.resume();
                socket.once("close", () => {
                  sockets.delete(socket);
                  markClientClosed();
                });
                markAccepted();
              });
              await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
              const port = (srv.address() as NodeNet.AddressInfo).port;
              return {
                baseUrl: `http://127.0.0.1:${port}`,
                close: async () => {
                  for (const s of sockets) s.destroy();
                  await new Promise<void>((resolve) => srv.close(() => resolve()));
                },
              };
            }),
            (srv) => Effect.promise(() => srv.close()),
          );
          const stalledFiber = yield* Effect.forkChild(
            bootstrapKeyPin({
              baseUrl: blackholeServer.baseUrl,
              credential: { kind: "pairing-code", code: "ABCDEFGHJKLMNPQRSTUV" },
              timeoutMs: 60_000,
            }),
          );
          yield* Effect.promise(() => accepted);
          yield* Fiber.interrupt(stalledFiber);
          yield* Effect.promise(() => clientClosed);
        }),
      ),
  );
});
