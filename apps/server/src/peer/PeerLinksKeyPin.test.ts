// oxlint-disable effecttsgo/node-builtin-import -- Adversarial TLS server tests construct raw sockets and servers.
import * as NodeHttp from "node:http";
import * as NodeNet from "node:net";
import type * as NodeTls from "node:tls";
import * as NodeHttpServer from "@effect/platform-node/NodeHttpServer";
import { AuthSessionId, EnvironmentId, ThreadId } from "@t3tools/contracts/baseSchemas";
import { normalizePairingCode } from "@t3tools/contracts/auth";
import { OrchestratorMcpFailure } from "@t3tools/contracts/orchestratorMcp";
import {
  PEER_LINK_THREAD_STREAM_ROUTE,
  PeerLinkTransportPosture,
} from "@t3tools/contracts/peerLink";
import type { ExecutionEnvironmentDescriptor } from "@t3tools/contracts/environment";
import {
  computeCertPin,
  computeKeyPinMac,
  deriveKeyPinKey,
  type StoredTlsPin,
} from "@t3tools/shared/keyPin";
import { OPENSSL_HYBRID_PQ_ECDH_CURVE } from "@t3tools/shared/pinnedTlsClient";
import { generateSelfSignedTlsIdentity } from "@t3tools/shared/selfSignedCert";
import { describe, expect, it } from "@effect/vitest";
import * as Tool from "effect/ai/Tool";
import * as Toolkit from "effect/ai/Toolkit";
import * as Base64 from "effect/encoding/Base64";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as HttpRouter from "effect/http/HttpRouter";
import * as HttpServer from "effect/http/HttpServer";
import * as HttpServerRequest from "effect/http/HttpServerRequest";
import * as HttpServerResponse from "effect/http/HttpServerResponse";
import * as SqlClient from "effect/sql/SqlClient";
import * as TestClock from "effect/testing/TestClock";

import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import * as EnvironmentAuth from "../auth/EnvironmentAuth.ts";
import * as ServerSecretStore from "../auth/ServerSecretStore.ts";
import * as ServerTlsIdentity from "../auth/ServerTlsIdentity.ts";
import * as ServerConfig from "../config.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import * as McpHttpServer from "../mcp/McpHttpServer.ts";
import * as McpToolAccess from "../mcp/McpToolAccess.ts";
import * as Sqlite from "../persistence/Sqlite.ts";
import * as ServerSettings from "../serverSettings.ts";
import { attachTlsSniffer } from "../tlsSniffer.ts";
import * as PeerClientPairing from "./PeerClientPairing.ts";
import * as PeerLinks from "./PeerLinks.ts";
import {
  descriptorOf,
  layerLinkingEnvironment,
  linkTo,
  servePeer,
  type ServedPeer,
} from "./PeerLinks.testkit.ts";
import * as PeerMcpClient from "./PeerMcpClient.ts";
import * as PeerThreadRelay from "./PeerThreadRelay.ts";

const PingResult = Schema.Struct({ pong: Schema.Boolean });
const KeyPinNonceBody = Schema.Struct({ nonce: Schema.String });
const decodeKeyPinNonceBody = Schema.decodeUnknownOption(KeyPinNonceBody);
const PingToolkit = Toolkit.make(
  Tool.make("ping", {
    description: "Returns pong.",
    success: PingResult,
    failure: OrchestratorMcpFailure,
    failureMode: "return",
  }),
);
const pingHandlers = McpToolAccess.toLayer(PingToolkit, {
  ping: McpToolAccess.reads(() => Effect.succeed({ pong: true })),
});

const laptop = descriptorOf("environment-laptop", "Laptop");
const box = descriptorOf("environment-box", "Box", { linkThreadStream: true });
const other = descriptorOf("environment-other", "Other", { linkThreadStream: true });

const makePeer = (
  descriptor: ExecutionEnvironmentDescriptor,
  tlsIdentityOverride?: Layer.Layer<ServerTlsIdentity.ServerTlsIdentity>,
) =>
  servePeer(
    descriptor,
    McpHttpServer.toolkitRegistration(PingToolkit, pingHandlers),
    HttpRouter.add(
      "GET",
      PEER_LINK_THREAD_STREAM_ROUTE,
      Effect.succeed(HttpServerResponse.text("", { contentType: "text/event-stream" })),
    ),
    tlsIdentityOverride,
  );

const makeLaptopWith = (
  database: Layer.Layer<
    SqlClient.SqlClient,
    Layer.Error<typeof Sqlite.layerMemory>
  > = Sqlite.layerMemory,
  tlsConfig: PeerLinks.PeerLinkTlsClientConfig = {},
  secrets: typeof ServerSecretStore.layer = ServerSecretStore.layer,
) =>
  Effect.gen(function* () {
    const context = yield* layerLinkingEnvironment(laptop, secrets, database).pipe(
      Layer.provide(Layer.succeed(PeerLinks.PeerLinkTlsConfig, tlsConfig)),
      Layer.build,
    );
    const links = Context.get(context, PeerLinks.PeerLinks);
    const mcp = Context.get(context, PeerMcpClient.PeerMcpClient);
    const sql = Context.get(context, SqlClient.SqlClient);
    const relayCtx = yield* PeerThreadRelay.layer.pipe(
      Layer.provide(Layer.succeedContext(context)),
      Layer.provide(FetchHttpClient.layer),
      Layer.build,
    );
    const clientPairingCtx = yield* PeerClientPairing.layer.pipe(
      Layer.provide(Layer.succeedContext(context)),
      Layer.provide(
        Layer.mock(EnvironmentAuth.EnvironmentAuth)({
          listSessions: () => Effect.succeed([]),
        }),
      ),
      Layer.provide(FetchHttpClient.layer),
      Layer.build,
    );
    return {
      links,
      mcp,
      sql,
      relay: Context.get(relayCtx, PeerThreadRelay.PeerThreadRelay),
      clientPairing: Context.get(clientPairingCtx, PeerClientPairing.PeerClientPairing),
    };
  });

const makeSharedSecrets = () =>
  ServerSecretStore.layer.pipe(
    Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix: "t3-peer-keypin-secrets-" })),
    Layer.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
    Layer.build,
    Effect.map((ctx) => Layer.succeedContext(ctx) as unknown as typeof ServerSecretStore.layer),
  );

const serveCustom = (
  handle: (
    request: HttpServerRequest.HttpServerRequest,
  ) => Effect.Effect<HttpServerResponse.HttpServerResponse>,
  tlsOptions?: NodeTls.TlsOptions,
) =>
  Layer.build(
    Layer.fresh(
      NodeHttpServer.layer(
        () => {
          const server = NodeHttp.createServer();
          if (tlsOptions !== undefined) {
            attachTlsSniffer(server, tlsOptions);
          }
          return server;
        },
        { host: "127.0.0.1", port: 0, gracefulShutdownTimeout: 50 },
      ),
    ),
  ).pipe(
    Effect.flatMap((server) =>
      Effect.gen(function* () {
        yield* HttpServer.serve(Effect.flatMap(HttpServerRequest.HttpServerRequest, handle)).pipe(
          Layer.build,
        );
        const address = (yield* HttpServer.HttpServer).address;
        if (address._tag === "UnixPathAddress") return yield* Effect.die("expected TCP address");
        return `http://127.0.0.1:${address.port}`;
      }).pipe(Effect.provideContext(server)),
    ),
  );

const decodePeerLinkTransportPosture = Schema.decodeEffect(PeerLinkTransportPosture);

const storedPinFrom = (
  identity: ReturnType<typeof generateSelfSignedTlsIdentity>,
): StoredTlsPin => ({
  pin: computeCertPin(identity.certDer),
  alg: identity.alg,
  certDerBase64: Base64.encode(identity.certDer),
});

const callPing = (a: Effect.Success<ReturnType<typeof makeLaptopWith>>, peer: ServedPeer) =>
  a.mcp
    .call({
      environmentId: box.environmentId,
      tool: "ping",
      arguments: {},
      limits: { runtimeMode: "auto", interactionMode: "default" },
      success: PingResult,
    })
    .pipe(Effect.tap(() => Effect.sync(() => peer.url)));

describe("Step 2 peer links: pinned PQC TLS adversarial invariants", () => {
  it.effect(
    "stores pinned links downgrade-safely (urls_json='[]') and refuses a wrong cert with 0 application bytes across all peer consumers",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const b = yield* makePeer(box);
          const attackerRequests = yield* Ref.make<ReadonlyArray<string>>([]);
          const attackerId = generateSelfSignedTlsIdentity("ml-dsa-65");
          const attackerUrl = yield* serveCustom(
            (req) =>
              Ref.update(attackerRequests, (seen) => [
                ...seen,
                `${req.method} ${req.url} auth=${req.headers.authorization ?? "none"}`,
              ]).pipe(Effect.as(HttpServerResponse.empty({ status: 200 }))),
            {
              minVersion: "TLSv1.3",
              maxVersion: "TLSv1.3",
              cert: attackerId.certPem,
              key: attackerId.privateKeyPem,
              ALPNProtocols: ["http/1.1"],
            },
          );

          const a = yield* makeLaptopWith();
          const linked = yield* linkTo(a.links, b, "full-access");
          expect(linked.transport).toEqual({
            mode: "pinned",
            alg: "ml-dsa-65",
            pqKem: true,
          });
          // Wire compatibility: PeerLinkTransportPosture decodes both with and without deprecated `pqKem`.
          expect(
            yield* decodePeerLinkTransportPosture({
              mode: "pinned",
              alg: "ml-dsa-65",
              pqKem: true,
            }),
          ).toEqual({ mode: "pinned", alg: "ml-dsa-65", pqKem: true });
          expect(
            yield* decodePeerLinkTransportPosture({
              mode: "pinned",
              alg: "ml-dsa-65",
            }),
          ).toEqual({ mode: "pinned", alg: "ml-dsa-65" });

          // Downgrade-safe DB check: older servers see empty urls_json and never send bearer in clear.
          const [row] = yield* a.sql<{
            urls_json: string;
            pinned_urls_json: string | null;
            key_pin_json: string | null;
            pin_key_secret_name: string | null;
          }>`
            SELECT urls_json, pinned_urls_json, key_pin_json, pin_key_secret_name
            FROM peer_environment_links WHERE environment_id = ${box.environmentId}
          `;
          expect(row?.urls_json).toBe("[]");
          expect(JSON.parse(row?.pinned_urls_json ?? "[]")).toEqual([b.url]);
          expect(row?.key_pin_json).not.toBeNull();
          expect(row?.pin_key_secret_name).not.toBeNull();

          // Baseline: real peer succeeds.
          expect(yield* callPing(a, b)).toEqual({ pong: true });

          // Point stored pinned URL to attacker's different TLS cert; clear recorded requests.
          yield* a.sql`
            UPDATE peer_environment_links
            SET pinned_urls_json = ${JSON.stringify([attackerUrl])}
            WHERE environment_id = ${box.environmentId}
          `;

          // 1. PeerMcpClient refuses and sends 0 bytes to attacker.
          const mcpErr = yield* callPing(a, b).pipe(Effect.flip);
          expect(mcpErr.message).toContain("did not answer");

          // 2. PeerClientPairing refuses and sends 0 bytes to attacker.
          const pairingRes = yield* a.clientPairing.request(
            { environmentId: box.environmentId },
            { sessionId: AuthSessionId.make("session:test"), scopes: [] },
          );
          expect(pairingRes).toMatchObject({ type: "unsupported", reason: "unreachable" });

          // 3. PeerThreadRelay refuses and sends 0 bytes to attacker.
          const relayErr = yield* a.relay
            .subscribe({ environmentId: box.environmentId, threadId: ThreadId.make("thread:1") })
            .pipe(Stream.runDrain, Effect.flip);
          expect(relayErr.reason).toBe("unreachable");

          // 4. statusOf (links.list) marks unreachable with 0 bytes sent.
          const listed = yield* a.links.list;
          expect(listed.map((item) => item.status)).toEqual(["unreachable"]);

          // 5. revokeAtPeer (links.unlink) refuses to send bearer token to wrong cert.
          const unlinked = yield* a.links.unlink(box.environmentId);
          expect(unlinked).toEqual({ removed: true, endedThere: false });

          // Zero HTTP requests reached the attacker across all 5 consumers!
          // (Only unauthenticated POST /api/auth/key-pin probe without Authorization could occur during re-pin.)
          const seen = yield* Ref.get(attackerRequests);
          expect(seen.every((line) => line.startsWith("POST /api/auth/key-pin auth=none"))).toBe(
            true,
          );
          expect(seen.some((line) => line.includes("Bearer"))).toBe(false);
        }),
      ).pipe(Effect.provide(NodeHttpServer.layerTest)),
  );

  it.live(
    "isolates pins between two environments on one host and enforces plaintext opt-in vs 20-char no-fallback",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const b1 = yield* makePeer(box);
          const b2 = yield* makePeer(other);
          const a = yield* makeLaptopWith();
          yield* linkTo(a.links, b1, "auto");
          yield* linkTo(a.links, b2, "auto");

          // Two environments on 127.0.0.1 have distinct pinned contexts and refuse each other's certs.
          yield* a.sql`
            UPDATE peer_environment_links
            SET pinned_urls_json = ${JSON.stringify([b2.url])}
            WHERE environment_id = ${box.environmentId}
          `;
          yield* Ref.set(b2.bearers, []);
          const crossErr = yield* a.links.resolve(box.environmentId).pipe(Effect.flip);
          expect(crossErr.reason).toBe("unreachable");
          expect(yield* Ref.get(b2.bearers)).toEqual([]);

          // Plain-HTTP non-TLS server simulating an old pre-TLS peer.
          const plainHits = yield* Ref.make(0);
          const plainServer = yield* serveCustom(() =>
            Ref.update(plainHits, (n) => n + 1).pipe(
              Effect.as(HttpServerResponse.empty({ status: 404 })),
            ),
          );

          // 12-char legacy code is refused outright before touching the wire (no plaintext opt-in).
          const legacyNoOptIn = yield* a.links
            .link({ url: plainServer, pairingCode: "23456789ABCD", access: "auto" })
            .pipe(Effect.flip);
          expect(legacyNoOptIn.reason).toBe("pairing_rejected");
          expect(yield* Ref.get(plainHits)).toBe(0);

          // 20-char code NEVER falls back to plain HTTP.
          const newCode = yield* b1.auth.issuePairingCredential({
            access: "auto",
            purpose: "peer-link",
          });
          const noFallback = yield* a.links
            .link({
              url: plainServer,
              pairingCode: newCode.credential,
              access: "auto",
            })
            .pipe(Effect.flip);
          expect(noFallback.reason).toBe("unreachable");
          expect(noFallback.message).toContain("Nothing was sent in clear");
          expect(yield* Ref.get(plainHits)).toBe(0);
        }),
      ).pipe(Effect.provide(NodeHttpServer.layerTest)),
  );

  it.effect(
    "enforces the durable 15-minute pairing code deadline across restarts and never starts it on connect failure",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const sharedDb = yield* Sqlite.layerMemory.pipe(Layer.build);
          const dbLayer = Layer.succeedContext(sharedDb);
          const b = yield* makePeer(box);
          const pairing = yield* b.auth.createPairingLink({
            subject: "peer-link:auto",
            ttl: Duration.days(1),
          });

          const a1 = yield* makeLaptopWith(dbLayer);
          // 1. Refused connect (closed port) does NOT start the 15-minute code clock.
          const closedErr = yield* a1.links
            .link({ url: "http://127.0.0.1:2", pairingCode: pairing.credential, access: "auto" })
            .pipe(Effect.flip);
          expect(closedErr.reason).toBe("unreachable");
          const deadlinesAfterClosed = yield* a1.sql<{ code_hash: string }>`
            SELECT code_hash FROM peer_link_code_deadlines
          `;
          expect(deadlinesAfterClosed).toEqual([]);

          // 2. Hit an unrelated TLS server (wrong code -> 401): this sends key-pin, starting the 15m clock.
          const otherPeer = yield* makePeer(other);
          const rejected = yield* a1.links
            .link({ url: otherPeer.url, pairingCode: pairing.credential, access: "auto" })
            .pipe(Effect.flip);
          expect(rejected.reason).toBe("pairing_rejected");

          // Advance TestClock past 15 minutes and rebuild PeerLinks on the SAME DB (simulating restart).
          yield* TestClock.adjust(Duration.minutes(16));
          const a2 = yield* makeLaptopWith(dbLayer);

          // Code is still valid on B (24h TTL), but client's durable 15m deadline rejects it locally.
          const expiredErr = yield* a2.links
            .link({ url: b.url, pairingCode: pairing.credential, access: "auto" })
            .pipe(Effect.flip);
          expect(expiredErr.reason).toBe("pairing_rejected");
          expect(expiredErr.message).toContain("15-minute verification window expired");
          expect(yield* b.linkedSessions).toEqual([]);
        }),
      ).pipe(Effect.provide(NodeHttpServer.layerTest)),
  );

  it.effect(
    "silently re-pins on cert rotation via pinKey, refuses ml-dsa-65->p256 downgrade, upgrades p256->ml-dsa-65, and retires pinKey on trusted https replacement",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const sharedDb = yield* Sqlite.layerMemory.pipe(Layer.build);
          const dbLayer = Layer.succeedContext(sharedDb);
          const sharedSecrets = yield* makeSharedSecrets();
          const b = yield* makePeer(box);

          // 1. Start with a client narrowed to P-256 only (simulating pre-ML-DSA client like Electron BoringSSL).
          const aP256 = yield* makeLaptopWith(
            dbLayer,
            { supportedAlgorithms: ["p256"] },
            sharedSecrets,
          );
          const linkedP256 = yield* linkTo(aP256.links, b, "auto");
          expect(linkedP256.transport).toEqual({ mode: "pinned", alg: "p256", pqKem: true });

          // 2. Upgrade client to support ML-DSA-65 + P-256 on same DB: resolve silently upgrades pin to ml-dsa-65 via pinKey!
          const aDual = yield* makeLaptopWith(
            dbLayer,
            { supportedAlgorithms: ["ml-dsa-65", "p256"] },
            sharedSecrets,
          );
          const upgraded = yield* aDual.links.resolve(box.environmentId);
          expect(upgraded.link.transport).toEqual({
            mode: "pinned",
            alg: "ml-dsa-65",
            pqKem: true,
          });
          expect(yield* callPing(aDual, b)).toEqual({ pong: true });

          // 3. Simulate peer cert rotation by replacing stored pin with an older ML-DSA-65 cert (peer's real
          //    cert is now "rotated" relative to the client's stored pin, while pinKey still matches B).
          const oldMlDsa = generateSelfSignedTlsIdentity("ml-dsa-65");
          yield* aDual.sql`
            UPDATE peer_environment_links
            SET key_pin_json = ${JSON.stringify(storedPinFrom(oldMlDsa))}
            WHERE environment_id = ${box.environmentId}
          `;
          // Re-build client context so in-memory cache picks up the stale pin from SQLite.
          const aAfterRotate = yield* makeLaptopWith(dbLayer, {}, sharedSecrets);
          const rotated = yield* aAfterRotate.links.resolve(box.environmentId);
          expect(rotated.link.transport).toEqual({
            mode: "pinned",
            alg: "ml-dsa-65",
            pqKem: true,
          });
          expect(yield* callPing(aAfterRotate, b)).toEqual({ pong: true });

          // 4. Once pinKey is retired (e.g. after trusted pin replacement), a cert mismatch MUST fail with 0 bearer bytes!
          const replacementPin = storedPinFrom(generateSelfSignedTlsIdentity("ml-dsa-65"));
          yield* aAfterRotate.sql`
            UPDATE peer_environment_links
            SET key_pin_json = ${JSON.stringify(replacementPin)},
                pin_key_secret_name = NULL
            WHERE environment_id = ${box.environmentId}
          `;
          const aAfterRetire = yield* makeLaptopWith(dbLayer, {}, sharedSecrets);
          yield* Ref.set(b.bearers, []);
          const blockedAfterRetire = yield* aAfterRetire.links
            .resolve(box.environmentId)
            .pipe(Effect.flip);
          expect(blockedAfterRetire.reason).toBe("unreachable");
          expect(yield* Ref.get(b.bearers)).toEqual([]);
        }),
      ).pipe(Effect.provide(NodeHttpServer.layerTest)),
  );

  it.effect(
    "handles concurrent cert-rotation single-flight re-pin, P-256 rotation on ML-DSA hosts, concurrent legacy upgrade CAS, and corrupt pin rows in list",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          // 1. Concurrent resolve() during cert rotation shares single-flight re-pin so both succeed.
          const b = yield* makePeer(box);
          const sharedDb = yield* Sqlite.layerMemory.pipe(Layer.build);
          const dbLayer = Layer.succeedContext(sharedDb);
          const sharedSecrets = yield* makeSharedSecrets();
          const a = yield* makeLaptopWith(dbLayer, {}, sharedSecrets);
          yield* linkTo(a.links, b, "auto");

          const staleMlDsa = generateSelfSignedTlsIdentity("ml-dsa-65");
          yield* a.sql`
            UPDATE peer_environment_links
            SET key_pin_json = ${JSON.stringify(storedPinFrom(staleMlDsa))}
            WHERE environment_id = ${box.environmentId}
          `;
          const aConcurrent = yield* makeLaptopWith(dbLayer, {}, sharedSecrets);
          const [r1, r2] = yield* Effect.all(
            [
              aConcurrent.links.resolve(box.environmentId),
              aConcurrent.links.resolve(box.environmentId),
            ],
            { concurrency: "unbounded" },
          );
          expect(r1.link.transport).toEqual({ mode: "pinned", alg: "ml-dsa-65", pqKem: true });
          expect(r2.link.transport).toEqual({ mode: "pinned", alg: "ml-dsa-65", pqKem: true });

          // 2. P-256-only peer rotates its P-256 cert while connected from an ML-DSA-capable host.
          const p256Box = descriptorOf("environment-p256-rotate", "P256Box", {
            linkThreadStream: true,
          });
          const activeP256 = generateSelfSignedTlsIdentity("p256");
          const p256OnlyPeer = yield* makePeer(
            p256Box,
            Layer.succeed(ServerTlsIdentity.ServerTlsIdentity, {
              algorithms: ["p256"],
              pins: [{ alg: "p256", pin: computeCertPin(activeP256.certDer) }],
              identities: [],
              tlsOptions: {
                minVersion: "TLSv1.3",
                maxVersion: "TLSv1.3",
                ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
                cert: [activeP256.certPem],
                key: [activeP256.privateKeyPem],
              },
            }),
          );
          const dbP256Ctx = yield* Sqlite.layerMemory.pipe(Layer.build);
          const dbP256 = Layer.succeedContext(dbP256Ctx);
          const secretsP256 = yield* makeSharedSecrets();
          const clientP256 = yield* makeLaptopWith(
            dbP256,
            { supportedAlgorithms: ["ml-dsa-65", "p256"] },
            secretsP256,
          );
          const linkedP256 = yield* linkTo(clientP256.links, p256OnlyPeer, "auto");
          expect(linkedP256.transport).toEqual({ mode: "pinned", alg: "p256", pqKem: true });
          const oldP256 = generateSelfSignedTlsIdentity("p256");
          yield* clientP256.sql`
            UPDATE peer_environment_links
            SET key_pin_json = ${JSON.stringify(storedPinFrom(oldP256))}
            WHERE environment_id = ${p256Box.environmentId}
          `;
          const freshMlDsaClient = yield* makeLaptopWith(
            dbP256,
            { supportedAlgorithms: ["ml-dsa-65", "p256"] },
            secretsP256,
          );
          const recoveredP256 = yield* freshMlDsaClient.links.resolve(p256Box.environmentId);
          expect(recoveredP256.link.transport).toEqual({
            mode: "pinned",
            alg: "p256",
            pqKem: true,
          });

          // 3. Concurrent resolve() on a legacy unpinned peer link upgrades via CAS without plaintext fallback.
          const dbLegacyCtx = yield* Sqlite.layerMemory.pipe(Layer.build);
          const dbLegacy = Layer.succeedContext(dbLegacyCtx);
          const secretsLegacy = yield* makeSharedSecrets();
          const aLegacy = yield* makeLaptopWith(dbLegacy, {}, secretsLegacy);
          yield* linkTo(aLegacy.links, b, "auto");
          yield* aLegacy.sql`
            UPDATE peer_environment_links
            SET urls_json = ${JSON.stringify([b.url])},
                pinned_urls_json = NULL,
                key_pin_json = NULL,
                pin_key_secret_name = NULL
            WHERE environment_id = ${box.environmentId}
          `;
          const aLegacyFresh = yield* makeLaptopWith(dbLegacy, {}, secretsLegacy);
          const [l1, l2] = yield* Effect.all(
            [
              aLegacyFresh.links.resolve(box.environmentId),
              aLegacyFresh.links.resolve(box.environmentId),
            ],
            { concurrency: "unbounded" },
          );
          expect(l1.link.transport?.mode).toBe("pinned");
          expect(l2.link.transport?.mode).toBe("pinned");

          // 4. A corrupt key_pin_json DER in one peer row does not crash PeerLinks.list for other peers.
          const corruptPin = {
            certDerBase64: "not-valid-der",
            alg: "ml-dsa-65",
            pin: "sha256:corrupt",
          };
          yield* aLegacyFresh.sql`
            INSERT INTO peer_environment_links (
              environment_id, secret_name, label, urls_json, pinned_urls_json, key_pin_json,
              pin_key_secret_name, access, linked_at, expires_at
            ) VALUES (
              'env-corrupt-pin', 'peer-link-corrupt', 'CorruptBox', '[]',
              ${JSON.stringify([b.url])}, ${JSON.stringify(corruptPin)}, NULL,
              'auto', '2026-01-01T00:00:00.000Z', '2099-01-01T00:00:00.000Z'
            )
          `;
          const listed = yield* aLegacyFresh.links.list;
          const healthyEntry = listed.find((item) => item.environmentId === box.environmentId);
          const corruptEntry = listed.find((item) => item.environmentId === "env-corrupt-pin");
          expect(healthyEntry?.status).toBe("reachable");
          expect(corruptEntry?.status).toBe("unreachable");

          // 5. Legacy SQLite rows storing `pqKem: true` or `pqKem: false` in `key_pin_json` decode cleanly.
          const [storedRow] = yield* aLegacyFresh.sql<{ key_pin_json: string | null }>`
            SELECT key_pin_json FROM peer_environment_links WHERE environment_id = ${box.environmentId}
          `;
          const parsedPin = JSON.parse(storedRow?.key_pin_json ?? "{}") as Record<string, unknown>;
          for (const legacyPqKem of [true, false]) {
            yield* aLegacyFresh.sql`
              UPDATE peer_environment_links
              SET key_pin_json = ${JSON.stringify({ ...parsedPin, pqKem: legacyPqKem })}
              WHERE environment_id = ${box.environmentId}
            `;
            const reloaded = yield* makeLaptopWith(dbLegacy, {}, secretsLegacy);
            const resolvedLegacy = yield* reloaded.links.resolve(box.environmentId);
            expect(resolvedLegacy.link.transport).toEqual({
              mode: "pinned",
              alg: "ml-dsa-65",
              pqKem: true,
            });
          }
        }),
      ).pipe(Effect.provide(NodeHttpServer.layerTest)),
  );

  it.effect(
    "upgrades a pre-existing unpinned legacy peer link via tokenClaims on resolve without issuing pinKey",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const b = yield* makePeer(box);
          const a = yield* makeLaptopWith();

          // Issue a valid MCP session on B (simulating a pre-upgrade plain-HTTP link).
          const linked = yield* linkTo(a.links, b, "auto");
          expect(linked.transport?.mode).toBe("pinned");

          // Downgrade the stored DB row to look like a pre-upgrade unpinned row (key_pin_json=NULL, pin_key=NULL).
          yield* a.sql`
            UPDATE peer_environment_links
            SET urls_json = ${JSON.stringify([b.url])},
                pinned_urls_json = NULL,
                key_pin_json = NULL,
                pin_key_secret_name = NULL
            WHERE environment_id = ${box.environmentId}
          `;

          // Rebuild client to drop cached context and resolve -> should silently pin via tokenClaims!
          const resolved = yield* a.links.resolve(box.environmentId);
          expect(resolved.link.transport).toEqual({
            mode: "pinned",
            alg: "ml-dsa-65",
            pqKem: true,
          });
          const [row] = yield* a.sql<{
            urls_json: string;
            pinned_urls_json: string | null;
            key_pin_json: string | null;
            pin_key_secret_name: string | null;
          }>`
            SELECT urls_json, pinned_urls_json, key_pin_json, pin_key_secret_name
            FROM peer_environment_links WHERE environment_id = ${box.environmentId}
          `;
          expect(row?.urls_json).toBe("[]");
          expect(JSON.parse(row?.pinned_urls_json ?? "[]")).toEqual([b.url]);
          expect(row?.key_pin_json).not.toBeNull();
          expect(row?.pin_key_secret_name).toBeNull();

          // Since token-upgraded links hold no pinKey, a subsequent cert change must NOT silently re-pin.
          const wrongPin = storedPinFrom(generateSelfSignedTlsIdentity("ml-dsa-65"));
          yield* a.sql`
            UPDATE peer_environment_links
            SET key_pin_json = ${JSON.stringify(wrongPin)}
            WHERE environment_id = ${box.environmentId}
          `;
          yield* Ref.set(b.bearers, []);
          const failed = yield* a.links.resolve(box.environmentId).pipe(Effect.flip);
          expect(failed.reason).toBe("unreachable");
          expect(yield* Ref.get(b.bearers)).toEqual([]);
        }),
      ).pipe(Effect.provide(NodeHttpServer.layerTest)),
  );

  it.effect(
    "fails closed on malformed, unknown-alg, or partial pin rows across resolve/list/unlink and supports multi-origin re-pin and algorithm upgrade",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          // 1. Plain HTTP trap server: MUST receive zero requests from any malformed/partial pin row.
          const trapRequests = yield* Ref.make<Array<string>>([]);
          const trapUrl = yield* serveCustom((req) =>
            Ref.update(trapRequests, (seen) => [...seen, `${req.method} ${req.url}`]).pipe(
              Effect.as(HttpServerResponse.jsonUnsafe(box)),
            ),
          );

          const b = yield* makePeer(box);
          const dbCtx = yield* Sqlite.layerMemory.pipe(Layer.build);
          const dbLayer = Layer.succeedContext(dbCtx);
          const secretsCtx = yield* ServerSecretStore.layer.pipe(
            Layer.provide(
              ServerConfig.layerTest(process.cwd(), { prefix: "t3-peer-corrupt-secrets-" }),
            ),
            Layer.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
            Layer.build,
          );
          const secretStore = Context.get(secretsCtx, ServerSecretStore.ServerSecretStore);
          const secrets = Layer.succeedContext(
            secretsCtx,
          ) as unknown as typeof ServerSecretStore.layer;
          const laptopClient = yield* makeLaptopWith(dbLayer, {}, secrets);

          // Seed three corrupted / future-alg / partial-pin rows that also contain a plaintext trap URL.
          const validCert = generateSelfSignedTlsIdentity("ml-dsa-65");
          const futureAlgPin = {
            certDerBase64: Base64.encode(validCert.certDer),
            alg: "ml-dsa-87",
            pin: computeCertPin(validCert.certDer),
          };
          const corruptCases = [
            {
              envId: "env-corrupt-json",
              secret: "peer-secret-corrupt-json",
              urlsJson: JSON.stringify([trapUrl]),
              pinnedUrlsJson: JSON.stringify([b.url]),
              keyPinJson: "{not valid json",
            },
            {
              envId: "env-future-alg",
              secret: "peer-secret-future-alg",
              urlsJson: JSON.stringify([trapUrl]),
              pinnedUrlsJson: JSON.stringify([b.url]),
              keyPinJson: JSON.stringify(futureAlgPin),
            },
            {
              envId: "env-partial-pin",
              secret: "peer-secret-partial-pin",
              urlsJson: JSON.stringify([trapUrl]),
              pinnedUrlsJson: JSON.stringify([b.url]),
              keyPinJson: null,
            },
          ] as const;

          for (const item of corruptCases) {
            yield* secretStore.set(
              item.secret,
              new TextEncoder().encode("must-never-send-in-plaintext"),
            );
            yield* laptopClient.sql`
              INSERT INTO peer_environment_links (
                environment_id, secret_name, label, urls_json, pinned_urls_json, key_pin_json,
                pin_key_secret_name, access, linked_at, expires_at
              ) VALUES (
                ${item.envId}, ${item.secret}, ${item.envId}, ${item.urlsJson},
                ${item.pinnedUrlsJson}, ${item.keyPinJson}, NULL,
                'auto', '2026-01-01T00:00:00.000Z', '2099-01-01T00:00:00.000Z'
              )
            `;
          }

          // list() MUST report unreachable with no transport and send zero plaintext bytes.
          const listed = yield* laptopClient.links.list;
          for (const item of corruptCases) {
            const envId = EnvironmentId.make(item.envId);
            const entry = listed.find((row) => row.environmentId === envId);
            expect(entry?.status).toBe("unreachable");
            expect(entry?.transport).toBeUndefined();

            // resolve() MUST fail closed without falling open to trapUrl or upgrading.
            const resolvedErr = yield* laptopClient.links.resolve(envId).pipe(Effect.flip);
            expect(resolvedErr.reason).toBe("unreachable");

            // unlink() MUST delete locally and MUST NOT send revokeAtPeer over plaintext trapUrl.
            yield* laptopClient.links.unlink(envId);
          }
          expect(yield* Ref.get(trapRequests)).toEqual([]);

          // 2. Multi-origin peer link with an unreachable first URL MUST still re-pin on cert
          // rotation and upgrade p256 -> ml-dsa-65 via the reachable second URL.
          const closedPort = yield* Effect.promise(async () => {
            const srv = NodeNet.createServer();
            await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
            const port = (srv.address() as NodeNet.AddressInfo).port;
            await new Promise<void>((resolve) => srv.close(() => resolve()));
            return port;
          });
          const unreachableUrl = `http://127.0.0.1:${closedPort}`;

          // Pair initially as a P-256-only client against dual-cert peer B.
          const p256Client = yield* makeLaptopWith(
            dbLayer,
            { supportedAlgorithms: ["p256"] },
            secrets,
          );
          const linked = yield* linkTo(p256Client.links, b, "auto");
          expect(linked.transport).toEqual({ mode: "pinned", alg: "p256", pqKem: true });

          // Replace stored pin with a stale P-256 cert and place unreachableUrl BEFORE b.url.
          const staleP256 = generateSelfSignedTlsIdentity("p256");
          yield* p256Client.sql`
            UPDATE peer_environment_links
            SET pinned_urls_json = ${JSON.stringify([unreachableUrl, b.url])},
                key_pin_json = ${JSON.stringify(storedPinFrom(staleP256))}
            WHERE environment_id = ${box.environmentId}
          `;

          // Fresh P-256 client rotates pin via b.url despite unreachableUrl being first.
          const p256AfterRotate = yield* makeLaptopWith(
            dbLayer,
            { supportedAlgorithms: ["p256"] },
            secrets,
          );
          const rotated = yield* p256AfterRotate.links.resolve(box.environmentId);
          expect(rotated.link.transport).toEqual({ mode: "pinned", alg: "p256", pqKem: true });
          expect(rotated.url).toBe(b.url);

          // Now upgrade client runtime to ML-DSA-65 + P-256: multi-origin probe MUST upgrade to ml-dsa-65 via b.url!
          const mldsaClient = yield* makeLaptopWith(
            dbLayer,
            { supportedAlgorithms: ["ml-dsa-65", "p256"] },
            secrets,
          );
          const upgraded = yield* mldsaClient.links.resolve(box.environmentId);
          expect(upgraded.link.transport).toEqual({
            mode: "pinned",
            alg: "ml-dsa-65",
            pqKem: true,
          });
          expect(upgraded.url).toBe(b.url);

          // 3. Legacy unpinned peer link fails closed on security/auth key-pin errors (never falls
          // back to plaintext HTTP), while genuine pre-upgrade plain-HTTP peers (`old_server`) work.
          const legacyPeerEnv = descriptorOf("environment-legacy-failclosed", "LegacyBox", {
            linkThreadStream: true,
          });
          const keyPinTlsId = generateSelfSignedTlsIdentity("ml-dsa-65");
          const plainReqs = yield* Ref.make<Array<string>>([]);
          const keyPin401Hits = yield* Ref.make(0);
          const keyPin401Url = yield* serveCustom(
            (req) =>
              req.url === "/api/auth/key-pin"
                ? Ref.update(keyPin401Hits, (n) => n + 1).pipe(
                    Effect.as(HttpServerResponse.empty({ status: 401 })),
                  )
                : Ref.update(plainReqs, (seen) => [...seen, `${req.method} ${req.url}`]).pipe(
                    Effect.as(HttpServerResponse.jsonUnsafe(legacyPeerEnv)),
                  ),
            {
              minVersion: "TLSv1.3",
              maxVersion: "TLSv1.3",
              ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              cert: keyPinTlsId.certPem,
              key: keyPinTlsId.privateKeyPem,
            },
          );
          const legacyTokenClaims = Buffer.from(
            JSON.stringify({ sid: "sess-legacy-1" }),
            "utf8",
          ).toString("base64url");
          yield* secretStore.set(
            "peer-secret-legacy-401",
            new TextEncoder().encode(`${legacyTokenClaims}.sig`),
          );
          yield* laptopClient.sql`
            INSERT INTO peer_environment_links (
              environment_id, secret_name, label, urls_json, pinned_urls_json, key_pin_json,
              pin_key_secret_name, access, linked_at, expires_at
            ) VALUES (
              ${legacyPeerEnv.environmentId}, 'peer-secret-legacy-401', 'LegacyBox',
              ${JSON.stringify([keyPin401Url])}, NULL, NULL, NULL,
              'auto', '2026-01-01T00:00:00.000Z', '2099-01-01T00:00:00.000Z'
            )
          `;
          const failClosedErr = yield* laptopClient.links
            .resolve(legacyPeerEnv.environmentId)
            .pipe(Effect.flip);
          expect(failClosedErr.reason).toBe("unreachable");
          expect(yield* Ref.get(keyPin401Hits)).toBeGreaterThanOrEqual(1);
          expect(yield* Ref.get(plainReqs)).toEqual([]);

          // 4. Unpinned plain-HTTP legacy peer fails closed (no plaintext fallback).
          const oldPeerEnv = descriptorOf("environment-old-plain", "OldPlainBox", {
            linkThreadStream: true,
          });
          const oldPlainUrl = yield* serveCustom(() =>
            Effect.succeed(HttpServerResponse.jsonUnsafe(oldPeerEnv)),
          );
          yield* secretStore.set(
            "peer-secret-old-plain",
            new TextEncoder().encode(`${legacyTokenClaims}.old-sig`),
          );
          yield* laptopClient.sql`
            INSERT INTO peer_environment_links (
              environment_id, secret_name, label, urls_json, pinned_urls_json, key_pin_json,
              pin_key_secret_name, access, linked_at, expires_at
            ) VALUES (
              ${oldPeerEnv.environmentId}, 'peer-secret-old-plain', 'OldPlainBox',
              ${JSON.stringify([oldPlainUrl])}, NULL, NULL, NULL,
              'auto', '2026-01-01T00:00:00.000Z', '2099-01-01T00:00:00.000Z'
            )
          `;
          const oldErr = yield* laptopClient.links
            .resolve(oldPeerEnv.environmentId)
            .pipe(Effect.flip);
          expect(oldErr.reason).toBe("unreachable");

          // 5. Definitive 401 on p256 -> ml-dsa-65 upgrade stops repeating /api/auth/key-pin on later resolves.
          const upgradeDenyEnv = descriptorOf("environment-upgrade-deny", "UpgradeDenyBox", {
            linkThreadStream: true,
          });
          const denyP256 = generateSelfSignedTlsIdentity("p256");
          const denyKeyPinCount = yield* Ref.make(0);
          const denyUrl = yield* serveCustom(
            (req) =>
              req.url === "/api/auth/key-pin"
                ? Ref.update(denyKeyPinCount, (n) => n + 1).pipe(
                    Effect.as(HttpServerResponse.empty({ status: 401 })),
                  )
                : Effect.succeed(HttpServerResponse.jsonUnsafe(upgradeDenyEnv)),
            {
              minVersion: "TLSv1.3",
              maxVersion: "TLSv1.3",
              ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              cert: denyP256.certPem,
              key: denyP256.privateKeyPem,
            },
          );
          const fakeSessionToken = `${Buffer.from(JSON.stringify({ sid: "sess-deny-1" }), "utf8").toString("base64url")}.sig`;
          yield* secretStore.set(
            "peer-secret-deny-token",
            new TextEncoder().encode(fakeSessionToken),
          );
          yield* secretStore.set(
            "peer-secret-deny-pinkey",
            new TextEncoder().encode(Buffer.from(new Uint8Array(32).fill(7)).toString("base64url")),
          );
          yield* laptopClient.sql`
            INSERT INTO peer_environment_links (
              environment_id, secret_name, label, urls_json, pinned_urls_json, key_pin_json,
              pin_key_secret_name, access, linked_at, expires_at
            ) VALUES (
              ${upgradeDenyEnv.environmentId}, 'peer-secret-deny-token', 'UpgradeDenyBox',
              '[]', ${JSON.stringify([denyUrl])}, ${JSON.stringify(storedPinFrom(denyP256))},
              'peer-secret-deny-pinkey', 'auto', '2026-01-01T00:00:00.000Z', '2099-01-01T00:00:00.000Z'
            )
          `;
          yield* mldsaClient.links.resolve(upgradeDenyEnv.environmentId);
          yield* mldsaClient.links.resolve(upgradeDenyEnv.environmentId);
          expect(yield* Ref.get(denyKeyPinCount)).toBe(1);
        }),
      ).pipe(Effect.provide(NodeHttpServer.layerTest)),
  );

  it.effect(
    "skips only network-unreachable http:// alternates on https://-primary peer links while surfacing wrong_environment and TLS policy errors",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const b = yield* makePeer(box);
          const otherPeer = yield* makePeer(other);
          const httpsOrigin = b.url.replace("http://", "https://");

          const closedPort = yield* Effect.promise(async () => {
            const srv = NodeNet.createServer();
            await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
            const port = (srv.address() as NodeNet.AddressInfo).port;
            await new Promise<void>((resolve) => srv.close(() => resolve()));
            return port;
          });
          const unreachableAlt = `http://127.0.0.1:${closedPort}`;
          const oldPlainAlt = yield* serveCustom(() =>
            Effect.succeed(HttpServerResponse.empty({ status: 404 })),
          );

          const wrongEnvPairing = yield* b.auth.issuePairingCredential({
            access: "auto",
            purpose: "peer-link",
          });
          const normalizedWrongEnvCode = normalizePairingCode(wrongEnvPairing.credential);
          if (normalizedWrongEnvCode === undefined) {
            return yield* Effect.die("expected valid pairing code");
          }
          const wrongEnvCert = generateSelfSignedTlsIdentity("ml-dsa-65");
          const wrongEnvAlt = yield* serveCustom(
            (req) =>
              Effect.gen(function* () {
                const body = yield* req.json.pipe(Effect.orElseSucceed(() => undefined));
                const parsed = decodeKeyPinNonceBody(body);
                if (Option.isNone(parsed)) {
                  return HttpServerResponse.empty({ status: 400 });
                }
                const nonce = Buffer.from(parsed.value.nonce, "base64url");
                const key = deriveKeyPinKey(normalizedWrongEnvCode.normalized, nonce);
                const mac = computeKeyPinMac({
                  key,
                  environmentId: other.environmentId,
                  pin: computeCertPin(wrongEnvCert.certDer),
                  algorithms: ["ml-dsa-65"],
                });
                return HttpServerResponse.jsonUnsafe({
                  environmentId: other.environmentId,
                  algorithms: ["ml-dsa-65"],
                  mac: mac ?? "",
                });
              }),
            {
              minVersion: "TLSv1.3",
              maxVersion: "TLSv1.3",
              ecdhCurve: OPENSSL_HYBRID_PQ_ECDH_CURVE,
              cert: wrongEnvCert.certPem,
              key: wrongEnvCert.privateKeyPem,
            },
          );

          const rewrittenHttpClient = Layer.effect(
            HttpClient.HttpClient,
            Effect.map(HttpClient.HttpClient, (base) =>
              HttpClient.make((req) =>
                base.execute(
                  req.url.startsWith(httpsOrigin)
                    ? req.pipe(
                        HttpClientRequest.setUrl(req.url.replace(httpsOrigin, b.url)),
                        HttpClientRequest.setHeader("x-forwarded-proto", "https"),
                      )
                    : req,
                ),
              ),
            ),
          ).pipe(Layer.provide(FetchHttpClient.layer));

          const linksCtx = yield* PeerLinks.layer.pipe(
            Layer.provide(ServerSettings.layerTest()),
            Layer.provide(Sqlite.layerMemory),
            Layer.provide(Layer.mergeAll(ServerSecretStore.layer, rewrittenHttpClient)),
            Layer.provide(Layer.succeed(PeerLinks.LoopbackHost, (host) => host === "localhost")),
            Layer.provide(
              Layer.succeed(ServerEnvironment.ServerEnvironment, {
                getEnvironmentId: Effect.succeed(laptop.environmentId),
                getDescriptor: Effect.succeed(laptop),
              }),
            ),
            Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix: "t3-peer-https-alt-" })),
            Layer.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
            Layer.fresh,
            Layer.build,
          );
          const links = Context.get(linksCtx, PeerLinks.PeerLinks);

          // 1. Plain-HTTP non-TLS alternate (`old_server`) MUST be surfaced, not silently skipped.
          const oldServerPairing = yield* b.auth.issuePairingCredential({
            access: "auto",
            purpose: "peer-link",
          });
          const oldServerErr = yield* links
            .link({
              url: httpsOrigin,
              alternateUrls: [oldPlainAlt],
              pairingCode: oldServerPairing.credential,
              access: "auto",
            })
            .pipe(Effect.flip);
          expect(oldServerErr.reason).toBe("unreachable");
          expect(oldServerErr.message).toContain("Nothing was sent in clear");

          // 2. Alternate answering with a valid MAC for a different environmentId MUST surface wrong_environment (`answeredAs`).
          const wrongEnvErr = yield* links
            .link({
              url: httpsOrigin,
              alternateUrls: [wrongEnvAlt],
              pairingCode: wrongEnvPairing.credential,
              access: "auto",
            })
            .pipe(Effect.flip);
          expect(wrongEnvErr.reason).toBe("unreachable");
          expect(wrongEnvErr.answeredAs).toBe(other.environmentId);

          // 3. Alternate rejecting the pairing code (401) MUST surface `pairing_rejected`.
          const rejectPairing = yield* b.auth.issuePairingCredential({
            access: "auto",
            purpose: "peer-link",
          });
          const rejectErr = yield* links
            .link({
              url: httpsOrigin,
              alternateUrls: [otherPeer.url],
              pairingCode: rejectPairing.credential,
              access: "auto",
            })
            .pipe(Effect.flip);
          expect(rejectErr.reason).toBe("pairing_rejected");

          // 4. Network-unreachable alternate (`connect_failed`) IS dropped so the working https:// primary succeeds.
          const okPairing = yield* b.auth.issuePairingCredential({
            access: "auto",
            purpose: "peer-link",
          });
          const linked = yield* links.link({
            url: httpsOrigin,
            alternateUrls: [unreachableAlt],
            pairingCode: okPairing.credential,
            access: "auto",
          });
          expect(linked.urls).toEqual([httpsOrigin]);
          expect(linked.transport).toEqual({ mode: "https" });
        }),
      ).pipe(Effect.provide(NodeHttpServer.layerTest)),
  );

  it.effect(
    "does not mark p256 -> ml-dsa-65 upgrade definitively checked when reading pinKey fails transiently",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const b = yield* makePeer(box);
          const sharedDb = yield* Sqlite.layerMemory.pipe(Layer.build);
          const dbLayer = Layer.succeedContext(sharedDb);
          const secretsCtx = yield* ServerSecretStore.layer.pipe(
            Layer.provide(
              ServerConfig.layerTest(process.cwd(), { prefix: "t3-peer-transient-pinkey-" }),
            ),
            Layer.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
            Layer.build,
          );
          const realSecrets = Context.get(secretsCtx, ServerSecretStore.ServerSecretStore);
          const baseSecretsLayer = Layer.succeedContext(
            secretsCtx,
          ) as unknown as typeof ServerSecretStore.layer;

          // Pair initially as P-256-only so pin_key_secret_name is stored alongside the P-256 pin.
          const p256Client = yield* makeLaptopWith(
            dbLayer,
            { supportedAlgorithms: ["p256"] },
            baseSecretsLayer,
          );
          const linked = yield* linkTo(p256Client.links, b, "auto");
          expect(linked.transport).toEqual({ mode: "pinned", alg: "p256", pqKem: true });

          // Wrap secrets so the first pin-key read fails transiently, then succeeds on retry.
          let failNextPinKeyRead = true;
          const flakySecretsLayer = Layer.succeed(ServerSecretStore.ServerSecretStore, {
            ...realSecrets,
            get: (name) =>
              name.startsWith("peer-link-pin-") && failNextPinKeyRead
                ? Effect.sync(() => {
                    failNextPinKeyRead = false;
                  }).pipe(
                    Effect.flatMap(() =>
                      Effect.fail(
                        new ServerSecretStore.SecretStoreReadError({
                          resource: `secret ${name}`,
                          cause: new Error("EIO"),
                        }),
                      ),
                    ),
                  )
                : realSecrets.get(name),
          }) as unknown as typeof ServerSecretStore.layer;

          const mldsaClient = yield* makeLaptopWith(
            dbLayer,
            { supportedAlgorithms: ["ml-dsa-65", "p256"] },
            flakySecretsLayer,
          );

          // First resolve stays on P-256 due to transient secret-read failure (must NOT mark checked).
          const first = yield* mldsaClient.links.resolve(box.environmentId);
          expect(first.link.transport).toEqual({ mode: "pinned", alg: "p256", pqKem: true });

          // Second resolve retries tryRepinWithPinKey and upgrades to ML-DSA-65!
          const second = yield* mldsaClient.links.resolve(box.environmentId);
          expect(second.link.transport).toEqual({
            mode: "pinned",
            alg: "ml-dsa-65",
            pqKem: true,
          });
        }),
      ).pipe(Effect.provide(NodeHttpServer.layerTest)),
  );

  it.effect(
    "skips remote revocation over plain HTTP when unlinking a legacy unpinned peer row",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const b = yield* makePeer(box);
          const a = yield* makeLaptopWith(Sqlite.layerMemory);
          yield* linkTo(a.links, b, "auto");
          // Simulate a pre-pinning DB row: unpinned direct http:// URL.
          yield* a.sql`
            UPDATE peer_environment_links
            SET key_pin_json = NULL, pinned_urls_json = NULL
            WHERE environment_id = ${box.environmentId}
          `;
          yield* Ref.set(b.bearers, []);

          const unlinked = yield* a.links.unlink(box.environmentId);
          expect(unlinked).toEqual({ removed: true, endedThere: false });
          expect(yield* a.links.list).toEqual([]);
          // Never sent the stored bearer token over unpinned plain HTTP during unlink.
          expect(yield* Ref.get(b.bearers)).toEqual([]);
        }),
      ).pipe(Effect.provide(NodeHttpServer.layerTest)),
  );
});
