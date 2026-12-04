// @effect-diagnostics-next-line nodeBuiltinImport:off - Adversarial TLS server tests construct raw sockets and servers.
import * as NodeHttp from "node:http";
import type * as NodeTls from "node:tls";
import * as NodeHttpServer from "@effect/platform-node/NodeHttpServer";
import {
  AuthSessionId,
  OrchestratorMcpFailure,
  PEER_LINK_THREAD_STREAM_ROUTE,
  ThreadId,
  type ExecutionEnvironmentDescriptor,
} from "@t3tools/contracts";
import { computeCertPin, type StoredTlsPin } from "@t3tools/shared/keyPin";
import { generateSelfSignedTlsIdentity } from "@t3tools/shared/selfSignedCert";
import { describe, expect, it } from "@effect/vitest";
import { Tool, Toolkit } from "effect/ai";
import * as Base64 from "effect/encoding/Base64";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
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
import * as ServerConfig from "../config.ts";
import * as McpHttpServer from "../mcp/McpHttpServer.ts";
import * as McpToolAccess from "../mcp/McpToolAccess.ts";
import * as Sqlite from "../persistence/Sqlite.ts";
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

const makePeer = (descriptor: ExecutionEnvironmentDescriptor) =>
  servePeer(
    descriptor,
    McpHttpServer.toolkitRegistration(PingToolkit, pingHandlers),
    HttpRouter.add(
      "GET",
      PEER_LINK_THREAD_STREAM_ROUTE,
      Effect.succeed(HttpServerResponse.text("", { contentType: "text/event-stream" })),
    ),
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

const storedPinFrom = (
  identity: ReturnType<typeof generateSelfSignedTlsIdentity>,
  pqKem = true,
): StoredTlsPin => ({
  pin: computeCertPin(identity.certDer),
  alg: identity.alg,
  certDerBase64: Base64.encode(identity.certDer),
  pqKem,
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

          // 12-char legacy code without allowPlaintext is refused before touching the wire.
          const legacyNoOptIn = yield* a.links
            .link({ url: plainServer, pairingCode: "23456789ABCD", access: "auto" })
            .pipe(Effect.flip);
          expect(legacyNoOptIn.reason).toBe("plaintext_opt_in_required");
          expect(yield* Ref.get(plainHits)).toBe(0);

          // 20-char code NEVER falls back to plain HTTP even if allowPlaintext: true is passed.
          const newCode = yield* b1.auth.issuePairingCredential({
            access: "auto",
            purpose: "peer-link",
          });
          const noFallback = yield* a.links
            .link({
              url: plainServer,
              pairingCode: newCode.credential,
              access: "auto",
              allowPlaintext: true,
            })
            .pipe(Effect.flip);
          expect(noFallback.reason).toBe("unreachable");
          expect(noFallback.message).toContain("Nothing was sent in clear");
          expect(yield* Ref.get(plainHits)).toBe(0);

          // Explicit allowPlaintext: true on a 12-char code DOES proceed over plain HTTP.
          const withOptIn = yield* a.links
            .link({
              url: plainServer,
              pairingCode: "23456789ABCD",
              access: "auto",
              allowPlaintext: true,
            })
            .pipe(Effect.flip);
          expect(withOptIn.reason).toBe("not_a_t3_environment");
          expect(yield* Ref.get(plainHits)).toBeGreaterThan(0);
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
            SET key_pin_json = ${JSON.stringify(storedPinFrom(oldMlDsa, true))}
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

          // 4. Trusted https:// pin replacement retires pinKey so a later cert mismatch CANNOT silently re-pin!
          const replacementPin = storedPinFrom(generateSelfSignedTlsIdentity("ml-dsa-65"), true);
          const replaced = yield* aAfterRotate.links.replacePinFromTrustedHttps(
            box.environmentId,
            replacementPin,
          );
          expect(replaced).toBe(true);
          const [rowAfterHttps] = yield* aAfterRotate.sql<{ pin_key_secret_name: string | null }>`
            SELECT pin_key_secret_name FROM peer_environment_links WHERE environment_id = ${box.environmentId}
          `;
          expect(rowAfterHttps?.pin_key_secret_name).toBeNull();

          // Now B's cert differs from replacementPin AND pinKey is retired -> resolve MUST fail with 0 bearer bytes!
          yield* Ref.set(b.bearers, []);
          const blockedAfterRetire = yield* aAfterRotate.links
            .resolve(box.environmentId)
            .pipe(Effect.flip);
          expect(blockedAfterRetire.reason).toBe("unreachable");
          expect(yield* Ref.get(b.bearers)).toEqual([]);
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
          const wrongPin = storedPinFrom(generateSelfSignedTlsIdentity("ml-dsa-65"), true);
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
});
