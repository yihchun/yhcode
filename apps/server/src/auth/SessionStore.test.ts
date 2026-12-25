import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { expect, it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Deferred from "effect/Deferred";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Queue from "effect/Queue";
import * as Redacted from "effect/Redacted";
import * as Stream from "effect/Stream";
import * as TestClock from "effect/testing/TestClock";
import * as SqlClient from "effect/sql/SqlClient";

import * as ServerConfig from "../config.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";

import * as AuthSessions from "../persistence/AuthSessions.ts";
import * as Collaborators from "../persistence/Collaborators.ts";
import * as SqlitePersistence from "../persistence/Sqlite.ts";
import * as SessionStore from "./SessionStore.ts";
import * as ServerSecretStore from "./ServerSecretStore.ts";
import { base64UrlDecodeUtf8, base64UrlEncode } from "./utils.ts";
import * as PayloadSigner from "./PayloadSigner.ts";

const layerServerConfig = (overrides?: Partial<ServerConfig.ServerConfig["Service"]>) =>
  Layer.effect(
    ServerConfig.ServerConfig,
    Effect.gen(function* () {
      const config = yield* ServerConfig.ServerConfig;
      return {
        ...config,
        ...overrides,
      } satisfies ServerConfig.ServerConfig["Service"];
    }),
  ).pipe(Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix: "t3-auth-session-test-" })));

const layerServerEnvironment = (environmentId: EnvironmentId) =>
  Layer.succeed(ServerEnvironment.ServerEnvironmentIdentity, {
    getEnvironmentId: Effect.succeed(environmentId),
  });

const layerSessionStore = (
  overrides?: Partial<ServerConfig.ServerConfig["Service"]>,
  environmentId = EnvironmentId.make("test-environment"),
) =>
  SessionStore.layer.pipe(
    Layer.provide(SqlitePersistence.layerMemory),
    Layer.provide(ServerSecretStore.layer),
    Layer.provide(layerServerEnvironment(environmentId)),
    Layer.provide(layerServerConfig(overrides)),
  );

const relaySessionInput = {
  principal: SessionStore.OWNER_PRINCIPAL,
  subject: "managed-relay-bootstrap",
  method: "dpop-access-token",
  proofKeyThumbprint: "relay-proof-key",
  ttl: Duration.hours(1),
  client: { label: "Relay desktop", deviceType: "desktop" },
} as const;

const makeDiskSessionStoreLayer = Effect.fn("makeDiskSessionStoreLayer")(function* (
  baseDir: string,
  token: string,
) {
  const devUrl = new URL("http://127.0.0.1:5173");
  const paths = yield* ServerConfig.deriveServerPaths(baseDir, devUrl, {
    baseDirIsExplicit: true,
  });
  yield* ServerConfig.ensureServerDirectories(paths);
  const layerPersistence = SqlitePersistence.layerFromPath(paths.dbPath);
  return SessionStore.layer.pipe(
    Layer.provide(layerPersistence),
    Layer.provide(ServerSecretStore.layer),
    Layer.provide(layerServerEnvironment(EnvironmentId.make(baseDir))),
    Layer.provide(
      layerServerConfig({
        ...paths,
        baseDir,
        mode: "web",
        devUrl,
        devAuthToken: Redacted.make(token),
      }),
    ),
  );
});

it.layer(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer))("SessionStore.layer", (it) => {
  it.effect.each(["revoke", "revokeAllExcept", "replace"] as const)(
    "invalidates every connection for a session on %s and leaves other sessions active",
    (operation) =>
      Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        const owner = yield* sessions.issue({
          principal: SessionStore.OWNER_PRINCIPAL,
          subject: "owner",
        });
        const client = yield* sessions.issue(relaySessionInput);
        const ownerInvalidated = yield* Deferred.make<void>();
        yield* sessions
          .awaitInvalidation(owner.sessionId)
          .pipe(
            Effect.andThen(Deferred.succeed(ownerInvalidated, undefined)),
            Effect.forkScoped({ startImmediately: true }),
          );
        const first = yield* sessions
          .awaitInvalidation(client.sessionId, relaySessionInput.proofKeyThumbprint)
          .pipe(Effect.forkScoped({ startImmediately: true }));
        const second = yield* sessions
          .awaitInvalidation(client.sessionId, relaySessionInput.proofKeyThumbprint)
          .pipe(Effect.forkScoped({ startImmediately: true }));
        if (operation === "revoke") yield* sessions.revoke(client.sessionId);
        else if (operation === "revokeAllExcept") yield* sessions.revokeAllExcept(owner.sessionId);
        else yield* sessions.issue({ ...relaySessionInput, replaceSessionId: client.sessionId });
        yield* Fiber.join(first);
        yield* Fiber.join(second);
        expect(yield* Deferred.isDone(ownerInvalidated)).toBe(false);
        yield* sessions.awaitInvalidation(client.sessionId);
      }).pipe(Effect.scoped, Effect.provide(Layer.merge(layerSessionStore(), TestClock.layer()))),
  );

  it.effect("expires a connected session at its credential deadline", () =>
    Effect.gen(function* () {
      const sessions = yield* SessionStore.SessionStore;
      const client = yield* sessions.issue(relaySessionInput);
      yield* sessions.markConnected(client.sessionId);
      const invalidated = yield* Deferred.make<void>();
      const watcher = yield* sessions
        .awaitInvalidation(client.sessionId, relaySessionInput.proofKeyThumbprint)
        .pipe(
          Effect.andThen(Deferred.succeed(invalidated, undefined)),
          Effect.forkScoped({ startImmediately: true }),
        );
      yield* TestClock.adjust(Duration.minutes(59));
      expect(yield* Deferred.isDone(invalidated)).toBe(false);
      yield* TestClock.adjust(Duration.minutes(1));
      yield* Fiber.join(watcher);
      yield* sessions.awaitInvalidation(client.sessionId);
    }).pipe(Effect.scoped, Effect.provide(Layer.merge(layerSessionStore(), TestClock.layer()))),
  );

  it.effect.each([
    { name: "a renewal for the same key", renewal: {}, closesAtMinute: 119 },
    {
      name: "a renewal for the same key, on a media ticket",
      renewal: {},
      closesAtMinute: 119,
      ticket: "media",
    },
    {
      name: "a renewal for another key",
      renewal: { proofKeyThumbprint: "other-proof-key" },
      closesAtMinute: 60,
    },
    {
      name: "a renewal with fewer scopes",
      renewal: { scopes: ["orchestration:read"] as const },
      closesAtMinute: 60,
    },
    {
      name: "a renewal, until the original is revoked",
      renewal: {},
      closesAtMinute: 90,
      revoke: "original",
    },
    {
      name: "a renewal, until the renewal is revoked",
      renewal: {},
      closesAtMinute: 90,
      revoke: "renewal",
    },
  ] as const)("closes a DPoP socket at minute $closesAtMinute after $name", (testCase) =>
    Effect.gen(function* () {
      const sessions = yield* SessionStore.SessionStore;
      const client = yield* sessions.issue(relaySessionInput);
      const invalidated = yield* Deferred.make<void>();
      // Media tickets carry no proof key, so their routes wait without one.
      const watched =
        "ticket" in testCase
          ? yield* sessions.verifyWebSocketToken(
              (yield* sessions.issueWebSocketToken(client.sessionId, { audience: "media" })).token,
            )
          : {
              sessionId: client.sessionId,
              proofKeyThumbprint: relaySessionInput.proofKeyThumbprint,
            };
      const watcher = yield* sessions
        .awaitInvalidation(watched.sessionId, watched.proofKeyThumbprint)
        .pipe(
          Effect.andThen(Deferred.succeed(invalidated, undefined)),
          Effect.forkScoped({ startImmediately: true }),
        );
      yield* TestClock.adjust(Duration.minutes(59));
      const renewal = yield* sessions.issue({ ...relaySessionInput, ...testCase.renewal });
      yield* TestClock.adjust(Duration.millis((testCase.closesAtMinute - 59) * 60_000 - 1));
      expect(yield* Deferred.isDone(invalidated)).toBe(false);
      yield* TestClock.adjust(Duration.millis(1));
      if ("revoke" in testCase) {
        yield* sessions.revoke(
          testCase.revoke === "original" ? client.sessionId : renewal.sessionId,
        );
      }
      yield* Fiber.join(watcher);
    }).pipe(Effect.scoped, Effect.provide(Layer.merge(layerSessionStore(), TestClock.layer()))),
  );

  it.effect("keeps a socket on a session renewed in place until its moved deadline", () =>
    Effect.gen(function* () {
      const sessions = yield* SessionStore.SessionStore;
      const renewable = { ttl: Duration.hours(1), renewalWindow: Duration.hours(2) };
      const client = yield* sessions.issue({ ...relaySessionInput, ...renewable });
      const invalidated = yield* Deferred.make<void>();
      const watcher = yield* sessions
        .awaitInvalidation(client.sessionId, relaySessionInput.proofKeyThumbprint)
        .pipe(
          Effect.andThen(Deferred.succeed(invalidated, undefined)),
          Effect.forkScoped({ startImmediately: true }),
        );
      yield* TestClock.adjust(Duration.minutes(90));
      yield* sessions.renew(client.token, {
        proofKeyThumbprint: relaySessionInput.proofKeyThumbprint,
        consumeProof: Effect.void,
        ...renewable,
      });
      yield* TestClock.adjust(Duration.millis(120 * 60_000 - 1));
      expect(yield* Deferred.isDone(invalidated)).toBe(false);
      yield* TestClock.adjust(Duration.millis(1));
      yield* Fiber.join(watcher);
    }).pipe(Effect.scoped, Effect.provide(Layer.merge(layerSessionStore(), TestClock.layer()))),
  );

  it.effect("closes a DPoP socket when an earlier renewal in its chain is revoked", () =>
    Effect.gen(function* () {
      const sessions = yield* SessionStore.SessionStore;
      const client = yield* sessions.issue(relaySessionInput);
      const invalidated = yield* Deferred.make<void>();
      const watcher = yield* sessions
        .awaitInvalidation(client.sessionId, relaySessionInput.proofKeyThumbprint)
        .pipe(
          Effect.andThen(Deferred.succeed(invalidated, undefined)),
          Effect.forkScoped({ startImmediately: true }),
        );
      yield* TestClock.adjust(Duration.minutes(59));
      const first = yield* sessions.issue(relaySessionInput);
      yield* TestClock.adjust(Duration.minutes(59));
      yield* sessions.issue(relaySessionInput);
      // Past the first renewal's expiry, so the socket now follows the second.
      yield* TestClock.adjust(Duration.minutes(2));
      expect(yield* Deferred.isDone(invalidated)).toBe(false);
      yield* sessions.revoke(first.sessionId);
      yield* Fiber.join(watcher);
    }).pipe(Effect.scoped, Effect.provide(Layer.merge(layerSessionStore(), TestClock.layer()))),
  );

  it.effect("keeps a renewed DPoP socket when another socket on its expired session closes", () =>
    Effect.gen(function* () {
      const sessions = yield* SessionStore.SessionStore;
      const client = yield* sessions.issue(relaySessionInput);
      yield* sessions.markConnected(client.sessionId);
      const invalidated = yield* Deferred.make<void>();
      const watcher = yield* sessions
        .awaitInvalidation(client.sessionId, relaySessionInput.proofKeyThumbprint)
        .pipe(
          Effect.andThen(Deferred.succeed(invalidated, undefined)),
          Effect.forkScoped({ startImmediately: true }),
        );
      yield* TestClock.adjust(Duration.minutes(59));
      yield* sessions.issue(relaySessionInput);
      yield* TestClock.adjust(Duration.minutes(2));
      // An expired session that loses its last socket is reported as removed, not revoked.
      yield* sessions.markDisconnected(client.sessionId);
      yield* TestClock.adjust(Duration.millis(58 * 60_000 - 1));
      expect(yield* Deferred.isDone(invalidated)).toBe(false);
      yield* TestClock.adjust(Duration.millis(1));
      yield* Fiber.join(watcher);
    }).pipe(Effect.scoped, Effect.provide(Layer.merge(layerSessionStore(), TestClock.layer()))),
  );

  it.effect("keeps reusable dev auth local across disk-backed stores and restarts", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const token = "reusable-dev-auth-token-that-is-long-enough";
      const baseA = yield* fs.makeTempDirectoryScoped({ prefix: "t3-dev-auth-a-" });
      const baseB = yield* fs.makeTempDirectoryScoped({ prefix: "t3-dev-auth-b-" });
      const layerA = yield* makeDiskSessionStoreLayer(baseA, token);
      const fromA = yield* Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        const dev = yield* sessions.verify(token);
        const local = yield* sessions.issue({
          principal: SessionStore.OWNER_PRINCIPAL,
          subject: "environment-a",
        });
        const ticket = yield* sessions.issueWebSocketToken(local.sessionId);
        yield* sessions.revoke(dev.sessionId);
        return { dev, local, ticket };
      }).pipe(Effect.provide(layerA), Effect.scoped);

      const layerB = yield* makeDiskSessionStoreLayer(baseB, token);
      yield* Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        const dev = yield* sessions.verify(token);
        expect(dev.sessionId).toBe(fromA.dev.sessionId);
        expect((yield* Effect.flip(sessions.verify(fromA.local.token)))._tag).toBe(
          "InvalidSessionTokenSignatureError",
        );
        expect((yield* Effect.flip(sessions.verifyWebSocketToken(fromA.ticket.token)))._tag).toBe(
          "InvalidWebSocketTokenSignatureError",
        );
      }).pipe(Effect.provide(layerB), Effect.scoped);

      const layerReopenedB = yield* makeDiskSessionStoreLayer(baseB, token);
      yield* Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        const dev = yield* sessions.verify(token);
        expect(dev.sessionId).toBe(fromA.dev.sessionId);
        const ticket = yield* sessions.issueWebSocketToken(dev.sessionId);
        expect((yield* sessions.verifyWebSocketToken(ticket.token)).sessionId).toBe(dev.sessionId);
      }).pipe(Effect.provide(layerReopenedB), Effect.scoped);

      const layerReopenedA = yield* makeDiskSessionStoreLayer(baseA, token);
      yield* Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        expect((yield* Effect.flip(sessions.verify(token)))._tag).toBe("SessionTokenRevokedError");
      }).pipe(Effect.provide(layerReopenedA), Effect.scoped);
    }),
  );

  it.effect("carries a runtime-mode ceiling only on sessions issued with one", () =>
    Effect.gen(function* () {
      const sessions = yield* SessionStore.SessionStore;
      const capped = yield* sessions.issue({
        principal: SessionStore.OWNER_PRINCIPAL,
        subject: "mcp-client",
        method: "bearer-access-token",
        runtimeModeCeiling: "auto",
      });
      const uncapped = yield* sessions.issue({
        principal: SessionStore.OWNER_PRINCIPAL,
        method: "bearer-access-token",
      });

      expect((yield* sessions.verify(capped.token)).runtimeModeCeiling).toBe("auto");
      expect((yield* sessions.verify(uncapped.token)).runtimeModeCeiling).toBeUndefined();
    }).pipe(Effect.provide(layerSessionStore())),
  );
  it.effect("takes scopes from the session record", () =>
    Effect.gen(function* () {
      const sessions = yield* SessionStore.SessionStore;
      const secrets = yield* ServerSecretStore.ServerSecretStore;
      const legacyScopes = ["orchestration:read", "terminal:operate", "review:write"] as const;
      const issued = yield* sessions.issue({
        principal: SessionStore.OWNER_PRINCIPAL,
        subject: "one-time-token",
        scopes: legacyScopes,
      });
      const [encodedPayload] = issued.token.split(".");
      const currentClaims = base64UrlDecodeUtf8(encodedPayload!);
      expect(currentClaims).toContain('"v":1');
      const signer = yield* PayloadSigner.fromSecret(
        yield* secrets.getOrCreateRandom("server-signing-key", 32),
      );
      const resign = (claims: string) => {
        const payload = base64UrlEncode(claims);
        return signer.sign(payload).pipe(Effect.map((signature) => `${payload}.${signature}`));
      };
      const legacyToken = yield* resign(currentClaims.replace('"v":1', '"v":2'));
      const editedToken = yield* resign(
        currentClaims.replace(/"scopes":\[[^\]]*\]/, '"scopes":["access:write"]'),
      );

      expect((yield* sessions.verify(issued.token)).scopes).toEqual(legacyScopes);
      expect((yield* sessions.verify(legacyToken)).scopes).toEqual(legacyScopes);
      expect((yield* sessions.verify(editedToken)).scopes).toEqual(legacyScopes);
    }).pipe(
      Effect.provide(
        SessionStore.layer.pipe(
          Layer.provideMerge(ServerSecretStore.layer),
          Layer.provide(SqlitePersistence.layerMemory),
          Layer.provide(layerServerEnvironment(EnvironmentId.make("test-environment"))),
          Layer.provide(layerServerConfig()),
        ),
      ),
    ),
  );

  it.effect("atomically replaces active sessions with the same subject and method", () =>
    Effect.gen(function* () {
      const sessions = yield* SessionStore.SessionStore;
      const browser = yield* sessions.issue({
        principal: SessionStore.OWNER_PRINCIPAL,
        subject: "desktop-bootstrap",
        method: "browser-session-cookie",
      });
      const [firstBearer, secondBearer] = yield* Effect.all(
        [
          sessions.issue({
            principal: SessionStore.OWNER_PRINCIPAL,
            subject: "desktop-bootstrap",
            method: "bearer-access-token",
            replaceActiveForSubjectAndMethod: true,
          }),
          sessions.issue({
            principal: SessionStore.OWNER_PRINCIPAL,
            subject: "desktop-bootstrap",
            method: "bearer-access-token",
            replaceActiveForSubjectAndMethod: true,
          }),
        ],
        { concurrency: "unbounded" },
      );

      const active = yield* sessions.listActive();
      const bearerVerification = yield* Effect.all([
        sessions.verify(firstBearer.token).pipe(Effect.option),
        sessions.verify(secondBearer.token).pipe(Effect.option),
      ]);

      expect(active).toHaveLength(2);
      expect(active.find((entry) => entry.sessionId === browser.sessionId)).toBeDefined();
      expect(
        active.filter(
          (entry) =>
            entry.subject === "desktop-bootstrap" && entry.method === "bearer-access-token",
        ),
      ).toHaveLength(1);
      expect(bearerVerification.filter(Option.isSome)).toHaveLength(1);
    }).pipe(Effect.provide(layerSessionStore())),
  );

  it.effect("keeps the previous desktop session valid when replacement fails", () =>
    Effect.gen(function* () {
      const sessions = yield* SessionStore.SessionStore;
      const sql = yield* SqlClient.SqlClient;
      const previous = yield* sessions.issue({
        principal: SessionStore.OWNER_PRINCIPAL,
        subject: "desktop-bootstrap",
        method: "bearer-access-token",
      });
      yield* sql`
        CREATE TRIGGER reject_auth_session_insert BEFORE INSERT ON auth_sessions
        BEGIN
          SELECT RAISE(ABORT, 'simulated insert failure');
        END
      `;

      const error = yield* sessions
        .issue({
          principal: SessionStore.OWNER_PRINCIPAL,
          subject: "desktop-bootstrap",
          method: "bearer-access-token",
          replaceActiveForSubjectAndMethod: true,
        })
        .pipe(Effect.flip);

      expect(error._tag).toBe("SessionCredentialIssueError");
      expect((yield* sessions.verify(previous.token)).sessionId).toBe(previous.sessionId);
      expect((yield* sessions.listActive()).map((session) => session.sessionId)).toEqual([
        previous.sessionId,
      ]);
    }).pipe(Effect.provide(Layer.mergeAll(layerSessionStore(), SqlitePersistence.layerMemory))),
  );

  it.effect.each(["insert", "revoke"] as const)(
    "keeps existing browser sessions valid when replacement cannot %s",
    (operation) =>
      Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        const sql = yield* SqlClient.SqlClient;
        const previous = yield* sessions.issue({
          principal: SessionStore.OWNER_PRINCIPAL,
          subject: "one-time-token",
        });
        const unrelated = yield* sessions.issue({
          principal: SessionStore.OWNER_PRINCIPAL,
          subject: "one-time-token",
        });
        if (operation === "insert") {
          yield* sql`
            CREATE TRIGGER reject_auth_session_insert BEFORE INSERT ON auth_sessions
            BEGIN
              SELECT RAISE(ABORT, 'simulated insert failure');
            END
          `;
        } else {
          yield* sql`
            CREATE TRIGGER reject_auth_session_revocation BEFORE UPDATE OF revoked_at ON auth_sessions
            BEGIN
              SELECT RAISE(ABORT, 'simulated revocation failure');
            END
          `;
        }

        const error = yield* sessions
          .issue({
            principal: SessionStore.OWNER_PRINCIPAL,
            subject: "replacement-pairing",
            scopes: ["orchestration:read"],
            replaceSessionId: previous.sessionId,
          })
          .pipe(Effect.flip);

        expect(error._tag).toBe("SessionCredentialIssueError");
        expect((yield* sessions.verify(previous.token)).sessionId).toBe(previous.sessionId);
        expect((yield* sessions.verify(unrelated.token)).sessionId).toBe(unrelated.sessionId);
        expect((yield* sessions.listActive()).map((session) => session.sessionId).sort()).toEqual(
          [previous.sessionId, unrelated.sessionId].sort(),
        );
      }).pipe(Effect.provide(Layer.mergeAll(layerSessionStore(), SqlitePersistence.layerMemory))),
  );

  it.effect("rejects websocket tokens once the parent session has expired", () =>
    Effect.gen(function* () {
      const sessions = yield* SessionStore.SessionStore;
      const issued = yield* sessions.issue({
        principal: SessionStore.OWNER_PRINCIPAL,
        method: "bearer-access-token",
        subject: "short-lived",
        ttl: Duration.seconds(1),
      });
      const websocket = yield* sessions.issueWebSocketToken(issued.sessionId);

      yield* TestClock.adjust(Duration.seconds(2));

      const error = yield* Effect.flip(sessions.verifyWebSocketToken(websocket.token));
      expect(error._tag).toBe("WebSocketSessionExpiredError");
      if (error._tag === "WebSocketSessionExpiredError") {
        expect(error.sessionId).toBe(issued.sessionId);
        expect(error.expiresAt.epochMilliseconds).toBe(issued.expiresAt.epochMilliseconds);
        expect(error.observedAt.epochMilliseconds).toBeGreaterThan(
          error.expiresAt.epochMilliseconds,
        );
      }

      yield* sessions.revoke(issued.sessionId);
      expect((yield* Effect.flip(sessions.verify(issued.token)))._tag).toBe(
        "SessionTokenRevokedError",
      );
      expect((yield* Effect.flip(sessions.verifyWebSocketToken(websocket.token)))._tag).toBe(
        "WebSocketSessionRevokedError",
      );
    }).pipe(Effect.provide(Layer.merge(layerSessionStore(), TestClock.layer()))),
  );

  it.effect("extends a session once per step and refuses one that has ended", () =>
    Effect.gen(function* () {
      const sessions = yield* SessionStore.SessionStore;
      const step = Duration.days(1);
      const issued = yield* sessions.issue({
        principal: SessionStore.OWNER_PRINCIPAL,
        subject: "owner",
      });
      const idle = yield* sessions.issue({
        principal: SessionStore.OWNER_PRINCIPAL,
        subject: "owner",
      });
      const millis = (expiresAt: Option.Option<DateTime.Utc>) =>
        Option.getOrNull(Option.map(expiresAt, (value) => value.epochMilliseconds));
      const stored = sessions
        .listActive()
        .pipe(
          Effect.map(
            (active) =>
              active.find((entry) => entry.sessionId === issued.sessionId)?.expiresAt
                .epochMilliseconds,
          ),
        );

      // Less than a step short: the row keeps its expiry.
      const near = DateTime.toUtc(DateTime.add(issued.expiresAt, { hours: 12 }));
      expect(millis(yield* sessions.extend(issued.sessionId, near, step))).toBe(
        issued.expiresAt.epochMilliseconds,
      );
      expect(yield* stored).toBe(issued.expiresAt.epochMilliseconds);

      const renewed = DateTime.toUtc(DateTime.add(issued.expiresAt, { days: 20 }));
      expect(millis(yield* sessions.extend(issued.sessionId, renewed, step))).toBe(
        renewed.epochMilliseconds,
      );
      // A second use that read the old expiry finds the row renewed and takes its deadline.
      const overlapping = DateTime.add(renewed, { minutes: 1 });
      expect(millis(yield* sessions.extend(issued.sessionId, overlapping, step))).toBe(
        renewed.epochMilliseconds,
      );
      expect(yield* stored).toBe(renewed.epochMilliseconds);

      yield* sessions.revoke(issued.sessionId);
      expect(millis(yield* sessions.extend(issued.sessionId, overlapping, step))).toBeNull();

      yield* TestClock.setTime(idle.expiresAt.epochMilliseconds);
      const afterExpiry = DateTime.toUtc(DateTime.add(idle.expiresAt, { days: 30 }));
      expect(millis(yield* sessions.extend(idle.sessionId, afterExpiry, step))).toBeNull();
    }).pipe(Effect.provide(Layer.merge(layerSessionStore(), TestClock.layer()))),
  );

  it.effect("lists active sessions, tracks connectivity, and revokes other sessions", () =>
    Effect.gen(function* () {
      const sessions = yield* SessionStore.SessionStore;
      const administrative = yield* sessions.issue({
        principal: SessionStore.OWNER_PRINCIPAL,
        subject: "desktop-bootstrap",
        scopes: ["orchestration:read", "access:write"],
        client: {
          label: "Desktop app",
          deviceType: "desktop",
          os: "macOS",
          browser: "Electron",
        },
      });
      const client = yield* sessions.issue({
        principal: SessionStore.OWNER_PRINCIPAL,
        subject: "one-time-token",
        scopes: ["orchestration:read"],
        method: "dpop-access-token",
        proofKeyThumbprint: "iphone-key",
        client: {
          label: "Julius iPhone",
          deviceType: "mobile",
          os: "iOS",
          browser: "Safari",
          ipAddress: "192.168.1.88",
        },
      });
      const clientWebSocket = yield* sessions.issueWebSocketToken(client.sessionId);

      yield* sessions.markConnected(client.sessionId);
      const beforeRevoke = yield* sessions.listActive();
      const revokedCount = yield* sessions.revokeAllExcept(administrative.sessionId);
      const afterRevoke = yield* sessions.listActive();
      const revokedClient = yield* Effect.flip(sessions.verify(client.token));
      const revokedClientWebSocket = yield* Effect.flip(
        sessions.verifyWebSocketToken(clientWebSocket.token),
      );

      expect(beforeRevoke).toHaveLength(2);
      expect(
        beforeRevoke.map((entry) => [entry.sessionId, entry.proofKeyThumbprint]).toSorted(),
      ).toEqual(
        [
          [administrative.sessionId, undefined],
          [client.sessionId, "iphone-key"],
        ].toSorted(),
      );
      expect(beforeRevoke.find((entry) => entry.sessionId === client.sessionId)?.connected).toBe(
        true,
      );
      expect(beforeRevoke.find((entry) => entry.sessionId === client.sessionId)?.client.label).toBe(
        "Julius iPhone",
      );
      expect(
        beforeRevoke.find((entry) => entry.sessionId === administrative.sessionId)?.client
          .deviceType,
      ).toBe("desktop");
      expect(revokedCount).toBe(1);
      expect(afterRevoke).toHaveLength(1);
      expect(afterRevoke[0]?.sessionId).toBe(administrative.sessionId);
      expect(revokedClient._tag).toBe("SessionTokenRevokedError");
      if (revokedClient._tag === "SessionTokenRevokedError") {
        expect(revokedClient.sessionId).toBe(client.sessionId);
        expect(revokedClient.revokedAt.epochMilliseconds).toBeGreaterThanOrEqual(0);
      }
      expect(revokedClientWebSocket._tag).toBe("WebSocketSessionRevokedError");
      if (revokedClientWebSocket._tag === "WebSocketSessionRevokedError") {
        expect(revokedClientWebSocket.sessionId).toBe(client.sessionId);
        expect(revokedClientWebSocket.revokedAt.epochMilliseconds).toBeGreaterThanOrEqual(0);
      }
    }).pipe(Effect.provide(layerSessionStore())),
  );

  it.effect(
    "rebuilds active token from claims for live DPoP sessions after short-lived access-token expiry, until session expiry or revocation",
    () =>
      Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        const issued = yield* sessions.issue({
          principal: SessionStore.OWNER_PRINCIPAL,
          subject: "dpop-client",
          method: "dpop-access-token",
          ttl: Duration.minutes(5),
          renewalWindow: Duration.days(30),
          proofKeyThumbprint: "dpop-jkt-thumbprint",
        });
        const claimsSegment = issued.token.split(".")[0]!;

        // Advance past short-lived token TTL (5m) while the 30d DPoP renewal window is still active.
        yield* TestClock.adjust(Duration.minutes(10));
        const verifyExpired = yield* Effect.flip(sessions.verify(issued.token));
        expect(verifyExpired._tag).toBe("SessionTokenExpiredError");
        const rebuilt = yield* sessions.rebuildActiveSessionTokenFromClaims(claimsSegment);
        expect(Option.getOrNull(rebuilt)).toBe(issued.token);

        // Once the DPoP session is revoked, claims rebuild MUST return None.
        yield* sessions.revoke(issued.sessionId);
        const afterRevoke = yield* sessions.rebuildActiveSessionTokenFromClaims(claimsSegment);
        expect(Option.isNone(afterRevoke)).toBe(true);
      }).pipe(Effect.provide(Layer.merge(layerSessionStore(), TestClock.layer()))),
  );

  it.effect(
    "SessionStore.isActive never returns a stale true when a readerWorker read races with revoke",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const staleReadEntered = yield* Deferred.make<void>();
          const releaseStaleRead = yield* Deferred.make<void>();
          const revokeEntered = yield* Deferred.make<void>();
          const releaseRevoke = yield* Deferred.make<void>();
          const replaceEntered = yield* Deferred.make<void>();
          const releaseReplace = yield* Deferred.make<void>();
          let holdNextGetById = false;
          let getByIdCalls = 0;
          let holdNextRevoke = false;
          let holdNextReplace = false;

          const wrappedAuthSessions = Layer.effect(
            AuthSessions.AuthSessionRepository,
            Effect.gen(function* () {
              const base = yield* AuthSessions.AuthSessionRepository;
              return AuthSessions.AuthSessionRepository.of({
                ...base,
                getById: (input) =>
                  Effect.gen(function* () {
                    getByIdCalls += 1;
                    const row = yield* base.getById(input);
                    if (holdNextGetById) {
                      holdNextGetById = false;
                      yield* Deferred.succeed(staleReadEntered, undefined);
                      yield* Deferred.await(releaseStaleRead);
                    }
                    return row;
                  }),
                revoke: (input) =>
                  Effect.gen(function* () {
                    if (holdNextRevoke) {
                      holdNextRevoke = false;
                      yield* Deferred.succeed(revokeEntered, undefined);
                      yield* Deferred.await(releaseRevoke);
                    }
                    return yield* base.revoke(input);
                  }),
                createReplacingActive: (input) =>
                  Effect.gen(function* () {
                    const replaced = yield* base.createReplacingActive(input);
                    if (holdNextReplace) {
                      holdNextReplace = false;
                      yield* Deferred.succeed(replaceEntered, undefined);
                      yield* Deferred.await(releaseReplace);
                    }
                    return replaced;
                  }),
              });
            }),
          ).pipe(Layer.provide(AuthSessions.layer));

          const testLayer = Layer.effect(SessionStore.SessionStore, SessionStore.make).pipe(
            Layer.provide(wrappedAuthSessions),
            Layer.provideMerge(Collaborators.layer),
            Layer.provideMerge(SqlitePersistence.layerMemory),
            Layer.provide(ServerSecretStore.layer),
            Layer.provide(layerServerEnvironment(EnvironmentId.make("test-race-env"))),
            Layer.provide(layerServerConfig()),
          );

          yield* Effect.gen(function* () {
            const sessions = yield* SessionStore.SessionStore;
            const sql = yield* SqlClient.SqlClient;
            const collaborators = yield* Collaborators.CollaboratorRepository;

            // 1. Stale readerWorker read completes AFTER revoke commits concurrently.
            const session1 = yield* sessions.issue({
              principal: SessionStore.OWNER_PRINCIPAL,
              subject: "race-client-1",
              method: "bearer-access-token",
              ttl: Duration.hours(1),
            });
            holdNextGetById = true;
            const activeFiber1 = yield* Effect.forkScoped(sessions.isActive(session1.sessionId), {
              startImmediately: true,
            });
            yield* Deferred.await(staleReadEntered);
            expect(yield* sessions.revoke(session1.sessionId)).toBe(true);
            yield* Deferred.succeed(releaseStaleRead, undefined);
            expect(yield* Fiber.join(activeFiber1)).toBe(false);

            // 2. isActive parks deterministically on the gate while revoke is in flight, then returns false.
            const session2 = yield* sessions.issue({
              principal: SessionStore.OWNER_PRINCIPAL,
              subject: "race-client-2",
              method: "bearer-access-token",
              ttl: Duration.hours(1),
            });
            holdNextRevoke = true;
            const revokeFiber = yield* Effect.forkScoped(sessions.revoke(session2.sessionId), {
              startImmediately: true,
            });
            yield* Deferred.await(revokeEntered);
            const callsBeforeGateWait = getByIdCalls;
            const activeFiber2 = yield* Effect.forkScoped(sessions.isActive(session2.sessionId), {
              startImmediately: true,
            });
            expect(getByIdCalls).toBe(callsBeforeGateWait);
            expect(activeFiber2.pollUnsafe()).toBeUndefined();
            yield* Deferred.succeed(releaseRevoke, undefined);
            expect(yield* Fiber.join(revokeFiber)).toBe(true);
            expect(yield* Fiber.join(activeFiber2)).toBe(false);

            // 3. Rolling back a transactional replacement never poisons revokedSessionIdsCache.
            const session3 = yield* sessions.issue({
              principal: SessionStore.OWNER_PRINCIPAL,
              subject: "race-client-3",
              method: "bearer-access-token",
              ttl: Duration.hours(1),
            });
            const gate = sessions.withRevocationGate;
            expect(gate).toBeDefined();
            const rollbackErr = yield* gate!(
              sql.withTransaction(
                sessions
                  .issue({
                    principal: SessionStore.OWNER_PRINCIPAL,
                    subject: "race-client-3",
                    method: "bearer-access-token",
                    ttl: Duration.hours(1),
                    replaceSessionId: session3.sessionId,
                  })
                  .pipe(Effect.andThen(Effect.fail("rollback-replace"))),
              ),
            ).pipe(Effect.flip);
            expect(rollbackErr).toBe("rollback-replace");
            expect(yield* sessions.isActive(session3.sessionId)).toBe(true);

            // 4. Outer withRevocationGate holds isActive across transactional revokeByCollaborator
            //    through commit+afterCommit (returning false) and releases cleanly on rollback (true).
            const collaboratorId = CollaboratorId.make("collab:tx-gate");
            yield* collaborators.create({
              id: collaboratorId,
              name: "Tx Gate",
              initials: "TG",
              defaultAccess: "read",
              createdAt: "2026-12-01T00:00:00.000Z",
            });
            const collabSession = yield* sessions.issue({
              principal: { kind: "collaborator", collaboratorId },
              subject: "collab-tx-client",
              method: "bearer-access-token",
              ttl: Duration.hours(1),
            });
            expect(yield* sessions.isActive(collabSession.sessionId)).toBe(true);

            const rollbackTxEntered = yield* Deferred.make<void>();
            const releaseRollbackTx = yield* Deferred.make<void>();
            const rollbackTxFiber = yield* Effect.forkScoped(
              gate!(
                sql.withTransaction(
                  sessions
                    .revokeByCollaborator(collaboratorId)
                    .pipe(
                      Effect.andThen(Deferred.succeed(rollbackTxEntered, undefined)),
                      Effect.andThen(Deferred.await(releaseRollbackTx)),
                      Effect.andThen(Effect.fail("rollback-collab-revoke")),
                    ),
                ),
              ).pipe(Effect.flip),
              { startImmediately: true },
            );
            yield* Deferred.await(rollbackTxEntered);
            const callsBeforeRollbackWait = getByIdCalls;
            const activeDuringRollbackTx = yield* Effect.forkScoped(
              sessions.isActive(collabSession.sessionId),
              { startImmediately: true },
            );
            expect(getByIdCalls).toBe(callsBeforeRollbackWait);
            expect(activeDuringRollbackTx.pollUnsafe()).toBeUndefined();
            yield* Deferred.succeed(releaseRollbackTx, undefined);
            expect(yield* Fiber.join(rollbackTxFiber)).toBe("rollback-collab-revoke");
            expect(yield* Fiber.join(activeDuringRollbackTx)).toBe(true);

            const commitTxEntered = yield* Deferred.make<void>();
            const releaseCommitTx = yield* Deferred.make<void>();
            const commitTxFiber = yield* Effect.forkScoped(
              gate!(
                sql.withTransaction(
                  sessions.revokeByCollaborator(collaboratorId).pipe(
                    Effect.tap(() => Deferred.succeed(commitTxEntered, undefined)),
                    Effect.tap(() => Deferred.await(releaseCommitTx)),
                  ),
                ),
              ),
              { startImmediately: true },
            );
            yield* Deferred.await(commitTxEntered);
            const callsBeforeCommitWait = getByIdCalls;
            const activeDuringCommitTx = yield* Effect.forkScoped(
              sessions.isActive(collabSession.sessionId),
              { startImmediately: true },
            );
            expect(getByIdCalls).toBe(callsBeforeCommitWait);
            expect(activeDuringCommitTx.pollUnsafe()).toBeUndefined();
            yield* Deferred.succeed(releaseCommitTx, undefined);
            expect(yield* Fiber.join(commitTxFiber)).toBe(1);
            expect(yield* Fiber.join(activeDuringCommitTx)).toBe(false);

            // 5. R9-B2(a): Rolling back a transactional SessionStore.revoke never poisons revokedSessionIdsCache.
            const sessionRollbackRevoke = yield* sessions.issue({
              principal: SessionStore.OWNER_PRINCIPAL,
              subject: "race-client-rollback-revoke",
              method: "bearer-access-token",
              ttl: Duration.hours(1),
            });
            const revokeRollbackErr = yield* sql
              .withTransaction(
                sessions
                  .revoke(sessionRollbackRevoke.sessionId)
                  .pipe(Effect.andThen(Effect.fail("rollback-direct-revoke"))),
              )
              .pipe(Effect.flip);
            expect(revokeRollbackErr).toBe("rollback-direct-revoke");
            expect(yield* sessions.isActive(sessionRollbackRevoke.sessionId)).toBe(true);

            // 6. R9-B2(b): Standalone owner replacement runs createReplacingActive + sql.afterCommit
            //    in one enclosing transaction: interrupting after createReplacingActive rolls back
            //    atomically (no split between DB commit and cache/clientRemoved), and a completed
            //    replacement atomically revokes + emits clientRemoved.
            const changes = yield* Queue.unbounded<SessionStore.SessionCredentialChange>();
            yield* Stream.runForEach(sessions.streamChanges, (change) =>
              Queue.offer(changes, change),
            ).pipe(Effect.forkScoped({ startImmediately: true }));
            const ownerReplaced = yield* sessions.issue({
              principal: SessionStore.OWNER_PRINCIPAL,
              subject: "owner-replace-atomic",
              method: "bearer-access-token",
              ttl: Duration.hours(1),
            });
            holdNextReplace = true;
            const ownerReplaceFiber = yield* Effect.forkScoped(
              sessions.issue({
                principal: SessionStore.OWNER_PRINCIPAL,
                subject: "owner-replace-atomic",
                method: "bearer-access-token",
                ttl: Duration.hours(1),
                replaceSessionId: ownerReplaced.sessionId,
              }),
              { startImmediately: true },
            );
            yield* Deferred.await(replaceEntered);
            const interruptOwnerReplace = yield* Effect.forkScoped(
              Fiber.interrupt(ownerReplaceFiber),
              { startImmediately: true },
            );
            yield* Deferred.succeed(releaseReplace, undefined);
            yield* Fiber.join(interruptOwnerReplace);
            // Rolled back cleanly: original owner session stays active and no clientRemoved emitted.
            expect(yield* sessions.isActive(ownerReplaced.sessionId)).toBe(true);
            const drainedAfterInterrupt = yield* Queue.clear(changes);
            expect(
              drainedAfterInterrupt.some(
                (event) =>
                  event.type === "clientRemoved" && event.sessionId === ownerReplaced.sessionId,
              ),
            ).toBe(false);

            // Uninterrupted owner replacement commits DB, cache, and clientRemoved together.
            yield* sessions.issue({
              principal: SessionStore.OWNER_PRINCIPAL,
              subject: "owner-replace-atomic",
              method: "bearer-access-token",
              ttl: Duration.hours(1),
              replaceSessionId: ownerReplaced.sessionId,
            });
            expect(yield* sessions.isActive(ownerReplaced.sessionId)).toBe(false);
            let sawRemoved = false;
            while (!sawRemoved) {
              const event = yield* Queue.take(changes);
              if (event.type === "clientRemoved" && event.sessionId === ownerReplaced.sessionId) {
                sawRemoved = true;
              }
            }
            expect(sawRemoved).toBe(true);
          }).pipe(Effect.provide(testLayer));
        }),
      ),
  );
});
