import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { expect, it } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Queue from "effect/Queue";
import * as SqlClient from "effect/sql/SqlClient";
import * as Stream from "effect/Stream";
import * as TestClock from "effect/testing/TestClock";

import * as ServerConfig from "../config.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import * as Collaborators from "../persistence/Collaborators.ts";
import * as SqlitePersistence from "../persistence/Sqlite.ts";
import * as PayloadSigner from "./PayloadSigner.ts";
import * as ServerSecretStore from "./ServerSecretStore.ts";
import * as SessionStore from "./SessionStore.ts";
import { base64UrlDecodeUtf8, base64UrlEncode } from "./utils.ts";

const layerSessionStore = SessionStore.layer.pipe(
  Layer.provideMerge(Collaborators.layer),
  Layer.provideMerge(ServerSecretStore.layer),
  Layer.provideMerge(SqlitePersistence.layerMemory),
  Layer.provide(
    Layer.succeed(ServerEnvironment.ServerEnvironmentIdentity, {
      getEnvironmentId: Effect.succeed(EnvironmentId.make("test-environment")),
    }),
  ),
  Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix: "t3-session-collaborator-" })),
);

const bob = CollaboratorId.make("collab:bob");
const carol = CollaboratorId.make("collab:carol");
const asBob: SessionStore.SessionPrincipal = { kind: "collaborator", collaboratorId: bob };

const addCollaborator = (id: CollaboratorId, name: string) =>
  Effect.gen(function* () {
    const repository = yield* Collaborators.CollaboratorRepository;
    yield* repository.create({
      id,
      name,
      initials: name.slice(0, 1),
      defaultAccess: "read",
      createdAt: "2026-12-01T00:00:00.000Z",
    });
  });

/** Re-signs a token's claims after `edit`, as only someone holding the signing key could. */
const resigned = (token: string, edit: (claims: Record<string, unknown>) => void) =>
  Effect.gen(function* () {
    const secrets = yield* ServerSecretStore.ServerSecretStore;
    const signer = yield* PayloadSigner.fromSecret(
      yield* secrets.getOrCreateRandom(SessionStore.SIGNING_SECRET_NAME, 32),
    );
    const claims = JSON.parse(base64UrlDecodeUtf8(token.split(".")[0]!)) as Record<string, unknown>;
    edit(claims);
    const payload = base64UrlEncode(JSON.stringify(claims));
    return `${payload}.${yield* signer.sign(payload)}`;
  });

it.layer(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer))(
  "SessionStore collaborators",
  (it) => {
    it.effect("binds the collaborator into signed claims, the row and the session list", () =>
      Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        yield* addCollaborator(bob, "Bob");
        const issued = yield* sessions.issue({ principal: asBob, subject: "one-time-token" });
        expect(issued.collaboratorId).toBe(bob);
        const claims = JSON.parse(base64UrlDecodeUtf8(issued.token.split(".")[0]!));
        // v3 so a server that predates collaborators refuses the token rather than trusting it.
        expect(claims).toMatchObject({ v: 3, cid: bob });

        expect((yield* sessions.verify(issued.token)).collaboratorId).toBe(bob);
        const listed = (yield* sessions.listActive()).find((s) => s.sessionId === issued.sessionId);
        expect(listed?.collaboratorId).toBe(bob);

        const owner = yield* sessions.issue({ principal: SessionStore.OWNER_PRINCIPAL });
        expect((yield* sessions.verify(owner.token)).collaboratorId).toBeUndefined();
        expect(base64UrlDecodeUtf8(owner.token.split(".")[0]!)).toContain('"v":1');
      }).pipe(Effect.provide(layerSessionStore)),
    );

    it.effect("refuses claims that disagree with the row about the collaborator", () =>
      Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        yield* addCollaborator(bob, "Bob");
        yield* addCollaborator(carol, "Carol");
        const collaborator = yield* sessions.issue({ principal: asBob });
        const owner = yield* sessions.issue({ principal: SessionStore.OWNER_PRINCIPAL });

        const shed = yield* resigned(collaborator.token, (claims) => {
          delete claims.cid;
          claims.v = 1;
        });
        const swapped = yield* resigned(collaborator.token, (claims) => {
          claims.cid = carol;
        });
        const raised = yield* resigned(owner.token, (claims) => {
          claims.cid = bob;
        });
        for (const token of [shed, swapped, raised]) {
          expect((yield* Effect.flip(sessions.verify(token)))._tag).toBe(
            "UnknownSessionTokenError",
          );
        }
      }).pipe(Effect.provide(layerSessionStore)),
    );

    it.effect("binds websocket tickets to the session's collaborator", () =>
      Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        yield* addCollaborator(bob, "Bob");
        const issued = yield* sessions.issue({ principal: asBob });
        const ticket = yield* sessions.issueWebSocketToken(issued.sessionId, {
          collaboratorId: bob,
        });
        expect((yield* sessions.verifyWebSocketToken(ticket.token)).collaboratorId).toBe(bob);

        const unbound = yield* sessions.issueWebSocketToken(issued.sessionId);
        expect((yield* Effect.flip(sessions.verifyWebSocketToken(unbound.token)))._tag).toBe(
          "UnknownWebSocketSessionError",
        );
      }).pipe(Effect.provide(layerSessionStore)),
    );

    it.effect("ends every credential of a collaborator once the collaborator is revoked", () =>
      Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        const repository = yield* Collaborators.CollaboratorRepository;
        yield* addCollaborator(bob, "Bob");
        const renewable = yield* sessions.issue({
          principal: asBob,
          subject: "one-time-token",
          method: "dpop-access-token",
          proofKeyThumbprint: "bob-key",
          ttl: Duration.hours(1),
          renewalWindow: Duration.days(30),
        });
        const ticket = yield* sessions.issueWebSocketToken(renewable.sessionId, {
          collaboratorId: bob,
        });
        const owner = yield* sessions.issue({ principal: SessionStore.OWNER_PRINCIPAL });

        yield* repository.revoke({ id: bob, revokedAt: "2026-12-02T00:00:00.000Z" });

        expect((yield* Effect.flip(sessions.verify(renewable.token)))._tag).toBe(
          "SessionTokenRevokedError",
        );
        expect((yield* Effect.flip(sessions.verifyWebSocketToken(ticket.token)))._tag).toBe(
          "WebSocketSessionRevokedError",
        );
        const renewal = yield* Effect.flip(
          sessions.renew(renewable.token, {
            proofKeyThumbprint: "bob-key",
            ttl: Duration.hours(1),
            renewalWindow: Duration.days(30),
            consumeProof: Effect.void,
          }),
        );
        expect(renewal._tag).toBe("SessionTokenRevokedError");
        expect((yield* sessions.listActive()).map((session) => session.sessionId)).toEqual([
          owner.sessionId,
        ]);
        yield* sessions.verify(owner.token);
      }).pipe(Effect.provide(layerSessionStore)),
    );

    it.effect("revokes only the named collaborator's sessions", () =>
      Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        yield* addCollaborator(bob, "Bob");
        yield* addCollaborator(carol, "Carol");
        const bobs = yield* sessions.issue({ principal: asBob });
        const carols = yield* sessions.issue({
          principal: { kind: "collaborator", collaboratorId: carol },
        });
        const owner = yield* sessions.issue({ principal: SessionStore.OWNER_PRINCIPAL });

        expect(yield* sessions.revokeByCollaborator(bob)).toBe(1);
        expect((yield* Effect.flip(sessions.verify(bobs.token)))._tag).toBe(
          "SessionTokenRevokedError",
        );
        yield* sessions.verify(carols.token);
        yield* sessions.verify(owner.token);
      }).pipe(Effect.provide(layerSessionStore)),
    );

    it.effect("announces a collaborator's revoked sessions only once the revoke commits", () =>
      Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        const sql = yield* SqlClient.SqlClient;
        yield* addCollaborator(bob, "Bob");
        const bobs = yield* sessions.issue({ principal: asBob });
        const owner = yield* sessions.issue({ principal: SessionStore.OWNER_PRINCIPAL });
        yield* sessions.markConnected(bobs.sessionId);
        const changes = yield* Queue.unbounded<SessionStore.SessionCredentialChange>();
        // Started at once, so it is subscribed before anything below publishes.
        yield* Stream.runForEach(sessions.streamChanges, (change) =>
          Queue.offer(changes, change),
        ).pipe(Effect.forkScoped({ startImmediately: true }));
        const nextRemoved = Effect.gen(function* () {
          while (true) {
            const change = yield* Queue.take(changes);
            if (change.type === "clientRemoved") return change.sessionId;
          }
        });
        const bobConnected = sessions
          .listActive()
          .pipe(
            Effect.map(
              (active) => active.find((session) => session.sessionId === bobs.sessionId)?.connected,
            ),
          );

        // Rolled back: nothing was revoked, so no socket hears it was and Bob stays connected.
        yield* sql
          .withTransaction(
            sessions.revokeByCollaborator(bob).pipe(Effect.andThen(Effect.fail("rolled back"))),
          )
          .pipe(Effect.flip);
        expect(yield* bobConnected).toBe(true);
        yield* sessions.revoke(owner.sessionId);
        expect(yield* nextRemoved).toBe(owner.sessionId);

        // Committed: the removal is published after the commit, when a reader sees the revoke.
        yield* sql.withTransaction(sessions.revokeByCollaborator(bob));
        expect(yield* nextRemoved).toBe(bobs.sessionId);
        expect(yield* sessions.isActive(bobs.sessionId)).toBe(false);
      }).pipe(Effect.provide(layerSessionStore)),
    );

    it.effect("keeps a DPoP socket only through a renewal by the same collaborator", () =>
      Effect.gen(function* () {
        const sessions = yield* SessionStore.SessionStore;
        yield* addCollaborator(bob, "Bob");
        const input = {
          subject: "one-time-token",
          method: "dpop-access-token",
          proofKeyThumbprint: "shared-key",
          ttl: Duration.hours(1),
        } as const;
        const original = yield* sessions.issue({ ...input, principal: asBob });
        const invalidated = yield* Deferred.make<void>();
        yield* sessions
          .awaitInvalidation(original.sessionId, "shared-key")
          .pipe(
            Effect.andThen(Deferred.succeed(invalidated, undefined)),
            Effect.forkScoped({ startImmediately: true }),
          );
        yield* TestClock.adjust(Duration.minutes(59));
        // The same key, now acting as the owner, must not carry the collaborator's socket on.
        yield* sessions.issue({ ...input, principal: SessionStore.OWNER_PRINCIPAL });
        yield* TestClock.adjust(Duration.minutes(1));
        expect(yield* Deferred.isDone(invalidated)).toBe(true);
      }).pipe(Effect.scoped, Effect.provide(Layer.merge(layerSessionStore, TestClock.layer()))),
    );
  },
);
