import * as NodePlatformCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import {
  AuthCollaboratorReadOnlyScopes,
  AuthCollaboratorWorkspaceScopes,
  AuthSettingsWriteScope,
  collaboratorMcpClientScopes,
} from "@t3tools/contracts/auth";
import { COLLABORATOR_ACCESS_CAPABILITY, CollaboratorId } from "@t3tools/contracts/collaborator";
import { expect, it } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as SqlClient from "effect/sql/SqlClient";
import * as TestClock from "effect/testing/TestClock";
import { writeFileStringAtomically } from "@t3tools/shared/atomicWrite";

import * as ServerConfig from "../config.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import * as Collaborators from "../persistence/Collaborators.ts";
import * as SqlitePersistence from "../persistence/Sqlite.ts";
import * as ManagedPolicy from "../policy/ManagedPolicy.ts";
import * as ServerSettings from "../serverSettings.ts";
import * as EnvironmentAuth from "./EnvironmentAuth.ts";
import * as EnvironmentAuthPolicy from "./EnvironmentAuthPolicy.ts";
import * as PairingGrantStore from "./PairingGrantStore.ts";
import * as ServerSecretStore from "./ServerSecretStore.ts";
import * as SessionStore from "./SessionStore.ts";

const layerEnvironmentAuth = EnvironmentAuth.layer.pipe(
  Layer.provide(ManagedPolicy.layerTest()),
  Layer.provideMerge(SqlitePersistence.layerMemory),
  Layer.provide(ServerSecretStore.layer),
  Layer.provide(ServerEnvironment.layerIdentity),
  Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix: "t3-auth-collaborator-test-" })),
);

/** A hook that runs once, the next time its point is reached. */
const makeHook = () => {
  const hook = { run: Effect.void as Effect.Effect<void> };
  const take = Effect.suspend(() => {
    const run = hook.run;
    hook.run = Effect.void;
    return run;
  });
  return Object.assign(hook, { take });
};
const beforeNextIssue = makeHook();
const failNextCollaboratorRevoke = { failing: false };
const layerSessionStoreWithHook = Layer.effect(
  SessionStore.SessionStore,
  Effect.gen(function* () {
    const store = yield* SessionStore.SessionStore;
    return SessionStore.SessionStore.of({
      ...store,
      issue: (input) => beforeNextIssue.take.pipe(Effect.andThen(store.issue(input))),
      revokeByCollaborator: (collaboratorId) =>
        Effect.suspend(() => {
          if (!failNextCollaboratorRevoke.failing)
            return store.revokeByCollaborator(collaboratorId);
          failNextCollaboratorRevoke.failing = false;
          return Effect.die("session storage is unavailable");
        }),
    });
  }),
).pipe(Layer.provide(SessionStore.layer));
const beforeNextLinkInsert = makeHook();
const afterNextConsume = makeHook();
const layerPairingGrantStoreWithHooks = Layer.effect(
  PairingGrantStore.PairingGrantStore,
  Effect.gen(function* () {
    const store = yield* PairingGrantStore.PairingGrantStore;
    return PairingGrantStore.PairingGrantStore.of({
      ...store,
      issueOneTimeToken: (input) =>
        beforeNextLinkInsert.take.pipe(Effect.andThen(store.issueOneTimeToken(input))),
      consume: (credential, input) =>
        store.consume(credential, input).pipe(Effect.tap(() => afterNextConsume.take)),
    });
  }),
).pipe(Layer.provide(PairingGrantStore.layer));

const layerEnvironmentAuthWithSettings = Layer.effect(
  EnvironmentAuth.EnvironmentAuth,
  EnvironmentAuth.make,
).pipe(
  Layer.provideMerge(Collaborators.layer),
  Layer.provideMerge(layerPairingGrantStoreWithHooks),
  Layer.provideMerge(layerSessionStoreWithHook),
  Layer.provideMerge(EnvironmentAuthPolicy.layer),
  Layer.provideMerge(ServerSettings.layerTest()),
  // Merged so a test can build a second EnvironmentAuth, as a restart would, over the same state.
  Layer.provideMerge(ManagedPolicy.layerTest()),
  Layer.provideMerge(SqlitePersistence.layerMemory),
  Layer.provideMerge(ServerSecretStore.layer),
  Layer.provideMerge(ServerEnvironment.layerIdentity),
  Layer.provideMerge(
    ServerConfig.layerTest(process.cwd(), { prefix: "t3-auth-collaborator-test-" }),
  ),
);

/** Completes once, the next time the settings file is read after `armed` is set. */
const settingsRead = { armed: false, read: Deferred.makeUnsafe<void>() };
const layerSettingsFileSystem = Layer.effect(
  FileSystem.FileSystem,
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem;
    const { settingsPath } = yield* ServerConfig.ServerConfig;
    return FileSystem.FileSystem.of({
      ...fs,
      readFileString: (path, encoding) =>
        Effect.suspend(() => {
          if (path !== settingsPath || !settingsRead.armed)
            return fs.readFileString(path, encoding);
          settingsRead.armed = false;
          return Deferred.succeed(settingsRead.read, undefined).pipe(
            Effect.andThen(fs.readFileString(path, encoding)),
          );
        }),
    });
  }),
);
/** Runs around the next write of `sign_out_pending = true`, by the settings or by a sign-out. */
const aroundNextPendingWrite = {
  hook: undefined as ((write: Effect.Effect<void>) => Effect.Effect<void>) | undefined,
};
const layerCollaboratorsWithPendingHook = Layer.effect(
  Collaborators.CollaboratorRepository,
  Effect.gen(function* () {
    const repository = yield* Collaborators.make;
    return Collaborators.CollaboratorRepository.of({
      ...repository,
      setSignOutPending: (pending) =>
        Effect.suspend(() => {
          const hook = pending ? aroundNextPendingWrite.hook : undefined;
          if (hook === undefined) return repository.setSignOutPending(pending);
          aroundNextPendingWrite.hook = undefined;
          return hook(repository.setSignOutPending(pending).pipe(Effect.orDie));
        }),
    });
  }),
);
/** The real settings service, sharing one collaborator repository with EnvironmentAuth. */
const makeLayerEnvironmentAuthOverSettings = <E, R>(
  database: Layer.Layer<SqlClient.SqlClient, E, R>,
  prefix: string,
) =>
  Layer.effect(EnvironmentAuth.EnvironmentAuth, EnvironmentAuth.make).pipe(
    Layer.provideMerge(PairingGrantStore.layer),
    Layer.provideMerge(SessionStore.layer),
    Layer.provideMerge(EnvironmentAuthPolicy.layer),
    Layer.provideMerge(ServerSettings.layer.pipe(Layer.provide(layerSettingsFileSystem))),
    Layer.provideMerge(layerCollaboratorsWithPendingHook),
    Layer.provideMerge(ManagedPolicy.layerTest()),
    Layer.provideMerge(database),
    Layer.provideMerge(ServerSecretStore.layer),
    Layer.provideMerge(ServerEnvironment.layerIdentity),
    Layer.provideMerge(ServerConfig.layerTest(process.cwd(), { prefix })),
  );
// Over a database file, whose reads have their own connections.
const layerEnvironmentAuthOverSettingsFile = makeLayerEnvironmentAuthOverSettings(
  SqlitePersistence.layerConfig,
  "t3-auth-collaborator-settings-test-",
);
// Over an in-memory database, where every query runs without yielding to another fiber.
const layerEnvironmentAuthOverSettingsInMemory = makeLayerEnvironmentAuthOverSettings(
  SqlitePersistence.layerMemory,
  "t3-auth-collaborator-settings-memory-test-",
);

/** Reloads the settings file, as the file watcher does. */
const reloadSettings = Effect.gen(function* () {
  const settings = yield* ServerSettings.ServerSettingsService;
  yield* Effect.flip(settings.updateSettings({}, () => Effect.fail("reload only" as const)));
});

const bob = CollaboratorId.make("collab:bob");
const requestMetadata = { deviceType: "desktop" as const, os: "macOS", browser: "Chrome" };

const addBob = (runtimeModeCeiling?: "auto") =>
  Effect.gen(function* () {
    const repository = yield* Collaborators.CollaboratorRepository;
    yield* repository.create({
      id: bob,
      name: "Bob",
      initials: "B",
      defaultAccess: "write_full",
      runtimeModeCeiling,
      createdAt: "2026-12-01T00:00:00.000Z",
    });
  });

const revokeBobRow = Effect.gen(function* () {
  const repository = yield* Collaborators.CollaboratorRepository;
  yield* repository.revoke({ id: bob, revokedAt: "2026-12-02T00:00:00.000Z" });
});

/** Turns sharing off, signs collaborators out the way CollaboratorService does, and back on. */
const sharingOffAndOn = Effect.gen(function* () {
  const auth = yield* EnvironmentAuth.EnvironmentAuth;
  const settings = yield* ServerSettings.ServerSettingsService;
  return Effect.gen(function* () {
    yield* settings.updateSettings({ collaboratorSharingEnabled: false });
    yield* auth.signOutCollaborators;
    yield* settings.updateSettings({ collaboratorSharingEnabled: true });
  }).pipe(Effect.orDie);
});

const bearer = (token: string) =>
  ({ cookies: {}, headers: { authorization: `Bearer ${token}` } }) as never;

it.layer(Layer.mergeAll(NodeServices.layer, NodePlatformCrypto.layer))(
  "EnvironmentAuth collaborators",
  (it) => {
    it.effect("leaves a collaborator's link unspent for a client without the capability", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        yield* addBob();
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob });
        expect(link.collaboratorId).toBe(bob);

        const outdatedBrowser = yield* Effect.flip(
          auth.createBrowserSession(link.credential, requestMetadata),
        );
        expect(outdatedBrowser._tag).toBe("ServerAuthInvalidCredentialError");
        const outdatedToken = yield* Effect.flip(
          auth.exchangeBootstrapCredentialForAccessToken(
            link.credential,
            undefined,
            requestMetadata,
          ),
        );
        expect(outdatedToken._tag).toBe("ServerAuthInvalidCredentialError");

        const exchanged = yield* auth.exchangeBootstrapCredentialForAccessToken(
          link.credential,
          undefined,
          requestMetadata,
          { capabilities: `other-capability,${COLLABORATOR_ACCESS_CAPABILITY}` },
        );
        expect(exchanged.collaborator).toEqual({ id: bob, name: "Bob", initials: "B" });
        expect(exchanged.scope.split(" ").toSorted()).toEqual(
          [...AuthCollaboratorWorkspaceScopes].toSorted(),
        );
        const session = yield* auth.authenticateHttpRequest(bearer(exchanged.access_token));
        expect(session.collaboratorId).toBe(bob);
      }).pipe(Effect.provide(layerEnvironmentAuth)),
    );

    it.effect("pairs a read-only collaborator narrowed by the scopes asked for", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        yield* addBob();
        const link = yield* auth.issuePairingCredential({
          collaboratorId: bob,
          collaboratorProfile: "read-only",
          scopes: ["orchestration:read", "terminal:operate"],
        });
        const browser = yield* auth.createBrowserSession(
          link.credential,
          requestMetadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        expect(browser.response.scopes).toEqual(["orchestration:read"]);
        expect(browser.response.collaborator?.id).toBe(bob);
        expect(AuthCollaboratorReadOnlyScopes).toContain("orchestration:read");
      }).pipe(Effect.provide(layerEnvironmentAuth)),
    );

    it.effect("never burns a collaborator's client link at the MCP approval page", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        yield* addBob();
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob });

        for (const peerLink of [false, true]) {
          const refused = yield* Effect.flip(
            auth.consumeMcpApprovalCode(link.credential, "approval-required", peerLink),
          );
          expect(refused._tag).toBe("ServerAuthMcpApprovalCodeError");
        }

        const browser = yield* auth.createBrowserSession(
          link.credential,
          requestMetadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        expect(browser.response.collaborator?.id).toBe(bob);
      }).pipe(Effect.provide(layerEnvironmentAuth)),
    );

    it.effect("signs a collaborator's full-access Peer Link in without settings:write", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        yield* addBob();
        const code = yield* auth.issuePairingCredential({
          collaboratorId: bob,
          access: "full-access",
          purpose: "peer-link",
        });
        const approved = yield* auth.consumeMcpApprovalCode(code.credential, "full-access", true);
        expect(approved).toEqual({
          access: "full-access",
          principal: { kind: "collaborator", collaboratorId: bob },
          collaboratorSignOutGeneration: 0,
        });

        const issued = yield* auth.issueMcpClientSession({
          principal: approved.principal,
          approvedAtCollaboratorSignOutGeneration: approved.collaboratorSignOutGeneration,
          label: "YHcode · Bob's laptop",
          access: approved.access,
          peerLink: true,
          client: { deviceType: "bot" },
        });
        expect(issued.scopes).toEqual(collaboratorMcpClientScopes("full-access"));
        expect(issued.scopes).not.toContain(AuthSettingsWriteScope);
        const client = yield* auth.authenticateMcpClient(bearer(issued.token));
        expect(client.collaboratorId).toBe(bob);
        expect(client.access).toBe("full-access");
      }).pipe(Effect.provide(layerEnvironmentAuth)),
    );

    it.effect("holds a collaborator's agent to its ceiling as it stands on each request", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const repository = yield* Collaborators.CollaboratorRepository;
        yield* addBob();
        const issued = yield* auth.issueMcpClientSession({
          principal: { kind: "collaborator", collaboratorId: bob },
          label: "Bob's agent",
          access: "full-access",
          peerLink: true,
          client: { deviceType: "bot" },
        });
        expect((yield* auth.authenticateMcpClient(bearer(issued.token))).access).toBe(
          "full-access",
        );
        yield* repository.update({
          id: bob,
          runtimeModeCeiling: "auto-accept-edits",
          updatedAt: "2026-12-03T00:00:00.000Z",
        });
        expect((yield* auth.authenticateMcpClient(bearer(issued.token))).access).toBe(
          "auto-accept-edits",
        );
      }).pipe(Effect.provide(layerEnvironmentAuth)),
    );

    it.effect("refuses an agent approval code and an unknown or revoked collaborator", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const unknown = yield* Effect.flip(auth.issuePairingCredential({ collaboratorId: bob }));
        expect(unknown).toMatchObject({
          _tag: "ServerAuthCollaboratorPairingError",
          reason: "not_found",
        });
        yield* addBob();
        const approval = yield* Effect.flip(
          auth.issuePairingCredential({ collaboratorId: bob, access: "auto" }),
        );
        expect(approval).toMatchObject({ reason: "unsupported" });
        const nothing = yield* Effect.flip(
          auth.issuePairingCredential({
            collaboratorId: bob,
            collaboratorProfile: "read-only",
            scopes: ["terminal:operate"],
          }),
        );
        expect(nothing).toMatchObject({ reason: "no_scopes" });
        yield* revokeBobRow;
        const revoked = yield* Effect.flip(auth.issuePairingCredential({ collaboratorId: bob }));
        expect(revoked).toMatchObject({ reason: "revoked" });
      }).pipe(Effect.provide(layerEnvironmentAuth)),
    );

    it.effect("refuses an RPC socket for a collaborator's client without the capability", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        yield* addBob();
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob });
        const exchanged = yield* auth.exchangeBootstrapCredentialForAccessToken(
          link.credential,
          undefined,
          requestMetadata,
          { capabilities: COLLABORATOR_ACCESS_CAPABILITY },
        );
        const session = yield* auth.authenticateHttpRequest(bearer(exchanged.access_token));
        const ticket = Redacted.value((yield* auth.issueWebSocketTicket(session)).ticket);
        const upgrade = (query: string) =>
          auth.authenticateWebSocketUpgrade(
            {
              url: `/ws?wsTicket=${ticket}${query}`,
              cookies: {},
              headers: { host: "127.0.0.1" },
            } as never,
            "rpc",
          );

        const outdated = yield* Effect.flip(upgrade(""));
        expect(outdated._tag).toBe("ServerAuthInvalidCredentialError");
        const upgraded = yield* upgrade(`&clientCapabilities=${COLLABORATOR_ACCESS_CAPABILITY}`);
        expect(upgraded.collaboratorId).toBe(bob);
      }).pipe(Effect.provide(layerEnvironmentAuth)),
    );

    it.effect("ends sessions and unspent links when the collaborator is revoked", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const sessions = yield* SessionStore.SessionStore;
        yield* addBob();
        const first = yield* auth.issuePairingCredential({ collaboratorId: bob });
        const unspent = yield* auth.issuePairingCredential({ collaboratorId: bob });
        const owner = yield* auth.issuePairingCredential();
        const browser = yield* auth.createBrowserSession(
          first.credential,
          requestMetadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );

        expect(yield* auth.revokeByCollaboratorId(bob)).toEqual({ sessions: 1, pairingLinks: 1 });
        expect((yield* Effect.flip(sessions.verify(browser.sessionToken)))._tag).toBe(
          "SessionTokenRevokedError",
        );
        const spent = yield* Effect.flip(
          auth.createBrowserSession(
            unspent.credential,
            requestMetadata,
            undefined,
            COLLABORATOR_ACCESS_CAPABILITY,
          ),
        );
        expect(spent._tag).toBe("ServerAuthInvalidCredentialError");
        // The owner's own link is untouched.
        yield* auth.createBrowserSession(owner.credential, requestMetadata);
      }).pipe(Effect.provide(layerEnvironmentAuth)),
    );

    it.effect("never leaves a session behind for a sharing-off cascade that races sign-in", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const settings = yield* ServerSettings.ServerSettingsService;
        const sql = yield* SqlClient.SqlClient;
        yield* addBob();
        const signIns = [
          (credential: string) =>
            auth
              .createBrowserSession(
                credential,
                requestMetadata,
                undefined,
                COLLABORATOR_ACCESS_CAPABILITY,
              )
              .pipe(Effect.map((result) => result.sessionToken)),
          (credential: string) =>
            auth
              .exchangeBootstrapCredentialForAccessToken(credential, undefined, requestMetadata, {
                capabilities: COLLABORATOR_ACCESS_CAPABILITY,
              })
              .pipe(Effect.map((result) => result.access_token)),
        ];
        for (const signIn of signIns) {
          yield* settings.updateSettings({ collaboratorSharingEnabled: true });
          const link = yield* auth.issuePairingCredential({ collaboratorId: bob });
          // Sharing goes off just before the session is written, and the sign-out cascade
          // (written the way CollaboratorService writes it) runs alongside.
          const reachedIssue = yield* Deferred.make<void>();
          const cascadeStarted = yield* Deferred.make<void>();
          beforeNextIssue.run = settings
            .updateSettings({ collaboratorSharingEnabled: false })
            .pipe(
              Effect.andThen(Deferred.succeed(reachedIssue, undefined)),
              Effect.andThen(Deferred.await(cascadeStarted)),
              Effect.orDie,
            );
          const signingIn = yield* signIn(link.credential).pipe(Effect.forkChild);
          yield* Deferred.await(reachedIssue);
          const cascade = yield* Deferred.succeed(cascadeStarted, undefined).pipe(
            Effect.andThen(sql.withTransaction(auth.revokeByCollaboratorId(bob))),
            Effect.forkChild,
          );
          const token = yield* Fiber.join(signingIn);
          yield* Fiber.join(cascade);
          // The cascade caught the racing session, before any later sign-out could.
          expect(
            (yield* auth.listSessions()).filter((session) => session.collaboratorId === bob),
          ).toEqual([]);

          // Turning sharing back on revives nothing. It settles the turn-off it saw first, as
          // CollaboratorService does.
          yield* auth.signOutCollaborators;
          yield* settings.updateSettings({ collaboratorSharingEnabled: true });
          expect((yield* Effect.flip(auth.authenticateHttpRequest(bearer(token))))._tag).toBe(
            "ServerAuthInvalidCredentialError",
          );
        }
      }).pipe(Effect.provide(layerEnvironmentAuthWithSettings)),
    );

    it.effect("refuses a code minted across a sharing off-and-on that raced it", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const settings = yield* ServerSettings.ServerSettingsService;
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        yield* addBob();
        // The sharing check passed; the sign-out finishes and sharing returns before the insert.
        beforeNextLinkInsert.run = yield* sharingOffAndOn;
        const stale = yield* auth.issuePairingCredential({ collaboratorId: bob });
        expect(
          (yield* Effect.flip(
            auth.createBrowserSession(
              stale.credential,
              requestMetadata,
              undefined,
              COLLABORATOR_ACCESS_CAPABILITY,
            ),
          ))._tag,
        ).toBe("ServerAuthInvalidCredentialError");

        const fresh = yield* auth.issuePairingCredential({ collaboratorId: bob });
        const signedIn = yield* auth.createBrowserSession(
          fresh.credential,
          requestMetadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        expect(signedIn.response.collaborator?.id).toBe(bob);
      }).pipe(Effect.provide(layerEnvironmentAuthWithSettings)),
    );

    it.effect("issues no session for a code spent before a sharing off-and-on", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const settings = yield* ServerSettings.ServerSettingsService;
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        yield* addBob();
        const signIns = [
          (credential: string) =>
            auth
              .createBrowserSession(
                credential,
                requestMetadata,
                undefined,
                COLLABORATOR_ACCESS_CAPABILITY,
              )
              .pipe(Effect.asVoid),
          (credential: string) =>
            auth
              .exchangeBootstrapCredentialForAccessToken(credential, undefined, requestMetadata, {
                capabilities: COLLABORATOR_ACCESS_CAPABILITY,
              })
              .pipe(Effect.asVoid),
        ];
        for (const signIn of signIns) {
          const link = yield* auth.issuePairingCredential({ collaboratorId: bob });
          afterNextConsume.run = yield* sharingOffAndOn;
          expect((yield* Effect.flip(signIn(link.credential)))._tag).toBe(
            "ServerAuthInvalidCredentialError",
          );
          expect(
            (yield* auth.listSessions()).filter((session) => session.collaboratorId === bob),
          ).toEqual([]);
        }

        // An agent approved before the sign-out gets no session either.
        const code = yield* auth.issuePairingCredential({
          collaboratorId: bob,
          access: "auto",
          purpose: "peer-link",
        });
        const approved = yield* auth.consumeMcpApprovalCode(code.credential, "auto", true);
        yield* yield* sharingOffAndOn;
        expect(
          (yield* Effect.flip(
            auth.issueMcpClientSession({
              principal: approved.principal,
              approvedAtCollaboratorSignOutGeneration: approved.collaboratorSignOutGeneration,
              label: "Bob's agent",
              access: approved.access,
              peerLink: true,
              client: { deviceType: "bot" },
            }),
          ))._tag,
        ).toBe("ServerAuthInvalidCredentialError");
      }).pipe(Effect.provide(layerEnvironmentAuthWithSettings)),
    );

    it.effect("leaves a sign-out unowed when storing it as owed fails", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const settings = yield* ServerSettings.ServerSettingsService;
        const repository = yield* Collaborators.CollaboratorRepository;
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        yield* auth.signOutCollaborators;
        expect(yield* auth.collaboratorSignOutPending).toBe(false);

        aroundNextPendingWrite.hook = () => Effect.die("store failed");
        yield* Effect.exit(auth.markCollaboratorSignOutPending);
        expect(yield* repository.signOutPending).toBe(false);
        expect(yield* auth.collaboratorSignOutPending).toBe(false);
        expect(yield* auth.collaboratorsAdmitted).toBe(true);
      }).pipe(Effect.provide(layerEnvironmentAuthOverSettingsInMemory)),
    );

    it.effect("keeps collaborators out after a failed sign-out until one succeeds", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const settings = yield* ServerSettings.ServerSettingsService;
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        yield* addBob();
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob });
        const session = yield* auth.createBrowserSession(
          link.credential,
          requestMetadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );

        failNextCollaboratorRevoke.failing = true;
        yield* Effect.exit(auth.signOutCollaborators);
        expect(yield* auth.collaboratorSignOutPending).toBe(true);
        // Sharing is on, yet nothing a collaborator holds or asks for gets in.
        expect(
          (yield* Effect.flip(auth.authenticateHttpRequest(bearer(session.sessionToken))))._tag,
        ).toBe("ServerAuthInvalidCredentialError");
        const refused = yield* Effect.flip(auth.issuePairingCredential({ collaboratorId: bob }));
        expect(refused).toMatchObject({ _tag: "ServerAuthCollaboratorPairingError" });

        yield* auth.signOutCollaborators;
        expect(yield* auth.collaboratorSignOutPending).toBe(false);
        expect(
          (yield* Effect.flip(auth.authenticateHttpRequest(bearer(session.sessionToken))))._tag,
        ).toBe("ServerAuthInvalidCredentialError");
        yield* auth.issuePairingCredential({ collaboratorId: bob });
      }).pipe(Effect.provide(layerEnvironmentAuthWithSettings)),
    );

    it.effect("signs out a collaborator whose row this build cannot read", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const settings = yield* ServerSettings.ServerSettingsService;
        const sql = yield* SqlClient.SqlClient;
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        yield* addBob();
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob });
        const session = yield* auth.createBrowserSession(
          link.credential,
          requestMetadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        yield* auth.issuePairingCredential({ collaboratorId: bob });

        yield* sql`UPDATE collaborators SET default_access = 'some_future_level' WHERE id = ${bob}`;
        yield* auth.signOutCollaborators;
        // As a build that reads the row again would see it.
        yield* sql`UPDATE collaborators SET default_access = 'write_full' WHERE id = ${bob}`;

        expect(yield* auth.listPairingLinks()).toEqual([]);
        expect(
          (yield* Effect.flip(auth.authenticateHttpRequest(bearer(session.sessionToken))))._tag,
        ).toBe("ServerAuthInvalidCredentialError");
      }).pipe(Effect.provide(layerEnvironmentAuthWithSettings)),
    );

    it.effect("keeps a failed sign-out pending across a restart until one succeeds", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const repository = yield* Collaborators.CollaboratorRepository;
        const settings = yield* ServerSettings.ServerSettingsService;
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        yield* addBob();
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob });
        const session = yield* auth.createBrowserSession(
          link.credential,
          requestMetadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        expect(yield* auth.collaboratorsAdmitted).toBe(true);

        failNextCollaboratorRevoke.failing = true;
        yield* Effect.exit(auth.signOutCollaborators);
        expect(yield* repository.signOutPending).toBe(true);
        expect(yield* auth.collaboratorsAdmitted).toBe(false);

        // A new process over the same database starts with collaborators still kept out.
        const restarted = yield* EnvironmentAuth.make;
        expect(yield* restarted.collaboratorSignOutPending).toBe(true);
        expect(yield* restarted.collaboratorsAdmitted).toBe(false);
        expect(
          (yield* Effect.flip(restarted.authenticateHttpRequest(bearer(session.sessionToken))))
            ._tag,
        ).toBe("ServerAuthInvalidCredentialError");

        yield* restarted.signOutCollaborators;
        expect(yield* repository.signOutPending).toBe(false);
        const restartedAgain = yield* EnvironmentAuth.make;
        expect(yield* restartedAgain.collaboratorsAdmitted).toBe(true);
      }).pipe(Effect.scoped, Effect.provide(layerEnvironmentAuthWithSettings)),
    );

    it.effect("checks a collaborator in a transaction while another fiber loads sharing off", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const settings = yield* ServerSettings.ServerSettingsService;
        const config = yield* ServerConfig.ServerConfig;
        const sql = yield* SqlClient.SqlClient;
        const repository = yield* Collaborators.CollaboratorRepository;
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        yield* addBob();
        // As turning sharing on does for the defaults it found off.
        yield* auth.signOutCollaborators;
        yield* writeFileStringAtomically({
          filePath: config.settingsPath,
          contents: `{ "collaboratorSharingEnabled": false }`,
        });
        settingsRead.read = yield* Deferred.make<void>();

        // Holds the writer, as issuing a collaborator's session does, while another fiber's
        // reload, outside the transaction, is still loading the settings this check waits on.
        const startReload = yield* Deferred.make<void>();
        const reload = yield* Deferred.await(startReload).pipe(
          Effect.andThen(reloadSettings),
          Effect.forkChild,
        );
        const admitted = yield* sql
          .withTransaction(
            Effect.gen(function* () {
              yield* repository.getById(bob);
              settingsRead.armed = true;
              yield* Deferred.succeed(startReload, undefined);
              yield* Deferred.await(settingsRead.read);
              return yield* auth.collaboratorsAdmitted;
            }),
          )
          .pipe(Effect.timeout("10 seconds"), TestClock.withLive);
        yield* Fiber.join(reload);
        expect(admitted).toBe(false);
      }).pipe(Effect.provide(layerEnvironmentAuthOverSettingsFile)),
    );

    it.effect("keeps collaborators out after sharing is turned off and on by hand", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const settings = yield* ServerSettings.ServerSettingsService;
        const config = yield* ServerConfig.ServerConfig;
        const sql = yield* SqlClient.SqlClient;
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        yield* addBob();
        yield* auth.signOutCollaborators;
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob });
        const session = yield* auth.createBrowserSession(
          link.credential,
          requestMetadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        // Storing the sign-out owed fails; keeping collaborators out must not depend on it.
        yield* sql`
          CREATE TRIGGER refuse_sign_out_pending
          BEFORE UPDATE OF sign_out_pending ON collaborator_directory_state
          WHEN NEW.sign_out_pending = 1
          BEGIN SELECT RAISE(ABORT, 'disk full'); END
        `;

        yield* writeFileStringAtomically({
          filePath: config.settingsPath,
          contents: `{ "collaboratorSharingEnabled": false }`,
        });
        yield* reloadSettings;
        yield* writeFileStringAtomically({
          filePath: config.settingsPath,
          contents: `{ "collaboratorSharingEnabled": true }`,
        });
        yield* reloadSettings;
        expect((yield* settings.getSettings).collaboratorSharingEnabled).toBe(true);
        expect(yield* auth.collaboratorsAdmitted).toBe(false);
        expect(
          (yield* Effect.flip(auth.authenticateHttpRequest(bearer(session.sessionToken))))._tag,
        ).toBe("ServerAuthInvalidCredentialError");

        yield* sql`DROP TRIGGER refuse_sign_out_pending`;
        yield* auth.signOutCollaborators;
        expect(yield* auth.collaboratorsAdmitted).toBe(true);
        expect(
          (yield* Effect.flip(auth.authenticateHttpRequest(bearer(session.sessionToken))))._tag,
        ).toBe("ServerAuthInvalidCredentialError");
      }).pipe(Effect.provide(layerEnvironmentAuthOverSettingsFile)),
    );

    it.effect("never stores a sign-out as owed after a sign-out that settled it cleared it", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const settings = yield* ServerSettings.ServerSettingsService;
        const config = yield* ServerConfig.ServerConfig;
        const repository = yield* Collaborators.CollaboratorRepository;
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        yield* auth.signOutCollaborators;
        yield* writeFileStringAtomically({
          filePath: config.settingsPath,
          contents: `{ "collaboratorSharingEnabled": false }`,
        });

        // A reload finds the turn-off unsettled and is about to store it as owed...
        const reloadStoring = yield* Deferred.make<void>();
        const storeOwed = yield* Deferred.make<void>();
        aroundNextPendingWrite.hook = (write) =>
          Deferred.succeed(reloadStoring, undefined).pipe(
            Effect.andThen(Deferred.await(storeOwed)),
            Effect.andThen(write),
          );
        const reload = yield* reloadSettings.pipe(Effect.forkChild);
        yield* Deferred.await(reloadStoring);
        // ...when a sign-out that counts it starts, and lets the reload go on once its own
        // marker is stored, just before it clears the row.
        aroundNextPendingWrite.hook = (write) =>
          write.pipe(Effect.andThen(Deferred.succeed(storeOwed, undefined)));
        yield* auth.signOutCollaborators;
        yield* Fiber.join(reload);

        expect(yield* auth.collaboratorSignOutPending).toBe(false);
        expect(yield* repository.signOutPending).toBe(false);
      }).pipe(Effect.provide(layerEnvironmentAuthOverSettingsInMemory)),
    );

    it.effect("keeps a turn-off stored as owed while a sign-out that started before it ran", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const settings = yield* ServerSettings.ServerSettingsService;
        const config = yield* ServerConfig.ServerConfig;
        const repository = yield* Collaborators.CollaboratorRepository;
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        yield* auth.signOutCollaborators;

        // Once the sign-out has stored its own marker, a reload sees a newer turn-off and stores it.
        yield* writeFileStringAtomically({
          filePath: config.settingsPath,
          contents: `{ "collaboratorSharingEnabled": false }`,
        });
        const reload = Effect.flip(
          settings.updateSettings({}, () => Effect.fail("reload only" as const)),
        ).pipe(Effect.orDie, Effect.asVoid);
        aroundNextPendingWrite.hook = (write) => write.pipe(Effect.andThen(reload));
        yield* auth.signOutCollaborators;

        expect(yield* repository.signOutPending).toBe(true);
        expect(yield* auth.collaboratorSignOutPending).toBe(true);
        yield* auth.signOutCollaborators;
        expect(yield* repository.signOutPending).toBe(false);
      }).pipe(Effect.provide(layerEnvironmentAuthOverSettingsInMemory)),
    );

    it.effect("tells only a revoked collaborator's own credential that its access ended", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        yield* addBob();
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob });
        const ownerLink = yield* auth.issuePairingCredential();
        const collaborator = yield* auth.createBrowserSession(
          link.credential,
          requestMetadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        const owner = yield* auth.createBrowserSession(ownerLink.credential, requestMetadata);
        yield* auth.revokeByCollaboratorId(bob);
        const sessions = yield* SessionStore.SessionStore;
        yield* auth.revokeSession((yield* sessions.verify(owner.sessionToken)).sessionId);

        const ended = yield* auth.getSessionState(bearer(collaborator.sessionToken));
        expect(ended).toMatchObject({ authenticated: false, collaboratorAccessEnded: true });
        const refused = yield* Effect.flip(
          auth.authenticateHttpRequest(bearer(collaborator.sessionToken)),
        );
        expect(EnvironmentAuth.serverAuthCredentialReason(refused as never)).toBe(
          "collaborator_access_ended",
        );
        // An owner's revoked session and a token this host never signed learn nothing more.
        for (const token of [owner.sessionToken, "e30.bm90LWEtc2lnbmF0dXJl"]) {
          const state = yield* auth.getSessionState(bearer(token));
          expect(state.authenticated).toBe(false);
          expect(state.collaboratorAccessEnded).toBeUndefined();
        }
      }).pipe(Effect.provide(layerEnvironmentAuth)),
    );

    it.effect("refuses a revoked collaborator's links and sessions without a cascade", () =>
      Effect.gen(function* () {
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const sessions = yield* SessionStore.SessionStore;
        yield* addBob();
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob });
        const code = yield* auth.issuePairingCredential({
          collaboratorId: bob,
          access: "auto",
          purpose: "peer-link",
        });
        const issued = yield* auth.issueMcpClientSession({
          principal: { kind: "collaborator", collaboratorId: bob },
          label: "Bob's agent",
          access: "auto",
          peerLink: true,
          client: { deviceType: "bot" },
        });

        yield* revokeBobRow;

        expect((yield* Effect.flip(sessions.verify(issued.token)))._tag).toBe(
          "SessionTokenRevokedError",
        );
        expect(
          (yield* Effect.flip(
            auth.createBrowserSession(
              link.credential,
              requestMetadata,
              undefined,
              COLLABORATOR_ACCESS_CAPABILITY,
            ),
          ))._tag,
        ).toBe("ServerAuthInvalidCredentialError");
        expect(
          (yield* Effect.flip(auth.consumeMcpApprovalCode(code.credential, "auto", true)))._tag,
        ).toBe("ServerAuthMcpApprovalCodeError");
        expect(
          (yield* Effect.flip(
            auth.issueMcpClientSession({
              principal: { kind: "collaborator", collaboratorId: bob },
              label: "Bob's agent",
              access: "auto",
              peerLink: true,
              client: { deviceType: "bot" },
            }),
          ))._tag,
        ).toBe("ServerAuthInvalidCredentialError");
      }).pipe(Effect.provide(layerEnvironmentAuth)),
    );
  },
);
