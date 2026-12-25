import * as NodePlatformCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import {
  COLLABORATOR_ACCESS_CAPABILITY,
  type CollaboratorError,
  CollaboratorId,
} from "@t3tools/contracts/collaborator";
import {
  DEFAULT_SERVER_SETTINGS,
  type ServerSettings as ServerSettingsValue,
  ServerSettingsError,
} from "@t3tools/contracts/settings";
import { ThreadId } from "@t3tools/contracts/baseSchemas";
import { expect, it } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as PubSub from "effect/PubSub";
import * as SqlClient from "effect/sql/SqlClient";
import * as Stream from "effect/Stream";

import * as EnvironmentAuth from "../auth/EnvironmentAuth.ts";
import * as EnvironmentAuthPolicy from "../auth/EnvironmentAuthPolicy.ts";
import * as PairingGrantStore from "../auth/PairingGrantStore.ts";
import * as ServerSecretStore from "../auth/ServerSecretStore.ts";
import * as SessionStore from "../auth/SessionStore.ts";
import * as ServerConfig from "../config.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import * as AuthSessions from "../persistence/AuthSessions.ts";
import * as Collaborators from "../persistence/Collaborators.ts";
import * as SqlitePersistence from "../persistence/Sqlite.ts";
import * as ManagedPolicy from "../policy/ManagedPolicy.ts";
import * as ServerSettings from "../serverSettings.ts";
import * as CollaboratorService from "./CollaboratorService.ts";

/** While set, a stored change is not published, as a file edit the watcher has yet to see. */
const changesUnseen = { value: false };
/** While set, reads return it instead of what is stored, as a cache yet to reload the file. */
const cachedSettings: { value: ServerSettingsValue | undefined } = { value: undefined };
/** While set, writes are refused as a managed policy refuses them. */
const settingsWriteRefused = { value: false };
/** How many times settings were stored; a refused write stores nothing. */
const settingsWrites = { value: 0 };
// The test settings publish no changes; the service watches them, so this one does.
const settingsLayer = (collaboratorSharingEnabled: boolean) =>
  Layer.effect(
    ServerSettings.ServerSettingsService,
    Effect.gen(function* () {
      const base = yield* ServerSettings.ServerSettingsService;
      const changes = yield* PubSub.unbounded<ServerSettingsValue>();
      return {
        ...base,
        getSettings: Effect.suspend(() =>
          cachedSettings.value ? Effect.succeed(cachedSettings.value) : base.getSettings,
        ),
        updateSettings: <E = never>(
          patch: Parameters<typeof base.updateSettings>[0],
          beforeWrite?: (stored: ServerSettingsValue) => Effect.Effect<void, E>,
        ) =>
          (settingsWriteRefused.value
            ? Effect.fail(
                new ServerSettingsError({
                  settingsPath: "<memory>",
                  operation: "write-managed-setting",
                  managedSetting: "collaboratorSharingEnabled",
                  managedBy: "Acme",
                }),
              )
            : base.updateSettings(patch, beforeWrite)
          ).pipe(
            Effect.tap(() => Effect.sync(() => settingsWrites.value++)),
            Effect.tap((next) =>
              changesUnseen.value ? Effect.void : PubSub.publish(changes, next),
            ),
          ),
        streamChanges: Stream.fromPubSub(changes),
        subscribeChanges: PubSub.subscribe(changes).pipe(Effect.map(Stream.fromSubscription)),
      };
    }),
  ).pipe(Layer.provide(ServerSettings.layerTest({ collaboratorSharingEnabled })));

const layerWithSettings = <E>(settings: Layer.Layer<ServerSettings.ServerSettingsService, E>) =>
  CollaboratorService.layer.pipe(
    Layer.provideMerge(EnvironmentAuth.layer),
    Layer.provideMerge(settings),
    Layer.provide(ManagedPolicy.layerTest()),
    Layer.provideMerge(SqlitePersistence.layerMemory),
    Layer.provide(ServerSecretStore.layer),
    Layer.provide(ServerEnvironment.layerIdentity),
    Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix: "t3-collaborator-service-" })),
  );
const layerFor = (collaboratorSharingEnabled: boolean) =>
  layerWithSettings(settingsLayer(collaboratorSharingEnabled));

/** How many collaborator sign-outs fail before one succeeds. */
const signOutFailures = { remaining: 0 };
/** Runs once, before the next collaborator's sessions are revoked. */
const beforeNextSignOut: { current: Effect.Effect<void> | undefined } = { current: undefined };
const layerFlakySignOut = CollaboratorService.layer.pipe(
  Layer.provideMerge(
    Layer.effect(EnvironmentAuth.EnvironmentAuth, EnvironmentAuth.make).pipe(
      Layer.provideMerge(Collaborators.layer),
      Layer.provideMerge(PairingGrantStore.layer),
      Layer.provideMerge(
        Layer.effect(
          SessionStore.SessionStore,
          Effect.gen(function* () {
            const store = yield* SessionStore.SessionStore;
            return SessionStore.SessionStore.of({
              ...store,
              revokeByCollaborator: (collaboratorId) =>
                Effect.suspend(() => {
                  const before = beforeNextSignOut.current ?? Effect.void;
                  beforeNextSignOut.current = undefined;
                  return before.pipe(
                    Effect.andThen(
                      Effect.suspend(() => {
                        if (signOutFailures.remaining === 0) {
                          return store.revokeByCollaborator(collaboratorId);
                        }
                        signOutFailures.remaining -= 1;
                        return Effect.die("session storage is unavailable");
                      }),
                    ),
                  );
                }),
            });
          }),
        ).pipe(Layer.provide(SessionStore.layer)),
      ),
      Layer.provideMerge(EnvironmentAuthPolicy.layer),
    ),
  ),
  Layer.provideMerge(settingsLayer(true)),
  Layer.provide(ManagedPolicy.layerTest()),
  Layer.provideMerge(SqlitePersistence.layerMemory),
  Layer.provide(ServerSecretStore.layer),
  Layer.provide(ServerEnvironment.layerIdentity),
  Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix: "t3-collaborator-service-" })),
);

/** Runs once, after the next collaborator row is stored and before `create` returns. */
const afterNextCreate: { current: Effect.Effect<void> | undefined } = { current: undefined };
const layerHookedCreate = CollaboratorService.layer.pipe(
  Layer.provideMerge(Layer.effect(EnvironmentAuth.EnvironmentAuth, EnvironmentAuth.make)),
  Layer.provideMerge(PairingGrantStore.layer),
  Layer.provideMerge(SessionStore.layer),
  Layer.provideMerge(EnvironmentAuthPolicy.layer),
  Layer.provideMerge(
    Layer.effect(
      Collaborators.CollaboratorRepository,
      Effect.gen(function* () {
        const repository = yield* Collaborators.make;
        return Collaborators.CollaboratorRepository.of({
          ...repository,
          create: (input) =>
            repository.create(input).pipe(
              Effect.tap(() => {
                const hook = afterNextCreate.current ?? Effect.void;
                afterNextCreate.current = undefined;
                return hook;
              }),
            ),
        });
      }),
    ),
  ),
  Layer.provideMerge(settingsLayer(true)),
  Layer.provide(ManagedPolicy.layerTest()),
  Layer.provideMerge(SqlitePersistence.layerMemory),
  Layer.provide(ServerSecretStore.layer),
  Layer.provide(ServerEnvironment.layerIdentity),
  Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix: "t3-collaborator-service-" })),
);

/**
 * Settings whose first read is followed at once by sharing being turned off, before anything that
 * subscribes only after reading could see it. `pulled` completes once the watcher has handled
 * every change before `sentinel`, the change the test publishes last.
 */
const racingSettingsLayer = (input: {
  readonly sentinel: ServerSettingsValue;
  readonly changes: PubSub.PubSub<ServerSettingsValue>;
  readonly pulled: Deferred.Deferred<void>;
}) =>
  Layer.effect(
    ServerSettings.ServerSettingsService,
    Effect.gen(function* () {
      const base = yield* ServerSettings.ServerSettingsService;
      let reads = 0;
      return {
        ...base,
        getSettings: Effect.gen(function* () {
          const current = yield* base.getSettings;
          if (reads++ === 0) {
            const off = yield* base.updateSettings({ collaboratorSharingEnabled: false });
            yield* PubSub.publish(input.changes, off);
          }
          return current;
        }),
        subscribeChanges: PubSub.subscribe(input.changes).pipe(
          Effect.map((subscription) =>
            Stream.fromSubscription(subscription).pipe(
              Stream.tap((next) =>
                next === input.sentinel ? Deferred.succeed(input.pulled, undefined) : Effect.void,
              ),
            ),
          ),
        ),
      };
    }),
  ).pipe(Layer.provide(ServerSettings.layerTest({ collaboratorSharingEnabled: true })));

/** While set, every settings read fails, as an unreadable settings file would. */
const settingsUnreadable = { value: false };
const unreadableAtStartLayer = Layer.effect(
  ServerSettings.ServerSettingsService,
  Effect.gen(function* () {
    const base = yield* ServerSettings.ServerSettingsService;
    return {
      ...base,
      getSettings: Effect.suspend(() =>
        settingsUnreadable.value
          ? Effect.fail(
              new ServerSettingsError({
                settingsPath: "<memory>",
                operation: "read-file",
              }),
            )
          : base.getSettings,
      ),
    };
  }),
).pipe(Layer.provide(settingsLayer(true)));

/** Real settings under a policy locking the sharing switch at `locked`, over a file storing `stored`. */
const layerSharingLocked = (locked: boolean, stored: boolean) =>
  CollaboratorService.layer.pipe(
    Layer.provideMerge(EnvironmentAuth.layer),
    Layer.provideMerge(ServerSettings.layer),
    Layer.provide(
      ManagedPolicy.layerTest({
        schemaVersion: 1,
        organization: "Acme",
        settings: { collaboratorSharingEnabled: { value: locked, locked: true } },
      }),
    ),
    Layer.provideMerge(SqlitePersistence.layerMemory),
    Layer.provide(ServerSecretStore.layer),
    Layer.provide(ServerEnvironment.layerIdentity),
    Layer.provide(
      Layer.effectDiscard(
        Effect.gen(function* () {
          const { settingsPath } = yield* ServerConfig.ServerConfig;
          const fs = yield* FileSystem.FileSystem;
          yield* fs.writeFileString(
            settingsPath,
            JSON.stringify({ collaboratorSharingEnabled: stored }),
          );
        }),
      ).pipe(
        Layer.provideMerge(
          ServerConfig.layerTest(process.cwd(), { prefix: "t3-collaborator-service-" }),
        ),
      ),
    ),
  );

const metadata = { deviceType: "desktop" as const };
const thread = ThreadId.make("thread:shared");

it.layer(Layer.mergeAll(NodeServices.layer, NodePlatformCrypto.layer))(
  "CollaboratorService",
  (it) => {
    it.effect(
      "refuses new collaborators while sharing is off but still lets the owner revoke",
      () =>
        Effect.gen(function* () {
          const service = yield* CollaboratorService.CollaboratorService;
          const repository = yield* Collaborators.CollaboratorRepository;
          const refused = yield* Effect.flip(
            service.create({ name: "Bob", defaultAccess: "read" }),
          );
          expect(refused.reason).toBe("disabled");

          const created = yield* repository.create({
            id: CollaboratorId.make("collab:bob"),
            name: "Bob",
            initials: "B",
            defaultAccess: "read",
            createdAt: "2026-12-01T00:00:00.000Z",
          });
          expect(created.kind).toBe("ok");
          const revoked = yield* service.revoke({
            collaboratorId: CollaboratorId.make("collab:bob"),
          });
          expect(revoked.revokedAt).toBeDefined();
        }).pipe(Effect.provide(layerFor(false))),
    );

    it.effect("turns sharing on as the Labs switch does, and leaves it alone once on", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const settings = yield* ServerSettings.ServerSettingsService;
        const writes = settingsWrites.value;
        expect(yield* service.admitsCollaborators).toBe(false);

        expect(yield* service.turnOnSharing).toBe(true);
        expect((yield* settings.getSettings).collaboratorSharingEnabled).toBe(true);
        expect(yield* service.admitsCollaborators).toBe(true);
        expect(settingsWrites.value).toBe(writes + 1);
        yield* service.create({ name: "Bob", defaultAccess: "read" });

        expect(yield* service.turnOnSharing).toBe(false);
        expect(settingsWrites.value).toBe(writes + 1);
      }).pipe(Effect.provide(layerFor(false))),
    );

    it.effect(
      "a policy locking sharing on keeps collaborators signed in whatever the file says",
      () =>
        Effect.gen(function* () {
          const service = yield* CollaboratorService.CollaboratorService;
          const auth = yield* EnvironmentAuth.EnvironmentAuth;
          const settings = yield* ServerSettings.ServerSettingsService;
          const labsSwitch = (enabled: boolean) =>
            service.setSharingEnabled(enabled, (beforeWrite) =>
              settings.updateSettings({ collaboratorSharingEnabled: enabled }, beforeWrite),
            );
          expect(yield* service.admitsCollaborators).toBe(true);
          const bob = yield* service.create({ name: "Bob", defaultAccess: "read" });
          yield* auth.issuePairingCredential({ collaboratorId: bob.id });

          const carol = yield* service.createTurningSharingOn({
            name: "Carol",
            defaultAccess: "read",
          });
          expect(carol.sharingTurnedOn).toBe(false);
          yield* labsSwitch(true);
          const refused = yield* Effect.flip(labsSwitch(false));
          expect(refused).toMatchObject({ operation: "write-managed-setting" });

          expect(yield* auth.listPairingLinks()).toHaveLength(1);
          expect(yield* service.admitsCollaborators).toBe(true);
        }).pipe(Effect.provide(layerSharingLocked(true, false))),
    );

    it.effect("a policy locking sharing off refuses turning it on, whatever the file says", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const settings = yield* ServerSettings.ServerSettingsService;
        const refused = yield* Effect.flip(
          service.createTurningSharingOn({ name: "Bob", defaultAccess: "read" }),
        );
        expect(refused._tag === "CollaboratorSharingTurnOnError" && refused.cause.message).toBe(
          "collaboratorSharingEnabled is managed by Acme and cannot be changed.",
        );
        const labsRefused = yield* Effect.flip(
          service.setSharingEnabled(true, (beforeWrite) =>
            settings.updateSettings({ collaboratorSharingEnabled: true }, beforeWrite),
          ),
        );
        expect(labsRefused).toMatchObject({ operation: "write-managed-setting" });
        expect(yield* service.admitsCollaborators).toBe(false);
      }).pipe(Effect.provide(layerSharingLocked(false, true))),
    );

    it.effect("creating for the CLI says whether sharing was turned on, and stays on", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const repository = yield* Collaborators.CollaboratorRepository;
        const settings = yield* ServerSettings.ServerSettingsService;
        const sharingOn = settings.getSettings.pipe(
          Effect.map((current) => current.collaboratorSharingEnabled),
        );

        // Refused by policy: nothing is created, and the settings error says why.
        settingsWriteRefused.value = true;
        const refused = yield* Effect.flip(
          service.createTurningSharingOn({ name: "Bob", defaultAccess: "read" }),
        ).pipe(Effect.ensuring(Effect.sync(() => (settingsWriteRefused.value = false))));
        expect(refused._tag).toBe("CollaboratorSharingTurnOnError");
        expect(refused._tag === "CollaboratorSharingTurnOnError" && refused.cause.message).toBe(
          "collaboratorSharingEnabled is managed by Acme and cannot be changed.",
        );
        expect(yield* repository.list({ includeRevoked: true })).toEqual([]);
        expect(yield* sharingOn).toBe(false);

        // Turned on, then the create is refused: sharing stays on and the refusal says so.
        yield* repository.create({
          id: CollaboratorId.make("collab:bob"),
          name: "Bob",
          initials: "B",
          defaultAccess: "read",
          createdAt: "2026-12-01T00:00:00.000Z",
        });
        const duplicate = yield* Effect.flip(
          service.createTurningSharingOn({ name: "Bob", defaultAccess: "read" }),
        );
        expect(duplicate._tag).toBe("CollaboratorRefusedAfterSharingOnError");
        expect(
          duplicate._tag === "CollaboratorRefusedAfterSharingOnError" && duplicate.cause.reason,
        ).toBe("duplicate_name");
        expect(yield* sharingOn).toBe(true);

        const carol = yield* service.createTurningSharingOn({
          name: "Carol",
          defaultAccess: "read",
        });
        expect(carol.sharingTurnedOn).toBe(false);
        expect(carol.collaborator.name).toBe("Carol");
      }).pipe(Effect.provide(layerFor(false))),
    );

    it.effect("does not claim sharing was turned on when it went off before the create", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const settings = yield* ServerSettings.ServerSettingsService;
        // The create still sees sharing off, as when it is turned off again meanwhile.
        cachedSettings.value = yield* settings.getSettings;
        yield* Effect.addFinalizer(() => Effect.sync(() => (cachedSettings.value = undefined)));

        const refused = yield* Effect.flip(
          service.createTurningSharingOn({ name: "Bob", defaultAccess: "read" }),
        );
        expect(refused._tag === "CollaboratorError" && refused.reason).toBe("disabled");
      }).pipe(Effect.scoped, Effect.provide(layerFor(false))),
    );

    it.effect("turns sharing on when the file is off though the cache has yet to see it", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const settings = yield* ServerSettings.ServerSettingsService;
        cachedSettings.value = {
          ...(yield* settings.getSettings),
          collaboratorSharingEnabled: true,
        };
        yield* Effect.addFinalizer(() => Effect.sync(() => (cachedSettings.value = undefined)));

        expect(yield* service.turnOnSharing).toBe(true);
        cachedSettings.value = undefined;
        expect((yield* settings.getSettings).collaboratorSharingEnabled).toBe(true);
      }).pipe(Effect.scoped, Effect.provide(layerFor(false))),
    );

    it.effect("settles a sign-out still owed when sharing is already on, without a write", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const bob = yield* service.create({ name: "Bob", defaultAccess: "read" });
        yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        yield* auth.markCollaboratorSignOutPending;
        expect(yield* service.admitsCollaborators).toBe(false);
        const writes = settingsWrites.value;

        expect(yield* service.turnOnSharing).toBe(false);
        expect(yield* service.admitsCollaborators).toBe(true);
        expect(yield* auth.listPairingLinks()).toEqual([]);
        expect(settingsWrites.value).toBe(writes);
      }).pipe(Effect.provide(layerFor(true))),
    );

    it.effect("creates with derived initials and keeps the directory live in memory", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const before = yield* service.directoryVersion;
        const changes = yield* service.changes.pipe(
          Stream.take(2),
          Stream.runCollect,
          Effect.forkScoped({ startImmediately: true }),
        );

        const bob = yield* service.create({ name: "Bob van Dyke", defaultAccess: "write_content" });
        expect(bob.id).toMatch(/^collab:/);
        expect(bob.initials).toBe("BD");
        const renamed = yield* service.update({ collaboratorId: bob.id, name: "Robert" });
        expect(Option.getOrUndefined(yield* service.get(bob.id))?.name).toBe("Robert");
        expect(renamed.initials).toBe("BD");
        expect(yield* service.directoryVersion).toBe(before + 2);
        expect(yield* Fiber.join(changes)).toEqual([
          { type: "directory.updated", directoryVersion: before + 1 },
          { type: "directory.updated", directoryVersion: before + 2 },
        ]);

        const duplicate = yield* Effect.flip(
          service.create({ name: " robert ", defaultAccess: "read" }),
        );
        expect(duplicate.reason).toBe("duplicate_name");
        const unnamed = yield* Effect.flip(service.create({ name: "!!!", defaultAccess: "read" }));
        expect(unnamed.reason).toBe("invalid_initials");
      }).pipe(Effect.scoped, Effect.provide(layerFor(true))),
    );

    it.effect("revokes the collaborator, its sessions and its unspent links in one step", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const sessions = yield* SessionStore.SessionStore;
        const bob = yield* service.create({ name: "Bob", defaultAccess: "write_full" });
        const carol = yield* service.create({ name: "Carol", defaultAccess: "read" });
        const used = yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        const unspent = yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        const carolsLink = yield* auth.issuePairingCredential({ collaboratorId: carol.id });
        const session = yield* auth.createBrowserSession(
          used.credential,
          metadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        expect(
          (yield* service.list({})).find((entry) => entry.id === bob.id)?.activeSessionCount,
        ).toBe(1);
        yield* service.applyThreadCollaboration(thread, {
          kind: "collaboration",
          shares: [
            {
              collaboratorId: bob.id,
              access: "write_full",
              grantedAt: "2026-12-01T00:00:00.000Z",
              updatedAt: "2026-12-01T00:00:00.000Z",
            },
          ],
        });
        const version = yield* service.directoryVersion;
        const changes = yield* service.changes.pipe(
          Stream.take(2),
          Stream.runCollect,
          Effect.forkScoped({ startImmediately: true }),
        );

        const revoked = yield* service.revoke({ collaboratorId: bob.id });
        expect(revoked.revokedAt).toBeDefined();
        expect(yield* service.directoryVersion).toBe(version + 1);
        expect(yield* Fiber.join(changes)).toEqual([
          { type: "collaborator.revoked", collaboratorId: bob.id, directoryVersion: version + 1 },
          { type: "directory.updated", directoryVersion: version + 1 },
        ]);
        expect((yield* Effect.flip(sessions.verify(session.sessionToken)))._tag).toBe(
          "SessionTokenRevokedError",
        );
        const link = (yield* auth.listPairingLinks()).map((entry) => entry.id);
        expect(link).toEqual([carolsLink.id]);
        expect(link).not.toContain(unspent.id);
        expect((yield* service.directShares(bob.id)).size).toBe(0);

        // A second revoke is a no-op: the same row, no new version.
        yield* service.revoke({ collaboratorId: bob.id });
        expect(yield* service.directoryVersion).toBe(version + 1);
        const missing = yield* Effect.flip(
          service.revoke({ collaboratorId: CollaboratorId.make("collab:nobody") }),
        );
        expect(missing.reason).toBe("not_found");
      }).pipe(Effect.scoped, Effect.provide(layerFor(true))),
    );

    it.effect("turning sharing off signs every collaborator out for good", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const sessions = yield* SessionStore.SessionStore;
        const settings = yield* ServerSettings.ServerSettingsService;
        const bob = yield* service.create({ name: "Bob", defaultAccess: "write_full" });
        const used = yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        const session = yield* auth.createBrowserSession(
          used.credential,
          metadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        expect((yield* sessions.verify(session.sessionToken)).collaboratorId).toBe(bob.id);
        const version = yield* service.directoryVersion;
        const signedOut = yield* service.changes.pipe(
          Stream.filter((change) => change.type === "sharing.disabled"),
          Stream.runHead,
          Effect.forkScoped({ startImmediately: true }),
        );

        yield* settings.updateSettings({ collaboratorSharingEnabled: false });
        yield* Fiber.join(signedOut);
        expect((yield* Effect.flip(sessions.verify(session.sessionToken)))._tag).toBe(
          "SessionTokenRevokedError",
        );
        expect(yield* auth.listPairingLinks()).toEqual([]);
        expect(yield* service.directoryVersion).toBe(version + 1);

        const reenabled = yield* settings.streamChanges.pipe(
          Stream.filter((current) => current.collaboratorSharingEnabled),
          Stream.runHead,
          Effect.forkScoped({ startImmediately: true }),
        );
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        yield* Fiber.join(reenabled);
        expect((yield* Effect.flip(sessions.verify(session.sessionToken)))._tag).toBe(
          "SessionTokenRevokedError",
        );
        // The person stays; only their devices pair again.
        expect(Option.getOrUndefined(yield* service.get(bob.id))?.revokedAt).toBeUndefined();
        const fresh = yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        expect(fresh.credential).toBeTruthy();
      }).pipe(Effect.scoped, Effect.provide(layerFor(true))),
    );

    it.effect(
      "keeps a collaborator in the directory when its create is interrupted once stored",
      () =>
        Effect.gen(function* () {
          const service = yield* CollaboratorService.CollaboratorService;
          const repository = yield* Collaborators.CollaboratorRepository;
          const stored = yield* Deferred.make<void>();
          const release = yield* Deferred.make<void>();
          afterNextCreate.current = Deferred.succeed(stored, undefined).pipe(
            Effect.andThen(Deferred.await(release)),
          );
          const creating = yield* service
            .create({ name: "Bob", defaultAccess: "read" })
            .pipe(Effect.forkChild({ startImmediately: true }));
          yield* Deferred.await(stored);
          const interrupting = yield* Fiber.interrupt(creating).pipe(
            Effect.forkChild({ startImmediately: true }),
          );
          yield* Deferred.succeed(release, undefined);
          yield* Fiber.join(interrupting);

          const [bob] = yield* repository.list({ includeRevoked: false });
          expect(bob).toBeDefined();
          expect(Option.isSome(yield* service.get(bob!.id))).toBe(true);
        }).pipe(Effect.provide(layerHookedCreate)),
    );

    it.effect("turning sharing off signs out a collaborator the directory has not seen", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const repository = yield* Collaborators.CollaboratorRepository;
        const settings = yield* ServerSettings.ServerSettingsService;
        // Stored without the service hearing of it, as a create cut off after its commit was.
        const bob = CollaboratorId.make("collab:bob");
        yield* repository.create({
          id: bob,
          name: "Bob",
          initials: "B",
          defaultAccess: "read",
          createdAt: "2026-12-01T00:00:00.000Z",
        });
        expect(Option.isNone(yield* service.get(bob))).toBe(true);
        yield* auth.issuePairingCredential({ collaboratorId: bob });

        yield* service.setSharingEnabled(false, (beforeWrite) =>
          settings.updateSettings({ collaboratorSharingEnabled: false }, beforeWrite),
        );
        expect(yield* auth.listPairingLinks()).toEqual([]);
      }).pipe(Effect.provide(layerFor(true))),
    );

    it.effect("keeps sharing off when a failed sign-out fails again as it comes back on", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const settings = yield* ServerSettings.ServerSettingsService;
        const bob = yield* service.create({ name: "Bob", defaultAccess: "write_full" });
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        const session = yield* auth.createBrowserSession(
          link.credential,
          metadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        const bearer = {
          cookies: {},
          headers: { authorization: `Bearer ${session.sessionToken}` },
        };
        const disabled = (count: number) =>
          service.changes.pipe(
            Stream.filter((change) => change.type === "sharing.disabled"),
            Stream.take(count),
            Stream.runDrain,
            Effect.forkScoped({ startImmediately: true }),
          );

        // Turning sharing off fails to sign Bob out, so he stays out even once it is back on.
        signOutFailures.remaining = 2;
        const firstOff = yield* disabled(1);
        yield* settings.updateSettings({ collaboratorSharingEnabled: false });
        yield* Fiber.join(firstOff);
        expect(yield* auth.collaboratorSignOutPending).toBe(true);

        // The retry as sharing comes back fails too, so sharing goes back off; that sign-out
        // succeeds and publishes the second `sharing.disabled`.
        const revertedOff = yield* disabled(1);
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        yield* Fiber.join(revertedOff);
        expect((yield* settings.getSettings).collaboratorSharingEnabled).toBe(false);
        expect(yield* auth.collaboratorSignOutPending).toBe(false);

        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        expect((yield* Effect.flip(auth.authenticateHttpRequest(bearer as never)))._tag).toBe(
          "ServerAuthInvalidCredentialError",
        );
        const fresh = yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        expect(fresh.collaboratorId).toBe(bob.id);
      }).pipe(Effect.scoped, Effect.provide(layerFlakySignOut)),
    );

    it.effect("signs out when sharing goes off after settings could not be read at start", () => {
      settingsUnreadable.value = true;
      return Effect.gen(function* () {
        settingsUnreadable.value = false;
        const service = yield* CollaboratorService.CollaboratorService;
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const sessions = yield* SessionStore.SessionStore;
        const settings = yield* ServerSettings.ServerSettingsService;
        const bob = yield* service.create({ name: "Bob", defaultAccess: "read" });
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        const session = yield* auth.createBrowserSession(
          link.credential,
          metadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        const signedOut = yield* service.changes.pipe(
          Stream.filter((change) => change.type === "sharing.disabled"),
          Stream.runHead,
          Effect.forkScoped({ startImmediately: true }),
        );
        yield* settings.updateSettings({ collaboratorSharingEnabled: false });
        yield* Fiber.join(signedOut);
        expect((yield* Effect.flip(sessions.verify(session.sessionToken)))._tag).toBe(
          "SessionTokenRevokedError",
        );
      }).pipe(Effect.scoped, Effect.provide(layerWithSettings(unreadableAtStartLayer)));
    });

    it.effect("finishes a sign-out still owed before sharing may be turned on", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const settings = yield* ServerSettings.ServerSettingsService;
        yield* service.create({ name: "Bob", defaultAccess: "read" });

        signOutFailures.remaining = 2;
        const off = yield* service.changes.pipe(
          Stream.filter((change) => change.type === "sharing.disabled"),
          Stream.runHead,
          Effect.forkScoped({ startImmediately: true }),
        );
        yield* settings.updateSettings({ collaboratorSharingEnabled: false });
        yield* Fiber.join(off);
        expect(yield* auth.collaboratorSignOutPending).toBe(true);
        const enable = service.setSharingEnabled(true, (beforeWrite) =>
          settings.updateSettings({ collaboratorSharingEnabled: true }, beforeWrite),
        );
        // Still failing: turning sharing on must be refused before it is stored.
        const refused = yield* Effect.flip(enable);
        expect(refused._tag === "CollaboratorError" && refused.reason).toBe("persistence_failed");
        expect(yield* auth.collaboratorSignOutPending).toBe(true);
        expect((yield* settings.getSettings).collaboratorSharingEnabled).toBe(false);
        yield* enable;
        expect(yield* auth.collaboratorSignOutPending).toBe(false);
        expect((yield* settings.getSettings).collaboratorSharingEnabled).toBe(true);
      }).pipe(Effect.scoped, Effect.provide(layerFlakySignOut)),
    );

    it.effect("stores turning sharing on only after a concurrent turn-off has signed out", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const sessions = yield* SessionStore.SessionStore;
        const settings = yield* ServerSettings.ServerSettingsService;
        const bob = yield* service.create({ name: "Bob", defaultAccess: "read" });
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        const session = yield* auth.createBrowserSession(
          link.credential,
          metadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        const log: Array<string> = [];
        const write =
          (enabled: boolean) =>
          (beforeWrite: (stored: ServerSettingsValue) => Effect.Effect<void, CollaboratorError>) =>
            settings
              .updateSettings({ collaboratorSharingEnabled: enabled }, beforeWrite)
              .pipe(Effect.tap(() => Effect.sync(() => log.push(`stored ${enabled}`))));
        const reached = yield* Deferred.make<void>();
        const release = yield* Deferred.make<void>();
        beforeNextSignOut.current = Effect.sync(() => log.push("signing out"));

        // Held after `false` is stored, before anything records that a sign-out is owed.
        const disable = yield* service
          .setSharingEnabled(false, (beforeWrite) =>
            write(false)(beforeWrite).pipe(
              Effect.tap(() => Deferred.succeed(reached, undefined)),
              Effect.tap(() => Deferred.await(release)),
            ),
          )
          .pipe(Effect.forkScoped({ startImmediately: true }));
        yield* Deferred.await(reached);
        const enable = yield* service
          .setSharingEnabled(true, write(true))
          .pipe(Effect.forkScoped({ startImmediately: true }));
        expect(log).toEqual(["stored false"]);

        yield* Deferred.succeed(release, undefined);
        yield* Fiber.join(disable);
        yield* Fiber.join(enable);
        expect(log).toEqual(["stored false", "signing out", "stored true"]);
        expect((yield* settings.getSettings).collaboratorSharingEnabled).toBe(true);
        expect(yield* auth.collaboratorSignOutPending).toBe(false);
        expect((yield* Effect.flip(sessions.verify(session.sessionToken)))._tag).toBe(
          "SessionTokenRevokedError",
        );
      }).pipe(Effect.scoped, Effect.provide(layerFlakySignOut)),
    );

    it.effect(
      "signs out before turning sharing on over a turn-off neither the watcher nor the cache has seen",
      () =>
        Effect.gen(function* () {
          const service = yield* CollaboratorService.CollaboratorService;
          const auth = yield* EnvironmentAuth.EnvironmentAuth;
          const sessions = yield* SessionStore.SessionStore;
          const settings = yield* ServerSettings.ServerSettingsService;
          const bob = yield* service.create({ name: "Bob", defaultAccess: "read" });
          const link = yield* auth.issuePairingCredential({ collaboratorId: bob.id });
          const session = yield* auth.createBrowserSession(
            link.credential,
            metadata,
            undefined,
            COLLABORATOR_ACCESS_CAPABILITY,
          );
          changesUnseen.value = true;
          cachedSettings.value = yield* settings.getSettings;
          yield* Effect.addFinalizer(() =>
            Effect.sync(() => {
              changesUnseen.value = false;
              cachedSettings.value = undefined;
            }),
          );
          yield* settings.updateSettings({ collaboratorSharingEnabled: false });
          expect((yield* settings.getSettings).collaboratorSharingEnabled).toBe(true);

          yield* service.setSharingEnabled(true, (beforeWrite) =>
            settings.updateSettings({ collaboratorSharingEnabled: true }, beforeWrite),
          );
          cachedSettings.value = undefined;
          expect((yield* settings.getSettings).collaboratorSharingEnabled).toBe(true);
          expect((yield* Effect.flip(sessions.verify(session.sessionToken)))._tag).toBe(
            "SessionTokenRevokedError",
          );
          expect(yield* auth.collaboratorSignOutPending).toBe(false);
        }).pipe(Effect.scoped, Effect.provide(layerFor(true))),
    );

    it.effect("signs out for a turn-off a later edit back on hid before it was acted on", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const repository = yield* Collaborators.CollaboratorRepository;
        const sessions = yield* SessionStore.SessionStore;
        const settings = yield* ServerSettings.ServerSettingsService;
        const bob = yield* service.create({ name: "Bob", defaultAccess: "read" });
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        const session = yield* auth.createBrowserSession(
          link.credential,
          metadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        // The settings layer counts the turn-off as it sees `false`; by the time the watcher
        // reads the switch again, a hand edit has turned it back on.
        cachedSettings.value = yield* settings.getSettings;
        yield* Effect.addFinalizer(() => Effect.sync(() => (cachedSettings.value = undefined)));
        const signedOut = yield* service.changes.pipe(
          Stream.filter((change) => change.type === "sharing.disabled"),
          Stream.runHead,
          Effect.forkScoped({ startImmediately: true }),
        );
        yield* settings.updateSettings({ collaboratorSharingEnabled: false });
        yield* Fiber.join(signedOut);
        expect((yield* Effect.flip(sessions.verify(session.sessionToken)))._tag).toBe(
          "SessionTokenRevokedError",
        );
        expect(yield* repository.signOutPending).toBe(false);
      }).pipe(Effect.scoped, Effect.provide(layerFor(true))),
    );

    it.effect("keeps collaborators out after a quick off-and-on edit until a sign-out", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const sessions = yield* SessionStore.SessionStore;
        const settings = yield* ServerSettings.ServerSettingsService;
        const bob = yield* service.create({ name: "Bob", defaultAccess: "read" });
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        const session = yield* auth.createBrowserSession(
          link.credential,
          metadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );
        // Off and back on by hand, both seen by the settings before the watcher acts on either.
        changesUnseen.value = true;
        yield* Effect.addFinalizer(() => Effect.sync(() => (changesUnseen.value = false)));
        yield* settings.updateSettings({ collaboratorSharingEnabled: false });
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        expect(yield* auth.collaboratorsAdmitted).toBe(false);
        expect(
          (yield* Effect.flip(auth.issuePairingCredential({ collaboratorId: bob.id })))._tag,
        ).toBe("ServerAuthCollaboratorPairingError");

        changesUnseen.value = false;
        const signedOut = yield* service.changes.pipe(
          Stream.filter((change) => change.type === "sharing.disabled"),
          Stream.runHead,
          Effect.forkScoped({ startImmediately: true }),
        );
        yield* settings.updateSettings({ ownerDisplayName: "Owner" });
        yield* Fiber.join(signedOut);
        expect((yield* Effect.flip(sessions.verify(session.sessionToken)))._tag).toBe(
          "SessionTokenRevokedError",
        );
        expect(yield* auth.collaboratorsAdmitted).toBe(true);
      }).pipe(Effect.scoped, Effect.provide(layerFor(true))),
    );

    it.effect("signs out on turning sharing off even after a turn-on it has yet to see", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const sessions = yield* SessionStore.SessionStore;
        const settings = yield* ServerSettings.ServerSettingsService;
        const bob = yield* service.create({ name: "Bob", defaultAccess: "read" });
        yield* service.setSharingEnabled(false, (beforeWrite) =>
          settings.updateSettings({ collaboratorSharingEnabled: false }, beforeWrite),
        );
        changesUnseen.value = true;
        yield* Effect.addFinalizer(() => Effect.sync(() => (changesUnseen.value = false)));
        yield* settings.updateSettings({ collaboratorSharingEnabled: true });
        const link = yield* auth.issuePairingCredential({ collaboratorId: bob.id });
        const session = yield* auth.createBrowserSession(
          link.credential,
          metadata,
          undefined,
          COLLABORATOR_ACCESS_CAPABILITY,
        );

        yield* service.setSharingEnabled(false, (beforeWrite) =>
          settings.updateSettings({ collaboratorSharingEnabled: false }, beforeWrite),
        );
        expect((yield* Effect.flip(sessions.verify(session.sessionToken)))._tag).toBe(
          "SessionTokenRevokedError",
        );
      }).pipe(Effect.scoped, Effect.provide(layerFor(true))),
    );

    it.effect("keeps a sign-out owed when turning sharing off is interrupted after storing", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const auth = yield* EnvironmentAuth.EnvironmentAuth;
        const repository = yield* Collaborators.CollaboratorRepository;
        const settings = yield* ServerSettings.ServerSettingsService;
        yield* service.create({ name: "Bob", defaultAccess: "read" });
        const stored = yield* Deferred.make<void>();
        const release = yield* Deferred.make<void>();
        const disable = yield* service
          .setSharingEnabled(false, (beforeWrite) =>
            settings.updateSettings({ collaboratorSharingEnabled: false }, beforeWrite).pipe(
              Effect.tap(() => Deferred.succeed(stored, undefined)),
              Effect.tap(() => Deferred.await(release)),
            ),
          )
          .pipe(Effect.forkScoped({ startImmediately: true }));
        yield* Deferred.await(stored);
        const interrupting = yield* Fiber.interrupt(disable).pipe(
          Effect.forkScoped({ startImmediately: true }),
        );
        yield* Deferred.succeed(release, undefined);
        yield* Fiber.join(interrupting);

        expect((yield* settings.getSettings).collaboratorSharingEnabled).toBe(false);
        expect(yield* auth.collaboratorSignOutPending).toBe(true);
        expect(yield* repository.signOutPending).toBe(true);
        expect(yield* service.admitsCollaborators).toBe(false);
      }).pipe(Effect.scoped, Effect.provide(layerFor(true))),
    );

    it.effect("leaves sharing on when the sign-out owed by turning it off cannot be stored", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const settings = yield* ServerSettings.ServerSettingsService;
        const sql = yield* SqlClient.SqlClient;
        yield* service.create({ name: "Bob", defaultAccess: "read" });
        yield* sql`
          CREATE TRIGGER refuse_sign_out_pending
          BEFORE UPDATE OF sign_out_pending ON collaborator_directory_state
          WHEN NEW.sign_out_pending = 1
          BEGIN SELECT RAISE(ABORT, 'disk full'); END
        `;

        const error = yield* Effect.flip(
          service.setSharingEnabled(false, (beforeWrite) =>
            settings.updateSettings({ collaboratorSharingEnabled: false }, beforeWrite),
          ),
        );
        expect(error).toMatchObject({ reason: "persistence_failed" });
        expect((yield* settings.getSettings).collaboratorSharingEnabled).toBe(true);
      }).pipe(Effect.scoped, Effect.provide(layerFor(true))),
    );

    it.effect("sees sharing turned off between its first settings read and its watch", () =>
      Effect.gen(function* () {
        const changes = yield* PubSub.unbounded<ServerSettingsValue>();
        const pulled = yield* Deferred.make<void>();
        // Back on, which changes nothing for a watcher that saw it go off and never a sign-out.
        const sentinel: ServerSettingsValue = {
          ...DEFAULT_SERVER_SETTINGS,
          collaboratorSharingEnabled: true,
        };
        yield* Effect.gen(function* () {
          const service = yield* CollaboratorService.CollaboratorService;
          yield* PubSub.publish(changes, sentinel);
          yield* Deferred.await(pulled);
          // Turning sharing off signs everyone out and moves the directory on.
          expect(yield* service.directoryVersion).toBeGreaterThan(0);
        }).pipe(
          Effect.provide(layerWithSettings(racingSettingsLayer({ sentinel, changes, pulled }))),
          Effect.scoped,
        );
      }),
    );

    it.effect("tracks direct shares from committed thread collaboration", () =>
      Effect.gen(function* () {
        const service = yield* CollaboratorService.CollaboratorService;
        const bob = yield* service.create({ name: "Bob", defaultAccess: "read" });
        const at = "2026-12-01T00:00:00.000Z";
        const changes = yield* service.changes.pipe(
          Stream.take(2),
          Stream.runCollect,
          Effect.forkScoped({ startImmediately: true }),
        );

        yield* service.applyThreadCollaboration(thread, {
          kind: "borrowed",
          shares: [{ collaboratorId: bob.id, access: "read_fork", grantedAt: at, updatedAt: at }],
        });
        expect([...(yield* service.directShares(bob.id))]).toEqual([[thread, "read_fork"]]);
        expect([...(yield* service.sharedThreadIds)]).toEqual([thread]);
        yield* service.applyThreadCollaboration(thread, null);
        expect((yield* service.directShares(bob.id)).size).toBe(0);
        expect((yield* service.sharedThreadIds).size).toBe(0);
        expect(yield* Fiber.join(changes)).toEqual([
          { type: "shares.updated", threadId: thread, collaboratorIds: [bob.id] },
          { type: "shares.updated", threadId: thread, collaboratorIds: [bob.id] },
        ]);
      }).pipe(Effect.scoped, Effect.provide(layerFor(true))),
    );

    it.effect(
      "gates get(collaboratorId) while revoke is committing so reads never see a stale active collaborator",
      () =>
        Effect.scoped(
          Effect.gen(function* () {
            const revokeInTx = yield* Deferred.make<void>();
            const releaseRevokeTx = yield* Deferred.make<void>();
            let holdNextRevoke = false;
            let authSessionGetByIdCalls = 0;

            const countingAuthSessions = Layer.effect(
              AuthSessions.AuthSessionRepository,
              Effect.gen(function* () {
                const base = yield* AuthSessions.AuthSessionRepository;
                return AuthSessions.AuthSessionRepository.of({
                  ...base,
                  getById: (input) =>
                    Effect.sync(() => {
                      authSessionGetByIdCalls += 1;
                    }).pipe(Effect.andThen(base.getById(input))),
                });
              }),
            ).pipe(Layer.provide(AuthSessions.layer));

            const countingSessionStore = Layer.effect(
              SessionStore.SessionStore,
              SessionStore.make,
            ).pipe(Layer.provide(countingAuthSessions));

            const gatedAuth = Layer.effect(
              EnvironmentAuth.EnvironmentAuth,
              Effect.gen(function* () {
                const base = yield* EnvironmentAuth.EnvironmentAuth;
                return EnvironmentAuth.EnvironmentAuth.of({
                  ...base,
                  revokeByCollaboratorId: (collaboratorId) =>
                    Effect.gen(function* () {
                      const revoked = yield* base.revokeByCollaboratorId(collaboratorId);
                      if (holdNextRevoke) {
                        holdNextRevoke = false;
                        yield* Deferred.succeed(revokeInTx, undefined);
                        yield* Deferred.await(releaseRevokeTx);
                      }
                      return revoked;
                    }),
                });
              }),
            ).pipe(
              Layer.provideMerge(
                Layer.effect(EnvironmentAuth.EnvironmentAuth, EnvironmentAuth.make).pipe(
                  Layer.provideMerge(countingSessionStore),
                  Layer.provideMerge(Collaborators.layer),
                  Layer.provide(PairingGrantStore.layer),
                  Layer.provide(EnvironmentAuthPolicy.layer),
                ),
              ),
            );

            const testLayer = CollaboratorService.layer.pipe(
              Layer.provideMerge(gatedAuth),
              Layer.provideMerge(settingsLayer(true)),
              Layer.provide(ManagedPolicy.layerTest()),
              Layer.provideMerge(SqlitePersistence.layerMemory),
              Layer.provide(ServerSecretStore.layer),
              Layer.provide(ServerEnvironment.layerIdentity),
              Layer.provide(
                ServerConfig.layerTest(process.cwd(), { prefix: "t3-collaborator-revoke-gate-" }),
              ),
              Layer.provide(NodePlatformCrypto.layer),
              Layer.provide(NodeServices.layer),
            );

            yield* Effect.gen(function* () {
              const service = yield* CollaboratorService.CollaboratorService;
              const sessions = yield* SessionStore.SessionStore;
              const sql = yield* SqlClient.SqlClient;
              const bob = yield* service.create({ name: "Bob", defaultAccess: "read" });
              const bobSession = yield* sessions.issue({
                principal: { kind: "collaborator", collaboratorId: bob.id },
                subject: "bob-device",
                method: "bearer-access-token",
                ttl: Duration.hours(1),
              });

              // 1. Writer-first ordering (R9-B1): a revoke queued behind a write transaction MUST
              // NOT acquire collaborator/session gates before owning the SQLite writer, or a
              // transaction calling collaborators.get / sessions.isActive (like EventSink) deadlocks.
              const writerHeld = yield* Deferred.make<void>();
              const releaseWriter = yield* Deferred.make<void>();
              const outerTxFiber = yield* Effect.forkScoped(
                sql.withTransaction(
                  Effect.gen(function* () {
                    yield* Deferred.succeed(writerHeld, undefined);
                    yield* Deferred.await(releaseWriter);
                    const insideTxBob = yield* service.get(bob.id);
                    const insideTxActive = yield* sessions.isActive(bobSession.sessionId);
                    return { insideTxBob, insideTxActive };
                  }),
                ),
                { startImmediately: true },
              );
              yield* Deferred.await(writerHeld);

              holdNextRevoke = true;
              const revokeFiber = yield* Effect.forkScoped(
                service.revoke({ collaboratorId: bob.id }),
                { startImmediately: true },
              );
              // revokeFiber is queued waiting on SQLite writer; outerTx must NOT deadlock on get/isActive.
              yield* Deferred.succeed(releaseWriter, undefined);
              const outerResult = yield* Fiber.join(outerTxFiber);
              expect(Option.isSome(outerResult.insideTxBob)).toBe(true);
              expect(Option.getOrThrow(outerResult.insideTxBob).revokedAt).toBeUndefined();
              expect(outerResult.insideTxActive).toBe(true);

              // 2. Once revokeFiber owns the SQLite writer inside the open tx (before commit),
              // BOTH collaborators.get and sessions.isActive are parked on their revocation gates
              // (with zero getById calls reaching SQLite).
              yield* Deferred.await(revokeInTx);

              const getByIdCallsBeforeGate = authSessionGetByIdCalls;
              const getFiber = yield* Effect.forkScoped(service.get(bob.id), {
                startImmediately: true,
              });
              const activeSessionFiber = yield* Effect.forkScoped(
                sessions.isActive(bobSession.sessionId),
                { startImmediately: true },
              );
              expect(authSessionGetByIdCalls).toBe(getByIdCallsBeforeGate);
              expect(getFiber.pollUnsafe()).toBeUndefined();
              expect(activeSessionFiber.pollUnsafe()).toBeUndefined();

              yield* Deferred.succeed(releaseRevokeTx, undefined);
              yield* Fiber.join(revokeFiber);
              const loaded = yield* Fiber.join(getFiber);
              expect(Option.isSome(loaded)).toBe(true);
              expect(Option.getOrThrow(loaded).revokedAt).toBeDefined();
              expect(yield* Fiber.join(activeSessionFiber)).toBe(false);
            }).pipe(Effect.provide(testLayer));
          }),
        ),
    );
  },
);
