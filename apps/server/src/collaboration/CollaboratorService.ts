import {
  type Collaborator,
  type CollaboratorAccessLevel,
  type CollaboratorCreateInput,
  CollaboratorError,
  CollaboratorId,
  type CollaboratorRevokeInput,
  type CollaboratorsListInput,
  type CollaboratorUpdateInput,
  deriveCollaboratorInitials,
  type ThreadCollaborationState,
  type ThreadMcpFence,
} from "@t3tools/contracts/collaborator";
import type { ThreadId } from "@t3tools/contracts/baseSchemas";
import {
  type ServerSettings as ServerSettingsValue,
  ServerSettingsError,
} from "@t3tools/contracts/settings";
import * as Context from "effect/Context";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as DateTime from "effect/DateTime";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as PubSub from "effect/PubSub";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import type * as Scope from "effect/Scope";
import * as Stream from "effect/Stream";
import * as SqlClient from "effect/sql/SqlClient";

import * as EnvironmentAuth from "../auth/EnvironmentAuth.ts";
import * as SessionStore from "../auth/SessionStore.ts";
import * as Collaborators from "../persistence/Collaborators.ts";
import * as ServerSettings from "../serverSettings.ts";

/** What live streams, asset transfers and waits watch to end a collaborator's access at once. */
export type CollaboratorChange =
  | {
      readonly type: "collaborator.revoked";
      readonly collaboratorId: CollaboratorId;
      readonly directoryVersion: number;
    }
  /** A name, initials or the owner's profile changed: co-viewers refresh their badges. */
  | { readonly type: "directory.updated"; readonly directoryVersion: number }
  /** Collaborator sharing was turned off: every collaborator was signed out. */
  | { readonly type: "sharing.disabled" }
  /** A thread's shares changed; those collaborators' visible sets may have moved. */
  | {
      readonly type: "shares.updated";
      readonly threadId: ThreadId;
      readonly collaboratorIds: ReadonlyArray<CollaboratorId>;
    };

/** A change that may end this collaborator's access to something it holds open. */
export const affectsCollaborator =
  (collaboratorId: CollaboratorId) => (change: CollaboratorChange) => {
    switch (change.type) {
      case "shares.updated":
        return change.collaboratorIds.includes(collaboratorId);
      case "collaborator.revoked":
        return change.collaboratorId === collaboratorId;
      case "sharing.disabled":
        return true;
      case "directory.updated":
        return false;
    }
  };

/** Turning sharing on failed, so nothing was created. */
export class CollaboratorSharingTurnOnError extends Schema.TaggedError<CollaboratorSharingTurnOnError>()(
  "CollaboratorSharingTurnOnError",
  { cause: Schema.Union([ServerSettingsError, CollaboratorError]) },
) {
  override get message(): string {
    return "Could not turn collaborator sharing on, so no collaborator was created.";
  }
}

/** Sharing was turned on, as asked, and stays on; then the create itself was refused. */
export class CollaboratorRefusedAfterSharingOnError extends Schema.TaggedError<CollaboratorRefusedAfterSharingOnError>()(
  "CollaboratorRefusedAfterSharingOnError",
  { cause: CollaboratorError },
) {
  override get message(): string {
    return "Collaborator sharing was turned on, but the collaborator was not created.";
  }
}

interface Directory {
  readonly collaborators: ReadonlyMap<CollaboratorId, Collaborator>;
  readonly version: number;
  /** Direct shares only; inherited subagent access is resolved from lineage. */
  readonly sharesByCollaborator: ReadonlyMap<
    CollaboratorId,
    ReadonlyMap<ThreadId, CollaboratorAccessLevel>
  >;
  /** Threads whose agents are fenced; subagents carry their parent's from creation. */
  readonly fences: ReadonlyMap<ThreadId, ThreadMcpFence>;
}

export class CollaboratorService extends Context.Service<
  CollaboratorService,
  {
    readonly list: (
      input: CollaboratorsListInput,
    ) => Effect.Effect<ReadonlyArray<Collaborator>, CollaboratorError>;
    /** Refused while collaborator sharing is off. */
    readonly create: (
      input: CollaboratorCreateInput,
    ) => Effect.Effect<Collaborator, CollaboratorError>;
    readonly update: (
      input: CollaboratorUpdateInput,
    ) => Effect.Effect<Collaborator, CollaboratorError>;
    /**
     * In one transaction: marks the collaborator revoked, bumps the directory version, and revokes
     * its sessions and unspent pairing codes. Then publishes `collaborator.revoked`. Revoking twice
     * changes nothing.
     */
    readonly revoke: (
      input: CollaboratorRevokeInput,
    ) => Effect.Effect<Collaborator, CollaboratorError>;
    /** From memory, revoked collaborators included. */
    readonly get: (collaboratorId: CollaboratorId) => Effect.Effect<Option.Option<Collaborator>>;
    readonly directoryVersion: Effect.Effect<number>;
    /** Sharing is on and no sign-out of collaborators is pending; see EnvironmentAuth. */
    readonly admitsCollaborators: Effect.Effect<boolean>;
    /**
     * Stores a change of the sharing switch with `write`, one at a time. Turning it off signs
     * everyone out before the next change; turning it on first does if a sign-out is owed or the
     * switch on disk is off as the policy applies it, which `write` hands `beforeWrite` under
     * the settings write lock. Under a policy lock, turning it off signs nobody out.
     */
    readonly setSharingEnabled: <A, E, R>(
      enabled: boolean,
      write: (
        beforeWrite: (stored: ServerSettingsValue) => Effect.Effect<void, CollaboratorError>,
      ) => Effect.Effect<A, E, R>,
    ) => Effect.Effect<A, E | CollaboratorError, R>;
    /** Turns sharing on as the Labs switch does, if it is off; true when this call stored it. */
    readonly turnOnSharing: Effect.Effect<boolean, CollaboratorError | ServerSettingsError>;
    /** `create`, turning sharing on first; for a CLI-only host with no Labs switch. */
    readonly createTurningSharingOn: (
      input: CollaboratorCreateInput,
    ) => Effect.Effect<
      { readonly collaborator: Collaborator; readonly sharingTurnedOn: boolean },
      CollaboratorError | CollaboratorSharingTurnOnError | CollaboratorRefusedAfterSharingOnError
    >;
    /** The last committed sequence that changed this collaborator's visible set. */
    readonly visibilityWatermark: (
      collaboratorId: CollaboratorId,
    ) => Effect.Effect<number, CollaboratorError>;
    /** Threads shared directly with an active collaborator, with the level each grants. */
    readonly directShares: (
      collaboratorId: CollaboratorId,
    ) => Effect.Effect<ReadonlyMap<ThreadId, CollaboratorAccessLevel>>;
    /** The fence on a thread's agents, from memory; none on the owner's unshared threads. */
    readonly mcpFence: (threadId: ThreadId) => Effect.Effect<Option.Option<ThreadMcpFence>>;
    /** Threads shared directly with any active collaborator. */
    readonly sharedThreadIds: Effect.Effect<ReadonlySet<ThreadId>>;
    /**
     * Brings the share cache in line with a committed thread's collaboration (null once it has
     * none or the thread is deleted). EventSink calls this in its publish lane before publishing.
     */
    readonly applyThreadCollaboration: (
      threadId: ThreadId,
      collaboration: ThreadCollaborationState | null,
    ) => Effect.Effect<void>;
    /**
     * A shared thread moved project or worktree: its sharers' open folder and terminal checks
     * look again. EventSink calls this in its publish lane, like `applyThreadCollaboration`.
     */
    readonly announceThreadMoved: (
      threadId: ThreadId,
      /** Sharers of the ancestors a subagent inherits from, which hold no share of it. */
      inheritedBy?: ReadonlyArray<CollaboratorId>,
    ) => Effect.Effect<void>;
    /** For directory changes outside the collaborators table, such as the owner's name. */
    readonly bumpDirectoryVersion: Effect.Effect<number, CollaboratorError>;
    readonly changes: Stream.Stream<CollaboratorChange>;
    /**
     * Subscribes now, so a check made after it cannot miss a change; the stream holds what was
     * published since.
     */
    readonly subscribeChanges: Effect.Effect<Stream.Stream<CollaboratorChange>, never, Scope.Scope>;
  }
>()("t3/collaboration/CollaboratorService") {}

const persistenceFailed = (cause: unknown) =>
  Effect.logError("Collaborator storage failed.", { cause }).pipe(
    Effect.andThen(Effect.fail(new CollaboratorError({ reason: "persistence_failed" }))),
  );

// Every owner shell update asks; the share map is replaced, never edited, when shares change.
const sharedThreadIdsCache = new WeakMap<
  Directory["sharesByCollaborator"],
  ReadonlySet<ThreadId>
>();
const sharedThreadIdsOf = (sharesByCollaborator: Directory["sharesByCollaborator"]) => {
  const cached = sharedThreadIdsCache.get(sharesByCollaborator);
  if (cached !== undefined) return cached;
  const ids = new Set<ThreadId>();
  for (const shares of sharesByCollaborator.values()) {
    for (const threadId of shares.keys()) ids.add(threadId);
  }
  sharedThreadIdsCache.set(sharesByCollaborator, ids);
  return ids;
};

const withShares = (
  directory: Directory,
  threadId: ThreadId,
  collaboration: ThreadCollaborationState | null,
) => {
  const next = new Map<CollaboratorId, Map<ThreadId, CollaboratorAccessLevel>>();
  for (const [collaboratorId, shares] of directory.sharesByCollaborator) {
    const kept = new Map(shares);
    kept.delete(threadId);
    if (kept.size > 0) next.set(collaboratorId, kept);
  }
  for (const share of collaboration?.shares ?? []) {
    const shares = next.get(share.collaboratorId) ?? new Map<ThreadId, CollaboratorAccessLevel>();
    shares.set(threadId, share.access);
    next.set(share.collaboratorId, shares);
  }
  return next;
};

const make = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  const repository = yield* Collaborators.CollaboratorRepository;
  const environmentAuth = yield* EnvironmentAuth.EnvironmentAuth;
  const layerSessionStore = Option.getOrUndefined(
    yield* Effect.serviceOption(SessionStore.SessionStore),
  );
  const serverSettings = yield* ServerSettings.ServerSettingsService;
  const random = yield* SecureRandom.SecureRandom;
  const changesPubSub = yield* PubSub.unbounded<CollaboratorChange>();

  const loadDirectory = Effect.gen(function* () {
    const all = yield* repository.list({ includeRevoked: true });
    const sharesByCollaborator = new Map<CollaboratorId, Map<ThreadId, CollaboratorAccessLevel>>();
    for (const collaborator of all) {
      if (collaborator.revokedAt !== undefined) continue;
      const rows = yield* repository.listThreadShares(collaborator.id);
      if (rows.length > 0) {
        sharesByCollaborator.set(
          collaborator.id,
          new Map(rows.map((row) => [row.threadId, row.access])),
        );
      }
    }
    const fences = yield* repository.listMcpFences;
    return {
      collaborators: new Map(all.map((collaborator) => [collaborator.id, collaborator])),
      version: yield* repository.directoryVersion,
      sharesByCollaborator,
      fences: new Map(fences.map(({ threadId, fence }) => [threadId, fence])),
    } satisfies Directory;
  });
  const directory = yield* Ref.make<Directory>(yield* loadDirectory.pipe(Effect.orDie));

  const remember = (collaborator: Collaborator, version: number) =>
    Ref.update(directory, (current) => {
      const collaborators = new Map(current.collaborators);
      collaborators.set(collaborator.id, collaborator);
      return { ...current, collaborators, version: Math.max(current.version, version) };
    });

  // Runs uninterruptibly with its commit, so the directory never misses a stored change.
  const rememberChange = (result: { collaborator: Collaborator; directoryVersion: number }) =>
    remember(result.collaborator, result.directoryVersion).pipe(
      Effect.andThen(
        PubSub.publish(changesPubSub, {
          type: "directory.updated",
          directoryVersion: result.directoryVersion,
        }),
      ),
    );

  const sharingEnabled = serverSettings.getSettings.pipe(
    Effect.map((settings) => settings.collaboratorSharingEnabled),
    Effect.orElseSucceed(() => false),
  );
  /**
   * Runs each active collaborator's revoke cascade, keeping the collaborators and their shares:
   * turning sharing back on means pairing devices again, not adding people again. Until it
   * succeeds, EnvironmentAuth keeps every collaborator out.
   */
  const signOutAll = environmentAuth.signOutCollaborators;

  // Owed for a failed sign-out and for every turn-off the settings saw, even one a later hand
  // edit hid, until a sign-out that started after it succeeds.
  const signOutOwed = environmentAuth.collaboratorSignOutPending;

  // Subscribed before the first read, so a change between the two still reaches `watchSettings`.
  const settingsChanges = yield* serverSettings.subscribeChanges;
  const initialSettings = yield* serverSettings.getSettings.pipe(Effect.option);
  let previousSettings = Option.getOrUndefined(initialSettings);
  // Settings may have been edited while the server was down; sharing off always means signed out,
  // and settings that cannot be read may be off. A sign-out that failed before a restart is
  // retried before any collaborator is let back in.
  if (previousSettings?.collaboratorSharingEnabled !== true || (yield* signOutOwed)) {
    yield* signOutAll.pipe(
      Effect.catchCause((cause) =>
        Effect.logError("Could not sign collaborators out; they stay signed out.", { cause }),
      ),
    );
  }
  const announceSignOut = Effect.suspend(() => bumpDirectoryVersion).pipe(
    Effect.ignore,
    Effect.andThen(PubSub.publish(changesPubSub, { type: "sharing.disabled" })),
  );
  const signOutAfterDisable = signOutAll.pipe(
    Effect.catchCause((cause) =>
      Effect.logError("Could not sign collaborators out after sharing was turned off.", {
        cause,
      }),
    ),
    Effect.andThen(announceSignOut),
  );
  // Given the switch as stored on disk, which a hand edit may have turned off with the watcher
  // yet to act on it; a sign-out it owes must not be skipped by storing `true` first.
  const settleBeforeEnable = Effect.fn("CollaboratorService.settleBeforeEnable")(function* (
    stored: ServerSettingsValue,
  ) {
    if (stored.collaboratorSharingEnabled && !(yield* signOutOwed)) return;
    yield* signOutAll.pipe(Effect.catchCause(persistenceFailed));
  });
  // The debt is stored before `false` is, and both or neither happen, so an interruption
  // before the sign-out still keeps everyone out until one succeeds.
  const markSignOutOwed = environmentAuth.markCollaboratorSignOutPending.pipe(
    Effect.catchCause(persistenceFailed),
  );

  // Every change of the switch runs under this lock, so an enable can never be stored while a
  // disable has yet to record its sign-out. `sharingSeen` is the state last acted on; undefined
  // when the settings could not be read, which may have been on.
  const sharingLock = yield* Semaphore.make(1);
  let sharingSeen = previousSettings?.collaboratorSharingEnabled;
  // Under a policy lock, turning sharing off is refused or changes nothing that applies, so it
  // owes no sign-out.
  const sharingLocked =
    serverSettings.managedPolicy?.lockedSettings.includes("collaboratorSharingEnabled") === true;
  const setSharingEnabled: CollaboratorService["Service"]["setSharingEnabled"] = (enabled, write) =>
    sharingLock.withPermits(1)(
      Effect.gen(function* () {
        if (enabled) {
          const written = yield* write(settleBeforeEnable);
          sharingSeen = true;
          return written;
        }
        if (sharingLocked) return yield* write(() => Effect.void);
        const written = yield* Effect.uninterruptible(
          markSignOutOwed.pipe(Effect.andThen(Effect.exit(write(() => Effect.void)))),
        );
        // Signed out even if storing `false` failed: the owner asked for it, and the debt is owed.
        if (Exit.isSuccess(written)) {
          sharingSeen = false;
          yield* signOutAfterDisable;
        } else {
          yield* signOutAll.pipe(
            Effect.catchCause((cause) =>
              Effect.logError("Could not sign collaborators out.", { cause }),
            ),
          );
        }
        return yield* written;
      }),
    );

  // Decided from the file reloaded under the settings write lock, not the cache, which may not
  // have seen a hand edit off yet; a sign-out still owed is settled even when it is already on.
  // Already on, nothing is written: failing `beforeWrite` stores no patch.
  const alreadyOn = { _tag: "SharingAlreadyOn" } as const;
  const turnOnSharing = setSharingEnabled(true, (beforeWrite) =>
    serverSettings
      .updateSettings({ collaboratorSharingEnabled: true }, (stored) =>
        beforeWrite(stored).pipe(
          Effect.andThen(stored.collaboratorSharingEnabled ? Effect.fail(alreadyOn) : Effect.void),
        ),
      )
      .pipe(
        Effect.as(true),
        // Widened from `NoInfer`, which `catchTags` cannot narrow.
        Effect.mapError(
          (error): CollaboratorError | ServerSettingsError | typeof alreadyOn => error,
        ),
        Effect.catchTags({ SharingAlreadyOn: () => Effect.succeed(false) }),
      ),
  ).pipe(Effect.withSpan("CollaboratorService.turnOnSharing"));

  // Settings change outside the collaborators table, so the owner's name and the sharing switch
  // reach co-viewers and live streams from here, whichever client changed them. A change may be
  // delivered after a later one was acted on, so the switch is read again under the lock; a
  // turn-off that a later edit hid is still owed.
  const watchSharing = Effect.fn("CollaboratorService.watchSharing")(function* (
    settings: ServerSettingsValue,
  ) {
    const enabled = yield* serverSettings.getSettings.pipe(
      Effect.map((current) => current.collaboratorSharingEnabled),
      Effect.orElseSucceed(() => settings.collaboratorSharingEnabled),
    );
    const before = sharingSeen;
    sharingSeen = enabled;
    const owed = yield* signOutOwed;
    if (!enabled) {
      if ((before ?? true) || owed) yield* signOutAfterDisable;
      return;
    }
    if (!owed) return;
    // A sign-out still owed is settled before sharing stays on; if it fails again, sharing goes
    // back off, so a restart signs everyone out instead of reviving their credentials.
    yield* signOutAll.pipe(
      Effect.andThen(announceSignOut),
      Effect.catchCause((cause) =>
        Effect.logError("Could not sign collaborators out; collaborator sharing stays off.", {
          cause,
        }).pipe(
          Effect.andThen(
            serverSettings
              .updateSettings({ collaboratorSharingEnabled: false })
              .pipe(
                Effect.catchCause((cause) =>
                  Effect.logError("Could not turn collaborator sharing back off.", { cause }),
                ),
              ),
          ),
        ),
      ),
    );
  }, sharingLock.withPermits(1));
  const watchSettings = Effect.fnUntraced(function* (settings: ServerSettingsValue) {
    const previous = previousSettings;
    previousSettings = settings;
    yield* watchSharing(settings);
    if (
      previous === undefined ||
      previous.ownerDisplayName !== settings.ownerDisplayName ||
      previous.ownerInitials !== settings.ownerInitials
    ) {
      yield* bumpDirectoryVersion.pipe(Effect.ignore);
    }
  });

  const activeSessionCounts = environmentAuth.listSessions().pipe(
    Effect.map((sessions) => {
      const counts = new Map<CollaboratorId, number>();
      for (const session of sessions) {
        if (session.collaboratorId === undefined) continue;
        counts.set(session.collaboratorId, (counts.get(session.collaboratorId) ?? 0) + 1);
      }
      return counts;
    }),
  );

  const list: CollaboratorService["Service"]["list"] = Effect.fn("CollaboratorService.list")(
    function* (input) {
      const collaborators = yield* repository
        .list({ includeRevoked: input.includeRevoked === true })
        .pipe(Effect.catch(persistenceFailed));
      const counts = yield* activeSessionCounts.pipe(Effect.catch(persistenceFailed));
      return collaborators.map((collaborator) =>
        collaborator.revokedAt === undefined
          ? { ...collaborator, activeSessionCount: counts.get(collaborator.id) ?? 0 }
          : collaborator,
      );
    },
  );

  const initialsFor = (name: string, initials: string | undefined) =>
    initials ?? deriveCollaboratorInitials(name);

  const create: CollaboratorService["Service"]["create"] = Effect.fn("CollaboratorService.create")(
    function* (input) {
      if (!(yield* sharingEnabled)) {
        return yield* new CollaboratorError({ reason: "disabled" });
      }
      const initials = initialsFor(input.name, input.initials);
      if (initials === undefined) {
        return yield* new CollaboratorError({ reason: "invalid_initials" });
      }
      const id = CollaboratorId.make(`collab:${yield* random.uuidV4()}`);
      const createdAt = DateTime.formatIso(yield* DateTime.now);
      const result = yield* Effect.uninterruptible(
        repository
          .create({
            id,
            name: input.name,
            initials,
            defaultAccess: input.defaultAccess,
            runtimeModeCeiling: input.runtimeModeCeiling,
            createdAt,
          })
          .pipe(
            Effect.catch(persistenceFailed),
            Effect.tap((result) => (result.kind === "ok" ? rememberChange(result) : Effect.void)),
          ),
      );
      if (result.kind === "duplicate_name") {
        return yield* new CollaboratorError({ reason: "duplicate_name" });
      }
      return result.collaborator;
    },
  );

  const createTurningSharingOn: CollaboratorService["Service"]["createTurningSharingOn"] =
    Effect.fn("CollaboratorService.createTurningSharingOn")(function* (input) {
      const sharingTurnedOn = yield* turnOnSharing.pipe(
        Effect.mapError((cause) => new CollaboratorSharingTurnOnError({ cause })),
      );
      const collaborator = yield* create(input).pipe(
        // Turned off again meanwhile: what was turned on no longer is.
        Effect.mapError((cause) =>
          sharingTurnedOn && cause.reason !== "disabled"
            ? new CollaboratorRefusedAfterSharingOnError({ cause })
            : cause,
        ),
      );
      return { collaborator, sharingTurnedOn };
    });

  const update: CollaboratorService["Service"]["update"] = Effect.fn("CollaboratorService.update")(
    function* (input) {
      const updatedAt = DateTime.formatIso(yield* DateTime.now);
      const result = yield* Effect.uninterruptible(
        repository
          .update({
            id: input.collaboratorId,
            name: input.name,
            initials: input.initials,
            defaultAccess: input.defaultAccess,
            runtimeModeCeiling: input.runtimeModeCeiling,
            updatedAt,
          })
          .pipe(
            Effect.catch(persistenceFailed),
            Effect.tap((result) => (result.kind === "ok" ? rememberChange(result) : Effect.void)),
          ),
      );
      if (result.kind !== "ok") return yield* new CollaboratorError({ reason: result.kind });
      return result.collaborator;
    },
  );

  const inFlightRevocations = new Map<
    CollaboratorId,
    { count: number; readonly idle: Deferred.Deferred<void> }
  >();

  const acquireCollabRevocationGate = (collaboratorId: CollaboratorId): (() => void) => {
    let entry = inFlightRevocations.get(collaboratorId);
    if (entry !== undefined) {
      entry.count += 1;
    } else {
      entry = { count: 1, idle: Deferred.makeUnsafe<void>() };
      inFlightRevocations.set(collaboratorId, entry);
    }
    let released = false;
    return () => {
      if (released) return;
      released = true;
      entry.count -= 1;
      if (entry.count === 0) {
        if (inFlightRevocations.get(collaboratorId) === entry) {
          inFlightRevocations.delete(collaboratorId);
        }
        Deferred.doneUnsafe(entry.idle, Effect.void);
      }
    };
  };

  const revoke: CollaboratorService["Service"]["revoke"] = Effect.fn("CollaboratorService.revoke")(
    function* (input) {
      const revokedAt = DateTime.formatIso(yield* DateTime.now);
      const forget = (result: { collaborator: Collaborator; directoryVersion: number }) =>
        remember(result.collaborator, result.directoryVersion).pipe(
          Effect.andThen(
            Ref.update(directory, (current) => {
              const sharesByCollaborator = new Map(current.sharesByCollaborator);
              sharesByCollaborator.delete(input.collaboratorId);
              return { ...current, sharesByCollaborator };
            }),
          ),
          Effect.andThen(
            PubSub.publishAll(changesPubSub, [
              {
                type: "collaborator.revoked",
                collaboratorId: input.collaboratorId,
                directoryVersion: result.directoryVersion,
              },
              { type: "directory.updated", directoryVersion: result.directoryVersion },
            ]),
          ),
        );
      // Acquire the SQLite writer BEFORE registering collaborator/session revocation gates so a
      // transaction holding the writer (e.g. EventSink.commitCommand calling collaborators.get)
      // can never deadlock against a revoke waiting for the writer.
      const activeSessionStore =
        layerSessionStore ??
        Option.getOrUndefined(yield* Effect.serviceOption(SessionStore.SessionStore));
      let releaseCollabGate: (() => void) | undefined;
      let releaseSessionGate: (() => void) | undefined;
      const result = yield* sql
        .withTransaction(
          Effect.uninterruptible(
            Effect.gen(function* () {
              releaseCollabGate = acquireCollabRevocationGate(input.collaboratorId);
              releaseSessionGate = activeSessionStore?.enterRevocationGate?.();
              const revoked = yield* repository.revoke({
                id: input.collaboratorId,
                revokedAt,
              });
              if (revoked.kind === "ok") {
                yield* environmentAuth.revokeByCollaboratorId(input.collaboratorId);
                yield* sql.afterCommit(forget(revoked));
              }
              return revoked;
            }),
          ),
        )
        .pipe(
          Effect.catch(persistenceFailed),
          Effect.ensuring(
            Effect.sync(() => {
              releaseCollabGate?.();
              releaseSessionGate?.();
            }),
          ),
        );
      if (result.kind === "not_found") return yield* new CollaboratorError({ reason: "not_found" });
      return result.collaborator;
    },
  );

  const applyThreadCollaboration: CollaboratorService["Service"]["applyThreadCollaboration"] = (
    threadId,
    collaboration,
  ) =>
    Ref.modify(directory, (current) => {
      const before = [...current.sharesByCollaborator]
        .filter(([, shares]) => shares.has(threadId))
        .map(([collaboratorId]) => collaboratorId);
      const active =
        collaboration === null
          ? null
          : {
              ...collaboration,
              shares: collaboration.shares.filter(
                (share) => current.collaborators.get(share.collaboratorId)?.revokedAt === undefined,
              ),
            };
      const fences = new Map(current.fences);
      if (collaboration?.mcpFence === undefined) fences.delete(threadId);
      else fences.set(threadId, collaboration.mcpFence);
      const next = {
        ...current,
        sharesByCollaborator: withShares(current, threadId, active),
        fences,
      };
      const after = (active?.shares ?? []).map((share) => share.collaboratorId);
      return [[...new Set([...before, ...after])], next] as const;
    }).pipe(
      Effect.flatMap((collaboratorIds) =>
        collaboratorIds.length === 0
          ? Effect.void
          : PubSub.publish(changesPubSub, { type: "shares.updated", threadId, collaboratorIds }),
      ),
      Effect.asVoid,
    );

  const announceThreadMoved: CollaboratorService["Service"]["announceThreadMoved"] = (
    threadId,
    inheritedBy = [],
  ) =>
    Ref.get(directory).pipe(
      Effect.map((current) => [
        ...new Set([
          ...[...current.sharesByCollaborator]
            .filter(([, shares]) => shares.has(threadId))
            .map(([collaboratorId]) => collaboratorId),
          ...inheritedBy,
        ]),
      ]),
      Effect.flatMap((collaboratorIds) =>
        collaboratorIds.length === 0
          ? Effect.void
          : PubSub.publish(changesPubSub, { type: "shares.updated", threadId, collaboratorIds }),
      ),
      Effect.asVoid,
    );

  const bumpDirectoryVersion: CollaboratorService["Service"]["bumpDirectoryVersion"] =
    repository.bumpDirectoryVersion.pipe(
      Effect.catch(persistenceFailed),
      Effect.tap((version) =>
        Ref.update(directory, (current) => ({
          ...current,
          version: Math.max(current.version, version),
        })).pipe(
          Effect.andThen(
            PubSub.publish(changesPubSub, { type: "directory.updated", directoryVersion: version }),
          ),
        ),
      ),
      Effect.withSpan("CollaboratorService.bumpDirectoryVersion"),
    );

  yield* settingsChanges.pipe(Stream.runForEach(watchSettings), Effect.forkScoped);

  return CollaboratorService.of({
    list,
    create,
    update,
    revoke,
    get: Effect.fnUntraced(function* (collaboratorId: CollaboratorId) {
      while (true) {
        const pending = inFlightRevocations.get(collaboratorId);
        if (pending === undefined) break;
        yield* Deferred.await(pending.idle);
      }
      return Option.fromNullishOr((yield* Ref.get(directory)).collaborators.get(collaboratorId));
    }),
    directoryVersion: Ref.get(directory).pipe(Effect.map((current) => current.version)),
    admitsCollaborators: environmentAuth.collaboratorsAdmitted,
    setSharingEnabled,
    turnOnSharing,
    createTurningSharingOn,
    visibilityWatermark: Effect.fn("CollaboratorService.visibilityWatermark")(
      (collaboratorId: CollaboratorId) =>
        repository.visibilityWatermark(collaboratorId).pipe(Effect.catch(persistenceFailed)),
    ),
    directShares: Effect.fnUntraced(function* (collaboratorId: CollaboratorId) {
      return (
        (yield* Ref.get(directory)).sharesByCollaborator.get(collaboratorId) ??
        new Map<ThreadId, CollaboratorAccessLevel>()
      );
    }),
    mcpFence: Effect.fnUntraced(function* (threadId: ThreadId) {
      return Option.fromNullishOr((yield* Ref.get(directory)).fences.get(threadId));
    }),
    sharedThreadIds: Ref.get(directory).pipe(
      Effect.map((current) => sharedThreadIdsOf(current.sharesByCollaborator)),
    ),
    applyThreadCollaboration,
    announceThreadMoved,
    bumpDirectoryVersion,
    get changes() {
      return Stream.fromPubSub(changesPubSub);
    },
    subscribeChanges: PubSub.subscribe(changesPubSub).pipe(Effect.map(Stream.fromSubscription)),
  });
});

export const layer = Layer.effect(CollaboratorService, make);
