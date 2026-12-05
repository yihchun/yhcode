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
  type ThreadId,
} from "@t3tools/contracts";
import * as Context from "effect/Context";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as PubSub from "effect/PubSub";
import * as Ref from "effect/Ref";
import * as Stream from "effect/Stream";
import * as SqlClient from "effect/sql/SqlClient";

import * as EnvironmentAuth from "../auth/EnvironmentAuth.ts";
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
  /** A thread's shares changed; those collaborators' visible sets may have moved. */
  | {
      readonly type: "shares.updated";
      readonly threadId: ThreadId;
      readonly collaboratorIds: ReadonlyArray<CollaboratorId>;
    };

interface Directory {
  readonly collaborators: ReadonlyMap<CollaboratorId, Collaborator>;
  readonly version: number;
  /** Direct shares only; inherited subagent access is resolved from lineage. */
  readonly sharesByCollaborator: ReadonlyMap<
    CollaboratorId,
    ReadonlyMap<ThreadId, CollaboratorAccessLevel>
  >;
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
    /** Threads shared directly with an active collaborator, with the level each grants. */
    readonly directShares: (
      collaboratorId: CollaboratorId,
    ) => Effect.Effect<ReadonlyMap<ThreadId, CollaboratorAccessLevel>>;
    /**
     * Brings the share cache in line with a committed thread's collaboration (null once it has
     * none or the thread is deleted). EventSink calls this in its publish lane before publishing.
     */
    readonly applyThreadCollaboration: (
      threadId: ThreadId,
      collaboration: ThreadCollaborationState | null,
    ) => Effect.Effect<void>;
    /** For directory changes outside the collaborators table, such as the owner's name. */
    readonly bumpDirectoryVersion: Effect.Effect<number, CollaboratorError>;
    readonly changes: Stream.Stream<CollaboratorChange>;
  }
>()("t3/collaboration/CollaboratorService") {}

const persistenceFailed = (cause: unknown) =>
  Effect.logError("Collaborator storage failed.", { cause }).pipe(
    Effect.andThen(Effect.fail(new CollaboratorError({ reason: "persistence_failed" }))),
  );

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
    return {
      collaborators: new Map(all.map((collaborator) => [collaborator.id, collaborator])),
      version: yield* repository.directoryVersion,
      sharesByCollaborator,
    } satisfies Directory;
  });
  const directory = yield* Ref.make<Directory>(yield* loadDirectory.pipe(Effect.orDie));

  const remember = (collaborator: Collaborator, version: number) =>
    Ref.update(directory, (current) => {
      const collaborators = new Map(current.collaborators);
      collaborators.set(collaborator.id, collaborator);
      return { ...current, collaborators, version: Math.max(current.version, version) };
    });

  const sharingEnabled = serverSettings.getSettings.pipe(
    Effect.map((settings) => settings.collaboratorSharingEnabled),
    Effect.orElseSucceed(() => false),
  );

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
      const result = yield* repository
        .create({
          id,
          name: input.name,
          initials,
          defaultAccess: input.defaultAccess,
          runtimeModeCeiling: input.runtimeModeCeiling,
          createdAt: DateTime.formatIso(yield* DateTime.now),
        })
        .pipe(Effect.catch(persistenceFailed));
      if (result.kind === "duplicate_name") {
        return yield* new CollaboratorError({ reason: "duplicate_name" });
      }
      yield* remember(result.collaborator, result.directoryVersion);
      yield* PubSub.publish(changesPubSub, {
        type: "directory.updated",
        directoryVersion: result.directoryVersion,
      });
      return result.collaborator;
    },
  );

  const update: CollaboratorService["Service"]["update"] = Effect.fn("CollaboratorService.update")(
    function* (input) {
      const result = yield* repository
        .update({
          id: input.collaboratorId,
          name: input.name,
          initials: input.initials,
          defaultAccess: input.defaultAccess,
          runtimeModeCeiling: input.runtimeModeCeiling,
          updatedAt: DateTime.formatIso(yield* DateTime.now),
        })
        .pipe(Effect.catch(persistenceFailed));
      if (result.kind !== "ok") return yield* new CollaboratorError({ reason: result.kind });
      yield* remember(result.collaborator, result.directoryVersion);
      yield* PubSub.publish(changesPubSub, {
        type: "directory.updated",
        directoryVersion: result.directoryVersion,
      });
      return result.collaborator;
    },
  );

  const revoke: CollaboratorService["Service"]["revoke"] = Effect.fn("CollaboratorService.revoke")(
    function* (input) {
      const revokedAt = DateTime.formatIso(yield* DateTime.now);
      const result = yield* sql
        .withTransaction(
          Effect.gen(function* () {
            const revoked = yield* repository.revoke({ id: input.collaboratorId, revokedAt });
            if (revoked.kind === "ok") {
              yield* environmentAuth.revokeByCollaboratorId(input.collaboratorId);
            }
            return revoked;
          }),
        )
        .pipe(Effect.catch(persistenceFailed));
      if (result.kind === "not_found") return yield* new CollaboratorError({ reason: "not_found" });
      yield* remember(result.collaborator, result.directoryVersion);
      yield* Ref.update(directory, (current) => {
        const sharesByCollaborator = new Map(current.sharesByCollaborator);
        sharesByCollaborator.delete(input.collaboratorId);
        return { ...current, sharesByCollaborator };
      });
      yield* PubSub.publishAll(changesPubSub, [
        {
          type: "collaborator.revoked",
          collaboratorId: input.collaboratorId,
          directoryVersion: result.directoryVersion,
        },
        { type: "directory.updated", directoryVersion: result.directoryVersion },
      ]);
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
      const next = { ...current, sharesByCollaborator: withShares(current, threadId, active) };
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

  return CollaboratorService.of({
    list,
    create,
    update,
    revoke,
    get: Effect.fnUntraced(function* (collaboratorId: CollaboratorId) {
      return Option.fromNullishOr((yield* Ref.get(directory)).collaborators.get(collaboratorId));
    }),
    directoryVersion: Ref.get(directory).pipe(Effect.map((current) => current.version)),
    directShares: Effect.fnUntraced(function* (collaboratorId: CollaboratorId) {
      return (
        (yield* Ref.get(directory)).sharesByCollaborator.get(collaboratorId) ??
        new Map<ThreadId, CollaboratorAccessLevel>()
      );
    }),
    applyThreadCollaboration,
    bumpDirectoryVersion,
    get changes() {
      return Stream.fromPubSub(changesPubSub);
    },
  });
});

export const layer = Layer.effect(CollaboratorService, make);
