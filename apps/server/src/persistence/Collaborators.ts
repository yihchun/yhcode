import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as SqlClient from "effect/sql/SqlClient";
import * as SqlSchema from "effect/sql/SqlSchema";
import {
  Collaborator,
  CollaboratorAccessLevel,
  CollaboratorId,
  ThreadCollaborationShare,
  ThreadMcpFence,
} from "@t3tools/contracts/collaborator";
import { IsoDateTime, NonNegativeInt, ThreadId } from "@t3tools/contracts/baseSchemas";
import { RuntimeMode } from "@t3tools/contracts/providerPolicy";

import {
  type CollaboratorRepositoryError,
  PersistenceDecodeError,
  PersistenceSqlError,
} from "./Errors.ts";

const CollaboratorRow = Schema.Struct({
  id: CollaboratorId,
  name: Collaborator.fields.name,
  initials: Collaborator.fields.initials,
  defaultAccess: CollaboratorAccessLevel,
  runtimeModeCeiling: Schema.NullOr(RuntimeMode),
  createdAt: IsoDateTime,
  updatedAt: IsoDateTime,
  revokedAt: Schema.NullOr(IsoDateTime),
});
type CollaboratorRow = typeof CollaboratorRow.Type;

const ThreadShareRow = Schema.Struct({
  threadId: ThreadId,
  collaboratorId: CollaboratorId,
  access: CollaboratorAccessLevel,
  grantedAt: IsoDateTime,
  updatedAt: IsoDateTime,
});
export type CollaboratorThreadShareRow = typeof ThreadShareRow.Type;

const VersionRow = Schema.Struct({ version: NonNegativeInt });
const WatermarkRow = Schema.Struct({ sequence: NonNegativeInt });
const decodeCollaboratorRow = Schema.decodeUnknownOption(CollaboratorRow);
const decodeThreadShareRow = Schema.decodeUnknownOption(ThreadShareRow);
const decodeThreadId = Schema.decodeUnknownOption(ThreadId);
const decodeFence = Schema.decodeUnknownOption(Schema.fromJsonString(ThreadMcpFence));

/**
 * The directory loads at startup, so one row this build cannot read is logged and left out rather
 * than stopping the server. Leaving a collaborator or share out only takes access away.
 */
const keepReadable =
  <A>(label: string, decode: (row: Record<string, unknown>) => Option.Option<A>) =>
  (rows: ReadonlyArray<Record<string, unknown>>) =>
    Effect.forEach(rows, (row) =>
      Option.match(decode(row), {
        onSome: (value) => Effect.succeed([value]),
        onNone: () =>
          Effect.logWarning(`Skipped an unreadable ${label} row.`, {
            id: row.id ?? row.threadId,
          }).pipe(Effect.as([])),
      }),
    ).pipe(Effect.map((kept) => kept.flat()));

export type CollaboratorWriteResult =
  | {
      readonly kind: "ok";
      readonly collaborator: Collaborator;
      /** The directory revision after this write. */
      readonly directoryVersion: number;
    }
  | { readonly kind: "not_found" }
  | { readonly kind: "revoked" }
  | { readonly kind: "duplicate_name" };

type Result<Kind extends CollaboratorWriteResult["kind"]> = Extract<
  CollaboratorWriteResult,
  { readonly kind: Kind }
>;

/**
 * Collaborators, the directory revision their names and initials are read at, and the
 * projector-maintained index of which threads are shared with whom.
 */
export class CollaboratorRepository extends Context.Service<
  CollaboratorRepository,
  {
    readonly list: (input: {
      readonly includeRevoked: boolean;
    }) => Effect.Effect<ReadonlyArray<Collaborator>, CollaboratorRepositoryError>;
    readonly getById: (
      id: CollaboratorId,
    ) => Effect.Effect<Option.Option<Collaborator>, CollaboratorRepositoryError>;
    /**
     * Every collaborator not revoked, including rows `list` leaves out as unreadable, so a
     * sign-out skips no one. An id this build cannot read fails it rather than skipping it.
     */
    readonly activeIds: Effect.Effect<ReadonlyArray<CollaboratorId>, CollaboratorRepositoryError>;
    readonly create: (input: {
      readonly id: CollaboratorId;
      readonly name: string;
      readonly initials: string;
      readonly defaultAccess: CollaboratorAccessLevel;
      readonly runtimeModeCeiling?: RuntimeMode | undefined;
      readonly createdAt: string;
    }) => Effect.Effect<Result<"ok" | "duplicate_name">, CollaboratorRepositoryError>;
    readonly update: (input: {
      readonly id: CollaboratorId;
      readonly name?: string | undefined;
      readonly initials?: string | undefined;
      readonly defaultAccess?: CollaboratorAccessLevel | undefined;
      /** Null removes the ceiling. */
      readonly runtimeModeCeiling?: RuntimeMode | null | undefined;
      readonly updatedAt: string;
    }) => Effect.Effect<
      Result<"ok" | "not_found" | "revoked" | "duplicate_name">,
      CollaboratorRepositoryError
    >;
    /** Keeps the row, name and initials for the audit trail. Revoking twice changes nothing. */
    readonly revoke: (input: {
      readonly id: CollaboratorId;
      readonly revokedAt: string;
    }) => Effect.Effect<Result<"ok" | "not_found">, CollaboratorRepositoryError>;
    /** Advanced by every sign-out; credentials minted at an earlier one are refused. */
    readonly signOutGeneration: (
      id: CollaboratorId,
    ) => Effect.Effect<Option.Option<number>, CollaboratorRepositoryError>;
    readonly advanceSignOutGeneration: (
      id: CollaboratorId,
    ) => Effect.Effect<void, CollaboratorRepositoryError>;
    /** Whether a sign-out of every collaborator was started and has not yet succeeded. */
    readonly signOutPending: Effect.Effect<boolean, CollaboratorRepositoryError>;
    /** Cleared in the transaction of the sign-out that succeeds. */
    readonly setSignOutPending: (
      pending: boolean,
    ) => Effect.Effect<void, CollaboratorRepositoryError>;
    readonly directoryVersion: Effect.Effect<number, CollaboratorRepositoryError>;
    /** For directory changes outside this table, such as the owner's display name. */
    readonly bumpDirectoryVersion: Effect.Effect<number, CollaboratorRepositoryError>;
    readonly listThreadShares: (
      collaboratorId: CollaboratorId,
    ) => Effect.Effect<ReadonlyArray<CollaboratorThreadShareRow>, CollaboratorRepositoryError>;
    /**
     * Makes a thread's index rows match its shares (none on delete) and moves each affected
     * collaborator's watermark to `sequence`, the committed event's. Returns those collaborators.
     */
    readonly replaceThreadShares: (input: {
      readonly threadId: ThreadId;
      readonly shares: ReadonlyArray<ThreadCollaborationShare>;
      readonly sequence: number;
    }) => Effect.Effect<ReadonlyArray<CollaboratorId>, CollaboratorRepositoryError>;
    /** For events that change what shared rows show without changing the shares, like a move. */
    readonly advanceVisibilityWatermarks: (input: {
      readonly collaboratorIds: ReadonlyArray<CollaboratorId>;
      readonly sequence: number;
    }) => Effect.Effect<void, CollaboratorRepositoryError>;
    /** The last committed sequence that changed this collaborator's visible set; 0 if none did. */
    readonly visibilityWatermark: (
      collaboratorId: CollaboratorId,
    ) => Effect.Effect<number, CollaboratorRepositoryError>;
    /** Live threads whose agents are fenced, with the fence each holds. */
    readonly listMcpFences: Effect.Effect<
      ReadonlyArray<{ readonly threadId: ThreadId; readonly fence: ThreadMcpFence }>,
      CollaboratorRepositoryError
    >;
  }
>()("t3/persistence/Collaborators/CollaboratorRepository") {}

function toCollaborator(row: CollaboratorRow): Collaborator {
  const { runtimeModeCeiling, revokedAt, ...rest } = row;
  return {
    ...rest,
    ...(runtimeModeCeiling === null ? {} : { runtimeModeCeiling }),
    ...(revokedAt === null ? {} : { revokedAt }),
  };
}

function toRepositoryError(operation: string) {
  return (cause: unknown): CollaboratorRepositoryError =>
    Schema.isSchemaError(cause)
      ? PersistenceDecodeError.fromSchemaError(operation, cause)
      : new PersistenceSqlError({ operation, cause });
}

const sameShare = (a: CollaboratorThreadShareRow, b: ThreadCollaborationShare) =>
  a.access === b.access && a.grantedAt === b.grantedAt && a.updatedAt === b.updatedAt;

export const make = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;

  const selectCollaborators = sql`
    SELECT id AS "id", name AS "name", initials AS "initials",
      default_access AS "defaultAccess", runtime_mode_ceiling AS "runtimeModeCeiling",
      created_at AS "createdAt", updated_at AS "updatedAt", revoked_at AS "revokedAt"
    FROM collaborators
  `;
  const listRows = (includeRevoked: boolean) =>
    (includeRevoked
      ? sql<Record<string, unknown>>`${selectCollaborators} ORDER BY created_at, id`
      : sql<Record<string, unknown>>`
          ${selectCollaborators} WHERE revoked_at IS NULL ORDER BY created_at, id
        `
    ).pipe(Effect.flatMap(keepReadable("collaborator", decodeCollaboratorRow)));
  const findActiveIds = SqlSchema.findAll({
    Request: Schema.Void,
    // Not trimmed: a padded stored id must fail the sign-out, not revoke the trimmed key.
    Result: Schema.Struct({ id: Schema.toType(CollaboratorId) }),
    execute: () => sql`SELECT id AS "id" FROM collaborators WHERE revoked_at IS NULL`,
  });
  const findRow = SqlSchema.findOneOption({
    Request: CollaboratorId,
    Result: CollaboratorRow,
    execute: (id) => sql`${selectCollaborators} WHERE id = ${id}`,
  });
  const readVersion = SqlSchema.findOne({
    Request: Schema.Void,
    Result: VersionRow,
    execute: () =>
      sql`SELECT version AS "version" FROM collaborator_directory_state WHERE singleton = 1`,
  });
  const incrementVersion = SqlSchema.findOne({
    Request: Schema.Void,
    Result: VersionRow,
    execute: () => sql`
      UPDATE collaborator_directory_state SET version = version + 1 WHERE singleton = 1
      RETURNING version AS "version"
    `,
  });
  const findThreadShares = SqlSchema.findAll({
    Request: ThreadId,
    Result: ThreadShareRow,
    execute: (threadId) => sql`
      SELECT thread_id AS "threadId", collaborator_id AS "collaboratorId", access AS "access",
        granted_at AS "grantedAt", updated_at AS "updatedAt"
      FROM projection_thread_shares
      WHERE thread_id = ${threadId}
    `,
  });
  const findCollaboratorShares = (collaboratorId: CollaboratorId) =>
    sql<Record<string, unknown>>`
      SELECT thread_id AS "threadId", collaborator_id AS "collaboratorId", access AS "access",
        granted_at AS "grantedAt", updated_at AS "updatedAt"
      FROM projection_thread_shares
      WHERE collaborator_id = ${collaboratorId}
      ORDER BY thread_id
    `.pipe(Effect.flatMap(keepReadable("thread share", decodeThreadShareRow)));
  const findWatermark = SqlSchema.findOneOption({
    Request: CollaboratorId,
    Result: WatermarkRow,
    execute: (collaboratorId) => sql`
      SELECT sequence AS "sequence" FROM collaborator_visibility_watermarks
      WHERE actor_key = ${collaboratorId}
    `,
  });

  const bumpVersion = incrementVersion(undefined).pipe(Effect.map((row) => row.version));

  const nameTaken = (name: string, exceptId: CollaboratorId | null) =>
    sql<{ readonly taken: number }>`
      SELECT 1 AS "taken" FROM collaborators
      WHERE LOWER(TRIM(name)) = LOWER(TRIM(${name})) AND revoked_at IS NULL
        AND (${exceptId} IS NULL OR id != ${exceptId})
      LIMIT 1
    `.pipe(Effect.map((rows) => rows.length > 0));

  const advance = (collaboratorIds: ReadonlyArray<CollaboratorId>, sequence: number) =>
    Effect.forEach(
      collaboratorIds,
      (collaboratorId) => sql`
        INSERT INTO collaborator_visibility_watermarks (actor_key, sequence)
        VALUES (${collaboratorId}, ${sequence})
        ON CONFLICT (actor_key) DO UPDATE SET sequence = MAX(sequence, excluded.sequence)
      `,
      { discard: true },
    );

  /** The written row, read back after the write in the same transaction. */
  const okResult = (id: CollaboratorId, directoryVersion: number) =>
    findRow(id).pipe(
      Effect.flatMap(Effect.fromOption),
      Effect.map((row): Result<"ok"> => ({
        kind: "ok",
        collaborator: toCollaborator(row),
        directoryVersion,
      })),
    );

  return CollaboratorRepository.of({
    list: Effect.fn("CollaboratorRepository.list")(
      function* ({ includeRevoked }) {
        return (yield* listRows(includeRevoked)).map(toCollaborator);
      },
      Effect.mapError(toRepositoryError("listCollaborators")),
    ),
    activeIds: findActiveIds(undefined).pipe(
      Effect.map((rows) => rows.map((row) => row.id)),
      Effect.mapError(toRepositoryError("listActiveCollaboratorIds")),
      Effect.withSpan("CollaboratorRepository.activeIds"),
    ),
    getById: Effect.fn("CollaboratorRepository.getById")(
      function* (id) {
        return Option.map(yield* findRow(id), toCollaborator);
      },
      Effect.mapError(toRepositoryError("getCollaborator")),
    ),
    signOutGeneration: Effect.fn("CollaboratorRepository.signOutGeneration")(
      function* (id) {
        const rows = yield* sql<{ readonly generation: number }>`
          SELECT sign_out_generation AS "generation" FROM collaborators WHERE id = ${id}
        `;
        return Option.map(Option.fromNullishOr(rows[0]), (row) => row.generation);
      },
      Effect.mapError(toRepositoryError("readCollaboratorSignOutGeneration")),
    ),
    advanceSignOutGeneration: Effect.fn("CollaboratorRepository.advanceSignOutGeneration")(
      function* (id) {
        yield* sql`
          UPDATE collaborators SET sign_out_generation = sign_out_generation + 1 WHERE id = ${id}
        `;
      },
      Effect.mapError(toRepositoryError("advanceCollaboratorSignOutGeneration")),
    ),
    create: Effect.fn("CollaboratorRepository.create")(
      function* (input) {
        return yield* sql.withTransaction(
          Effect.gen(function* () {
            if (yield* nameTaken(input.name, null)) {
              return { kind: "duplicate_name" } as const;
            }
            yield* sql`
              INSERT INTO collaborators (
                id, name, initials, default_access, runtime_mode_ceiling, created_at, updated_at
              ) VALUES (
                ${input.id}, ${input.name}, ${input.initials}, ${input.defaultAccess},
                ${input.runtimeModeCeiling ?? null}, ${input.createdAt}, ${input.createdAt}
              )
            `;
            return yield* okResult(input.id, yield* bumpVersion);
          }),
        );
      },
      Effect.mapError(toRepositoryError("createCollaborator")),
    ),
    update: Effect.fn("CollaboratorRepository.update")(
      function* (input) {
        return yield* sql.withTransaction(
          Effect.gen(function* () {
            const existing = yield* findRow(input.id);
            if (Option.isNone(existing)) return { kind: "not_found" } as const;
            const current = existing.value;
            if (current.revokedAt !== null) return { kind: "revoked" } as const;
            if (input.name !== undefined && (yield* nameTaken(input.name, input.id))) {
              return { kind: "duplicate_name" } as const;
            }
            const ceiling =
              input.runtimeModeCeiling === undefined
                ? current.runtimeModeCeiling
                : input.runtimeModeCeiling;
            yield* sql`
              UPDATE collaborators SET
                name = ${input.name ?? current.name},
                initials = ${input.initials ?? current.initials},
                default_access = ${input.defaultAccess ?? current.defaultAccess},
                runtime_mode_ceiling = ${ceiling},
                updated_at = ${input.updatedAt}
              WHERE id = ${input.id}
            `;
            return yield* okResult(input.id, yield* bumpVersion);
          }),
        );
      },
      Effect.mapError(toRepositoryError("updateCollaborator")),
    ),
    revoke: Effect.fn("CollaboratorRepository.revoke")(
      function* (input) {
        return yield* sql.withTransaction(
          Effect.gen(function* () {
            const existing = yield* findRow(input.id);
            if (Option.isNone(existing)) return { kind: "not_found" } as const;
            if (existing.value.revokedAt !== null) {
              return yield* okResult(input.id, (yield* readVersion(undefined)).version);
            }
            yield* sql`
              UPDATE collaborators SET revoked_at = ${input.revokedAt}, updated_at = ${input.revokedAt}
              WHERE id = ${input.id}
            `;
            return yield* okResult(input.id, yield* bumpVersion);
          }),
        );
      },
      Effect.mapError(toRepositoryError("revokeCollaborator")),
    ),
    signOutPending: sql<{ readonly pending: number }>`
      SELECT sign_out_pending AS "pending" FROM collaborator_directory_state WHERE singleton = 1
    `.pipe(
      Effect.map((rows) => (rows[0]?.pending ?? 0) !== 0),
      Effect.mapError(toRepositoryError("readCollaboratorSignOutPending")),
    ),
    setSignOutPending: Effect.fn("CollaboratorRepository.setSignOutPending")(
      function* (pending) {
        yield* sql`
          UPDATE collaborator_directory_state SET sign_out_pending = ${pending ? 1 : 0}
          WHERE singleton = 1
        `;
      },
      Effect.mapError(toRepositoryError("writeCollaboratorSignOutPending")),
    ),
    directoryVersion: readVersion(undefined).pipe(
      Effect.map((row) => row.version),
      Effect.mapError(toRepositoryError("readCollaboratorDirectoryVersion")),
    ),
    bumpDirectoryVersion: bumpVersion.pipe(
      Effect.mapError(toRepositoryError("bumpCollaboratorDirectoryVersion")),
    ),
    listThreadShares: Effect.fn("CollaboratorRepository.listThreadShares")(
      (collaboratorId) => findCollaboratorShares(collaboratorId),
      Effect.mapError(toRepositoryError("listCollaboratorThreadShares")),
    ),
    replaceThreadShares: Effect.fn("CollaboratorRepository.replaceThreadShares")(
      function* (input) {
        return yield* sql.withTransaction(
          Effect.gen(function* () {
            const before = yield* findThreadShares(input.threadId);
            const next = new Map(input.shares.map((share) => [share.collaboratorId, share]));
            const removed = before.filter((row) => !next.has(row.collaboratorId));
            const written = input.shares.filter((share) => {
              const previous = before.find((row) => row.collaboratorId === share.collaboratorId);
              return previous === undefined || !sameShare(previous, share);
            });
            for (const row of removed) {
              yield* sql`
                DELETE FROM projection_thread_shares
                WHERE thread_id = ${input.threadId} AND collaborator_id = ${row.collaboratorId}
              `;
            }
            for (const share of written) {
              yield* sql`
                INSERT INTO projection_thread_shares (
                  thread_id, collaborator_id, access, granted_at, updated_at
                ) VALUES (
                  ${input.threadId}, ${share.collaboratorId}, ${share.access},
                  ${share.grantedAt}, ${share.updatedAt}
                )
                ON CONFLICT (thread_id, collaborator_id) DO UPDATE SET
                  access = excluded.access, granted_at = excluded.granted_at,
                  updated_at = excluded.updated_at
              `;
            }
            const affected = [
              ...removed.map((row) => row.collaboratorId),
              ...written.map((share) => share.collaboratorId),
            ];
            yield* advance(affected, input.sequence);
            return affected;
          }),
        );
      },
      Effect.mapError(toRepositoryError("replaceThreadShares")),
    ),
    advanceVisibilityWatermarks: Effect.fn("CollaboratorRepository.advanceVisibilityWatermarks")(
      ({ collaboratorIds, sequence }) => advance(collaboratorIds, sequence),
      Effect.mapError(toRepositoryError("advanceCollaboratorVisibilityWatermarks")),
    ),
    // `instr` skips parsing every thread's payload; only shared ones name a fence.
    listMcpFences: sql<Record<string, unknown>>`
      SELECT thread_id AS "threadId",
        json_extract(payload_json, '$.collaboration.mcpFence') AS fence
      FROM orchestration_v2_projection_threads
      WHERE deleted_at IS NULL
        AND instr(payload_json, '"mcpFence"') > 0
        AND json_valid(payload_json)
        AND json_extract(payload_json, '$.collaboration.mcpFence') IS NOT NULL
    `.pipe(
      Effect.flatMap(
        keepReadable("MCP fence", (row) =>
          Option.map(decodeThreadId(row.threadId), (threadId) => ({
            threadId,
            // A fence this build cannot read keeps the agent to this thread and its subagents.
            fence: Option.getOrElse(decodeFence(row.fence), (): ThreadMcpFence => ({
              kind: "thread_subagents",
              rootThreadId: threadId,
            })),
          })),
        ),
      ),
      Effect.mapError(toRepositoryError("listMcpFences")),
      Effect.withSpan("CollaboratorRepository.listMcpFences"),
    ),
    visibilityWatermark: Effect.fn("CollaboratorRepository.visibilityWatermark")(
      function* (collaboratorId) {
        return Option.match(yield* findWatermark(collaboratorId), {
          onNone: () => 0,
          onSome: (row) => row.sequence,
        });
      },
      Effect.mapError(toRepositoryError("readCollaboratorVisibilityWatermark")),
    ),
  });
});

export const layer = Layer.effect(CollaboratorRepository, make);
