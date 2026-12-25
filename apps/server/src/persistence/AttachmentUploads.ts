import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as SqlClient from "effect/sql/SqlClient";
import * as SqlSchema from "effect/sql/SqlSchema";
import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { IsoDateTime, ProjectId, ThreadId } from "@t3tools/contracts/baseSchemas";

import {
  type AttachmentUploadRepositoryError,
  PersistenceDecodeError,
  PersistenceSqlError,
} from "./Errors.ts";

export const AttachmentUploadRecord = Schema.Struct({
  attachmentId: Schema.String,
  /** Null for the host owner. */
  ownerCollaboratorId: Schema.NullOr(CollaboratorId),
  targetThreadId: Schema.NullOr(ThreadId),
  /** Set for an upload into a new thread's draft, which has no thread yet. */
  targetProjectId: Schema.NullOr(ProjectId),
  createdAt: IsoDateTime,
});
export type AttachmentUploadRecord = typeof AttachmentUploadRecord.Type;

/** A pending upload's file is swept after a day; its record goes no later. */
const ATTACHMENT_UPLOAD_RECORD_MAX_AGE_MS = 24 * 60 * 60 * 1000;

/**
 * Who uploaded each pending attachment and where it is meant to go. A record ends once its upload
 * is accepted into a message, or when a later upload finds it older than the pending file's life.
 */
export class AttachmentUploadRepository extends Context.Service<
  AttachmentUploadRepository,
  {
    readonly record: (
      upload: AttachmentUploadRecord,
    ) => Effect.Effect<void, AttachmentUploadRepositoryError>;
    readonly get: (
      attachmentId: string,
    ) => Effect.Effect<Option.Option<AttachmentUploadRecord>, AttachmentUploadRepositoryError>;
    readonly remove: (attachmentId: string) => Effect.Effect<void, AttachmentUploadRepositoryError>;
    readonly removeMany: (
      attachmentIds: ReadonlyArray<string>,
    ) => Effect.Effect<void, AttachmentUploadRepositoryError>;
  }
>()("t3/persistence/AttachmentUploads/AttachmentUploadRepository") {}

const make = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;

  const findUpload = SqlSchema.findOneOption({
    Request: Schema.String,
    Result: AttachmentUploadRecord,
    execute: (attachmentId) => sql`
      SELECT attachment_id AS "attachmentId", owner_collaborator_id AS "ownerCollaboratorId",
        target_thread_id AS "targetThreadId", target_project_id AS "targetProjectId",
        created_at AS "createdAt"
      FROM attachment_uploads
      WHERE attachment_id = ${attachmentId}
    `,
  });

  return AttachmentUploadRepository.of({
    record: Effect.fn("AttachmentUploadRepository.record")(
      function* (upload) {
        const createdAt = DateTime.make(upload.createdAt);
        if (Option.isSome(createdAt)) {
          const cutoff = DateTime.formatIso(
            DateTime.subtract(createdAt.value, {
              milliseconds: ATTACHMENT_UPLOAD_RECORD_MAX_AGE_MS,
            }),
          );
          yield* sql`DELETE FROM attachment_uploads WHERE created_at < ${cutoff}`;
        }
        // An id names one upload; a second record for it must not change its owner.
        yield* sql`
          INSERT INTO attachment_uploads (
            attachment_id, owner_collaborator_id, target_thread_id, target_project_id, created_at
          ) VALUES (
            ${upload.attachmentId}, ${upload.ownerCollaboratorId}, ${upload.targetThreadId},
            ${upload.targetProjectId}, ${upload.createdAt}
          )
        `;
      },
      Effect.mapError(
        (cause) => new PersistenceSqlError({ operation: "recordAttachmentUpload", cause }),
      ),
    ),
    get: Effect.fn("AttachmentUploadRepository.get")(
      (attachmentId) => findUpload(attachmentId),
      Effect.mapError((cause): AttachmentUploadRepositoryError =>
        Schema.isSchemaError(cause)
          ? PersistenceDecodeError.fromSchemaError("AttachmentUploadRecord", cause)
          : new PersistenceSqlError({ operation: "getAttachmentUpload", cause }),
      ),
    ),
    remove: Effect.fn("AttachmentUploadRepository.remove")(
      function* (attachmentId) {
        yield* sql`DELETE FROM attachment_uploads WHERE attachment_id = ${attachmentId}`;
      },
      Effect.mapError(
        (cause) => new PersistenceSqlError({ operation: "removeAttachmentUpload", cause }),
      ),
    ),
    removeMany: Effect.fn("AttachmentUploadRepository.removeMany")(
      function* (attachmentIds) {
        for (const attachmentId of attachmentIds) {
          yield* sql`DELETE FROM attachment_uploads WHERE attachment_id = ${attachmentId}`;
        }
      },
      Effect.mapError(
        (cause) => new PersistenceSqlError({ operation: "removeAttachmentUploads", cause }),
      ),
    ),
  });
});

export const layer = Layer.effect(AttachmentUploadRepository, make);
