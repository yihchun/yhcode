import * as FileSystem from "effect/FileSystem";
import {
  ChatAttachmentId,
  getProviderAttachmentLimitError,
  type ChatAttachment,
} from "@t3tools/contracts/chatAttachment";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { isSvgAttachment } from "@t3tools/shared/image";

import { attachmentStoragePaths, extractedTextPath } from "../attachmentPaths.ts";
import {
  parseThreadSegmentFromAttachmentId,
  PENDING_ATTACHMENT_THREAD_SEGMENT,
  planAttachmentClaim,
  resolveAttachmentPath,
} from "../attachmentStore.ts";
import * as ServerConfig from "../config.ts";
import * as DocumentText from "../provider/DocumentText.ts";
import * as Context from "effect/Context";
import * as Option from "effect/Option";
import type { CollaboratorId } from "@t3tools/contracts/collaborator";
import type { ProjectId } from "@t3tools/contracts/baseSchemas";
import { CommandAccessActor } from "../collaboration/CommandAccessActor.ts";
import { AttachmentUploadRepository } from "../persistence/AttachmentUploads.ts";

export class AttachmentClaimError extends Schema.TaggedError<AttachmentClaimError>()(
  "AttachmentClaimError",
  {
    message: Schema.String,
    cause: Schema.optional(Schema.Defect()),
  },
) {}

export const validateAttachmentLimits = Effect.fn("AttachmentClaims.validateAttachmentLimits")(
  function* (attachments: ReadonlyArray<ChatAttachment>) {
    const error = getProviderAttachmentLimitError(attachments);
    if (error) return yield* new AttachmentClaimError({ message: error });
  },
);

export interface ClaimedAttachments {
  readonly attachments: ReadonlyArray<ChatAttachment>;
  readonly claimedPaths: ReadonlyArray<string>;
  /** The ids this call claimed: copies of the sender's own uploads and their own inline images. */
  readonly claimedIds: ReadonlyArray<string>;
}

/**
 * The attachment ids this command's own claims made. No thread shows them yet, so a collaborator's
 * access check takes them from here; intake binds it around the dispatch that carries them.
 */
export const ClaimedAttachmentIds = Context.Reference<ReadonlySet<string>>(
  "t3/orchestration-v2/ClaimedAttachmentIds",
  { defaultValue: () => new Set<string>() },
);

export const withClaimedIds =
  (claimedIds: Iterable<string>) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>): Effect.Effect<A, E, R> =>
    Effect.provideService(effect, ClaimedAttachmentIds, new Set(claimedIds));

export function attachmentIsPendingUpload(attachment: ChatAttachment): boolean {
  return parseThreadSegmentFromAttachmentId(attachment.id) === PENDING_ATTACHMENT_THREAD_SEGMENT;
}

/** Remove partial claims only before dispatch, or after proving they were not accepted. */
export const releaseClaimedAttachments = Effect.fn("AttachmentClaims.releaseClaimedAttachments")(
  function* (claimedPaths: ReadonlyArray<string>) {
    if (claimedPaths.length === 0) return;
    const fileSystem = yield* FileSystem.FileSystem;
    yield* Effect.forEach(
      claimedPaths.flatMap(attachmentStoragePaths),
      (path) => fileSystem.remove(path, { force: true }).pipe(Effect.ignore),
      {
        concurrency: 1,
        discard: true,
      },
    ).pipe(Effect.uninterruptible);
  },
);

/**
 * A collaborator sends only uploads they made for this thread, or for a new thread's draft in its
 * project. The owner and the server skip this, and with it every query.
 */
const requireOwnedUploads = Effect.fn("AttachmentClaims.requireOwnedUploads")(function* (
  collaboratorId: CollaboratorId,
  input: {
    readonly threadId: string;
    readonly projectId?: ProjectId | undefined;
    readonly attachments: ReadonlyArray<ChatAttachment>;
  },
) {
  const uploads = yield* Effect.serviceOption(AttachmentUploadRepository);
  for (const attachment of input.attachments) {
    if (!attachmentIsPendingUpload(attachment)) continue;
    const upload = Option.isNone(uploads)
      ? Option.none()
      : yield* uploads.value.get(attachment.id).pipe(Effect.orElseSucceed(() => Option.none()));
    const owned =
      Option.isSome(upload) &&
      upload.value.ownerCollaboratorId === collaboratorId &&
      (upload.value.targetThreadId === input.threadId ||
        (upload.value.targetThreadId === null &&
          input.projectId !== undefined &&
          upload.value.targetProjectId === input.projectId));
    if (!owned) {
      return yield* new AttachmentClaimError({
        message: `Attachment '${attachment.name}' cannot be sent: it was not uploaded for this thread.`,
      });
    }
  }
});

/**
 * A collaborator's inline images, already written for this thread by `assets.persistChatAttachments`
 * and recorded as theirs. No thread shows them until this command lands.
 */
const ownedPersistedIds = Effect.fn("AttachmentClaims.ownedPersistedIds")(function* (
  collaboratorId: CollaboratorId,
  input: { readonly threadId: string; readonly attachments: ReadonlyArray<ChatAttachment> },
) {
  const uploads = yield* Effect.serviceOption(AttachmentUploadRepository);
  if (Option.isNone(uploads)) return [];
  const owned: string[] = [];
  for (const attachment of input.attachments) {
    if (attachmentIsPendingUpload(attachment)) continue;
    const record = yield* uploads.value
      .get(attachment.id)
      .pipe(Effect.orElseSucceed(() => Option.none()));
    if (
      Option.isSome(record) &&
      record.value.ownerCollaboratorId === collaboratorId &&
      record.value.targetThreadId === input.threadId
    ) {
      owned.push(attachment.id);
    }
  }
  return owned;
});

/** An accepted upload is the message's now, so its upload record ends. */
export const forgetAcceptedUploads = Effect.fn("AttachmentClaims.forgetAcceptedUploads")(function* (
  sent: ReadonlyArray<ChatAttachment>,
) {
  const actor = yield* CommandAccessActor;
  // A collaborator's inline images are recorded too; the owner's never are.
  const pending = (
    actor.kind === "collaborator" ? sent : sent.filter(attachmentIsPendingUpload)
  ).map((attachment) => attachment.id);
  if (pending.length === 0) return;
  const uploads = yield* Effect.serviceOption(AttachmentUploadRepository);
  if (Option.isSome(uploads)) yield* uploads.value.removeMany(pending).pipe(Effect.ignore);
});

/** Copies preserve the pending retry source after failed bootstrap; the pending sweep reclaims it. */
export const claimPendingAttachments = Effect.fn("AttachmentClaims.claimPendingAttachments")(
  function* (input: {
    readonly threadId: string;
    /** For a launch, whose uploads were made for a draft in this project. */
    readonly projectId?: ProjectId | undefined;
    readonly attachments: ReadonlyArray<ChatAttachment>;
  }) {
    yield* validateAttachmentLimits(input.attachments);
    const actor = yield* CommandAccessActor;
    const persistedIds =
      actor.kind === "collaborator" ? yield* ownedPersistedIds(actor.collaboratorId, input) : [];
    if (actor.kind === "collaborator") yield* requireOwnedUploads(actor.collaboratorId, input);
    if (
      new Set(input.attachments.map((attachment) => attachment.id)).size !==
      input.attachments.length
    ) {
      return yield* new AttachmentClaimError({
        message: "Duplicate attachment ids are not allowed.",
      });
    }
    if (!input.attachments.some(attachmentIsPendingUpload)) {
      return {
        attachments: input.attachments,
        claimedPaths: [],
        claimedIds: persistedIds,
      } satisfies ClaimedAttachments;
    }
    const serverConfig = yield* ServerConfig.ServerConfig;
    const fileSystem = yield* FileSystem.FileSystem;
    const claimedPaths: string[] = [];
    const claimedIds: string[] = [...persistedIds];
    const documents = yield* DocumentText.DocumentText;
    const attachments = yield* Effect.forEach(
      input.attachments,
      (attachment) =>
        Effect.gen(function* () {
          if (!attachmentIsPendingUpload(attachment)) {
            return attachment;
          }
          const claim = planAttachmentClaim({
            attachmentsDir: serverConfig.attachmentsDir,
            threadId: input.threadId,
            attachmentId: attachment.id,
          });
          if (!claim.ok) {
            return yield* new AttachmentClaimError({
              message: `Attachment '${attachment.name}' cannot be sent: ${claim.reason}.`,
            });
          }
          const info = yield* fileSystem.stat(claim.currentPath).pipe(
            Effect.mapError(
              (cause) =>
                new AttachmentClaimError({
                  message: `Attachment '${attachment.name}' cannot be sent: attachment not found.`,
                  cause,
                }),
            ),
          );
          if (Number(info.size) !== attachment.sizeBytes) {
            return yield* new AttachmentClaimError({
              message: `Attachment '${attachment.name}' cannot be sent: stored size does not match.`,
            });
          }
          const normalized: ChatAttachment = {
            ...attachment,
            id: ChatAttachmentId.make(claim.finalId),
            name:
              attachment.type === "file" &&
              isSvgAttachment(attachment) &&
              !/\.svg$/i.test(attachment.name)
                ? `${attachment.name}.svg`
                : attachment.name,
            mimeType: attachment.mimeType.toLowerCase(),
          };
          const expectedPath = resolveAttachmentPath({
            attachmentsDir: serverConfig.attachmentsDir,
            attachment: normalized,
          });
          if (expectedPath !== claim.finalPath) {
            return yield* new AttachmentClaimError({
              message: `Attachment '${attachment.name}' cannot be sent: attachment type does not match the upload.`,
            });
          }
          // Copies isolate edits from the retry source. Keep the uncancellable copy and rollback registration
          // uninterruptible so cleanup always sees completed writes.
          yield* fileSystem.copyFile(claim.currentPath, claim.finalPath).pipe(
            Effect.mapError(
              (cause) =>
                new AttachmentClaimError({
                  message: `Failed to claim attachment '${attachment.name}' for this thread.`,
                  cause,
                }),
            ),
            Effect.andThen(Effect.sync(() => claimedPaths.push(claim.finalPath))),
            Effect.uninterruptible,
          );
          const sidecar = extractedTextPath(claim.currentPath);
          if (yield* fileSystem.exists(sidecar).pipe(Effect.orElseSucceed(() => false))) {
            const finalSidecar = extractedTextPath(claim.finalPath);
            yield* fileSystem.copyFile(sidecar, finalSidecar).pipe(
              Effect.andThen(Effect.sync(() => claimedPaths.push(finalSidecar))),
              Effect.onError(() =>
                fileSystem.remove(finalSidecar, { force: true }).pipe(Effect.ignore),
              ),
              Effect.uninterruptible,
              Effect.ignore,
            );
          } else {
            const extracted = yield* documents.ensure(claim.finalPath);
            if (extracted) claimedPaths.push(extracted);
          }
          claimedIds.push(normalized.id);
          return normalized;
        }),
      { concurrency: 1 },
    ).pipe(Effect.onError(() => releaseClaimedAttachments(claimedPaths)));
    return { attachments, claimedPaths, claimedIds } satisfies ClaimedAttachments;
  },
);
