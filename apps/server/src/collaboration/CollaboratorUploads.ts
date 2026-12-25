import type { AttachmentCreateUploadUrlRequest } from "@t3tools/contracts/assets";
import type { AuthSessionId, ThreadId } from "@t3tools/contracts/baseSchemas";
import type { CollaboratorId } from "@t3tools/contracts/collaborator";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";

import {
  type AttachmentUploadCollaborator,
  issueAttachmentUploadUrl,
} from "../assets/AttachmentUpload.ts";
import * as SessionStore from "../auth/SessionStore.ts";
import { AttachmentUploadRepository } from "../persistence/AttachmentUploads.ts";
import { collaboratorAccessLost } from "./collaboratorHttp.ts";
import { ThreadAccessService } from "./ThreadAccessService.ts";

const targetAllowed = Effect.fn("CollaboratorUploads.targetAllowed")(function* (
  target: Pick<AttachmentUploadCollaborator, "collaboratorId" | "threadId" | "projectId">,
) {
  const access = yield* ThreadAccessService;
  if (target.threadId !== undefined) {
    return yield* access.allows(
      { kind: "collaborator", collaboratorId: target.collaboratorId, via: "client" },
      target.threadId,
      "write_content",
    );
  }
  if (target.projectId !== undefined) {
    return yield* access.canLaunchInProject(target.collaboratorId, target.projectId);
  }
  return false;
});

/**
 * Whether a collaborator may still upload for this thread, or for a draft in this project, from
 * the session that asked for the URL.
 */
export const uploadTargetAllowed = Effect.fn("CollaboratorUploads.uploadTargetAllowed")(function* (
  target: AttachmentUploadCollaborator,
) {
  const sessions = yield* SessionStore.SessionStore;
  return (yield* sessions.isActive(target.sessionId)) && (yield* targetAllowed(target));
});

/** Completes once the upload's target is no longer allowed or its session ends. */
export const uploadTargetLost = (target: AttachmentUploadCollaborator) =>
  SessionStore.SessionStore.pipe(
    Effect.flatMap((sessions) =>
      Effect.raceFirst(
        collaboratorAccessLost(target.collaboratorId, targetAllowed(target)),
        sessions.awaitInvalidation(target.sessionId).pipe(Effect.ignore),
      ),
    ),
  );

/**
 * A collaborator's upload URL names the thread or project it is for, and the server records who
 * made it, so only they can send or delete it there. None when that target is not theirs.
 */
export const issueCollaboratorUploadUrl = Effect.fn("CollaboratorUploads.issueUploadUrl")(
  function* (
    collaboratorId: CollaboratorId,
    sessionId: AuthSessionId,
    input: AttachmentCreateUploadUrlRequest,
  ) {
    const target: AttachmentUploadCollaborator =
      input.threadId !== undefined
        ? { collaboratorId, sessionId, threadId: input.threadId }
        : input.projectId !== undefined
          ? { collaboratorId, sessionId, projectId: input.projectId }
          : { collaboratorId, sessionId };
    if (!(yield* uploadTargetAllowed(target))) return Option.none();
    const issued = yield* issueAttachmentUploadUrl(input, target);
    const uploads = yield* AttachmentUploadRepository;
    yield* uploads.record({
      attachmentId: issued.attachmentId,
      ownerCollaboratorId: collaboratorId,
      targetThreadId: target.threadId ?? null,
      targetProjectId: target.projectId ?? null,
      createdAt: DateTime.formatIso(yield* DateTime.now),
    });
    return Option.some(issued);
  },
);

/** A collaborator deletes only their own pending uploads. */
export const ownsPendingUpload = Effect.fn("CollaboratorUploads.ownsPendingUpload")(function* (
  collaboratorId: CollaboratorId,
  attachmentId: string,
) {
  const uploads = yield* AttachmentUploadRepository;
  const upload = yield* uploads.get(attachmentId);
  return Option.isSome(upload) && upload.value.ownerCollaboratorId === collaboratorId;
});

/**
 * A collaborator's inline images are written before the message that sends them, so no thread
 * shows them yet. Record them as theirs for this thread, which that message then claims. False when
 * one is already recorded for someone or somewhere else.
 */
export const recordPersistedAttachments = Effect.fn("CollaboratorUploads.recordPersisted")(
  function* (
    collaboratorId: CollaboratorId,
    threadId: ThreadId,
    attachmentIds: ReadonlyArray<string>,
  ) {
    const uploads = yield* AttachmentUploadRepository;
    const createdAt = DateTime.formatIso(yield* DateTime.now);
    for (const attachmentId of attachmentIds) {
      const existing = yield* uploads.get(attachmentId);
      if (Option.isSome(existing)) {
        if (
          existing.value.ownerCollaboratorId !== collaboratorId ||
          existing.value.targetThreadId !== threadId
        ) {
          return false;
        }
        continue;
      }
      yield* uploads.record({
        attachmentId,
        ownerCollaboratorId: collaboratorId,
        targetThreadId: threadId,
        targetProjectId: null,
        createdAt,
      });
    }
    return true;
  },
);

/**
 * Whether a collaborator may open this pending upload: theirs, and still for a thread they can
 * write in or a project they can start threads in. No message holds it yet, so no thread shows it.
 */
export const ownedPendingUploadAllowed = Effect.fn("CollaboratorUploads.ownedPendingUploadAllowed")(
  function* (collaboratorId: CollaboratorId, attachmentId: string) {
    const uploads = yield* Effect.serviceOption(AttachmentUploadRepository);
    if (Option.isNone(uploads)) return false;
    const upload = yield* uploads.value
      .get(attachmentId)
      .pipe(Effect.orElseSucceed(() => Option.none()));
    if (Option.isNone(upload) || upload.value.ownerCollaboratorId !== collaboratorId) return false;
    return yield* targetAllowed({
      collaboratorId,
      ...(upload.value.targetThreadId === null ? {} : { threadId: upload.value.targetThreadId }),
      ...(upload.value.targetProjectId === null ? {} : { projectId: upload.value.targetProjectId }),
    });
  },
);
