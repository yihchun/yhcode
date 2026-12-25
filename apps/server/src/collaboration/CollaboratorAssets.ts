import type { AssetResource } from "@t3tools/contracts/assets";
import type { AuthSessionId, ThreadId } from "@t3tools/contracts/baseSchemas";
import type { CollaboratorId } from "@t3tools/contracts/collaborator";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";

import type { AssetCollaboratorGrant } from "../assets/AssetAccess.ts";
import {
  parseThreadSegmentFromAttachmentId,
  PENDING_ATTACHMENT_THREAD_SEGMENT,
} from "../attachmentStore.ts";
import * as SessionStore from "../auth/SessionStore.ts";
import { collaboratorAccessLost } from "./collaboratorHttp.ts";
import { ownedPendingUploadAllowed } from "./CollaboratorUploads.ts";
import {
  collaboratorFileTarget,
  type ThreadAccessError,
  ThreadAccessService,
} from "./ThreadAccessService.ts";

const collaboratorActor = (collaboratorId: CollaboratorId) =>
  ({ kind: "collaborator", collaboratorId, via: "client" }) as const;

/**
 * What a collaborator's asset URL is bound to, or none when they may not have it. `workspaceRoot`
 * is the named thread's workspace, which relative workspace and media paths resolve against.
 */
export const collaboratorAssetGrant = Effect.fn("CollaboratorAssets.grant")(function* (
  collaboratorId: CollaboratorId,
  sessionId: AuthSessionId,
  resource: AssetResource,
  workspaceRoot: string | undefined,
): Effect.fn.Return<Option.Option<AssetCollaboratorGrant>, ThreadAccessError, ThreadAccessService> {
  const access = yield* ThreadAccessService;
  const actor = collaboratorActor(collaboratorId);
  const none = Option.none<AssetCollaboratorGrant>();
  const grantFor = (target: AssetCollaboratorGrant["target"]) =>
    Option.some<AssetCollaboratorGrant>({ collaboratorId, sessionId, target });
  const forThread = (threadId: ThreadId) => grantFor({ kind: "thread", threadId });
  switch (resource._tag) {
    case "environment-theme-background":
      return grantFor({ kind: "open" });
    case "native-app-icon":
      // An app path names any file on the host; a tool's app reference names only an icon.
      return resource.app._tag === "app-path" ? none : grantFor({ kind: "open" });
    case "draft-workspace-file":
    case "github-media":
      return none;
    case "tool-output-image":
      return (yield* access.allows(actor, resource.threadId, "read"))
        ? forThread(resource.threadId)
        : none;
    case "attachment": {
      if (
        parseThreadSegmentFromAttachmentId(resource.attachmentId) ===
        PENDING_ATTACHMENT_THREAD_SEGMENT
      ) {
        return (yield* ownedPendingUploadAllowed(collaboratorId, resource.attachmentId))
          ? grantFor({ kind: "pending_upload", attachmentId: resource.attachmentId })
          : none;
      }
      if (resource.threadId === undefined) return none;
      if (!(yield* access.allows(actor, resource.threadId, "read"))) return none;
      return (yield* access.threadShowsAttachment(resource.threadId, resource.attachmentId))
        ? forThread(resource.threadId)
        : none;
    }
    case "project-favicon": {
      const root = yield* access.visibleRootFor(collaboratorId, resource.cwd);
      return Option.flatMap(root, ({ rootPath }) => grantFor({ kind: "project_root", rootPath }));
    }
    case "workspace-file":
    case "media-file": {
      if (!(yield* access.allows(actor, resource.threadId, "read"))) return none;
      if (workspaceRoot === undefined) return none;
      // A host path inside a visible root, after symlinks; the signer checks the file it serves
      // stays there. No home, network or other platforms' paths.
      const target = collaboratorFileTarget(workspaceRoot, resource.path, {
        hostAbsolute: yield* HostProcess.Platform,
      });
      if (target === undefined) return none;
      const root = yield* access.visibleRootFor(collaboratorId, target);
      return Option.flatMap(root, ({ rootPath }) => grantFor({ kind: "project_root", rootPath }));
    }
  }
});

/** Whether a collaborator still holds what their asset URL was minted for. */
const grantTargetHolds = Effect.fn("CollaboratorAssets.grantTargetHolds")(function* (
  grant: AssetCollaboratorGrant,
) {
  const access = yield* ThreadAccessService;
  const actor = collaboratorActor(grant.collaboratorId);
  switch (grant.target.kind) {
    case "open":
      return yield* access.isActive(grant.collaboratorId);
    case "thread":
      return yield* access.allows(actor, grant.target.threadId, "read");
    case "project_root":
      return Option.isSome(
        yield* access.visibleRootFor(grant.collaboratorId, grant.target.rootPath),
      );
    case "pending_upload":
      return yield* ownedPendingUploadAllowed(grant.collaboratorId, grant.target.attachmentId);
  }
});

/** Whether the URL still works: its session is live and the collaborator still holds its target. */
export const assetGrantHolds = Effect.fn("CollaboratorAssets.grantHolds")(function* (
  grant: AssetCollaboratorGrant,
) {
  const sessions = yield* SessionStore.SessionStore;
  return (yield* sessions.isActive(grant.sessionId)) && (yield* grantTargetHolds(grant));
});

/** Completes once the grant stops holding or its session ends. */
export const assetGrantLost = (grant: AssetCollaboratorGrant) =>
  SessionStore.SessionStore.pipe(
    Effect.flatMap((sessions) =>
      Effect.raceFirst(
        collaboratorAccessLost(grant.collaboratorId, grantTargetHolds(grant)),
        sessions.awaitInvalidation(grant.sessionId).pipe(Effect.ignore),
      ),
    ),
  );
