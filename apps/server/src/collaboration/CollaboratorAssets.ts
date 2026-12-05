import type { AssetResource, CollaboratorId, ThreadId } from "@t3tools/contracts";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Path from "effect/Path";

import type { AssetCollaboratorGrant } from "../assets/AssetAccess.ts";
import { collaboratorAccessLost } from "./collaboratorHttp.ts";
import { type ThreadAccessError, ThreadAccessService } from "./ThreadAccessService.ts";

const collaboratorActor = (collaboratorId: CollaboratorId) =>
  ({ kind: "collaborator", collaboratorId, via: "client" }) as const;

/**
 * What a collaborator's asset URL is bound to, or none when they may not have it. `workspaceRoot`
 * is the named thread's workspace, which relative workspace and media paths resolve against.
 */
export const collaboratorAssetGrant = Effect.fn("CollaboratorAssets.grant")(function* (
  collaboratorId: CollaboratorId,
  resource: AssetResource,
  workspaceRoot: string | undefined,
): Effect.fn.Return<
  Option.Option<AssetCollaboratorGrant>,
  ThreadAccessError,
  ThreadAccessService | Path.Path
> {
  const access = yield* ThreadAccessService;
  const path = yield* Path.Path;
  const actor = collaboratorActor(collaboratorId);
  const none = Option.none<AssetCollaboratorGrant>();
  const forThread = (threadId: ThreadId) =>
    Option.some<AssetCollaboratorGrant>({ collaboratorId, target: { kind: "thread", threadId } });
  switch (resource._tag) {
    case "environment-theme-background":
      return Option.some<AssetCollaboratorGrant>({ collaboratorId, target: { kind: "open" } });
    case "native-app-icon":
      // An app path names any file on the host; a tool's app reference names only an icon.
      return resource.app._tag === "app-path"
        ? none
        : Option.some<AssetCollaboratorGrant>({ collaboratorId, target: { kind: "open" } });
    case "draft-workspace-file":
    case "github-media":
      return none;
    case "tool-output-image":
      return (yield* access.allows(actor, resource.threadId, "read"))
        ? forThread(resource.threadId)
        : none;
    case "attachment": {
      if (resource.threadId === undefined) return none;
      if (!(yield* access.allows(actor, resource.threadId, "read"))) return none;
      return (yield* access.threadShowsAttachment(resource.threadId, resource.attachmentId))
        ? forThread(resource.threadId)
        : none;
    }
    case "project-favicon": {
      const root = yield* access.visibleRootFor(collaboratorId, resource.cwd);
      return Option.map(root, ({ rootPath }): AssetCollaboratorGrant => ({
        collaboratorId,
        target: { kind: "project_root", rootPath },
      }));
    }
    case "workspace-file":
    case "media-file": {
      if (!(yield* access.allows(actor, resource.threadId, "read"))) return none;
      if (workspaceRoot === undefined) return none;
      // Only paths inside the thread's workspace: no absolute or home paths, no symlink out.
      if (path.isAbsolute(resource.path) || resource.path.startsWith("~")) return none;
      const root = yield* access.visibleRootFor(
        collaboratorId,
        path.resolve(workspaceRoot, resource.path),
      );
      return Option.map(root, ({ rootPath }): AssetCollaboratorGrant => ({
        collaboratorId,
        target: { kind: "project_root", rootPath },
      }));
    }
  }
});

/** Whether a collaborator still holds what their asset URL was minted for. */
export const assetGrantHolds = Effect.fn("CollaboratorAssets.grantHolds")(function* (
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
  }
});

/** Completes once the grant stops holding. */
export const assetGrantLost = (grant: AssetCollaboratorGrant) =>
  collaboratorAccessLost(grant.collaboratorId, assetGrantHolds(grant));
