import type { CollaboratorId } from "@t3tools/contracts/collaborator";
import type { VcsListRefsResult, VcsStatusLocalResult } from "@t3tools/contracts/git";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";

import { ThreadAccessService } from "./ThreadAccessService.ts";

/**
 * Whether a collaborator may review a repository: Git diffs and logs cover the whole repository,
 * so one opened at a subfolder of it is not reviewable through its shared folder.
 */
export const repositoryReviewable = Effect.fn("CollaboratorVcs.repositoryReviewable")(function* (
  collaboratorId: CollaboratorId,
  repositoryRoot: string,
) {
  const access = yield* ThreadAccessService;
  return Option.isSome(yield* access.visibleRootFor(collaboratorId, repositoryRoot));
});

/** A status with no working tree: files, totals and root all left out. */
export const withoutWorkingTree = <Status extends VcsStatusLocalResult>(status: Status): Status => {
  const { branchChanges: _hidden, ...rest } = status;
  const workingTree: VcsStatusLocalResult["workingTree"] = {
    files: [],
    insertions: 0,
    deletions: 0,
  };
  return { ...rest, hasWorkingTreeChanges: false, workingTree } as Status;
};

/**
 * Status as a collaborator sees it. Like a review, a working tree whose repository is larger than
 * their shared folders shows nothing: its files, totals and root name what is outside them.
 */
export const statusForCollaborator = Effect.fn("CollaboratorVcs.statusForCollaborator")(function* <
  Status extends VcsStatusLocalResult,
>(collaboratorId: CollaboratorId, status: Status) {
  const rootPath = status.workingTree.rootPath;
  return rootPath !== undefined && (yield* repositoryReviewable(collaboratorId, rootPath))
    ? status
    : withoutWorkingTree(status);
});

/** Refs as a collaborator sees them: a worktree outside their shared folders is not named. */
export const refsForCollaborator = Effect.fn("CollaboratorVcs.refsForCollaborator")(function* (
  collaboratorId: CollaboratorId,
  result: VcsListRefsResult,
) {
  const access = yield* ThreadAccessService;
  const shown = new Map<string, boolean>();
  const refs = yield* Effect.forEach(result.refs, (ref) =>
    Effect.gen(function* () {
      const worktreePath = ref.worktreePath;
      if (worktreePath === null) return ref;
      let visible = shown.get(worktreePath);
      if (visible === undefined) {
        visible = Option.isSome(yield* access.visibleRootFor(collaboratorId, worktreePath));
        shown.set(worktreePath, visible);
      }
      return visible ? ref : { ...ref, worktreePath: null };
    }),
  );
  return { ...result, refs };
});
