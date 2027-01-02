import type {
  OrchestrationV2Command,
  OrchestrationV2ThreadLaunchInput,
} from "@t3tools/contracts/orchestrationV2";
import type { ProjectId, ThreadId } from "@t3tools/contracts/baseSchemas";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";

import type { ThreadAccessActor } from "./CommandAccessActor.ts";
import { isClientMetadataUpdate, startsFreshContext } from "./collaboratorCommandPolicy.ts";
import { type ThreadAccessError, ThreadAccessService } from "./ThreadAccessService.ts";

/**
 * What ingress does with one client command. Grants are checked again under the thread lock;
 * ingress owns the field rules a client may not get around by naming a different thread.
 */
export type IngressDecision<Command> =
  | { readonly _tag: "dispatch"; readonly command: Command }
  /** A collaborator's read marks: the owner's unread state stays theirs. */
  /** Acknowledged with no thread's sequence, so it says nothing about the thread it named. */
  | { readonly _tag: "ignore" }
  | { readonly _tag: "deny"; readonly detail: string };

const dispatch = <Command>(command: Command): IngressDecision<Command> => ({
  _tag: "dispatch",
  command,
});
const deny = (detail: string): IngressDecision<never> => ({ _tag: "deny", detail });

/** The server stamps who sent a prompt; no client, the owner's included, may supply it. */
export const withoutClientAttribution = (
  command: OrchestrationV2Command,
): OrchestrationV2Command => {
  if (command.type !== "message.dispatch") return command;
  if (command.author === undefined && command.editedBy === undefined) return command;
  const { author: _author, editedBy: _editedBy, ...rest } = command;
  return rest;
};

/** A collaborator's client cannot claim another origin for what it sends or creates. */
const CLIENT_PROVENANCE = { createdBy: "user", creationSource: "web" } as const;

/** A launch folder must be a visible root of the project the thread goes in. */
const isVisibleRootOf = Effect.fnUntraced(function* (
  access: ThreadAccessService["Service"],
  collaboratorId: Extract<ThreadAccessActor, { kind: "collaborator" }>["collaboratorId"],
  projectId: ProjectId,
  worktreePath: string,
) {
  return Option.isSome(yield* access.visibleRootFor(collaboratorId, worktreePath, projectId));
});

export const prepareClientCommand = Effect.fn("CollaboratorIngress.prepareClientCommand")(
  function* (
    actor: ThreadAccessActor,
    received: OrchestrationV2Command,
  ): Effect.fn.Return<
    IngressDecision<OrchestrationV2Command>,
    ThreadAccessError,
    ThreadAccessService
  > {
    const command = withoutClientAttribution(received);
    if (actor.kind !== "collaborator") return dispatch(command);
    const access = yield* ThreadAccessService;
    const { collaboratorId } = actor;
    switch (command.type) {
      case "thread.visit":
      case "thread.mark-unread":
        return { _tag: "ignore" } as const;
      case "message.dispatch": {
        if (command.dispatchMode.type === "defer_start") {
          return deny("Only a thread launch can hold a message for later.");
        }
        if (
          startsFreshContext(command) &&
          !(yield* access.allows(actor, command.threadId, "write_full"))
        ) {
          return deny("Starting fresh context needs full access to this thread.");
        }
        const {
          guestMessageId: _guestMessageId,
          linkedSender: _linkedSender,
          senderThreadId: _senderThreadId,
          scheduledTaskId: _scheduledTaskId,
          notification: _notification,
          delegatedCompletion: _delegatedCompletion,
          idleCompaction: _idleCompaction,
          outputSchema: _outputSchema,
          ...rest
        } = command;
        return dispatch({ ...rest, ...CLIENT_PROVENANCE });
      }
      case "thread.metadata.update":
        return isClientMetadataUpdate(command)
          ? dispatch(command)
          : deny("Only the owner can change this thread's workspace, branch or pull request.");
      case "thread.create": {
        if (
          command.worktreePath !== null &&
          command.worktreePath !== undefined &&
          !(yield* isVisibleRootOf(access, collaboratorId, command.projectId, command.worktreePath))
        ) {
          return deny("That folder is not shared with you in this project.");
        }
        const {
          linkOrigin: _linkOrigin,
          delegatedFrom: _delegatedFrom,
          launchedFrom: _launchedFrom,
          workflowRun: _workflowRun,
          importedNativeThread: _importedNativeThread,
          initialMessage: _initialMessage,
          reviewPullRequest: _reviewPullRequest,
          toolOverrides: _toolOverrides,
          captain: _captain,
          ...rest
        } = command;
        return dispatch({ ...rest, ...CLIENT_PROVENANCE });
      }
      case "thread.fork":
      case "thread.merge_back":
        return dispatch({ ...command, ...CLIENT_PROVENANCE });
      case "run.interrupt":
      case "thread.stop": {
        const { stoppedBy: _stoppedBy, ...rest } = command;
        return dispatch(rest);
      }
      case "runtime-request.respond": {
        const { answeredBy: _answeredBy, ...rest } = command;
        return dispatch(rest);
      }
      default:
        return dispatch(command);
    }
  },
);

/**
 * Why a collaborator may not start a thread in this project and folder, or nothing. Callers run it
 * before any project, folder or Git work, so a refused launch leaves nothing behind.
 */
export const collaboratorLaunchRefusal = Effect.fn("CollaboratorIngress.collaboratorLaunchRefusal")(
  function* (
    actor: Extract<ThreadAccessActor, { kind: "collaborator" }>,
    target: { readonly projectId: ProjectId; readonly worktreePath?: string | undefined },
  ): Effect.fn.Return<string | undefined, ThreadAccessError, ThreadAccessService> {
    const access = yield* ThreadAccessService;
    if (!(yield* access.canLaunchInProject(actor.collaboratorId, target.projectId))) {
      return "Nothing in this project is shared with you at a level that can start threads.";
    }
    if (
      target.worktreePath !== undefined &&
      !(yield* isVisibleRootOf(access, actor.collaboratorId, target.projectId, target.worktreePath))
    ) {
      return "That folder is not shared with you in this project.";
    }
    return undefined;
  },
);

/**
 * `launchedThreadId` is the thread an earlier launch with this command id made: a retry resumes it
 * and answers with its projection, so it must still be the collaborator's to change.
 */
export const prepareClientLaunch = Effect.fn("CollaboratorIngress.prepareClientLaunch")(function* (
  actor: ThreadAccessActor,
  input: OrchestrationV2ThreadLaunchInput,
  launchedThreadId?: ThreadId,
): Effect.fn.Return<
  IngressDecision<OrchestrationV2ThreadLaunchInput>,
  ThreadAccessError,
  ThreadAccessService
> {
  if (actor.kind !== "collaborator") return dispatch(input);
  const access = yield* ThreadAccessService;
  if (
    launchedThreadId !== undefined &&
    !(yield* access.allows(actor, launchedThreadId, "write_content"))
  ) {
    return deny("That thread does not exist or is not shared with you.");
  }
  const worktreePath =
    input.workspaceStrategy.type === "existing_worktree"
      ? input.workspaceStrategy.worktreePath
      : undefined;
  if (input.reuseExistingThread === true) {
    const reused =
      input.threadId === undefined
        ? undefined
        : (yield* access.visibleThreads(actor.collaboratorId)).get(input.threadId);
    if (
      input.threadId === undefined ||
      reused === undefined ||
      reused.projectId !== input.projectId ||
      !(yield* access.allows(actor, input.threadId, "write_content"))
    ) {
      return deny("That thread does not exist or is not shared with you.");
    }
    if (
      worktreePath !== undefined &&
      !(yield* isVisibleRootOf(access, actor.collaboratorId, input.projectId, worktreePath))
    ) {
      return deny("That folder is not shared with you in this project.");
    }
  } else {
    const refusal = yield* collaboratorLaunchRefusal(actor, {
      projectId: input.projectId,
      worktreePath,
    });
    if (refusal !== undefined) return deny(refusal);
  }
  const { creationSource: _creationSource, captain: _captain, ...rest } = input;
  return dispatch(rest);
});
