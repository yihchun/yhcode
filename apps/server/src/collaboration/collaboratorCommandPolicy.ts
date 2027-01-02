import type { CollaboratorAccessLevel } from "@t3tools/contracts/collaborator";
import type {
  OrchestrationV2Command,
  OrchestrationV2ServerCommand,
} from "@t3tools/contracts/orchestrationV2";
import type { ProjectId, ThreadId } from "@t3tools/contracts/baseSchemas";

/**
 * What a collaborator's client needs to dispatch each command. Ingress applies it once to the
 * transport-supplied command; field stripping and per-command guards sit beside it there.
 */
export type CollaboratorCommandRule =
  /** Read state only: a silent no-op for a collaborator, so the owner's unread marks stay theirs. */
  | "ignore"
  /** Owner and server-internal work only. */
  | "deny"
  /** A fresh thread in a project the collaborator may launch in. */
  | "launch"
  /** `read` on the source and `write_content` on the target. */
  | "merge_back"
  /** The minimum level on the command's thread; for `thread.fork`, on its source. */
  | CollaboratorAccessLevel;

const COLLABORATOR_COMMAND_POLICY = {
  "thread.visit": "ignore",
  "thread.mark-unread": "ignore",

  "thread.fork": "read_fork",
  "thread.create": "launch",

  "message.dispatch": "write_content",
  "thread.stop": "write_content",
  "run.interrupt": "write_content",
  "subagent.stop": "write_content",
  "prepared-run.retry": "write_content",
  "queue.resume": "write_content",
  "queued-run.start": "write_content",
  "queued-message.promote-to-steer": "write_content",
  "queued-run.reorder": "write_content",
  "queued-run.cancel": "write_content",
  "queued-run.edit": "write_content",
  "runtime-request.respond": "write_content",
  "thread.user-input.dismiss": "write_content",
  "thread.model-selection.set": "write_content",
  "thread.interaction-mode.set": "write_content",
  "provider.switch": "write_content",
  "thread.runtime-mode.set": "write_content",
  // Display state only.
  "thread.collaboration.kind.set": "write_content",
  // Any visible thread; the orchestrator also requires the collaborator to be leaving themselves.
  "thread.share.leave": "read",

  "thread.settle": "write_full",
  "thread.unsettle": "write_full",
  "thread.snooze": "write_full",
  "thread.unsnooze": "write_full",
  "thread.pin": "write_full",
  "thread.unpin": "write_full",
  "thread.pin.reorder": "write_full",
  "thread.active.reorder": "write_full",
  "thread.archive": "write_full",
  "thread.unarchive": "write_full",
  "thread.delete": "write_full",
  "thread.auto-settle.set": "write_full",
  "thread.tag.set": "write_full",
  "thread.tool-overrides.set": "write_full",
  "provider-session.detach": "write_full",
  "checkpoint.rollback": "write_full",
  "thread.metadata.update": "write_full",
  "thread.pull-request.link": "write_full",
  "thread.pull-request.unlink": "write_full",
  "thread.pull-request.watch": "write_full",
  "thread.issue.link": "write_full",
  "thread.issue.unlink": "write_full",

  "thread.merge_back": "merge_back",

  "thread.auto-settle": "deny",
  "thread.guest-share.close": "deny",
  "thread.guest-message.dismiss": "deny",
  "thread.pull-request-link.sync": "deny",
  "thread.pull-request.sync": "deny",
  "thread.title.regeneration.complete": "deny",
  "prepared-run.release": "deny",
  "prepared-run.progress": "deny",
  "prepared-run.fail": "deny",
  "notification.delivery.accept": "deny",
  "delegated_task.request": "deny",
  "delegated_task.wake-policy": "deny",
  "delegated_task.completion-delivery.acknowledge": "deny",
  "delegated_task.completion-delivery.dispose": "deny",
  "thread.created.record": "deny",
  "thread.share.set": "deny",
  "thread.share.remove": "deny",
  // Groups organize the owner's sidebar across their threads and machines.
  "thread.group.set": "deny",
  // Captains run the owner's other threads, here and on linked machines.
  "thread.captain.set": "deny",
  "thread.captain.assign": "deny",
} as const satisfies Record<OrchestrationV2Command["type"], CollaboratorCommandRule>;

/** Server-internal commands have no rule: a collaborator may never send one. */
export const isCollaboratorCommand = (
  command: OrchestrationV2ServerCommand,
): command is OrchestrationV2Command => Object.hasOwn(COLLABORATOR_COMMAND_POLICY, command.type);

/** The grants a collaborator needs for one command, with the ids it names resolved. */
export type CollaboratorCommandRequirement =
  | { readonly kind: "ignore" }
  | { readonly kind: "deny" }
  | { readonly kind: "launch"; readonly projectId: ProjectId }
  | {
      readonly kind: "threads";
      readonly grants: ReadonlyArray<{
        readonly threadId: ThreadId;
        readonly minimum: CollaboratorAccessLevel;
      }>;
    };

const REUSE_CLAIM_FIELDS = new Set(["type", "commandId", "threadId", "expectedEmpty"]);

const isReuseClaim = (
  command: Extract<OrchestrationV2Command, { type: "thread.metadata.update" }>,
) =>
  command.expectedEmpty === true &&
  Object.entries(command).every(
    ([field, value]) => value === undefined || REUSE_CLAIM_FIELDS.has(field),
  );

/** What a collaborator's client may set itself with `thread.metadata.update`, at `write_full`. */
const CLIENT_METADATA_FIELDS = new Set([
  "type",
  "commandId",
  "threadId",
  "title",
  "regenerateTitle",
  "limitRecovery",
]);

export const isClientMetadataUpdate = (
  command: Extract<OrchestrationV2Command, { type: "thread.metadata.update" }>,
) =>
  Object.entries(command).every(
    ([field, value]) => value === undefined || CLIENT_METADATA_FIELDS.has(field),
  );

/** Starting over drops everyone's context, so it needs `write_full` from a collaborator. */
export const startsFreshContext = (command: {
  readonly text: string;
  readonly freshContext?: boolean | undefined;
}) => command.freshContext === true || /^\s*\/clear(?:\s|$)/u.test(command.text);

export function collaboratorCommandRequirement(
  command: OrchestrationV2Command,
): CollaboratorCommandRequirement {
  const rule: CollaboratorCommandRule = COLLABORATOR_COMMAND_POLICY[command.type];
  if (rule === "ignore" || rule === "deny") return { kind: rule };
  switch (command.type) {
    case "thread.create":
      if (command.captain === true) return { kind: "deny" };
      return { kind: "launch", projectId: command.projectId };
    case "thread.fork":
      return {
        kind: "threads",
        grants: [{ threadId: command.sourceThreadId, minimum: "read_fork" }],
      };
    case "thread.merge_back":
      return {
        kind: "threads",
        grants: [
          { threadId: command.sourceThreadId, minimum: "read" },
          { threadId: command.targetThreadId, minimum: "write_content" },
        ],
      };
    case "thread.metadata.update":
      // Reusing a thread for a launch claims it with `expectedEmpty` alone, which sending to it
      // already allows; every other field changes the thread itself.
      if (isReuseClaim(command)) {
        return {
          kind: "threads",
          grants: [{ threadId: command.threadId, minimum: "write_content" }],
        };
      }
      break;
  }
  // Every rule left names a level on the command's own thread.
  if (rule === "launch" || rule === "merge_back" || !("threadId" in command))
    return { kind: "deny" };
  return { kind: "threads", grants: [{ threadId: command.threadId, minimum: rule }] };
}
