import { OrchestratorMcpFailure } from "@t3tools/contracts/orchestratorMcp";
import type { ThreadId } from "@t3tools/contracts/baseSchemas";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";

import { collaboratorAccessLost } from "../collaboration/collaboratorHttp.ts";
import type { CollaboratorService } from "../collaboration/CollaboratorService.ts";
import { CommandAccessActor, type ThreadAccessActor } from "../collaboration/CommandAccessActor.ts";
import { ThreadAccessService } from "../collaboration/ThreadAccessService.ts";
import type { McpInvocationScope } from "./McpInvocationContext.ts";

/** A restricted call: a collaborator's peer link, or an agent inside a fenced thread. */
export type RestrictedMcpActor = Extract<
  ThreadAccessActor,
  { readonly kind: "collaborator" } | { readonly kind: "fenced_thread" }
>;

/**
 * Who an MCP call acts for when it is restricted, or none. The owner's clients and unfenced
 * agents are not: their calls bind nothing and read nothing extra, as before.
 */
export const restrictedMcpActor = (
  scope: Pick<McpInvocationScope, "client" | "thread">,
  collaborators: CollaboratorService["Service"],
): Effect.Effect<Option.Option<RestrictedMcpActor>> => {
  const collaboratorId = scope.client?.collaboratorId;
  if (collaboratorId !== undefined) {
    return Effect.succeedSome({ kind: "collaborator", collaboratorId, via: "peer_link" });
  }
  const threadId = scope.thread?.threadId;
  if (threadId === undefined) return Effect.succeedNone;
  return collaborators
    .mcpFence(threadId)
    .pipe(
      Effect.map(
        Option.map((fence): RestrictedMcpActor =>
          fence.kind === "collaborator"
            ? { kind: "collaborator", collaboratorId: fence.collaboratorId, via: "local_agent" }
            : { kind: "fenced_thread", rootThreadId: fence.rootThreadId },
        ),
      ),
    );
};

/**
 * What a restricted caller may do with each tool; unlisted tools are refused. `caller` acts only on
 * the calling thread, `threads` needs every named thread visible (the orchestrator checks levels),
 * `launch` leaves launch rules to the orchestrator, and `open` discloses nothing.
 */
const RESTRICTED_MCP_TOOLS: Readonly<Record<string, "caller" | "threads" | "launch" | "open">> = {
  orchestrator_capabilities: "open",

  t3_thread_read: "threads",
  t3_thread_wait: "threads",
  t3_thread_send: "threads",
  t3_thread_send_attachments: "threads",
  t3_thread_interrupt: "threads",
  t3_thread_update: "threads",
  t3_thread_configure: "threads",
  t3_thread_transfer: "threads",
  t3_queue: "threads",
  t3_pending_request: "threads",

  t3_thread_launch: "launch",
  create_threads: "launch",

  delegate_task: "caller",
  task_status: "caller",
  task_cancel: "caller",
  t3_background_wait: "caller",
  t3_submit_output: "caller",
  send_to_user: "caller",
  message_user: "caller",
  user_status_update: "caller",
  request_secret: "caller",
  tool_search: "caller",
  html_preview: "caller",
  html_render: "caller",
  device_list: "caller",
  device_open: "caller",
  device_screenshot: "caller",
  device_close: "caller",
  preview_dialog: "caller",
  preview_status: "caller",
  preview_open: "caller",
  preview_navigate: "caller",
  preview_resize: "caller",
  preview_set_appearance: "caller",
  preview_snapshot: "caller",
  preview_act: "caller",
  preview_evaluate: "caller",
  preview_wait_for: "caller",
  preview_recording_start: "caller",
  preview_recording_stop: "caller",
  t3_preview_list: "caller",
  t3_preview_close: "caller",
  t3_worktree_status: "caller",
};

const THREAD_FIELDS = ["threadId", "sourceThreadId", "targetThreadId", "parentThreadId"] as const;

/** Every thread a tool call names, in any of the fields tools use for one. */
export const namedThreadIds = (params: unknown): ReadonlyArray<ThreadId> => {
  if (typeof params !== "object" || params === null) return [];
  const record = params as Record<string, unknown>;
  const ids: Array<ThreadId> = [];
  for (const field of THREAD_FIELDS) {
    const value = record[field];
    if (typeof value === "string") ids.push(value as ThreadId);
  }
  const many = record.threadIds;
  if (Array.isArray(many)) {
    for (const value of many) if (typeof value === "string") ids.push(value as ThreadId);
  }
  return ids;
};

const refused = (message: string) =>
  new OrchestratorMcpFailure({ code: "capability_denied", message });

/** The same answer whether the thread is missing or unshared, so neither is learned. */
const threadNotFound = new OrchestratorMcpFailure({
  code: "thread_not_found",
  message: "Thread not found.",
});

/**
 * Runs one tool call for a restricted caller: refuses what the policy does not allow, binds the
 * actor so the orchestrator checks every grant, and ends a collaborator's call the moment their
 * access goes.
 */
export const runRestrictedMcpCall = Effect.fnUntraced(function* <A, E, R>(input: {
  readonly toolName: string;
  readonly params: unknown;
  readonly actor: RestrictedMcpActor;
  readonly callingThreadId: ThreadId | undefined;
  readonly forwardsElsewhere: boolean;
  readonly call: Effect.Effect<A, E, R>;
}) {
  const rule = RESTRICTED_MCP_TOOLS[input.toolName];
  if (rule === undefined) {
    return yield* refused(
      "This tool is not available here: this thread or client is limited to what was shared.",
    );
  }
  if (input.forwardsElsewhere) {
    return yield* refused("This thread or client cannot reach linked environments.");
  }
  const access = yield* ThreadAccessService;
  if (rule === "threads") {
    const named = namedThreadIds(input.params);
    const threads =
      named.length > 0 ? named : input.callingThreadId === undefined ? [] : [input.callingThreadId];
    if (threads.length === 0) return yield* threadNotFound;
    for (const threadId of threads) {
      const level = yield* access
        .resolve(input.actor, threadId)
        .pipe(Effect.orElseSucceed(() => "none" as const));
      if (level === "none") return yield* threadNotFound;
    }
  }
  // Calling-thread tools act within the fence, as the server: binding the actor there would
  // refuse the agent its own subagents and stamp its sends as a person's.
  const bound =
    rule === "caller"
      ? input.call
      : input.call.pipe(Effect.provideService(CommandAccessActor, input.actor));
  if (input.actor.kind !== "collaborator" || input.actor.via !== "peer_link") return yield* bound;
  const actor = input.actor;
  const named = namedThreadIds(input.params);
  // A wait or read on a thread ends when it is unshared, as revoking ends every call.
  const stillAllowed =
    named.length === 0
      ? access.isActive(actor.collaboratorId)
      : Effect.forEach(named, (threadId) => access.allows(actor, threadId, "read")).pipe(
          Effect.map((allowed) => allowed.every(Boolean)),
        );
  return yield* Effect.raceFirst(
    bound,
    collaboratorAccessLost(actor.collaboratorId, stillAllowed).pipe(
      Effect.andThen(Effect.fail(threadNotFound)),
    ),
  );
});
