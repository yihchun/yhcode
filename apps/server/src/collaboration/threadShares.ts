import type { CommandId, ThreadId } from "@t3tools/contracts/baseSchemas";
import type { OrchestrationV2ServerCommand } from "@t3tools/contracts/orchestrationV2";
import { ThreadShareError } from "@t3tools/contracts/collaborator";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";

import type * as ThreadManagementService from "../orchestration-v2/ThreadManagementService.ts";
import type * as ServerRuntimeStartup from "../serverRuntimeStartup.ts";
import { CommandAccessActor, type ThreadAccessActor } from "./CommandAccessActor.ts";

const isThreadShareError = Schema.is(ThreadShareError);
const refusal = (reason: ThreadShareError["reason"]) => new ThreadShareError({ reason });

/** A thread's collaboration as the owner's share dialog shows it. */
export const readThreadShares = (
  threads: Pick<ThreadManagementService.ThreadManagementService["Service"], "getThreadRecords">,
  threadId: ThreadId,
) =>
  threads.getThreadRecords(threadId, []).pipe(
    Effect.mapError(() => refusal("thread_not_found")),
    Effect.filterOrFail(
      ({ thread }) => thread.deletedAt === null,
      () => refusal("thread_not_found"),
    ),
    Effect.map(({ thread }) => ({ threadId, collaboration: thread.collaboration ?? null })),
  );

/**
 * Sharing runs through the orchestrator as `actor`, queued like any client command. A refusal
 * becomes the `ThreadShareError` it carries, or `accessDenied` when the actor lacks the grant.
 */
export const dispatchShareCommand = Effect.fnUntraced(function* (input: {
  readonly threads: Pick<ThreadManagementService.ThreadManagementService["Service"], "dispatch">;
  readonly startup: Pick<ServerRuntimeStartup.ServerRuntimeStartup["Service"], "enqueueCommand">;
  readonly actor: ThreadAccessActor;
  readonly commandId: CommandId;
  readonly build: (commandId: CommandId) => OrchestrationV2ServerCommand;
  readonly accessDenied: ThreadShareError["reason"];
}) {
  yield* input.startup
    .enqueueCommand(
      input.threads
        .dispatch(input.build(input.commandId))
        .pipe(Effect.provideService(CommandAccessActor, input.actor)),
    )
    .pipe(
      Effect.catch((cause) => {
        if (cause._tag === "OrchestratorDispatchError" && isThreadShareError(cause.cause)) {
          return Effect.fail(cause.cause);
        }
        if (cause._tag === "OrchestratorThreadAccessDeniedError") {
          return Effect.fail(refusal(input.accessDenied));
        }
        return Effect.die(cause);
      }),
    );
});
