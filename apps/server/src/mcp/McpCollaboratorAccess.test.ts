import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { ThreadId } from "@t3tools/contracts/baseSchemas";
import { expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Stream from "effect/Stream";

import { CollaboratorService } from "../collaboration/CollaboratorService.ts";
import { CommandAccessActor } from "../collaboration/CommandAccessActor.ts";
import { ThreadAccessService } from "../collaboration/ThreadAccessService.ts";
import {
  namedThreadIds,
  restrictedMcpActor,
  type RestrictedMcpActor,
  runRestrictedMcpCall,
} from "./McpCollaboratorAccess.ts";

const bob = CollaboratorId.make("collab:bob");
const root = ThreadId.make("thread:root");
const subagent = ThreadId.make("thread:subagent");
const sibling = ThreadId.make("thread:sibling-fork");
const fenced: RestrictedMcpActor = { kind: "fenced_thread", rootThreadId: root };

const layer = Layer.mergeAll(
  Layer.mock(ThreadAccessService)({
    // A fenced agent sees its thread and subagents; never a sibling fork or anything else.
    resolve: (_actor, threadId) =>
      Effect.succeed(threadId === root || threadId === subagent ? "owner" : "none"),
    allows: (_actor, threadId) => Effect.succeed(threadId === root || threadId === subagent),
    isActive: () => Effect.succeed(true),
  }),
  Layer.mock(CollaboratorService)({
    mcpFence: (threadId) =>
      Effect.succeed(
        threadId === subagent
          ? Option.some({ kind: "thread_subagents" as const, rootThreadId: root })
          : Option.none(),
      ),
    subscribeChanges: Effect.succeed(Stream.never),
  }),
);

const call = (input: {
  readonly toolName: string;
  readonly params?: unknown;
  readonly actor?: RestrictedMcpActor;
  readonly forwardsElsewhere?: boolean;
}) =>
  runRestrictedMcpCall({
    toolName: input.toolName,
    params: input.params ?? {},
    actor: input.actor ?? fenced,
    callingThreadId: subagent,
    forwardsElsewhere: input.forwardsElsewhere ?? false,
    call: Effect.map(CommandAccessActor, (actor) => actor),
  }).pipe(Effect.exit);

it.effect("resolves the actor from the calling thread's fence or the collaborator's link", () =>
  Effect.gen(function* () {
    const collaborators = yield* CollaboratorService;
    expect(
      yield* restrictedMcpActor({ thread: undefined, client: undefined }, collaborators),
    ).toEqual(Option.none());
    expect(
      yield* restrictedMcpActor(
        {
          thread: {
            threadId: subagent,
            providerSessionId: "session",
            providerInstanceId: "codex" as never,
          },
          client: undefined,
        },
        collaborators,
      ),
    ).toEqual(Option.some(fenced));
    expect(
      yield* restrictedMcpActor(
        {
          thread: undefined,
          client: { sessionId: "s", label: "link", access: "full-access", collaboratorId: bob },
        },
        collaborators,
      ),
    ).toEqual(Option.some({ kind: "collaborator", collaboratorId: bob, via: "peer_link" }));
  }).pipe(Effect.provide(layer)),
);

it.effect("keeps a fenced agent to its thread family and off host-wide tools", () =>
  Effect.gen(function* () {
    const read = yield* call({ toolName: "t3_thread_read", params: { threadId: subagent } });
    // Thread tools act as the fenced actor, so the orchestrator checks every grant.
    expect(read).toEqual(Exit.succeed(fenced));
    const sib = yield* call({ toolName: "t3_thread_read", params: { threadId: sibling } });
    expect(Exit.isFailure(sib) && JSON.stringify(sib.cause)).toContain("Thread not found.");
    for (const toolName of [
      "t3_thread_list",
      "t3_project_list",
      "t3_environment_links",
      "schedule_task",
      "t3_workflow",
      "t3_theme_set",
      "some_future_tool",
    ]) {
      const refused = yield* call({ toolName });
      expect(Exit.isFailure(refused), toolName).toBe(true);
    }
  }).pipe(Effect.provide(layer)),
);

it.effect("refuses forwarding to linked environments for every restricted caller", () =>
  Effect.gen(function* () {
    const forwarded = yield* call({
      toolName: "t3_thread_read",
      params: { threadId: subagent },
      forwardsElsewhere: true,
    });
    expect(Exit.isFailure(forwarded) && JSON.stringify(forwarded.cause)).toContain(
      "linked environments",
    );
  }).pipe(Effect.provide(layer)),
);

it.effect("runs calling-thread tools as the server, so subagents and sends stay the agent's", () =>
  Effect.gen(function* () {
    expect(yield* call({ toolName: "delegate_task" })).toEqual(Exit.succeed({ kind: "system" }));
  }).pipe(Effect.provide(layer)),
);

it("reads every field a tool names a thread in", () => {
  expect(
    namedThreadIds({ threadId: "a", sourceThreadId: "b", targetThreadId: "c", threadIds: ["d"] }),
  ).toEqual(["a", "b", "c", "d"]);
  expect(namedThreadIds(undefined)).toEqual([]);
});
