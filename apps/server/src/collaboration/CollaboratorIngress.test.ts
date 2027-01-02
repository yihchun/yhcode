import { CollaboratorId } from "@t3tools/contracts/collaborator";
import {
  CommandId,
  MessageId,
  ProjectId,
  RunId,
  RuntimeRequestId,
  ThreadId,
} from "@t3tools/contracts/baseSchemas";
import type {
  OrchestrationV2Command,
  OrchestrationV2ThreadLaunchInput,
} from "@t3tools/contracts/orchestrationV2";
import { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import { expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";

import { prepareClientCommand, prepareClientLaunch } from "./CollaboratorIngress.ts";
import { ThreadAccessService } from "./ThreadAccessService.ts";

const bob = CollaboratorId.make("collab:bob");
const asBob = { kind: "collaborator", collaboratorId: bob, via: "client" } as const;
const contentThread = ThreadId.make("thread:content");
const fullThread = ThreadId.make("thread:full");
const sharedProject = ProjectId.make("project:shared");

const layer = Layer.mock(ThreadAccessService)({
  allows: (_actor, threadId, minimum) =>
    Effect.succeed(
      threadId === fullThread || (threadId === contentThread && minimum !== "write_full"),
    ),
  canLaunchInProject: (_collaboratorId, projectId) => Effect.succeed(projectId === sharedProject),
  visibleThreads: () =>
    Effect.succeed(
      new Map([
        [contentThread, { access: "write_content" as const, projectId: sharedProject }],
        [fullThread, { access: "write_full" as const, projectId: sharedProject }],
      ]),
    ),
  visibleRootFor: (_collaboratorId, path, projectId) =>
    Effect.succeed(
      path === "/work/shared" && (projectId === undefined || projectId === sharedProject)
        ? Option.some({ projectId: sharedProject, rootPath: path })
        : Option.none(),
    ),
});

const author = {
  kind: "owner" as const,
  name: "Mallory",
  initials: "M",
  via: "client" as const,
};

const send = (
  fields: Partial<Extract<OrchestrationV2Command, { type: "message.dispatch" }>> = {},
) =>
  ({
    type: "message.dispatch",
    commandId: CommandId.make("command:send"),
    threadId: contentThread,
    messageId: MessageId.make("message:1"),
    text: "hello",
    attachments: [],
    createdBy: "user",
    creationSource: "web",
    dispatchMode: { type: "start_immediately" },
    ...fields,
  }) as Extract<OrchestrationV2Command, { type: "message.dispatch" }>;

it.effect("strips a client-supplied author from every sender, the owner included", () =>
  Effect.gen(function* () {
    const decision = yield* prepareClientCommand(
      { kind: "owner" },
      send({ author, editedBy: author }),
    );
    expect(decision._tag).toBe("dispatch");
    if (decision._tag !== "dispatch") return;
    expect("author" in decision.command).toBe(false);
    expect("editedBy" in decision.command).toBe(false);
  }).pipe(Effect.provide(layer)),
);

it.effect("drops server-only message fields and refuses a held start from a collaborator", () =>
  Effect.gen(function* () {
    const decision = yield* prepareClientCommand(
      asBob,
      send({
        senderThreadId: ThreadId.make("thread:other"),
        outputSchema: { type: "object" },
        creationSource: "mcp",
        createdBy: "agent",
      }),
    );
    expect(decision._tag).toBe("dispatch");
    if (decision._tag === "dispatch" && decision.command.type === "message.dispatch") {
      expect(decision.command.senderThreadId).toBeUndefined();
      expect(decision.command.outputSchema).toBeUndefined();
      expect(decision.command.createdBy).toBe("user");
      expect(decision.command.creationSource).toBe("web");
    }
    const held = yield* prepareClientCommand(
      asBob,
      send({ dispatchMode: { type: "defer_start" } }),
    );
    expect(held._tag).toBe("deny");
  }).pipe(Effect.provide(layer)),
);

it.effect("drops a thread a collaborator's client claims stopped or answered for it", () =>
  Effect.gen(function* () {
    const target = { commandId: CommandId.make("command:claim"), threadId: contentThread };
    const claimed = { threadId: ThreadId.make("thread:private"), title: "Not theirs" };
    const commands: ReadonlyArray<OrchestrationV2Command> = [
      { type: "thread.stop", ...target, stoppedBy: claimed },
      { type: "run.interrupt", ...target, runId: RunId.make("run:1"), stoppedBy: claimed },
      {
        type: "runtime-request.respond",
        ...target,
        requestId: RuntimeRequestId.make("request:1"),
        decision: "accept",
        answeredBy: claimed,
      },
    ];
    for (const command of commands) {
      const decision = yield* prepareClientCommand(asBob, command);
      expect(decision._tag).toBe("dispatch");
      expect(JSON.stringify(decision)).not.toContain("thread:private");
    }
  }).pipe(Effect.provide(layer)),
);

it.effect("allows fresh context and /clear only at write_full", () =>
  Effect.gen(function* () {
    expect((yield* prepareClientCommand(asBob, send({ freshContext: true })))._tag).toBe("deny");
    expect((yield* prepareClientCommand(asBob, send({ text: "/clear" })))._tag).toBe("deny");
    expect(
      (yield* prepareClientCommand(asBob, send({ threadId: fullThread, freshContext: true })))._tag,
    ).toBe("dispatch");
  }).pipe(Effect.provide(layer)),
);

it.effect("keeps a collaborator's read marks off the owner's thread", () =>
  Effect.gen(function* () {
    const visit = {
      type: "thread.visit",
      commandId: CommandId.make("command:visit"),
      threadId: contentThread,
      visitedAt: "2026-12-01T00:00:00.000Z",
    } as unknown as OrchestrationV2Command;
    // The ack names no thread, so it cannot tell a shared thread from an unshared one.
    expect(yield* prepareClientCommand(asBob, visit)).toEqual({ _tag: "ignore" });
    expect((yield* prepareClientCommand({ kind: "owner" }, visit))._tag).toBe("dispatch");
  }).pipe(Effect.provide(layer)),
);

it.effect("lets a client change only a thread's title or limit recovery through metadata", () =>
  Effect.gen(function* () {
    const metadata = (fields: Record<string, unknown>) =>
      ({
        type: "thread.metadata.update",
        commandId: CommandId.make("command:meta"),
        threadId: fullThread,
        ...fields,
      }) as OrchestrationV2Command;
    expect((yield* prepareClientCommand(asBob, metadata({ title: "New" })))._tag).toBe("dispatch");
    expect((yield* prepareClientCommand(asBob, metadata({ worktreePath: "/x" })))._tag).toBe(
      "deny",
    );
    expect((yield* prepareClientCommand(asBob, metadata({ branch: "main" })))._tag).toBe("deny");
  }).pipe(Effect.provide(layer)),
);

const launch = (fields: Partial<OrchestrationV2ThreadLaunchInput> = {}) =>
  ({
    commandId: CommandId.make("command:launch"),
    projectId: sharedProject,
    title: "New",
    modelSelection: { instanceId: ProviderInstanceId.make("codex"), model: "gpt-5.5" },
    runtimeMode: "full-access",
    interactionMode: "default",
    workspaceStrategy: { type: "root" },
    creationSource: "mcp",
    ...fields,
  }) as OrchestrationV2ThreadLaunchInput;

it.effect("launches only where the collaborator may, into shared folders, as a web client", () =>
  Effect.gen(function* () {
    const fresh = yield* prepareClientLaunch(asBob, launch({ captain: true }));
    expect(fresh._tag).toBe("dispatch");
    if (fresh._tag === "dispatch") expect(fresh.command.creationSource).toBeUndefined();
    // Captains are the owner's.
    if (fresh._tag === "dispatch") expect(fresh.command.captain).toBeUndefined();
    expect(
      (yield* prepareClientLaunch(asBob, launch({ projectId: ProjectId.make("project:secret") })))
        ._tag,
    ).toBe("deny");
    expect(
      (yield* prepareClientLaunch(
        asBob,
        launch({ workspaceStrategy: { type: "existing_worktree", worktreePath: "/work/secret" } }),
      ))._tag,
    ).toBe("deny");
    // Reusing a thread needs write_content on it, not launch rights in the project.
    expect(
      (yield* prepareClientLaunch(
        asBob,
        launch({ reuseExistingThread: true, threadId: contentThread }),
      ))._tag,
    ).toBe("dispatch");
    expect(
      (yield* prepareClientLaunch(
        asBob,
        launch({ reuseExistingThread: true, threadId: ThreadId.make("thread:other") }),
      ))._tag,
    ).toBe("deny");
    // A reused thread launches only in its own project and into a folder shared there.
    const secretProject = ProjectId.make("project:secret");
    expect(
      (yield* prepareClientLaunch(
        asBob,
        launch({ reuseExistingThread: true, threadId: contentThread, projectId: secretProject }),
      ))._tag,
    ).toBe("deny");
    expect(
      (yield* prepareClientLaunch(
        asBob,
        launch({
          reuseExistingThread: true,
          threadId: contentThread,
          workspaceStrategy: { type: "existing_worktree", worktreePath: "/work/secret" },
        }),
      ))._tag,
    ).toBe("deny");
  }).pipe(Effect.provide(layer)),
);

it.effect("refuses a launch retry once the thread it made is no longer the collaborator's", () =>
  Effect.gen(function* () {
    // The first launch made thread:other, since unshared; a retry would answer with its projection.
    const retry = yield* prepareClientLaunch(asBob, launch(), ThreadId.make("thread:other"));
    expect(retry._tag).toBe("deny");
    expect((yield* prepareClientLaunch(asBob, launch(), contentThread))._tag).toBe("dispatch");
  }).pipe(Effect.provide(layer)),
);
