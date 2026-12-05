import {
  CollaboratorId,
  COLLABORATOR_WS_METHODS,
  ProjectId,
  type TerminalAttachStreamEvent,
  ThreadId,
  WsRpcGroup,
} from "@t3tools/contracts";
import { expect, it } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as PubSub from "effect/PubSub";
import * as Ref from "effect/Ref";
import * as Stream from "effect/Stream";

import {
  type CollaboratorChange,
  CollaboratorService,
} from "../collaboration/CollaboratorService.ts";
import {
  type EffectiveThreadAccess,
  ThreadAccessService,
} from "../collaboration/ThreadAccessService.ts";
import {
  COLLABORATOR_RPC_POLICY,
  collaboratorAccessEnded,
  type CollaboratorRpcRule,
  confineTerminalStream,
  makeCollaboratorRpcGate,
  threadNotVisibleMessage,
} from "./CollaboratorRpcPolicy.ts";

const bob = CollaboratorId.make("collab:bob");
const sharedThread = ThreadId.make("thread:shared");
const sharedRoot = "/work/shared";

/** Bob holds `read` on one thread in one project, and can write nowhere. */
const makeHarness = Effect.gen(function* () {
  const level = yield* Ref.make<EffectiveThreadAccess>("read");
  // Whether Bob may write in the shared folder; off for the read-only checks.
  const writable = yield* Ref.make(false);
  // The shared thread's workspace, which the owner may move.
  const workspace = yield* Ref.make(sharedRoot);
  // Where the shared thread's running terminal started, if it has one.
  const terminal = yield* Ref.make<StoredTerminal>(Option.none());
  const changes = yield* PubSub.unbounded<CollaboratorChange>();
  const subscribed = yield* Deferred.make<void>();
  // Whether Bob is let in at all: sharing on, no sign-out pending, not revoked.
  const active = yield* Ref.make(true);
  const threadLevel = (threadId: ThreadId) =>
    threadId === sharedThread ? Ref.get(level) : Effect.succeed("none" as const);
  const layer = Layer.mergeAll(
    Layer.mock(ThreadAccessService)({
      isActive: () => Ref.get(active),
      resolve: (_actor, threadId) => threadLevel(threadId),
      allows: (_actor, threadId, minimum) =>
        threadLevel(threadId).pipe(
          Effect.map((current) =>
            current === "none"
              ? false
              : ["read", "read_fork", "write_content", "write_full", "owner"].indexOf(current) >=
                ["read", "read_fork", "write_content", "write_full", "owner"].indexOf(minimum),
          ),
        ),
      isThreadWorkspace: (_threadId, cwd) =>
        Ref.get(workspace).pipe(Effect.map((root) => cwd === root)),
      threadWorkspaceContains: (_threadId, path) =>
        Ref.get(workspace).pipe(
          Effect.map(
            (root) =>
              (path === root || path.startsWith(`${root}/`)) && !path.startsWith(`${root}/escape`),
          ),
        ),
      // `escape` stands for a link in the shared folder that resolves out of it.
      visibleRootFor: (_collaboratorId, path, projectId) =>
        Effect.succeed(
          path.startsWith(sharedRoot) &&
            !path.startsWith(`${sharedRoot}/escape`) &&
            (projectId === undefined || projectId === ProjectId.make("project:shared"))
            ? Option.some({ projectId: ProjectId.make("project:shared"), rootPath: sharedRoot })
            : Option.none(),
        ),
      writableThreadForCwd: (_collaboratorId, cwd) =>
        Ref.get(writable).pipe(
          Effect.map((on) =>
            on && cwd === sharedRoot ? Option.some(sharedThread) : Option.none(),
          ),
        ),
      mayChangeCheckout: () => Ref.get(writable),
      visibleThreads: () =>
        Effect.succeed(
          new Map([
            [sharedThread, { access: "write_full", projectId: ProjectId.make("project:shared") }],
          ]),
        ),
    }),
    Layer.mock(CollaboratorService)({
      subscribeChanges: PubSub.subscribe(changes).pipe(
        Effect.tap(() => Deferred.succeed(subscribed, undefined)),
        Effect.map(Stream.fromSubscription),
      ),
    }),
  );
  return { level, writable, workspace, terminal, changes, subscribed, active, layer };
});

type StoredTerminal = Option.Option<{ readonly cwd: string; readonly worktreePath: string | null }>;

const gateFor = (
  terminal?: Ref.Ref<StoredTerminal>,
  /** Every terminal on the thread, for a call that names none. */
  threadTerminals: ReadonlyArray<Option.Option.Value<StoredTerminal>> = [],
) =>
  Effect.gen(function* () {
    const access = yield* ThreadAccessService;
    const collaborators = yield* CollaboratorService;
    return makeCollaboratorRpcGate(bob, access, collaborators, (_threadId, terminalId) =>
      terminalId === undefined
        ? Effect.succeed(threadTerminals)
        : terminal === undefined
          ? Effect.succeed([])
          : Ref.get(terminal).pipe(Effect.map(Option.toArray)),
    );
  });

/** A payload that names Bob's shared thread and folder in every field a rule reads. */
const probePayload = {
  threadId: sharedThread,
  cwd: sharedRoot,
  worktreePath: sharedRoot,
  switchRef: true,
  mode: "local",
};

it("covers every socket method, so a new one is refused until someone decides", () => {
  const methods = [...WsRpcGroup.requests.keys()];
  expect(methods.filter((method) => !Object.hasOwn(COLLABORATOR_RPC_POLICY, method))).toEqual([]);
  for (const method of Object.values(COLLABORATOR_WS_METHODS)) {
    expect(Object.hasOwn(COLLABORATOR_RPC_POLICY, method)).toBe(true);
  }
  // The owner's sharing controls stay the owner's.
  expect(COLLABORATOR_RPC_POLICY[COLLABORATOR_WS_METHODS.threadSharesSet]).toBe("owner_only");
  expect(COLLABORATOR_RPC_POLICY[COLLABORATOR_WS_METHODS.collaboratorsRevoke]).toBe("owner_only");
});

it.effect("refuses a read-only collaborator everything that changes the host", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    const gate = yield* gateFor().pipe(Effect.provide(harness.layer));
    const allowed: Array<string> = [];
    for (const [method, value] of Object.entries(COLLABORATOR_RPC_POLICY)) {
      const rule = value as CollaboratorRpcRule<never>;
      const exit = yield* Effect.exit(gate(method, probePayload, Effect.void));
      const expected =
        rule === "open" ||
        rule === "scoped" ||
        (typeof rule === "object" && "thread" in rule && rule.thread === "read") ||
        (typeof rule === "object" && "path" in rule && rule.path === "read");
      if (Exit.isSuccess(exit)) allowed.push(method);
      expect(Exit.isSuccess(exit), method).toBe(expected);
    }
    // Spot checks on what a pure reader must never reach.
    for (const method of [
      "terminal.open",
      "terminal.write",
      "projects.writeFile",
      "vcs.switchRef",
      "git.runStackedAction",
      "preview.open",
      "device.open",
      "pullRequests.update",
      "orchestration.forceStopThread",
    ]) {
      expect(allowed).not.toContain(method);
    }
  }),
);

it.effect("refuses even unscoped calls once the collaborator is no longer let in", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    const gate = yield* gateFor().pipe(Effect.provide(harness.layer));
    const unscoped = Object.entries(COLLABORATOR_RPC_POLICY)
      .filter(([, rule]) => rule === "open" || rule === "scoped")
      .map(([method]) => method);
    expect(unscoped.length).toBeGreaterThan(0);
    for (const method of unscoped) {
      expect(Exit.isSuccess(yield* Effect.exit(gate(method, probePayload, Effect.void)))).toBe(
        true,
      );
    }
    // Sharing turned off, with its sign-out cascade failed: the session row is still live.
    yield* Ref.set(harness.active, false);
    for (const method of unscoped) {
      expect(Exit.isFailure(yield* Effect.exit(gate(method, probePayload, Effect.void)))).toBe(
        true,
      );
    }
  }),
);

it.effect("closes a socket whose collaborator was signed out before it listened", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    const ended = yield* ThreadAccessService.pipe(
      Effect.flatMap((access) =>
        CollaboratorService.pipe(
          Effect.map((collaborators) => collaboratorAccessEnded(bob, access, collaborators)),
        ),
      ),
      Effect.provide(harness.layer),
    );
    // Still let in: the socket stays open until a change that ends Bob's access.
    const open = yield* Effect.forkChild(ended, { startImmediately: true });
    yield* Deferred.await(harness.subscribed);
    yield* PubSub.publish(harness.changes, {
      type: "shares.updated",
      threadId: sharedThread,
      collaboratorIds: [bob],
    });
    yield* PubSub.publish(harness.changes, { type: "sharing.disabled" });
    yield* Fiber.join(open);
    // `sharing.disabled` went out before this socket subscribed, and the cascade failed.
    yield* Ref.set(harness.active, false);
    yield* ended;
  }),
);

it.effect("answers an unshared thread exactly as a missing one", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    const gate = yield* gateFor().pipe(Effect.provide(harness.layer));
    const exit = yield* Effect.exit(
      gate("orchestration.subscribeThread", { threadId: ThreadId.make("thread:x") }, Effect.void),
    );
    expect(Exit.isFailure(exit) && JSON.stringify(exit.cause)).toContain(threadNotVisibleMessage);
  }),
);

const holdsThreadOpen = Effect.fn(function* (
  end: (harness: Effect.Success<typeof makeHarness>) => Effect.Effect<void>,
) {
  const harness = yield* makeHarness;
  const gate = yield* gateFor().pipe(Effect.provide(harness.layer));
  const fiber = yield* Effect.forkChild(
    gate("orchestration.subscribeThread", { threadId: sharedThread }, Effect.never),
  );
  // The gate subscribes before it checks, so a change published after that is seen.
  yield* Deferred.await(harness.subscribed);
  yield* end(harness);
  return yield* Fiber.await(fiber);
});

it.effect("ends an open thread stream the moment the thread is unshared", () =>
  Effect.gen(function* () {
    const exit = yield* holdsThreadOpen((harness) =>
      Ref.set(harness.level, "none").pipe(
        Effect.andThen(
          PubSub.publish(harness.changes, {
            type: "shares.updated",
            threadId: sharedThread,
            collaboratorIds: [bob],
          }),
        ),
        Effect.asVoid,
      ),
    );
    expect(Exit.isFailure(exit) && JSON.stringify(exit.cause)).toContain(threadNotVisibleMessage);
  }),
);

it.effect("ends an open thread stream when the collaborator is revoked", () =>
  Effect.gen(function* () {
    const exit = yield* holdsThreadOpen((harness) =>
      Ref.set(harness.level, "none").pipe(
        Effect.andThen(
          PubSub.publish(harness.changes, {
            type: "collaborator.revoked",
            collaboratorId: bob,
            directoryVersion: 2,
          }),
        ),
        Effect.asVoid,
      ),
    );
    expect(Exit.isFailure(exit)).toBe(true);
  }),
);

it.effect(
  "keeps a stream open through changes that leave its access alone, until one does not",
  () =>
    Effect.gen(function* () {
      const harness = yield* makeHarness;
      const gate = yield* gateFor().pipe(Effect.provide(harness.layer));
      const fiber = yield* Effect.forkChild(
        gate("orchestration.subscribeThread", { threadId: sharedThread }, Effect.never),
      );
      yield* Deferred.await(harness.subscribed);
      yield* PubSub.publish(harness.changes, {
        type: "shares.updated",
        threadId: sharedThread,
        collaboratorIds: [bob],
      });
      yield* PubSub.publish(harness.changes, { type: "directory.updated", directoryVersion: 3 });
      // A later unshare still ends it, so the earlier changes were read and let through.
      yield* Ref.set(harness.level, "none");
      yield* PubSub.publish(harness.changes, {
        type: "shares.updated",
        threadId: sharedThread,
        collaboratorIds: [bob],
      });
      expect(Exit.isFailure(yield* Fiber.await(fiber))).toBe(true);
    }),
);

it.effect("keeps a collaborator's file reads and listings inside the shared folder", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    const gate = yield* gateFor().pipe(Effect.provide(harness.layer));
    const allowed = (method: string, payload: object) =>
      gate(method, payload, Effect.void).pipe(Effect.exit, Effect.map(Exit.isSuccess));
    const read = (relativePath: string) =>
      allowed("projects.readFile", { cwd: sharedRoot, relativePath });
    expect(yield* read("src/index.ts")).toBe(true);
    expect(yield* read("/etc/passwd")).toBe(false);
    expect(yield* read(`${sharedRoot}/src/index.ts`)).toBe(false);
    expect(yield* read("~/.ssh/id_ed25519")).toBe(false);
    expect(yield* read("C:\\Windows\\win.ini")).toBe(false);
    expect(yield* read("../secret/notes.md")).toBe(false);
    expect(yield* read("escape/notes.md")).toBe(false);
    const list = (directoryPath: string | undefined) =>
      allowed("projects.listEntries", { cwd: sharedRoot, directoryPath });
    expect(yield* list(undefined)).toBe(true);
    expect(yield* list("src")).toBe(true);
    expect(yield* list("escape")).toBe(false);
    expect(yield* list("..")).toBe(false);
    expect(yield* list("/etc")).toBe(false);
  }),
);

it.effect(
  "runs a git action for a thread only when that thread is the collaborator's to change",
  () =>
    Effect.gen(function* () {
      const harness = yield* makeHarness;
      yield* Ref.set(harness.level, "write_full");
      yield* Ref.set(harness.writable, true);
      const gate = yield* gateFor().pipe(Effect.provide(harness.layer));
      const allowed = (method: string, payload: object) =>
        gate(method, payload, Effect.void).pipe(Effect.exit, Effect.map(Exit.isSuccess));
      const stacked = (threadId: ThreadId | undefined) =>
        allowed("git.runStackedAction", { cwd: sharedRoot, threadId });
      expect(yield* stacked(undefined)).toBe(true);
      expect(yield* stacked(sharedThread)).toBe(true);
      // Another thread's history would go into the pull request, which is then linked to it.
      expect(yield* stacked(ThreadId.make("thread:private"))).toBe(false);
      const prepare = (threadId: ThreadId) =>
        allowed("git.preparePullRequestThread", { cwd: sharedRoot, mode: "worktree", threadId });
      expect(yield* prepare(sharedThread)).toBe(true);
      expect(yield* prepare(ThreadId.make("thread:private"))).toBe(false);
    }),
);

it.effect("starts a collaborator's terminal only inside its thread's workspace", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    yield* Ref.set(harness.level, "write_content");
    const gate = yield* gateFor().pipe(Effect.provide(harness.layer));
    const open = (payload: { cwd: string; worktreePath?: string | null }) =>
      gate(
        "terminal.open",
        { threadId: sharedThread, terminalId: "t", ...payload },
        Effect.void,
      ).pipe(Effect.exit, Effect.map(Exit.isSuccess));
    expect(yield* open({ cwd: sharedRoot })).toBe(true);
    expect(yield* open({ cwd: `${sharedRoot}/src`, worktreePath: sharedRoot })).toBe(true);
    // The shell starts in `cwd`, so naming the thread's checkout as `worktreePath` is not enough.
    expect(yield* open({ cwd: "/etc", worktreePath: sharedRoot })).toBe(false);
    expect(yield* open({ cwd: `${sharedRoot}/escape`, worktreePath: sharedRoot })).toBe(false);
    expect(yield* open({ cwd: "/etc" })).toBe(false);
  }),
);

it.effect("reaches a running terminal only while it still runs in the thread's workspace", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    yield* Ref.set(harness.level, "write_content");
    const gate = yield* gateFor(harness.terminal).pipe(Effect.provide(harness.layer));
    const call = (method: string, effect: Effect.Effect<void> = Effect.void) =>
      gate(method, { threadId: sharedThread, terminalId: "t", data: "x" }, effect);
    const allowed = (method: string) => call(method).pipe(Effect.exit, Effect.map(Exit.isSuccess));
    // No cwd in the payload: the PTY's own folder decides.
    yield* Ref.set(harness.terminal, Option.some({ cwd: `${sharedRoot}/src`, worktreePath: null }));
    for (const method of [
      "terminal.attach",
      "terminal.write",
      "terminal.resize",
      "terminal.clear",
    ]) {
      expect(yield* allowed(method)).toBe(true);
    }
    // Started in a workspace the thread has since left.
    yield* Ref.set(harness.terminal, Option.some({ cwd: "/work/old", worktreePath: "/work/old" }));
    for (const method of [
      "terminal.attach",
      "terminal.write",
      "terminal.resize",
      "terminal.clear",
    ]) {
      expect(yield* allowed(method)).toBe(false);
    }
    yield* Ref.set(
      harness.terminal,
      Option.some({ cwd: `${sharedRoot}/src`, worktreePath: "/work/old" }),
    );
    expect(yield* allowed("terminal.attach")).toBe(false);
  }),
);

it.effect("observes or closes a terminal only while it runs in the thread's workspace", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    yield* Ref.set(harness.level, "write_content");
    const gate = yield* gateFor(harness.terminal).pipe(Effect.provide(harness.layer));
    const allowed = (method: string) =>
      gate(method, { threadId: sharedThread, terminalId: "t" }, Effect.void).pipe(
        Effect.exit,
        Effect.map(Exit.isSuccess),
      );
    yield* Ref.set(harness.terminal, Option.some({ cwd: `${sharedRoot}/src`, worktreePath: null }));
    expect(yield* allowed("terminal.observe")).toBe(true);
    expect(yield* allowed("terminal.close")).toBe(true);
    yield* Ref.set(harness.terminal, Option.some({ cwd: "/work/old", worktreePath: "/work/old" }));
    expect(yield* allowed("terminal.observe")).toBe(false);
    expect(yield* allowed("terminal.close")).toBe(false);

    // Closing with no id closes every terminal on the thread: refused if any runs outside.
    const closeAll = (terminals: ReadonlyArray<Option.Option.Value<StoredTerminal>>) =>
      gateFor(harness.terminal, terminals).pipe(
        Effect.provide(harness.layer),
        Effect.flatMap((closing) =>
          closing("terminal.close", { threadId: sharedThread }, Effect.void),
        ),
        Effect.exit,
        Effect.map(Exit.isSuccess),
      );
    const inside = { cwd: sharedRoot, worktreePath: sharedRoot };
    expect(yield* closeAll([inside])).toBe(true);
    expect(yield* closeAll([inside, { cwd: "/etc", worktreePath: null }])).toBe(false);
  }),
);

it.effect("ends an observed terminal when its thread's workspace moves", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    yield* Ref.set(harness.terminal, Option.some({ cwd: sharedRoot, worktreePath: sharedRoot }));
    const gate = yield* gateFor(harness.terminal).pipe(Effect.provide(harness.layer));
    const fiber = yield* Effect.forkChild(
      gate("terminal.observe", { threadId: sharedThread, terminalId: "t" }, Effect.never),
    );
    yield* Deferred.await(harness.subscribed);
    yield* Ref.set(harness.workspace, "/work/moved");
    yield* PubSub.publish(harness.changes, {
      type: "shares.updated",
      threadId: sharedThread,
      collaboratorIds: [bob],
    });
    expect(Exit.isFailure(yield* Fiber.await(fiber))).toBe(true);
  }),
);

it.effect("ends an observed or attached terminal once it runs outside the workspace", () =>
  Effect.gen(function* () {
    for (const [method, payload, before] of [
      [
        "terminal.observe",
        { threadId: sharedThread, terminalId: "t" },
        Option.some({ cwd: sharedRoot, worktreePath: sharedRoot }),
      ],
      [
        "terminal.attach",
        { threadId: sharedThread, terminalId: "t", cwd: sharedRoot },
        Option.some({ cwd: sharedRoot, worktreePath: sharedRoot }),
      ],
      // Watched before any terminal had that id, which then starts somewhere else.
      ["terminal.observe", { threadId: sharedThread, terminalId: "t" }, Option.none()],
    ] as const) {
      const harness = yield* makeHarness;
      yield* Ref.set(harness.level, "write_content");
      yield* Ref.set(harness.terminal, before);
      const terminalChanged = yield* PubSub.unbounded<void>();
      const watching = yield* Deferred.make<void>();
      const started = yield* Deferred.make<void>();
      const gate = yield* Effect.gen(function* () {
        const access = yield* ThreadAccessService;
        const collaborators = yield* CollaboratorService;
        return makeCollaboratorRpcGate(
          bob,
          access,
          collaborators,
          () => Ref.get(harness.terminal).pipe(Effect.map(Option.toArray)),
          (threadId, terminalId) =>
            PubSub.subscribe(terminalChanged).pipe(
              Effect.tap(() => {
                expect([threadId, terminalId]).toEqual([sharedThread, "t"]);
                return Deferred.succeed(watching, undefined);
              }),
              Effect.map(Stream.fromSubscription),
            ),
        );
      }).pipe(Effect.provide(harness.layer));
      const fiber = yield* Effect.forkChild(
        gate(
          method,
          payload,
          Deferred.succeed(started, undefined).pipe(Effect.andThen(Effect.never)),
        ),
      );
      yield* Deferred.await(watching);
      yield* Deferred.await(started);
      // Reopened under the same id in a folder the thread does not have.
      yield* Ref.set(harness.terminal, Option.some({ cwd: "/etc", worktreePath: null }));
      yield* PubSub.publish(terminalChanged, undefined);
      expect(Exit.isFailure(yield* Fiber.await(fiber)), `${method} ${before._tag}`).toBe(true);
    }
  }),
);

it.effect("ends an attached terminal named only by id when its thread's workspace moves", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    yield* Ref.set(harness.level, "write_content");
    yield* Ref.set(harness.terminal, Option.some({ cwd: sharedRoot, worktreePath: sharedRoot }));
    const gate = yield* gateFor(harness.terminal).pipe(Effect.provide(harness.layer));
    const fiber = yield* Effect.forkChild(
      gate("terminal.attach", { threadId: sharedThread, terminalId: "t" }, Effect.never),
    );
    yield* Deferred.await(harness.subscribed);
    // The thread moved; its terminal still runs in the old checkout.
    yield* Ref.set(harness.workspace, "/work/moved");
    yield* PubSub.publish(harness.changes, {
      type: "shares.updated",
      threadId: sharedThread,
      collaboratorIds: [bob],
    });
    expect(Exit.isFailure(yield* Fiber.await(fiber))).toBe(true);
  }),
);

it.effect("ends an attached terminal when its thread's workspace moves", () =>
  Effect.gen(function* () {
    const harness = yield* makeHarness;
    yield* Ref.set(harness.level, "write_content");
    const gate = yield* gateFor().pipe(Effect.provide(harness.layer));
    const fiber = yield* Effect.forkChild(
      gate(
        "terminal.attach",
        {
          threadId: sharedThread,
          terminalId: "t",
          cwd: `${sharedRoot}/src`,
          worktreePath: sharedRoot,
        },
        Effect.never,
      ),
    );
    yield* Deferred.await(harness.subscribed);
    // Admitted, and still open through a change that leaves its workspace alone.
    yield* PubSub.publish(harness.changes, { type: "directory.updated", directoryVersion: 2 });
    yield* PubSub.publish(harness.changes, {
      type: "shares.updated",
      threadId: sharedThread,
      collaboratorIds: [bob],
    });
    yield* Effect.yieldNow;
    expect(fiber.pollUnsafe()).toBeUndefined();
    // The share is unchanged; only the project's root moved, which announces `shares.updated`.
    yield* Ref.set(harness.workspace, "/work/moved");
    yield* PubSub.publish(harness.changes, {
      type: "shares.updated",
      threadId: sharedThread,
      collaboratorIds: [bob],
    });
    expect(Exit.isFailure(yield* Fiber.await(fiber))).toBe(true);
  }),
);

it.effect("ends a terminal stream before forwarding a session reopened outside the workspace", () =>
  Effect.gen(function* () {
    const session = (cwd: string) => ({
      threadId: sharedThread,
      terminalId: "t",
      cwd,
      worktreePath: null,
      status: "running" as const,
      pid: 1,
      history: `history in ${cwd}`,
      exitCode: null,
      exitSignal: null,
      label: "zsh",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    const output = (data: string) => ({
      type: "output" as const,
      threadId: sharedThread,
      terminalId: "t",
      data,
    });
    const checked: Array<ReadonlyArray<string>> = [];
    const forwarded: Array<TerminalAttachStreamEvent> = [];
    // One array, as a burst the listener queued together would arrive.
    const events: Array<TerminalAttachStreamEvent> = [
      { type: "snapshot", snapshot: session(sharedRoot) },
      output("shared"),
    ];
    const stream = Stream.concat(
      Stream.fromArray(events),
      Stream.fromArray<TerminalAttachStreamEvent>([
        { type: "snapshot", snapshot: session("/private") },
        output("private"),
      ]),
    );
    const exit = yield* confineTerminalStream(stream, (terminals) => {
      checked.push(terminals.map((terminal) => terminal.cwd));
      return terminals.every((terminal) => terminal.cwd.startsWith(sharedRoot))
        ? Effect.void
        : Effect.fail("outside" as const);
    }).pipe(
      Stream.runForEach((event) => Effect.sync(() => forwarded.push(event))),
      Effect.exit,
    );

    expect(exit).toEqual(Exit.fail("outside"));
    expect(checked).toEqual([[sharedRoot], ["/private"]]);
    expect(forwarded).toEqual(events);
  }),
);
