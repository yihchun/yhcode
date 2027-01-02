import { deriveProviderInstanceConfigMap } from "../provider/ProviderInstanceRegistryHydration.ts";
import * as NodePlatformCrypto from "@effect/platform-node/NodeCrypto";
// oxlint-disable-next-line effecttsgo/node-builtin-import -- names history files as the manager does.
import * as NodeCrypto from "node:crypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, it } from "@effect/vitest";
import { EventId, ProjectId, ThreadId } from "@t3tools/contracts/baseSchemas";
import { ProviderDriverKind, ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import { SecretProviderId } from "@t3tools/contracts/secretReference";
import {
  DEFAULT_MAX_TERMINAL_BUFFER_BYTES,
  DEFAULT_TERMINAL_ID,
  TERMINAL_BRACKETED_PASTE_START,
  TERMINAL_BRACKETED_PASTE_END,
  TerminalCwdNotFoundError,
  TerminalAttachStreamEvent,
  retainedTerminalHistory,
  terminalSequenceEnd,
  terminalSequenceStateAfter,
  type TerminalWriteInput,
  type TerminalEvent,
  type TerminalOpenInput,
} from "@t3tools/contracts/terminal";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as FfiRs from "ffi-rs";
import { SpawnExecutableResolution } from "@t3tools/shared/shell";
import * as Clock from "effect/Clock";
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Base64Url from "effect/encoding/Base64Url";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as PlatformError from "effect/PlatformError";
import * as Path from "effect/Path";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";
import * as Ref from "effect/Ref";
import * as Queue from "effect/Queue";
import * as Schema from "effect/Schema";
import * as Scope from "effect/Scope";
import * as Stream from "effect/Stream";
import * as TestClock from "effect/testing/TestClock";
import * as Tracer from "effect/Tracer";
import { expect } from "vite-plus/test";

import * as ServerConfig from "../config.ts";
import * as ProjectStore from "../orchestration-v2/ProjectStore.ts";
import * as ProjectionStore from "../orchestration-v2/ProjectionStore.ts";
import * as RuntimeLayer from "../orchestration-v2/runtimeLayer.ts";
import * as SqlitePersistence from "../persistence/Sqlite.ts";
import * as ManagedPolicy from "../policy/ManagedPolicy.ts";
import * as ProcessRunner from "../processRunner.ts";
import * as WindowsProcessTable from "../process/windowsProcessTable.ts";
import * as ServerSettings from "../serverSettings.ts";
import * as NodePtyAdapter from "./NodePtyAdapter.ts";
import * as ProjectEnrichmentService from "../project/ProjectEnrichmentService.ts";
import * as ProjectFaviconResolver from "../project/ProjectFaviconResolver.ts";
import * as ProjectSetupScriptRunner from "../project/ProjectSetupScriptRunner.ts";
import * as RepositoryIdentityResolver from "../project/RepositoryIdentityResolver.ts";
import * as T3ProjectFileLoader from "../project/T3ProjectFileLoader.ts";
import * as TerminalManager from "./Manager.ts";
import * as GitWorkflowService from "../git/GitWorkflowService.ts";
import * as GitVcsDriver from "../vcs/GitVcsDriver.ts";
import * as VcsDriverRegistry from "../vcs/VcsDriverRegistry.ts";
import * as VcsProcess from "../vcs/VcsProcess.ts";
import * as VcsProjectConfig from "../vcs/VcsProjectConfig.ts";
import * as LayoutCommandApprovals from "../workspace/LayoutCommandApprovals.ts";
import {
  layerThreadWorktreeRestore,
  makePrepareTerminalLaunch,
  ThreadWorktreeRestore,
} from "../workspace/restoreMissingWorktree.ts";
import * as TaskFolders from "../workspace/TaskFolders.ts";
import * as TaskFolderStore from "../workspace/TaskFolderStore.ts";
import * as WorkspacePaths from "../workspace/WorkspacePaths.ts";
import { layerRealGit } from "../../testkit/ProviderTurnStartFixtures.ts";
import { withWorkspaceLease } from "../workspace/workspaceLease.ts";
import { terminalOutputStream } from "./OutputProtocol.ts";
import * as PtyAdapter from "@t3tools/shared/PtyAdapter";

const POWERSHELL_ARGS = [
  "-NoLogo",
  "-NoExit",
  "-Command",
  "[Console]::OutputEncoding = $OutputEncoding = [System.Text.UTF8Encoding]::new()",
];
const encodeUnknownJson = Schema.encodeUnknownSync(Schema.fromJsonString(Schema.Unknown));

class FakePtyProcess implements PtyAdapter.PtyProcess {
  readonly writes: Array<string | Buffer> = [];
  readonly resizeCalls: Array<{ cols: number; rows: number }> = [];
  readonly killSignals: Array<string | undefined> = [];
  readonly pid: number;
  private readonly dataListeners = new Set<(data: string) => void>();
  private readonly exitListeners = new Set<(event: PtyAdapter.PtyExitEvent) => void>();
  killed = false;
  exitOnSubscribe: PtyAdapter.PtyExitEvent | undefined;
  onKill: ((signal?: string) => void) | undefined;

  constructor(pid: number) {
    this.pid = pid;
  }

  write(data: string | Buffer): void {
    this.writes.push(data);
  }

  resize(cols: number, rows: number): void {
    this.resizeCalls.push({ cols, rows });
  }

  kill(signal?: string): void {
    this.killed = true;
    this.killSignals.push(signal);
    this.onKill?.(signal);
  }

  onData(callback: (data: string) => void): () => void {
    this.dataListeners.add(callback);
    return () => {
      this.dataListeners.delete(callback);
    };
  }

  onExit(callback: (event: PtyAdapter.PtyExitEvent) => void): () => void {
    if (this.exitOnSubscribe) callback(this.exitOnSubscribe);
    this.exitListeners.add(callback);
    return () => {
      this.exitListeners.delete(callback);
    };
  }

  emitData(data: string): void {
    for (const listener of this.dataListeners) {
      listener(data);
    }
  }

  get exitListenerCount(): number {
    return this.exitListeners.size;
  }

  emitExit(event: PtyAdapter.PtyExitEvent): void {
    for (const listener of this.exitListeners) {
      listener(event);
    }
  }
}

class FakePtyAdapter {
  readonly spawnInputs: PtyAdapter.PtySpawnInput[] = [];
  readonly processes: FakePtyProcess[] = [];
  readonly spawnFailures: Error[] = [];
  private nextPid = 9000;
  exitOnSubscribe: PtyAdapter.PtyExitEvent | undefined;

  constructor(initialPid = 9000) {
    this.nextPid = initialPid;
  }

  spawn(
    input: PtyAdapter.PtySpawnInput,
  ): Effect.Effect<PtyAdapter.PtyProcess, PtyAdapter.PtySpawnError> {
    this.spawnInputs.push(input);
    const failure = this.spawnFailures.shift();
    if (failure) {
      return Effect.fail(
        new PtyAdapter.PtySpawnError({
          adapter: "fake",
          shell: input.shell,
          cause: failure,
        }),
      );
    }
    const process = new FakePtyProcess(this.nextPid++);
    process.exitOnSubscribe = this.exitOnSubscribe;
    this.processes.push(process);
    return Effect.succeed(process);
  }
}

// Publishes 9 MiB of output, past a stream's 8 MiB budget, while nothing pulls.
const publishPastOutputBudget = (
  manager: TerminalManager.TerminalManager["Service"],
  process: FakePtyProcess,
) =>
  Effect.gen(function* () {
    const published = yield* Deferred.make<void>();
    const unsubscribe = yield* manager.subscribe((event) =>
      event.type === "output" && event.data === "last\n"
        ? Deferred.succeed(published, undefined).pipe(Effect.asVoid)
        : Effect.void,
    );
    for (let index = 0; index < 9; index++) process.emitData("x".repeat(1024 * 1024));
    process.emitData("last\n");
    yield* Deferred.await(published);
    unsubscribe();
  });

// Holds the next spawn, and with it the thread lock, until `release` succeeds.
class GatedPtyAdapter extends FakePtyAdapter {
  gate: {
    readonly spawning: Deferred.Deferred<void>;
    readonly release: Deferred.Deferred<void>;
  } | null = null;

  override spawn(
    input: PtyAdapter.PtySpawnInput,
  ): Effect.Effect<PtyAdapter.PtyProcess, PtyAdapter.PtySpawnError> {
    const gate = this.gate;
    this.gate = null;
    if (!gate) return super.spawn(input);
    return Deferred.succeed(gate.spawning, undefined).pipe(
      Effect.andThen(Deferred.await(gate.release)),
      Effect.andThen(super.spawn(input)),
    );
  }
}

function openInput(overrides: Partial<TerminalOpenInput> = {}): TerminalOpenInput {
  return {
    threadId: "thread-1",
    terminalId: DEFAULT_TERMINAL_ID,
    cwd: process.cwd(),
    cols: 100,
    rows: 24,
    ...overrides,
  };
}

const sha256Hex = (value: string) =>
  NodeCrypto.createHash("sha256").update(Buffer.from(value, "utf16le")).digest("hex");
const historyLogPath = (logsDir: string, threadId = "thread-1") =>
  Effect.service(Path.Path).pipe(
    Effect.map(({ join }) => join(logsDir, `terminal_~${sha256Hex(threadId)}.log`)),
  );

/** Records that the history at `historyPath` was written where `openInput` opens by default. */
const recordHistoryFolder = (historyPath: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem;
    const cwd = yield* fs.realPath(process.cwd());
    const info = yield* fs.stat(cwd);
    const identity = `${info.dev}:${Option.getOrElse(info.ino, () => "")}/`;
    yield* fs.writeFileString(
      historyPath.replace(/\.log$/, ".cwd"),
      JSON.stringify({ cwd, worktreePath: null, identity }),
    );
  });
const histories = (names: ReadonlyArray<string>) => names.filter((name) => name.endsWith(".log"));

interface CreateManagerOptions {
  shellResolver?: () => string;
  env?: NodeJS.ProcessEnv;
  subprocessInspector?: (terminalPid: number) => Effect.Effect<{
    readonly hasRunningSubprocess: boolean;
    readonly childCommand: string | null;
    readonly processIds: ReadonlyArray<number>;
  }>;
  // `null` reads ps or WMI through the provided ProcessRunner.
  processTable?: Effect.Effect<
    ReadonlyArray<{ readonly pid: number; readonly ppid: number; readonly name: string }>,
    never
  > | null;
  foregroundProcessGroup?: (terminalPid: number) => Effect.Effect<number | null>;
  canonicalInput?: (process: PtyAdapter.PtyProcess) => Effect.Effect<boolean | undefined>;
  subprocessPollIntervalMs?: number;
  processKillGraceMs?: number;
  registerTerminalProcesses?: Parameters<
    typeof TerminalManager.makeWithOptions
  >[0]["registerTerminalProcesses"];
  unregisterTerminal?: Parameters<typeof TerminalManager.makeWithOptions>[0]["unregisterTerminal"];
  maxRetainedInactiveSessions?: number;
  historyByteLimit?: number;
  ptyAdapter?: FakePtyAdapter;
  resolveProviderInstanceEnvironment?: Parameters<
    typeof TerminalManager.makeWithOptions
  >[0]["resolveProviderInstanceEnvironment"];
  managedBinaryCacheDir?: string;
  managedBinaryToolsDir?: string;
  browserCommand?: string;
}

interface ManagerFixture {
  readonly baseDir: string;
  readonly logsDir: string;
  readonly ptyAdapter: FakePtyAdapter;
  readonly manager: TerminalManager.TerminalManager["Service"];
  readonly getEvents: Effect.Effect<ReadonlyArray<TerminalEvent>>;
}

const createManager = (
  historyLineLimit = 5,
  options: CreateManagerOptions = {},
): Effect.Effect<
  ManagerFixture,
  PlatformError.PlatformError,
  FileSystem.FileSystem | Path.Path | Scope.Scope | ProcessRunner.ProcessRunner
> =>
  Effect.flatMap(Effect.service(FileSystem.FileSystem), (fs) =>
    Effect.gen(function* () {
      const { join } = yield* Path.Path;
      const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3code-terminal-" });
      const logsDir = join(baseDir, "userdata", "logs", "terminals");
      const ptyAdapter = options.ptyAdapter ?? new FakePtyAdapter();

      const manager = yield* TerminalManager.makeWithOptions({
        logsDir,
        historyLineLimit,
        ptyAdapter,
        ...(options.historyByteLimit !== undefined
          ? { historyByteLimit: options.historyByteLimit }
          : {}),
        ...(options.shellResolver !== undefined ? { shellResolver: options.shellResolver } : {}),
        ...(options.env !== undefined ? { env: options.env } : {}),
        ...(options.subprocessInspector !== undefined
          ? { subprocessInspector: options.subprocessInspector }
          : {}),
        // Fixture pids can be real host processes (pid 9000 often is on CI); never read the host table.
        ...(options.processTable === null
          ? {}
          : { processTable: options.processTable ?? Effect.succeed([]) }),
        // Fixture pids are not real processes; default to a shell idle at its prompt.
        foregroundProcessGroup: options.foregroundProcessGroup ?? ((pid) => Effect.succeed(pid)),
        ...(options.canonicalInput !== undefined ? { canonicalInput: options.canonicalInput } : {}),
        ...(options.subprocessPollIntervalMs !== undefined
          ? { subprocessPollIntervalMs: options.subprocessPollIntervalMs }
          : {}),
        processKillGraceMs: options.processKillGraceMs ?? 1,
        ...(options.registerTerminalProcesses !== undefined
          ? { registerTerminalProcesses: options.registerTerminalProcesses }
          : {}),
        ...(options.unregisterTerminal !== undefined
          ? { unregisterTerminal: options.unregisterTerminal }
          : {}),
        ...(options.maxRetainedInactiveSessions !== undefined
          ? { maxRetainedInactiveSessions: options.maxRetainedInactiveSessions }
          : {}),
        ...(options.resolveProviderInstanceEnvironment !== undefined
          ? { resolveProviderInstanceEnvironment: options.resolveProviderInstanceEnvironment }
          : {}),
        ...(options.managedBinaryCacheDir === undefined
          ? {}
          : {
              managedBinaryCacheDir: options.managedBinaryCacheDir,
              managedBinaryToolsDir: options.managedBinaryToolsDir,
            }),
        ...(options.browserCommand === undefined ? {} : { browserCommand: options.browserCommand }),
      }).pipe(Effect.provideService(SpawnExecutableResolution, (command) => command));
      const eventsRef = yield* Ref.make<ReadonlyArray<TerminalEvent>>([]);
      const unsubscribe = yield* manager.subscribe((event) =>
        Ref.update(eventsRef, (events) => [...events, event]),
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));

      return {
        baseDir,
        logsDir,
        ptyAdapter,
        manager,
        getEvents: Ref.get(eventsRef),
      };
    }),
  );

const layerProjectMetadata = ProjectEnrichmentService.layer.pipe(
  Layer.provide(RepositoryIdentityResolver.layer),
  Layer.provide(ProjectFaviconResolver.layer.pipe(Layer.provide(T3ProjectFileLoader.layer))),
  Layer.provideMerge(WorkspacePaths.layer),
);

const layerProjectServices = RuntimeLayer.layerProjectService.pipe(
  Layer.provide(layerProjectMetadata),
  Layer.provideMerge(ProjectStore.layer),
  Layer.provideMerge(ProjectionStore.layer),
  Layer.provideMerge(SqlitePersistence.layerMemory),
);

const layerWithHostPlatform = (platform: NodeJS.Platform) =>
  Layer.succeed(HostProcess.Platform, platform);

function retainedHistory(text: string, maxLines: number, maxBytes = Infinity): string {
  const terminated = text.endsWith("\n");
  const lines = text.split("\n");
  if (terminated) lines.pop();
  const retained = lines.slice(Math.max(0, lines.length - maxLines)).join("\n");
  const capped = terminated ? `${retained}\n` : retained;
  const points = Array.from(capped);
  let start = points.length;
  let bytes = 0;
  while (start > 0) {
    const next = Buffer.byteLength(points[start - 1]!);
    if (bytes + next > maxBytes) break;
    bytes += next;
    start -= 1;
  }
  const kept = points.slice(start).join("");
  if (maxLines <= 0 || maxBytes <= 0) return kept;
  // A cut inside a control sequence drops the rest of that sequence too.
  const state = terminalSequenceStateAfter(0, text, 0, text.length - kept.length);
  return kept.slice(terminalSequenceEnd(state, kept));
}

it("preserves line and byte limits across arbitrary chunks, Unicode, ANSI sequences, and clear", () => {
  let randomSeed = 0x20260904;
  const fragments = [
    "",
    "a",
    "\n",
    "\n\n",
    "\r",
    "\r\n",
    "café",
    "名",
    "🚀",
    "\u001b[31m",
    "\u001b[0m",
    "\u001b]8;;url\u0007",
    "\u001b]0;",
    "\u001bP",
    "\u0007",
    "\u001b\\",
    "\ud83d",
    "\ude80",
  ];
  const nextFragment = () => {
    randomSeed = (Math.imul(randomSeed, 1_664_525) + 1_013_904_223) >>> 0;
    return fragments[randomSeed % fragments.length]!;
  };

  for (const maxBytes of [0, 3, 8, 64, Infinity]) {
    for (const maxLines of [0, 1, 3, 5, 5_000]) {
      let full = "before\ninitial\n";
      let expected = retainedHistory(full, maxLines, maxBytes);
      const history = new TerminalManager.BoundedTerminalHistory(
        maxLines,
        "before\ninitial\n",
        maxBytes,
      );
      expect(history.value()).toBe(expected);

      for (let step = 0; step < 300; step += 1) {
        if (step % 73 === 0) {
          history.clear();
          full = "";
          expect(history.value()).toBe("");
        }
        const chunk = nextFragment() + nextFragment();
        history.append(chunk);
        full += chunk;
        expected = retainedHistory(full, maxLines, maxBytes);
        expect(history.value()).toBe(expected);
      }
    }
  }
});

it("resends a stripped query without the controls history already ran", () => {
  const omitted: string[] = [];
  expect(TerminalManager.sanitizeTerminalHistoryChunk("", "a\u001b[6\nnb", omitted)).toEqual({
    visibleText: "a\nb",
    pendingControlSequence: "",
  });
  expect(omitted).toEqual(["\u001b[6n"]);
});

it("stops holding a control sequence that outgrows its limit", () => {
  const limit = DEFAULT_MAX_TERMINAL_BUFFER_BYTES;
  // No final byte for a CSI and no terminator for a string.
  const filler = "0123456789 123\r\n".repeat(64);
  const fed = filler.repeat(Math.ceil(limit / filler.length) + 2);
  // The terminal runs the line breaks inside a CSI while it waits for the final byte.
  const lineBreaks = fed.replaceAll(/[^\r\n]/g, "");
  for (const { name, open, end, history } of [
    { name: "OSC, BEL", open: ["\u001b]0;"], end: ["\u0007"], history: "\u001b\\" },
    {
      name: "OSC, split ST",
      open: ["\u001b]0;"],
      end: ["\u001b", "\\\u001b[31m"],
      history: "\u001b\\\u001b[31m",
    },
    // The last UTF-8 byte of U+20805 is 0x85, NEL, which ends the DCS and replays as ESC E.
    {
      name: "DCS, split code point",
      open: ["\u001bPstuck"],
      end: ["\ud842", "\udc05"],
      history: "\u001b\\\u001bE",
    },
    // The dropped CSI's ESC ended the title, so history ends it too. Its final byte would have
    // made it a query that the replay answers.
    {
      name: "CSI after a title its ESC cuts short",
      open: ["\u001b]0;title", "\u001b["],
      end: ["\n6n"],
      history: `\u001b]0;title\u001b\\${lineBreaks}\n`,
    },
    {
      name: "CSI, ESC",
      open: ["\u001b["],
      end: ["\n\u001b[31m"],
      history: `\u001b\\${lineBreaks}\n\u001b[31m`,
    },
  ]) {
    let held: TerminalManager.PendingHistorySequence = "";
    let visible = "";
    const feed = (data: string) => {
      const sanitized = TerminalManager.sanitizeTerminalHistoryChunk(held, data);
      held = sanitized.pendingControlSequence;
      visible += sanitized.visibleText;
    };

    feed("before\n");
    for (const data of open) feed(data);
    for (let offset = 0; offset < fed.length; offset += filler.length) {
      feed(fed.slice(offset, offset + filler.length));
    }
    expect(held.length, name).toBeLessThanOrEqual(3);

    for (const data of end) feed(data);
    feed("after\n");
    expect(held, name).toBe("");
    expect(visible, name).toBe(`before\n${history}after\n`);
  }

  // Held text of exactly the limit stays held, and a sequence that ends in the chunk where it
  // passes the limit is kept whole.
  for (const atLimit of ["\u001b]".padEnd(limit, "0"), "\u001b[".padEnd(limit, "0")]) {
    expect(TerminalManager.sanitizeTerminalHistoryChunk("", atLimit)).toEqual({
      visibleText: "",
      pendingControlSequence: atLimit,
    });
    const ended = `${atLimit}0${atLimit[1] === "]" ? "\u0007" : "m"}`;
    expect(TerminalManager.sanitizeTerminalHistoryChunk("", ended)).toEqual({
      visibleText: ended,
      pendingControlSequence: "",
    });
  }

  // An escape sequence keeps its first four intermediates, the only ones libghostty reads.
  const escape = '\u001b!"#$';
  expect(TerminalManager.sanitizeTerminalHistoryChunk(escape, "%&")).toEqual({
    visibleText: "",
    pendingControlSequence: escape,
  });
  expect(TerminalManager.sanitizeTerminalHistoryChunk(escape, "%&B")).toEqual({
    visibleText: `${escape}%&B`,
    pendingControlSequence: "",
  });

  // A completed escape sequence stays when another ESC follows it at once.
  for (const kept of ["OLD\u001bc\u001b[31mNEW", "abc\u001b7\u001b[2;5HB\u001b8Z"]) {
    expect(TerminalManager.sanitizeTerminalHistoryChunk("", kept)).toEqual({
      visibleText: kept,
      pendingControlSequence: "",
    });
  }
});

it.layer(
  Layer.mergeAll(
    NodeServices.layer,
    NodePlatformCrypto.layer,
    ProcessRunner.layer.pipe(
      Layer.provide(Layer.mergeAll(NodeServices.layer, NodePlatformCrypto.layer)),
    ),
  ),
  { excludeTestServices: true },
)("TerminalManager", (it) => {
  it.effect.each([
    { method: "open", location: "managed" },
    { method: "attach", location: "managed" },
    { method: "open", location: "subdirectory" },
    { method: "open", location: "unmanaged" },
    { method: "open", location: "no-worktree" },
  ] as const)(
    "recovers $method with a $location cwd without a cleanup gap",
    ({ method, location }) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const { manager, ptyAdapter, baseDir } = yield* createManager();
        const cleanupQueued = yield* Deferred.make<Fiber.Fiber<void>>();
        let creations = 0;

        const layerGitOnly = Layer.effect(
          GitWorkflowService.GitWorkflowService,
          Effect.map(GitWorkflowService.GitWorkflowService, (gitWorkflow) =>
            GitWorkflowService.GitWorkflowService.of({
              ...gitWorkflow,
              createWorktree: (input, options) =>
                gitWorkflow.createWorktree(input, options).pipe(
                  Effect.tap(({ worktree }) =>
                    Effect.gen(function* () {
                      creations++;
                      const cleanup = yield* withWorkspaceLease(
                        worktree.path,
                        Effect.sync(() => {
                          assert.equal(ptyAdapter.spawnInputs.length, 1);
                        }),
                      ).pipe(Effect.forkChild({ startImmediately: true }));
                      yield* Deferred.succeed(cleanupQueued, cleanup);
                    }),
                  ),
                ),
            }),
          ),
        ).pipe(
          Layer.provide(GitWorkflowService.layerGitOnly),
          Layer.provide(VcsDriverRegistry.layer.pipe(Layer.provide(VcsProjectConfig.layer))),
          Layer.provideMerge(GitVcsDriver.layer),
          Layer.provideMerge(VcsProcess.layer),
        );
        const layerRestore = layerThreadWorktreeRestore.pipe(
          Layer.provideMerge(
            RuntimeLayer.layerProjectService.pipe(Layer.provide(layerProjectMetadata)),
          ),
          Layer.provideMerge(
            TaskFolders.layer.pipe(
              Layer.provide(
                Layer.mergeAll(
                  TaskFolderStore.layer,
                  ProjectionStore.layer,
                  LayoutCommandApprovals.layer,
                ),
              ),
              Layer.provide(ManagedPolicy.layerTest()),
            ),
          ),
          Layer.provideMerge(ProjectStore.layer),
          Layer.provideMerge(layerGitOnly),
          Layer.provideMerge(ServerSettings.layerTest()),
          Layer.provideMerge(ServerConfig.layerTest(baseDir, baseDir)),
          Layer.provideMerge(SqlitePersistence.layerMemory),
        );

        yield* Effect.gen(function* () {
          const { worktreesDir } = yield* ServerConfig.ServerConfig;
          const driver = yield* GitVcsDriver.GitVcsDriver;
          const projects = yield* ProjectStore.ProjectStoreV2;
          const workspaceRoot = path.join(baseDir, "repo");
          const worktreePath =
            location === "unmanaged"
              ? path.join(baseDir, "missing")
              : path.join(worktreesDir, "project", "feature");
          const cwd = location === "subdirectory" ? path.join(worktreePath, "src") : worktreePath;

          const git = (gitCwd: string, args: ReadonlyArray<string>) =>
            driver.execute({ operation: "test.terminalWorktreeRestore", cwd: gitCwd, args });
          yield* fs.makeDirectory(path.join(workspaceRoot, "src"), { recursive: true });
          yield* fs.writeFileString(path.join(workspaceRoot, "src", "keep.txt"), "keep\n");
          yield* git(workspaceRoot, ["init", "-b", "main"]);
          yield* git(workspaceRoot, ["config", "user.name", "Test"]);
          yield* git(workspaceRoot, ["config", "user.email", "test@example.com"]);
          yield* git(workspaceRoot, ["add", "."]);
          yield* git(workspaceRoot, ["commit", "-m", "base"]);
          yield* git(workspaceRoot, ["branch", "feature"]);

          const projectId = ProjectId.make("project-1");
          const at = "2026-03-24T00:00:00.000Z";
          yield* projects.apply({
            aggregateKind: "project",
            aggregateId: projectId,
            sequence: 1,
            occurredAt: at,
            eventId: EventId.make(`project:${projectId}`),
            commandId: null,
            causationEventId: null,
            correlationId: null,
            metadata: {},
            type: "project.created",
            payload: {
              projectId,
              title: "Workspace",
              workspaceRoot,
              defaultModelSelection: null,
              scripts: [],
              createdAt: at,
              updatedAt: at,
            },
          });

          const prepareLaunch = yield* makePrepareTerminalLaunch(() =>
            Effect.succeed({
              id: ThreadId.make("thread-1"),
              projectId,
              worktreePath: location === "no-worktree" ? null : worktreePath,
              branch: "feature",
            }),
          );
          const { pendingSetup } = yield* ThreadWorktreeRestore;

          const input = openInput({
            cwd,
            worktreePath: location === "subdirectory" ? null : worktreePath,
          });
          const launch = prepareLaunch(input).pipe(
            Effect.flatMap(({ input, recover }) =>
              (method === "attach"
                ? manager.attachStream(input, () => Effect.void).pipe(Effect.asVoid)
                : manager.open(input).pipe(Effect.asVoid)
              ).pipe(Effect.provideService(TerminalManager.TerminalCwdRecovery, recover)),
            ),
          );
          if (location === "unmanaged" || location === "no-worktree") {
            const error = yield* launch.pipe(Effect.flip);
            assert.deepEqual(error, new TerminalCwdNotFoundError({ cwd }));
            assert.equal(creations, 0);
            assert.equal(ptyAdapter.spawnInputs.length, 0);
            return;
          }
          yield* launch;
          yield* Fiber.join(yield* Deferred.await(cleanupQueued));
          assert.equal(creations, 1);
          expect(yield* pendingSetup({ projectId, worktreePath })).toMatchObject({ worktreePath });
          assert.equal(ptyAdapter.spawnInputs.length, 1);
          assert.isTrue(yield* fs.exists(cwd));
        }).pipe(Effect.provide(layerRestore));
      }),
  );

  it.effect("opens while a Git action runs in the same checkout", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const { manager, baseDir } = yield* createManager();
      const repoDir = path.join(baseDir, "repo");
      const started = yield* Deferred.make<void>();
      const release = yield* Deferred.make<void>();

      yield* Effect.gen(function* () {
        const driver = yield* GitVcsDriver.GitVcsDriver;
        const workflow = yield* GitWorkflowService.GitWorkflowService;
        const git = (args: ReadonlyArray<string>) =>
          driver.execute({ operation: "test.terminalGitAction", cwd: repoDir, args });
        yield* fs.makeDirectory(repoDir, { recursive: true });
        yield* git(["init", "-b", "main"]);
        yield* git(["config", "user.name", "Test"]);
        yield* git(["config", "user.email", "test@example.com"]);
        yield* fs.writeFileString(path.join(repoDir, "README.md"), "base\n");
        yield* git(["add", "."]);
        yield* git(["commit", "-m", "base"]);
        yield* fs.writeFileString(path.join(repoDir, "change.txt"), "pending\n");

        const cwd = yield* fs.realPath(repoDir);
        const action = yield* workflow
          .runStackedAction(
            { actionId: "action-1", cwd, action: "commit", commitMessage: "test commit" },
            {
              progressReporter: {
                publish: (event) =>
                  event.kind === "action_started"
                    ? Deferred.succeed(started, undefined).pipe(
                        Effect.andThen(Deferred.await(release)),
                      )
                    : Effect.void,
              },
            },
          )
          .pipe(Effect.forkChild);
        yield* Deferred.await(started);

        const opened = yield* manager
          .open(openInput({ cwd }))
          .pipe(Effect.timeoutOption("5 seconds"));
        yield* Deferred.succeed(release, undefined);
        yield* Fiber.join(action);

        assert.isTrue(Option.isSome(opened), "terminal.open waited for the Git action");
      }).pipe(Effect.provide(layerRealGit));
    }),
  );

  it.effect("spawns lazily and reuses running terminal per thread", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const [first, second] = yield* Effect.all(
        [manager.open(openInput()), manager.open(openInput())],
        { concurrency: "unbounded" },
      );
      const third = yield* manager.open(openInput());

      assert.equal(first.threadId, "thread-1");
      assert.equal(first.terminalId, DEFAULT_TERMINAL_ID);
      assert.equal(second.threadId, "thread-1");
      assert.equal(third.threadId, "thread-1");
      expect(ptyAdapter.spawnInputs).toHaveLength(1);
    }),
  );

  it.effect("looks up one terminal's metadata by thread and id", () =>
    Effect.gen(function* () {
      const { manager } = yield* createManager();
      yield* manager.open(openInput({ cwd: process.cwd() }));
      const found = yield* manager.getSessionMetadata("thread-1", DEFAULT_TERMINAL_ID);
      expect(Option.map(found, ({ threadId, cwd }) => ({ threadId, cwd }))).toEqual(
        Option.some({ threadId: "thread-1", cwd: process.cwd() }),
      );
      expect(yield* manager.getSessionMetadata("thread-2", DEFAULT_TERMINAL_ID)).toEqual(
        Option.none(),
      );
    }),
  );

  it.effect("closes only the sessions its authorization accepts, as they are under the lock", () =>
    Effect.gen(function* () {
      const { manager } = yield* createManager();
      yield* manager.open(openInput({ cwd: process.cwd() }));
      yield* manager.open(openInput({ cwd: process.cwd(), terminalId: "second" }));
      const seen: Array<ReadonlyArray<string>> = [];
      const refuse = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) => {
        seen.push(terminals.map((terminal) => terminal?.cwd ?? ""));
        return Effect.fail("refused" as const);
      };
      expect(
        yield* manager
          .close({ threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID }, refuse)
          .pipe(Effect.flip),
      ).toBe("refused");
      expect(yield* manager.close({ threadId: "thread-1" }, refuse).pipe(Effect.flip)).toBe(
        "refused",
      );
      expect(seen).toEqual([[process.cwd()], [process.cwd(), process.cwd()]]);
      expect(
        Option.isSome(yield* manager.getSessionMetadata("thread-1", DEFAULT_TERMINAL_ID)),
      ).toBe(true);
      expect(Option.isSome(yield* manager.getSessionMetadata("thread-1", "second"))).toBe(true);

      yield* manager.close({ threadId: "thread-1" }, () => Effect.void);
      expect(yield* manager.getSessionMetadata("thread-1", "second")).toEqual(Option.none());
    }),
  );

  it.effect("replays a terminal's history only in the folder it was written in", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter, baseDir } = yield* createManager();
      const here = openInput({ cwd: process.cwd() });
      const elsewhere = openInput({ cwd: baseDir });
      const closeTerminal = manager.close({ threadId: "thread-1" });
      yield* manager.open(here);
      ptyAdapter.processes[0]!.emitData("private\n");
      yield* closeTerminal;
      expect((yield* manager.open(here)).history).toBe("private\n");
      yield* closeTerminal;

      expect((yield* manager.open(elsewhere)).history).toBe("");
      ptyAdapter.processes[2]!.emitData("shared\n");
      // Reopened here without closing, which keeps the session and replaces its shell.
      yield* manager.open(here);
      ptyAdapter.processes[3]!.emitData("private again\n");
      yield* closeTerminal;
      expect((yield* manager.open(elsewhere)).history).toBe("");
    }),
  );

  it.effect("moves a terminal to another folder whole even when its opener is interrupted", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const saving = yield* Deferred.make<void>();
      const release = yield* Deferred.make<void>();
      let holdNextSave = false;
      const held = FileSystem.FileSystem.of({
        ...fs,
        writeFileString: (filePath, data, options) => {
          if (!holdNextSave || !filePath.endsWith(".cwd")) {
            return fs.writeFileString(filePath, data, options);
          }
          holdNextSave = false;
          return Deferred.succeed(saving, undefined).pipe(
            Effect.andThen(Deferred.await(release)),
            Effect.andThen(fs.writeFileString(filePath, data, options)),
          );
        },
      });
      const { manager, ptyAdapter, baseDir } = yield* createManager().pipe(
        Effect.provideService(FileSystem.FileSystem, held),
      );
      const here = openInput({ cwd: process.cwd() });
      const elsewhere = openInput({ cwd: baseDir });
      yield* manager.open(here);
      holdNextSave = true;
      const moving = yield* manager.open(elsewhere).pipe(Effect.forkScoped);
      yield* Deferred.await(saving);
      const interrupting = yield* Fiber.interrupt(moving).pipe(Effect.forkScoped);
      yield* Deferred.succeed(release, undefined);
      yield* Fiber.join(interrupting);

      yield* manager.open(elsewhere);
      ptyAdapter.processes.at(-1)!.emitData("elsewhere\n");
      yield* manager.close({ threadId: "thread-1" });
      expect((yield* manager.open(here)).history).toBe("");
    }),
  );

  it.effect("keeps a terminal's history unsaved while the folder it moved to is unrecorded", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      let failRecordRemoval = false;
      const flaky = FileSystem.FileSystem.of({
        ...fs,
        remove: (filePath, options) => {
          if (!failRecordRemoval || !filePath.endsWith(".cwd")) return fs.remove(filePath, options);
          failRecordRemoval = false;
          return Effect.fail(
            PlatformError.systemError({
              _tag: "PermissionDenied",
              module: "FileSystem",
              method: "remove",
              pathOrDescriptor: filePath,
            }),
          );
        },
      });
      const { manager, ptyAdapter, baseDir } = yield* createManager().pipe(
        Effect.provideService(FileSystem.FileSystem, flaky),
      );
      const here = openInput({ cwd: process.cwd() });
      yield* manager.open(here);
      ptyAdapter.processes[0]!.emitData("here\n");
      failRecordRemoval = true;
      yield* manager.open(openInput({ cwd: baseDir }));
      ptyAdapter.processes[1]!.emitData("elsewhere\n");
      yield* manager.close({ threadId: "thread-1" });

      expect((yield* manager.open(here)).history).toBe("");
    }),
  );

  it.effect("keeps a terminal where its folder's link pointed when it started", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const { manager, ptyAdapter, baseDir } = yield* createManager();
      const outside = path.join(baseDir, "outside");
      const shared = path.join(baseDir, "shared");
      const link = path.join(baseDir, "link");
      yield* fs.makeDirectory(outside);
      yield* fs.makeDirectory(shared);
      yield* fs.symlink(outside, link);
      const sharedReal = yield* fs.realPath(shared);
      // As a collaborator's check does: the folder after symlinks, inside the shared one.
      const insideShared = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
        Effect.forEach(terminals, (terminal) =>
          terminal === null ? Effect.succeed("") : fs.realPath(terminal.cwd),
        ).pipe(
          Effect.orDie,
          Effect.flatMap((folders) =>
            folders.every((folder) => folder === sharedReal)
              ? Effect.void
              : Effect.fail("refused" as const),
          ),
        );
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      yield* manager.open(openInput({ cwd: link }));
      ptyAdapter.processes[0]!.emitData("outside\n");

      yield* fs.remove(link);
      yield* fs.symlink(shared, link);
      expect(
        yield* manager
          .write({ ...target, data: "ls\r" }, undefined, insideShared)
          .pipe(Effect.flip),
      ).toBe("refused");
      expect(ptyAdapter.processes[0]!.writes).toEqual([]);

      yield* manager.close({ threadId: "thread-1" });
      expect((yield* manager.open(openInput({ cwd: link }))).history).toBe("");
      yield* manager.write({ ...target, data: "ls\r" }, undefined, insideShared);
    }),
  );

  it.effect(
    "starts a shell where its launch resolved, and drops a launch retargeted meanwhile",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        let retarget: Effect.Effect<void> | null = null;
        const hooked = FileSystem.FileSystem.of({
          ...fs,
          writeFileString: (filePath, data, options) => {
            const before = filePath.endsWith(".cwd") ? retarget : null;
            if (before !== null) retarget = null;
            return (before ?? Effect.void).pipe(
              Effect.andThen(fs.writeFileString(filePath, data, options)),
            );
          },
        });
        const { manager, ptyAdapter, baseDir, logsDir } = yield* createManager().pipe(
          Effect.provideService(FileSystem.FileSystem, hooked),
        );
        const shared = path.join(baseDir, "shared");
        const outside = path.join(baseDir, "outside");
        const link = path.join(baseDir, "link");
        yield* fs.makeDirectory(shared);
        yield* fs.makeDirectory(outside);
        yield* fs.symlink(shared, link);
        const sharedReal = yield* fs.realPath(shared);
        const insideShared = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
          terminals.every((terminal) => terminal?.cwd === sharedReal)
            ? Effect.void
            : Effect.fail("refused" as const);
        retarget = fs.remove(link).pipe(Effect.andThen(fs.symlink(outside, link)), Effect.orDie);

        yield* manager.open(openInput({ cwd: link }));
        expect(ptyAdapter.spawnInputs[0]!.cwd).toBe(sharedReal);
        expect(
          yield* manager
            .write(
              { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID, data: "ls\r" },
              undefined,
              insideShared,
            )
            .pipe(Effect.flip),
        ).toBe("refused");
        const record = (yield* historyLogPath(logsDir)).replace(/\.log$/, ".cwd");
        expect(yield* fs.exists(record)).toBe(false);
      }),
  );

  it.effect("refuses an open whose folder was replaced while its shell started", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const ptyAdapter = new (class extends FakePtyAdapter {
        beforeSpawn: Effect.Effect<void> | null = null;
        override spawn(input: PtyAdapter.PtySpawnInput) {
          const before = this.beforeSpawn ?? Effect.void;
          this.beforeSpawn = null;
          return before.pipe(Effect.andThen(super.spawn(input)));
        }
      })();
      const { manager } = yield* createManager(5, { ptyAdapter });
      const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-terminal-drift-" });
      const link = path.join(baseDir, "link");
      yield* fs.makeDirectory(path.join(baseDir, "shared"));
      yield* fs.makeDirectory(path.join(baseDir, "outside"));
      const pointLinkAt = (folder: string) =>
        fs
          .remove(link, { force: true })
          .pipe(Effect.andThen(fs.symlink(path.join(baseDir, folder), link)), Effect.orDie);
      yield* pointLinkAt("shared");
      const sharedReal = yield* fs.realPath(path.join(baseDir, "shared"));
      const insideShared = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
        terminals.every((terminal) => terminal?.cwd === sharedReal)
          ? Effect.void
          : Effect.fail("refused" as const);

      ptyAdapter.beforeSpawn = pointLinkAt("outside");
      expect(
        yield* manager
          .open(openInput({ cwd: link }), { authorize: insideShared })
          .pipe(Effect.flip),
      ).toBe("refused");

      // A restart of an exited shell, the folder unchanged until it spawns.
      yield* manager.close({ threadId: "thread-1" });
      yield* pointLinkAt("shared");
      yield* manager.open(openInput({ cwd: link }));
      const exited = yield* Deferred.make<void>();
      yield* manager.subscribe((event) =>
        event.type === "exited"
          ? Deferred.succeed(exited, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      ptyAdapter.processes.at(-1)!.emitExit({ exitCode: 0, signal: 0 });
      yield* Deferred.await(exited);
      ptyAdapter.beforeSpawn = pointLinkAt("outside");
      expect(
        yield* manager
          .open(openInput({ cwd: link }), { authorize: insideShared })
          .pipe(Effect.flip),
      ).toBe("refused");
    }),
  );

  it.effect("keeps another's folder record when an unrecorded terminal's folder is replaced", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const ptyAdapter = new (class extends FakePtyAdapter {
        beforeSpawn: Effect.Effect<void> | null = null;
        override spawn(input: PtyAdapter.PtySpawnInput) {
          const before = this.beforeSpawn ?? Effect.void;
          this.beforeSpawn = null;
          return before.pipe(Effect.andThen(super.spawn(input)));
        }
      })();
      const { manager, logsDir } = yield* createManager(5, { ptyAdapter });
      const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-terminal-drift-" });
      const link = path.join(baseDir, "link");
      yield* fs.makeDirectory(path.join(baseDir, "shared"));
      yield* fs.makeDirectory(path.join(baseDir, "outside"));
      const pointLinkAt = (folder: string) =>
        fs
          .remove(link, { force: true })
          .pipe(Effect.andThen(fs.symlink(path.join(baseDir, folder), link)), Effect.orDie);
      yield* pointLinkAt("shared");
      const record = (yield* historyLogPath(logsDir)).replace(/\.log$/, ".cwd");
      yield* fs.writeFileString(
        path.join(logsDir, `terminal_${Base64Url.encode("thread-1")}.log`),
        "older\n",
      );
      // Allows everything; once the history files are listed, another's record moves in.
      let recordMovesIn = true;
      const thenWriteRecord = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) => {
        if (!recordMovesIn || terminals.some((terminal) => terminal !== null)) return Effect.void;
        recordMovesIn = false;
        return fs.writeFileString(record, "another's\n").pipe(Effect.orDie);
      };

      ptyAdapter.beforeSpawn = pointLinkAt("outside");
      yield* manager.open(openInput({ cwd: link }), { authorize: thenWriteRecord });
      expect(recordMovesIn).toBe(false);
      expect(yield* fs.readFileString(record)).toBe("another's\n");
    }),
  );

  it.effect("looks a relative shell up in the folder its launch resolved, where it starts", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      let retarget: Effect.Effect<void> | null = null;
      const hooked = FileSystem.FileSystem.of({
        ...fs,
        writeFileString: (filePath, data, options) => {
          const before = filePath.endsWith(".cwd") ? retarget : null;
          if (before !== null) retarget = null;
          return (before ?? Effect.void).pipe(
            Effect.andThen(fs.writeFileString(filePath, data, options)),
          );
        },
      });
      const { manager, ptyAdapter, baseDir } = yield* createManager(5, {
        env: { ...process.env, T3CODE_TERMINAL_SHELL: "./tools/custom-shell" },
      }).pipe(Effect.provideService(FileSystem.FileSystem, hooked));
      const link = path.join(baseDir, "link");
      for (const folder of ["shared", "outside"]) {
        yield* fs.makeDirectory(path.join(baseDir, folder, "tools"), { recursive: true });
        const shell = path.join(baseDir, folder, "tools", "custom-shell");
        yield* fs.writeFileString(shell, "#!/bin/sh\nexec /bin/sh\n");
        yield* fs.chmod(shell, 0o755);
      }
      yield* fs.symlink(path.join(baseDir, "shared"), link);
      const sharedReal = yield* fs.realPath(path.join(baseDir, "shared"));
      retarget = fs
        .remove(link)
        .pipe(Effect.andThen(fs.symlink(path.join(baseDir, "outside"), link)), Effect.orDie);

      yield* manager.open(openInput({ cwd: link }));
      expect(ptyAdapter.spawnInputs[0]).toMatchObject({
        cwd: sharedReal,
        shell: path.join(sharedReal, "tools", "custom-shell"),
      });
    }),
  );

  it.effect("refuses a terminal whose folder was moved away and made again at its path", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const { manager, ptyAdapter, baseDir } = yield* createManager();
      const shared = path.join(baseDir, "shared");
      yield* fs.makeDirectory(shared);
      const sharedReal = yield* fs.realPath(shared);
      const insideShared = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
        terminals.every((terminal) => terminal?.cwd === sharedReal)
          ? Effect.void
          : Effect.fail("refused" as const);
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      yield* manager.open(openInput({ cwd: shared }));
      yield* manager.write({ ...target, data: "pwd\r" }, undefined, insideShared);

      yield* fs.rename(shared, path.join(baseDir, "moved"));
      yield* fs.makeDirectory(shared);
      expect(
        yield* manager
          .write({ ...target, data: "ls\r" }, undefined, insideShared)
          .pipe(Effect.flip),
      ).toBe("refused");
      expect(
        yield* manager
          .observeStream(target, () => Effect.void, undefined, insideShared)
          .pipe(Effect.flip),
      ).toBe("refused");
      expect(ptyAdapter.processes[0]!.writes).toEqual(["pwd\r"]);
      expect(yield* manager.sessionLaunches("thread-1", undefined)).toEqual([null]);
    }),
  );

  it.effect("ends a collaborator's stream once its terminal's folder is replaced at its path", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const { manager, ptyAdapter, baseDir } = yield* createManager();
      const shared = path.join(baseDir, "shared");
      yield* fs.makeDirectory(shared);
      const sharedReal = yield* fs.realPath(shared);
      const insideShared = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
        terminals.every((terminal) => terminal?.cwd === sharedReal)
          ? Effect.void
          : Effect.fail("refused" as const);
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      yield* manager.open(openInput({ cwd: shared }));
      const shell = ptyAdapter.processes[0]!;
      shell.onKill = () => shell.emitExit({ exitCode: 0, signal: 0 });
      const events: Array<TerminalAttachStreamEvent> = [];
      yield* manager.observeStream(
        target,
        (event) => Effect.sync(() => events.push(event)),
        undefined,
        insideShared,
      );
      const emitPublished = (data: string) =>
        Effect.gen(function* () {
          const published = yield* Deferred.make<void>();
          const unsubscribe = yield* manager.subscribe((event) =>
            event.type === "output" && event.data === data
              ? Deferred.succeed(published, undefined).pipe(Effect.asVoid)
              : Effect.void,
          );
          shell.emitData(data);
          yield* Deferred.await(published);
          unsubscribe();
        });

      yield* emitPublished("before\n");
      yield* fs.rename(shared, path.join(baseDir, "moved"));
      yield* fs.makeDirectory(shared);
      yield* TestClock.adjust(Duration.millis(100));
      yield* emitPublished("after\n");
      yield* emitPublished("later\n");

      expect(events.map((event) => (event.type === "output" ? event.data : event.type))).toEqual([
        "snapshot",
        "before\n",
        "closed",
      ]);
    }).pipe(Effect.provide(TestClock.layer())),
  );

  it.effect("ends a collaborator's stream once its shared folder's link is retargeted", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const { manager, ptyAdapter, baseDir } = yield* createManager();
      const dirA = path.join(baseDir, "dirA");
      const dirB = path.join(baseDir, "dirB");
      const workspace = path.join(baseDir, "workspace");
      yield* fs.makeDirectory(dirA);
      yield* fs.makeDirectory(dirB);
      yield* fs.symlink(dirA, workspace);
      // As a collaborator's check does: the share's folder is resolved on every call.
      const insideWorkspace = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
        Effect.flatMap(Effect.orDie(fs.realPath(workspace)), (root) =>
          terminals.every((terminal) => terminal?.cwd === root)
            ? Effect.void
            : Effect.fail("refused" as const),
        );
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      yield* manager.open(openInput({ cwd: workspace }));
      const shell = ptyAdapter.processes[0]!;
      shell.onKill = () => shell.emitExit({ exitCode: 0, signal: 0 });
      const events: Array<TerminalAttachStreamEvent> = [];
      yield* manager.observeStream(
        target,
        (event) => Effect.sync(() => events.push(event)),
        undefined,
        insideWorkspace,
      );
      const emitPublished = (data: string) =>
        Effect.gen(function* () {
          const published = yield* Deferred.make<void>();
          const unsubscribe = yield* manager.subscribe((event) =>
            event.type === "output" && event.data === data
              ? Deferred.succeed(published, undefined).pipe(Effect.asVoid)
              : Effect.void,
          );
          shell.emitData(data);
          yield* Deferred.await(published);
          unsubscribe();
        });

      yield* emitPublished("before\n");
      // The shell's folder stays where it was; the share now points elsewhere.
      yield* fs.remove(workspace);
      yield* fs.symlink(dirB, workspace);
      yield* TestClock.adjust(Duration.millis(100));
      yield* emitPublished("after\n");

      expect(events.map((event) => (event.type === "output" ? event.data : event.type))).toEqual([
        "snapshot",
        "before\n",
        "closed",
      ]);
    }).pipe(Effect.provide(TestClock.layer())),
  );

  it.effect.each([
    { verdict: "refuses", allowed: false },
    { verdict: "allows", allowed: true },
  ])(
    "keeps a restart a collaborator's stream accepted while a stale recheck $verdict",
    ({ allowed }) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        // Activity is published by the subprocess poll, outside the shell's output drain.
        let subprocessActive = false;
        const { manager, ptyAdapter } = yield* createManager(5, {
          subprocessPollIntervalMs: 1_000,
          processKillGraceMs: 0,
          subprocessInspector: () =>
            Effect.succeed(
              subprocessActive
                ? { hasRunningSubprocess: true, childCommand: "node", processIds: [200] }
                : { hasRunningSubprocess: false, childCommand: null, processIds: [] },
            ),
        });
        const here = yield* fs.realPath(process.cwd());
        let holdNext:
          | {
              readonly checking: Deferred.Deferred<void>;
              readonly verdict: Deferred.Deferred<boolean>;
            }
          | undefined;
        const onlyHere = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
          Effect.suspend(() => {
            const hold = holdNext;
            holdNext = undefined;
            const decided = hold
              ? Deferred.succeed(hold.checking, undefined).pipe(
                  Effect.andThen(Deferred.await(hold.verdict)),
                )
              : Effect.succeed(terminals.every((terminal) => terminal?.cwd === here));
            return Effect.flatMap(decided, (ok) =>
              ok ? Effect.void : Effect.fail("refused" as const),
            );
          });
        const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
        yield* manager.open(openInput({ cwd: process.cwd(), env: { RUN: "1" } }));
        const first = ptyAdapter.processes[0]!;
        first.onKill = () => first.emitExit({ exitCode: 0, signal: 0 });
        const events: Array<TerminalAttachStreamEvent> = [];
        const restartSeen = yield* Deferred.make<void>();
        yield* manager.observeStream(
          target,
          (event) =>
            Effect.suspend(() => {
              events.push(event);
              // The restarted shell's start arrives as a second snapshot.
              return event.type === "snapshot" && events.length > 1
                ? Deferred.succeed(restartSeen, undefined)
                : Effect.void;
            }),
          undefined,
          onlyHere,
        );

        // The first shell's activity starts a recheck that is still running...
        const hold = {
          checking: yield* Deferred.make<void>(),
          verdict: yield* Deferred.make<boolean>(),
        };
        holdNext = hold;
        subprocessActive = true;
        yield* TestClock.adjust("1 second");
        yield* Deferred.await(hold.checking);
        // ...when the stream accepts a restart in the same folder.
        const reopened = yield* manager
          .open(openInput({ cwd: process.cwd(), env: { RUN: "2" } }))
          .pipe(Effect.forkChild);
        yield* Deferred.await(restartSeen);
        yield* Deferred.succeed(hold.verdict, allowed);
        yield* Fiber.join(reopened);
        const second = ptyAdapter.processes[1]!;
        second.onKill = () => second.emitExit({ exitCode: 0, signal: 0 });
        const published = yield* Deferred.make<void>();
        yield* manager.subscribe((event) =>
          event.type === "output" && event.data === "fresh\n"
            ? Deferred.succeed(published, undefined).pipe(Effect.asVoid)
            : Effect.void,
        );
        second.emitData("fresh\n");
        yield* Deferred.await(published);

        const shown = events.map((event) => (event.type === "output" ? event.data : event.type));
        expect(shown).not.toContain("closed");
        expect(shown.slice(shown.lastIndexOf("snapshot"))).toEqual(["snapshot", "fresh\n"]);
      }).pipe(Effect.provide(TestClock.layer())),
  );

  it.effect("never forwards a collaborator's rechecked activity after its terminal closed", () =>
    Effect.gen(function* () {
      let subprocessActive = false;
      const { manager, ptyAdapter } = yield* createManager(5, {
        subprocessPollIntervalMs: 1_000,
        processKillGraceMs: 0,
        subprocessInspector: () =>
          Effect.succeed(
            subprocessActive
              ? { hasRunningSubprocess: true, childCommand: "node", processIds: [200] }
              : { hasRunningSubprocess: false, childCommand: null, processIds: [] },
          ),
      });
      let recheck:
        | {
            readonly checking: Deferred.Deferred<void>;
            readonly verdict: Deferred.Deferred<void>;
            readonly decided: Deferred.Deferred<void>;
          }
        | undefined;
      // The first check, of the snapshot, passes; the next, a recheck, waits for its verdict.
      const allowAfterVerdict = () =>
        Effect.suspend(() => {
          const hold = recheck;
          recheck = undefined;
          return hold === undefined
            ? Effect.void
            : Deferred.succeed(hold.checking, undefined).pipe(
                Effect.andThen(Deferred.await(hold.verdict)),
                Effect.ensuring(Deferred.succeed(hold.decided, undefined)),
              );
        });
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      yield* manager.open(openInput({ cwd: process.cwd() }));
      const shell = ptyAdapter.processes[0]!;
      shell.onKill = () => shell.emitExit({ exitCode: 0, signal: 0 });
      const events: Array<TerminalAttachStreamEvent> = [];
      const closedSeen = yield* Deferred.make<void>();
      yield* manager.observeStream(
        target,
        (event) =>
          Effect.suspend(() => {
            events.push(event);
            return event.type === "closed" ? Deferred.succeed(closedSeen, undefined) : Effect.void;
          }),
        undefined,
        allowAfterVerdict,
      );

      const hold = {
        checking: yield* Deferred.make<void>(),
        verdict: yield* Deferred.make<void>(),
        decided: yield* Deferred.make<void>(),
      };
      recheck = hold;
      subprocessActive = true;
      yield* TestClock.adjust("1 second");
      yield* Deferred.await(hold.checking);
      yield* manager.close(target);
      yield* Deferred.await(closedSeen);
      yield* Deferred.succeed(hold.verdict, undefined);
      yield* Deferred.await(hold.decided);

      expect(events.map((event) => event.type).slice(-1)).toEqual(["closed"]);
    }).pipe(Effect.provide(TestClock.layer())),
  );

  it.effect("deletes a closed terminal's history only where its record says it was written", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const { manager, ptyAdapter, baseDir, logsDir } = yield* createManager();
      const here = yield* fs.realPath(process.cwd());
      const onlyHere = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
        terminals.every((terminal) => terminal?.cwd === here)
          ? Effect.void
          : Effect.fail("refused" as const);
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      yield* manager.open(openInput({ cwd: baseDir }));
      ptyAdapter.processes[0]!.emitData("elsewhere\n");
      yield* manager.close({ threadId: "thread-1" });
      const historyFiles = yield* fs.readDirectory(logsDir);
      expect(historyFiles.length).toBeGreaterThan(0);

      for (const input of [
        { ...target, deleteHistory: true },
        { threadId: "thread-1", deleteHistory: true },
      ]) {
        expect(yield* manager.close(input, onlyHere).pipe(Effect.flip)).toBe("refused");
      }
      expect(yield* fs.readDirectory(logsDir)).toEqual(historyFiles);

      yield* manager.close({ ...target, deleteHistory: true });
      yield* manager.close({ ...target, deleteHistory: true }, onlyHere);
    }),
  );

  it.effect(
    "deletes only the thread's histories it listed and authorized on closing them all",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const { manager, ptyAdapter, logsDir } = yield* createManager();
        const here = yield* fs.realPath(process.cwd());
        const olderCopy = path.join(logsDir, `terminal_${Base64Url.encode("thread-1")}`);
        // Written once the histories were authorized, as a history from elsewhere moving in.
        const thenWriteOlderCopy = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
          terminals.every((terminal) => terminal?.cwd === here)
            ? fs.writeFileString(`${olderCopy}.log`, "elsewhere\n").pipe(Effect.orDie)
            : Effect.fail("refused" as const);
        yield* manager.open(openInput({ cwd: process.cwd() }));
        ptyAdapter.processes[0]!.emitData("here\n");

        yield* manager.close({ threadId: "thread-1", deleteHistory: true }, thenWriteOlderCopy);
        expect(yield* fs.readDirectory(logsDir)).toEqual([`${path.basename(olderCopy)}.log`]);

        // A logs folder that cannot be read may hold histories from anywhere.
        yield* fs.chmod(logsDir, 0o000);
        yield* Effect.addFinalizer(() => fs.chmod(logsDir, 0o755).pipe(Effect.ignore));
        // Windows and root read it anyway.
        if (Exit.isSuccess(yield* Effect.exit(fs.readDirectory(logsDir)))) return;
        expect(
          yield* manager
            .close({ threadId: "thread-1", deleteHistory: true }, thenWriteOlderCopy)
            .pipe(Effect.flip),
        ).toBe("refused");
      }).pipe(Effect.scoped),
  );

  it.effect("deletes only history files on closing all of a thread's terminals", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const { manager, ptyAdapter, logsDir } = yield* createManager();
      const here = yield* fs.realPath(process.cwd());
      const onlyHere = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
        terminals.every((terminal) => terminal?.cwd === here)
          ? Effect.void
          : Effect.fail("refused" as const);
      // Named like a history of this thread, but neither a history nor its folder's record.
      const other = `terminal_${Base64Url.encode("thread-1")}_${Base64Url.encode("x")}.tmp`;
      yield* fs.writeFileString(path.join(logsDir, other), "elsewhere\n");
      yield* manager.open(openInput({ cwd: process.cwd() }));
      ptyAdapter.processes[0]!.emitData("here\n");

      yield* manager.close({ threadId: "thread-1", deleteHistory: true }, onlyHere);
      expect(yield* fs.readDirectory(logsDir)).toEqual([other]);
    }),
  );

  it.effect("deletes only the closed terminal's histories it listed and authorized", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const { manager, ptyAdapter, logsDir } = yield* createManager();
      const here = yield* fs.realPath(process.cwd());
      const olderCopy = path.join(logsDir, `terminal_${Base64Url.encode("thread-1")}.log`);
      // Written once the histories were authorized, as a history from elsewhere moving in.
      const thenWriteOlderCopy = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
        terminals.every((terminal) => terminal?.cwd === here)
          ? fs.writeFileString(olderCopy, "elsewhere\n").pipe(Effect.orDie)
          : Effect.fail("refused" as const);
      yield* manager.open(openInput({ cwd: process.cwd() }));
      ptyAdapter.processes[0]!.emitData("here\n");

      yield* manager.close(
        { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID, deleteHistory: true },
        thenWriteOlderCopy,
      );
      expect(yield* fs.readDirectory(logsDir)).toEqual([path.basename(olderCopy)]);
    }),
  );

  it.effect("finishes closing a terminal with its history once it has begun", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const saving = yield* Deferred.make<void>();
      const release = yield* Deferred.make<void>();
      const stopping = yield* Deferred.make<void>();
      let holdNextSave = false;
      const held = FileSystem.FileSystem.of({
        ...fs,
        writeFileString: (filePath, data, options) => {
          if (!holdNextSave || !filePath.endsWith(".log")) {
            return fs.writeFileString(filePath, data, options);
          }
          holdNextSave = false;
          return Deferred.succeed(saving, undefined).pipe(
            Effect.andThen(Deferred.await(release)),
            Effect.andThen(fs.writeFileString(filePath, data, options)),
          );
        },
      });
      const { manager, ptyAdapter } = yield* createManager(5, {
        unregisterTerminal: () => Deferred.succeed(stopping, undefined).pipe(Effect.asVoid),
      }).pipe(Effect.provideService(FileSystem.FileSystem, held));
      const here = openInput({ cwd: process.cwd() });
      yield* manager.open(here);
      holdNextSave = true;
      ptyAdapter.processes[0]!.emitData("old\n");
      yield* Deferred.await(saving);
      // Closing waits on that save, after keeping the history from being saved again.
      const closing = yield* manager
        .close({ threadId: "thread-1", deleteHistory: true })
        .pipe(Effect.forkScoped);
      yield* Deferred.await(stopping);
      const interrupting = yield* Fiber.interrupt(closing).pipe(Effect.forkScoped);
      yield* Deferred.succeed(release, undefined);
      yield* Fiber.join(interrupting);

      yield* manager.open(here);
      ptyAdapter.processes.at(-1)!.emitData("new\n");
      yield* manager.close({ threadId: "thread-1" });
      expect((yield* manager.open(here)).history).toContain("new");
    }),
  );

  it.effect("announces closing a running terminal when it keeps no inactive terminals", () =>
    Effect.gen(function* () {
      const { manager } = yield* createManager(5, { maxRetainedInactiveSessions: 0 });
      const closed: Array<string> = [];
      yield* manager.subscribe((event) =>
        Effect.sync(() => {
          if (event.type === "closed") closed.push(event.terminalId);
        }),
      );

      for (const input of [
        { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID },
        { threadId: "thread-1" },
      ]) {
        closed.length = 0;
        yield* manager.open(openInput());
        yield* manager.close(input);
        expect(closed).toEqual([DEFAULT_TERMINAL_ID]);
      }
    }),
  );

  it.effect("deletes the history of an evicted terminal whose save is pending", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const { manager, ptyAdapter, logsDir } = yield* createManager(5, {
        maxRetainedInactiveSessions: 0,
      });
      const removed = yield* Queue.unbounded<void>();
      const unsubscribe = yield* manager.subscribeMetadata((event) =>
        event.type === "remove" ? Queue.offer(removed, undefined).pipe(Effect.asVoid) : Effect.void,
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));
      const historyFile = yield* historyLogPath(logsDir);

      for (const authorize of [undefined, () => Effect.void]) {
        yield* manager.open(openInput());
        ptyAdapter.processes.at(-1)!.emitData("evicted\n");
        ptyAdapter.processes.at(-1)!.emitExit({ exitCode: 0, signal: 0 });
        yield* Queue.take(removed);
        yield* manager.close({ threadId: "thread-1", deleteHistory: true }, authorize);
        // Settles any save still pending for the terminal.
        yield* manager.close({ threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID });
        expect(yield* fs.exists(historyFile)).toBe(false);
      }
    }),
  );

  it.effect("announces a close interrupted while it deletes the history", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const deleting = yield* Deferred.make<void>();
      const release = yield* Deferred.make<void>();
      let manager: TerminalManager.TerminalManager["Service"] | undefined;
      let holding = false;
      const held = FileSystem.FileSystem.of({
        ...fs,
        exists: (filePath) =>
          Effect.gen(function* () {
            const removed =
              manager !== undefined &&
              Option.isNone(yield* manager.getSessionMetadata("thread-1", DEFAULT_TERMINAL_ID));
            if (holding && removed) {
              holding = false;
              yield* Deferred.succeed(deleting, undefined);
              yield* Deferred.await(release);
            }
            return yield* fs.exists(filePath);
          }),
      });
      manager = (yield* createManager().pipe(Effect.provideService(FileSystem.FileSystem, held)))
        .manager;
      yield* manager.open(openInput());
      const closed = yield* Deferred.make<void>();
      // As a setup script waits for its terminal to finish.
      yield* manager.subscribe((event) =>
        event.type === "closed"
          ? Deferred.succeed(closed, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      holding = true;
      const closing = yield* manager
        .close({ threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID, deleteHistory: true })
        .pipe(Effect.forkScoped);
      yield* Deferred.await(deleting);
      const interrupting = yield* Fiber.interrupt(closing).pipe(
        Effect.forkScoped({ startImmediately: true }),
      );
      yield* Deferred.succeed(release, undefined);
      yield* Fiber.join(interrupting);

      expect(yield* Deferred.isDone(closed)).toBe(true);
    }),
  );

  it.effect("keeps a delayed close of an earlier shell from a reopened terminal's watchers", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      const announcing = yield* Deferred.make<void>();
      const resume = yield* Deferred.make<void>();
      yield* manager.subscribe((event) =>
        event.type === "closed"
          ? Deferred.succeed(announcing, undefined).pipe(Effect.andThen(Deferred.await(resume)))
          : Effect.void,
      );
      yield* manager.open(openInput());
      const watched: Array<TerminalAttachStreamEvent> = [];
      yield* manager.observeStream(target, (event) => Effect.sync(() => watched.push(event)));
      const announced = yield* Deferred.make<void>();
      yield* manager.subscribe((event) =>
        event.type === "closed"
          ? Deferred.succeed(announced, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      const closing = yield* manager.close(target).pipe(Effect.forkScoped);
      yield* Deferred.await(announcing);
      yield* Fiber.interrupt(closing);

      const later: Array<TerminalEvent["type"]> = [];
      yield* manager.subscribe((event) => Effect.sync(() => later.push(event.type)));
      yield* manager.open(openInput());
      const printed = yield* Deferred.make<void>();
      yield* manager.subscribe((event) =>
        event.type === "output"
          ? Deferred.succeed(printed, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      yield* Deferred.succeed(resume, undefined);
      yield* Deferred.await(announced);
      ptyAdapter.processes.at(-1)!.emitData("new\n");
      yield* Deferred.await(printed);

      expect(later).not.toContain("closed");
      expect(watched.map((event) => event.type)).toEqual([
        "snapshot",
        "closed",
        "snapshot",
        "output",
      ]);
    }),
  );

  it.effect("announces an interrupted close past a subscriber that never returns", () =>
    Effect.gen(function* () {
      const { manager } = yield* createManager();
      yield* manager.open(openInput());
      const stalled = yield* Deferred.make<void>();
      yield* manager.subscribe((event) =>
        event.type === "closed"
          ? Deferred.succeed(stalled, undefined).pipe(Effect.andThen(Effect.never))
          : Effect.void,
      );
      const closed = yield* Deferred.make<void>();
      // As a setup script waits for its terminal to finish.
      yield* manager.subscribe((event) =>
        event.type === "closed"
          ? Deferred.succeed(closed, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      const closing = yield* manager
        .close({ threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID })
        .pipe(Effect.forkScoped);
      yield* Deferred.await(stalled);
      yield* Fiber.interrupt(closing);

      expect(yield* Deferred.isDone(closed)).toBe(true);
    }),
  );

  it.effect("closes a cancelled open's shell past a subscriber stalled on its start", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const starting = yield* Deferred.make<void>();
      const release = yield* Deferred.make<void>();
      const returned = yield* Deferred.make<void>();
      yield* manager.subscribe((event) =>
        event.type === "started"
          ? Deferred.succeed(starting, undefined).pipe(
              Effect.andThen(Deferred.await(release)),
              Effect.andThen(Deferred.succeed(returned, undefined)),
            )
          : Effect.void,
      );
      const heard: Array<TerminalEvent["type"]> = [];
      yield* manager.subscribe((event) => Effect.sync(() => heard.push(event.type)));
      const cancelled = yield* manager
        .open(openInput(), { closeOnInterrupt: true })
        .pipe(Effect.forkScoped);
      yield* Deferred.await(starting);
      yield* Fiber.interrupt(cancelled);

      expect(ptyAdapter.processes.map((process) => process.killed)).toEqual([true]);
      // Once the stalled subscriber returns, the closed shell is not announced as started.
      yield* Deferred.succeed(release, undefined);
      yield* Deferred.await(returned);
      expect(heard).toEqual(["closed"]);
    }),
  );

  it.effect("never shows a stream a cancelled open's shell as running after its close", () =>
    Effect.gen(function* () {
      const { manager } = yield* createManager();
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      yield* manager.open(openInput());
      const held = { armed: false };
      const authorizing = yield* Deferred.make<void>();
      const release = yield* Deferred.make<void>();
      const authorized = yield* Deferred.make<void>();
      const events: Array<TerminalAttachStreamEvent["type"]> = [];
      const reclosed = yield* Deferred.make<void>();
      yield* manager.observeStream(
        target,
        (event) =>
          Effect.sync(() => events.push(event.type)).pipe(
            Effect.andThen(() =>
              events.filter((type) => type === "closed").length === 2
                ? Deferred.succeed(reclosed, undefined)
                : Effect.void,
            ),
          ),
        undefined,
        () => {
          if (!held.armed) return Effect.void;
          held.armed = false;
          return Deferred.succeed(authorizing, undefined).pipe(
            Effect.andThen(Deferred.await(release)),
            Effect.ensuring(Deferred.succeed(authorized, undefined)),
          );
        },
      );
      yield* manager.close(target);

      held.armed = true;
      const cancelled = yield* manager
        .open(openInput(), { closeOnInterrupt: true })
        .pipe(Effect.forkScoped);
      yield* Deferred.await(authorizing);
      yield* Fiber.interrupt(cancelled);
      yield* Deferred.await(reclosed);
      yield* Deferred.succeed(release, undefined);
      yield* Deferred.await(authorized);

      expect(events).toEqual(["snapshot", "closed", "closed"]);
    }),
  );

  it.effect("keeps a reopened shell's stream when a cancelled open's start is refused late", () =>
    Effect.gen(function* () {
      const { manager } = yield* createManager();
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      yield* manager.open(openInput());
      const held = { armed: false };
      const authorizing = yield* Deferred.make<void>();
      const release = yield* Deferred.make<void>();
      const authorized = yield* Deferred.make<void>();
      const events: Array<readonly [TerminalAttachStreamEvent["type"], boolean]> = [];
      const closes = { count: 0 };
      const reclosed = yield* Deferred.make<void>();
      const closedAgain = yield* Deferred.make<void>();
      yield* manager.observeStream(
        target,
        (event, final) =>
          Effect.sync(() => events.push([event.type, final === true])).pipe(
            Effect.andThen(() => {
              if (event.type !== "closed") return Effect.void;
              closes.count += 1;
              if (closes.count === 2) return Deferred.succeed(reclosed, undefined);
              if (closes.count === 3) return Deferred.succeed(closedAgain, undefined);
              return Effect.void;
            }),
          ),
        undefined,
        () => {
          if (!held.armed) return Effect.void;
          held.armed = false;
          return Deferred.succeed(authorizing, undefined).pipe(
            Effect.andThen(Deferred.await(release)),
            Effect.andThen(Effect.fail("refused" as const)),
            Effect.ensuring(Deferred.succeed(authorized, undefined)),
          );
        },
      );
      yield* manager.close(target);

      held.armed = true;
      const cancelled = yield* manager
        .open(openInput(), { closeOnInterrupt: true })
        .pipe(Effect.forkScoped);
      yield* Deferred.await(authorizing);
      yield* Fiber.interrupt(cancelled);
      yield* Deferred.await(reclosed);
      yield* manager.open(openInput());
      yield* Deferred.succeed(release, undefined);
      yield* Deferred.await(authorized);

      expect(events).toEqual([
        ["snapshot", false],
        ["closed", false],
        ["closed", false],
        ["snapshot", false],
      ]);
      yield* manager.close(target);
      yield* Deferred.await(closedAgain);
    }),
  );

  it.effect("tells a stream a restarted shell closed though it never heard that start", () =>
    Effect.gen(function* () {
      const { manager } = yield* createManager();
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      yield* manager.open(openInput({ env: { RUN: "1" } }));
      const restarting = yield* Deferred.make<void>();
      const release = yield* Deferred.make<void>();
      let snapshots = 0;
      // Streams of one terminal are told in turn, so stalling this one keeps the start from the next.
      yield* manager.observeStream(target, (event) =>
        event.type === "snapshot" && ++snapshots === 2
          ? Deferred.succeed(restarting, undefined).pipe(Effect.andThen(Deferred.await(release)))
          : Effect.void,
      );
      const events: Array<TerminalAttachStreamEvent["type"]> = [];
      const closed = yield* Deferred.make<void>();
      yield* manager.observeStream(target, (event) =>
        Effect.sync(() => events.push(event.type)).pipe(
          Effect.andThen(() =>
            event.type === "closed" ? Deferred.succeed(closed, undefined) : Effect.void,
          ),
        ),
      );

      const cancelled = yield* manager
        .open(openInput({ env: { RUN: "2" } }), { closeOnInterrupt: true })
        .pipe(Effect.forkScoped);
      yield* Deferred.await(restarting);
      yield* Fiber.interrupt(cancelled);
      yield* Deferred.succeed(release, undefined);
      yield* Deferred.await(closed);

      expect(events).toEqual(["snapshot", "closed"]);
    }),
  );

  it.effect("drains a surviving shell past a subscriber that left while stalled on its start", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const starting = yield* Deferred.make<void>();
      const leave = yield* manager.subscribe((event) =>
        event.type === "started"
          ? Deferred.succeed(starting, undefined).pipe(Effect.andThen(Effect.never))
          : Effect.void,
      );
      const output = yield* Deferred.make<string>();
      yield* manager.subscribe((event) =>
        event.type === "output"
          ? Deferred.succeed(output, event.data).pipe(Effect.asVoid)
          : Effect.void,
      );
      const opening = yield* manager.open(openInput()).pipe(Effect.forkScoped);
      yield* Deferred.await(starting);
      yield* Fiber.interrupt(opening);
      leave();

      ptyAdapter.processes[0]!.emitData("still here\n");
      expect(yield* Deferred.await(output)).toBe("still here\n");
    }),
  );

  it.effect("stops waiting for one of a listener's two subscriptions once it leaves", () =>
    Effect.gen(function* () {
      const { manager } = yield* createManager();
      const starting = yield* Deferred.make<void>();
      const starts = { count: 0 };
      const listener = (event: TerminalEvent) =>
        event.type === "started" && ++starts.count === 1
          ? Deferred.succeed(starting, undefined).pipe(Effect.andThen(Effect.never))
          : Effect.void;
      const leave = yield* manager.subscribe(listener);
      yield* manager.subscribe(listener);
      const heard: Array<TerminalEvent["type"]> = [];
      yield* manager.subscribe((event) => Effect.sync(() => heard.push(event.type)));
      const opening = yield* manager.open(openInput()).pipe(Effect.forkScoped);
      yield* Deferred.await(starting);
      leave();
      yield* Fiber.join(opening);

      expect(heard).toContain("started");
      expect(starts.count).toBe(2);
    }),
  );

  it.effect("closes a cancelled open's failed start past a subscriber stalled on its error", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      ptyAdapter.spawnFailures.push(new Error("forkpty(3) failed."));
      const failing = yield* Deferred.make<void>();
      yield* manager.subscribe((event) =>
        event.type === "error"
          ? Deferred.succeed(failing, undefined).pipe(Effect.andThen(Effect.never))
          : Effect.void,
      );
      const cancelled = yield* manager
        .open(openInput(), { closeOnInterrupt: true })
        .pipe(Effect.forkScoped);
      yield* Deferred.await(failing);
      yield* Fiber.interrupt(cancelled);

      expect(yield* manager.listMetadata).toEqual([]);
    }),
  );

  it.effect("never tells a reopened terminal's subscribers a closed start's delayed error", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      ptyAdapter.spawnFailures.push(new Error("forkpty(3) failed."));
      const failing = yield* Deferred.make<void>();
      const release = yield* Deferred.make<void>();
      yield* manager.subscribe((event) =>
        event.type === "error"
          ? Deferred.succeed(failing, undefined).pipe(Effect.andThen(Deferred.await(release)))
          : Effect.void,
      );
      const heard: Array<TerminalEvent["type"]> = [];
      yield* manager.subscribe((event) => Effect.sync(() => heard.push(event.type)));
      const cancelled = yield* manager
        .open(openInput(), { closeOnInterrupt: true })
        .pipe(Effect.forkScoped);
      yield* Deferred.await(failing);
      yield* Fiber.interrupt(cancelled);
      yield* manager.open(openInput());
      yield* Deferred.succeed(release, undefined);

      expect(heard.filter((type) => type !== "activity")).toEqual(["closed", "started"]);
    }),
  );

  it.effect("tells subscribers a failed start's error though it was evicted at once", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager(5, { maxRetainedInactiveSessions: 0 });
      ptyAdapter.spawnFailures.push(new Error("forkpty(3) failed."));
      const heard: Array<TerminalEvent["type"]> = [];
      yield* manager.subscribe((event) => Effect.sync(() => heard.push(event.type)));
      yield* Effect.exit(manager.open(openInput()));

      expect(heard).toContain("error");
    }),
  );

  it.effect.each([
    "reopened and closed",
    "closed",
    "closed with its thread",
    "deleted with its thread",
  ] as const)(
    "never tells subscribers an evicted failed start's delayed error once its terminal is %s",
    (sequel) =>
      Effect.gen(function* () {
        const { manager, ptyAdapter } = yield* createManager(5, { maxRetainedInactiveSessions: 0 });
        ptyAdapter.spawnFailures.push(new Error("forkpty(3) failed."));
        const failing = yield* Deferred.make<void>();
        const release = yield* Deferred.make<void>();
        yield* manager.subscribe((event) =>
          event.type === "error"
            ? Deferred.succeed(failing, undefined).pipe(Effect.andThen(Deferred.await(release)))
            : Effect.void,
        );
        const heard: Array<TerminalEvent["type"]> = [];
        yield* manager.subscribe((event) => Effect.sync(() => heard.push(event.type)));
        const failed = yield* manager.open(openInput()).pipe(Effect.forkScoped);
        yield* Deferred.await(failing);
        yield* Fiber.interrupt(failed);
        expect(yield* manager.listMetadata).toEqual([]);
        if (sequel === "reopened and closed") yield* manager.open(openInput());
        yield* manager.close(
          sequel === "closed with its thread"
            ? { threadId: "thread-1" }
            : sequel === "deleted with its thread"
              ? { threadId: "thread-1", deleteHistory: true }
              : { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID },
        );
        yield* Deferred.succeed(release, undefined);

        expect(heard.filter((type) => type !== "activity")).toEqual(
          sequel === "reopened and closed" ? ["started", "closed"] : [],
        );
      }),
  );

  it.effect.each([
    { verdict: "allowed", close: "closed" },
    { verdict: "allowed", close: "deleted with authorization" },
    { verdict: "refused", close: "closed" },
    { verdict: "refused", close: "deleted with authorization" },
  ] as const)(
    "keeps an evicted failed start's error $verdict late from a stream once its thread is $close",
    ({ verdict, close }) =>
      Effect.gen(function* () {
        const { manager, ptyAdapter } = yield* createManager(5, { maxRetainedInactiveSessions: 0 });
        const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
        const held = { armed: false };
        const authorizing = yield* Deferred.make<void>();
        const release = yield* Deferred.make<void>();
        // Whatever the stream hears next ends the test: the reopened shell, or the stale start.
        const heardNext = yield* Deferred.make<void>();
        const events: Array<readonly [TerminalAttachStreamEvent["type"], boolean]> = [];
        yield* manager.open(openInput());
        yield* manager.observeStream(
          target,
          (event, final) =>
            Effect.sync(() => events.push([event.type, final === true])).pipe(
              Effect.andThen(() =>
                events.length > 2 ? Deferred.succeed(heardNext, undefined) : Effect.void,
              ),
            ),
          undefined,
          () => {
            if (!held.armed) return Effect.void;
            held.armed = false;
            return Deferred.succeed(authorizing, undefined).pipe(
              Effect.andThen(Deferred.await(release)),
              Effect.andThen(verdict === "allowed" ? Effect.void : Effect.fail("refused" as const)),
            );
          },
        );
        yield* manager.close(target);
        ptyAdapter.spawnFailures.push(new Error("forkpty(3) failed."));
        held.armed = true;
        const failed = yield* manager.open(openInput()).pipe(Effect.forkScoped);
        yield* Deferred.await(authorizing);
        yield* Fiber.interrupt(failed);
        expect(yield* manager.listMetadata).toEqual([]);
        yield* close === "closed"
          ? manager.close({ threadId: "thread-1" })
          : manager.close({ threadId: "thread-1", deleteHistory: true }, () => Effect.void);
        yield* Deferred.succeed(release, undefined);
        yield* manager.open(openInput());
        yield* Deferred.await(heardNext);
        expect(events).toEqual([
          ["snapshot", false],
          ["closed", false],
          ["snapshot", false],
        ]);
      }),
  );

  it.effect.each(["closeOnSettle", "closeIdle"] as const)(
    "%s announces past a subscriber that never returns",
    (method) =>
      Effect.gen(function* () {
        const { manager } = yield* createManager(5, {
          subprocessPollIntervalMs: 60_000,
          subprocessInspector: () =>
            Effect.succeed({ hasRunningSubprocess: false, childCommand: null, processIds: [] }),
        });
        yield* manager.open(openInput({ stopOnSettle: true }));
        const stalled = yield* Deferred.make<void>();
        yield* manager.subscribe((event) =>
          event.type === "closed"
            ? Deferred.succeed(stalled, undefined).pipe(Effect.andThen(Effect.never))
            : Effect.void,
        );
        const closed = yield* Deferred.make<void>();
        yield* manager.subscribe((event) =>
          event.type === "closed"
            ? Deferred.succeed(closed, undefined).pipe(Effect.asVoid)
            : Effect.void,
        );
        const closing = yield* manager[method]({ threadId: "thread-1" }).pipe(Effect.forkScoped);
        yield* Deferred.await(stalled);
        yield* Fiber.interrupt(closing);

        expect(yield* Deferred.isDone(closed)).toBe(true);
      }),
  );

  it.effect("settles a thread without waiting on a subscriber that never returns", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager(5, {
        subprocessPollIntervalMs: 60_000,
        subprocessInspector: () =>
          Effect.succeed({ hasRunningSubprocess: false, childCommand: null, processIds: [] }),
      });
      yield* manager.open(openInput({ terminalId: "action", stopOnSettle: true }));
      yield* manager.open(openInput({ terminalId: "idle" }));
      yield* manager.subscribe((event) => (event.type === "closed" ? Effect.never : Effect.void));
      const closed = new Set<string>();
      yield* manager.subscribe((event) =>
        event.type === "closed" ? Effect.sync(() => closed.add(event.terminalId)) : Effect.void,
      );

      yield* manager.closeOnSettle({ threadId: "thread-1" });

      expect(ptyAdapter.processes.map((process) => process.killed)).toEqual([true, true]);
      expect([...closed].toSorted()).toEqual(["action", "idle"]);
    }),
  );

  it.effect("a cancelled open leaves a terminal it did not start running", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      yield* manager.open(openInput());
      const authorizing = yield* Deferred.make<void>();
      const cancelled = yield* manager
        .open(openInput(), {
          closeOnInterrupt: true,
          authorize: () =>
            Deferred.succeed(authorizing, undefined).pipe(Effect.andThen(Effect.never)),
        })
        .pipe(Effect.forkScoped);
      yield* Deferred.await(authorizing);
      yield* Fiber.interrupt(cancelled);

      expect(ptyAdapter.processes.map((process) => process.killed)).toEqual([false]);
      expect((yield* manager.listMetadata).map(({ status }) => status)).toEqual(["running"]);
    }),
  );

  it.effect("closes an idle terminal on its own check, not after another terminal's", () =>
    Effect.gen(function* () {
      const ptyAdapter = new FakePtyAdapter();
      // A shell can start a command without input or output, which only its own check sees: here
      // the first starts one, if it is still open, while the second is checked.
      let commandStarted = false;
      const { manager } = yield* createManager(5, {
        ptyAdapter,
        subprocessPollIntervalMs: 60_000,
        subprocessInspector: (pid) =>
          Effect.sync(() => {
            const [first, second] = ptyAdapter.processes;
            if (pid === second!.pid && !first!.killed) commandStarted = true;
            return { hasRunningSubprocess: false, childCommand: null, processIds: [] };
          }),
      });
      yield* manager.open(openInput({ terminalId: "first" }));
      yield* manager.open(openInput({ terminalId: "second" }));

      yield* manager.closeIdle({ threadId: "thread-1" });

      expect(commandStarted && ptyAdapter.processes[0]!.killed).toBe(false);
    }),
  );

  it.effect("reads the process table again for each idle terminal it checks", () =>
    Effect.gen(function* () {
      const ptyAdapter = new FakePtyAdapter();
      // The second shell starts a command, without input or output, once the first has closed.
      const { manager } = yield* createManager(5, {
        ptyAdapter,
        subprocessPollIntervalMs: 60_000,
        processTable: Effect.sync(() => {
          const [first, second] = ptyAdapter.processes;
          return first?.killed && second ? [{ pid: 4242, ppid: second.pid, name: "node" }] : [];
        }),
      });
      yield* manager.open(openInput({ terminalId: "first" }));
      yield* manager.open(openInput({ terminalId: "second" }));

      yield* manager.closeIdle({ threadId: "thread-1" });

      expect(ptyAdapter.processes.map((process) => process.killed)).toEqual([true, false]);
    }),
  );

  it.effect("keeps a delayed thread close from a reopened terminal's new subscribers", () =>
    Effect.gen(function* () {
      const { manager } = yield* createManager();
      yield* manager.open(openInput({ terminalId: "a" }));
      yield* manager.open(openInput({ terminalId: "b" }));
      const announcing = yield* Deferred.make<void>();
      const resume = yield* Deferred.make<void>();
      const announcedB = yield* Deferred.make<void>();
      yield* manager.subscribe((event) =>
        event.type !== "closed"
          ? Effect.void
          : event.terminalId === "a"
            ? Deferred.succeed(announcing, undefined).pipe(Effect.andThen(Deferred.await(resume)))
            : Deferred.succeed(announcedB, undefined).pipe(Effect.asVoid),
      );
      const closing = yield* manager.close({ threadId: "thread-1" }).pipe(Effect.forkScoped);
      yield* Deferred.await(announcing);
      yield* Fiber.interrupt(closing);

      yield* manager.open(openInput({ terminalId: "b" }));
      const closedAfter: Array<string> = [];
      yield* manager.subscribe((event) =>
        Effect.sync(() => {
          if (event.type === "closed") closedAfter.push(event.terminalId);
        }),
      );
      yield* Deferred.succeed(resume, undefined);
      yield* Deferred.await(announcedB);

      expect(closedAfter).toEqual([]);
    }),
  );

  it.effect("never saves a history it is about to delete", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      let historyWrites = 0;
      const counted = FileSystem.FileSystem.of({
        ...fs,
        writeFileString: (filePath, data, options) => {
          if (filePath.endsWith(".log")) historyWrites += 1;
          return fs.writeFileString(filePath, data, options);
        },
      });
      const { manager, baseDir } = yield* createManager().pipe(
        Effect.provideService(FileSystem.FileSystem, counted),
      );
      const here = openInput({ cwd: process.cwd() });
      const allowAll = () => Effect.void;

      for (const authorize of [undefined, allowAll]) {
        for (const terminalId of [DEFAULT_TERMINAL_ID, undefined]) {
          yield* manager.open(here);
          historyWrites = 0;
          yield* manager.close(
            { threadId: "thread-1", ...(terminalId ? { terminalId } : {}), deleteHistory: true },
            authorize,
          );
          expect(historyWrites).toBe(0);
        }
      }

      // Moving a live terminal to another folder starts its history over.
      yield* manager.open(here);
      historyWrites = 0;
      yield* manager.open(openInput({ cwd: baseDir }));
      expect(historyWrites).toBe(0);
    }),
  );

  it.effect(
    "never deletes or records over a history that appears once its reset was authorized",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const { manager, ptyAdapter, baseDir, logsDir } = yield* createManager();
        const here = yield* fs.realPath(process.cwd());
        const olderCopy = path.join(logsDir, `terminal_${Base64Url.encode("thread-1")}.log`);
        // Allows everything; once it has seen only the histories here, one from elsewhere moves in.
        const thenWriteOlderCopy = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
          terminals.every((terminal) => terminal?.cwd === here)
            ? fs.writeFileString(olderCopy, "elsewhere\n").pipe(Effect.orDie)
            : Effect.void;

        // Starting over elsewhere.
        yield* manager.open(openInput({ cwd: process.cwd() }));
        ptyAdapter.processes[0]!.emitData("here\n");
        yield* manager.close({ threadId: "thread-1" });
        yield* manager.open(openInput({ cwd: baseDir }), { authorize: thenWriteOlderCopy });
        expect(yield* fs.readDirectory(logsDir)).toEqual([path.basename(olderCopy)]);
        yield* manager.close({ threadId: "thread-1" });

        // Moving a live terminal elsewhere.
        yield* manager.open(openInput({ cwd: process.cwd() }));
        ptyAdapter.processes.at(-1)!.emitData("here\n");
        expect(yield* fs.exists(olderCopy)).toBe(false);
        yield* manager.open(openInput({ cwd: baseDir }), { authorize: thenWriteOlderCopy });
        expect(yield* fs.readDirectory(logsDir)).toEqual([path.basename(olderCopy)]);
      }),
  );

  it.effect(
    "never deletes history written elsewhere for a collaborator, live or starting over",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const { manager, ptyAdapter, baseDir, logsDir } = yield* createManager();
        const here = yield* fs.realPath(process.cwd());
        const onlyHere = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
          terminals.every((terminal) => terminal?.cwd === here)
            ? Effect.void
            : Effect.fail("refused" as const);
        const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };

        // A copy under an older name, recorded in another folder, beside a live session here.
        yield* manager.open(openInput({ cwd: process.cwd() }));
        const elsewhere = yield* fs.realPath(baseDir);
        const info = yield* fs.stat(elsewhere);
        const olderCopy = path.join(logsDir, `terminal_${Base64Url.encode("thread-1")}`);
        yield* fs.writeFileString(`${olderCopy}.log`, "elsewhere\n");
        yield* fs.writeFileString(
          `${olderCopy}.cwd`,
          JSON.stringify({
            cwd: elsewhere,
            worktreePath: null,
            identity: `${info.dev}:${Option.getOrElse(info.ino, () => "")}/`,
          }),
        );
        expect(
          yield* manager.close({ ...target, deleteHistory: true }, onlyHere).pipe(Effect.flip),
        ).toBe("refused");
        expect(yield* fs.exists(`${olderCopy}.log`)).toBe(true);
        yield* manager.close({ ...target, deleteHistory: true });

        // Opening here starts the history over, deleting the one written elsewhere.
        yield* manager.open(openInput({ cwd: baseDir }));
        ptyAdapter.processes.at(-1)!.emitData("elsewhere\n");
        yield* manager.close({ threadId: "thread-1" });
        const historyFiles = yield* fs.readDirectory(logsDir);
        expect(
          yield* manager
            .open(openInput({ cwd: process.cwd() }), { authorize: onlyHere })
            .pipe(Effect.flip),
        ).toBe("refused");
        expect(yield* fs.readDirectory(logsDir)).toEqual(historyFiles);
      }),
  );

  it.effect(
    "never deletes history written elsewhere when a collaborator moves a live terminal",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const { manager, ptyAdapter, baseDir, logsDir } = yield* createManager();
        const shared = path.join(baseDir, "shared");
        const elsewhere = path.join(baseDir, "elsewhere");
        yield* fs.makeDirectory(path.join(shared, "a"), { recursive: true });
        yield* fs.makeDirectory(path.join(shared, "b"));
        yield* fs.makeDirectory(elsewhere);
        const sharedReal = yield* fs.realPath(shared);
        const insideShared = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
          terminals.every((terminal) => terminal?.cwd.startsWith(`${sharedReal}${path.sep}`))
            ? Effect.void
            : Effect.fail("refused" as const);

        // A live session inside the share, beside a copy under an older name recorded elsewhere.
        yield* manager.open(
          openInput({ cwd: path.join(shared, "a"), terminalId: DEFAULT_TERMINAL_ID }),
        );
        const elsewhereReal = yield* fs.realPath(elsewhere);
        const info = yield* fs.stat(elsewhereReal);
        const olderCopy = path.join(logsDir, `terminal_${Base64Url.encode("thread-1")}`);
        yield* fs.writeFileString(`${olderCopy}.log`, "elsewhere\n");
        yield* fs.writeFileString(
          `${olderCopy}.cwd`,
          JSON.stringify({
            cwd: elsewhereReal,
            worktreePath: null,
            identity: `${info.dev}:${Option.getOrElse(info.ino, () => "")}/`,
          }),
        );

        // Moving it to another folder of the share would start its history over.
        expect(
          yield* manager
            .open(openInput({ cwd: path.join(shared, "b"), terminalId: DEFAULT_TERMINAL_ID }), {
              authorize: insideShared,
            })
            .pipe(Effect.flip),
        ).toBe("refused");
        expect(yield* fs.readFileString(`${olderCopy}.log`)).toBe("elsewhere\n");
        expect(ptyAdapter.processes).toHaveLength(1);
        expect(ptyAdapter.processes[0]!.killed).toBe(false);
      }),
  );

  it.effect("neither replays nor locates a terminal whose checkout cannot be resolved", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter, baseDir } = yield* createManager();
      const input = openInput({ worktreePath: `${baseDir}/missing` });
      yield* manager.open(input);
      const seen: Array<unknown> = [];
      yield* manager.clear({ threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID }, (terminals) =>
        Effect.sync(() => seen.push(...terminals)),
      );
      expect(seen).toEqual([null]);
      ptyAdapter.processes[0]!.emitData("unplaced\n");
      yield* manager.close({ threadId: "thread-1" });
      expect((yield* manager.open(input)).history).toBe("");
    }),
  );

  it.effect("opens nothing when its authorization refuses the session it reaches", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const { manager, ptyAdapter, baseDir } = yield* createManager();
      yield* manager.open(openInput({ cwd: process.cwd() }));
      ptyAdapter.processes[0]!.emitData("kept\n");
      const seen: Array<ReadonlyArray<string>> = [];
      const refuse = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) => {
        seen.push(terminals.map((terminal) => terminal?.cwd ?? ""));
        return Effect.fail("refused" as const);
      };

      const refused = yield* manager
        .open(openInput({ cwd: baseDir, cols: 120 }), { authorize: refuse })
        .pipe(Effect.flip);
      expect(refused).toBe("refused");
      expect(seen).toEqual([[yield* fs.realPath(process.cwd()), yield* fs.realPath(baseDir)]]);
      expect(ptyAdapter.processes).toHaveLength(1);
      expect(ptyAdapter.processes[0]!.resizeCalls).toEqual([]);
      expect((yield* manager.open(openInput({ cwd: process.cwd() }))).history).toBe("kept\n");
    }),
  );

  it.effect("attaches to or observes a terminal only once its authorization accepts it", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      yield* manager.open(openInput({ cwd: process.cwd() }));
      const pty = ptyAdapter.processes[0]!;
      const resizesBefore = pty.resizeCalls.length;
      const refuse = () => Effect.fail("refused" as const);
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };

      const attached = yield* manager
        .attachStream(
          { ...target, cwd: process.cwd(), cols: 40, rows: 10 },
          () => Effect.void,
          undefined,
          "viewer",
          refuse,
        )
        .pipe(Effect.flip);
      expect(attached).toBe("refused");
      expect(pty.resizeCalls).toHaveLength(resizesBefore);
      expect(
        yield* manager
          .observeStream(target, () => Effect.void, undefined, refuse)
          .pipe(Effect.flip),
      ).toBe("refused");
    }),
  );

  it.effect("ends a confined stream as closed when its terminal starts or fails elsewhere", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const { manager, ptyAdapter, baseDir } = yield* createManager();
      const here = yield* fs.realPath(process.cwd());
      const onlyHere = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
        terminals.every((terminal) => terminal?.cwd === here)
          ? Effect.void
          : Effect.fail("refused" as const);
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      yield* manager.open(openInput({ cwd: process.cwd() }));
      const events: Array<TerminalAttachStreamEvent> = [];
      yield* manager.attachStream(
        { ...target, cwd: process.cwd() },
        (event) => Effect.sync(() => events.push(event)),
        undefined,
        "viewer",
        onlyHere,
      );

      ptyAdapter.spawnFailures.push(new Error("spawn /private/shell failed"));
      yield* Effect.exit(manager.open(openInput({ cwd: baseDir })));
      yield* manager.open(openInput({ cwd: baseDir }));
      ptyAdapter.processes.at(-1)!.emitData("elsewhere\n");

      expect(events.map((event) => event.type)).not.toContain("error");
      expect(events.filter((event) => event.type === "snapshot")).toHaveLength(1);
      expect(events.at(-1)).toEqual({ type: "closed", ...target });
    }),
  );

  it.effect("never shows a stream output its terminal printed before it closed and restarted", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter, baseDir } = yield* createManager();
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      const isOld = (event: TerminalEvent | TerminalAttachStreamEvent) =>
        event.type === "output" && event.data === "old\n";
      yield* manager.open(openInput({ cwd: process.cwd() }));
      const publishing = yield* Deferred.make<void>();
      const resume = yield* Deferred.make<void>();
      yield* manager.observeStream(target, (event) =>
        isOld(event)
          ? Deferred.succeed(publishing, undefined).pipe(Effect.andThen(Deferred.await(resume)))
          : Effect.void,
      );
      const published = yield* Deferred.make<void>();
      yield* manager.subscribe((event) =>
        isOld(event) ? Deferred.succeed(published, undefined).pipe(Effect.asVoid) : Effect.void,
      );
      // Attached before, so the old output reaches it and only its start can set it aside.
      const watched: Array<TerminalAttachStreamEvent> = [];
      yield* manager.observeStream(target, (event) => Effect.sync(() => watched.push(event)));
      ptyAdapter.processes[0]!.emitData("old\n");
      yield* Deferred.await(publishing);

      yield* manager.close({ threadId: "thread-1" });
      yield* manager.open(openInput({ cwd: baseDir }));
      const events: Array<TerminalAttachStreamEvent> = [];
      yield* manager.observeStream(target, (event) => Effect.sync(() => events.push(event)));
      yield* Deferred.succeed(resume, undefined);
      yield* Deferred.await(published);

      expect(events.map((event) => event.type)).toEqual(["snapshot"]);
      expect(watched.map((event) => event.type)).toEqual(["snapshot", "closed", "snapshot"]);
    }),
  );

  it.effect("keeps a restarted shell's output that arrives while an older drain finishes", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const isOutput = (data: string) => (event: TerminalEvent) =>
        event.type === "output" && event.data === data;
      const held = (data: string) =>
        Effect.all([Deferred.make<void>(), Deferred.make<void>()]).pipe(
          Effect.tap(([publishing, resume]) =>
            manager.subscribe((event) =>
              isOutput(data)(event)
                ? Deferred.succeed(publishing, undefined).pipe(
                    Effect.andThen(Deferred.await(resume)),
                  )
                : Effect.void,
            ),
          ),
        );
      const published: Array<TerminalEvent> = [];
      yield* manager.subscribe((event) => Effect.sync(() => published.push(event)));
      const [oldPublishing, oldResume] = yield* held("old\n");
      const [newPublishing, newResume] = yield* held("new\n");
      const exited = yield* Deferred.make<void>();
      yield* manager.subscribe((event) =>
        event.type === "exited"
          ? Deferred.succeed(exited, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );

      yield* manager.open(openInput({ env: { RUN: "1" } }));
      ptyAdapter.processes[0]!.emitData("old\n");
      yield* Deferred.await(oldPublishing);
      // Same session, next generation, while the first shell's drain is still publishing.
      yield* manager.open(openInput({ env: { RUN: "2" } }));
      const restarted = ptyAdapter.processes[1]!;
      restarted.emitData("new\n");
      yield* Deferred.await(newPublishing);
      restarted.emitData("more\n");

      yield* Deferred.succeed(oldResume, undefined);
      yield* Effect.yieldNow;
      yield* Deferred.succeed(newResume, undefined);
      restarted.emitExit({ exitCode: 0, signal: 0 });
      yield* Deferred.await(exited);

      expect(published.flatMap((event) => (event.type === "output" ? [event.data] : []))).toContain(
        "more\n",
      );
    }),
  );

  it.effect("ends a refused attach stream and gives its viewer's grid back", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const { manager, ptyAdapter, baseDir } = yield* createManager();
      const here = yield* fs.realPath(process.cwd());
      const onlyHere = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) =>
        terminals.every((terminal) => terminal?.cwd === here)
          ? Effect.void
          : Effect.fail("refused" as const);
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      yield* manager.open(openInput({ cwd: process.cwd() }));
      const attached = yield* Deferred.make<void>();
      const collecting = yield* manager
        .attachOutputStream(
          { ...target, cwd: process.cwd(), cols: 40, rows: 10 },
          "viewer",
          onlyHere,
        )
        .pipe(
          Stream.tap(() => Deferred.succeed(attached, undefined)),
          Stream.runCollect,
          Effect.forkScoped,
        );
      yield* Deferred.await(attached);

      yield* manager.open(openInput({ cwd: baseDir }));
      const events = Array.from(yield* Fiber.join(collecting));
      expect(events.at(-1)).toEqual({ type: "closed", ...target });

      yield* manager.open(openInput({ cwd: baseDir, cols: 120, rows: 30 }));
      expect(ptyAdapter.processes.at(-1)!.resizeCalls.at(-1)).toEqual({ cols: 120, rows: 30 });
    }),
  );

  it.effect("writes, resizes and clears only once its authorization accepts the session", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter, getEvents } = yield* createManager();
      yield* manager.open(openInput({ cwd: process.cwd() }));
      const pty = ptyAdapter.processes[0]!;
      const resizesBefore = pty.resizeCalls.length;
      const seen: Array<ReadonlyArray<string>> = [];
      const refuse = (terminals: ReadonlyArray<{ readonly cwd: string } | null>) => {
        seen.push(terminals.map((terminal) => terminal?.cwd ?? ""));
        return Effect.fail("refused" as const);
      };
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };

      expect(
        yield* manager.write({ ...target, data: "ls\r" }, undefined, refuse).pipe(Effect.flip),
      ).toBe("refused");
      expect(
        yield* manager
          .resize({ ...target, cols: 120, rows: 40 }, undefined, refuse)
          .pipe(Effect.flip),
      ).toBe("refused");
      expect(yield* manager.clear(target, refuse).pipe(Effect.flip)).toBe("refused");
      expect(seen).toEqual([[process.cwd()], [process.cwd()], [process.cwd()]]);
      expect(pty.writes).toEqual([]);
      expect(pty.resizeCalls).toHaveLength(resizesBefore);
      expect((yield* getEvents).some((event) => event.type === "cleared")).toBe(false);

      yield* manager.write({ ...target, data: "ls\r" }, undefined, () => Effect.void);
      expect(pty.writes).toEqual(["ls\r"]);
    }),
  );

  it.effect("refuses a write whose terminal was reopened elsewhere while it was authorized", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter, baseDir } = yield* createManager();
      yield* manager.open(openInput({ cwd: process.cwd() }));
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      const error = yield* manager
        .write({ ...target, data: "secret\r" }, undefined, () =>
          manager.open(openInput({ cwd: baseDir })).pipe(Effect.asVoid),
        )
        .pipe(Effect.flip);

      expect(error._tag).toBe("TerminalProcessChangedError");
      expect(ptyAdapter.processes).toHaveLength(2);
      expect(ptyAdapter.processes.map((pty) => pty.writes)).toEqual([[], []]);
    }),
  );

  it.effect("keeps attach streams live when a terminal id is closed and reopened", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const attachEvents = yield* Ref.make<ReadonlyArray<TerminalAttachStreamEvent>>([]);
      const unsubscribe = yield* manager.attachStream(openInput(), (event) =>
        Ref.update(attachEvents, (events) => [...events, event]),
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));

      yield* manager.close({
        threadId: "thread-1",
        terminalId: DEFAULT_TERMINAL_ID,
        deleteHistory: true,
      });
      yield* manager.open(openInput());

      const events = yield* Ref.get(attachEvents);
      expect(events.map((event) => event.type)).toEqual(["snapshot", "closed", "snapshot"]);
      expect(
        events.filter((event) => event.type === "snapshot").map((event) => event.snapshot.status),
      ).toEqual(["running", "running"]);
      expect(ptyAdapter.spawnInputs).toHaveLength(2);
    }),
  );

  // Which client owns the shared PTY size is left open by the issue, so this only asserts
  // that every attached renderer is told the grid the PTY actually has.
  it.effect("tells every attached stream the shared PTY size when attaches disagree", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const wideEvents: TerminalAttachStreamEvent[] = [];
      const narrowEvents: TerminalAttachStreamEvent[] = [];
      const stopWide = yield* manager.attachStream(openInput({ cols: 130, rows: 15 }), (event) =>
        Effect.sync(() => {
          wideEvents.push(event);
        }),
      );
      yield* Effect.addFinalizer(() => Effect.sync(stopWide));
      const stopNarrow = yield* manager.attachStream(openInput({ cols: 54, rows: 15 }), (event) =>
        Effect.sync(() => {
          narrowEvents.push(event);
        }),
      );
      yield* Effect.addFinalizer(() => Effect.sync(stopNarrow));

      const spawned = ptyAdapter.spawnInputs[0]!;
      const ptySize = ptyAdapter.processes[0]!.resizeCalls.at(-1) ?? {
        cols: spawned.cols,
        rows: spawned.rows,
      };
      const lastReportedSize = (events: ReadonlyArray<TerminalAttachStreamEvent>) => {
        for (const event of events.toReversed()) {
          const source: Record<string, unknown> =
            event.type === "snapshot" ? event.snapshot : event;
          if (typeof source.cols === "number" && typeof source.rows === "number") {
            return { cols: source.cols, rows: source.rows };
          }
        }
        return null;
      };

      expect({
        wide: lastReportedSize(wideEvents),
        narrow: lastReportedSize(narrowEvents),
      }).toEqual({ wide: ptySize, narrow: ptySize });
    }),
  );

  it.effect("gives the PTY back to the remaining viewer when the narrowest one detaches", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const restored = yield* Deferred.make<void>();
      const stopWide = yield* manager.attachStream(
        openInput({ cols: 130, rows: 15 }),
        (event) =>
          event.type === "activity" && event.cols === 130 && event.rows === 15
            ? Deferred.succeed(restored, undefined).pipe(Effect.asVoid)
            : Effect.void,
        undefined,
        "wide",
      );
      yield* Effect.addFinalizer(() => Effect.sync(stopWide));
      const stopNarrow = yield* manager.attachStream(
        openInput({ cols: 54, rows: 15 }),
        () => Effect.void,
        undefined,
        "narrow",
      );
      const process = ptyAdapter.processes[0]!;

      yield* manager.resize(
        { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID, cols: 80, rows: 12 },
        "narrow",
      );
      // A resize from a client with no attached stream cannot override attached viewers.
      yield* manager.resize({
        threadId: "thread-1",
        terminalId: DEFAULT_TERMINAL_ID,
        cols: 200,
        rows: 50,
      });
      expect(process.resizeCalls.at(-1)).toEqual({ cols: 80, rows: 12 });

      stopNarrow();
      yield* Deferred.await(restored);
      expect(process.resizeCalls.at(-1)).toEqual({ cols: 130, rows: 15 });
    }),
  );

  // Every attached renderer answers the same query; a second DECRQM answer breaks Vim's input.
  it.effect("lets one attached viewer answer terminal queries on a shared PTY", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const attach = (terminalId: string, viewerId: string) =>
        manager.attachStream(openInput({ terminalId }), () => Effect.void, undefined, viewerId);
      const stopFirst = yield* attach(DEFAULT_TERMINAL_ID, "first");
      const stopSecond = yield* attach(DEFAULT_TERMINAL_ID, "second");
      const stopOther = yield* attach("other", "second");
      yield* Effect.addFinalizer(() => Effect.sync(() => (stopSecond(), stopOther())));
      const [shared, other] = ptyAdapter.processes;
      const modeReply = "\x1b[?12;2$y";
      const write = (terminalId: string, viewerId: string, data: string, reply?: boolean) =>
        manager.write(
          { threadId: "thread-1", terminalId, data, ...(reply ? { reply } : {}) },
          viewerId,
        );

      yield* write(DEFAULT_TERMINAL_ID, "first", modeReply, true);
      yield* write(DEFAULT_TERMINAL_ID, "second", modeReply, true);
      yield* write(DEFAULT_TERMINAL_ID, "second", "iHELLO");
      yield* write("other", "second", modeReply, true);
      expect(shared!.writes).toEqual([modeReply, "iHELLO"]);
      expect(other!.writes).toEqual([modeReply]);

      stopFirst();
      yield* write(DEFAULT_TERMINAL_ID, "first", modeReply, true);
      yield* write(DEFAULT_TERMINAL_ID, "second", modeReply, true);
      yield* write(DEFAULT_TERMINAL_ID, "first", modeReply, true);
      expect(shared!.writes).toEqual([modeReply, "iHELLO", modeReply]);
    }),
  );

  // Unanswered, PowerShell reads the commands typed later as the answer.
  it.effect("answers PowerShell's cursor query only while no viewer is attached", () =>
    Effect.gen(function* () {
      let programRuns = false;
      const programSeen = yield* Deferred.make<void>();
      const { logsDir, manager, ptyAdapter } = yield* createManager(5, {
        shellResolver: () => "/usr/bin/pwsh",
        processTable: Effect.suspend(() =>
          programRuns
            ? Effect.as(Deferred.succeed(programSeen, undefined), [
                { pid: 2, ppid: 9000, name: "pwsh" },
              ])
            : Effect.succeed([]),
        ),
      }).pipe(Effect.provide(layerWithHostPlatform("linux")));
      const fs = yield* FileSystem.FileSystem;
      const historyPath = yield* historyLogPath(logsDir);
      yield* fs.writeFileString(historyPath, "\u001b[32mold\u001b[0m\r\n");
      yield* recordHistoryFolder(historyPath);
      yield* manager.open(openInput({ cols: 10, rows: 5 }));
      const process = ptyAdapter.processes[0]!;
      const writes = yield* Queue.unbounded<string>();
      process.write = (data) => void Queue.offerUnsafe(writes, String(data));
      const emitAndWait = Effect.fnUntraced(function* (data: string) {
        const seen = yield* Deferred.make<void>();
        const stop = yield* manager.subscribe((event) =>
          event.type === "output" && event.data === data
            ? Deferred.succeed(seen, undefined).pipe(Effect.asVoid)
            : Effect.void,
        );
        process.emitData(data);
        yield* Deferred.await(seen).pipe(Effect.ensuring(Effect.sync(stop)));
      });

      yield* emitAndWait("PowerShell 7\r\nPS /a> \u001b[6");
      yield* emitAndWait("n");
      expect(yield* Queue.take(writes)).toBe("\u001b[4;8R");
      // PowerShell redraws typed input with absolute moves; the reading starts after the last one.
      yield* emitAndWait("\u001b[2;8H\u001b[93mx\u001b[0m\r\n日本\r\nPS /a> \u001b[6n");
      expect(yield* Queue.take(writes)).toBe("\u001b[4;8R");

      const stop = yield* manager.attachStream(openInput(), () => Effect.void, undefined, "viewer");
      yield* emitAndWait("\r\nPS /b> \u001b[6n");
      stop();
      yield* emitAndWait("\u001b[?1049h\u001b[6n");
      yield* emitAndWait("\u001b[?1049l\r\nPS /c> \u001b[6n");
      expect(yield* Queue.take(writes)).toBe("\u001b[6;8R");
      programRuns = true;
      yield* emitAndWait("\r\nask \u001b[6n");
      yield* Deferred.await(programSeen);
      yield* Effect.yieldNow;
      expect(yield* Queue.size(writes)).toBe(0);
    }),
  );

  it.effect.each(["complete", "abort", "timeout", "close"] as const)(
    "releases pending terminal input after paste %s",
    (interruption) =>
      Effect.gen(function* () {
        const { manager, ptyAdapter } = yield* createManager();
        yield* manager.open(openInput());
        const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
        const process = ptyAdapter.processes[0]!;
        process.onKill = () => process.emitExit({ exitCode: 0, signal: 0 });
        const endPrefix = TERMINAL_BRACKETED_PASTE_END.slice(0, -1);
        const endSuffix = TERMINAL_BRACKETED_PASTE_END.slice(-1);
        const begin = TERMINAL_BRACKETED_PASTE_START + "partial";
        const writePaste = (data: string, bracketedPaste: TerminalWriteInput["bracketedPaste"]) =>
          manager.write({ ...target, data, ...(bracketedPaste && { bracketedPaste }) }, "paste");
        yield* writePaste(begin, "start");
        const pending = yield* manager
          .write({ ...target, data: "next" }, "typing")
          .pipe(Effect.forkScoped({ startImmediately: true }));
        expect(process.writes).toEqual([begin]);

        if (interruption === "complete") {
          const badEnd = yield* writePaste("incomplete end", "end").pipe(Effect.flip);
          expect(badEnd._tag).toBe("TerminalWriteError");
          expect(process.writes).toEqual([begin]);
          yield* writePaste(endPrefix, "continue");
          yield* writePaste(endSuffix, "end");
        } else if (interruption === "abort") {
          yield* writePaste(TERMINAL_BRACKETED_PASTE_END, "abort");
        } else if (interruption === "timeout") {
          yield* TestClock.adjust("15 seconds");
        } else {
          yield* manager.close(target);
          yield* manager.open(openInput());
          const reopened = ptyAdapter.processes[1]!;
          reopened.onKill = () => reopened.emitExit({ exitCode: 0, signal: 0 });
          expect(reopened.writes).toEqual([]);
        }
        if (interruption === "close") {
          const error = yield* Fiber.join(pending).pipe(Effect.flip);
          expect(error._tag).toBe("TerminalNotRunningError");
          expect(process.writes).toEqual([begin]);
          expect(ptyAdapter.processes[1]!.writes).toEqual([]);
        } else {
          yield* Fiber.join(pending);
          expect(process.writes).toEqual(
            interruption === "complete"
              ? [begin, endPrefix, endSuffix, "next"]
              : [begin, TERMINAL_BRACKETED_PASTE_END, "next"],
          );
        }
        const lateEnd = yield* writePaste(TERMINAL_BRACKETED_PASTE_END, "end").pipe(Effect.exit);
        expect(Exit.isFailure(lateEnd)).toBe(true);
      }).pipe(Effect.provide(TestClock.layer())),
  );

  it.effect.each(["end", "abort", "timeout"] as const)(
    "releases input after a plain split write ends by %s without adding a bracket",
    (finish) =>
      Effect.gen(function* () {
        const { manager, ptyAdapter } = yield* createManager();
        yield* manager.open(openInput());
        const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
        const process = ptyAdapter.processes[0]!;
        process.onKill = () => process.emitExit({ exitCode: 0, signal: 0 });
        yield* manager.write({ ...target, data: "first", plainWrite: "start" }, "paste");
        const pending = yield* manager
          .write({ ...target, data: "typing" }, "other")
          .pipe(Effect.forkScoped({ startImmediately: true }));
        expect(process.writes).toEqual(["first"]);
        if (finish === "timeout") {
          yield* TestClock.adjust("15 seconds");
        } else {
          yield* manager.write(
            { ...target, data: finish === "end" ? "last" : "", plainWrite: finish },
            "paste",
          );
        }
        yield* Fiber.join(pending);
        expect(process.writes).toEqual(
          finish === "end" ? ["first", "last", "typing"] : ["first", "typing"],
        );
      }).pipe(Effect.provide(TestClock.layer())),
  );

  it.effect("checks permission for a write after a pending paste finishes", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0]!;
      process.onKill = () => process.emitExit({ exitCode: 0, signal: 0 });
      yield* manager.write({ ...target, data: "first", plainWrite: "start" }, "paste");
      let permitted = true;
      const canWrite = Effect.sync(() => permitted);
      const pending = yield* manager
        .writeAuthorized({ ...target, data: "guarded" }, canWrite)
        .pipe(Effect.forkScoped({ startImmediately: true }));
      expect(process.writes).toEqual(["first"]);

      permitted = false;
      yield* manager.write({ ...target, data: "last", plainWrite: "end" }, "paste");

      expect(yield* Fiber.join(pending)).toBe(false);
      expect(process.writes).toEqual(["first", "last"]);

      permitted = true;
      expect(yield* manager.writeAuthorized({ ...target, data: "guarded" }, canWrite)).toBe(true);
      expect(process.writes).toEqual(["first", "last", "guarded"]);
    }).pipe(Effect.provide(TestClock.layer())),
  );

  it.effect.each(["raw", "close", "deadline"] as const)(
    "holds a new shell's overlong command until its terminal leaves canonical mode (%s)",
    (outcome) =>
      Effect.gen(function* () {
        const probes = yield* Queue.unbounded<Deferred.Deferred<boolean>>();
        const { manager, ptyAdapter } = yield* createManager(5, {
          canonicalInput: () =>
            Effect.gen(function* () {
              const probe = yield* Deferred.make<boolean>();
              yield* Queue.offer(probes, probe);
              return yield* Deferred.await(probe);
            }),
        });
        yield* manager.open(openInput());
        const target = { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID };
        const process = ptyAdapter.processes[0]!;
        process.onKill = () => process.emitExit({ exitCode: 0, signal: 0 });
        const answerProbe = (canonical: boolean) =>
          Queue.take(probes).pipe(Effect.flatMap((probe) => Deferred.succeed(probe, canonical)));
        const first = `echo ${"x".repeat(5_000)}\r`;
        const second = `echo ${"y".repeat(5_000)}\r`;

        const pending = yield* Effect.all(
          [manager.write({ ...target, data: first }), manager.write({ ...target, data: second })],
          { concurrency: "unbounded" },
        ).pipe(Effect.forkScoped({ startImmediately: true }));
        yield* answerProbe(true);
        process.emitData("Starting shell\n");
        yield* TestClock.adjust("250 millis");
        yield* answerProbe(true);
        yield* TestClock.adjust("10 seconds");
        yield* answerProbe(true);
        yield* manager.write({ ...target, data: "y\r" });
        expect(process.writes).toEqual(["y\r"]);

        if (outcome === "close") {
          yield* manager.close(target);
          const error = yield* Fiber.join(pending).pipe(Effect.flip);
          expect(error._tag).toBe("TerminalNotRunningError");
          expect(process.writes).toEqual(["y\r"]);
          return;
        }
        if (outcome === "deadline") {
          // A shell with no line editor never reads raw: the write fails rather than being cut.
          yield* TestClock.adjust("60 seconds");
          const error = yield* Fiber.join(pending).pipe(Effect.flip);
          expect(error._tag).toBe("TerminalWriteError");
          expect(process.writes).toEqual(["y\r"]);
          // The probe cut off at the deadline was the last one.
          yield* Queue.take(probes);
          yield* TestClock.adjust("10 seconds");
          expect(yield* Queue.size(probes)).toBe(0);
          return;
        }
        process.emitData("$ ");
        yield* TestClock.adjust("250 millis");
        yield* answerProbe(false);
        yield* Fiber.join(pending);
        expect(process.writes).toEqual(["y\r", first, second]);
        // Past startup, a program reading canonical input gets what it is sent.
        yield* manager.write({ ...target, data: first });
        expect(process.writes).toEqual(["y\r", first, second, first]);
        expect(yield* Queue.size(probes)).toBe(0);
      }).pipe(Effect.provide([TestClock.layer(), layerWithHostPlatform("linux")])),
  );

  it.effect("resumed attaches after close never respawn until the terminal is reopened", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      yield* manager.open(openInput());
      yield* manager.close({ threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID });

      const attachEvents = yield* Ref.make<ReadonlyArray<TerminalAttachStreamEvent>>([]);
      const unsubscribe = yield* manager.attachStream(
        { ...openInput(), restartIfNotRunning: true, resume: true },
        (event) => Ref.update(attachEvents, (events) => [...events, event]),
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));
      expect((yield* Ref.get(attachEvents)).map((event) => event.type)).toEqual(["closed"]);
      expect(ptyAdapter.spawnInputs).toHaveLength(1);

      yield* manager.open(openInput());
      const events = yield* Ref.get(attachEvents);
      expect(events.map((event) => event.type)).toEqual(["closed", "snapshot"]);
      expect(ptyAdapter.spawnInputs).toHaveLength(2);
    }),
  );

  it.effect("resumed attaches leave exited and evicted terminals stopped", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager(5, {
        maxRetainedInactiveSessions: 1,
      });
      const exited = yield* Deferred.make<void>();
      const unsubscribeEvents = yield* manager.subscribe((event) =>
        event.type === "exited"
          ? Deferred.succeed(exited, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribeEvents));
      yield* manager.open(openInput());
      ptyAdapter.processes[0]?.emitExit({ exitCode: 0, signal: 0 });
      yield* Deferred.await(exited);

      const attachEvents = yield* Ref.make<ReadonlyArray<TerminalAttachStreamEvent>>([]);
      const unsubscribe = yield* manager.attachStream(
        { ...openInput(), restartIfNotRunning: true, resume: true },
        (event) => Ref.update(attachEvents, (events) => [...events, event]),
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));
      expect(yield* Ref.get(attachEvents)).toEqual([
        { type: "snapshot", snapshot: expect.objectContaining({ status: "exited" }) },
      ]);
      expect(ptyAdapter.spawnInputs).toHaveLength(1);

      // A failed startup adds a second inactive session before the next resumed attach.
      ptyAdapter.spawnFailures.push(new Error("forkpty(3) failed."));
      expect((yield* manager.open(openInput({ threadId: "thread-2" }))).status).toBe("error");
      const unsubscribeEvicted = yield* manager.attachStream(
        { ...openInput(), restartIfNotRunning: true, resume: true },
        (event) => Ref.update(attachEvents, (events) => [...events, event]),
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribeEvicted));
      expect((yield* Ref.get(attachEvents)).map((event) => event.type)).toEqual([
        "snapshot",
        "closed",
      ]);
      expect(ptyAdapter.spawnInputs).toHaveLength(2);
    }),
  );

  it.effect("resumed attaches recreate terminals this server has never seen", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const attachEvents = yield* Ref.make<ReadonlyArray<TerminalAttachStreamEvent>>([]);
      const unsubscribe = yield* manager.attachStream({ ...openInput(), resume: true }, (event) =>
        Ref.update(attachEvents, (events) => [...events, event]),
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));
      expect(yield* Ref.get(attachEvents)).toEqual([
        { type: "snapshot", snapshot: expect.objectContaining({ status: "running" }) },
      ]);
      expect(ptyAdapter.spawnInputs).toHaveLength(1);
    }),
  );

  const readFileString = (filePath: string) =>
    Effect.flatMap(Effect.service(FileSystem.FileSystem), (fs) => fs.readFileString(filePath));

  it.effect("handles an exit replayed during subscription after publishing startup", () =>
    Effect.gen(function* () {
      const ptyAdapter = new FakePtyAdapter();
      ptyAdapter.exitOnSubscribe = { exitCode: 7, signal: null };
      const { manager, getEvents } = yield* createManager(5, { ptyAdapter });
      const exited = yield* Deferred.make<void>();
      const unsubscribe = yield* manager.subscribe((event) =>
        event.type === "exited"
          ? Deferred.succeed(exited, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));
      yield* manager.open(openInput());
      yield* Deferred.await(exited);
      const events = yield* getEvents;
      expect(events.map((event) => event.type)).toEqual(["started", "exited"]);
      expect(events[1]).toMatchObject({ exitCode: 7 });
      const attached: TerminalAttachStreamEvent[] = [];
      const stopAttach = yield* manager.attachStream(openInput(), (event) =>
        Effect.sync(() => {
          attached.push(event);
        }),
      );
      yield* Effect.addFinalizer(() => Effect.sync(stopAttach));
      expect(attached.find((event) => event.type === "snapshot")).toMatchObject({
        snapshot: { status: "exited", exitCode: 7 },
      });
    }),
  );

  it.effect("rejects conditional paste chunks when the process has gone", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const input = openInput();
      const original = yield* manager.open(input);
      if (original.pid === null) throw new Error("Expected a running terminal");
      expect(original.supportsConditionalWrites).toBe(true);
      const pasteChunk = {
        threadId: input.threadId,
        terminalId: original.terminalId,
        data: "\x1b[200~paste",
        expectedPid: original.pid,
      };
      yield* manager.write(pasteChunk);
      yield* manager.close({ threadId: input.threadId, terminalId: original.terminalId });
      expect(yield* manager.write(pasteChunk).pipe(Effect.flip)).toMatchObject({
        _tag: "TerminalProcessChangedError",
      });
      yield* manager.open(input);
      expect(yield* manager.write(pasteChunk).pipe(Effect.flip)).toMatchObject({
        _tag: "TerminalProcessChangedError",
      });
      yield* manager.write({
        threadId: input.threadId,
        terminalId: original.terminalId,
        data: "after",
      });
      expect(ptyAdapter.processes.map(({ writes }) => writes)).toEqual([
        [pasteChunk.data],
        ["after"],
      ]);
    }),
  );

  it.effect("supports multiple terminals per thread independently", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      yield* manager.open(openInput({ terminalId: "default" }));
      yield* manager.open(openInput({ terminalId: "term-2" }));

      const first = ptyAdapter.processes[0];
      const second = ptyAdapter.processes[1];
      expect(first).toBeDefined();
      expect(second).toBeDefined();
      if (!first || !second) return;

      yield* manager.write({ threadId: "thread-1", terminalId: "default", data: "pwd\n" });
      yield* manager.write({ threadId: "thread-1", terminalId: "term-2", data: "ls\n" });
      yield* manager.write({
        threadId: "thread-1",
        terminalId: "term-2",
        data: "\x1b[M \x80(",
        binary: true,
      });

      expect(first.writes).toEqual(["pwd\n"]);
      expect(second.writes).toEqual(["ls\n", Buffer.from([0x1b, 0x5b, 0x4d, 0x20, 0x80, 0x28])]);
      expect(ptyAdapter.spawnInputs).toHaveLength(2);
    }),
  );

  it.effect("keeps terminals apart whose ids join to the same text", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      yield* manager.open(openInput({ threadId: "a\u0000b", terminalId: "c" }));
      const second = yield* manager.open(openInput({ threadId: "a", terminalId: "b\u0000c" }));

      expect(second.threadId).toBe("a");
      expect(ptyAdapter.spawnInputs).toHaveLength(2);
    }),
  );

  it.effect(
    "closes idle shells and opted-in actions on settlement without stopping other commands",
    () =>
      Effect.gen(function* () {
        const { manager, ptyAdapter } = yield* createManager(5, {
          processTable: Effect.succeed([
            { pid: 9000, ppid: 1, name: "zsh" },
            { pid: 100, ppid: 9000, name: "zsh" },
            { pid: 9001, ppid: 1, name: "zsh" },
            { pid: 200, ppid: 9001, name: "node" },
            { pid: 9002, ppid: 1, name: "zsh" },
            { pid: 300, ppid: 9002, name: "zsh" },
            { pid: 301, ppid: 300, name: "sleep" },
            { pid: 9003, ppid: 1, name: "zsh" },
            { pid: 9004, ppid: 1, name: "zsh" },
            { pid: 400, ppid: 9004, name: "node" },
          ]),
        }).pipe(Effect.provide(layerWithHostPlatform("linux")));
        yield* manager.open(openInput({ terminalId: "idle" }));
        yield* manager.open(openInput({ terminalId: "dev-server" }));
        yield* manager.open(openInput({ terminalId: "subshell" }));
        yield* manager.open(openInput({ threadId: "thread-2", stopOnSettle: true }));
        yield* manager.open(openInput({ terminalId: "managed-dev", stopOnSettle: true }));

        yield* manager.closeIdle({ threadId: "thread-1" });

        expect(ptyAdapter.processes.map((process) => process.killed)).toEqual([
          true,
          false,
          false,
          false,
          false,
        ]);
        yield* manager.open(openInput({ terminalId: "managed-dev", stopOnSettle: false }));
        yield* manager.closeOnSettle({ threadId: "thread-1" });
        expect(ptyAdapter.processes[4]?.killed).toBe(false);
        yield* manager.open(openInput({ terminalId: "managed-dev", stopOnSettle: true }));
        yield* manager.closeOnSettle({ threadId: "thread-1" });
        expect(ptyAdapter.processes.map((process) => process.killed)).toEqual([
          true,
          false,
          false,
          false,
          true,
        ]);
      }),
  );

  it.effect("reports whether any terminal session for a thread has an active subprocess", () =>
    Effect.gen(function* () {
      const { manager } = yield* createManager(5, {
        processTable: Effect.succeed([
          { pid: 9000, ppid: 1, name: "zsh" },
          { pid: 100, ppid: 9000, name: "zsh" },
          { pid: 9001, ppid: 1, name: "zsh" },
          { pid: 200, ppid: 9001, name: "node" },
          { pid: 9002, ppid: 1, name: "zsh" },
          { pid: 300, ppid: 9002, name: "node" },
        ]),
      }).pipe(Effect.provide(layerWithHostPlatform("linux")));
      yield* manager.open(openInput({ terminalId: "idle", threadId: "thread-idle" }));
      yield* manager.open(openInput({ terminalId: "dev-server", threadId: "thread-active" }));
      yield* manager.open(
        openInput({ terminalId: "managed-dev", threadId: "thread-managed", stopOnSettle: true }),
      );

      expect(yield* manager.hasActiveSubprocess({ threadId: "thread-none" })).toBe(false);
      expect(yield* manager.hasActiveSubprocess({ threadId: "thread-managed" })).toBe(false);
      expect(yield* manager.hasActiveSubprocess({ threadId: "thread-idle" })).toBe(false);
      expect(yield* manager.hasActiveSubprocess({ threadId: "thread-active" })).toBe(true);
    }),
  );

  it.effect.each([
    ["linux", ["SIGHUP", "SIGTERM"]],
    ["win32", ["SIGTERM"]],
  ] as const)("closing a %s terminal hangs up the shell's jobs", ([platform, signals]) =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager(5).pipe(
        Effect.provide(layerWithHostPlatform(platform)),
      );
      yield* manager.open(openInput());
      const shell = ptyAdapter.processes[0]!;
      const terminated = yield* Deferred.make<void>();
      shell.onKill = (signal) => {
        if (signal === "SIGTERM") Deferred.doneUnsafe(terminated, Effect.void);
      };

      yield* manager.close({ threadId: "thread-1" });
      yield* Deferred.await(terminated);

      expect(shell.killSignals).toEqual(signals);
      shell.emitExit({ exitCode: 0, signal: 0 });
    }).pipe(Effect.provide(TestClock.layer())),
  );

  it.effect("keeps a shell with a childless shell-named foreground job running on settle", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager(5, {
        shellResolver: () => "/bin/bash",
        processTable: Effect.succeed([
          { pid: 9000, ppid: 1, name: "bash" },
          { pid: 100, ppid: 9000, name: "bash" },
        ]),
        foregroundProcessGroup: () => Effect.succeed(100),
      }).pipe(Effect.provide(layerWithHostPlatform("linux")));
      yield* manager.open(openInput());

      yield* manager.closeOnSettle({ threadId: "thread-1" });

      expect(ptyAdapter.processes[0]?.killed).toBe(false);
    }),
  );

  it.effect("keeps a nested PowerShell running when its thread settles", () =>
    Effect.gen(function* () {
      const { manager } = yield* createManager(5, {
        shellResolver: () => "powershell.exe",
        processTable: Effect.succeed([
          { pid: 9000, ppid: 1, name: "powershell.exe" },
          { pid: 100, ppid: 9000, name: "powershell.exe" },
        ]),
      }).pipe(Effect.provide(layerWithHostPlatform("win32")));
      const input = openInput();
      yield* manager.open(input);

      yield* manager.closeOnSettle({ threadId: input.threadId });

      expect((yield* manager.listMetadata).map((terminal) => terminal.status)).toEqual(["running"]);
    }),
  );

  it.effect("backs off polling a steady command and still sees it exit within five seconds", () =>
    Effect.gen(function* () {
      const shell = { pid: 9000, ppid: 1, name: "zsh" };
      let table = [shell, { pid: 200, ppid: 9000, name: "node" }];
      let queries = 0;
      const { manager, ptyAdapter, getEvents } = yield* createManager(5, {
        subprocessPollIntervalMs: 1_000,
        processKillGraceMs: 0,
        processTable: Effect.sync(() => {
          queries += 1;
          return table;
        }),
      }).pipe(Effect.provide(layerWithHostPlatform("linux")));
      const activity = Effect.map(getEvents, (events) =>
        events.flatMap((event) =>
          event.type === "activity" ? [event.hasRunningSubprocess ? event.label : null] : [],
        ),
      );
      yield* manager.open(openInput());

      yield* TestClock.adjust("10 minutes");
      expect(yield* activity).toEqual(["node"]);
      expect(queries).toBeGreaterThanOrEqual(115);
      expect(queries).toBeLessThanOrEqual(125);

      table = [...table, { pid: 201, ppid: 200, name: "esbuild" }];
      ptyAdapter.processes[0]!.emitData("rebuilt\r\n");
      queries = 0;
      yield* TestClock.adjust("1 second");
      expect(queries).toBe(1);

      yield* TestClock.adjust("1 minute");
      table = [shell];
      yield* TestClock.adjust("5 seconds");
      expect(yield* activity).toEqual(["node", null]);
      yield* manager.close({ threadId: "thread-1" });
    }).pipe(Effect.provide(TestClock.layer())),
  );

  const nativeWindowsHost =
    HostProcess.Platform.defaultValue() === "win32" &&
    ["x64", "arm64"].includes(HostProcess.Architecture.defaultValue());

  it.effect.skipIf(!nativeWindowsHost)(
    "reads the Windows process table via FFI without spawning PowerShell",
    () =>
      Effect.gen(function* () {
        const processes = yield* WindowsProcessTable.readWindowsProcessTableNative();
        expect(processes).not.toBeNull();
        const self = processes!.find((entry) => entry.pid === process.pid);
        expect(self).toBeDefined();
        expect(self?.ppid).toBe(process.ppid);
        expect(self?.name.toLowerCase()).toBe(process.execPath.split(/[\\/]/).pop()!.toLowerCase());

        let runnerCalls = 0;
        const { manager } = yield* createManager(5, {
          processTable: null,
          ptyAdapter: new FakePtyAdapter(process.ppid),
          subprocessPollIntervalMs: 60_000,
        }).pipe(
          Effect.provideService(ProcessRunner.ProcessRunner, {
            run: () =>
              Effect.sync(() => {
                runnerCalls += 1;
                throw new Error("native FFI is available; PowerShell must not run");
              }),
          }),
          Effect.provide(layerWithHostPlatform("win32")),
        );
        yield* manager.open(openInput());
        // `process.pid` is a live child of `process.ppid`, so native enumeration must detect it.
        expect(yield* manager.hasActiveSubprocess({ threadId: "thread-1" })).toBe(true);
        expect(runnerCalls).toBe(0);
        yield* manager.close({ threadId: "thread-1" });
      }),
  );

  it.effect("falls back to PowerShell when the native Windows process walk fails midway", () =>
    Effect.gen(function* () {
      // The walk yields the shell, then fails with ERROR_ACCESS_DENIED before reaching its child.
      function fakeLoad<
        T extends FfiRs.FieldType,
        E = undefined,
        R extends boolean | undefined = undefined,
      >(call: FfiRs.FFIParams<T, E, R>): ReturnType<typeof FfiRs.load<T, E, R>>;
      function fakeLoad(
        call: FfiRs.FFIParams<FfiRs.FieldType, boolean | undefined, boolean | undefined>,
      ): bigint | number | { value: number; errnoCode: number; errnoMessage: string } {
        const result = (value: number, errnoCode: number) =>
          call.errno ? { value, errnoCode, errnoMessage: "" } : value;
        if (call.funcName === "CreateToolhelp32Snapshot") return 1n;
        if (call.funcName === "Process32FirstW") {
          const entry = call.paramsValue[1];
          if (Buffer.isBuffer(entry)) {
            entry.writeUInt32LE(9000, 8);
            entry.writeUInt32LE(1, 32);
            entry.write("pwsh.exe\0", 44, "utf16le");
          }
          return result(1, 0);
        }
        if (call.funcName === "Process32NextW") return result(0, 5);
        return 1;
      }
      const binding: typeof FfiRs = { ...FfiRs, load: fakeLoad };
      let runnerCalls = 0;
      const { manager } = yield* createManager(5, {
        processTable: null,
        subprocessPollIntervalMs: 60_000,
      }).pipe(
        Effect.provideService(ProcessRunner.ProcessRunner, {
          run: () =>
            Effect.sync(() => {
              runnerCalls += 1;
              return {
                stdout: "100|9000|node.exe\n",
                stderr: "",
                code: ChildProcessSpawner.ExitCode(0),
                timedOut: false,
                stdoutTruncated: false,
                stderrTruncated: false,
                stdoutInvalidUtf8: false,
                stderrInvalidUtf8: false,
              };
            }),
        }),
        Effect.provide(layerWithHostPlatform("win32")),
      );
      yield* manager.open(openInput());
      // The process table is read in the caller's context, as in production.
      const busy = yield* manager
        .hasActiveSubprocess({ threadId: "thread-1" })
        .pipe(
          Effect.provideService(WindowsProcessTable.NativeBinding, binding),
          Effect.provideService(HostProcess.Architecture, "x64"),
          Effect.provide(layerWithHostPlatform("win32")),
        );
      expect(busy).toBe(true);
      expect(runnerCalls).toBe(1);
      yield* manager.close({ threadId: "thread-1" });
    }),
  );

  it.effect("bounds closeIdle's linux query so other operations on the thread still run", () =>
    Effect.gen(function* () {
      const budgetMs = 1_000;
      const started = yield* Deferred.make<void>();
      const queries: Array<{ start: number; end?: number }> = [];
      const runner: ProcessRunner.ProcessRunner["Service"] = {
        run: (input) =>
          Effect.gen(function* () {
            const query: { start: number; end?: number } = {
              start: yield* Clock.currentTimeMillis,
            };
            queries.push(query);
            yield* Deferred.succeed(started, undefined);
            yield* Effect.never.pipe(Effect.timeoutOption(input.timeout ?? "1 hour"));
            query.end = yield* Clock.currentTimeMillis;
            return {
              stdout: "",
              stderr: "",
              code: null,
              timedOut: true,
              stdoutTruncated: false,
              stderrTruncated: false,
              stdoutInvalidUtf8: false,
              stderrInvalidUtf8: false,
            };
          }),
      };
      const { manager, ptyAdapter } = yield* createManager(5, {
        processTable: null,
        subprocessPollIntervalMs: 1_000,
        processKillGraceMs: 0,
      }).pipe(
        Effect.provideService(ProcessRunner.ProcessRunner, runner),
        Effect.provide(layerWithHostPlatform("linux")),
      );
      yield* manager.open(openInput());

      const closing = yield* manager
        .closeIdle({ threadId: "thread-1" })
        .pipe(Effect.forkChild({ startImmediately: true }));
      yield* Deferred.await(started);
      const resizing = yield* manager
        .resize({ threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID, cols: 80, rows: 30 })
        .pipe(Effect.forkChild({ startImmediately: true }));
      yield* TestClock.adjust(Duration.millis(budgetMs));

      expect(closing.pollUnsafe()).toBeDefined();
      expect(resizing.pollUnsafe()).toBeDefined();
      expect(queries[0]!.end! - queries[0]!.start).toBe(budgetMs);
      expect(ptyAdapter.processes[0]!.resizeCalls).toEqual([{ cols: 80, rows: 30 }]);
      expect(ptyAdapter.processes[0]!.killed).toBe(false);
      yield* manager.close({ threadId: "thread-1" });
    }).pipe(Effect.provide(TestClock.layer())),
  );

  it.effect(
    "closes a successful zsh setup shell whose prompt redraw ends in a separate write",
    () =>
      Effect.gen(function* () {
        const firstWrite = "\r\x1b[0m\x1b[27m\x1b[24m\x1b[J% \x1b[K";
        const lastWrite = "\x1b[?1h\x1b=\x1b[?2004h";
        // An idle check that starts before the last write sees it arrive during the check.
        let duringCheck: Effect.Effect<void> = Effect.void;
        const { manager, ptyAdapter, baseDir } = yield* createManager(5, {
          shellResolver: () => "/bin/zsh",
          subprocessPollIntervalMs: 60_000,
          subprocessInspector: () =>
            Effect.suspend(() => duringCheck).pipe(
              Effect.as({ hasRunningSubprocess: false, childCommand: null, processIds: [] }),
            ),
        }).pipe(Effect.provide(layerWithHostPlatform("linux")));
        const written = yield* Deferred.make<void>();
        const redrawSeen = yield* Deferred.make<void>();
        const unsubscribe = yield* manager.subscribe((event) =>
          event.type === "output" && event.data === lastWrite
            ? Deferred.succeed(redrawSeen, undefined).pipe(Effect.asVoid)
            : Effect.void,
        );
        yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));
        const runnerContext = yield* Layer.build(
          Layer.mergeAll(
            Layer.succeed(
              TerminalManager.TerminalManager,
              TerminalManager.TerminalManager.of({
                ...manager,
                write: (input) =>
                  manager.write(input).pipe(Effect.tap(() => Deferred.succeed(written, undefined))),
              }),
            ),
            layerProjectServices.pipe(
              Layer.provide(GitVcsDriver.layer.pipe(Layer.provide(VcsProcess.layer))),
              Layer.provide(ServerSettings.layerTest()),
              Layer.provide(ServerConfig.layerTest(baseDir, baseDir)),
            ),
            ServerSettings.layerTest(),
          ),
        );
        const runner = yield* ProjectSetupScriptRunner.make.pipe(
          Effect.provideContext(runnerContext),
        );
        const result = yield* runner.runForThread({
          threadId: "thread-1",
          worktreePath: baseDir,
          project: {
            id: ProjectId.make("project-setup"),
            workspaceRoot: baseDir,
            scripts: [
              {
                id: "setup",
                name: "Setup",
                command: "echo setup-ready",
                icon: "play",
                runOnWorktreeCreate: true,
              },
            ],
          },
          observeCompletion: {},
        });
        if (result.status !== "started" || !result.completion) {
          return yield* Effect.die("setup did not start an observed run");
        }
        const shell = ptyAdapter.processes[0]!;
        const killed = yield* Deferred.make<void>();
        shell.onKill = () => {
          shell.emitExit({ exitCode: 0, signal: 0 });
          Deferred.doneUnsafe(killed, Effect.void);
        };
        shell.emitData(`${firstWrite}${lastWrite}`);
        yield* Deferred.await(written);
        const sentinel = String(shell.writes[0]).match(/__T3_SETUP_DONE___[a-f0-9]+:/)?.[0];
        let redrawEnded = false;
        const endRedraw = Effect.suspend(() => {
          if (redrawEnded) return Effect.void;
          redrawEnded = true;
          shell.emitData(lastWrite);
          return Deferred.await(redrawSeen);
        });
        duringCheck = endRedraw;
        shell.emitData(`\x1b[?2004l\r\n\r\n${sentinel}0\r\n`);
        shell.emitData(firstWrite);
        const done = yield* result.completion.pipe(Effect.forkChild({ startImmediately: true }));
        yield* TestClock.adjust("500 millis");
        yield* endRedraw;

        expect(yield* Fiber.join(done)).toMatchObject({ exitCode: 0 });
        yield* Deferred.await(killed);
      }).pipe(Effect.provide(TestClock.layer())),
  );

  it.effect("does not start a trace span for each output chunk", () =>
    Effect.gen(function* () {
      let spans = 0;
      const tracer = Tracer.make({
        span(options) {
          spans++;
          return new Tracer.NativeSpan(options);
        },
      });
      const { manager, ptyAdapter } = yield* createManager(5, { processKillGraceMs: 0 }).pipe(
        Effect.provideService(Tracer.Tracer, tracer),
      );
      const outputs = yield* Queue.unbounded<void>();
      const unsubscribe = yield* manager.subscribe((event) =>
        event.type === "output" ? Queue.offer(outputs, undefined).pipe(Effect.asVoid) : Effect.void,
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));
      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0]!;

      const chunks = 50;
      const before = spans;
      for (let index = 0; index < chunks; index++) {
        process.emitData(`line ${index}\n`);
        yield* Queue.take(outputs);
      }

      expect(spans - before).toBeLessThan(chunks);
    }).pipe(Effect.provide(TestClock.layer())),
  );

  it.effect("caps incrementally appended history without losing partial or empty lines", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager(3);
      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0];
      expect(process).toBeDefined();
      if (!process) return;

      process.emitData("line1\n");
      process.emitData("\n");
      process.emitData("line3");
      process.emitData("-continued\nline4");
      yield* manager.close({ threadId: "thread-1" });

      const reopened = yield* manager.open(openInput());
      expect(reopened.history).toBe("\nline3-continued\nline4");
    }),
  );

  it.effect("bounds persisted and attached history without truncating live output", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter, logsDir } = yield* createManager(5, { historyByteLimit: 10 });
      const attachEvents = yield* Ref.make<ReadonlyArray<TerminalAttachStreamEvent>>([]);
      const unsubscribe = yield* manager.attachStream(openInput(), (event) =>
        Ref.update(attachEvents, (events) => [...events, event]),
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));
      const writes = ["a".repeat(32), "😀\rEND"];
      const process = ptyAdapter.processes[0]!;
      for (const text of writes) process.emitData(text);
      yield* manager.close({ threadId: "thread-1" });
      expect(yield* readFileString(yield* historyLogPath(logsDir))).toBe("aa😀\rEND");

      const reopened = yield* manager.open(openInput());
      const events = yield* Ref.get(attachEvents);
      expect(events.filter((event) => event.type === "output").map((event) => event.data)).toEqual(
        writes,
      );
      const snapshot = events.filter((event) => event.type === "snapshot").at(-1)?.snapshot;
      expect(snapshot?.history).toBe("aa😀\rEND");
      expect(snapshot?.sequence).toBe(reopened.sequence);
    }),
  );

  it.effect("clears a terminal that keeps printing while its history is saved", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      let printWhileSaving = Effect.void;
      const printing = FileSystem.FileSystem.of({
        ...fs,
        writeFileString: (filePath, data, options) =>
          printWhileSaving.pipe(Effect.andThen(fs.writeFileString(filePath, data, options))),
      });
      const { manager, ptyAdapter, getEvents } = yield* createManager().pipe(
        Effect.provideService(FileSystem.FileSystem, printing),
      );
      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0]!;
      // Each save sees fresh output, so the history worker never goes idle.
      printWhileSaving = Effect.gen(function* () {
        const printed = yield* Deferred.make<void>();
        const unsubscribe = yield* manager.subscribe((event) =>
          event.type === "output" ? Deferred.succeed(printed, undefined) : Effect.void,
        );
        process.emitData("tick\n");
        yield* Deferred.await(printed);
        unsubscribe();
      });

      yield* manager.clear({ threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID });

      expect((yield* getEvents).map((event) => event.type)).toContain("cleared");
    }),
  );

  it.effect("restores a log tail that starts inside a control sequence without its remainder", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      for (const [persisted, restored] of [
        ["\u001b]0;x\u0007ABCD", "ABCD"],
        ["名\u001b]0;名\u0007ABCD", "ABCD"],
        ["\u001b]0;x\u0007\u001b[31mABCD", "ABCD"],
      ] as const) {
        const { manager, logsDir } = yield* createManager(5, { historyByteLimit: 8 });
        const path = yield* historyLogPath(logsDir);
        yield* fs.makeDirectory(logsDir, { recursive: true });
        yield* fs.writeFileString(path, persisted);
        yield* recordHistoryFolder(path);
        expect((yield* manager.open(openInput())).history).toBe(restored);
        expect(yield* fs.readFileString(path)).toBe(restored);
      }
    }),
  );

  it.effect("persists small terminal updates without rewriting the retained history", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const writes = yield* Queue.unbounded<number>();
      const maxBytes = 64 * 1024;
      const { manager, ptyAdapter, logsDir } = yield* createManager(5_000, {
        historyByteLimit: maxBytes,
      }).pipe(
        Effect.provideService(FileSystem.FileSystem, {
          ...fs,
          writeFileString: (path, data, options) =>
            fs
              .writeFileString(path, data, options)
              .pipe(
                Effect.tap(() =>
                  data.length > 0 && path.endsWith(".log")
                    ? Queue.offer(writes, Buffer.byteLength(data))
                    : Effect.void,
                ),
              ),
        }),
      );
      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0]!;
      process.emitData("a".repeat(maxBytes));
      let written = yield* Queue.take(writes);
      for (let index = 0; index < 16; index += 1) {
        process.emitData("b".repeat(1024));
        written += yield* Queue.take(writes);
      }
      expect(written).toBeLessThan(maxBytes * 2);
      const expected = "a".repeat(maxBytes - 16 * 1024) + "b".repeat(16 * 1024);
      const persisted = yield* fs.readFileString(yield* historyLogPath(logsDir));
      expect(Buffer.byteLength(persisted)).toBe(maxBytes + 16 * 1024);
      for (const failure of [undefined, "write", "rename"] as const) {
        let failed = false;
        const fail = () => {
          failed = true;
          return Effect.fail(
            PlatformError.systemError({
              _tag: "Unknown",
              module: "FileSystem",
              method: failure === "write" ? "writeFileString" : "rename",
              cause: { code: "ENOSPC" },
            }),
          );
        };
        const recovered = yield* createManager(5_000, { historyByteLimit: maxBytes }).pipe(
          Effect.provideService(FileSystem.FileSystem, {
            ...fs,
            writeFileString: (file, data, options) =>
              failure === "write" && !failed && data === expected
                ? fs.writeFileString(file, "partial", options).pipe(Effect.andThen(fail))
                : fs.writeFileString(file, data, options),
            rename: (from, to) => (failure === "rename" && !failed ? fail() : fs.rename(from, to)),
          }),
        );
        const recoveredPath = yield* historyLogPath(recovered.logsDir);
        yield* fs.makeDirectory(recovered.logsDir, { recursive: true });
        yield* fs.writeFileString(recoveredPath, persisted);
        yield* recordHistoryFolder(recoveredPath);
        const snapshot = yield* recovered.manager.open(openInput());
        expect(snapshot.status).toBe("running");
        expect(snapshot.history).toBe(expected);
        expect(failed).toBe(failure !== undefined);
        expect(yield* fs.readFileString(recoveredPath)).toBe(
          failure === undefined ? expected : persisted,
        );
        expect(histories(yield* fs.readDirectory(recovered.logsDir))).toHaveLength(1);
      }
      yield* manager.close({ threadId: "thread-1" });
      expect((yield* manager.open(openInput())).history).toBe(expected);
      expect(yield* fs.readFileString(yield* historyLogPath(logsDir))).toBe(expected);
    }),
  );

  it.effect("rewrites history after an append fails partway through", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const writes = yield* Queue.unbounded<void>();
      let failAppend = false;
      const { manager, ptyAdapter, logsDir } = yield* createManager().pipe(
        Effect.provideService(FileSystem.FileSystem, {
          ...fs,
          writeFileString: (path, data, options) => {
            if (options?.flag === "a" && failAppend) {
              failAppend = false;
              return fs.writeFileString(path, data.slice(0, 1), options).pipe(
                // The file cannot also be a parent directory: fail after the partial append.
                Effect.andThen(fs.writeFileString(`${path}/missing`, data)),
                Effect.ensuring(Queue.offer(writes, undefined)),
              );
            }
            return fs
              .writeFileString(path, data, options)
              .pipe(
                Effect.tap(() =>
                  data.length > 0 && path.endsWith(".log")
                    ? Queue.offer(writes, undefined)
                    : Effect.void,
                ),
              );
          },
        }),
      );
      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0]!;
      process.emitData("start:");
      yield* Queue.take(writes);
      failAppend = true;
      process.emitData("middle");
      yield* Queue.take(writes);
      expect(failAppend).toBe(false);
      process.emitData(":end");
      yield* Queue.take(writes);
      expect(yield* fs.readFileString(yield* historyLogPath(logsDir))).toBe("start:middle:end");
      yield* manager.close({ threadId: "thread-1" });
    }),
  );

  it.effect(
    "delivers queued output in order and bounds retained history while the process queue stays busy",
    () =>
      Effect.gen(function* () {
        const historyByteLimit = 256;
        const { manager, ptyAdapter } = yield* createManager(5, { historyByteLimit });
        yield* manager.open(openInput());
        const process = ptyAdapter.processes[0]!;
        const entered = yield* Deferred.make<void>();
        const release = yield* Deferred.make<void>();
        const drained = yield* Deferred.make<void>();
        yield* Effect.addFinalizer(() => Deferred.succeed(release, undefined));
        const chunkBytes = 128;
        const chunkCount = 64;
        let delivered = 0;
        const expectedChunk = (index: number) =>
          index === 1
            ? "start"
            : (index === 2 ? "queued-a" : index === 3 ? "queued-b" : `${index - 3}`).padEnd(
                chunkBytes,
                "x",
              );
        const unsubscribe = yield* manager.subscribe((event) =>
          Effect.gen(function* () {
            if (event.type !== "output") return;
            delivered += 1;
            expect(event.data).toBe(expectedChunk(delivered));
            if (delivered === 1) {
              yield* Deferred.succeed(entered, undefined);
              yield* Deferred.await(release);
            }
            if (delivered < chunkCount) {
              process.emitData(`${delivered}`.padEnd(chunkBytes, "x"));
            } else if (delivered === chunkCount + 2) {
              yield* Deferred.succeed(drained, undefined);
            }
          }),
        );
        yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));
        process.emitData("start");
        yield* Deferred.await(entered);
        process.emitData("queued-a".padEnd(chunkBytes, "x"));
        process.emitData("queued-b".padEnd(chunkBytes, "x"));
        yield* Deferred.succeed(release, undefined);
        yield* Deferred.await(drained);

        expect(delivered).toBe(chunkCount + 2);
        const observed: TerminalAttachStreamEvent[] = [];
        const stop = yield* manager.observeStream(
          { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID },
          (event) => Effect.sync(() => observed.push(event)),
        );
        stop();
        const first = observed[0];
        if (first?.type !== "snapshot") throw new Error("Expected snapshot");
        expect(Buffer.byteLength(first.snapshot.history)).toBeLessThanOrEqual(historyByteLimit);
        expect(first.snapshot.history.endsWith(expectedChunk(chunkCount + 2))).toBe(true);
      }),
  );

  it.effect("strips replayable CSI, DCS and OSC traffic while preserving setters", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0];
      expect(process).toBeDefined();
      if (!process) return;

      process.emitData("prompt ");
      process.emitData("\u001b[?2026$p\u001b[?2026;2$y\u001b[>q\u001b[?u\u001b[?31u");
      process.emitData("\u001b[=c\u001b[=0c\u001bZ");
      process.emitData("\u001bP$q m\u001b\\\u001bP1$r0m\u001b\\");
      process.emitData("\u001bP+q544e\u001b\\\u001bP1+r544e=1b\u001b\\");
      // BEL is DCS payload, not a terminator: only ST ends the string.
      process.emitData("\u001bP$qm\u0007hidden\u001b\\\u001bP+q544e\u0007hidden\u001b\\");
      process.emitData('\u001b[!p\u001b["p\u001b[4 q\u001b[u');
      process.emitData("\u001b]11;rgb:44/55/66\u0007\u001b]12;rgb:A/BC/def\u001b\\");
      process.emitData("\u001b]11;rgb:ffff/ffff/ffff\u0007\u001b]10;rgb:1/2/3\n;?\u0007");
      // Ghostty sets a colour beside a query, skips an LF, an empty field and a last index with no
      // colour in an OSC, and runs an OSC that CAN ends or that the next ESC cuts short.
      process.emitData("\u001b]4;1;red;2;?\u0007\u001b]0;t\u001b]\n4;1;?;;2;?;3\u0018\u001b]4;3;?");
      process.emitData("\u001b]0;x\u001b\u001b[?2026$p");
      // A long setter split across chunks is kept whole.
      process.emitData(`\u001b[${"0".repeat(5000)}`);
      process.emitData("31mX");
      process.emitData("done\n");

      yield* manager.close({ threadId: "thread-1" });

      const reopened = yield* manager.open(openInput());
      expect(
        reopened.history.startsWith(
          'prompt \u001b[!p\u001b["p\u001b[4 q\u001b[u' +
            "\u001b]11;rgb:44/55/66\u0007\u001b]12;rgb:A/BC/def\u001b\\" +
            "\u001b]4;1;red;2;?\u0007\u001b]0;t\u001b\\\u001b]4;3;?\u001b]0;x\u001b" +
            `\u001b[${"0".repeat(5000)}31mXdone\n`,
        ),
      ).toBe(true);
    }),
  );

  it.effect("handles CSI and DCS query sequences split across output chunks", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0];
      expect(process).toBeDefined();
      if (!process) return;

      process.emitData("before ");
      process.emitData("\u001b[?2026$");
      process.emitData("pafter ");
      process.emitData("\u001bP$q ");
      process.emitData("m\u001b");
      process.emitData("\\after ");
      process.emitData("\u001b[?3");
      process.emitData("1uafter ");
      process.emitData("\u001bP+q544e");
      process.emitData("\u001b\\after\n");

      yield* manager.close({ threadId: "thread-1" });

      const reopened = yield* manager.open(openInput());
      assert.equal(reopened.history, "before after after after after\n");
    }),
  );

  it.effect("preserves large chunked OSC 52 and DCS strings across reopen", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter, logsDir } = yield* createManager();
      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0]!;
      const outputSeen = yield* Deferred.make<void>();
      const unsubscribe = yield* manager.subscribe((event) =>
        event.type === "output" && event.data === "done\n"
          ? Deferred.succeed(outputSeen, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));
      const sequences = [
        { prefix: `\u001b]52;c;${"YWJj".repeat(16_384)}\u001b`, terminator: "\\" },
        { prefix: `\u001bPq${"?".repeat(65_536)}`, terminator: "\u001b\\" },
      ];
      const stripped = "\u001b]11;?\u0007\u001bP$q m\u001b\\";
      const preserved = "\u001b[31m\u001b]52;c;YWJj\u0007";
      const expected =
        sequences.map(({ prefix, terminator }) => prefix + terminator + preserved).join("") +
        "done\n";

      // Counts reads of strings larger than one emitted chunk, so rescanning the
      // pending prefix on every chunk shows up as quadratic work.
      const charCodeAt = String.prototype.charCodeAt;
      let largeStringReads = 0;
      yield* Effect.gen(function* () {
        String.prototype.charCodeAt = function (this: string, index: number) {
          if (this.length > 4_096) largeStringReads += 1;
          return charCodeAt.call(this, index);
        };
        for (const { prefix, terminator } of sequences) {
          for (let offset = 0; offset < prefix.length; offset += 4_096) {
            process.emitData(prefix.slice(offset, offset + 4_096));
          }
          process.emitData(terminator + stripped + preserved);
        }
        process.emitData("done\n");
        yield* Deferred.await(outputSeen);
      }).pipe(
        Effect.ensuring(
          Effect.sync(() => {
            String.prototype.charCodeAt = charCodeAt;
          }),
        ),
      );
      yield* manager.close({ threadId: "thread-1" });

      expect(largeStringReads).toBeLessThan(2 * expected.length);
      expect(yield* readFileString(yield* historyLogPath(logsDir))).toBe(expected);
      expect((yield* manager.open(openInput())).history.startsWith(expected)).toBe(true);
    }),
  );

  it.effect("persists history for a subagent thread id too long to encode into a filename", () =>
    Effect.gen(function* () {
      const threadId =
        "thread:provider:claudeAgent:native-thread:provider-thread%3Aprovider%3AclaudeAgent%3Anative-thread%3Apending%253Arun%253Athread%253A9175fb53-52d7-4d4d-9be7-25a76cf84b91%253Aordinal%253A7%3Aad899ae84c7a131b0";
      const terminalId = "t".repeat(128);
      const { manager, ptyAdapter, logsDir } = yield* createManager();
      const fs = yield* FileSystem.FileSystem;
      yield* manager.open(openInput({ threadId }));
      yield* manager.open(openInput({ threadId, terminalId }));
      ptyAdapter.processes[0]!.emitData("default\n");
      ptyAdapter.processes[1]!.emitData("long\n");
      yield* manager.close({ threadId });

      expect((yield* manager.open(openInput({ threadId }))).history).toBe("default\n");
      expect((yield* manager.open(openInput({ threadId, terminalId }))).history).toBe("long\n");

      yield* manager.close({ threadId, deleteHistory: true });
      expect(yield* fs.readDirectory(logsDir)).toEqual([]);
    }),
  );

  it.effect(
    "never replays a thread's history in one whose id differs only by a lone surrogate",
    () =>
      Effect.gen(function* () {
        const { manager, ptyAdapter } = yield* createManager();
        yield* manager.open(openInput({ threadId: "\uD800" }));
        ptyAdapter.processes[0]!.emitData("surrogate\n");
        yield* manager.close({ threadId: "\uD800" });

        expect((yield* manager.open(openInput({ threadId: "�" }))).history).toBe("");
        yield* manager.close({ threadId: "�" });
        expect((yield* manager.open(openInput({ threadId: "\uD800" }))).history).toBe(
          "surrogate\n",
        );
      }),
  );

  // Case-insensitive filesystems resolve "Terminal_YQ.log" to thread "a"'s "terminal_YQ.log",
  // so the mixed-case file stands in for that alias on case-sensitive hosts.
  it.effect.each(["terminal_", "Terminal_"])(
    "never resolves a %s legacy history name to another thread's history file",
    (prefix) =>
      Effect.gen(function* () {
        const { manager, logsDir } = yield* createManager();
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const threadId = `${prefix}${Base64Url.encode("a")}`;
        const otherThreadPath = path.join(logsDir, `${threadId}.log`);
        yield* fs.makeDirectory(logsDir, { recursive: true });
        yield* fs.writeFileString(otherThreadPath, "thread a\n");

        expect((yield* manager.open(openInput({ threadId }))).history).toBe("");
        yield* manager.close({ threadId, terminalId: DEFAULT_TERMINAL_ID, deleteHistory: true });
        yield* manager.close({ threadId, deleteHistory: true });

        expect(yield* fs.readFileString(otherThreadPath)).toBe("thread a\n");
      }),
  );

  it.effect("drops history saved under its older mixed-case name instead of replaying it", () =>
    Effect.gen(function* () {
      const threadId = "x".repeat(48);
      const { manager, logsDir } = yield* createManager();
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const logPath = path.join(logsDir, `terminal_${Base64Url.encode(threadId)}.log`);
      yield* fs.makeDirectory(logsDir, { recursive: true });
      yield* fs.writeFileString(logPath, "before upgrade\n");
      yield* recordHistoryFolder(logPath);

      expect((yield* manager.open(openInput({ threadId }))).history).toBe("");
      expect(yield* fs.exists(logPath)).toBe(false);
      expect(yield* fs.exists(logPath.replace(/\.log$/, ".cwd"))).toBe(false);

      yield* manager.close({ threadId, deleteHistory: true });
      expect(yield* fs.readDirectory(logsDir)).toEqual([]);
    }),
  );

  it.effect("keeps terminal ids that differ only in letter case in separate history files", () =>
    Effect.gen(function* () {
      // Their base64url names, "MDBH" and "MDBh", are one file on a case-insensitive filesystem.
      const { manager, ptyAdapter, logsDir } = yield* createManager();
      const fs = yield* FileSystem.FileSystem;
      yield* manager.open(openInput({ terminalId: "00G" }));
      yield* manager.open(openInput({ terminalId: "00a" }));
      ptyAdapter.processes[0]!.emitData("upper\n");
      ptyAdapter.processes[1]!.emitData("lower\n");
      yield* manager.close({ threadId: "thread-1" });

      const names = yield* fs.readDirectory(logsDir);
      expect(names).toHaveLength(4);
      expect(new Set(names.map((name) => name.toLowerCase())).size).toBe(4);
      expect((yield* manager.open(openInput({ terminalId: "00G" }))).history).toBe("upper\n");
    }),
  );

  it.effect("saves a terminal whose id holds a NUL under that id, not the id before it", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      yield* manager.open(openInput({ terminalId: "a" }));
      yield* manager.close({ threadId: "thread-1", terminalId: "a" });
      yield* manager.open(openInput({ terminalId: "a\u0000b" }));
      ptyAdapter.processes[1]!.emitData("other terminal\n");
      yield* manager.close({ threadId: "thread-1", terminalId: "a\u0000b" });

      expect((yield* manager.open(openInput({ terminalId: "a" }))).history).toBe("");
      expect((yield* manager.open(openInput({ terminalId: "a\u0000b" }))).history).toBe(
        "other terminal\n",
      );
    }),
  );

  it.effect.each([
    {
      label: "delegated setup",
      threadId:
        "thread:delegated-task:command%3Amcp%3A00000000-0000-4000-8000-000000000000%3Adelegate-task%3Aexample-r4-workspace-prepare-engine3",
      terminalId: "setup-setup-worktree-2",
    },
    { label: "long thread", threadId: "t".repeat(400), terminalId: DEFAULT_TERMINAL_ID },
    { label: "Unicode thread", threadId: "项目😀".repeat(60), terminalId: "setup" },
    { label: "long terminal", threadId: "short", terminalId: "t".repeat(128) },
    { label: "142-byte boundary", threadId: "t".repeat(48), terminalId: "s".repeat(48) },
    { label: "144-byte boundary", threadId: "t".repeat(49), terminalId: "s".repeat(48) },
  ])("persists $label history with a 143-byte filename limit", ({ threadId, terminalId }) =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const check = (filePath: string) =>
        Buffer.byteLength(path.basename(filePath)) <= 143
          ? Effect.void
          : Effect.fail(
              PlatformError.systemError({
                _tag: "Unknown",
                module: "FileSystem",
                method: "access",
                pathOrDescriptor: filePath,
                cause: { code: "ENAMETOOLONG" },
              }),
            );
      const limited = FileSystem.FileSystem.of({
        ...fs,
        exists: (filePath) => Effect.andThen(check(filePath), fs.exists(filePath)),
        open: (filePath, options) => Effect.andThen(check(filePath), fs.open(filePath, options)),
        writeFileString: (filePath, data, options) =>
          Effect.andThen(check(filePath), fs.writeFileString(filePath, data, options)),
        remove: (filePath, options) =>
          Effect.andThen(check(filePath), fs.remove(filePath, options)),
      });
      const { manager, ptyAdapter, logsDir } = yield* createManager().pipe(
        Effect.provideService(FileSystem.FileSystem, limited),
      );
      yield* manager.open(openInput({ threadId, terminalId }));
      ptyAdapter.processes[0]!.emitData("setup output\n");
      yield* manager.close({ threadId, terminalId });
      // The history and the record of its folder.
      const names = yield* fs.readDirectory(logsDir);
      expect(names).toHaveLength(2);
      expect(histories(names)).toHaveLength(1);
      for (const name of names) expect(Buffer.byteLength(name)).toBeLessThanOrEqual(143);
      expect((yield* manager.open(openInput({ threadId, terminalId }))).history).toBe(
        "setup output\n",
      );
      const otherThread = `${threadId}-other`;
      expect((yield* manager.open(openInput({ threadId: otherThread, terminalId }))).history).toBe(
        "",
      );
      ptyAdapter.processes[2]!.emitData("other output\n");
      yield* manager.close({ threadId: otherThread, terminalId });
      expect(yield* fs.readDirectory(logsDir)).toHaveLength(4);
      yield* manager.close({ threadId, terminalId, deleteHistory: true });
      expect(yield* fs.readDirectory(logsDir)).toHaveLength(2);
      yield* manager.close({ threadId: otherThread, deleteHistory: true });
      expect(yield* fs.readDirectory(logsDir)).toEqual([]);
    }),
  );

  it.effect.each([
    { source: "encoded", terminalId: DEFAULT_TERMINAL_ID },
    { source: "encoded", terminalId: "setup-setup-worktree-2" },
    { source: "sanitized", terminalId: DEFAULT_TERMINAL_ID },
  ])(
    "drops oversized $source history saved before folders were recorded, for $terminalId",
    ({ source, terminalId }) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const { manager, logsDir } = yield* createManager();
        const threadId = "m".repeat(100);
        const oldPath =
          source === "encoded"
            ? path.join(
                logsDir,
                `terminal_${Base64Url.encode(threadId)}${terminalId === DEFAULT_TERMINAL_ID ? "" : `_${Base64Url.encode(terminalId)}`}.log`,
              )
            : path.join(logsDir, `${threadId}.log`);
        yield* fs.writeFileString(oldPath, "old output\n");
        expect((yield* manager.open(openInput({ threadId, terminalId }))).history).toBe("");
        // Only the record of the folder it now runs in.
        const names = yield* fs.readDirectory(logsDir);
        expect(names).toHaveLength(1);
        expect(names[0]!.endsWith(".cwd")).toBe(true);
        expect(Buffer.byteLength(names[0]!)).toBeLessThanOrEqual(143);
        expect(yield* fs.exists(oldPath)).toBe(false);
        yield* manager.close({ threadId, terminalId, deleteHistory: true });
        expect(yield* fs.readDirectory(logsDir)).toEqual([]);
      }),
  );

  it.effect.each(["terminal", "thread"] as const)(
    "deletes compact and older encoded history when closing a %s",
    (scope) =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const { manager, logsDir } = yield* createManager();
        const threadId = "d".repeat(100);
        const terminalId = "setup-setup-worktree-2";
        yield* manager.open(openInput({ threadId, terminalId }));
        yield* manager.close({ threadId, terminalId });
        const oldPath = path.join(
          logsDir,
          `terminal_${Base64Url.encode(threadId)}_${Base64Url.encode(terminalId)}.log`,
        );
        yield* fs.writeFileString(oldPath, "stale copy\n");
        // Builds that hashed UTF-8 to hex named history "terminal_.<hex>".
        const utf8Hex = (id: string) => NodeCrypto.createHash("sha256").update(id).digest("hex");
        const utf8HexStem = path.join(
          logsDir,
          `terminal_.${utf8Hex(threadId)}_${utf8Hex(terminalId)}`,
        );
        yield* fs.writeFileString(`${utf8HexStem}.log`, "stale copy\n");
        yield* fs.writeFileString(`${utf8HexStem}.cwd`, "stale record\n");
        // A build between hashed UTF-16 code units under the same "terminal_.".
        const utf16Hex = (id: string) =>
          NodeCrypto.createHash("sha256").update(Buffer.from(id, "utf16le")).digest("hex");
        const utf16HexStem = path.join(
          logsDir,
          `terminal_.${utf16Hex(threadId)}_${utf16Hex(terminalId)}`,
        );
        yield* fs.writeFileString(`${utf16HexStem}.log`, "stale copy\n");
        yield* fs.writeFileString(`${utf16HexStem}.cwd`, "stale record\n");
        yield* fs.writeFileString(path.join(logsDir, "unrelated.log"), "keep\n");
        if (scope === "terminal") {
          yield* manager.close({ threadId, terminalId, deleteHistory: true });
        } else {
          yield* manager.close({ threadId, deleteHistory: true });
        }
        expect(yield* fs.readDirectory(logsDir)).toEqual(["unrelated.log"]);
      }),
  );

  it.effect("prefers bounded history over a stale encoded copy", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter, logsDir } = yield* createManager();
      const fs = yield* FileSystem.FileSystem;
      const threadId = "p".repeat(100);
      yield* manager.open(openInput({ threadId }));
      ptyAdapter.processes[0]!.emitData("current\n");
      yield* manager.close({ threadId });
      const oldPath = `${logsDir}/terminal_${Base64Url.encode(threadId)}.log`;
      yield* fs.writeFileString(oldPath, "stale\n");

      expect((yield* manager.open(openInput({ threadId }))).history).toBe("current\n");
      yield* manager.close({ threadId, terminalId: DEFAULT_TERMINAL_ID, deleteHistory: true });
      expect(yield* fs.readDirectory(logsDir)).toEqual([]);
    }),
  );

  it.effect("keeps a startup failure in the snapshot every later attachment receives", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      ptyAdapter.spawnFailures.push(new Error("forkpty(3) failed."));
      const startupFailure = {
        type: "snapshot",
        snapshot: {
          status: "error",
          error: expect.stringContaining("Failed to spawn PTY process"),
        },
      };
      const record = (events: TerminalAttachStreamEvent[]) => (event: TerminalAttachStreamEvent) =>
        Effect.sync(() => events.push(event));

      const creating: TerminalAttachStreamEvent[] = [];
      (yield* manager.attachStream(openInput(), record(creating)))();
      const resumed: TerminalAttachStreamEvent[] = [];
      (yield* manager.attachStream({ ...openInput(), resume: true }, record(resumed)))();
      const observed: TerminalAttachStreamEvent[] = [];
      (yield* manager.observeStream(
        { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID },
        record(observed),
      ))();
      expect([creating, resumed, observed]).toMatchObject([
        [startupFailure],
        [startupFailure],
        [startupFailure],
      ]);

      const restarted = yield* manager.open(openInput());
      expect(restarted.status).toBe("running");
      expect(restarted).not.toHaveProperty("error");
    }),
  );

  it.effect("retries with fallback shells when preferred shell spawn fails", () =>
    Effect.gen(function* () {
      const platform = yield* HostProcess.Platform;
      const missingShell =
        platform === "win32" ? "C:\\definitely\\missing-shell.exe" : "/definitely/missing-shell -l";
      const { manager, ptyAdapter } = yield* createManager(5, {
        shellResolver: () => missingShell,
      });
      ptyAdapter.spawnFailures.push(new Error("posix_spawnp failed."));

      const snapshot = yield* manager.open(openInput());

      assert.equal(snapshot.status, "running");
      expect(ptyAdapter.spawnInputs.length).toBeGreaterThanOrEqual(2);
      expect(ptyAdapter.spawnInputs[0]?.shell).toBe(
        platform === "win32" ? missingShell : "/definitely/missing-shell",
      );

      if (platform === "win32") {
        expect(
          ptyAdapter.spawnInputs.some(
            (input) =>
              input.shell === "pwsh.exe" ||
              input.shell === "powershell.exe" ||
              input.shell === "cmd.exe",
          ),
        ).toBe(true);
      } else {
        expect(
          ptyAdapter.spawnInputs
            .slice(1)
            .some((input) => input.shell !== "/definitely/missing-shell"),
        ).toBe(true);
      }
    }),
  );

  it.effect("prefers the configured terminal shell on win32", () =>
    Effect.gen(function* () {
      const shell = String.raw`C:\Program Files\Git\bin\bash.exe`;
      const { manager, ptyAdapter } = yield* createManager(5, {
        env: { T3CODE_TERMINAL_SHELL: ` ${shell} `, SHELL: "/bin/zsh" },
      }).pipe(Effect.provide(layerWithHostPlatform("win32")));

      yield* manager.open(openInput());

      expect(ptyAdapter.spawnInputs[0]?.shell).toBe(shell);
    }),
  );

  it.effect("lets script terminals keep the default shell without changing other terminals", () =>
    Effect.gen(function* () {
      const gitBash = String.raw`C:\Program Files\Git\bin\bash.exe`;
      const { manager, ptyAdapter } = yield* createManager(5, {
        env: { T3CODE_TERMINAL_SHELL: gitBash },
      }).pipe(Effect.provide(layerWithHostPlatform("win32")));

      yield* manager.open(openInput({ env: { T3CODE_TERMINAL_SHELL: "" } }));
      yield* manager.open(openInput({ terminalId: "interactive" }));

      expect(ptyAdapter.spawnInputs.map((input) => input.shell)).toEqual(["pwsh.exe", gitBash]);
    }),
  );

  // POSIX exec failures are asynchronous in node-pty; ConPTY has a separate readiness protocol.
  it.effect.skipIf(HostProcess.Platform.defaultValue() === "win32")(
    "resolves configured shells and falls back from invalid paths with the real PTY adapter",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-real-shell-" });
        const nonExecutable = path.join(baseDir, "not-executable");
        yield* fs.writeFileString(nonExecutable, "#!/bin/sh\nexit 0\n");
        yield* fs.chmod(nonExecutable, 0o644);
        const ptyAdapter = yield* PtyAdapter.PtyAdapter.pipe(Effect.provide(NodePtyAdapter.layer));
        const toolsDir = path.join(baseDir, "tools");
        const customShell = path.join(toolsDir, "custom-shell");
        yield* fs.makeDirectory(toolsDir);
        yield* fs.writeFileString(customShell, "#!/bin/sh\nexec /bin/sh\n");
        yield* fs.chmod(customShell, 0o755);
        const spacedDir = path.join(baseDir, "shells ");
        const spacedShell = path.join(spacedDir, "custom-shell");
        yield* fs.makeDirectory(spacedDir);
        yield* fs.writeFileString(spacedShell, "#!/bin/sh\nexec /bin/sh\n");
        yield* fs.chmod(spacedShell, 0o755);
        // Relative entries resolve in the folder the shell starts in, which is resolved.
        const resolvedCustomShell = path.join(yield* fs.realPath(toolsDir), "custom-shell");
        for (const { shell, searchPath, cwd, expectedShell } of [
          { shell: path.join(baseDir, "missing"), searchPath: "/bin", expectedShell: "/bin/sh" },
          { shell: nonExecutable, searchPath: "/bin", expectedShell: "/bin/sh" },
          { shell: "custom-shell", searchPath: "./tools", expectedShell: resolvedCustomShell },
          { shell: "custom-shell", searchPath: toolsDir, expectedShell: customShell },
          { shell: "custom-shell", searchPath: '"./tools"', expectedShell: resolvedCustomShell },
          {
            shell: "custom-shell",
            searchPath: ":/bin",
            cwd: toolsDir,
            expectedShell: resolvedCustomShell,
          },
          { shell: "custom-shell", searchPath: `${spacedDir}:/bin`, expectedShell: spacedShell },
        ] as ReadonlyArray<{
          shell: string;
          searchPath: string;
          cwd?: string;
          expectedShell: string;
        }>) {
          const spawnedShells: string[] = [];
          const manager = yield* TerminalManager.makeWithOptions({
            logsDir: path.join(baseDir, "logs"),
            ptyAdapter: {
              spawn: (input) => {
                spawnedShells.push(input.shell);
                return ptyAdapter.spawn(input);
              },
            },
            shellResolver: () => "/bin/sh",
            env: { ...process.env, T3CODE_TERMINAL_SHELL: shell, PATH: searchPath },
          });
          const snapshot = yield* manager.open(openInput({ cwd: cwd ?? baseDir }));
          expect(spawnedShells).toEqual([expectedShell]);
          expect(snapshot.status).toBe("running");
          yield* manager.close({ threadId: "thread-1" });
        }
      }),
  );

  it.effect("preserves Windows Path casing when appending managed ACP binaries", () =>
    Effect.gen(function* () {
      const fileSystem = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const cacheDir = yield* fileSystem.makeTempDirectoryScoped({
        prefix: "t3-terminal-acp-path-",
      });
      const installBin = path.join(
        cacheDir,
        "tools",
        "example-agent",
        "1.2.3",
        "windows-x86_64",
        "bin",
      );
      yield* fileSystem.makeDirectory(installBin, { recursive: true });
      yield* fileSystem.makeDirectory(path.join(cacheDir, "acp-registry"), { recursive: true });
      yield* fileSystem.writeFileString(
        path.join(cacheDir, "acp-registry", "registry.json"),
        encodeUnknownJson({
          version: "1.0.0",
          agents: [
            {
              id: "example-agent",
              name: "Example Agent",
              version: "1.2.3",
              description: "ACP Registry test agent",
              distribution: {
                binary: {
                  "windows-x86_64": {
                    archive: "https://registry.test/example-agent.zip",
                    cmd: "bin/example-agent.exe",
                  },
                },
              },
            },
          ],
        }),
      );
      const { manager, ptyAdapter } = yield* createManager(5, {
        managedBinaryCacheDir: cacheDir,
        managedBinaryToolsDir: path.join(cacheDir, "tools"),
        env: {
          ComSpec: "C:\\Windows\\System32\\cmd.exe",
          Path: "C:\\Windows\\System32",
          SystemRoot: "C:\\Windows",
        },
      }).pipe(
        Effect.provide(
          Layer.merge(
            layerWithHostPlatform("win32"),
            Layer.succeed(HostProcess.Architecture, "x64"),
          ),
        ),
      );

      yield* manager.open(openInput());

      const spawnEnv = ptyAdapter.spawnInputs[0]?.env;
      expect(spawnEnv?.PATH).toBeUndefined();
      expect(spawnEnv?.Path).toBe(`C:\\Windows\\System32;${installBin}`);
    }),
  );

  it.effect("falls back to built-in PowerShell by absolute path on Windows", () =>
    Effect.gen(function* () {
      const ptyAdapter = new FakePtyAdapter();
      const { manager } = yield* createManager(5, {
        ptyAdapter,
        env: {
          T3CODE_TERMINAL_SHELL: "C:\\missing\\custom-shell.exe",
          ComSpec: "C:\\Windows\\System32\\cmd.exe",
          PATH: "C:\\Windows\\System32",
          SystemRoot: "C:\\Windows",
        },
      }).pipe(Effect.provide(layerWithHostPlatform("win32")));
      ptyAdapter.spawnFailures.push(
        new Error("spawn custom-shell.exe ENOENT"),
        new Error("spawn pwsh.exe ENOENT"),
      );

      yield* manager.open(openInput());

      expect(ptyAdapter.spawnInputs.map((input) => input.shell)).toEqual([
        "C:\\missing\\custom-shell.exe",
        "pwsh.exe",
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      ]);
      expect(ptyAdapter.spawnInputs[1]?.args).toEqual(POWERSHELL_ARGS);
      expect(ptyAdapter.spawnInputs[2]?.args).toEqual(POWERSHELL_ARGS);
    }),
  );

  it.effect("opens pages in T3's browser unless BROWSER is already set", () =>
    Effect.gen(function* () {
      const browserCommand = "/home/me/.t3/userdata/bin/t3-browser";
      const parentEnv = { BROWSER: "firefox" };
      for (const [env, terminalEnv, providerUnset, expected] of [
        [{}, undefined, undefined, browserCommand],
        [parentEnv, undefined, undefined, "firefox"],
        [{}, { BROWSER: "" }, undefined, ""],
        [parentEnv, undefined, ["BROWSER"], undefined],
      ] as const) {
        const { manager, ptyAdapter } = yield* createManager(5, {
          env,
          browserCommand,
          ...(providerUnset === undefined
            ? {}
            : {
                resolveProviderInstanceEnvironment: () =>
                  Effect.succeed({ env: {}, unset: providerUnset }),
              }),
        }).pipe(Effect.provide(layerWithHostPlatform("linux")));
        yield* manager.open(
          openInput({
            ...(terminalEnv === undefined ? {} : { env: terminalEnv }),
            ...(providerUnset === undefined
              ? {}
              : { providerInstanceId: ProviderInstanceId.make("codex_work") }),
          }),
        );
        expect
          .soft(
            ptyAdapter.spawnInputs[0]!.env.BROWSER,
            JSON.stringify({ env, terminalEnv, providerUnset }),
          )
          .toBe(expected);
      }
    }),
  );

  it.effect("filters app runtime env variables from terminal sessions", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager(5, {
        env: {
          PORT: "5173",
          T3CODE_PORT: "3773",
          T3CODE_THREAD_ID: "server-thread",
          VITE_DEV_SERVER_URL: "http://localhost:5173",
          TEST_TERMINAL_KEEP: "keep-me",
          TMUX: "/tmp/tmux-1000/default,1234,0",
          TMUX_PANE: "%3",
          ZELLIJ_SESSION_NAME: "work",
          ZELLIJ_CONFIG_DIR: "/home/user/.config/zellij",
        },
      });
      yield* manager.open(openInput());
      yield* manager.open(
        openInput({
          terminalId: "explicit",
          env: { TMUX_PANE: "%9", T3CODE_THREAD_ID: "client-thread" },
        }),
      );
      const spawnInput = ptyAdapter.spawnInputs[0];
      expect(spawnInput).toBeDefined();
      if (!spawnInput) return;

      expect(spawnInput.env.PORT).toBeUndefined();
      expect(spawnInput.env.T3CODE_PORT).toBeUndefined();
      expect(spawnInput.env.T3CODE_THREAD_ID).toBe("thread-1");
      expect(ptyAdapter.spawnInputs[1]?.env.T3CODE_THREAD_ID).toBe("thread-1");
      expect(spawnInput.env.VITE_DEV_SERVER_URL).toBeUndefined();
      expect(spawnInput.env.TEST_TERMINAL_KEEP).toBe("keep-me");
      expect(spawnInput.env.TMUX).toBeUndefined();
      expect(spawnInput.env.TMUX_PANE).toBeUndefined();
      expect(spawnInput.env.ZELLIJ_SESSION_NAME).toBeUndefined();
      expect(spawnInput.env.ZELLIJ_CONFIG_DIR).toBe("/home/user/.config/zellij");
      expect(ptyAdapter.spawnInputs[1]?.env.TMUX_PANE).toBe("%9");
    }),
  );

  it.effect.each([
    {
      name: "drops the npm prefix of the nvm Node that started T3",
      platform: "linux" as const,
      execPath: "/home/user/.nvm/versions/node/v22/bin/node",
      prefix: "/home/user/.nvm/versions/node/v22",
      kept: false,
    },
    {
      name: "drops the npm prefix of the Homebrew Node that started T3",
      platform: "darwin" as const,
      execPath: "/opt/homebrew/Cellar/node/26.15.1_2/bin/node",
      prefix: "/opt/homebrew",
      kept: false,
    },
    {
      name: "keeps an npm prefix the user set",
      platform: "linux" as const,
      execPath: "/home/user/.nvm/versions/node/v22/bin/node",
      prefix: "/home/user/custom-prefix",
      kept: true,
    },
  ])("$name", ({ platform, execPath, prefix, kept }) =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager(5, {
        env: { npm_node_execpath: execPath, npm_config_prefix: prefix },
      }).pipe(Effect.provide(layerWithHostPlatform(platform)));
      yield* manager.open(openInput());
      const env = ptyAdapter.spawnInputs[0]?.env;
      expect(env?.npm_config_prefix).toBe(kept ? prefix : undefined);
    }),
  );

  it.effect.each([
    ["darwin", false, "en_US.UTF-8"],
    ["linux", true, "C.UTF-8"],
    ["linux", false, undefined],
  ] as const)(
    "a %s server with no locale, C.UTF-8 installed: %s, gives terminal shells %s",
    ([platform, installed, expected]) =>
      Effect.gen(function* () {
        // launchd and systemd start the background service with no LANG or LC_*.
        const fs = yield* FileSystem.FileSystem;
        const { manager, ptyAdapter } = yield* createManager(5, {
          env: { PATH: "/usr/bin:/bin" },
        }).pipe(
          Effect.provideService(FileSystem.FileSystem, {
            ...fs,
            exists: (path) =>
              path === "/usr/lib/locale/C.utf8/LC_CTYPE"
                ? Effect.succeed(installed)
                : fs.exists(path),
          }),
        );
        yield* manager.open(openInput());
        expect(ptyAdapter.spawnInputs).toHaveLength(1);
        expect(ptyAdapter.spawnInputs[0]?.env.LC_CTYPE).toBe(expected);
      }).pipe(Effect.provide(layerWithHostPlatform(platform))),
  );

  it.effect("strips AppImage runtime env from terminal sessions", () =>
    Effect.gen(function* () {
      const appDir = "/tmp/.mount_T3Codeabc123";
      const { manager, ptyAdapter } = yield* createManager(5, {
        env: {
          APPIMAGE: "/home/user/T3-Code.AppImage",
          APPDIR: appDir,
          ARGV0: "/home/user/T3-Code.AppImage",
          OWD: "/home/user/project",
          PATH: `${appDir}/usr/bin:${appDir}:/usr/local/bin:/usr/bin:/bin`,
          LD_LIBRARY_PATH: `${appDir}/usr/lib:/home/user/.local/lib`,
          XDG_DATA_DIRS: `${appDir}/usr/share:/usr/local/share:/usr/share`,
          GSETTINGS_SCHEMA_DIR: `${appDir}/usr/share/glib-2.0/schemas`,
          TEST_TERMINAL_KEEP: "keep-me",
        },
      });
      yield* manager.open(openInput());
      const spawnInput = ptyAdapter.spawnInputs[0];
      expect(spawnInput).toBeDefined();
      if (!spawnInput) return;

      for (const key of ["APPIMAGE", "APPDIR", "ARGV0", "OWD", "GSETTINGS_SCHEMA_DIR"]) {
        expect(spawnInput.env).not.toHaveProperty(key);
      }
      expect(spawnInput.env.PATH).toBe("/usr/local/bin:/usr/bin:/bin");
      expect(spawnInput.env.LD_LIBRARY_PATH).toBe("/home/user/.local/lib");
      expect(spawnInput.env.XDG_DATA_DIRS).toBe("/usr/local/share:/usr/share");
      expect(spawnInput.env.TEST_TERMINAL_KEEP).toBe("keep-me");
    }),
  );

  it.effect("resolves a provider instance environment before spawning", () =>
    Effect.gen(function* () {
      const providerInstanceId = ProviderInstanceId.make("codex_work");
      const { manager, ptyAdapter } = yield* createManager(5, {
        env: { T3CODE_SECRET: "server-only" },
        resolveProviderInstanceEnvironment: (requestedId, env) =>
          Effect.succeed({
            env: {
              ...env,
              PROVIDER_SECRET: requestedId === providerInstanceId ? "secret-value" : "wrong",
              CODEX_HOME: "/accounts/codex-work",
            },
            unset: [],
          }),
      });

      const snapshot = yield* manager.open(
        openInput({ providerInstanceId, env: { CLIENT_FLAG: "1" } }),
      );

      expect(ptyAdapter.spawnInputs[0]?.env.PROVIDER_SECRET).toBe("secret-value");
      expect(ptyAdapter.spawnInputs[0]?.env.CODEX_HOME).toBe("/accounts/codex-work");
      expect(ptyAdapter.spawnInputs[0]?.env.CLIENT_FLAG).toBe("1");
      expect(ptyAdapter.spawnInputs[0]?.env.T3CODE_SECRET).toBeUndefined();
      expect(snapshot).not.toHaveProperty("env");
      expect(snapshot).not.toHaveProperty("providerInstanceId");
    }),
  );

  it.effect("keeps an inherited value out of a provider secret that did not resolve", () =>
    Effect.gen(function* () {
      const path = yield* Path.Path;
      const serverSettings = yield* ServerSettings.ServerSettingsService;
      const { manager, ptyAdapter } = yield* createManager(5, {
        env: { OPENAI_API_KEY: "host-value", TEST_TERMINAL_KEEP: "keep-me" },
        resolveProviderInstanceEnvironment: (rawProviderInstanceId, env) =>
          TerminalManager.resolveProviderInstanceTerminalEnvironment({
            deriveProviderInstanceConfigMap,
            serverSettings,
            path,
            rawProviderInstanceId,
            env,
          }),
      });

      yield* manager.open(openInput({ providerInstanceId: ProviderInstanceId.make("codex_work") }));

      expect(ptyAdapter.spawnInputs[0]?.env).not.toHaveProperty("OPENAI_API_KEY");
      expect(ptyAdapter.spawnInputs[0]?.env.TEST_TERMINAL_KEEP).toBe("keep-me");
    }).pipe(
      Effect.provide(
        ServerSettings.layerTest({
          providerInstances: {
            [ProviderInstanceId.make("codex_work")]: {
              driver: ProviderDriverKind.make("codex"),
              environment: [
                {
                  name: "OPENAI_API_KEY",
                  value: {
                    provider: SecretProviderId.make("personal"),
                    reference: "op://Private/OpenAI/credential",
                  },
                  sensitive: true,
                },
              ],
            },
          },
        }),
      ),
    ),
  );

  it.effect.each([
    {
      name: "Codex home",
      driver: "codex",
      variable: "CODEX_HOME",
      config: { homePath: "/configured/codex" },
      expectedHome: "/configured/codex",
    },
    {
      name: "Claude home",
      driver: "claudeAgent",
      variable: "CLAUDE_CONFIG_DIR",
      config: { homePath: "/configured/claude" },
      expectedHome: "/configured/claude",
    },
  ])("prefers $name over the instance environment", ({ driver, variable, config, expectedHome }) =>
    Effect.gen(function* () {
      const path = yield* Path.Path;
      const serverSettings = yield* ServerSettings.ServerSettingsService;
      const environment = yield* TerminalManager.resolveProviderInstanceTerminalEnvironment({
        deriveProviderInstanceConfigMap,
        serverSettings,
        path,
        rawProviderInstanceId: "configured_home",
        env: undefined,
      });

      expect(environment.env[variable]).toBe(path.resolve(expectedHome));
    }).pipe(
      Effect.provide(
        ServerSettings.layerTest({
          providerInstances: {
            [ProviderInstanceId.make("configured_home")]: {
              driver: ProviderDriverKind.make(driver),
              environment: [{ name: variable, value: "~/.environment-account", sensitive: false }],
              config,
            },
          },
        }),
      ),
    ),
  );

  it.effect.each([
    { name: "keeps an inherited SQLite home", host: { CODEX_SQLITE_HOME: "/db" }, expected: "/db" },
    { name: "points a shadow home at the shared databases", host: {}, expected: "shared" },
  ])("$name in a Codex shadow terminal", ({ host, expected }) =>
    Effect.gen(function* () {
      const path = yield* Path.Path;
      const serverSettings = yield* ServerSettings.ServerSettingsService;
      const { manager, ptyAdapter } = yield* createManager(5, {
        env: host,
        resolveProviderInstanceEnvironment: (rawProviderInstanceId, env) =>
          TerminalManager.resolveProviderInstanceTerminalEnvironment({
            deriveProviderInstanceConfigMap,
            serverSettings,
            path,
            rawProviderInstanceId,
            env,
          }).pipe(Effect.provideService(HostProcess.Environment, host)),
      });

      yield* manager.open(
        openInput({ providerInstanceId: ProviderInstanceId.make("codex_shadow") }),
      );

      const env = ptyAdapter.spawnInputs[0]?.env;
      expect(env?.CODEX_HOME).toBe(path.resolve("/shadow"));
      expect(env?.CODEX_SQLITE_HOME).toBe(
        expected === "shared" ? path.resolve("/shared") : expected,
      );
    }).pipe(
      Effect.provide(
        ServerSettings.layerTest({
          providerInstances: {
            [ProviderInstanceId.make("codex_shadow")]: {
              driver: ProviderDriverKind.make("codex"),
              config: { homePath: "/shared", shadowHomePath: "/shadow" },
            },
          },
        }),
      ),
    ),
  );

  it.effect("passes an inherited relative CODEX_HOME through to a direct Codex terminal", () =>
    Effect.gen(function* () {
      const path = yield* Path.Path;
      const serverSettings = yield* ServerSettings.ServerSettingsService;
      const host = { CODEX_HOME: "./.codex" };
      const { manager, ptyAdapter } = yield* createManager(5, {
        env: host,
        resolveProviderInstanceEnvironment: (rawProviderInstanceId, env) =>
          TerminalManager.resolveProviderInstanceTerminalEnvironment({
            deriveProviderInstanceConfigMap,
            serverSettings,
            path,
            rawProviderInstanceId,
            env,
          }).pipe(Effect.provideService(HostProcess.Environment, host)),
      });

      yield* manager.open(
        openInput({ providerInstanceId: ProviderInstanceId.make("codex_direct") }),
      );

      expect(ptyAdapter.spawnInputs[0]?.env.CODEX_HOME).toBe("./.codex");
      expect(ptyAdapter.spawnInputs[0]?.env).not.toHaveProperty("CODEX_SQLITE_HOME");
    }).pipe(
      Effect.provide(
        ServerSettings.layerTest({
          providerInstances: {
            [ProviderInstanceId.make("codex_direct")]: {
              driver: ProviderDriverKind.make("codex"),
              config: {},
            },
          },
        }),
      ),
    ),
  );

  it.effect(
    "keeps a running terminal when only the order of unset provider variables changes",
    () =>
      Effect.gen(function* () {
        const providerInstanceId = ProviderInstanceId.make("codex_work");
        let unset = ["OPENAI_API_KEY", "ANTHROPIC_API_KEY"];
        const { manager, ptyAdapter } = yield* createManager(5, {
          resolveProviderInstanceEnvironment: () => Effect.succeed({ env: {}, unset }),
        });

        yield* manager.open(openInput({ providerInstanceId }));
        unset = ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"];
        yield* manager.open(openInput({ providerInstanceId }));

        expect(ptyAdapter.processes[0]?.killed).toBe(false);
        expect(ptyAdapter.spawnInputs).toHaveLength(1);
      }),
  );

  it.effect("force-kills a closed terminal that ignores SIGTERM when the manager shuts down", () =>
    Effect.gen(function* () {
      const scope = yield* Scope.make();
      const { manager, ptyAdapter } = yield* createManager(5, {
        processKillGraceMs: 1_000,
      }).pipe(Effect.provideService(Scope.Scope, scope));
      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0]!;
      const sigterm = yield* Deferred.make<void>();
      process.onKill = (signal) => {
        if (signal === "SIGTERM") Deferred.doneUnsafe(sigterm, Effect.void);
      };
      yield* manager.close({ threadId: "thread-1" });
      yield* Deferred.await(sigterm);

      const shutdown = yield* Scope.close(scope, Exit.void).pipe(Effect.forkChild);
      yield* TestClock.adjust("1 second");
      yield* Fiber.join(shutdown);

      const platform = yield* HostProcess.Platform;
      expect(process.killSignals).toEqual(
        platform === "win32" ? ["SIGTERM", "SIGKILL"] : ["SIGHUP", "SIGTERM", "SIGKILL"],
      );
      expect(process.exitListenerCount).toBe(0);
    }).pipe(Effect.provide(TestClock.layer())),
  );

  it.effect("starts bash as a login shell on macOS and Windows", () =>
    Effect.gen(function* () {
      for (const [platform, shell, args] of [
        ["darwin", "/bin/bash", ["-l"]],
        ["darwin", "/opt/homebrew/bin/bash", ["-l"]],
        ["linux", "/bin/bash", undefined],
        ["win32", "C:\\Program Files\\Git\\bin\\bash.exe", ["--login", "-i"]],
        ["win32", "C:/Program Files/Git/bin/bash.exe", ["--login", "-i"]],
        ["darwin", "/bin/zsh", ["-l", "-o", "nopromptsp"]],
        ["linux", "/bin/zsh", ["-o", "nopromptsp"]],
        ["linux", "/opt/team\\zsh", undefined],
        ["win32", "pwsh.exe", POWERSHELL_ARGS],
      ] as const) {
        const { manager, ptyAdapter } = yield* createManager(5, {
          shellResolver: () => shell,
        }).pipe(Effect.provide(layerWithHostPlatform(platform)));
        yield* manager.open(openInput());
        expect.soft(ptyAdapter.spawnInputs[0]?.args, `${platform} ${shell}`).toEqual(args);
      }
    }),
  );
  it.effect("removes evicted terminals from an existing metadata subscription", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager(5, {
        maxRetainedInactiveSessions: 1,
      });
      const first = openInput({ threadId: "first" });
      const second = openInput({ threadId: "second" });
      const exited = yield* Deferred.make<void>();
      const evicted = yield* Deferred.make<void>();
      const closed = yield* Deferred.make<void>();
      const liveIds = new Set<string>();
      const unsubscribe = yield* manager.subscribeMetadata((event) =>
        Effect.gen(function* () {
          if (event.type === "snapshot") {
            liveIds.clear();
            for (const terminal of event.terminals) liveIds.add(terminal.threadId);
          } else if (event.type === "upsert") {
            liveIds.add(event.terminal.threadId);
            if (event.terminal.threadId === first.threadId && event.terminal.status === "exited") {
              yield* Deferred.succeed(exited, undefined);
            }
          } else {
            liveIds.delete(event.threadId);
            if (event.threadId === first.threadId) yield* Deferred.succeed(evicted, undefined);
            if (event.threadId === second.threadId) yield* Deferred.succeed(closed, undefined);
          }
        }),
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));
      yield* manager.open(first);
      yield* manager.open(second);
      ptyAdapter.processes[0]!.emitExit({ exitCode: 0, signal: null });
      yield* Deferred.await(exited);
      expect(liveIds.has(first.threadId)).toBe(true);

      // A second inactive terminal evicts the first; one closing is not counted.
      ptyAdapter.processes[1]!.emitExit({ exitCode: 0, signal: null });
      yield* Deferred.await(evicted);
      yield* manager.close(second);
      yield* Deferred.await(closed);

      const freshIds: string[] = [];
      const stop = yield* manager.subscribeMetadata((event) =>
        Effect.sync(() => {
          if (event.type === "snapshot") {
            freshIds.push(...event.terminals.map((terminal) => terminal.threadId));
          }
        }),
      );
      stop();
      expect(freshIds).toEqual([]);
      expect(liveIds.has(first.threadId)).toBe(false);
    }),
  );

  it.effect("keeps a slow terminal available for reattachment after another terminal starts", () =>
    Effect.gen(function* () {
      const ptyAdapter = new GatedPtyAdapter();
      const { manager, baseDir } = yield* createManager(5, {
        ptyAdapter,
        maxRetainedInactiveSessions: 1,
      });
      const slow = openInput({ threadId: "first", cwd: baseDir });
      const gate = {
        spawning: yield* Deferred.make<void>(),
        release: yield* Deferred.make<void>(),
      };
      yield* Effect.addFinalizer(() => Deferred.succeed(gate.release, undefined));
      ptyAdapter.gate = gate;
      const opening = yield* manager.open(slow).pipe(Effect.forkChild({ startImmediately: true }));
      yield* Deferred.await(gate.spawning);
      yield* Effect.gen(function* () {
        yield* manager.open(openInput({ threadId: "second" }));
        ptyAdapter.spawnFailures.push(new Error("forkpty(3) failed."));
        expect((yield* manager.open(openInput({ threadId: "third" }))).status).toBe("error");
      }).pipe(Effect.ensuring(Deferred.succeed(gate.release, undefined)));
      expect((yield* Fiber.join(opening)).status).toBe("running");

      const events: TerminalAttachStreamEvent[] = [];
      const stop = yield* manager.attachStream({ ...slow, resume: true }, (event) =>
        Effect.sync(() => events.push(event)),
      );
      stop();
      expect(events[0]?.type).toBe("snapshot");
    }),
  );

  it.effect("removes terminal metadata subscriptions when initial delivery fails", () =>
    Effect.gen(function* () {
      const { manager } = yield* createManager();
      yield* manager.open(openInput({ threadId: "existing-thread" }));

      const leakedLiveEvents = yield* Ref.make(0);
      const exit = yield* Effect.exit(
        manager.subscribeMetadata((event) =>
          event.type === "snapshot"
            ? Effect.die("snapshot listener failed")
            : Ref.update(leakedLiveEvents, (count) => count + 1),
        ),
      );

      expect(Exit.isFailure(exit)).toBe(true);

      yield* manager.open(openInput({ threadId: "new-thread" }));
      expect(yield* Ref.get(leakedLiveEvents)).toBe(0);
    }),
  );

  it.effect("starts zsh as a login shell on macOS so ~/.zprofile is read", () =>
    Effect.gen(function* () {
      for (const shell of ["/bin/zsh", "/opt/homebrew/bin/zsh"]) {
        const { manager, ptyAdapter } = yield* createManager(5, {
          shellResolver: () => shell,
        }).pipe(Effect.provide(layerWithHostPlatform("darwin")));
        yield* manager.open(openInput());
        const args = ptyAdapter.spawnInputs[0]?.args ?? [];
        expect.soft(args, shell).toContain("-l");
        expect.soft(args, shell).toEqual(expect.arrayContaining(["-o", "nopromptsp"]));
      }
    }),
  );

  it.effect("finishes shell startup when its creating attachment is cancelled", () =>
    Effect.gen(function* () {
      const ptyAdapter = new GatedPtyAdapter();
      const { manager } = yield* createManager(5, { ptyAdapter });
      const input = openInput();
      const gate = {
        spawning: yield* Deferred.make<void>(),
        release: yield* Deferred.make<void>(),
      };
      ptyAdapter.gate = gate;
      const consumer = yield* Stream.runDrain(
        terminalOutputStream(
          (listener, registerCleanup) => manager.attachStream(input, listener, registerCleanup),
          (listener, registerCleanup) => manager.resyncStream(input, listener, registerCleanup),
        ),
      ).pipe(Effect.forkChild({ startImmediately: true }));
      yield* Deferred.await(gate.spawning);
      const cancelled = yield* Fiber.interrupt(consumer).pipe(
        Effect.forkChild({ startImmediately: true }),
      );
      yield* Deferred.succeed(gate.release, undefined);
      yield* Fiber.join(cancelled);

      const snapshots: TerminalAttachStreamEvent[] = [];
      const stop = yield* manager.attachStream(input, (event) =>
        Effect.sync(() => {
          snapshots.push(event);
        }),
      );
      stop();
      expect(snapshots).toMatchObject([
        { type: "snapshot", snapshot: { status: "running", pid: ptyAdapter.processes[0]?.pid } },
      ]);
      expect(ptyAdapter.processes).toHaveLength(1);
    }),
  );

  it.effect("resyncs bounded history and follows close/reopen across a stalled stream", () =>
    Effect.gen(function* () {
      const ptyAdapter = new GatedPtyAdapter();
      const historyByteLimit = 64 * 1024;
      const { manager } = yield* createManager(5, { ptyAdapter, historyByteLimit });
      const input = openInput();
      const pull = yield* Stream.toPull(
        terminalOutputStream(
          (listener, registerCleanup) => manager.attachStream(input, listener, registerCleanup),
          (listener, registerCleanup) => manager.resyncStream(input, listener, registerCleanup),
        ),
      );
      expect(yield* pull).toMatchObject([{ type: "snapshot", snapshot: { history: "" } }]);
      const process = ptyAdapter.processes[0]!;
      yield* publishPastOutputBudget(manager, process);

      const resumed = yield* pull;
      expect(resumed).toHaveLength(1);
      expect(resumed[0]?.type).toBe("snapshot");
      if (resumed[0]?.type !== "snapshot") throw new Error("Expected a recovery snapshot");
      expect(Buffer.byteLength(resumed[0].snapshot.history)).toBeLessThanOrEqual(historyByteLimit);
      expect(resumed[0].snapshot.history.endsWith("last\n")).toBe(true);
      process.emitData("after recovery\n");
      expect(yield* pull).toMatchObject([{ type: "output", data: "after recovery\n" }]);
      expect(ptyAdapter.spawnInputs).toHaveLength(1);

      yield* publishPastOutputBudget(manager, process);
      yield* manager.close(input);
      expect(yield* pull).toEqual([
        { type: "closed", threadId: input.threadId, terminalId: input.terminalId },
      ]);
      expect(ptyAdapter.spawnInputs).toHaveLength(1);
      yield* manager.open(input);
      expect(yield* pull).toMatchObject([
        { type: "snapshot", snapshot: { status: "running", pid: ptyAdapter.processes[1]!.pid } },
      ]);
      const reopenedProcess = ptyAdapter.processes[1]!;
      reopenedProcess.emitData("after reopen\n");
      expect(yield* pull).toMatchObject([{ type: "output", data: "after reopen\n" }]);

      yield* publishPastOutputBudget(manager, reopenedProcess);
      // Queue close/reopen ahead of recovery while another spawn owns the thread lock.
      const gate = {
        spawning: yield* Deferred.make<void>(),
        release: yield* Deferred.make<void>(),
      };
      ptyAdapter.gate = gate;
      const holder = yield* manager
        .open(openInput({ terminalId: "other" }))
        .pipe(Effect.forkChild({ startImmediately: true }));
      yield* Deferred.await(gate.spawning);
      const closed = yield* manager.close(input).pipe(Effect.forkChild({ startImmediately: true }));
      const reopened = yield* manager
        .open(input)
        .pipe(Effect.forkChild({ startImmediately: true }));
      const recovery = yield* pull.pipe(Effect.forkChild({ startImmediately: true }));
      reopenedProcess.emitData("old session\n");
      yield* Deferred.succeed(gate.release, undefined);
      yield* Fiber.join(holder);
      yield* Fiber.join(closed);
      yield* Fiber.join(reopened);

      const batch = yield* Fiber.join(recovery);
      expect(batch).toHaveLength(1);
      expect(batch[0]).toMatchObject({
        type: "snapshot",
        snapshot: { status: "running", pid: ptyAdapter.processes.at(-1)!.pid },
      });
      ptyAdapter.processes.at(-1)!.emitData("new session only\n");
      expect(yield* pull).toMatchObject([{ type: "output", data: "new session only\n" }]);
      expect(ptyAdapter.spawnInputs).toHaveLength(4);
    }),
  );

  it.effect("sends bounded attach streams only the history the client retains", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const maxHistoryBytes = 9;
      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0]!;
      const published = yield* Deferred.make<void>();
      const unsubscribe = yield* manager.subscribe((event) =>
        event.type === "output" && event.data === "yz\n"
          ? Deferred.succeed(published, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      process.emitData("aaaa\nx名😀");
      process.emitData("yz\n");
      yield* Deferred.await(published);
      unsubscribe();

      const full = yield* Stream.toPull(manager.attachOutputStream(openInput(), "full"));
      const bounded = yield* Stream.toPull(
        manager.attachOutputStream({ ...openInput(), maxHistoryBytes }, "bounded"),
      );
      const expectRetained = Effect.fnUntraced(function* () {
        const [fullEvents, boundedEvents] = [yield* full, yield* bounded];
        const fullSnapshot = fullEvents.at(-1);
        if (fullSnapshot?.type !== "snapshot") throw new Error("Expected a full snapshot");
        expect(boundedEvents.at(-1)).toEqual({
          ...fullSnapshot,
          snapshot: {
            ...fullSnapshot.snapshot,
            history: retainedTerminalHistory(fullSnapshot.snapshot.history, maxHistoryBytes),
          },
        });
        return fullSnapshot.snapshot.history;
      });

      expect(yield* expectRetained()).toBe("aaaa\nx名😀yz\n");
      // The cap starts inside 名, so the tail begins at the next code point.
      expect(retainedTerminalHistory("aaaa\nx名😀yz\n", maxHistoryBytes)).toBe("😀yz\n");
      process.emitData("after\n");
      expect(yield* full).toEqual(yield* bounded);

      yield* publishPastOutputBudget(manager, process);
      expect(yield* expectRetained()).toMatch(/last\n$/);

      process.emitExit({ exitCode: 0, signal: 0 });
      expect(yield* full).toEqual(yield* bounded);
      yield* manager.attachStream({ ...openInput(), restartIfNotRunning: true }, () => Effect.void);
      yield* expectRetained();
    }),
  );

  it.effect("observes terminal history and live output without changing the process", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const opened = yield* manager.open(openInput({ env: { OBSERVER_TEST: "original" } }));
      const process = ptyAdapter.processes[0]!;
      const historyReceived = yield* Deferred.make<void>();
      const unsubscribeHistory = yield* manager.subscribe((event) =>
        event.type === "output"
          ? Deferred.succeed(historyReceived, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      process.emitData("existing history\n");
      yield* Deferred.await(historyReceived);
      unsubscribeHistory();

      const observed = yield* Ref.make<ReadonlyArray<TerminalAttachStreamEvent>>([]);
      const liveReceived = yield* Deferred.make<void>();
      const unsubscribe = yield* manager.observeStream(
        { threadId: opened.threadId, terminalId: opened.terminalId },
        (event) =>
          Ref.update(observed, (events) => [...events, event]).pipe(
            Effect.andThen(
              event.type === "output"
                ? Deferred.succeed(liveReceived, undefined).pipe(Effect.asVoid)
                : Effect.void,
            ),
          ),
      );
      yield* Effect.addFinalizer(() => Effect.sync(unsubscribe));
      process.emitData("live output\n");
      yield* Deferred.await(liveReceived);

      expect(yield* Ref.get(observed)).toMatchObject([
        {
          type: "snapshot",
          snapshot: {
            cwd: opened.cwd,
            worktreePath: opened.worktreePath,
            pid: opened.pid,
            history: "existing history\n",
          },
        },
        { type: "output", data: "live output\n" },
      ]);
      expect(ptyAdapter.spawnInputs).toHaveLength(1);
      expect(ptyAdapter.spawnInputs[0]?.env.OBSERVER_TEST).toBe("original");
      expect(process.resizeCalls).toEqual([]);
      expect(process.writes).toEqual([]);
      expect(process.killSignals).toEqual([]);
    }),
  );

  it.effect("observes exited terminals without restarting and rejects missing sessions", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const missingEvents: TerminalAttachStreamEvent[] = [];
      const missing = yield* manager
        .observeStream({ threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID }, (event) =>
          Effect.sync(() => {
            missingEvents.push(event);
          }),
        )
        .pipe(Effect.flip);
      expect(missing._tag).toBe("TerminalSessionLookupError");
      expect(ptyAdapter.spawnInputs).toEqual([]);

      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0]!;
      const exited = yield* Deferred.make<void>();
      const unsubscribeExit = yield* manager.subscribe((event) =>
        event.type === "exited"
          ? Deferred.succeed(exited, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      process.emitExit({ exitCode: 7, signal: 0 });
      yield* Deferred.await(exited);
      unsubscribeExit();

      const events: TerminalAttachStreamEvent[] = [];
      const unsubscribe = yield* manager.observeStream(
        { threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID },
        (event) =>
          Effect.sync(() => {
            events.push(event);
          }),
      );
      unsubscribe();
      expect(events).toMatchObject([
        { type: "snapshot", snapshot: { status: "exited", exitCode: 7, pid: null } },
      ]);
      expect(ptyAdapter.spawnInputs).toHaveLength(1);
      expect(process.resizeCalls).toEqual([]);
      expect(process.writes).toEqual([]);
      expect(process.killSignals).toEqual([]);
      expect(missingEvents).toEqual([]);
    }),
  );

  it.effect("drains pending saves of evicted terminals before thread-wide history erase", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager(5, { maxRetainedInactiveSessions: 0 });
      yield* manager.open(openInput({ terminalId: "term-evicted" }));
      const firstProcess = ptyAdapter.processes[0]!;
      const outputSeen = yield* Deferred.make<void>();
      const unsub = yield* manager.subscribe((event) =>
        event.type === "output"
          ? Deferred.succeed(outputSeen, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      firstProcess.emitData("stale-secret");
      yield* Deferred.await(outputSeen);
      unsub();

      const exited = yield* Deferred.make<void>();
      const unsubExit = yield* manager.subscribe((event) =>
        event.type === "exited"
          ? Deferred.succeed(exited, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      firstProcess.emitExit({ exitCode: 0, signal: 0 });
      yield* Deferred.await(exited);
      unsubExit();

      // The exited session was evicted. Its last save may still be in flight.
      yield* manager.open(openInput({ threadId: "thread-other", terminalId: "term-other" }));

      // Close thread-1 with deleteHistory; the evicted terminal's pending save must drain before erase.
      yield* manager.close({ threadId: "thread-1", deleteHistory: true });

      // Reopening term-evicted must not resurrect erased text.
      const reopened = yield* manager.open(openInput({ terminalId: "term-evicted" }));
      expect(reopened.history).toBe("");
    }),
  );

  it.effect("finishes an interrupted close and keeps persisting output after a reopen", () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const writeStarted = yield* Deferred.make<void>();
      const releaseWrite = yield* Deferred.make<void>();
      yield* Effect.addFinalizer(() => Deferred.succeed(releaseWrite, undefined));
      let blockClosePersist = false;
      const { manager, ptyAdapter } = yield* createManager().pipe(
        Effect.provideService(
          FileSystem.FileSystem,
          FileSystem.FileSystem.of({
            ...fs,
            writeFileString: (filePath, data, options) =>
              Effect.gen(function* () {
                if (blockClosePersist) {
                  blockClosePersist = false;
                  yield* Deferred.succeed(writeStarted, undefined);
                  yield* Deferred.await(releaseWrite);
                }
                return yield* fs.writeFileString(filePath, data, options);
              }),
          }),
        ),
      );
      const exitOnKill = (process: FakePtyProcess) => {
        process.onKill = () => process.emitExit({ exitCode: 0, signal: 0 });
      };
      yield* manager.open(openInput());
      const process = ptyAdapter.processes[0]!;
      exitOnKill(process);
      const oldSeen = yield* Deferred.make<void>();
      const unsubOld = yield* manager.subscribe((event) =>
        event.type === "output" && event.data.includes("OLD")
          ? Deferred.succeed(oldSeen, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      process.emitData("OLD");
      yield* Deferred.await(oldSeen);
      unsubOld();

      blockClosePersist = true;
      const closing = yield* manager
        .close({ threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID })
        .pipe(Effect.forkChild({ startImmediately: true }));
      yield* Deferred.await(writeStarted);
      const interrupting = yield* Fiber.interrupt(closing).pipe(
        Effect.forkChild({ startImmediately: true }),
      );
      yield* Deferred.succeed(releaseWrite, undefined);
      yield* Fiber.join(interrupting);
      expect(Exit.hasInterrupts(yield* Fiber.await(closing))).toBe(true);

      // The close ran to its end despite the interrupt, so reopening restores its saved history.
      yield* manager.open(openInput());
      const reopenedProcess = ptyAdapter.processes[1]!;
      exitOnKill(reopenedProcess);
      const newSeen = yield* Deferred.make<void>();
      const unsubNew = yield* manager.subscribe((event) =>
        event.type === "output" && event.data.includes("NEW")
          ? Deferred.succeed(newSeen, undefined).pipe(Effect.asVoid)
          : Effect.void,
      );
      reopenedProcess.emitData("NEW");
      yield* Deferred.await(newSeen);
      unsubNew();

      yield* manager.close({ threadId: "thread-1", terminalId: DEFAULT_TERMINAL_ID });
      const reopened = yield* manager.open(openInput());
      exitOnKill(ptyAdapter.processes[2]!);
      expect(reopened.history).toBe("OLDNEW");
    }).pipe(Effect.provide(TestClock.layer())),
  );

  // Native mobile terminals answer queries with ordinary writes, not marked replies.
  it.effect("does not resend a query another viewer answered with an unmarked write", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const input = openInput();
      yield* manager.open(input);
      const process = ptyAdapter.processes[0]!;
      const query = "\u001b]11;?\u001b\\";
      const emitAndWait = Effect.fnUntraced(function* (data: string) {
        const seen = yield* Deferred.make<void>();
        const stop = yield* manager.subscribe((event) =>
          event.type === "output" && event.data === data
            ? Deferred.succeed(seen, undefined).pipe(Effect.asVoid)
            : Effect.void,
        );
        process.emitData(data);
        yield* Deferred.await(seen).pipe(Effect.ensuring(Effect.sync(stop)));
      });
      const pullUntil = Effect.fnUntraced(function* <E>(
        pull: Effect.Effect<ReadonlyArray<TerminalAttachStreamEvent>, E>,
        done: (event: TerminalAttachStreamEvent) => boolean,
      ) {
        const events: TerminalAttachStreamEvent[] = [];
        while (!events.some(done)) events.push(...(yield* pull));
        return events;
      });
      const output = (text: string) => (event: TerminalAttachStreamEvent) =>
        event.type === "output" && event.data.includes(text);

      const mobile = yield* Stream.toPull(manager.attachOutputStream(input, "mobile"));
      const web = yield* Stream.toPull(
        manager.attachOutputStream({ ...input, maxHistoryBytes: 1024 }, "web"),
      );
      const snapshot = (event: TerminalAttachStreamEvent) => event.type === "snapshot";
      yield* pullUntil(mobile, snapshot);
      yield* pullUntil(web, snapshot);
      yield* emitAndWait("hello\n");
      yield* pullUntil(mobile, output("hello"));
      yield* pullUntil(web, output("hello"));

      yield* emitAndWait(query);
      yield* pullUntil(mobile, output(query));
      yield* manager.write(
        {
          threadId: input.threadId,
          terminalId: input.terminalId,
          data: "\u001b]11;rgb:0/0/0\u001b\\",
        },
        "mobile",
      );
      const flood = "x".repeat(1024 * 1024);
      for (let chunk = 0; chunk < 9; chunk += 1) yield* emitAndWait(`${chunk}${flood}`);

      const recovered = yield* pullUntil(web, snapshot);
      yield* emitAndWait("done");
      recovered.push(...(yield* pullUntil(web, output("done"))));
      expect(recovered.some(output(query))).toBe(false);
    }),
  );

  it.effect.each([
    { writer: "no viewer", resent: false },
    { writer: "a refused caller", resent: true },
    { writer: "an unattached viewer", resent: true },
  ])("a write from $writer leaves a missed query to resend: $resent", ({ writer, resent }) =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager(5, { historyByteLimit: 1024 });
      const input = openInput();
      yield* manager.open(input);
      const process = ptyAdapter.processes[0]!;
      const query = "\u001b]11;?\u001b\\";
      const isOutput = (text: string) => (event: TerminalAttachStreamEvent) =>
        event.type === "output" && event.data.includes(text);
      const pullUntil = Effect.fnUntraced(function* <E>(
        pull: Effect.Effect<ReadonlyArray<TerminalAttachStreamEvent>, E>,
        done: (event: TerminalAttachStreamEvent) => boolean,
      ) {
        const events: TerminalAttachStreamEvent[] = [];
        while (!events.some(done)) events.push(...(yield* pull));
        return events;
      });

      const web = yield* Stream.toPull(manager.attachOutputStream(input, "web"));
      yield* web;
      // Overflow the web stream so it misses the query that follows.
      yield* publishPastOutputBudget(manager, process);
      const mobile = yield* Stream.toPull(manager.attachOutputStream(input, "mobile"));
      yield* mobile;
      process.emitData(query);
      yield* pullUntil(mobile, isOutput(query));

      const write = { threadId: input.threadId, terminalId: input.terminalId, data: "ls\r" };
      if (writer === "a refused caller") {
        expect(yield* manager.writeAuthorized(write, Effect.succeed(false))).toBe(false);
      } else {
        yield* manager.write(write, writer === "no viewer" ? undefined : "unattached");
      }

      const recovered = yield* pullUntil(web, (event) => event.type === "snapshot");
      process.emitData("done");
      recovered.push(...(yield* pullUntil(web, isOutput("done"))));
      expect(recovered.some(isOutput(query))).toBe(resent);
    }),
  );

  it.effect("does not resend queries a viewer missed while detached", () =>
    Effect.gen(function* () {
      const { manager, ptyAdapter } = yield* createManager();
      const input = openInput();
      yield* manager.open(input);
      const process = ptyAdapter.processes[0]!;
      const emitAndWait = Effect.fnUntraced(function* (data: string) {
        const seen = yield* Deferred.make<void>();
        const stop = yield* manager.subscribe((event) =>
          event.type === "output" && event.data === data
            ? Deferred.succeed(seen, undefined).pipe(Effect.asVoid)
            : Effect.void,
        );
        process.emitData(data);
        yield* Deferred.await(seen).pipe(Effect.ensuring(Effect.sync(stop)));
      });
      const attach = Effect.fnUntraced(function* (
        extra: { readonly afterSequence?: number; readonly sessionGeneration?: string } = {},
      ) {
        const events: TerminalAttachStreamEvent[] = [];
        const stop = yield* manager.attachStream(
          { ...input, ...extra },
          (event) => Effect.sync(() => events.push(event)),
          undefined,
          "viewer",
        );
        stop();
        return events;
      });

      yield* emitAndWait("hello\n");
      const [first] = yield* attach();
      if (first?.type !== "snapshot") throw new Error("Expected snapshot");
      yield* emitAndWait("\u001b]11;?\u001b\\$ prompt");

      const events = yield* attach({
        afterSequence: first.snapshot.sequence!,
        sessionGeneration: first.snapshot.sessionGeneration!,
      });
      expect(events.map((event) => event.type)).toEqual(["snapshot"]);
    }),
  );

  it.effect(
    "replays only missed output for incremental attach and observe, falling back on reset or eviction",
    () =>
      Effect.gen(function* () {
        const { manager, ptyAdapter } = yield* createManager(50, { historyByteLimit: 64 });
        const input = openInput();
        yield* manager.open(input);
        const process = ptyAdapter.processes[0]!;
        const emitAndWait = Effect.fnUntraced(function* (data: string) {
          const seen = yield* Deferred.make<number>();
          const stop = yield* manager.subscribe((event) =>
            event.type === "output" && event.data === data
              ? Deferred.succeed(seen, event.sequence ?? 0).pipe(Effect.asVoid)
              : Effect.void,
          );
          process.emitData(data);
          return yield* Deferred.await(seen).pipe(Effect.ensuring(Effect.sync(stop)));
        });

        const seqInitial = yield* emitAndWait("initial-history\n");

        const attachOnce = Effect.fnUntraced(function* (
          extra: {
            readonly afterSequence?: number;
            readonly sessionGeneration?: string;
          } = {},
        ) {
          const events: TerminalAttachStreamEvent[] = [];
          const stop = yield* manager.attachStream({ ...input, ...extra }, (event) =>
            Effect.sync(() => {
              events.push(event);
            }),
          );
          stop();
          const first = events[0];
          if (first?.type !== "snapshot") throw new Error("Expected snapshot");
          return first.snapshot;
        });

        const full = yield* attachOnce();
        expect(full.history).toBe("initial-history\n");
        expect(full.incremental).toBeUndefined();
        expect(full.sessionGeneration).toEqual(expect.any(String));
        expect(full.sequence).toBe(seqInitial);
        const gen1 = full.sessionGeneration!;

        // Caught up: 0 bytes replayed.
        const caughtUp = yield* attachOnce({
          afterSequence: seqInitial,
          sessionGeneration: gen1,
        });
        expect(caughtUp.incremental).toBe(true);
        expect(caughtUp.history).toBe("");
        expect(caughtUp.sequence).toBe(seqInitial);

        // New output after cursor: replays only the delta for both attach and observe.
        yield* emitAndWait("delta-1\n");
        const seqDelta = yield* emitAndWait("delta-2\n");
        const incremental = yield* attachOnce({
          afterSequence: seqInitial,
          sessionGeneration: gen1,
        });
        expect(incremental.incremental).toBe(true);
        expect(incremental.history).toBe("delta-1\ndelta-2\n");
        expect(incremental.sequence).toBe(seqDelta);

        const observedEvents: TerminalAttachStreamEvent[] = [];
        const stopObserve = yield* manager.observeStream(
          {
            threadId: input.threadId,
            terminalId: input.terminalId,
            afterSequence: seqInitial,
            sessionGeneration: gen1,
          },
          (event) => Effect.sync(() => observedEvents.push(event)),
        );
        stopObserve();
        expect(observedEvents[0]).toMatchObject({
          type: "snapshot",
          snapshot: {
            incremental: true,
            history: "delta-1\ndelta-2\n",
            sequence: seqDelta,
            sessionGeneration: gen1,
          },
        });

        // Wrong generation falls back to full snapshot.
        const wrongGen = yield* attachOnce({
          afterSequence: seqInitial,
          sessionGeneration: "stale-generation",
        });
        expect(wrongGen.incremental).toBeUndefined();
        expect(wrongGen.history).toBe("initial-history\ndelta-1\ndelta-2\n");

        // Delta exceeding maxHistoryBytes falls back to bounded full snapshot in both attach and observe.
        const boundedPull = yield* Stream.toPull(
          manager.attachOutputStream(
            { ...input, afterSequence: seqInitial, sessionGeneration: gen1, maxHistoryBytes: 4 },
            "bounded-inc",
          ),
        );
        const [boundedEvent] = yield* boundedPull;
        expect(boundedEvent).toMatchObject({
          type: "snapshot",
          snapshot: { history: "a-2\n" },
        });
        if (boundedEvent?.type === "snapshot") {
          expect(boundedEvent.snapshot.incremental).toBeUndefined();
        }

        const boundedObserved: TerminalAttachStreamEvent[] = [];
        const stopBoundedObserve = yield* manager.observeStream(
          {
            threadId: input.threadId,
            terminalId: input.terminalId,
            afterSequence: seqInitial,
            sessionGeneration: gen1,
            maxHistoryBytes: 4,
          },
          (event) => Effect.sync(() => boundedObserved.push(event)),
        );
        stopBoundedObserve();
        expect(boundedObserved[0]).toMatchObject({
          type: "snapshot",
          snapshot: { history: "a-2\n" },
        });
        if (boundedObserved[0]?.type === "snapshot") {
          expect(boundedObserved[0].snapshot.incremental).toBeUndefined();
        }

        // Overflow recovery (resyncStream) always sends a non-incremental snapshot bounded by maxHistoryBytes.
        const resyncEvents: TerminalAttachStreamEvent[] = [];
        const stopResync = yield* manager.resyncStream(
          {
            threadId: input.threadId,
            terminalId: input.terminalId,
            afterSequence: seqDelta,
            sessionGeneration: gen1,
            maxHistoryBytes: 4,
          },
          (event) => Effect.sync(() => resyncEvents.push(event)),
        );
        stopResync();
        expect(resyncEvents[0]).toMatchObject({
          type: "snapshot",
          snapshot: { history: "a-2\n", sequence: seqDelta, sessionGeneration: gen1 },
        });
        if (resyncEvents[0]?.type === "snapshot") {
          expect(resyncEvents[0].snapshot.incremental).toBeUndefined();
        }

        // Eviction past the 64-byte delta ring falls back to full snapshot.
        yield* emitAndWait("x".repeat(40));
        const seqAfterOverflow = yield* emitAndWait("y".repeat(40));
        const evicted = yield* attachOnce({
          afterSequence: seqInitial,
          sessionGeneration: gen1,
        });
        expect(evicted.incremental).toBeUndefined();
        expect(evicted.history.endsWith("y".repeat(40))).toBe(true);
        const caughtUpAfterOverflow = yield* attachOnce({
          afterSequence: seqAfterOverflow,
          sessionGeneration: gen1,
        });
        expect(caughtUpAfterOverflow.incremental).toBe(true);
        expect(caughtUpAfterOverflow.history).toBe("");

        // Clear rotates sessionGeneration so stale cursors always receive a clean full reset.
        yield* manager.clear({ threadId: input.threadId, terminalId: input.terminalId });
        yield* emitAndWait("after-clear\n");
        const afterClear = yield* attachOnce({
          afterSequence: seqAfterOverflow,
          sessionGeneration: gen1,
        });
        expect(afterClear.incremental).toBeUndefined();
        expect(afterClear.history).toBe("after-clear\n");
        expect(afterClear.sessionGeneration).not.toBe(gen1);
      }),
  );

  it.effect(
    "falls back to a full snapshot when afterSequence lands inside an unfinished escape sequence",
    () =>
      Effect.gen(function* () {
        const { manager, ptyAdapter } = yield* createManager();
        const input = openInput();
        const opened = yield* manager.open(input);
        const gen = opened.sessionGeneration!;
        const process = ptyAdapter.processes[0]!;
        const emitAndWait = Effect.fnUntraced(function* (data: string) {
          const seen = yield* Deferred.make<number>();
          const stop = yield* manager.subscribe((event) =>
            event.type === "output" && event.data === data
              ? Deferred.succeed(seen, event.sequence ?? 0).pipe(Effect.asVoid)
              : Effect.void,
          );
          process.emitData(data);
          return yield* Deferred.await(seen).pipe(Effect.ensuring(Effect.sync(stop)));
        });

        yield* emitAndWait("before");
        const seqPending = yield* emitAndWait("\u001b[3");
        const seqDone = yield* emitAndWait("1mred\n");

        const eventsPending: TerminalAttachStreamEvent[] = [];
        const stopPending = yield* manager.attachStream(
          { ...input, afterSequence: seqPending, sessionGeneration: gen },
          (event) => Effect.sync(() => eventsPending.push(event)),
        );
        stopPending();
        expect(eventsPending[0]).toMatchObject({
          type: "snapshot",
          snapshot: { history: "before\u001b[31mred\n" },
        });
        if (eventsPending[0]?.type === "snapshot") {
          expect(eventsPending[0].snapshot.incremental).toBeUndefined();
        }

        const eventsDone: TerminalAttachStreamEvent[] = [];
        const stopDone = yield* manager.attachStream(
          { ...input, afterSequence: seqDone, sessionGeneration: gen },
          (event) => Effect.sync(() => eventsDone.push(event)),
        );
        stopDone();
        expect(eventsDone[0]).toMatchObject({
          type: "snapshot",
          snapshot: { history: "", incremental: true, sequence: seqDone },
        });
      }),
  );

  it.effect(
    "replays missed output when activity bumps eventSequence and returns empty incremental delta once caught up on output",
    () =>
      Effect.gen(function* () {
        const { manager, ptyAdapter } = yield* createManager();
        const input = openInput();
        const opened = yield* manager.open(input);
        const gen = opened.sessionGeneration!;
        const process = ptyAdapter.processes[0]!;
        const emitAndWait = Effect.fnUntraced(function* (data: string) {
          const seen = yield* Deferred.make<number>();
          const stop = yield* manager.subscribe((event) =>
            event.type === "output" && event.data === data
              ? Deferred.succeed(seen, event.sequence ?? 0).pipe(Effect.asVoid)
              : Effect.void,
          );
          process.emitData(data);
          return yield* Deferred.await(seen).pipe(Effect.ensuring(Effect.sync(stop)));
        });
        const attachOnce = Effect.fnUntraced(function* (afterSequence: number) {
          const events: TerminalAttachStreamEvent[] = [];
          const stop = yield* manager.attachStream(
            { ...input, afterSequence, sessionGeneration: gen },
            (event) => Effect.sync(() => events.push(event)),
          );
          stop();
          const first = events[0];
          if (first?.type !== "snapshot") throw new Error("Expected snapshot");
          return first.snapshot;
        });

        const seqBefore = yield* emitAndWait("before\n");
        const seqOutput = yield* emitAndWait("during-race\n");
        // Resize emits an activity event that advances session.eventSequence past seqOutput.
        yield* manager.resize({
          threadId: input.threadId,
          terminalId: input.terminalId,
          cols: 120,
          rows: 40,
        });

        // A client that kept afterSequence at seqBefore (ignoring activity) receives the missed output.
        const missed = yield* attachOnce(seqBefore);
        expect(missed.incremental).toBe(true);
        expect(missed.history).toBe("during-race\n");
        expect(missed.sequence).toBeGreaterThan(seqOutput);

        // A client that already received seqOutput (without advancing on activity) replays 0 bytes.
        const caughtUp = yield* attachOnce(seqOutput);
        expect(caughtUp.incremental).toBe(true);
        expect(caughtUp.history).toBe("");
        expect(caughtUp.sequence).toBe(missed.sequence);
      }),
  );
});
