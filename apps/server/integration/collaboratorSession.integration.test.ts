// A collaborator session end to end: a real `t3 serve` process on a temp home, paired and driven
// over its real HTTP and WebSocket transports, as a collaborator's own client would.
import * as NodeServices from "@effect/platform-node/NodeServices";
import * as NodeWS from "@effect/platform-node/NodeWS";
import { assert, it } from "@effect/vitest";
import { AuthAccessReadScope, AuthAccessWriteScope } from "@t3tools/contracts/auth";
import type { AssetResource } from "@t3tools/contracts/assets";
import {
  CLIENT_CAPABILITIES_QUERY_PARAM,
  ORCHESTRATION_PROTOCOL_HEADER,
  ORCHESTRATION_PROTOCOL_VERSION,
} from "@t3tools/contracts/environment";
import {
  COLLABORATOR_ACCESS_CAPABILITY,
  type CollaboratorAccessLevel,
  type CollaboratorId,
} from "@t3tools/contracts/collaborator";
import { COLLABORATOR_WS_METHODS, WS_METHODS, WsRpcGroup } from "@t3tools/contracts/rpc";
import {
  CommandId,
  MessageId,
  ProjectId,
  ThreadId,
  TurnItemId,
} from "@t3tools/contracts/baseSchemas";
import {
  ORCHESTRATION_V2_WS_METHODS,
  type OrchestrationV2Command,
  type OrchestrationV2ShellStreamItem,
} from "@t3tools/contracts/orchestrationV2";
import { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import * as NetService from "@t3tools/shared/Net";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Cause from "effect/Cause";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Queue from "effect/Queue";
import * as Stream from "effect/Stream";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as ChildProcess from "effect/process/ChildProcess";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";
import * as RpcClient from "effect/rpc/RpcClient";
import * as RpcSerialization from "effect/rpc/RpcSerialization";
import * as Socket from "effect/socket/Socket";
import * as NodeSqlite from "node:sqlite";

import { encodeThreadHistoryCursor } from "../src/orchestration-v2/threadHistoryPaging.ts";

const SERVER_BIN = new URL("../src/bin.ts", import.meta.url);
// Codex is a command that only fails and every other provider is off: nothing here reaches a model.
const PROVIDERS = ["codex", "claudeAgent", "cursor", "muse", "pi", "opencode", "antigravity"];

// Credentials need an encrypted route, so requests arrive as a TLS proxy on this machine sends them.
const VIA_TLS_PROXY = { "x-forwarded-proto": "https" };
const layerProxiedWebSocket = Layer.succeed(Socket.WebSocketConstructor, (url) => {
  const socket = new NodeWS.WebSocket(url, { headers: VIA_TLS_PROXY });
  return socket as unknown as globalThis.WebSocket;
});

interface Server {
  readonly origin: string;
  /** The one-time owner pairing code `t3 serve` prints. */
  readonly ownerCode: string;
}

/** Starts `t3 serve` in the caller's scope and waits for the pairing details it prints. */
const startServer = Effect.fn("collaboratorE2e.startServer")(function* (
  collaboratorSharingEnabled = true,
) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner;
  const home = yield* fs.makeTempDirectoryScoped({ prefix: "t3-collaborator-e2e-" });
  const noModel = path.join(home, "no-model");
  yield* fs.writeFileString(noModel, "#!/bin/sh\nexit 1\n", { mode: 0o755 });
  yield* fs.makeDirectory(path.join(home, "userdata"), { recursive: true });
  yield* fs.writeFileString(
    path.join(home, "userdata/settings.json"),
    JSON.stringify({
      collaboratorSharingEnabled,
      ownerDisplayName: "Host Owner",
      providerInstances: Object.fromEntries(
        PROVIDERS.map((driver) => [
          driver,
          driver === "codex"
            ? { driver, enabled: true, config: { binaryPath: noModel } }
            : { driver, enabled: false },
        ]),
      ),
    }),
  );
  const port = yield* (yield* NetService.NetService).reserveLoopbackPort();
  const hostEnvironment = yield* HostProcess.Environment;
  const child = yield* spawner.spawn(
    ChildProcess.make(
      yield* HostProcess.ExecutablePath,
      [
        yield* path.fromFileUrl(SERVER_BIN),
        "serve",
        "--base-dir",
        home,
        "--host",
        "127.0.0.1",
        "--port",
        String(port),
      ],
      {
        cwd: home,
        // Only what a fresh machine has: nothing of the T3 Code session running this test.
        env: {
          PATH: hostEnvironment.PATH,
          HOME: home,
          T3CODE_AUTO_BOOTSTRAP_PROJECT_FROM_CWD: "0",
        },
        extendEnv: false,
        stdin: "ignore",
        stdout: "pipe",
        stderr: "inherit",
        forceKillAfter: "5 seconds",
      },
    ),
  );
  const ready = yield* Deferred.make<Server>();
  yield* child.stdout.pipe(
    Stream.decodeText(),
    Stream.splitLines,
    Stream.runForEach((line) => {
      const pairing = /^Pairing URL: (https?:\/\/[^/]+)\/pair#token=(\S+)$/.exec(line.trim());
      return pairing === null
        ? Effect.void
        : Deferred.succeed(ready, { origin: pairing[1]!, ownerCode: pairing[2]! });
    }),
    Effect.ignore,
    Effect.forkScoped,
  );
  const server = yield* Effect.raceFirst(
    Deferred.await(ready),
    child.exitCode.pipe(
      Effect.flatMap((code) => Effect.die(`t3 serve exited with ${code} before it was ready`)),
    ),
  );
  return { ...server, home };
});

const http = Effect.fn("collaboratorE2e.http")(function* <Body = unknown>(
  origin: string,
  method: "GET" | "POST",
  route: string,
  options: {
    readonly bearer?: string;
    readonly json?: unknown;
    readonly form?: Readonly<Record<string, string>>;
  } = {},
) {
  const client = yield* HttpClient.HttpClient;
  let request = HttpClientRequest.make(method)(`${origin}${route}`).pipe(
    HttpClientRequest.setHeader(
      ORCHESTRATION_PROTOCOL_HEADER,
      String(ORCHESTRATION_PROTOCOL_VERSION),
    ),
    HttpClientRequest.setHeaders(VIA_TLS_PROXY),
  );
  if (options.bearer !== undefined)
    request = HttpClientRequest.bearerToken(request, options.bearer);
  if (options.json !== undefined) request = HttpClientRequest.bodyJsonUnsafe(request, options.json);
  if (options.form !== undefined) request = HttpClientRequest.bodyUrlParams(request, options.form);
  const response = yield* client.execute(request);
  const text = yield* response.text;
  // Each caller names the fields it reads; a missing one fails its assertion.
  return { status: response.status, body: (text === "" ? {} : JSON.parse(text)) as Partial<Body> };
});

/** Redeems a pairing code the way a client does and returns its bearer token. */
const redeem = Effect.fn("collaboratorE2e.redeem")(function* (
  origin: string,
  code: string,
  capabilities?: string,
) {
  return yield* http<{
    readonly access_token: string;
    readonly collaborator: { readonly id: string };
  }>(origin, "POST", "/oauth/token", {
    form: {
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: code,
      subject_token_type: "urn:t3:params:oauth:token-type:environment-bootstrap",
      requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
      ...(capabilities === undefined ? {} : { capabilities }),
    },
  });
});

const mintTicket = Effect.fn("collaboratorE2e.mintTicket")(function* (
  origin: string,
  bearer: string,
) {
  const response = yield* http<{ readonly ticket: string }>(
    origin,
    "POST",
    "/api/auth/websocket-ticket",
    { bearer },
  );
  assert.equal(response.status, 200, JSON.stringify(response.body));
  return String(response.body.ticket);
});

const socketUrl = (origin: string, ticket: string, collaborator: boolean) => {
  const url = new URL("/ws", origin.replace(/^http/, "ws"));
  url.searchParams.set("orchestrationProtocol", String(ORCHESTRATION_PROTOCOL_VERSION));
  url.searchParams.set("wsTicket", ticket);
  if (collaborator) {
    url.searchParams.set(CLIENT_CAPABILITIES_QUERY_PARAM, COLLABORATOR_ACCESS_CAPABILITY);
  }
  return url.toString();
};

/** The typed socket client, built into the caller's scope so it closes with it. */
const connect = Effect.fn("collaboratorE2e.connect")(function* (
  origin: string,
  bearer: string,
  collaborator: boolean,
) {
  const ticket = yield* mintTicket(origin, bearer);
  const protocol = yield* Layer.build(
    RpcClient.layerProtocolSocket().pipe(
      Layer.provide(Socket.layerWebSocket(socketUrl(origin, ticket, collaborator))),
      Layer.provide(RpcSerialization.layerJson),
      Layer.provide(layerProxiedWebSocket),
    ),
  );
  return yield* RpcClient.make(WsRpcGroup).pipe(Effect.provideContext(protocol));
});

/** Whether the server accepts this socket upgrade; it refuses with an HTTP error before upgrading. */
const upgradeAccepted = (url: string) =>
  Effect.callback<boolean>((resume) => {
    const socket = new NodeWS.WebSocket(url, { headers: VIA_TLS_PROXY });
    socket.addEventListener("open", () => {
      socket.close();
      resume(Effect.succeed(true));
    });
    socket.addEventListener("error", () => resume(Effect.succeed(false)));
    return Effect.sync(() => socket.close());
  });

/** Collects a stream's items into a queue from a scoped fiber; the queue fails as the stream does. */
const collect = <A, E>(stream: Stream.Stream<A, E>) =>
  Effect.gen(function* () {
    const items = yield* Queue.unbounded<A, E | Cause.Done>();
    const fiber = yield* stream.pipe(
      Stream.runForEach((item) => Queue.offer(items, item)),
      Effect.onExit((exit) =>
        Exit.isSuccess(exit) ? Queue.end(items) : Queue.failCause(items, exit.cause),
      ),
      Effect.forkScoped,
    );
    return { items, fiber };
  });

/** Takes items until one matches, returning it. */
const takeUntil = <A, E>(
  items: Queue.Dequeue<A, E | Cause.Done>,
  match: (item: A) => boolean,
): Effect.Effect<A, E | Cause.Done> =>
  Queue.take(items).pipe(Effect.filterOrElse(match, () => takeUntil(items, match)));

it.live(
  "the CLI's create turns collaborator sharing on, and only for a caller with settings:write",
  () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const { origin, ownerCode, home } = yield* startServer(false);
      const owner = String((yield* redeem(origin, ownerCode)).body.access_token);
      const sharingOnDisk = fs
        .readFileString(path.join(home, "userdata/settings.json"))
        .pipe(Effect.map((text) => JSON.parse(text).collaboratorSharingEnabled));
      const create = (bearer: string, name: string) =>
        http<{ readonly sharingTurnedOn: true }>(origin, "POST", "/api/collaborators", {
          bearer,
          json: { name, defaultAccess: "read", enableSharing: true },
        });

      // A device that may manage people but not settings cannot turn sharing on this way.
      const narrowCode = yield* http<{ readonly credential: string }>(
        origin,
        "POST",
        "/api/auth/pairing-token",
        { bearer: owner, json: { scopes: [AuthAccessReadScope, AuthAccessWriteScope] } },
      );
      assert.equal(narrowCode.status, 200);
      const narrow = yield* redeem(origin, String(narrowCode.body.credential));
      const refused = yield* create(String(narrow.body.access_token), "Ann");
      assert.equal(refused.status, 403);
      assert.include(JSON.stringify(refused.body), "settings:write");
      assert.equal(yield* sharingOnDisk, false);

      const first = yield* create(owner, "Bob");
      assert.equal(first.status, 200, JSON.stringify(first.body));
      assert.equal(first.body.sharingTurnedOn, true);
      assert.equal(yield* sharingOnDisk, true);

      const second = yield* create(owner, "Cara");
      assert.equal(second.status, 200, JSON.stringify(second.body));
      assert.isUndefined(second.body.sharingTurnedOn);
    }).pipe(
      Effect.scoped,
      Effect.provide(Layer.mergeAll(NodeServices.layer, NetService.layer, FetchHttpClient.layer)),
    ),
);

it.live(
  "a collaborator pairs, sees only its share, is held to its level, and loses access on unshare and revoke",
  () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const { origin, ownerCode, home } = yield* startServer();

      const ownerToken = yield* redeem(origin, ownerCode);
      assert.equal(ownerToken.status, 200, JSON.stringify(ownerToken.body));
      const owner = String(ownerToken.body.access_token);
      const ownerRpc = yield* connect(origin, owner, false);

      // One project with a shared thread and a private one.
      const workspace = path.join(home, "workspace");
      yield* fs.makeDirectory(workspace);
      const projectId = ProjectId.make("project-e2e");
      const created = yield* http(origin, "POST", "/api/projects/mutate", {
        bearer: owner,
        json: {
          type: "project.create",
          commandId: "cmd-project",
          projectId,
          title: "Workspace",
          workspaceRoot: workspace,
        },
      });
      assert.equal(created.status, 200);
      let commands = 0;
      const dispatch = (
        rpc: typeof ownerRpc,
        command: Record<string, unknown> & { readonly type: OrchestrationV2Command["type"] },
      ) =>
        rpc[ORCHESTRATION_V2_WS_METHODS.dispatchCommand]({
          commandId: CommandId.make(`cmd-${++commands}`),
          ...command,
        } as OrchestrationV2Command);
      const createThread = (threadId: ThreadId) =>
        dispatch(ownerRpc, {
          type: "thread.create",
          threadId,
          projectId,
          title: threadId,
          modelSelection: { instanceId: ProviderInstanceId.make("codex"), model: "gpt-5.1-codex" },
          runtimeMode: "approval-required",
          interactionMode: "default",
          branch: null,
          worktreePath: null,
          createdBy: "user",
          creationSource: "web",
        });
      const sharedThread = ThreadId.make("thread-shared");
      const privateThread = ThreadId.make("thread-private");
      yield* createThread(sharedThread);
      yield* createThread(privateThread);

      const addCollaborator = Effect.fn("addCollaborator")(function* (
        name: string,
        access: CollaboratorAccessLevel,
      ) {
        const response = yield* http<{ readonly collaborator: { readonly id: CollaboratorId } }>(
          origin,
          "POST",
          "/api/collaborators",
          { bearer: owner, json: { name, defaultAccess: access } },
        );
        assert.equal(response.status, 200);
        const collaboratorId = response.body.collaborator!.id;
        const shared = yield* ownerRpc[COLLABORATOR_WS_METHODS.threadSharesSet]({
          threadId: sharedThread,
          collaboratorId,
          access,
        });
        assert.equal(
          shared.collaboration?.shares.find((share) => share.collaboratorId === collaboratorId)
            ?.access,
          access,
        );
        // The workspace profile, so refusals below come from the thread's level, not the scopes.
        const pairing = yield* http<{ readonly credential: string }>(
          origin,
          "POST",
          "/api/collaborators/pairing-credential",
          { bearer: owner, json: { collaboratorId, collaboratorProfile: "workspace" } },
        );
        assert.equal(pairing.status, 200);
        const code = String(pairing.body.credential);
        // A client that cannot show collaborator access is refused without spending the code.
        assert.equal((yield* redeem(origin, code)).status, 401);
        const token = yield* redeem(origin, code, COLLABORATOR_ACCESS_CAPABILITY);
        assert.equal(token.status, 200);
        assert.equal(token.body.collaborator?.id, collaboratorId);
        return { collaboratorId, bearer: String(token.body.access_token) };
      });

      const reader = yield* addCollaborator("Ada Reader", "read");
      const readerRpc = yield* connect(origin, reader.bearer, true);
      const readerShell = yield* collect(
        readerRpc[ORCHESTRATION_V2_WS_METHODS.subscribeShell]({ requestCompletionMarker: true }),
      );
      const snapshot = yield* takeUntil(readerShell.items, (item) => item.kind === "snapshot");
      assert(snapshot.kind === "snapshot");
      assert.deepEqual(
        snapshot.snapshot.threads.map((thread) => [thread.id, thread.threadAccess]),
        [[sharedThread, "read"]],
      );
      yield* takeUntil(readerShell.items, (item) => item.kind === "synchronized");

      // The HTTP API refuses owner endpoints and scopes the ones it allows.
      const adminRead = yield* http<{ readonly code: string }>(
        origin,
        "GET",
        "/api/collaborators",
        {
          bearer: reader.bearer,
        },
      );
      assert.equal(adminRead.status, 403);
      assert.equal(adminRead.body.code, "collaborator_forbidden");
      const httpShell = yield* http<{ readonly threads: ReadonlyArray<{ readonly id: string }> }>(
        origin,
        "GET",
        "/api/orchestration/shell",
        { bearer: reader.bearer },
      );
      assert.equal(httpShell.status, 200);
      assert.deepEqual(
        httpShell.body.threads?.map((thread) => thread.id),
        [sharedThread],
      );

      const refusals = yield* Effect.all({
        turn: dispatch(readerRpc, {
          type: "message.dispatch",
          threadId: sharedThread,
          messageId: MessageId.make("message-reader"),
          text: "run something",
          attachments: [],
          dispatchMode: { type: "start_immediately" },
          createdBy: "user",
          creationSource: "web",
        }).pipe(Effect.exit),
        terminal: readerRpc[WS_METHODS.terminalOpen]({
          threadId: sharedThread,
          terminalId: "term-reader",
          cwd: workspace,
        }).pipe(Effect.exit),
        fileWrite: readerRpc[WS_METHODS.projectsWriteFile]({
          cwd: workspace,
          relativePath: "owned.txt",
          contents: "written by a reader",
        }).pipe(Effect.exit),
        git: readerRpc[WS_METHODS.vcsCreateRef]({
          cwd: workspace,
          refName: "reader-branch",
          switchRef: true,
        }).pipe(Effect.exit),
        privateThread: readerRpc[ORCHESTRATION_V2_WS_METHODS.getThreadProjection]({
          threadId: privateThread,
        }).pipe(Effect.exit),
      });
      // The thread's level refuses each, not the session's scopes or a malformed request.
      assert.deepEqual(
        Object.fromEntries(
          Object.entries(refusals).map(([name, exit]: [string, Exit.Exit<unknown, unknown>]) => [
            name,
            Exit.isFailure(exit) ? (Cause.squash(exit.cause) as Error).message : "allowed",
          ]),
        ),
        {
          turn: "You do not have access to do that on this thread.",
          terminal: "Your access to this thread does not allow that.",
          fileWrite: "That folder is not a workspace you can change.",
          git: "That folder is not a workspace you can change.",
          privateThread: "That thread does not exist or is not shared with you.",
        },
      );
      assert.isFalse(yield* fs.exists(path.join(workspace, "owned.txt")));

      const writer = yield* addCollaborator("Grace Writer", "write_content");
      const writerRpc = yield* connect(origin, writer.bearer, true);
      const writerShell = yield* collect(
        writerRpc[ORCHESTRATION_V2_WS_METHODS.subscribeShell]({ requestCompletionMarker: true }),
      );
      yield* takeUntil(writerShell.items, (item) => item.kind === "synchronized");
      yield* dispatch(writerRpc, {
        type: "message.dispatch",
        threadId: sharedThread,
        messageId: MessageId.make("message-writer"),
        text: "please look at this",
        attachments: [],
        dispatchMode: { type: "start_immediately" },
        createdBy: "user",
        creationSource: "web",
        // A client cannot name its own author; the server stamps it.
        author: { kind: "owner", name: "Host Owner", initials: "HO", via: "client" },
      });
      const projection = yield* ownerRpc[ORCHESTRATION_V2_WS_METHODS.getThreadProjection]({
        threadId: sharedThread,
      });
      const sent = projection.messages.find((message) => message.id === "message-writer");
      assert.deepEqual(sent?.author, {
        kind: "collaborator",
        collaboratorId: writer.collaboratorId,
        name: "Grace Writer",
        initials: "GW",
        via: "client",
      });

      // A captain's marker names the owner's other threads. No shared thread can gain one, so this
      // writes it under a real row, and every read still has to leave it out.
      const [noticeRow, commandRow] = yield* Effect.sync(() => {
        const database = new NodeSqlite.DatabaseSync(path.join(home, "userdata/statev2.sqlite"));
        try {
          const table = "orchestration_v2_projection_turn_items";
          const source = database
            .prepare(`SELECT * FROM ${table} WHERE thread_id = ? AND type = 'user_message'`)
            .get(sharedThread) as Record<string, NodeSqlite.SQLInputValue>;
          const base = JSON.parse(String(source.payload_json));
          const common = Object.fromEntries(
            [
              "threadId",
              "runId",
              "nodeId",
              "providerThreadId",
              "providerTurnId",
              "nativeItemRef",
              "parentItemId",
              "startedAt",
              "completedAt",
              "updatedAt",
            ].map((field) => [field, base[field] ?? null]),
          );
          const rows = [
            {
              type: "system_notice",
              level: "info",
              message: "You wrote to Secret plan",
              captainThread: {
                threadId: privateThread,
                title: "Secret plan",
                taken: true,
                told: false,
                said: "secret words",
              },
            },
            {
              type: "command_execution",
              input: "cat notes.md",
              output: "Done",
              savedOutputPath: "/home/owner/secret-output.txt",
            },
          ].map((fields, index) => {
            const item = {
              ...common,
              ...fields,
              id: `item-marker-${index}`,
              title: null,
              status: "completed",
              ordinal: Number(source.ordinal) + 1 + index,
            };
            const row: Record<string, NodeSqlite.SQLInputValue> = {
              ...source,
              turn_item_id: item.id,
              type: item.type,
              status: item.status,
              ordinal: item.ordinal,
              payload_json: JSON.stringify(item),
            };
            const columns = Object.keys(row);
            database
              .prepare(
                `INSERT INTO ${table} (${columns.join(", ")}) VALUES (${columns.map(() => "?").join(", ")})`,
              )
              .run(...Object.values(row));
            return item;
          });
          return rows;
        } finally {
          database.close();
        }
      });
      const cursor = encodeThreadHistoryCursor({
        snapshotSequence: 0,
        sourceThreadId: sharedThread,
        sourceItemId: commandRow!.id,
        position: commandRow!.ordinal,
        ordinal: commandRow!.ordinal,
        inclusive: true,
      });
      const readMarkers = (rpc: typeof ownerRpc, bearer: string) =>
        Effect.all({
          history: http(
            origin,
            "GET",
            `/api/orchestration/threads/${sharedThread}/history?cursor=${encodeURIComponent(cursor)}`,
            { bearer },
          ).pipe(Effect.map(({ body }) => JSON.stringify(body))),
          transcript: http(origin, "GET", `/api/orchestration/threads/${sharedThread}/transcript`, {
            bearer,
          }).pipe(Effect.map(({ body }) => JSON.stringify(body))),
          items: Effect.forEach([noticeRow!, commandRow!], ({ id }) =>
            rpc[ORCHESTRATION_V2_WS_METHODS.getTurnItem]({
              threadId: sharedThread,
              itemId: TurnItemId.make(id),
            }),
          ).pipe(Effect.map((items) => JSON.stringify(items))),
        });
      const secrets = /Secret plan|secret words|thread-private|secret-output/;
      for (const [read, text] of Object.entries(yield* readMarkers(ownerRpc, owner))) {
        assert.match(text, /secret words/, read);
        // History pages leave command output out for everyone.
        if (read !== "history") assert.match(text, /secret-output/, read);
      }
      for (const [read, text] of Object.entries(yield* readMarkers(writerRpc, writer.bearer))) {
        assert.include(text, "You wrote to another thread", read);
        if (read !== "history") assert.include(text, '"savedOutputPath":null', read);
        assert.notMatch(text, secrets, read);
      }

      // Unsharing ends the reader's thread view, drops the thread from its shell, and stops its
      // old cursor resuming.
      const readerThread = yield* collect(
        readerRpc[ORCHESTRATION_V2_WS_METHODS.subscribeThread]({ threadId: sharedThread }),
      );
      yield* Queue.take(readerThread.items);
      // The rows a client holds now. Adding the writer moved the directory version, so the first
      // snapshot's cursor would already be refused for that.
      const held = yield* readerRpc[ORCHESTRATION_V2_WS_METHODS.subscribeShell]({}).pipe(
        Stream.runHead,
        Effect.scoped,
      );
      assert(held._tag === "Some" && held.value.kind === "snapshot");
      const { snapshotSequence: heldCursor, collaboratorDirectoryVersion } = held.value.snapshot;
      const resume = () =>
        readerRpc[ORCHESTRATION_V2_WS_METHODS.subscribeShell]({
          afterSequence: heldCursor,
          httpSnapshotFallback: true,
          requestCompletionMarker: true,
          ...(collaboratorDirectoryVersion === undefined ? {} : { collaboratorDirectoryVersion }),
        }).pipe(
          // A refused cursor answers `snapshot-required` at once; an accepted one synchronizes.
          Stream.map((item) => item.kind),
          Stream.filter((kind) => kind === "synchronized" || kind === "snapshot-required"),
          Stream.runHead,
          Effect.scoped,
        );
      // Before the unshare the cursor resumes, so the refusal after it is the watermark's.
      assert.deepEqual(yield* resume(), Option.some("synchronized"));
      yield* ownerRpc[COLLABORATOR_WS_METHODS.threadSharesRemove]({
        threadId: sharedThread,
        collaboratorId: reader.collaboratorId,
      });
      const removal = yield* takeUntil(
        readerShell.items,
        (item: OrchestrationV2ShellStreamItem) => item.kind === "visibility.delta",
      );
      assert(removal.kind === "visibility.delta");
      assert.deepEqual(removal.removeThreadIds, [sharedThread]);
      assert.isTrue(Exit.isFailure(yield* Fiber.await(readerThread.fiber)));
      assert.deepEqual(yield* resume(), Option.some("snapshot-required"));

      // Revoking ends the writer's streams, and its credentials stop working everywhere.
      const staleTicket = yield* mintTicket(origin, writer.bearer);
      const revoked = yield* http(origin, "POST", "/api/collaborators/revoke", {
        bearer: owner,
        json: { collaboratorId: writer.collaboratorId },
      });
      assert.equal(revoked.status, 200);
      assert.isTrue(Exit.isFailure(yield* Fiber.await(writerShell.fiber)));
      const session = yield* http<{ readonly authenticated: boolean }>(
        origin,
        "GET",
        "/api/auth/session",
        { bearer: writer.bearer },
      );
      assert.notEqual(session.body.authenticated, true);
      assert.equal(
        (yield* http(origin, "POST", "/api/auth/websocket-ticket", { bearer: writer.bearer }))
          .status,
        401,
      );
      assert.equal(
        (yield* http(origin, "GET", "/api/orchestration/shell", { bearer: writer.bearer })).status,
        401,
      );
      assert.isFalse(yield* upgradeAccepted(socketUrl(origin, staleTicket, true)));
    }).pipe(
      Effect.scoped,
      Effect.provide(Layer.mergeAll(NodeServices.layer, NetService.layer, FetchHttpClient.layer)),
    ),
);

it.live(
  "a collaborator's Git reads stay inside its shared folders and never reach the remote",
  () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const spawner = yield* ChildProcessSpawner.ChildProcessSpawner;
      const { origin, ownerCode, home } = yield* startServer();
      const hostPath = (yield* HostProcess.Environment).PATH;
      const git = (cwd: string, ...args: ReadonlyArray<string>) =>
        spawner.string(
          ChildProcess.make(
            "git",
            ["-c", "user.name=Owner", "-c", "user.email=owner@example.com", ...args],
            { cwd, env: { PATH: hostPath, HOME: home }, extendEnv: false },
          ),
        );

      // A repository with a remote, a second clone that pushes past it, and a worktree outside
      // every shared folder.
      yield* git(home, "init", "--bare", "-b", "main", "remote.git");
      const repo = path.join(home, "repo");
      const app = path.join(repo, "app");
      yield* fs.makeDirectory(app, { recursive: true });
      yield* fs.writeFileString(path.join(app, "a.txt"), "shared\n");
      yield* fs.writeFileString(path.join(repo, "secret.txt"), "owner only\n");
      yield* git(repo, "init", "-b", "main");
      yield* git(repo, "add", "-A");
      yield* git(repo, "commit", "-m", "init");
      yield* git(repo, "remote", "add", "origin", path.join(home, "remote.git"));
      yield* git(repo, "push", "-u", "origin", "main");
      yield* git(home, "clone", path.join(home, "remote.git"), "other");
      yield* fs.writeFileString(path.join(home, "other", "later.txt"), "later\n");
      yield* git(path.join(home, "other"), "add", "-A");
      yield* git(path.join(home, "other"), "commit", "-m", "later");
      yield* git(path.join(home, "other"), "push");
      yield* git(repo, "worktree", "add", path.join(home, "elsewhere"), "-b", "side");
      yield* fs.writeFileString(path.join(repo, "secret.txt"), "owner only, edited\n");
      const remoteHead = git(repo, "rev-parse", "refs/remotes/origin/main");
      const unfetched = yield* remoteHead;

      const owner = String((yield* redeem(origin, ownerCode)).body.access_token);
      const ownerRpc = yield* connect(origin, owner, false);
      let commands = 0;
      const shareProjectThread = Effect.fn("shareProjectThread")(function* (
        name: string,
        workspaceRoot: string,
        collaboratorId: CollaboratorId,
      ) {
        const projectId = ProjectId.make(`project-${name}`);
        const created = yield* http(origin, "POST", "/api/projects/mutate", {
          bearer: owner,
          json: {
            type: "project.create",
            commandId: `cmd-project-${name}`,
            projectId,
            title: name,
            workspaceRoot,
          },
        });
        assert.equal(created.status, 200);
        const threadId = ThreadId.make(`thread-${name}`);
        yield* ownerRpc[ORCHESTRATION_V2_WS_METHODS.dispatchCommand]({
          commandId: CommandId.make(`cmd-${++commands}`),
          type: "thread.create",
          threadId,
          projectId,
          title: name,
          modelSelection: { instanceId: ProviderInstanceId.make("codex"), model: "gpt-5.1-codex" },
          runtimeMode: "approval-required",
          interactionMode: "default",
          branch: null,
          worktreePath: null,
          createdBy: "user",
          creationSource: "web",
        } as OrchestrationV2Command);
        yield* ownerRpc[COLLABORATOR_WS_METHODS.threadSharesSet]({
          threadId,
          collaboratorId,
          access: "read",
        });
        return threadId;
      });
      const added = yield* http<{ readonly collaborator: { readonly id: CollaboratorId } }>(
        origin,
        "POST",
        "/api/collaborators",
        { bearer: owner, json: { name: "Ada Reader", defaultAccess: "read" } },
      );
      const collaboratorId = added.body.collaborator!.id;
      const appThread = yield* shareProjectThread("app", app, collaboratorId);
      const pairing = yield* http<{ readonly credential: string }>(
        origin,
        "POST",
        "/api/auth/pairing-token",
        { bearer: owner, json: { collaboratorId, collaboratorProfile: "workspace" } },
      );
      const reader = yield* redeem(
        origin,
        String(pairing.body.credential),
        COLLABORATOR_ACCESS_CAPABILITY,
      );
      const readerRpc = yield* connect(origin, String(reader.body.access_token), true);

      // Status at a folder shared inside a larger repository names neither its root nor the
      // sibling files changed beside it, in a refresh or a subscription.
      const ownerStatus = yield* ownerRpc[WS_METHODS.vcsRefreshStatus]({
        cwd: app,
        localOnly: true,
      });
      assert.isFalse("omitted" in ownerStatus);
      if ("omitted" in ownerStatus) return;
      assert.deepEqual(
        ownerStatus.workingTree.files.map((file) => file.path),
        ["secret.txt"],
      );
      const subfolderStatus = yield* readerRpc[WS_METHODS.vcsRefreshStatus]({ cwd: app });
      assert.isFalse("omitted" in subfolderStatus);
      if ("omitted" in subfolderStatus) return;
      assert.isFalse(subfolderStatus.hasWorkingTreeChanges);
      assert.deepEqual(subfolderStatus.workingTree, { files: [], insertions: 0, deletions: 0 });
      assert.isUndefined(subfolderStatus.branchChanges);
      const subscribed = yield* readerRpc[WS_METHODS.subscribeVcsStatus]({ cwd: app }).pipe(
        Stream.runHead,
      );
      assert.isTrue(Option.isSome(subscribed) && subscribed.value._tag === "snapshot");
      if (Option.isSome(subscribed) && subscribed.value._tag === "snapshot") {
        assert.deepEqual(subscribed.value.local.workingTree, {
          files: [],
          insertions: 0,
          deletions: 0,
        });
      }

      // Git diffs the whole repository, so a folder shared inside it cannot be reviewed.
      const subfolderReview = yield* readerRpc[WS_METHODS.reviewGetDiffPreview]({
        cwd: app,
      }).pipe(Effect.exit);
      assert.isTrue(Exit.isFailure(subfolderReview));
      assert.include(
        (Cause.squash((subfolderReview as Exit.Failure<unknown, unknown>).cause) as Error).message,
        "larger than the folder shared with you",
      );
      const commitsBelow = yield* readerRpc[WS_METHODS.reviewGetBranchCommits]({ cwd: app }).pipe(
        Effect.exit,
      );
      assert.isTrue(Exit.isFailure(commitsBelow));
      // Checkpoints snapshot the whole repository too, so neither are the thread's diffs.
      const failureMessage = (exit: Exit.Exit<unknown, unknown>) =>
        Exit.isFailure(exit) ? (Cause.squash(exit.cause) as Error).message : undefined;
      assert.include(
        failureMessage(
          yield* readerRpc[ORCHESTRATION_V2_WS_METHODS.getTurnDiff]({
            threadId: appThread,
            fromTurnCount: 0,
            toTurnCount: 1,
          }).pipe(Effect.exit),
        ),
        "larger than the folder shared with you",
      );
      assert.include(
        failureMessage(
          yield* readerRpc[ORCHESTRATION_V2_WS_METHODS.getFullThreadDiff]({
            threadId: appThread,
            toTurnCount: 1,
          }).pipe(Effect.exit),
        ),
        "larger than the folder shared with you",
      );
      // Shared at the repository's root, it can be.
      const repoThread = yield* shareProjectThread("repo", repo, collaboratorId);
      const wholeRepoReview = yield* readerRpc[WS_METHODS.reviewGetDiffPreview]({ cwd: repo });
      assert.isAbove(wholeRepoReview.sources.length, 0);
      const wholeRepoDiff = failureMessage(
        yield* readerRpc[ORCHESTRATION_V2_WS_METHODS.getFullThreadDiff]({
          threadId: repoThread,
          toTurnCount: 1,
        }).pipe(Effect.exit),
      );
      assert.notInclude(wholeRepoDiff ?? "", "larger than the folder shared with you");
      const wholeRepoStatus = yield* readerRpc[WS_METHODS.vcsRefreshStatus]({ cwd: repo });
      assert.isFalse("omitted" in wholeRepoStatus);
      if ("omitted" in wholeRepoStatus) return;
      assert.deepEqual(
        wholeRepoStatus.workingTree.files.map((file) => file.path),
        ["secret.txt"],
      );

      // A worktree outside every shared folder is not named.
      const { refs } = yield* readerRpc[WS_METHODS.vcsListRefs]({ cwd: repo, refKind: "local" });
      const worktreeOf = (name: string) => refs.find((ref) => ref.name === name)?.worktreePath;
      assert.equal(worktreeOf("side"), null);
      assert.equal(worktreeOf("main"), yield* fs.realPath(repo));
      const ownerRefs = yield* ownerRpc[WS_METHODS.vcsListRefs]({ cwd: repo, refKind: "local" });
      assert.equal(
        ownerRefs.refs.find((ref) => ref.name === "side")?.worktreePath,
        yield* fs.realPath(path.join(home, "elsewhere")),
      );

      // A collaborator's refresh reads local state only; the owner's still fetches.
      yield* readerRpc[WS_METHODS.vcsRefreshStatus]({ cwd: repo });
      assert.equal(yield* remoteHead, unfetched);
      yield* ownerRpc[WS_METHODS.vcsRefreshStatus]({ cwd: repo });
      assert.notEqual(yield* remoteHead, unfetched);

      // An ignored read mark answers a constant, not the host's latest sequence.
      const visit = yield* readerRpc[ORCHESTRATION_V2_WS_METHODS.dispatchCommand]({
        commandId: CommandId.make("cmd-reader-visit"),
        type: "thread.visit",
        threadId: repoThread,
        visitedAt: "2026-12-05T00:00:00.000Z",
      } as OrchestrationV2Command);
      assert.equal(visit.sequence, 0);
    }).pipe(
      Effect.scoped,
      Effect.provide(Layer.mergeAll(NodeServices.layer, NetService.layer, FetchHttpClient.layer)),
    ),
);

it.live(
  "a collaborator uploads, sends and reads back a file, previews workspace media, and opens a fork's inherited file",
  () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const client = yield* HttpClient.HttpClient;
      const { origin, ownerCode, home } = yield* startServer();
      const owner = String((yield* redeem(origin, ownerCode)).body.access_token);
      const ownerRpc = yield* connect(origin, owner, false);
      const workspace = path.join(home, "workspace");
      yield* fs.makeDirectory(path.join(workspace, "docs"), { recursive: true });
      const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]);
      yield* fs.writeFile(path.join(workspace, "docs", "diagram.png"), png);
      yield* fs.writeFile(path.join(home, "outside.png"), png);
      const projectId = ProjectId.make("project-files");
      assert.equal(
        (yield* http(origin, "POST", "/api/projects/mutate", {
          bearer: owner,
          json: {
            type: "project.create",
            commandId: "cmd-project-files",
            projectId,
            title: "Workspace",
            workspaceRoot: workspace,
          },
        })).status,
        200,
      );
      let commands = 0;
      const dispatch = (
        rpc: typeof ownerRpc,
        command: Record<string, unknown> & { readonly type: OrchestrationV2Command["type"] },
      ) =>
        rpc[ORCHESTRATION_V2_WS_METHODS.dispatchCommand]({
          commandId: CommandId.make(`cmd-files-${++commands}`),
          ...command,
        } as OrchestrationV2Command);
      const sharedThread = ThreadId.make("thread-files");
      yield* dispatch(ownerRpc, {
        type: "thread.create",
        threadId: sharedThread,
        projectId,
        title: "Files",
        modelSelection: { instanceId: ProviderInstanceId.make("codex"), model: "gpt-5.1-codex" },
        runtimeMode: "approval-required",
        interactionMode: "default",
        branch: null,
        worktreePath: null,
        createdBy: "user",
        creationSource: "web",
      });
      const added = yield* http<{ readonly collaborator: { readonly id: CollaboratorId } }>(
        origin,
        "POST",
        "/api/collaborators",
        { bearer: owner, json: { name: "Grace Writer", defaultAccess: "write_content" } },
      );
      const collaboratorId = added.body.collaborator!.id;
      yield* ownerRpc[COLLABORATOR_WS_METHODS.threadSharesSet]({
        threadId: sharedThread,
        collaboratorId,
        access: "write_content",
      });

      // A Peer Link code for a collaborator comes from the collaborator route, bound to them.
      const peerLink = yield* http<{
        readonly collaboratorId: string;
        readonly purpose: string;
        readonly access: string;
      }>(origin, "POST", "/api/collaborators/pairing-credential", {
        bearer: owner,
        json: { collaboratorId, purpose: "peer-link", access: "read-only" },
      });
      assert.equal(peerLink.status, 200, JSON.stringify(peerLink.body));
      assert.deepEqual(
        [peerLink.body.collaboratorId, peerLink.body.purpose, peerLink.body.access],
        [collaboratorId, "peer-link", "read-only"],
      );
      const pairing = yield* http<{ readonly credential: string; readonly collaboratorId: string }>(
        origin,
        "POST",
        "/api/collaborators/pairing-credential",
        { bearer: owner, json: { collaboratorId, collaboratorProfile: "workspace" } },
      );
      assert.equal(pairing.body.collaboratorId, collaboratorId);
      const token = yield* redeem(
        origin,
        String(pairing.body.credential),
        COLLABORATOR_ACCESS_CAPABILITY,
      );
      const writerRpc = yield* connect(origin, String(token.body.access_token), true);

      const fetchBytes = (relativeUrl: string) =>
        client
          .execute(HttpClientRequest.get(`${origin}${relativeUrl}`))
          .pipe(
            Effect.flatMap((response) =>
              response.arrayBuffer.pipe(
                Effect.map((body) => ({ status: response.status, body: new Uint8Array(body) })),
              ),
            ),
          );
      const signed = (resource: AssetResource) =>
        writerRpc[WS_METHODS.assetsCreateUrl]({ resource }).pipe(Effect.exit);
      const readsBack = (resource: Parameters<typeof signed>[0]) =>
        Effect.gen(function* () {
          const url = yield* signed(resource);
          if (Exit.isFailure(url)) return "refused";
          const fetched = yield* fetchBytes(url.value.relativeUrl);
          assert.equal(fetched.status, 200);
          assert.deepEqual([...fetched.body], [...png]);
          return "read";
        });

      // The upload names the thread it is for, and only its uploader may open it before it is sent.
      const upload = yield* writerRpc[WS_METHODS.attachmentsCreateUploadUrl]({
        name: "diagram.png",
        mimeType: "image/png",
        sizeBytes: png.byteLength,
        threadId: sharedThread,
      });
      const uploaded = yield* client.execute(
        HttpClientRequest.post(`${origin}${upload.relativeUrl}`).pipe(
          HttpClientRequest.bodyUint8Array(png, "image/png"),
        ),
      );
      assert.equal(uploaded.status, 204);
      assert.equal(
        yield* readsBack({ _tag: "attachment", attachmentId: upload.attachmentId }),
        "read",
      );

      // Watched from before the send, so the run settling is never missed.
      const ownerThread = yield* collect(
        ownerRpc[ORCHESTRATION_V2_WS_METHODS.subscribeThread]({ threadId: sharedThread }),
      );
      const messageId = MessageId.make("message-with-file");
      yield* dispatch(writerRpc, {
        type: "message.dispatch",
        threadId: sharedThread,
        messageId,
        text: "see the diagram",
        attachments: [
          {
            type: "image",
            id: upload.attachmentId,
            name: "diagram.png",
            mimeType: "image/png",
            sizeBytes: png.byteLength,
          },
        ],
        dispatchMode: { type: "start_immediately" },
        createdBy: "user",
        creationSource: "web",
      });
      const projection = yield* ownerRpc[ORCHESTRATION_V2_WS_METHODS.getThreadProjection]({
        threadId: sharedThread,
      });
      const sent = projection.messages.find((message) => message.id === messageId);
      const attachmentId = sent?.attachments[0]?.id;
      assert(attachmentId !== undefined && sent?.runId !== null && sent?.runId !== undefined);
      // Signed for the thread that shows it; without the thread, as before, it is refused.
      assert.equal(
        yield* readsBack({ _tag: "attachment", attachmentId, threadId: sharedThread }),
        "read",
      );
      assert.equal(yield* readsBack({ _tag: "attachment", attachmentId }), "refused");
      // The sent upload's row is gone: the client hears "missing" and uploads it again.
      const spent = yield* signed({ _tag: "attachment", attachmentId: upload.attachmentId });
      assert.equal(
        Exit.isFailure(spent) ? (Cause.squash(spent.cause) as { _tag?: string })._tag : "signed",
        "AssetAttachmentNotFoundError",
      );

      // A markdown image names its file by its absolute host path; one outside the share fails.
      assert.equal(
        yield* readsBack({
          _tag: "media-file",
          threadId: sharedThread,
          path: path.join(yield* fs.realPath(workspace), "docs", "diagram.png"),
        }),
        "read",
      );
      assert.equal(
        yield* readsBack({
          _tag: "media-file",
          threadId: sharedThread,
          path: path.join(home, "outside.png"),
        }),
        "refused",
      );

      // A fork of the live thread shows the file too; a collaborator it is shared with opens it there.
      const forkThread = ThreadId.make("thread-files-fork");
      const runId = sent.runId;
      // The turn fails at once (no model); a run forks once it has settled.
      const settled = new Set(["completed", "waiting", "failed", "interrupted", "cancelled"]);
      yield* takeUntil(ownerThread.items, (item) =>
        item.kind === "snapshot"
          ? item.projection.runs.some((run) => run.id === runId && settled.has(run.status))
          : item.kind === "event" &&
            (item.event.type === "run.created" || item.event.type === "run.updated") &&
            item.event.payload.id === runId &&
            settled.has(item.event.payload.status),
      );
      yield* dispatch(ownerRpc, {
        type: "thread.fork",
        sourceThreadId: sharedThread,
        targetThreadId: forkThread,
        sourcePoint: { type: "run", runId },
        createdBy: "user",
        creationSource: "web",
      });
      yield* ownerRpc[COLLABORATOR_WS_METHODS.threadSharesSet]({
        threadId: forkThread,
        collaboratorId,
        access: "read",
      });
      assert.equal(
        yield* readsBack({ _tag: "attachment", attachmentId, threadId: forkThread }),
        "read",
      );
    }).pipe(
      Effect.scoped,
      Effect.provide(Layer.mergeAll(NodeServices.layer, NetService.layer, FetchHttpClient.layer)),
    ),
);
