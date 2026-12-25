// oxlint-disable effecttsgo/node-builtin-import -- drives the CLI against a stand-in server over Node HTTP.
import * as NodeHttp from "node:http";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";

import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { AuthSettingsWriteScope } from "@t3tools/contracts/auth";
import { type Collaborator, CollaboratorId } from "@t3tools/contracts/collaborator";
import { ThreadId } from "@t3tools/contracts/baseSchemas";
import * as NetService from "@t3tools/shared/Net";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import { expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as TestConsole from "effect/testing/TestConsole";

import { runCliWith } from "../binCli.ts";
import {
  makePersistedServerRuntimeState,
  persistServerRuntimeState,
} from "../serverRuntimeState.ts";
import {
  COLLABORATOR_TRUST_NOTE,
  collaboratorCommand,
  formatCollaborator,
  formatThreadShares,
  SHARING_TURNED_ON_NOTE,
  threadShareCommands,
} from "./collaborator.ts";

it("says plainly that levels above read trust the teammate", () => {
  expect(COLLABORATOR_TRUST_NOTE).toContain("read is read-only");
  expect(COLLABORATOR_TRUST_NOTE).toContain("no protection against a malicious one");
  expect(collaboratorCommand.description).toContain(COLLABORATOR_TRUST_NOTE);
  const share = threadShareCommands.find((command) => command.name === "share");
  expect(share?.description).toContain(COLLABORATOR_TRUST_NOTE);
  expect(threadShareCommands.map((command) => command.name)).toEqual([
    "share",
    "unshare",
    "shares",
  ]);
  expect(
    collaboratorCommand.subcommands.flatMap((group) => group.commands.map((c) => c.name)),
  ).toEqual(["list", "create", "update", "revoke"]);
});

it("prints collaborators and shares on one line each", () => {
  expect(
    formatCollaborator({
      id: CollaboratorId.make("collab:bob"),
      name: "Bob Jones",
      initials: "BJ",
      defaultAccess: "read",
      runtimeModeCeiling: "auto",
      createdAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
      activeSessionCount: 2,
    }),
  ).toBe("collab:bob  Bob Jones (BJ)  default read  ceiling auto  2 session(s)");
  const threadId = ThreadId.make("thread:a");
  expect(formatThreadShares({ threadId, collaboration: null })).toBe("thread:a is not shared.");
  expect(
    formatThreadShares({
      threadId,
      collaboration: {
        kind: "borrowed",
        shares: [
          {
            collaboratorId: CollaboratorId.make("collab:bob"),
            access: "write_full",
            grantedAt: "2026-12-01T00:00:00.000Z",
            updatedAt: "2026-12-01T00:00:00.000Z",
          },
        ],
      },
    }),
  ).toBe("thread:a (borrowed)\n  collab:bob  write_full");
});

const bob: Collaborator = {
  id: CollaboratorId.make("collab:bob"),
  name: "Bob",
  initials: "B",
  defaultAccess: "read",
  createdAt: "2026-12-01T00:00:00.000Z",
  updatedAt: "2026-12-01T00:00:00.000Z",
};

type CreateResponse = { readonly status: number; readonly body: unknown };

/** A stand-in for the running server's collaborator endpoints, recording what each request asked. */
const withCreateServer = <A, E, R>(
  respond: { current: CreateResponse },
  requests: Array<{ readonly body: unknown; readonly scopes: unknown }>,
  run: (baseDir: string) => Effect.Effect<A, E, R>,
) =>
  Effect.acquireUseRelease(
    Effect.callback<NodeHttp.Server>((resume) => {
      const server = NodeHttp.createServer((request, response) => {
        if (request.method !== "POST" || !request.url?.startsWith("/api/collaborators")) {
          response.writeHead(404);
          response.end();
          return;
        }
        let body = "";
        request.on("data", (chunk: Buffer) => (body += chunk.toString()));
        request.on("end", () => {
          // The CLI's session token is base64url JSON claims, then a signature.
          const token = request.headers.authorization?.replace(/^Bearer /, "") ?? "";
          const claims = JSON.parse(Buffer.from(token.split(".")[0]!, "base64url").toString());
          requests.push({ body: JSON.parse(body), scopes: claims.scopes });
          response.writeHead(respond.current.status, { "content-type": "application/json" });
          response.end(JSON.stringify(respond.current.body));
        });
      });
      server.listen(0, "127.0.0.1", () => resume(Effect.succeed(server)));
    }),
    (server) =>
      Effect.gen(function* () {
        const address = server.address();
        if (address === null || typeof address === "string") {
          return yield* Effect.die("Expected a TCP address");
        }
        return yield* Effect.acquireUseRelease(
          Effect.sync(() => NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "t3-collab-cli-"))),
          (baseDir) =>
            Effect.gen(function* () {
              yield* persistServerRuntimeState({
                path: NodePath.join(baseDir, "userdata", "server-runtime.json"),
                state: yield* makePersistedServerRuntimeState({
                  config: { host: "127.0.0.1", devUrl: undefined },
                  port: address.port,
                }),
              });
              return yield* run(baseDir);
            }),
          (baseDir) => Effect.sync(() => NodeFS.rmSync(baseDir, { recursive: true })),
        );
      }),
    (server) => Effect.sync(() => server.close()),
  );

// Quiet logs, so the console holds only what the command prints.
const runCli = (args: ReadonlyArray<string>) =>
  runCliWith(["--log-level", "error", ...args], { version: "0.0.0" }).pipe(
    Effect.exit,
    Effect.flatMap((exit) =>
      Effect.all([TestConsole.logLines, TestConsole.errorLines, Effect.succeed(exit)]),
    ),
    Effect.provide(
      Layer.mergeAll(
        NodeServices.layer,
        NodeCrypto.layer,
        NetService.layer,
        FetchHttpClient.layer,
        Layer.fresh(TestConsole.layer),
      ),
    ),
  );

const created = (sharingTurnedOn: boolean): CreateResponse => ({
  status: 200,
  body: { collaborator: bob, ...(sharingTurnedOn ? { sharingTurnedOn: true } : {}) },
});

it.effect("turns collaborator sharing on when creating, and says so only when it did", () => {
  const respond = { current: created(true) };
  const requests: Array<{ readonly body: unknown; readonly scopes: unknown }> = [];
  return withCreateServer(respond, requests, (baseDir) =>
    Effect.gen(function* () {
      const create = ["auth", "collaborator", "create", "Bob", "--access", "read"];
      const location = ["--base-dir", baseDir];

      // stdout stays one line per collaborator; the note goes to stderr.
      const [turnedOn, turnedOnErrors] = yield* runCli([...create, ...location]);
      expect(turnedOn).toEqual([formatCollaborator(bob)]);
      expect(turnedOnErrors).toEqual([SHARING_TURNED_ON_NOTE]);
      expect(requests[0]?.body).toEqual({
        enableSharing: true,
        name: "Bob",
        defaultAccess: "read",
      });
      expect(requests[0]?.scopes).toContain(AuthSettingsWriteScope);

      const [json, jsonErrors] = yield* runCli([...create, ...location, "--json"]);
      expect(json.map((line) => JSON.parse(String(line)))).toEqual([bob]);
      expect(jsonErrors).toEqual([SHARING_TURNED_ON_NOTE]);

      respond.current = created(false);
      const [alreadyOn, alreadyOnErrors] = yield* runCli([...create, ...location]);
      expect(alreadyOn).toEqual([formatCollaborator(bob)]);
      expect(alreadyOnErrors).toEqual([]);
    }),
  ).pipe(Effect.provide(NodeServices.layer));
});

it.effect("prints why the server refused a create, without a stack trace", () => {
  const notTurnedOn =
    "Could not turn collaborator sharing on, so no collaborator was created. collaboratorSharingEnabled is managed by Acme and cannot be changed.";
  const turnedOnButRefused =
    "Another active collaborator already has that name. Collaborator sharing was turned on.";
  const failedInternally =
    "Could not turn collaborator sharing on, so no collaborator was created.";
  const respond: { current: CreateResponse } = {
    current: {
      status: 400,
      body: { _tag: "EnvironmentHttpBadRequestError", message: notTurnedOn },
    },
  };
  return withCreateServer(respond, [], (baseDir) =>
    Effect.gen(function* () {
      const create = ["auth", "collaborator", "create", "Bob", "--access", "read"];
      const location = ["--base-dir", baseDir];
      const refusal = (stderr: ReadonlyArray<unknown>) => stderr.map(String).join("\n");

      const [stdout, stderr, exit] = yield* runCli([...create, ...location]);
      expect(Exit.isFailure(exit)).toBe(true);
      expect(stdout).toEqual([]);
      expect(refusal(stderr)).toContain(notTurnedOn);
      expect(refusal(stderr)).not.toContain("    at ");

      respond.current = {
        status: 400,
        body: { _tag: "EnvironmentHttpBadRequestError", message: turnedOnButRefused },
      };
      const [, refusedErrors] = yield* runCli([...create, ...location]);
      expect(refusal(refusedErrors)).toContain(turnedOnButRefused);

      respond.current = {
        status: 500,
        body: {
          _tag: "EnvironmentInternalError",
          code: "internal_error",
          reason: "internal_error",
          detail: failedInternally,
          traceId: "trace-1",
        },
      };
      const [, internalErrors] = yield* runCli([...create, ...location]);
      expect(refusal(internalErrors)).toContain(failedInternally);
      const revoke = ["auth", "collaborator", "revoke", "collab:bob", ...location];
      const [, revokeErrors] = yield* runCli(revoke);
      expect(refusal(revokeErrors)).toContain(failedInternally);
      expect(refusal(revokeErrors)).not.toContain("    at ");
    }),
  ).pipe(Effect.provide(NodeServices.layer));
});
