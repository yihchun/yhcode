import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { ProjectId, ThreadId } from "@t3tools/contracts/baseSchemas";
import {
  ORCHESTRATION_V2_WS_METHODS,
  OrchestrationV2ShellStreamItem,
  type OrchestrationV2ThreadShell,
} from "@t3tools/contracts/orchestrationV2";
import { describe, expect, it } from "@effect/vitest";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";

import {
  BearerConnectionCredential,
  BearerConnectionProfile,
  BearerConnectionRegistration,
} from "../src/connection/catalog.ts";
import { BearerConnectionTarget } from "../src/connection/model.ts";
import * as EnvironmentSupervisor from "../src/connection/supervisor.ts";
import * as EnvironmentShells from "../src/state/environmentShells.ts";
import { removedEnvironmentIds } from "../src/state/environmentStreams.ts";
import {
  v2Project,
  v2ShellSnapshot,
  v2ThreadShell,
} from "../src/state/orchestrationV2TestFixtures.ts";
import { recordRpcStream } from "../testkit/story/Runner.ts";
import * as Story from "../testkit/story/Story.ts";

const { Shell } = Story;

const encodeShellItem = Schema.encodeSync(Schema.toCodecJson(OrchestrationV2ShellStreamItem));
const COLLABORATOR_ROWS = { collaboratorDirectoryVersion: 4 } as const;

describe("Spec: Collaborator shell rows", () => {
  it.effect(
    "resumes a collaborator's rows with the directory revision they were built from",
    () => {
      const box = Shell.box("env-collab-resume");
      return Story.make({ name: "collaborator-directory-resume", hosts: [box] })(
        Shell.open(box),
        Shell.acceptSub(box),
        Shell.push(box, Shell.snapshot(1, COLLABORATOR_ROWS), Shell.synced()),
        Shell.expectLive(box, { sequence: 1 }),

        Shell.reconnect(box, { minGeneration: 2 }),
        Shell.acceptSub(box, { match: { afterSequence: 1, collaboratorDirectoryVersion: 4 } }),
      );
    },
  );

  it.effect("resumes owner rows without a directory revision", () => {
    const box = Shell.box("env-owner-resume");
    return Story.make({ name: "owner-resume-without-directory", hosts: [box] })(
      Shell.open(box),
      Shell.acceptSub(box),
      Shell.push(box, Shell.snapshot(1), Shell.synced()),
      Shell.expectLive(box, { sequence: 1 }),

      Shell.reconnect(box, { minGeneration: 2 }),
      Shell.acceptSub(box, {
        match: { afterSequence: 1 },
        without: ["collaboratorDirectoryVersion"],
      }),
    );
  });

  it.effect("applies a directory update in place without moving the cursor", () => {
    const box = Shell.box("env-collab-directory");
    const renamed: OrchestrationV2ThreadShell = {
      ...v2ThreadShell,
      participants: [{ kind: "owner", name: "Theo Renamed", initials: "TR" }],
    };
    return Story.make({ name: "collaborator-directory-update", hosts: [box] })(
      Shell.open(box),
      Shell.acceptSub(box),
      Shell.push(box, Shell.snapshot(1, COLLABORATOR_ROWS), Shell.synced()),
      Shell.expectLive(box, { sequence: 1 }),

      Shell.push(box, {
        kind: "directory.updated",
        directoryVersion: 5,
        updatedThreads: [renamed],
      }),
      Story.settle(),
      Shell.expectState(box, "renamed in place at the same cursor", (current) => {
        const snapshot = Option.getOrThrow(current.snapshot);
        expect(snapshot.snapshotSequence).toBe(1);
        expect(snapshot.collaboratorDirectoryVersion).toBe(5);
        expect(snapshot.threads[0]?.participants?.[0]?.name).toBe("Theo Renamed");
      }),

      // A later delta at the next sequence still applies; the update never poisoned the cursor.
      Shell.push(box, Shell.threadUpdated(2, { ...renamed, title: "After rename" })),
      Shell.expectLive(box, { sequence: 2, threadTitle: "After rename" }),
    );
  });

  it.effect("applies a visibility delta as one step and drops the hidden thread's cache", () => {
    const box = Shell.box("env-collab-visibility");
    const otherProject = { ...v2Project, id: ProjectId.make("project-shared") };
    const sharedThread: OrchestrationV2ThreadShell = {
      ...v2ThreadShell,
      id: ThreadId.make("thread-shared"),
      projectId: otherProject.id,
      threadAccess: "read",
    };
    return Story.make({ name: "collaborator-visibility-delta", hosts: [box] })(
      Shell.open(box),
      Shell.acceptSub(box),
      Shell.push(box, Shell.snapshot(1, COLLABORATOR_ROWS), Shell.synced()),
      Shell.expectLive(box, { sequence: 1 }),

      Shell.push(box, {
        kind: "visibility.delta",
        sequence: 2,
        upsertProjects: [otherProject],
        upsertThreads: [sharedThread],
        removeThreadIds: [v2ThreadShell.id],
        removeProjectIds: [v2Project.id],
      }),
      Shell.expectLive(box, { sequence: 2 }),
      Shell.expectState(box, "only what is still shared remains", (current) => {
        const snapshot = Option.getOrThrow(current.snapshot);
        expect(snapshot.projects.map((project) => project.id)).toEqual([otherProject.id]);
        expect(snapshot.threads.map((thread) => thread.id)).toEqual([sharedThread.id]);
      }),
      Story.settle(),
      Shell.expectState(box, "the hidden thread's cached body is gone", (_current, { storage }) => {
        expect(storage.counters.threadRemoves).toBe(1);
      }),

      // A replayed delta at or below the cursor is ignored.
      Shell.push(
        box,
        {
          kind: "visibility.delta",
          sequence: 2,
          upsertProjects: [],
          upsertThreads: [],
          removeThreadIds: [sharedThread.id],
          removeProjectIds: [],
        },
        Shell.threadUpdated(3, { ...sharedThread, title: "Still here" }),
      ),
      Shell.expectLive(box, { sequence: 3, threadTitle: "Still here" }),
    );
  });

  it.effect("drops a collaborator's rows and cache once the host ends their access", () => {
    const box = Shell.box("env-collab-ended");
    return Story.make({ name: "collaborator-access-ended", hosts: [box] })(
      Shell.open(box),
      Shell.acceptSub(box),
      Shell.push(box, Shell.snapshot(1, COLLABORATOR_ROWS), Shell.synced()),
      Shell.expectLive(box, { sequence: 1 }),
      // The first save waits out the launch.
      Story.advance("5 seconds"),
      Shell.expectDiskCache(box, { sequence: 1 }),

      Story.do("host ends the collaborator's access", (state) =>
        Effect.sync(() => {
          state.host(box).setWebSocketTicketFault({
            status: 401,
            reason: "collaborator_access_ended",
          });
        }),
      ),
      Shell.dropSocket(box, { awaitPhase: "backoff" }),
      Story.advance("1 minute"),
      Story.do("await the blocked connection", (state) =>
        state.awaitState(box.environmentId, (current) => current.phase === "blocked"),
      ),
      Shell.expectSnapshot(box, { status: "empty", await: true }),
      Shell.expectNoSnapshot(box, { notCached: true }),
    );
  });

  it.effect("drops a collaborator's rows when access ends before a replacement route syncs", () => {
    const box = Shell.box("env-collab-ended-replaced");
    const register = (route: string) => {
      const connectionId = `bearer:${box.environmentId}:${route}`;
      return Story.do(`register the collaborator's ${route} route`, (state) => {
        const { httpBaseUrl } = state.host(box);
        return state.registry().register(
          new BearerConnectionRegistration({
            target: new BearerConnectionTarget({
              environmentId: box.environmentId,
              label: "Shared Box",
              connectionId,
              collaboratorId: CollaboratorId.make("collab:1"),
            }),
            profile: new BearerConnectionProfile({
              connectionId,
              environmentId: box.environmentId,
              label: "Shared Box",
              httpBaseUrl,
              wsBaseUrl: httpBaseUrl.replace(/^http/, "ws"),
            }),
            credential: new BearerConnectionCredential({ token: "collab-tok" }),
          }),
        );
      });
    };
    let current = EnvironmentShells.EMPTY_SHELL_STATE;

    return Story.make({ name: "collaborator-access-ended-during-replacement", hosts: [box] })(
      register("first"),
      Story.Client.awaitConnected(box, { minGeneration: 1 }),
      Story.do("sync the shared rows, then end access while the route is replaced", (state) =>
        Effect.gen(function* () {
          const stream = yield* recordRpcStream(
            state.host(box),
            ORCHESTRATION_V2_WS_METHODS.subscribeShell,
            { encode: encodeShellItem },
          );
          const shells = Context.get(state.runtimeContext(), EnvironmentShells.EnvironmentShells);
          yield* shells.changes(box.environmentId).pipe(
            Stream.runForEach((next) =>
              Effect.sync(() => {
                current = next;
              }),
            ),
            Effect.forkScoped,
          );
          const sub = yield* stream.take();
          sub.send(
            {
              kind: "snapshot",
              snapshot: { ...v2ShellSnapshot, ...COLLABORATOR_ROWS, snapshotSequence: 1 },
            },
            { kind: "synchronized" },
          );
        }),
      ),
      Story.settle(),
      Story.do("the shared rows are live; the host then ends access", (state) =>
        Effect.sync(() => {
          expect(current.status).toBe("live");
          expect(Option.isSome(current.snapshot)).toBe(true);
          state.host(box).setWebSocketTicketFault({
            status: 401,
            reason: "collaborator_access_ended",
          });
        }),
      ),
      register("second"),
      Story.do("await the blocked replacement", (state) =>
        state.awaitState(box.environmentId, (connection) => connection.phase === "blocked"),
      ),
      Story.settle(),
      Story.do("no shared rows remain", () =>
        Effect.sync(() => {
          expect(current.status).toBe("empty");
          expect(Option.isNone(current.snapshot)).toBe(true);
        }),
      ),
    );
  });

  it.effect(
    "resets followStream and idle caches on principal switch but not same-principal replacement",
    () => {
      const box = Story.Host.define("env-principal-switch", {
        label: "Switch Box",
        httpBaseUrl: "https://switch-1.example.test",
        aliasOrigins: ["https://switch-2.example.test"],
      });
      const events: Array<string> = [];
      const removedIds: Array<string> = [];

      return Story.make({ name: "principal-switch-resets-followstream", hosts: [box] })(
        Story.Client.registerBearer(box, {
          connectionId: `bearer:${box.environmentId}:owner-1`,
          httpBaseUrl: "https://switch-1.example.test",
          bearerToken: "owner-tok-1",
        }),
        Story.Client.awaitConnected(box, { minGeneration: 1 }),
        Story.do("watch followStream and removedEnvironmentIds", (state) =>
          Effect.gen(function* () {
            const registry = state.registry();
            yield* registry
              .followStream(
                box.environmentId,
                Stream.unwrap(
                  EnvironmentSupervisor.EnvironmentSupervisor.pipe(
                    Effect.map((supervisor) =>
                      Stream.make(`actor:${supervisor.target.collaboratorId ?? "owner"}`),
                    ),
                  ),
                ),
                { onRemoved: Stream.make("reset") },
              )
              .pipe(
                Stream.runForEach((item) =>
                  Effect.sync(() => {
                    events.push(item);
                  }),
                ),
                Effect.forkScoped,
              );
            yield* removedEnvironmentIds(registry).pipe(
              Stream.runForEach((id) =>
                Effect.sync(() => {
                  removedIds.push(id);
                }),
              ),
              Effect.forkScoped,
            );
          }),
        ),
        Story.settle(),
        Story.do("initial owner stream started without reset", () =>
          Effect.sync(() => {
            expect(events).toEqual(["actor:owner"]);
            expect(removedIds).toEqual([]);
          }),
        ),
        // Replacing routes for the same principal keeps in-memory state intact.
        Story.Client.registerBearer(box, {
          connectionId: `bearer:${box.environmentId}:owner-2`,
          httpBaseUrl: "https://switch-2.example.test",
          bearerToken: "owner-tok-2",
        }),
        Story.settle(),
        Story.do("same-principal supervisor replacement does not trigger reset", () =>
          Effect.sync(() => {
            expect(events).toEqual(["actor:owner", "actor:owner"]);
            expect(removedIds).toEqual([]);
          }),
        ),
        // Re-pairing the same environment as a collaborator must reset in-memory caches.
        Story.Client.register(
          "collaborator credential on same environment",
          new BearerConnectionRegistration({
            target: new BearerConnectionTarget({
              environmentId: box.environmentId,
              label: "Switch Box",
              connectionId: `bearer:${box.environmentId}:collab-1`,
              collaboratorId: CollaboratorId.make("collab:1"),
            }),
            profile: new BearerConnectionProfile({
              connectionId: `bearer:${box.environmentId}:collab-1`,
              environmentId: box.environmentId,
              label: "Switch Box",
              httpBaseUrl: "https://switch-1.example.test",
              wsBaseUrl: "wss://switch-1.example.test",
            }),
            credential: new BearerConnectionCredential({ token: "collab-tok-1" }),
          }),
        ),
        Story.settle(),
        Story.do("principal switch runs onRemoved and emits from removedEnvironmentIds", () =>
          Effect.sync(() => {
            expect(events).toEqual(["actor:owner", "actor:owner", "reset", "actor:collab:1"]);
            expect(removedIds).toEqual([box.environmentId]);
          }),
        ),
      );
    },
  );
});
