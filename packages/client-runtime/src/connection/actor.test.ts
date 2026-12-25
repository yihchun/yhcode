import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { EnvironmentId, ThreadId } from "@t3tools/contracts/baseSchemas";
import type { OrchestrationV2ThreadDetailSnapshot } from "@t3tools/contracts/orchestrationV2";
import * as Effect from "effect/Effect";
import { describe, expect, it } from "@effect/vitest";

import * as Persistence from "../platform/persistence.ts";
import { actorCacheEnvironmentId, partitionEnvironmentCache } from "./actor.ts";

const ENVIRONMENT = EnvironmentId.make("environment-1");
const OTHER = EnvironmentId.make("environment-2");
const ALICE = CollaboratorId.make("collab:alice");

function recordingStore() {
  const calls: Array<[string, EnvironmentId]> = [];
  const record = (name: string) => (environmentId: EnvironmentId) => {
    calls.push([name, environmentId]);
    return Effect.void;
  };
  const store = Persistence.EnvironmentCacheStore.of({
    loadShell: (id) => {
      calls.push(["loadShell", id]);
      return Effect.succeedNone;
    },
    saveShell: record("saveShell"),
    loadThread: (id) => {
      calls.push(["loadThread", id]);
      return Effect.succeedNone;
    },
    saveThread: record("saveThread"),
    saveThreadIfNewer: (id) => {
      calls.push(["saveThreadIfNewer", id]);
      return Effect.succeed(true);
    },
    removeThread: record("removeThread"),
    loadServerConfig: (id) => {
      calls.push(["loadServerConfig", id]);
      return Effect.succeedNone;
    },
    saveServerConfig: record("saveServerConfig"),
    loadVcsRefs: (id) => {
      calls.push(["loadVcsRefs", id]);
      return Effect.succeedNone;
    },
    saveVcsRefs: record("saveVcsRefs"),
    removeVcsRefs: record("removeVcsRefs"),
    clearVcsRefs: record("clearVcsRefs"),
    clear: record("clear"),
  });
  return { store, calls };
}

describe("partitionEnvironmentCache", () => {
  it("is the store itself for the owner, so owner caches stay where they always were", () => {
    const { store } = recordingStore();
    expect(partitionEnvironmentCache(store, { environmentId: ENVIRONMENT })).toBe(store);
  });

  it.effect("keeps a collaborator's rows apart from the owner's, before anything is read", () =>
    Effect.gen(function* () {
      const { store, calls } = recordingStore();
      const view = partitionEnvironmentCache(store, {
        environmentId: ENVIRONMENT,
        collaboratorId: ALICE,
      });
      const partition = actorCacheEnvironmentId(ENVIRONMENT, ALICE);
      yield* Effect.all([
        view.loadShell(ENVIRONMENT),
        view.loadThread(ENVIRONMENT, ThreadId.make("thread-1")),
        view.saveThreadIfNewer(ENVIRONMENT, {} as OrchestrationV2ThreadDetailSnapshot, () => true),
        view.loadServerConfig(ENVIRONMENT),
        view.loadVcsRefs(ENVIRONMENT, "/repo"),
        view.clear(ENVIRONMENT),
        // Another environment's rows are not this principal's to rename.
        view.loadShell(OTHER),
      ]);
      expect(calls).toEqual([
        ["loadShell", partition],
        ["loadThread", partition],
        ["saveThreadIfNewer", partition],
        ["loadServerConfig", partition],
        ["loadVcsRefs", partition],
        ["clear", partition],
        ["loadShell", OTHER],
      ]);
      expect(partition).not.toBe(ENVIRONMENT);
    }),
  );

  it("reuses one view per principal", () => {
    const { store } = recordingStore();
    const target = { environmentId: ENVIRONMENT, collaboratorId: ALICE };
    expect(partitionEnvironmentCache(store, target)).toBe(partitionEnvironmentCache(store, target));
  });
});
