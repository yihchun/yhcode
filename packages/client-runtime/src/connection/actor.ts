import type { CollaboratorId } from "@t3tools/contracts/collaborator";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";

import type { EnvironmentCacheStore } from "../platform/persistence.ts";
import type { ConnectionTarget } from "./model.ts";

/** Who a connection acts as on its host: the owner, or one of the owner's collaborators. */
export type ConnectionActorKey = "owner" | CollaboratorId;

export const connectionActorKey = (
  target: Pick<ConnectionTarget, "collaboratorId">,
): ConnectionActorKey => target.collaboratorId ?? "owner";

/**
 * The key a principal's cached rows live under. The owner keeps the bare environment id, so
 * caches from before collaborators existed stay the owner's and never reach a collaborator.
 */
export function actorCacheEnvironmentId(
  environmentId: EnvironmentId,
  actorKey: ConnectionActorKey,
): EnvironmentId {
  return actorKey === "owner"
    ? environmentId
    : (`${environmentId}:actor:${actorKey}` as EnvironmentId);
}

type CacheStore = EnvironmentCacheStore["Service"];
const partitioned = new WeakMap<CacheStore, Map<string, CacheStore>>();

/**
 * The cache as `target`'s principal sees it: the same store, with that environment's rows kept
 * apart per principal. The owner's view is the store itself.
 */
export function partitionEnvironmentCache(
  store: CacheStore,
  target: Pick<ConnectionTarget, "environmentId" | "collaboratorId">,
): CacheStore {
  const actorKey = connectionActorKey(target);
  if (actorKey === "owner") return store;
  const environmentId = target.environmentId;
  const key = actorCacheEnvironmentId(environmentId, actorKey);
  let byKey = partitioned.get(store);
  if (byKey === undefined) {
    byKey = new Map();
    partitioned.set(store, byKey);
  }
  const existing = byKey.get(key);
  if (existing !== undefined) return existing;
  const map = (id: EnvironmentId) => (id === environmentId ? key : id);
  const view: CacheStore = {
    loadShell: (id) => store.loadShell(map(id)),
    saveShell: (id, snapshot, origin) => store.saveShell(map(id), snapshot, origin),
    loadThread: (id, threadId) => store.loadThread(map(id), threadId),
    saveThread: (id, snapshot) => store.saveThread(map(id), snapshot),
    saveThreadIfNewer: (id, snapshot, wanted) => store.saveThreadIfNewer(map(id), snapshot, wanted),
    removeThread: (id, threadId) => store.removeThread(map(id), threadId),
    loadServerConfig: (id) => store.loadServerConfig(map(id)),
    saveServerConfig: (id, config) => store.saveServerConfig(map(id), config),
    ...(store.knownServerConfig === undefined
      ? {}
      : { knownServerConfig: (id) => store.knownServerConfig!(map(id)) }),
    ...(store.keepServerConfigs === undefined
      ? {}
      : { keepServerConfigs: (id) => store.keepServerConfigs!(map(id)) }),
    loadVcsRefs: (id, cwd) => store.loadVcsRefs(map(id), cwd),
    saveVcsRefs: (id, cwd, refs) => store.saveVcsRefs(map(id), cwd, refs),
    removeVcsRefs: (id, cwd) => store.removeVcsRefs(map(id), cwd),
    clearVcsRefs: (id) => store.clearVcsRefs(map(id)),
    clear: (id) => store.clear(map(id)),
  };
  byKey.set(key, view);
  return view;
}

/** The principal fields to carry onto a target rebuilt from `source`. */
export const actorFields = (
  source: Pick<ConnectionTarget, "collaboratorId">,
): { readonly collaboratorId?: CollaboratorId } =>
  source.collaboratorId === undefined ? {} : { collaboratorId: source.collaboratorId };
