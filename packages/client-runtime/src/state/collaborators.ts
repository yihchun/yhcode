import { AuthAccessReadScope, sessionGrantsScope } from "@t3tools/contracts/auth";
import { COLLABORATOR_WS_METHODS } from "@t3tools/contracts/rpc";
import type { EnvironmentId, ThreadId } from "@t3tools/contracts/baseSchemas";
import * as Effect from "effect/Effect";
import * as AsyncResult from "effect/reactivity/AsyncResult";
import * as Atom from "effect/reactivity/Atom";
import type * as AtomRegistry from "effect/reactivity/AtomRegistry";

import type { CollaboratorViewer } from "../collaboration.ts";
import type { EnvironmentRegistry } from "../connection/registry.ts";
import { createEnvironmentSessionAtoms } from "./session.ts";
import type { EnvironmentCatalogState } from "./connections.ts";
import { createEnvironmentRpcCommand, createEnvironmentRpcQueryAtomFamily } from "./runtime.ts";

/**
 * The host's collaborators and each thread's shares, managed by the owner, plus the two actions
 * a collaborator has on a thread they were given. The server refuses everything else.
 */
export function createCollaboratorEnvironmentAtoms<R, E>(
  runtime: Atom.AtomRuntime<EnvironmentRegistry | R, E>,
  options: { readonly catalogValueAtom: Atom.Atom<EnvironmentCatalogState> },
) {
  const list = createEnvironmentRpcQueryAtomFamily(runtime, {
    label: "environment-data:collaborators:list",
    tag: COLLABORATOR_WS_METHODS.collaboratorsList,
    staleTimeMs: 10_000,
  });
  const threadShares = createEnvironmentRpcQueryAtomFamily(runtime, {
    label: "environment-data:collaborators:thread-shares",
    tag: COLLABORATOR_WS_METHODS.threadSharesList,
    // A dialog reads it while open; the shell's participants carry it between opens.
    idleTtlMs: 0,
  });
  const refreshList = (registry: AtomRegistry.AtomRegistry, environmentId: EnvironmentId) =>
    Effect.sync(() => {
      registry.refresh(list({ environmentId, input: {} }));
      registry.refresh(list({ environmentId, input: { includeRevoked: true } }));
    });
  const refreshShares = (
    registry: AtomRegistry.AtomRegistry,
    environmentId: EnvironmentId,
    threadId: ThreadId,
  ) => Effect.sync(() => registry.refresh(threadShares({ environmentId, input: { threadId } })));
  const sameThread = {
    mode: "singleFlight" as const,
    key: (target: {
      readonly environmentId: EnvironmentId;
      readonly input: { threadId: string };
    }) => JSON.stringify([target.environmentId, target.input.threadId]),
  };

  /** Who this client acts as on each environment, known before it connects. */
  const viewer = Atom.family((environmentId: EnvironmentId) =>
    Atom.make(
      (get): CollaboratorViewer =>
        get(options.catalogValueAtom).entries.get(environmentId)?.target.collaboratorId ?? null,
    ).pipe(Atom.withLabel(`environment-data:collaborators:viewer:${environmentId}`)),
  );

  // Lists are queries, outside the command boundary, so they are not client-guarded RPCs.
  const sessions = createEnvironmentSessionAtoms(runtime);
  const canList = Atom.family((environmentId: EnvironmentId | null) =>
    Atom.make((get) => {
      if (environmentId === null) return false;
      const session = AsyncResult.getOrElse(
        get(sessions.sessionStateAtom(environmentId)),
        () => null,
      );
      return session !== null && sessionGrantsScope(session, AuthAccessReadScope);
    }),
  );

  return {
    viewer,
    list,
    /** Owner sessions with `access:read`; false on collaborator sessions and narrower owners. */
    canList,
    threadShares,
    create: createEnvironmentRpcCommand(runtime, {
      label: "environment-data:collaborators:create",
      tag: COLLABORATOR_WS_METHODS.collaboratorsCreate,
      onSuccess: ({ environmentId }, registry) => refreshList(registry, environmentId),
    }),
    update: createEnvironmentRpcCommand(runtime, {
      label: "environment-data:collaborators:update",
      tag: COLLABORATOR_WS_METHODS.collaboratorsUpdate,
      onSuccess: ({ environmentId }, registry) => refreshList(registry, environmentId),
    }),
    revoke: createEnvironmentRpcCommand(runtime, {
      label: "environment-data:collaborators:revoke",
      tag: COLLABORATOR_WS_METHODS.collaboratorsRevoke,
      onSuccess: ({ environmentId }, registry) => refreshList(registry, environmentId),
    }),
    setShare: createEnvironmentRpcCommand(runtime, {
      label: "environment-data:collaborators:set-share",
      tag: COLLABORATOR_WS_METHODS.threadSharesSet,
      onSuccess: ({ environmentId, input }, registry) =>
        refreshShares(registry, environmentId, input.threadId),
    }),
    removeShare: createEnvironmentRpcCommand(runtime, {
      label: "environment-data:collaborators:remove-share",
      tag: COLLABORATOR_WS_METHODS.threadSharesRemove,
      onSuccess: ({ environmentId, input }, registry) =>
        refreshShares(registry, environmentId, input.threadId),
    }),
    /** A collaborator walking away from a thread shared with them directly. */
    leave: createEnvironmentRpcCommand(runtime, {
      label: "environment-data:collaborators:leave",
      tag: COLLABORATOR_WS_METHODS.threadSharesLeave,
      concurrency: sameThread,
    }),
    /** Borrowed or Collaboration: sidebar organization only, for anyone who can send. */
    setCollaborationKind: createEnvironmentRpcCommand(runtime, {
      label: "environment-data:collaborators:set-kind",
      tag: COLLABORATOR_WS_METHODS.threadSharesSetCollaborationKind,
      concurrency: sameThread,
      onSuccess: ({ environmentId, input }, registry) =>
        refreshShares(registry, environmentId, input.threadId),
    }),
  };
}
