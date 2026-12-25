import { createCollaboratorEnvironmentAtoms } from "@t3tools/client-runtime/state/collaborators";
import { enabledEnvironmentIds } from "@t3tools/client-runtime/state/connections";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import * as Option from "effect/Option";
import * as Atom from "effect/reactivity/Atom";

import { environmentCatalog } from "../connection/catalog";
import { connectionAtomRuntime } from "../connection/runtime";
import { appAtomRegistry } from "../rpc/atomRegistry";
import { environmentPresentations } from "./presentation";

export const collaboratorEnvironment = createCollaboratorEnvironmentAtoms(connectionAtomRuntime, {
  catalogValueAtom: environmentCatalog.catalogValueAtom,
});

/** The collaborator this client acts as on `environmentId`, or null for the owner. */
export const readCollaboratorViewer = (environmentId: EnvironmentId) =>
  appAtomRegistry.get(collaboratorEnvironment.viewer(environmentId));

/** Whether this client acts as a collaborator on `environmentId`; false with no environment. */
export const isCollaboratorOnAtom = Atom.family((environmentId: EnvironmentId | null) =>
  Atom.make(
    (get) => environmentId !== null && get(collaboratorEnvironment.viewer(environmentId)) !== null,
  ).pipe(Atom.withLabel(`collaborators:is-collaborator:${environmentId ?? "none"}`)),
);

/**
 * Whether the owner may share threads on this environment: its Labs switch is on and this
 * session may hand out access. Collaborator sessions never can.
 */
export const canShareWithCollaboratorsAtom = Atom.family((environmentId: EnvironmentId) =>
  Atom.make(
    (get) =>
      get(collaboratorEnvironment.viewer(environmentId)) === null &&
      get(environmentPresentations.serverConfigsAtom).get(environmentId)?.settings
        .collaboratorSharingEnabled === true &&
      get(collaboratorEnvironment.setShare.permissionAtom(environmentId)),
  ).pipe(Atom.withLabel(`collaborators:can-share:${environmentId}`)),
);

const HIDE_BORROWED_STORAGE_KEY = "t3code:hide-borrowed-threads";

function readStoredHideBorrowed(): boolean {
  try {
    return globalThis.localStorage?.getItem(HIDE_BORROWED_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

/** The owner's Show/Hide Borrowed choice, remembered on this device only. */
export const hideBorrowedThreadsAtom = Atom.make(readStoredHideBorrowed()).pipe(
  Atom.keepAlive,
  Atom.withLabel("collaborators:hide-borrowed"),
);

export function setHideBorrowedThreads(hidden: boolean): void {
  appAtomRegistry.set(hideBorrowedThreadsAtom, hidden);
  try {
    if (hidden) globalThis.localStorage?.setItem(HIDE_BORROWED_STORAGE_KEY, "1");
    else globalThis.localStorage?.removeItem(HIDE_BORROWED_STORAGE_KEY);
  } catch {
    // Private windows may refuse storage; the choice still holds for this session.
  }
}

/** Borrowed threads leave the owner's lists while hidden; a collaborator always sees theirs. */
export const hideBorrowedAtom = Atom.family((environmentId: EnvironmentId) =>
  Atom.make(
    (get) =>
      get(hideBorrowedThreadsAtom) && get(collaboratorEnvironment.viewer(environmentId)) === null,
  ).pipe(Atom.withLabel(`collaborators:hide-borrowed:${environmentId}`)),
);

/** Any connected environment where this client is the owner and sharing is on. */
export const ownsCollaboratorSharingAtom = Atom.make((get) => {
  for (const [environmentId, config] of get(environmentPresentations.serverConfigsAtom)) {
    if (
      config?.settings.collaboratorSharingEnabled === true &&
      get(collaboratorEnvironment.viewer(environmentId)) === null
    ) {
      return true;
    }
  }
  return false;
}).pipe(Atom.withLabel("collaborators:owns-sharing"));

/** Who this client acts as on each environment it knows; owners map to null. */
export const collaboratorViewersAtom = Atom.make((get) => {
  const catalog = get(environmentCatalog.catalogValueAtom);
  return new Map(
    [...catalog.entries.keys()].map(
      (environmentId) =>
        [environmentId, get(collaboratorEnvironment.viewer(environmentId))] as const,
    ),
  );
}).pipe(Atom.withLabel("collaborators:viewers"));

/** Every enabled environment is one this client only collaborates on, so it owns no projects. */
export const onlyCollaboratorEnvironmentsAtom = Atom.make((get) => {
  const ids = [...enabledEnvironmentIds(get(environmentCatalog.catalogValueAtom))];
  return ids.length > 0 && ids.every((id) => get(collaboratorEnvironment.viewer(id)) !== null);
}).pipe(Atom.withLabel("collaborators:only-collaborator"));

export interface AccessEndedEnvironment {
  readonly environmentId: EnvironmentId;
  readonly label: string;
}

/** Environments whose host ended this client's collaborator access; their rows are gone. */
export const accessEndedEnvironmentsAtom = Atom.make((get) => {
  const next: Array<AccessEndedEnvironment> = [];
  for (const [environmentId, presentation] of get(environmentPresentations.presentationsAtom)) {
    if (presentation.connection.accessEnded === true) {
      next.push({ environmentId, label: presentation.entry.target.label });
    }
  }
  const previous = Option.getOrNull(get.self<ReadonlyArray<AccessEndedEnvironment>>());
  return previous !== null &&
    previous.length === next.length &&
    next.every(
      (entry, index) =>
        entry.environmentId === previous[index]!.environmentId &&
        entry.label === previous[index]!.label,
    )
    ? previous
    : next;
}).pipe(Atom.withLabel("collaborators:access-ended"));
