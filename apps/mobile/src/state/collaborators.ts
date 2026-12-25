import { createCollaboratorEnvironmentAtoms } from "@t3tools/client-runtime/state/collaborators";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import * as Atom from "effect/reactivity/Atom";

import { environmentCatalog } from "../connection/catalog";
import { connectionAtomRuntime } from "../connection/runtime";
import { appAtomRegistry } from "./atom-registry";
import { environmentServerConfigsAtom } from "./server";

export const collaboratorEnvironment = createCollaboratorEnvironmentAtoms(connectionAtomRuntime, {
  catalogValueAtom: environmentCatalog.catalogValueAtom,
});

/** The collaborator this client acts as on `environmentId`, or null for the owner. */
export const readCollaboratorViewer = (environmentId: EnvironmentId) =>
  appAtomRegistry.get(collaboratorEnvironment.viewer(environmentId));

/**
 * Whether the owner may share threads on this environment: its Labs switch is on and this
 * session may hand out access. Collaborator sessions never can.
 */
export const canShareWithCollaboratorsAtom = Atom.family((environmentId: EnvironmentId) =>
  Atom.make(
    (get) =>
      get(collaboratorEnvironment.viewer(environmentId)) === null &&
      get(environmentServerConfigsAtom).get(environmentId)?.settings.collaboratorSharingEnabled ===
        true &&
      get(collaboratorEnvironment.setShare.permissionAtom(environmentId)),
  ).pipe(Atom.withLabel(`collaborators:can-share:${environmentId}`)),
);

/**
 * The owner's Show/Hide Borrowed choice. Device preferences hydrate and save it (see
 * `borrowedThreadsPreference`), so the thread lists that read it skip the preferences runtime.
 */
export const hideBorrowedThreadsAtom = Atom.make(false).pipe(
  Atom.keepAlive,
  Atom.withLabel("collaborators:hide-borrowed"),
);

/** Borrowed threads leave the owner's lists while hidden; a collaborator always sees theirs. */
export const hideBorrowedAtom = Atom.family((environmentId: EnvironmentId) =>
  Atom.make(
    (get) =>
      get(hideBorrowedThreadsAtom) && get(collaboratorEnvironment.viewer(environmentId)) === null,
  ).pipe(Atom.withLabel(`collaborators:hide-borrowed:${environmentId}`)),
);

/** Any connected environment where this client is the owner and sharing is on. */
export const ownsCollaboratorSharingAtom = Atom.make((get) => {
  for (const [environmentId, config] of get(environmentServerConfigsAtom)) {
    if (
      config?.settings.collaboratorSharingEnabled === true &&
      get(collaboratorEnvironment.viewer(environmentId)) === null
    ) {
      return true;
    }
  }
  return false;
}).pipe(Atom.withLabel("collaborators:owns-sharing"));
