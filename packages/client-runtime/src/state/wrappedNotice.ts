import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { WRAPPED_UNTIL } from "@t3tools/shared/wrappedEveryone";
import * as Atom from "effect/reactivity/Atom";

import type { ConnectionCatalogEntry } from "../connection/catalog.ts";
import { type EnvironmentCatalogState, enabledEnvironmentIds } from "./connections.ts";
import type { EnvironmentThreadShell } from "./models.ts";

/**
 * The machines this person owns. One shared with them as a collaborator holds someone else's year,
 * and its server refuses `server.getWrappedHistory` and `server.getUsageSummary`.
 */
export function* ownWrappedEnvironments<
  T extends { readonly entry: Pick<ConnectionCatalogEntry, "target"> },
>(environments: ReadonlyMap<EnvironmentId, T>): Generator<[EnvironmentId, T]> {
  for (const environment of environments) {
    if (environment[1].entry.target.collaboratorId === undefined) yield environment;
  }
}

/** Whether to offer Wrapped at all: not when every saved machine is one shared with this person. */
export function createOffersWrappedAtom(input: {
  readonly catalogValueAtom: Atom.Atom<EnvironmentCatalogState>;
}) {
  return Atom.make((get) => {
    const { entries } = get(input.catalogValueAtom);
    for (const { target } of entries.values()) {
      if (target.collaboratorId === undefined) return true;
    }
    return entries.size === 0;
  }).pipe(Atom.withLabel("offers-wrapped"));
}

/**
 * Whether Wrapped has something to tell this person. Reads the thread list the client already has,
 * because Wrapped itself loads no history until someone opens it.
 */
export function createHasWrappedYearAtom(input: {
  readonly threadShellsAtom: Atom.Atom<ReadonlyArray<EnvironmentThreadShell>>;
  readonly catalogValueAtom: Atom.Atom<EnvironmentCatalogState>;
  readonly olderSettledAtom: (
    environmentId: EnvironmentId,
  ) => Atom.Atom<{ readonly counts: ReadonlyMap<unknown, number> } | null>;
}) {
  return Atom.make((get) => {
    const catalog = get(input.catalogValueAtom);
    const isShared = (environmentId: EnvironmentId) =>
      catalog.entries.get(environmentId)?.target.collaboratorId !== undefined;
    if (
      get(input.threadShellsAtom).some(
        (thread) => thread.createdAt < WRAPPED_UNTIL && !isShared(thread.environmentId),
      )
    ) {
      return true;
    }
    // Threads settled a while ago are only counted, not listed.
    for (const environmentId of enabledEnvironmentIds(catalog)) {
      if (isShared(environmentId)) continue;
      const counts = get(input.olderSettledAtom(environmentId))?.counts.values() ?? [];
      for (const count of counts) if (count > 0) return true;
    }
    return false;
  }).pipe(Atom.withLabel("has-wrapped-year"));
}
