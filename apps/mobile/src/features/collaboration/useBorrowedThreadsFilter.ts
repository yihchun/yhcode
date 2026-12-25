import { useAtomValue } from "@effect/atom-react";
import * as Atom from "effect/reactivity/Atom";

import { hideBorrowedThreadsAtom, ownsCollaboratorSharingAtom } from "../../state/collaborators";
import { environmentThreadShells } from "../../state/threads";
import type { HomeListBorrowedFilter } from "../home/home-list-filter-menu";
import { setHideBorrowedThreads } from "./borrowedThreadsPreference";

const NO_BORROWED_ATOM = Atom.make(0).pipe(Atom.withLabel("collaborators:no-borrowed"));

/**
 * The owner's Show/Hide Borrowed filter: threads collaborators started from forks of theirs.
 * Null until sharing is on and something is borrowed, so the filter menu is otherwise unchanged.
 */
export function useBorrowedThreadsFilter(): HomeListBorrowedFilter | null {
  const owns = useAtomValue(ownsCollaboratorSharingAtom);
  // Counting walks every thread, so owners who never share skip it.
  const count = useAtomValue(
    owns ? environmentThreadShells.borrowedThreadCountAtom : NO_BORROWED_ATOM,
  );
  const hidden = useAtomValue(hideBorrowedThreadsAtom);
  if (!owns || count === 0) return null;
  return { hidden, count, onToggle: () => setHideBorrowedThreads(!hidden) };
}
