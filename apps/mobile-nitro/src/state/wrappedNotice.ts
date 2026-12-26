import { useAtomValue } from "@effect/atom-react";
import {
  createHasWrappedYearAtom,
  createOffersWrappedAtom,
} from "@t3tools/client-runtime/state/wrapped-notice";

import { environmentCatalog } from "./environments.ts";
import { preferencesAtom, savePreferences } from "./preferences.ts";
import { environmentThreadShells, olderSettledThreads } from "./threads.ts";

const hasWrappedYearAtom = createHasWrappedYearAtom({
  threadShellsAtom: environmentThreadShells.threadShellsAtom,
  catalogValueAtom: environmentCatalog.catalogValueAtom,
  olderSettledAtom: olderSettledThreads.olderSettledAtom,
});

const offersWrappedAtom = createOffersWrappedAtom({
  catalogValueAtom: environmentCatalog.catalogValueAtom,
});

/** False when every saved machine is shared with this person, whose year it is not. */
export const useOffersWrapped = () => useAtomValue(offersWrappedAtom);

export function markWrappedOpened() {
  void savePreferences({ openedWrapped2026: true });
}

export function useWrappedUnopened() {
  const opened = useAtomValue(preferencesAtom, (preferences) => preferences.openedWrapped2026);
  return useAtomValue(hasWrappedYearAtom) && !opened;
}
