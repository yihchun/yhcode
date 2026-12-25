import { runAtomCommand } from "@t3tools/client-runtime/state/runtime";
import * as AsyncResult from "effect/reactivity/AsyncResult";

import { appAtomRegistry } from "../../state/atom-registry";
import { hideBorrowedThreadsAtom } from "../../state/collaborators";
import { mobilePreferencesAtom, saveMobilePreferences } from "../../state/preferences";

// Preferences load once at startup; the lists that read the choice import this module.
appAtomRegistry.subscribe(
  mobilePreferencesAtom,
  (preferences) => {
    if (AsyncResult.isSuccess(preferences)) {
      appAtomRegistry.set(hideBorrowedThreadsAtom, preferences.value.hideBorrowedThreads === true);
    }
  },
  { immediate: true },
);

/** Shows or hides borrowed threads now and remembers it on this device. */
export function setHideBorrowedThreads(hidden: boolean): void {
  appAtomRegistry.set(hideBorrowedThreadsAtom, hidden);
  void runAtomCommand(
    appAtomRegistry,
    saveMobilePreferences,
    { hideBorrowedThreads: hidden },
    { label: "hide borrowed threads", reportFailure: true },
  );
}
