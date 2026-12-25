import { scopedThreadKey } from "@t3tools/client-runtime/environment";
import type { ScopedThreadRef } from "@t3tools/contracts/environment";
import * as Atom from "effect/reactivity/Atom";

import { appAtomRegistry } from "~/rpc/atomRegistry";
import { registerThreadOverlay } from "./threadOverlayRetention";

/** Which thread has Share open. Menus and the palette close as they run, so the root renders it. */
export const threadShareDialogThreadAtom = Atom.make<ScopedThreadRef | null>(null).pipe(
  Atom.keepAlive,
  Atom.withLabel("thread-share:dialog-thread"),
);

registerThreadOverlay((shown) => {
  const current = appAtomRegistry.get(threadShareDialogThreadAtom);
  if (current !== null && !shown(scopedThreadKey(current))) {
    appAtomRegistry.set(threadShareDialogThreadAtom, null);
  }
});

export function openThreadShareDialog(threadRef: ScopedThreadRef): void {
  appAtomRegistry.set(threadShareDialogThreadAtom, threadRef);
}
