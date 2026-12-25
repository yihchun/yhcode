import { errorDisplayMessage } from "@t3tools/client-runtime/errors";
import {
  type AtomCommandResult,
  isAtomCommandInterrupted,
  runAtomCommand,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import type { ScopedThreadRef } from "@t3tools/contracts/environment";
import type { ThreadCollaborationKind } from "@t3tools/contracts/collaborator";
import { msg } from "gt-react-native";

import * as Dialog from "../../components/ui/Dialog";
import type { MessageResolver } from "../../i18n/messages";
import { appAtomRegistry } from "../../state/atom-registry";
import { canShareWithCollaboratorsAtom, collaboratorEnvironment } from "../../state/collaborators";
import {
  type CollaborationMenuThread,
  THREAD_COLLABORATION_ACTION_IDS,
  type ThreadCollaborationMenuState,
  threadCollaborationMenuState,
} from "./threadCollaborationMenu";

function alertCollaborationFailure(
  title: string,
  result: AtomCommandResult<unknown, unknown>,
  m: MessageResolver,
): boolean {
  if (result._tag !== "Failure") return false;
  if (!isAtomCommandInterrupted(result)) {
    const error = squashAtomCommandFailure(result);
    Dialog.alert(title, errorDisplayMessage(error, m) ?? m(msg("Try again.")));
  }
  return true;
}

/** The sharing state a thread's menus read, from the live registry. */
export function readThreadCollaborationMenuState(
  threadRef: ScopedThreadRef,
  thread: CollaborationMenuThread,
): ThreadCollaborationMenuState | null {
  return threadCollaborationMenuState(
    thread,
    appAtomRegistry.get(collaboratorEnvironment.viewer(threadRef.environmentId)),
    appAtomRegistry.get(canShareWithCollaboratorsAtom(threadRef.environmentId)),
  );
}

async function setThreadCollaborationKind(
  threadRef: ScopedThreadRef,
  kind: ThreadCollaborationKind,
  m: MessageResolver,
): Promise<void> {
  const result = await runAtomCommand(
    appAtomRegistry,
    collaboratorEnvironment.setCollaborationKind,
    { environmentId: threadRef.environmentId, input: { threadId: threadRef.threadId, kind } },
    { reportFailure: false },
  );
  alertCollaborationFailure(m(msg("Could not change the thread's kind")), result, m);
}

function confirmLeaveThread(threadRef: ScopedThreadRef, title: string, m: MessageResolver): void {
  Dialog.confirm({
    title: m(msg`Leave "${{ title }}"?`),
    message: m(msg("It disappears from your threads until it is shared with you again.")),
    confirmText: m(msg("Leave thread")),
    destructive: true,
    onConfirm: () => {
      void runAtomCommand(
        appAtomRegistry,
        collaboratorEnvironment.leave,
        { environmentId: threadRef.environmentId, input: { threadId: threadRef.threadId } },
        { reportFailure: false },
      ).then((result) =>
        alertCollaborationFailure(m(msg("Could not leave the thread")), result, m),
      );
    },
  });
}

/**
 * Runs a sharing item picked from a thread's menu. Returns false for any other id, so callers
 * fall through to their own actions.
 */
export function runThreadCollaborationAction(
  actionId: string,
  threadRef: ScopedThreadRef,
  title: string,
  openShare: (threadRef: ScopedThreadRef) => void,
  m: MessageResolver,
): boolean {
  switch (actionId) {
    case THREAD_COLLABORATION_ACTION_IDS.share:
      openShare(threadRef);
      return true;
    case THREAD_COLLABORATION_ACTION_IDS.toBorrowed:
      void setThreadCollaborationKind(threadRef, "borrowed", m);
      return true;
    case THREAD_COLLABORATION_ACTION_IDS.toCollaboration:
      void setThreadCollaborationKind(threadRef, "collaboration", m);
      return true;
    case THREAD_COLLABORATION_ACTION_IDS.leave:
      confirmLeaveThread(threadRef, title, m);
      return true;
    default:
      return false;
  }
}
