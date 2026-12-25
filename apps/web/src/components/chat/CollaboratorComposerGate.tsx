import { useAtomValue } from "@effect/atom-react";
import { threadCapabilities } from "@t3tools/client-runtime/collaboration";
import { scopeThreadRef } from "@t3tools/client-runtime/environment";
import { thrownErrorMessage } from "@t3tools/client-runtime/errors";
import {
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import type { ScopedThreadRef } from "@t3tools/contracts/environment";
import { useNavigate } from "@tanstack/react-router";
import { T, useGT, useMessages } from "gt-react";
import { EyeIcon, GitForkIcon } from "lucide-react";
import { type ReactNode, useState } from "react";

import { newThreadId } from "~/lib/utils";
import { buildThreadRouteParams } from "~/threadRoutes";
import { collaboratorEnvironment } from "~/state/collaborators";
import { useThreadShell, waitForThreadShell } from "~/state/entities";
import { threadEnvironment } from "~/state/threads";
import { useAtomCommand } from "~/state/use-atom-command";
import { Button } from "../ui/button";
import {
  ReadOnlyComposerBar,
  ReadOnlyComposerLead,
  ReadOnlyComposerStatus,
} from "./ReadOnlyComposerBar";
import { toastManager } from "../ui/toast";

/**
 * The composer, unless the viewer is a collaborator who may only read this thread. Owners and
 * private threads always get the composer.
 */
export function CollaboratorComposerGate({
  threadRef,
  children,
}: {
  readonly threadRef: ScopedThreadRef | null;
  readonly children: ReactNode;
}) {
  if (threadRef === null) return children;
  return <ThreadComposerGate threadRef={threadRef}>{children}</ThreadComposerGate>;
}

function ThreadComposerGate({
  threadRef,
  children,
}: {
  readonly threadRef: ScopedThreadRef;
  readonly children: ReactNode;
}) {
  const thread = useThreadShell(threadRef);
  const viewer = useAtomValue(collaboratorEnvironment.viewer(threadRef.environmentId));
  if (thread === null || viewer === null) return children;
  const capabilities = threadCapabilities(thread, viewer);
  if (!capabilities.readOnly) return children;
  return <CollaboratorReadOnlyBar threadRef={threadRef} canFork={capabilities.canFork} />;
}

/** Where a Read only or Read and fork collaborator's composer would be. */
function CollaboratorReadOnlyBar({
  threadRef,
  canFork,
}: {
  readonly threadRef: ScopedThreadRef;
  readonly canFork: boolean;
}) {
  const gt = useGT();
  const m = useMessages();
  const navigate = useNavigate();
  const thread = useThreadShell(threadRef);
  const forkLatest = useAtomCommand(threadEnvironment.forkLatest, { reportFailure: false });
  const [forking, setForking] = useState(false);

  const fork = async () => {
    const targetThreadId = newThreadId();
    setForking(true);
    const result = await forkLatest({
      environmentId: threadRef.environmentId,
      input: {
        sourceThreadId: threadRef.threadId,
        targetThreadId,
        ...(thread === null ? {} : { title: gt`${{ title: thread.title }} fork` }),
      },
    });
    if (result._tag === "Failure") {
      setForking(false);
      if (!isAtomCommandInterrupted(result)) {
        const error = squashAtomCommandFailure(result);
        toastManager.add({
          type: "error",
          title: gt`Could not fork the thread`,
          description: thrownErrorMessage(error, m) ?? gt`An error occurred.`,
        });
      }
      return;
    }
    const target = scopeThreadRef(threadRef.environmentId, targetThreadId);
    const ready = await waitForThreadShell(target);
    setForking(false);
    if (ready) {
      await navigate({ to: "/$environmentId/$threadId", params: buildThreadRouteParams(target) });
    }
  };

  return (
    <div data-testid="read-only-composer-bar">
      <ReadOnlyComposerBar
        actions={
          canFork ? (
            <Button size="sm" variant="outline" disabled={forking} onClick={() => void fork()}>
              <GitForkIcon />
              <T context="verb, fork the thread">Fork</T>
            </Button>
          ) : null
        }
      >
        <ReadOnlyComposerLead>
          <EyeIcon aria-hidden className="size-4 shrink-0 text-muted-foreground" />
          <span className="truncate">
            <T>Shared with you to read</T>
          </span>
        </ReadOnlyComposerLead>
        <ReadOnlyComposerStatus>
          {canFork ? (
            <T>Fork it to continue in a thread of your own.</T>
          ) : (
            <T>Ask its owner for more access to send messages.</T>
          )}
        </ReadOnlyComposerStatus>
      </ReadOnlyComposerBar>
    </div>
  );
}
