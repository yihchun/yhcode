import { useAtomValue } from "@effect/atom-react";
import {
  accessRunsAgents,
  collaboratorAccessDescription,
  collaboratorAccessLabel,
  shareDialogAccessLevels,
} from "@t3tools/client-runtime/collaboration";
import { thrownErrorMessage } from "@t3tools/client-runtime/errors";
import {
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import type {
  Collaborator,
  CollaboratorAccessLevel,
  CollaboratorId,
} from "@t3tools/contracts/collaborator";
import type { ScopedThreadRef } from "@t3tools/contracts/environment";
import type * as Cause from "effect/Cause";
import { T, useGT, useMessages } from "gt-react";
import { ShieldAlertIcon } from "lucide-react";
import { useState } from "react";

import type { MessageResolver } from "~/i18n/messages";
import { appAtomRegistry } from "~/rpc/atomRegistry";
import { collaboratorEnvironment } from "~/state/collaborators";
import { environmentPresentations } from "~/state/presentation";
import { useEnvironmentQuery } from "~/state/query";
import { useAtomCommand } from "~/state/use-atom-command";
import { InitialsPill } from "../collaboration/ParticipantPills";
import { Alert, AlertDescription } from "../ui/alert";
import { Button } from "../ui/button";
import {
  Dialog,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
} from "../ui/dialog";
import { Select, SelectItem, SelectPopup, SelectTrigger, SelectValue } from "../ui/select";
import { threadShareDialogThreadAtom } from "./threadShareDialogState";

const EMPTY_COLLABORATORS: ReadonlyArray<Collaborator> = [];

function failureMessage(
  result: { readonly cause: Cause.Cause<unknown> },
  fallback: string,
  m: MessageResolver,
) {
  const error = squashAtomCommandFailure(result);
  return error instanceof Error ? (thrownErrorMessage(error, m) ?? error.message) : fallback;
}

export function ThreadShareDialogHost() {
  const threadRef = useAtomValue(threadShareDialogThreadAtom);
  if (threadRef === null) return null;
  return (
    <ThreadShareDialog
      key={`${threadRef.environmentId}:${threadRef.threadId}`}
      threadRef={threadRef}
      onClose={() => appAtomRegistry.set(threadShareDialogThreadAtom, null)}
    />
  );
}

/** The owner's Share: pick a collaborator and a level, and see or remove who already has it. */
export function ThreadShareDialog({
  threadRef,
  onClose,
}: {
  readonly threadRef: ScopedThreadRef;
  readonly onClose: () => void;
}) {
  const gt = useGT();
  const m = useMessages();
  const { environmentId, threadId } = threadRef;
  const enabledLevels =
    useAtomValue(environmentPresentations.serverConfigsAtom).get(environmentId)?.settings
      .enabledShareAccessLevels ?? [];
  const shares = useEnvironmentQuery(
    collaboratorEnvironment.threadShares({ environmentId, input: { threadId } }),
  );
  // Revoked people stay in a thread's shares until removed, so the rows need their names too.
  const directory = useEnvironmentQuery(
    collaboratorEnvironment.list({ environmentId, input: { includeRevoked: true } }),
  );
  const everyone = directory.data?.collaborators ?? EMPTY_COLLABORATORS;
  const byId = new Map(everyone.map((collaborator) => [collaborator.id, collaborator]));
  const collaborators = everyone.filter((collaborator) => collaborator.revokedAt === undefined);
  const current = shares.data?.collaboration?.shares ?? [];
  const sharedIds = new Set(current.map((share) => share.collaboratorId));
  const candidates = collaborators.filter((collaborator) => !sharedIds.has(collaborator.id));
  const isRevoked = (collaboratorId: CollaboratorId) =>
    byId.get(collaboratorId)?.revokedAt !== undefined;
  const offeredLevels = shareDialogAccessLevels(enabledLevels);

  const setShare = useAtomCommand(collaboratorEnvironment.setShare, { reportFailure: false });
  const removeShare = useAtomCommand(collaboratorEnvironment.removeShare, { reportFailure: false });
  const [selected, setSelected] = useState<CollaboratorId | null>(null);
  const [level, setLevel] = useState<CollaboratorAccessLevel | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const pick = candidates.find((collaborator) => collaborator.id === selected) ?? candidates[0];
  const defaultLevel =
    pick !== undefined && offeredLevels.includes(pick.defaultAccess)
      ? pick.defaultAccess
      : (offeredLevels[0] ?? null);
  const chosenLevel = level !== null && offeredLevels.includes(level) ? level : defaultLevel;

  const run = async (action: () => ReturnType<typeof setShare>, fallback: string) => {
    setPending(true);
    setError(null);
    const result = await action();
    setPending(false);
    if (result._tag === "Failure" && !isAtomCommandInterrupted(result)) {
      setError(failureMessage(result, fallback, m));
      return false;
    }
    return result._tag === "Success";
  };

  const share = async () => {
    if (pick === undefined || chosenLevel === null) return;
    const shared = await run(
      () =>
        setShare({
          environmentId,
          input: { threadId, collaboratorId: pick.id, access: chosenLevel },
        }),
      gt`Could not share the thread.`,
    );
    if (shared) {
      setSelected(null);
      setLevel(null);
    }
  };

  const showsGuardrailNotice =
    (chosenLevel !== null && accessRunsAgents(chosenLevel)) ||
    current.some((entry) => !isRevoked(entry.collaboratorId) && accessRunsAgents(entry.access));

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !pending) onClose();
      }}
    >
      <DialogPopup className="max-w-lg">
        <DialogHeader>
          <DialogTitle>
            <T>Share with collaborators</T>
          </DialogTitle>
          <DialogDescription>
            <T>
              They see this thread and its subagents, never your other threads. Read only runs
              nothing on this machine.
            </T>
          </DialogDescription>
        </DialogHeader>
        <DialogPanel>
          <div className="flex flex-col gap-4">
            {showsGuardrailNotice ? (
              <Alert variant="warning">
                <ShieldAlertIcon />
                <AlertDescription>
                  <T>
                    Read and fork and higher let them run agents here as your user. Share those only
                    with teammates you trust; they are guardrails, not protection from someone
                    malicious.
                  </T>
                </AlertDescription>
              </Alert>
            ) : null}
            {candidates.length > 0 && offeredLevels.length > 0 ? (
              <div className="flex flex-wrap items-center gap-2">
                <Select
                  value={pick?.id ?? null}
                  onValueChange={(value) => {
                    setSelected(value);
                    setLevel(null);
                  }}
                >
                  <SelectTrigger
                    size="sm"
                    className="min-w-40 flex-1"
                    aria-label={gt`Collaborator`}
                  >
                    <SelectValue>
                      {(value: CollaboratorId | null) =>
                        value === null ? gt`Choose someone` : (byId.get(value)?.name ?? value)
                      }
                    </SelectValue>
                  </SelectTrigger>
                  <SelectPopup alignItemWithTrigger={false}>
                    {candidates.map((collaborator) => (
                      <SelectItem key={collaborator.id} value={collaborator.id}>
                        {collaborator.name}
                      </SelectItem>
                    ))}
                  </SelectPopup>
                </Select>
                <Select
                  value={chosenLevel}
                  onValueChange={(value) => {
                    if (value !== null) setLevel(value);
                  }}
                >
                  <SelectTrigger size="sm" className="w-40" aria-label={gt`Access`}>
                    <SelectValue>
                      {(value: CollaboratorAccessLevel | null) =>
                        value === null ? "" : collaboratorAccessLabel(value, m)
                      }
                    </SelectValue>
                  </SelectTrigger>
                  <SelectPopup alignItemWithTrigger={false}>
                    {offeredLevels.map((option) => (
                      <SelectItem key={option} value={option}>
                        {collaboratorAccessLabel(option, m)}
                      </SelectItem>
                    ))}
                  </SelectPopup>
                </Select>
                <Button
                  size="sm"
                  disabled={pending || pick === undefined}
                  onClick={() => void share()}
                >
                  <T context="verb, share the thread">Share</T>
                </Button>
              </div>
            ) : collaborators.length === 0 && !directory.isPending ? (
              <p className="text-muted-foreground text-sm">
                <T>Add collaborators in Settings &gt; Sharing &amp; access first.</T>
              </p>
            ) : null}
            {chosenLevel !== null && candidates.length > 0 ? (
              <p className="text-muted-foreground text-xs">
                {collaboratorAccessDescription(chosenLevel, m)}
              </p>
            ) : null}
            {current.length > 0 ? (
              <ul
                aria-label={gt`People with access`}
                className="divide-y divide-border rounded-lg border"
              >
                {current.map((entry) => {
                  const person = byId.get(entry.collaboratorId);
                  const name = person?.name ?? entry.collaboratorId;
                  return (
                    <li
                      key={entry.collaboratorId}
                      data-testid="thread-share-row"
                      className="flex items-center gap-2 px-3 py-2"
                    >
                      <InitialsPill initials={person?.initials ?? "?"} label={name} />
                      <span className="min-w-0 flex-1 truncate text-sm">{name}</span>
                      {isRevoked(entry.collaboratorId) ? (
                        <span className="text-muted-foreground text-xs">
                          <T>No longer a collaborator</T>
                        </span>
                      ) : (
                        <Select
                          value={entry.access}
                          onValueChange={(value) => {
                            if (value === null || value === entry.access) return;
                            void run(
                              () =>
                                setShare({
                                  environmentId,
                                  input: {
                                    threadId,
                                    collaboratorId: entry.collaboratorId,
                                    access: value,
                                  },
                                }),
                              gt`Could not change their access.`,
                            );
                          }}
                        >
                          <SelectTrigger
                            size="sm"
                            className="w-36"
                            aria-label={gt`Access for ${{ name }}`}
                          >
                            <SelectValue>
                              {(value: CollaboratorAccessLevel) =>
                                collaboratorAccessLabel(value, m)
                              }
                            </SelectValue>
                          </SelectTrigger>
                          <SelectPopup alignItemWithTrigger={false}>
                            {shareDialogAccessLevels(enabledLevels, [entry.access]).map(
                              (option) => (
                                <SelectItem key={option} value={option}>
                                  {collaboratorAccessLabel(option, m)}
                                </SelectItem>
                              ),
                            )}
                          </SelectPopup>
                        </Select>
                      )}
                      <Button
                        size="xs"
                        variant="destructive-outline"
                        disabled={pending}
                        onClick={() =>
                          void run(
                            () =>
                              removeShare({
                                environmentId,
                                input: { threadId, collaboratorId: entry.collaboratorId },
                              }),
                            gt`Could not remove their access.`,
                          )
                        }
                      >
                        <T context="verb, stop sharing with this person">Remove</T>
                      </Button>
                    </li>
                  );
                })}
              </ul>
            ) : null}
            {shares.error !== null || error !== null ? (
              <p role="alert" className="text-destructive text-xs">
                {error ?? shares.error}
              </p>
            ) : null}
          </div>
        </DialogPanel>
        <DialogFooter>
          <Button size="sm" disabled={pending} onClick={onClose}>
            <T context="button that closes the dialog">Done</T>
          </Button>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
