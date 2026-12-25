import { useAtomRefresh, useAtomValue } from "@effect/atom-react";
import { thrownErrorMessage } from "@t3tools/client-runtime/errors";
import {
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { T3ImportStatus } from "@t3tools/contracts/t3Migration";
import * as AsyncResult from "effect/reactivity/AsyncResult";
import { msg, part, plural, T, useGT, useMessages, Var } from "gt-react";
import { ArrowRightLeftIcon } from "lucide-react";
import { useEffect, useState } from "react";

import { useCopyToClipboard } from "../../hooks/useCopyToClipboard";
import { formatBytes } from "../../lib/formatBytes";
import { completeOnboarding } from "../../onboarding/firstRun";
import { useConnectedEnvironmentIds } from "../../state/environments";
import { serverEnvironment } from "../../state/server";
import { useAtomCommand } from "../../state/use-atom-command";
import {
  AlertDialog,
  AlertDialogClose,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogPopup,
  AlertDialogTitle,
} from "../ui/alert-dialog";
import { Button } from "../ui/button";
import { toastManager } from "../ui/toast";

/** Offers a one-time read-only migration from an existing `~/.t3` install on fresh first run. */
export function T3MigrationWelcomeSection({
  environmentId,
  isPrimary,
  onMigrated,
}: {
  readonly environmentId: EnvironmentId;
  readonly isPrimary: boolean;
  readonly onMigrated?: () => void;
}) {
  const serverConfig = useAtomValue(serverEnvironment.configValueAtom(environmentId));
  const canImport = useAtomValue(serverEnvironment.importFromT3.permissionAtom(environmentId));
  if (!isPrimary || serverConfig?.environment?.capabilities?.t3Migration !== true || !canImport) {
    return null;
  }
  return <T3MigrationWelcomeContent environmentId={environmentId} onMigrated={onMigrated} />;
}

type RestartPhase = "idle" | "waiting-disconnect" | "reconnecting" | "verifying" | "done";

function T3MigrationWelcomeContent({
  environmentId,
  onMigrated,
}: {
  readonly environmentId: EnvironmentId;
  readonly onMigrated?: (() => void) | undefined;
}) {
  const gt = useGT();
  const statusAtom = serverEnvironment.t3ImportStatus({ environmentId, input: {} });
  const statusResult = useAtomValue(statusAtom);
  const refreshStatus = useAtomRefresh(statusAtom);
  const connectedIds = useConnectedEnvironmentIds();
  const isConnected = connectedIds.includes(environmentId);
  const [dismissed, setDismissed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [restartPhase, setRestartPhase] = useState<RestartPhase>("idle");
  const [pendingRequestId, setPendingRequestId] = useState<string | null>(null);
  const [statusBeforeRestart, setStatusBeforeRestart] = useState<typeof statusResult | null>(null);
  const [lastVisibleStatus, setLastVisibleStatus] = useState<T3ImportStatus | null>(null);
  const [failedNotice, setFailedNotice] = useState<{
    readonly seq: number;
    readonly message: string;
  } | null>(null);

  const liveStatus = AsyncResult.isSuccess(statusResult) ? statusResult.value : null;
  if (liveStatus !== null && liveStatus !== lastVisibleStatus) {
    setLastVisibleStatus(liveStatus);
  }

  if (restartPhase === "waiting-disconnect" && !isConnected) {
    setRestartPhase("reconnecting");
  } else if (restartPhase === "reconnecting" && isConnected) {
    setRestartPhase("verifying");
  }

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- refreshes post-restart migration status once the server reconnects
  useEffect(() => {
    if (restartPhase === "verifying") {
      refreshStatus();
    }
  }, [refreshStatus, restartPhase]);

  if (
    restartPhase === "verifying" &&
    statusResult !== statusBeforeRestart &&
    !statusResult.waiting
  ) {
    if (AsyncResult.isFailure(statusResult)) {
      setRestartPhase("idle");
      setStatusBeforeRestart(null);
      setPendingRequestId(null);
      setFailedNotice((prev) => ({
        seq: (prev?.seq ?? 0) + 1,
        message: gt`An error occurred.`,
      }));
    } else if (AsyncResult.isSuccess(statusResult)) {
      if (statusResult.value.lastFailure !== undefined) {
        setRestartPhase("idle");
        setStatusBeforeRestart(null);
        setPendingRequestId(null);
        setFailedNotice((prev) => ({
          seq: (prev?.seq ?? 0) + 1,
          message: statusResult.value.lastFailure!,
        }));
      } else if (
        pendingRequestId !== null
          ? statusResult.value.lastAppliedRequestId === pendingRequestId
          : statusResult.value.targetHasData
      ) {
        setRestartPhase("done");
        setStatusBeforeRestart(null);
        setPendingRequestId(null);
      } else {
        setRestartPhase("idle");
        setStatusBeforeRestart(null);
        setPendingRequestId(null);
        setFailedNotice((prev) => ({
          seq: (prev?.seq ?? 0) + 1,
          message: gt`An error occurred.`,
        }));
      }
    }
  }

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- shows toast when post-restart apply reports a failure
  useEffect(() => {
    if (failedNotice === null) return;
    toastManager.add({
      type: "error",
      title: gt`Could not migrate from T3 Code`,
      description: failedNotice.message,
    });
  }, [failedNotice, gt]);

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- finalizes onboarding only after post-restart apply is verified
  useEffect(() => {
    if (restartPhase !== "done") return;
    if (onMigrated !== undefined) {
      onMigrated();
      return;
    }
    void completeOnboarding().catch(() => undefined);
  }, [onMigrated, restartPhase]);

  const status = liveStatus ?? lastVisibleStatus;
  if (restartPhase === "done") return null;
  if (
    restartPhase === "idle" &&
    !submitting &&
    (dismissed ||
      status === null ||
      !status.available ||
      status.targetHasData ||
      (status.projectCount === 0 && status.threadCount === 0))
  ) {
    return null;
  }
  if (status === null) return null;

  const busyPhase: "idle" | "migrating" | "restarting" = submitting
    ? "migrating"
    : restartPhase !== "idle"
      ? "restarting"
      : "idle";

  return (
    <T3MigrationWelcomeCard
      environmentId={environmentId}
      status={status}
      busyPhase={busyPhase}
      onSubmitStart={() => setSubmitting(true)}
      onSubmitSuccess={(requestId) => {
        setSubmitting(false);
        setPendingRequestId(requestId);
        setStatusBeforeRestart(statusResult);
        setRestartPhase("waiting-disconnect");
      }}
      onSubmitFailed={() => setSubmitting(false)}
      onDismiss={() => setDismissed(true)}
    />
  );
}

function T3MigrationWelcomeCard({
  environmentId,
  status,
  busyPhase,
  onSubmitStart,
  onSubmitSuccess,
  onSubmitFailed,
  onDismiss,
}: {
  readonly environmentId: EnvironmentId;
  readonly status: T3ImportStatus;
  readonly busyPhase: "idle" | "migrating" | "restarting";
  readonly onSubmitStart: () => void;
  readonly onSubmitSuccess: (requestId: string | null) => void;
  readonly onSubmitFailed: () => void;
  readonly onDismiss: () => void;
}) {
  const gt = useGT();
  const m = useMessages();
  const busy = busyPhase !== "idle";
  const importFromT3 = useAtomCommand(serverEnvironment.importFromT3);
  const [confirming, setConfirming] = useState(false);
  const { copyToClipboard } = useCopyToClipboard({
    target: {
      target: "command",
      unavailableMessage: msg("Clipboard API is unavailable while copying command."),
      failureMessage: msg("Failed to copy command to the clipboard."),
    },
  });

  const projectSummary = gt`${plural(
    { count: status.projectCount },
    {
      one: part`${{ count: status.projectCount }} project`,
      other: part`${{ count: status.projectCount }} projects`,
    },
  )}`;
  const threadSummary = gt`${plural(
    { count: status.threadCount },
    {
      one: part`${{ count: status.threadCount }} thread`,
      other: part`${{ count: status.threadCount }} threads`,
    },
  )}`;

  const startImport = async () => {
    setConfirming(false);
    onSubmitStart();
    const result = await importFromT3({
      environmentId,
      input: { overwrite: false },
    });
    if (result._tag === "Success") {
      onSubmitSuccess(result.value.requestId ?? null);
      toastManager.add({
        type: "success",
        title: gt`Migrating from T3 Code`,
        description: gt`YHcode is restarting to apply your T3 Code snapshot. ~/.t3 was not modified.`,
      });
      return;
    }
    onSubmitFailed();
    if (isAtomCommandInterrupted(result)) return;
    const error = squashAtomCommandFailure(result);
    toastManager.add({
      type: "error",
      title: gt`Could not migrate from T3 Code`,
      description:
        error instanceof Error
          ? (thrownErrorMessage(error, m) ?? error.message)
          : gt`An error occurred.`,
    });
  };

  return (
    <section className="grid gap-x-10 border-b border-border/60 py-4 sm:grid-cols-[6rem_minmax(0,1fr)]">
      <h2 className="text-sm leading-10 text-muted-foreground">
        <T>T3 Code</T>
      </h2>
      <div className="min-w-0 py-2">
        <div className="flex items-center gap-2.5">
          <span className="flex size-5 shrink-0 items-center justify-center text-muted-foreground">
            <ArrowRightLeftIcon className="size-4" aria-hidden="true" />
          </span>
          <p className="text-sm font-medium text-foreground">
            <T>Migrate your existing T3 Code data</T>
          </p>
        </div>
        <p className="mt-1.5 pl-7 text-sm text-muted-foreground">
          <T>
            Found <Var>{projectSummary}</Var> and <Var>{threadSummary}</Var> (
            <Var>{formatBytes(status.databaseBytes)}</Var>) in{" "}
            <code className="font-mono text-xs text-foreground select-text break-all">
              <Var>{status.sourceStateDir}</Var>
            </code>
            . Copies projects, threads, settings, keybindings, attachments, themes, and workflows
            without modifying ~/.t3. Sessions, webhooks, peer links, and secrets are not copied;
            imported scheduled tasks start paused and existing ~/.t3/worktrees paths remain shared.
          </T>
        </p>
        {status.lastFailure === undefined ? null : (
          <p className="mt-2 pl-7 text-xs text-destructive">
            <T>
              The last migration attempt failed: <Var>{status.lastFailure}</Var>
            </T>
          </p>
        )}
        {status.canRestart ? (
          <div className="mt-3 space-y-2 pl-7">
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" disabled={busy} onClick={() => setConfirming(true)}>
                {busyPhase === "migrating"
                  ? gt`Migrating…`
                  : busyPhase === "restarting"
                    ? gt`Restarting…`
                    : gt`Migrate from T3 Code`}
              </Button>
              <Button size="sm" variant="ghost-muted" disabled={busy} onClick={onDismiss}>
                <T>Skip</T>
              </Button>
              <AlertDialog open={confirming} onOpenChange={setConfirming}>
                <AlertDialogPopup>
                  <AlertDialogHeader>
                    <AlertDialogTitle>
                      <T>Migrate from T3 Code?</T>
                    </AlertDialogTitle>
                    <AlertDialogDescription>
                      <T>
                        YHcode will snapshot <Var>{projectSummary}</Var> and{" "}
                        <Var>{threadSummary}</Var> from T3 Code and restart to finish the migration.
                        Your existing ~/.t3 directory is never modified, imported threads keep using
                        their worktree paths under ~/.t3/worktrees, and you can export back to T3
                        Code later from Settings → Maintenance.
                      </T>
                    </AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogClose render={<Button variant="outline" />}>
                      <T>Cancel</T>
                    </AlertDialogClose>
                    <Button onClick={() => void startImport()}>
                      <T>Restart and migrate</T>
                    </Button>
                  </AlertDialogFooter>
                </AlertDialogPopup>
              </AlertDialog>
            </div>
            {busyPhase === "migrating" ? (
              <p className="text-xs text-muted-foreground">
                <T>
                  Copying and preparing your T3 Code data. Large databases can take a minute or two
                  before YHcode restarts.
                </T>
              </p>
            ) : busyPhase === "restarting" ? (
              <p className="text-xs text-muted-foreground">
                <T>Restarting YHcode to apply your migrated data…</T>
              </p>
            ) : null}
          </div>
        ) : (
          <div className="mt-3 space-y-2 pl-7">
            <p className="text-xs text-muted-foreground">
              <T>Stop YHcode on this machine, then run this command to migrate:</T>
            </p>
            <code className="block rounded-md border border-border/60 bg-muted/40 px-2.5 py-1.5 font-mono text-xs text-foreground select-text break-all">
              {status.importCommand}
            </code>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                onClick={() => copyToClipboard(status.importCommand, undefined)}
              >
                <T>Copy command</T>
              </Button>
              <Button size="sm" variant="ghost-muted" onClick={onDismiss}>
                <T>Skip</T>
              </Button>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
