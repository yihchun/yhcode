import { useAtomRefresh, useAtomValue } from "@effect/atom-react";
import { thrownErrorMessage } from "@t3tools/client-runtime/errors";
import {
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { T3ExportResult, T3ImportStatus } from "@t3tools/contracts/t3Migration";
import * as AsyncResult from "effect/reactivity/AsyncResult";
import { msg, part, plural, T, useGT, useMessages, Var } from "gt-react";
import { useEffect, useState } from "react";

import { useCopyToClipboard } from "../../hooks/useCopyToClipboard";
import { formatBytes } from "../../lib/formatBytes";
import { environmentAtomList, environmentIdsKey } from "../../state/environmentAtomList";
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
import { Input } from "../ui/input";
import { toastManager } from "../ui/toast";
import { SettingsRow, SettingsSection } from "./settingsLayout";
import { useSettingsScope } from "./SettingsScopeContext";
import { useSearchableSetting } from "./settingsSearch";

const exportPermissionsAtom = environmentAtomList(
  "web-t3-migration-export-permissions",
  serverEnvironment.exportToT3.permissionAtom,
);
const importPermissionsAtom = environmentAtomList(
  "web-t3-migration-import-permissions",
  serverEnvironment.importFromT3.permissionAtom,
);

/** Settings controls to export YHcode back to T3 Code or migrate from an existing `~/.t3` install. */
export function T3MigrationSettings() {
  const gt = useGT();
  const { scope, environments, connectedEnvironments } = useSettingsScope();
  // Keep environments that are restarting for a T3 migration mounted across disconnect -> reconnect
  // so reconnect always refreshes t3ImportStatus instead of unmounting the row mid-restart.
  const [restartingIds, setRestartingIds] = useState<ReadonlyArray<EnvironmentId>>([]);

  const connectedCapableIds = new Set(
    connectedEnvironments
      .filter(
        (environment) => environment.serverConfig?.environment?.capabilities?.t3Migration === true,
      )
      .map((environment) => environment.environmentId),
  );
  const scopedEnvironments = environments.filter(
    (environment) =>
      connectedCapableIds.has(environment.environmentId) ||
      restartingIds.includes(environment.environmentId),
  );
  const environmentIds = scopedEnvironments.map((environment) => environment.environmentId);
  const key = environmentIdsKey(environmentIds);
  const exportPermissions = useAtomValue(exportPermissionsAtom(key));
  const importPermissions = useAtomValue(importPermissionsAtom(key));

  if (scope.kind === "project" || scope.kind === "checkout") return null;

  const exportEligible = scopedEnvironments.filter(
    (environment, index) =>
      connectedCapableIds.has(environment.environmentId) && exportPermissions[index] === true,
  );
  const importEligible = scopedEnvironments.filter(
    (environment, index) =>
      importPermissions[index] === true || restartingIds.includes(environment.environmentId),
  );
  if (exportEligible.length === 0 && importEligible.length === 0) return null;

  const markRestarting = (environmentId: EnvironmentId, active: boolean) => {
    setRestartingIds((current) => {
      const has = current.includes(environmentId);
      if (active) return has ? current : [...current, environmentId];
      return has ? current.filter((id) => id !== environmentId) : current;
    });
  };

  return (
    <SettingsSection id="storage-t3-migration" title={gt`T3 Code migration`}>
      {exportEligible.map((environment, index) => (
        <T3ExportSettingsRow
          key={`export:${environment.environmentId}`}
          environmentId={environment.environmentId}
          label={environment.label}
          multiMachine={exportEligible.length > 1}
          primaryRow={index === 0}
        />
      ))}
      {importEligible.map((environment, index) => (
        <T3ImportSettingsRow
          key={`import:${environment.environmentId}`}
          environmentId={environment.environmentId}
          label={environment.label}
          multiMachine={importEligible.length > 1}
          primaryRow={index === 0}
          onRestartStateChange={markRestarting}
        />
      ))}
    </SettingsSection>
  );
}

function T3ExportSettingsRow({
  environmentId,
  label,
  multiMachine,
  primaryRow,
}: {
  readonly environmentId: EnvironmentId;
  readonly label: string;
  readonly multiMachine: boolean;
  readonly primaryRow: boolean;
}) {
  const gt = useGT();
  const m = useMessages();
  const setting = useSearchableSetting();
  const exportToT3 = useAtomCommand(serverEnvironment.exportToT3);
  const [folderName, setFolderName] = useState("");
  const [exporting, setExporting] = useState(false);
  const [lastExport, setLastExport] = useState<T3ExportResult | null>(null);
  const { copyToClipboard } = useCopyToClipboard({
    target: {
      target: "path",
      unavailableMessage: msg("Clipboard API is unavailable while copying path."),
      failureMessage: msg("Failed to copy path to the clipboard."),
    },
  });

  const runExport = async () => {
    setExporting(true);
    const trimmed = folderName.trim();
    const result = await exportToT3({
      environmentId,
      input: trimmed === "" ? {} : { folderName: trimmed },
    });
    setExporting(false);
    if (result._tag === "Success") {
      setLastExport(result.value);
      toastManager.add({
        type: "success",
        title: multiMachine
          ? gt`Exported for T3 Code on ${{ environment: label }}`
          : gt`Exported for T3 Code`,
        description: result.value.exportDir,
      });
      return;
    }
    if (isAtomCommandInterrupted(result)) return;
    const error = squashAtomCommandFailure(result);
    toastManager.add({
      type: "error",
      title: gt`Could not export for T3 Code`,
      description:
        error instanceof Error
          ? (thrownErrorMessage(error, m) ?? error.message)
          : gt`An error occurred.`,
    });
  };

  const exportedProjects =
    lastExport === null
      ? ""
      : gt`${plural(
          { count: lastExport.projectCount },
          {
            one: part`${{ count: lastExport.projectCount }} project`,
            other: part`${{ count: lastExport.projectCount }} projects`,
          },
        )}`;
  const exportedThreads =
    lastExport === null
      ? ""
      : gt`${plural(
          { count: lastExport.threadCount },
          {
            one: part`${{ count: lastExport.threadCount }} thread`,
            other: part`${{ count: lastExport.threadCount }} threads`,
          },
        )}`;

  const searchable = primaryRow ? setting("storage-export-t3code") : null;

  return (
    <SettingsRow
      id={searchable?.id}
      title={
        multiMachine
          ? gt`Export YHcode back to T3 Code (${{ environment: label }})`
          : (searchable?.title ?? gt`Export YHcode back to T3 Code`)
      }
      description={gt`Saves a sanitized T3 Code snapshot under exports/ with sessions, webhooks, secrets, and YHcode-only data stripped.`}
      control={
        <div className="flex flex-wrap items-center justify-end gap-2">
          <div className="w-56">
            <Input
              aria-label={
                multiMachine
                  ? gt`Export folder name on ${{ environment: label }}`
                  : gt`Export folder name for T3 Code`
              }
              autoCapitalize="none"
              spellCheck={false}
              size="sm"
              placeholder={gt`Default (t3code-export-…)`}
              value={folderName}
              disabled={exporting}
              onChange={(event) => setFolderName(event.target.value)}
            />
          </div>
          <Button size="sm" variant="outline" disabled={exporting} onClick={() => void runExport()}>
            {exporting ? gt`Exporting…` : gt`Export for T3 Code`}
          </Button>
        </div>
      }
    >
      {lastExport === null ? null : (
        <div className="mt-2 space-y-1.5 rounded-md border border-border/60 bg-muted/30 p-2.5 text-xs">
          <p className="font-medium text-foreground">
            <T>
              Exported <Var>{exportedProjects}</Var> and <Var>{exportedThreads}</Var>:
            </T>
          </p>
          <code className="block font-mono text-foreground select-text break-all">
            {lastExport.exportDir}
          </code>
          <div className="flex flex-wrap items-center gap-2 pt-0.5">
            <Button
              size="xs"
              variant="outline"
              onClick={() => copyToClipboard(lastExport.exportDir, undefined)}
            >
              <T>Copy path</T>
            </Button>
            <span className="text-muted-foreground">
              <T>Quit T3 Code, then follow RESTORE_TO_T3CODE.txt in this folder.</T>
            </span>
          </div>
        </div>
      )}
    </SettingsRow>
  );
}

type ImportRestartPhase = "idle" | "waiting-disconnect" | "reconnecting";

function T3ImportSettingsRow({
  environmentId,
  label,
  multiMachine,
  primaryRow,
  onRestartStateChange,
}: {
  readonly environmentId: EnvironmentId;
  readonly label: string;
  readonly multiMachine: boolean;
  readonly primaryRow: boolean;
  readonly onRestartStateChange: (environmentId: EnvironmentId, active: boolean) => void;
}) {
  const statusAtom = serverEnvironment.t3ImportStatus({ environmentId, input: {} });
  const statusResult = useAtomValue(statusAtom);
  const refreshStatus = useAtomRefresh(statusAtom);
  const connectedIds = useConnectedEnvironmentIds();
  const isConnected = connectedIds.includes(environmentId);
  const [restartPhase, setRestartPhase] = useState<ImportRestartPhase>("idle");
  const [reconnectSeq, setReconnectSeq] = useState(0);
  const [lastVisibleStatus, setLastVisibleStatus] = useState<T3ImportStatus | null>(null);

  const liveStatus = AsyncResult.isSuccess(statusResult) ? statusResult.value : null;
  if (liveStatus !== null && liveStatus !== lastVisibleStatus) {
    setLastVisibleStatus(liveStatus);
  }

  if (restartPhase === "waiting-disconnect" && !isConnected) {
    setRestartPhase("reconnecting");
  } else if (restartPhase === "reconnecting" && isConnected) {
    setRestartPhase("idle");
    setReconnectSeq((seq) => seq + 1);
  }

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- refreshes post-restart migration status once the restarted server reconnects
  useEffect(() => {
    if (reconnectSeq > 0) {
      onRestartStateChange(environmentId, false);
      refreshStatus();
    }
  }, [environmentId, onRestartStateChange, reconnectSeq, refreshStatus]);

  const status = liveStatus ?? lastVisibleStatus;
  if (
    status === null ||
    (restartPhase === "idle" && !status.available && status.incompatibleReason === undefined)
  ) {
    return null;
  }
  return (
    <T3ImportAvailableRow
      environmentId={environmentId}
      label={label}
      status={status}
      restartPhase={restartPhase}
      onRestartScheduled={() => {
        setRestartPhase("waiting-disconnect");
        onRestartStateChange(environmentId, true);
      }}
      multiMachine={multiMachine}
      primaryRow={primaryRow}
    />
  );
}

function T3ImportAvailableRow({
  environmentId,
  label,
  status,
  restartPhase,
  onRestartScheduled,
  multiMachine,
  primaryRow,
}: {
  readonly environmentId: EnvironmentId;
  readonly label: string;
  readonly status: T3ImportStatus;
  readonly restartPhase: ImportRestartPhase;
  readonly onRestartScheduled: () => void;
  readonly multiMachine: boolean;
  readonly primaryRow: boolean;
}) {
  const gt = useGT();
  const m = useMessages();
  const setting = useSearchableSetting();
  const importFromT3 = useAtomCommand(serverEnvironment.importFromT3);
  const [confirming, setConfirming] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const { copyToClipboard } = useCopyToClipboard({
    target: {
      target: "command",
      unavailableMessage: msg("Clipboard API is unavailable while copying command."),
      failureMessage: msg("Failed to copy command to the clipboard."),
    },
  });

  const busyPhase: "idle" | "migrating" | "restarting" = submitting
    ? "migrating"
    : restartPhase === "waiting-disconnect" || restartPhase === "reconnecting"
      ? "restarting"
      : "idle";
  const busy = busyPhase !== "idle";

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
    setSubmitting(true);
    const result = await importFromT3({
      environmentId,
      input: { overwrite: true },
    });
    setSubmitting(false);
    if (result._tag === "Success") {
      onRestartScheduled();
      toastManager.add({
        type: "success",
        title: multiMachine
          ? gt`Migrating from T3 Code on ${{ environment: label }}`
          : gt`Migrating from T3 Code`,
        description: gt`YHcode is restarting to apply the snapshot. ~/.t3 was not modified.`,
      });
      return;
    }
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

  const searchable = primaryRow ? setting("storage-import-t3code") : null;

  if (status.incompatibleReason !== undefined) {
    return (
      <SettingsRow
        id={searchable?.id}
        title={
          multiMachine
            ? gt`Migrate from T3 Code (${{ environment: label }})`
            : (searchable?.title ?? gt`Migrate from T3 Code`)
        }
        description={status.incompatibleReason}
      />
    );
  }

  return (
    <SettingsRow
      id={searchable?.id}
      title={
        multiMachine
          ? gt`Migrate from T3 Code (${{ environment: label }})`
          : (searchable?.title ?? gt`Migrate from T3 Code`)
      }
      description={
        status.lastFailure !== undefined ? (
          gt`The last attempt failed: ${{ reason: status.lastFailure }}`
        ) : status.canRestart ? (
          <T>
            Found <Var>{projectSummary}</Var> and <Var>{threadSummary}</Var> (
            <Var>{formatBytes(status.databaseBytes)}</Var>). Backs up current YHcode data, replaces
            it with a T3 Code snapshot, and restarts.
          </T>
        ) : (
          <T>
            Found <Var>{projectSummary}</Var> and <Var>{threadSummary}</Var> in{" "}
            <Var>{status.sourceStateDir}</Var>. Stop YHcode on this machine, then run the migration
            command.
          </T>
        )
      }
      control={
        status.canRestart ? (
          <div className="flex flex-wrap items-center gap-1.5">
            <Button size="sm" variant="outline" disabled={busy} onClick={() => setConfirming(true)}>
              {busyPhase === "migrating"
                ? gt`Migrating…`
                : busyPhase === "restarting"
                  ? gt`Restarting…`
                  : gt`Migrate from T3 Code`}
            </Button>
            <AlertDialog open={confirming} onOpenChange={setConfirming}>
              <AlertDialogPopup>
                <AlertDialogHeader>
                  <AlertDialogTitle>
                    <T>Replace YHcode data with T3 Code snapshot?</T>
                  </AlertDialogTitle>
                  <AlertDialogDescription>
                    <T>
                      YHcode on <Var>{label}</Var> will back up its current database, settings,
                      attachments, themes, and workflows into a timestamped pre-t3-import folder,
                      replace them with <Var>{projectSummary}</Var> and <Var>{threadSummary}</Var>{" "}
                      from T3 Code, and restart. Running agents stop during restart, imported
                      scheduled tasks start paused, and ~/.t3/worktrees paths remain shared. ~/.t3
                      is never modified.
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
        ) : (
          <Button
            size="sm"
            variant="outline"
            onClick={() => copyToClipboard(status.importCommand, undefined)}
          >
            <T>Copy command</T>
          </Button>
        )
      }
    >
      {status.canRestart ? (
        busyPhase === "migrating" ? (
          <p className="mt-2 text-xs text-muted-foreground">
            <T>
              Copying and preparing your T3 Code data. Large databases can take a minute or two
              before YHcode restarts.
            </T>
          </p>
        ) : busyPhase === "restarting" ? (
          <p className="mt-2 text-xs text-muted-foreground">
            <T>Restarting YHcode to apply your migrated data…</T>
          </p>
        ) : null
      ) : (
        <code className="mt-2 block font-mono text-xs text-muted-foreground select-text break-all">
          {status.importCommand}
        </code>
      )}
    </SettingsRow>
  );
}
