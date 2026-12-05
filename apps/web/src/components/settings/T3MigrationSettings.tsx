import { useAtomValue } from "@effect/atom-react";
import { thrownErrorMessage } from "@t3tools/client-runtime/errors";
import {
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import type { EnvironmentId, T3ExportResult, T3ImportStatus } from "@t3tools/contracts";
import { AsyncResult } from "effect/reactivity";
import { msg, part, plural, T, useGT, Var } from "gt-react";
import { useState } from "react";

import { useCopyToClipboard } from "../../hooks/useCopyToClipboard";
import { m } from "../../i18n/messages";
import { formatBytes } from "../../lib/formatBytes";
import { environmentAtomList, environmentIdsKey } from "../../state/environmentAtomList";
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

const maintainPermissionsAtom = environmentAtomList(
  "web-t3-migration-permissions",
  serverEnvironment.exportToT3.permissionAtom,
);

/** Settings controls to export YHcode back to T3 Code or migrate from an existing `~/.t3` install. */
export function T3MigrationSettings() {
  const gt = useGT();
  const { scope, connectedEnvironments } = useSettingsScope();
  const capable = connectedEnvironments.filter(
    (environment) => environment.serverConfig?.environment?.capabilities?.t3Migration === true,
  );
  const environmentIds = capable.map((environment) => environment.environmentId);
  const permissions = useAtomValue(maintainPermissionsAtom(environmentIdsKey(environmentIds)));

  if (scope.kind === "project" || scope.kind === "checkout") return null;

  const eligible = capable.filter((_, index) => permissions[index] === true);
  if (eligible.length === 0) return null;

  const multiMachine = eligible.length > 1;
  return (
    <SettingsSection id="storage-t3-migration" title={gt`T3 Code migration`}>
      {eligible.map((environment, index) => (
        <T3ExportSettingsRow
          key={`export:${environment.environmentId}`}
          environmentId={environment.environmentId}
          label={environment.label}
          multiMachine={multiMachine}
          primaryRow={index === 0}
        />
      ))}
      {eligible.map((environment, index) => (
        <T3ImportSettingsRow
          key={`import:${environment.environmentId}`}
          environmentId={environment.environmentId}
          label={environment.label}
          multiMachine={multiMachine}
          primaryRow={index === 0}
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
  const setting = useSearchableSetting();
  const exportToT3 = useAtomCommand(serverEnvironment.exportToT3);
  const [destinationDir, setDestinationDir] = useState("");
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
    const trimmed = destinationDir.trim();
    const result = await exportToT3({
      environmentId,
      input: trimmed === "" ? {} : { destinationDir: trimmed },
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
      description={gt`Saves a sanitized T3 Code snapshot outside ~/.t3 with sessions, links, secrets, and YHcode-only data stripped.`}
      control={
        <div className="flex flex-wrap items-center justify-end gap-2">
          <div className="w-56">
            <Input
              aria-label={
                multiMachine
                  ? gt`Export folder on ${{ environment: label }}`
                  : gt`Export folder for T3 Code`
              }
              autoCapitalize="none"
              spellCheck={false}
              size="sm"
              placeholder={gt`Default (~/.yhcode/exports/…)`}
              value={destinationDir}
              disabled={exporting}
              onChange={(event) => setDestinationDir(event.target.value)}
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

function T3ImportSettingsRow({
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
  const statusResult = useAtomValue(serverEnvironment.t3ImportStatus({ environmentId, input: {} }));
  if (!AsyncResult.isSuccess(statusResult) || !statusResult.value.available) {
    return null;
  }
  return (
    <T3ImportAvailableRow
      environmentId={environmentId}
      label={label}
      status={statusResult.value}
      multiMachine={multiMachine}
      primaryRow={primaryRow}
    />
  );
}

function T3ImportAvailableRow({
  environmentId,
  label,
  status,
  multiMachine,
  primaryRow,
}: {
  readonly environmentId: EnvironmentId;
  readonly label: string;
  readonly status: T3ImportStatus;
  readonly multiMachine: boolean;
  readonly primaryRow: boolean;
}) {
  const gt = useGT();
  const setting = useSearchableSetting();
  const importFromT3 = useAtomCommand(serverEnvironment.importFromT3);
  const [confirming, setConfirming] = useState(false);
  const [requested, setRequested] = useState(false);
  const restarting = requested && status.lastFailure === undefined;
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
    setRequested(true);
    const result = await importFromT3({
      environmentId,
      input: { overwrite: true },
    });
    if (result._tag === "Success") {
      toastManager.add({
        type: "success",
        title: multiMachine
          ? gt`Migrating from T3 Code on ${{ environment: label }}`
          : gt`Migrating from T3 Code`,
        description: gt`YHcode is restarting to apply the snapshot. ~/.t3 was not modified.`,
      });
      return;
    }
    setRequested(false);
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
            <Var>{formatBytes(status.databaseBytes)}</Var>) in{" "}
            <code className="select-text break-all">
              <Var>{status.sourceStateDir}</Var>
            </code>
            . Replaces this machine’s YHcode data with a snapshot of T3 Code and restarts. ~/.t3 is
            not modified.
          </T>
        ) : (
          <span className="block space-y-1">
            <span className="block">
              <T>
                Found <Var>{projectSummary}</Var> and <Var>{threadSummary}</Var> in{" "}
                <Var>{status.sourceStateDir}</Var>. Stop YHcode on this machine, then run:
              </T>
            </span>
            <code className="block select-text break-all">{status.importCommand}</code>
          </span>
        )
      }
      control={
        status.canRestart ? (
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              size="sm"
              variant="outline"
              disabled={restarting}
              onClick={() => setConfirming(true)}
            >
              {restarting ? gt`Restarting…` : gt`Migrate from T3 Code`}
            </Button>
            <AlertDialog open={confirming} onOpenChange={setConfirming}>
              <AlertDialogPopup>
                <AlertDialogHeader>
                  <AlertDialogTitle>
                    <T>Replace YHcode data with T3 Code snapshot?</T>
                  </AlertDialogTitle>
                  <AlertDialogDescription>
                    <T>
                      YHcode on <Var>{label}</Var> will back up its current database as
                      statev2.sqlite.pre-t3-import, replace it with <Var>{projectSummary}</Var> and{" "}
                      <Var>{threadSummary}</Var> from T3 Code, and restart. Running agents stop when
                      it restarts. ~/.t3 is never modified.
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
    />
  );
}
