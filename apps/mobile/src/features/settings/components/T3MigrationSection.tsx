import { thrownErrorMessage } from "@t3tools/client-runtime/errors";
import {
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import { AuthEnvironmentMaintainScope, AuthOrchestrationReadScope } from "@t3tools/contracts/auth";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { T3ExportResult } from "@t3tools/contracts/t3Migration";
import { part, plural, useGT, useMessages } from "gt-react-native";
import { useState } from "react";
import { Alert, View } from "react-native";

import { ListActionRow as SettingsActionRow } from "../../../components/ui/ListActionRow";
import { copyTextWithHaptic } from "../../../lib/copyTextWithHaptic";
import { serverEnvironment } from "../../../state/server";
import { useEnvironmentsWithScope } from "../../../state/session";
import { useAtomCommand } from "../../../state/use-atom-command";
import type { SettingsTarget } from "../settings-environment-filter";
import { SettingsSection } from "./SettingsSection";

/** Lets maintainers export a sanitized T3 Code-compatible snapshot on capable environments. */
export function T3MigrationSection({ targets }: { readonly targets: readonly SettingsTarget[] }) {
  const gt = useGT();
  const m = useMessages();
  const maintainable = useEnvironmentsWithScope(targets, AuthEnvironmentMaintainScope);
  const readable = useEnvironmentsWithScope(targets, AuthOrchestrationReadScope);
  const exportToT3 = useAtomCommand(serverEnvironment.exportToT3);
  const [exportingId, setExportingId] = useState<EnvironmentId | null>(null);
  const [exportsByEnvironment, setExportsByEnvironment] = useState<
    Readonly<Record<string, T3ExportResult>>
  >({});

  const eligible = targets.filter(
    (target) =>
      target.serverConfig.environment.capabilities.t3Migration === true &&
      maintainable.has(target.environmentId) &&
      readable.has(target.environmentId),
  );
  if (eligible.length === 0) return null;

  const multiMachine = eligible.length > 1;

  const runExport = async (target: SettingsTarget) => {
    setExportingId(target.environmentId);
    const result = await exportToT3({ environmentId: target.environmentId, input: {} });
    setExportingId((current) => (current === target.environmentId ? null : current));
    if (result._tag === "Success") {
      setExportsByEnvironment((current) => ({
        ...current,
        [target.environmentId]: result.value,
      }));
      const projectSummary = gt`${plural(
        { count: result.value.projectCount },
        {
          one: part`${{ count: result.value.projectCount }} project`,
          other: part`${{ count: result.value.projectCount }} projects`,
        },
      )}`;
      const threadSummary = gt`${plural(
        { count: result.value.threadCount },
        {
          one: part`${{ count: result.value.threadCount }} thread`,
          other: part`${{ count: result.value.threadCount }} threads`,
        },
      )}`;
      Alert.alert(
        gt`Exported for T3 Code`,
        gt`Saved ${{ projects: projectSummary }} and ${{ threads: threadSummary }} to ${{ path: result.value.exportDir }}. Follow RESTORE_TO_T3CODE.txt in that folder after quitting T3 Code.`,
        [
          {
            text: gt`Copy path`,
            onPress: () => copyTextWithHaptic(result.value.exportDir, { target: "path" }),
          },
          { text: gt`OK`, style: "cancel" },
        ],
      );
      return;
    }
    if (isAtomCommandInterrupted(result)) return;
    const error = squashAtomCommandFailure(result);
    Alert.alert(
      gt`Could not export for T3 Code`,
      error instanceof Error
        ? (thrownErrorMessage(error, m) ?? error.message)
        : gt`An error occurred.`,
    );
  };

  return (
    <SettingsSection
      title={gt`T3 Code migration`}
      footer={gt`Creates a sanitized, upstream-compatible T3 Code snapshot outside ~/.t3. YHcode-only schema extensions, auth sessions, pairing links, peer links, and secrets are stripped.`}
    >
      {eligible.map((target, index) => {
        const lastExport = exportsByEnvironment[target.environmentId];
        return (
          <View
            key={target.environmentId}
            className={index > 0 ? "border-t border-border-subtle" : undefined}
          >
            <SettingsActionRow
              icon="square.and.arrow.up"
              label={
                multiMachine
                  ? gt`Export YHcode back to T3 Code (${{ environment: target.label }})`
                  : gt`Export YHcode back to T3 Code`
              }
              description={
                lastExport === undefined
                  ? gt`Write a sanitized T3 Code snapshot and RESTORE_TO_T3CODE.txt`
                  : lastExport.exportDir
              }
              loading={exportingId === target.environmentId}
              disabled={exportingId !== null && exportingId !== target.environmentId}
              onPress={() => void runExport(target)}
            />
          </View>
        );
      })}
    </SettingsSection>
  );
}
