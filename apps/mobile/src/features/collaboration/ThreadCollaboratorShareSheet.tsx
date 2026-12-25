import { useAtomValue } from "@effect/atom-react";
import { useNavigation, type StaticScreenProps } from "@react-navigation/native";
import {
  accessRunsAgents,
  collaboratorAccessDescription,
  collaboratorAccessLabel,
  shareDialogAccessLevels,
} from "@t3tools/client-runtime/collaboration";
import { errorDisplayMessage } from "@t3tools/client-runtime/errors";
import {
  type AtomCommandResult,
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import type {
  Collaborator,
  CollaboratorAccessLevel,
  CollaboratorId,
} from "@t3tools/contracts/collaborator";
import type { EnvironmentId, ThreadId } from "@t3tools/contracts/baseSchemas";
import type { MenuAction } from "@react-native-menu/menu";
import { msg, T, useGT, useMessages } from "gt-react-native";
import { useState } from "react";
import { Platform, ScrollView, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";

import { AppBar } from "../../components/ui/AppBar";
import { SymbolView } from "../../components/ui/AppSymbol";
import { AppText as Text } from "../../components/ui/AppText";
import { ControlPill } from "../../components/ui/ControlPill";
import { ListSection } from "../../components/ui/ListSection";
import { Menu } from "../../components/ui/Menu";
import { ScreenContent } from "../../components/ui/ScreenContent";
import { SheetHeader } from "../../components/ui/SheetHeader";
import { NativeStackScreenOptions } from "../../native/StackHeader";
import { collaboratorEnvironment } from "../../state/collaborators";
import { useEnvironmentQuery } from "../../state/query";
import { environmentServerConfigsAtom } from "../../state/server";
import { useAtomCommand } from "../../state/use-atom-command";
import { InitialsPill } from "./ParticipantPills";

const TITLE = msg("Share with collaborators");
const REMOVE_ACTION = "remove";
const EMPTY_COLLABORATORS: ReadonlyArray<Collaborator> = [];

type ShareTarget = { readonly environmentId: EnvironmentId; readonly threadId: ThreadId };

function levelActions(
  levels: ReadonlyArray<CollaboratorAccessLevel>,
  current: CollaboratorAccessLevel | null,
  resolve: ReturnType<typeof useMessages>,
): MenuAction[] {
  return levels.map((level) => ({
    id: level,
    title: collaboratorAccessLabel(level, resolve),
    subtitle: collaboratorAccessDescription(level, resolve),
    state: level === current ? ("on" as const) : ("off" as const),
  }));
}

/** The owner's Share: pick a collaborator and a level, and see or remove who already has it. */
export function ThreadCollaboratorShareSheet({ route }: StaticScreenProps<ShareTarget>) {
  const gt = useGT();
  const m = useMessages();
  const navigation = useNavigation();
  const insets = useSafeAreaInsets();
  const { environmentId, threadId } = route.params;
  const enabledLevels =
    useAtomValue(environmentServerConfigsAtom).get(environmentId)?.settings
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
  const isRevoked = (collaboratorId: CollaboratorId) =>
    byId.get(collaboratorId)?.revokedAt !== undefined;
  const current = shares.data?.collaboration?.shares ?? [];
  const sharedIds = new Set(current.map((share) => share.collaboratorId));
  const candidates = collaborators.filter((collaborator) => !sharedIds.has(collaborator.id));
  const offeredLevels = shareDialogAccessLevels(enabledLevels);
  const setShare = useAtomCommand(collaboratorEnvironment.setShare, { reportFailure: false });
  const removeShare = useAtomCommand(collaboratorEnvironment.removeShare, { reportFailure: false });
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const close = () => navigation.goBack();

  const run = async (
    action: () => Promise<AtomCommandResult<unknown, unknown>>,
    fallback: string,
  ) => {
    setPending(true);
    setError(null);
    const result = await action();
    setPending(false);
    if (result._tag === "Failure" && !isAtomCommandInterrupted(result)) {
      setError(errorDisplayMessage(squashAtomCommandFailure(result), m) ?? fallback);
    }
  };
  const share = (collaboratorId: CollaboratorId, access: CollaboratorAccessLevel) =>
    run(
      () => setShare({ environmentId, input: { threadId, collaboratorId, access } }),
      gt`Could not share the thread.`,
    );

  const showsGuardrailNotice = current.some(
    (entry) => !isRevoked(entry.collaboratorId) && accessRunsAgents(entry.access),
  );

  const content = (
    <ScrollView
      nestedScrollEnabled
      className="flex-1"
      contentInsetAdjustmentBehavior={Platform.OS === "ios" ? "automatic" : "never"}
      contentContainerClassName="gap-5 px-5 pt-4"
      contentContainerStyle={{ paddingBottom: Math.max(insets.bottom, 16) + 8 }}
    >
      <Text className="text-sm leading-normal text-foreground-secondary">
        <T>
          They see this thread and its subagents, never your other threads. Read only runs nothing
          on this machine.
        </T>
      </Text>
      {showsGuardrailNotice || offeredLevels.some(accessRunsAgents) ? (
        <View className="flex-row gap-2 rounded-2xl border border-warning-border bg-warning px-3.5 py-3">
          <SymbolView
            name="exclamationmark.shield"
            size={16}
            tintColorClassName="accent-warning-foreground"
          />
          <Text className="min-w-0 flex-1 text-sm text-warning-foreground">
            <T>
              Read and fork and higher let them run agents here as your user. Share those only with
              teammates you trust; they are guardrails, not protection from someone malicious.
            </T>
          </Text>
        </View>
      ) : null}
      {current.length > 0 ? (
        <ListSection title={gt`People with access`}>
          {current.map((entry, index) => {
            const person = byId.get(entry.collaboratorId);
            const name = person?.name ?? entry.collaboratorId;
            const revoked = isRevoked(entry.collaboratorId);
            return (
              <View
                key={entry.collaboratorId}
                testID="thread-share-row"
                className={
                  index === 0
                    ? "min-h-14 flex-row items-center gap-3 px-4 py-2.5"
                    : "min-h-14 flex-row items-center gap-3 border-t border-border-subtle px-4 py-2.5"
                }
              >
                <InitialsPill initials={person?.initials ?? "?"} label={name} size={28} />
                <Text numberOfLines={1} className="min-w-0 flex-1 text-base text-foreground">
                  {name}
                </Text>
                <Menu
                  accessible
                  accessibilityRole="button"
                  accessibilityLabel={gt`Access for ${{ name }}`}
                  title={name}
                  actions={[
                    ...(revoked
                      ? []
                      : levelActions(
                          shareDialogAccessLevels(enabledLevels, [entry.access]),
                          entry.access,
                          m,
                        )),
                    {
                      id: REMOVE_ACTION,
                      title: gt({ context: "verb, stop sharing with this person" })`Remove`,
                      image: "person.fill.xmark",
                      attributes: { destructive: true },
                    },
                  ]}
                  onPressAction={({ nativeEvent }) => {
                    if (pending) return;
                    if (nativeEvent.event === REMOVE_ACTION) {
                      void run(
                        () =>
                          removeShare({
                            environmentId,
                            input: { threadId, collaboratorId: entry.collaboratorId },
                          }),
                        gt`Could not remove their access.`,
                      );
                      return;
                    }
                    const level = shareDialogAccessLevels(enabledLevels, [entry.access]).find(
                      (candidate) => candidate === nativeEvent.event,
                    );
                    if (level !== undefined && level !== entry.access) {
                      void run(
                        () =>
                          setShare({
                            environmentId,
                            input: {
                              threadId,
                              collaboratorId: entry.collaboratorId,
                              access: level,
                            },
                          }),
                        gt`Could not change their access.`,
                      );
                    }
                  }}
                >
                  <ControlPill
                    variant="pill"
                    label={
                      revoked
                        ? gt`No longer a collaborator`
                        : collaboratorAccessLabel(entry.access, m)
                    }
                    disabled={pending}
                  />
                </Menu>
              </View>
            );
          })}
        </ListSection>
      ) : null}
      {candidates.length > 0 && offeredLevels.length > 0 ? (
        <ListSection title={gt`Add someone`}>
          {candidates.map((collaborator, index) => (
            <View
              key={collaborator.id}
              className={
                index === 0
                  ? "min-h-14 flex-row items-center gap-3 px-4 py-2.5"
                  : "min-h-14 flex-row items-center gap-3 border-t border-border-subtle px-4 py-2.5"
              }
            >
              <InitialsPill initials={collaborator.initials} label={collaborator.name} size={28} />
              <Text numberOfLines={1} className="min-w-0 flex-1 text-base text-foreground">
                {collaborator.name}
              </Text>
              <Menu
                accessible
                accessibilityRole="button"
                accessibilityLabel={gt`Share with ${{ name: collaborator.name }}`}
                title={gt`Share with ${{ name: collaborator.name }}`}
                actions={levelActions(offeredLevels, null, m)}
                onPressAction={({ nativeEvent }) => {
                  if (pending) return;
                  const level = offeredLevels.find((candidate) => candidate === nativeEvent.event);
                  if (level !== undefined) void share(collaborator.id, level);
                }}
              >
                <ControlPill
                  variant="pill"
                  icon="plus"
                  label={gt({ context: "verb, share the thread" })`Share`}
                  disabled={pending}
                />
              </Menu>
            </View>
          ))}
        </ListSection>
      ) : collaborators.length === 0 && !directory.isPending ? (
        <Text className="text-sm text-foreground-muted">
          <T>Add collaborators in Settings first, under your environment's Collaborators.</T>
        </Text>
      ) : null}
      {shares.error !== null || directory.error !== null || error !== null ? (
        <Text accessibilityRole="alert" className="text-sm text-danger-foreground">
          {error ?? shares.error ?? directory.error}
        </Text>
      ) : null}
    </ScrollView>
  );

  if (Platform.OS === "ios") {
    return (
      <View collapsable={false} className="flex-1 bg-sheet">
        <SheetHeader presentation="native" title={m(TITLE)} onClose={close} />
        {content}
      </View>
    );
  }

  return (
    <View collapsable={false} className="flex-1 bg-header">
      <NativeStackScreenOptions options={{ sheetCornerRadius: 28 }} />
      <AppBar sheet title={m(TITLE)} hideBottomBorder onBack={close} />
      <ScreenContent>{content}</ScreenContent>
    </View>
  );
}
