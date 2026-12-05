import { useAtomValue } from "@effect/atom-react";
import type { StaticScreenProps } from "@react-navigation/native";
import {
  collaboratorAccessDescription,
  collaboratorAccessLabel,
} from "@t3tools/client-runtime/collaboration";
import { errorDisplayMessage } from "@t3tools/client-runtime/errors";
import {
  type AtomCommandResult,
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import {
  AuthSettingsWriteScope,
  COLLABORATOR_ACCESS_LEVELS,
  type Collaborator,
  type CollaboratorAccessLevel,
  type CollaboratorPairingProfile,
  deriveCollaboratorInitials,
  type EnvironmentId,
  type RuntimeMode,
} from "@t3tools/contracts";
import type { MenuAction } from "@react-native-menu/menu";
import { T, useGT, useMessages } from "gt-react-native";
import { useState } from "react";
import { Platform, Share, TextInput, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";

import { SymbolView } from "../../components/ui/AppSymbol";
import { AppText as Text } from "../../components/ui/AppText";
import { ControlPill } from "../../components/ui/ControlPill";
import * as Dialog from "../../components/ui/Dialog";
import { ListActionRow } from "../../components/ui/ListActionRow";
import { ListSection } from "../../components/ui/ListSection";
import { Menu } from "../../components/ui/Menu";
import { ScreenScrollView } from "../../components/ui/ScreenScrollView";
import { tryCopyTextWithHaptic } from "../../lib/copyTextWithHaptic";
import { authEnvironment } from "../../state/auth";
import { collaboratorEnvironment } from "../../state/collaborators";
import { useEnvironmentQuery } from "../../state/query";
import { environmentServerConfigsAtom, serverEnvironment } from "../../state/server";
import { useEnvironmentScope, usePreparedConnection } from "../../state/session";
import { useAtomCommand } from "../../state/use-atom-command";
import { SettingsScreen } from "../settings/components/SettingsScreen";
import { SettingsSwitchRow } from "../settings/components/SettingsSwitchRow";
import { RUNTIME_MODE_CHOICES } from "../threads/thread-settings-options";
import { collaboratorPairingLink } from "./collaboratorInvite";
import { InitialsPill } from "./ParticipantPills";

const NO_CEILING = "none";
const FIELD_CLASS_NAME =
  "rounded-lg border border-border-subtle px-3 py-2 text-base text-foreground";

type Invite = {
  readonly collaboratorId: string;
  readonly code: string;
  readonly link: string | null;
  readonly readOnly: boolean;
};

function failureText(
  result: AtomCommandResult<unknown, unknown>,
  resolve: ReturnType<typeof useMessages>,
  fallback: string,
): string | null {
  if (result._tag !== "Failure" || isAtomCommandInterrupted(result)) return null;
  return errorDisplayMessage(squashAtomCommandFailure(result), resolve) ?? fallback;
}

/**
 * Settings > Environment > Collaborators: who this machine shares threads with, the owner's own
 * name on those threads, and the levels Share offers. Only the owner reaches it, with sharing on.
 */
export function SettingsCollaboratorsRouteScreen({
  route,
}: StaticScreenProps<{ readonly environmentId: EnvironmentId }>) {
  const gt = useGT();
  const insets = useSafeAreaInsets();
  const { environmentId } = route.params;
  const settings = useAtomValue(environmentServerConfigsAtom).get(environmentId)?.settings;
  const viewer = useAtomValue(collaboratorEnvironment.viewer(environmentId));
  const canList = useAtomValue(collaboratorEnvironment.canList(environmentId));
  const available = viewer === null && settings?.collaboratorSharingEnabled === true && canList;
  return (
    <SettingsScreen title={gt`Collaborators`}>
      <ScreenScrollView
        contentInsetAdjustmentBehavior="automatic"
        showsVerticalScrollIndicator={false}
        className="flex-1"
        contentContainerClassName="gap-6 px-5 pt-4"
        contentContainerStyle={{ paddingBottom: Math.max(insets.bottom, 18) + 18 }}
      >
        {available ? (
          <CollaboratorsContent
            environmentId={environmentId}
            ownerDisplayName={settings.ownerDisplayName}
            ownerInitials={settings.ownerInitials}
            enabledShareAccessLevels={settings.enabledShareAccessLevels}
            relayedPeerLinksEnabled={settings.collaboratorRelayedPeerLinksEnabled}
          />
        ) : (
          <Text className="px-2 text-sm text-foreground-muted">
            <T>Turn on Collaborator sharing for this environment in Settings &gt; Labs.</T>
          </Text>
        )}
      </ScreenScrollView>
    </SettingsScreen>
  );
}

function CollaboratorsContent(props: {
  readonly environmentId: EnvironmentId;
  readonly ownerDisplayName: string | null;
  readonly ownerInitials: string | null;
  readonly enabledShareAccessLevels: ReadonlyArray<CollaboratorAccessLevel>;
  readonly relayedPeerLinksEnabled: boolean;
}) {
  const gt = useGT();
  const m = useMessages();
  const { environmentId, enabledShareAccessLevels } = props;
  const canWrite = useEnvironmentScope(environmentId, AuthSettingsWriteScope);
  const list = useEnvironmentQuery(collaboratorEnvironment.list({ environmentId, input: {} }));
  const collaborators = list.data?.collaborators ?? [];
  const updateSettings = useAtomCommand(serverEnvironment.updateSettings, {
    label: "collaborator settings update",
    reportFailure: true,
  });
  const createPairingCredential = useAtomCommand(authEnvironment.createPairingCredential, {
    reportFailure: false,
  });
  const revoke = useAtomCommand(collaboratorEnvironment.revoke, { reportFailure: false });
  const connection = usePreparedConnection(environmentId);
  const [editing, setEditing] = useState<string | "new" | null>(null);
  const [invite, setInvite] = useState<Invite | null>(null);
  const [name, setName] = useState(props.ownerDisplayName ?? "");
  const [initials, setInitials] = useState(props.ownerInitials ?? "");

  const saveSettings = (patch: {
    readonly ownerDisplayName?: string | null;
    readonly ownerInitials?: string | null;
    readonly enabledShareAccessLevels?: readonly [
      CollaboratorAccessLevel,
      ...CollaboratorAccessLevel[],
    ];
    readonly collaboratorRelayedPeerLinksEnabled?: boolean;
  }) => void updateSettings({ environmentId, input: { patch } });

  const issueInvite = async (collaborator: Collaborator, profile: CollaboratorPairingProfile) => {
    const result = await createPairingCredential({
      environmentId,
      input: {
        label: collaborator.name,
        collaboratorId: collaborator.id,
        collaboratorProfile: profile,
      },
    });
    if (result._tag === "Success") {
      setInvite({
        collaboratorId: collaborator.id,
        code: result.value.credential,
        link: collaboratorPairingLink(
          connection._tag === "Some" ? connection.value : null,
          result.value.credential,
        ),
        readOnly: profile === "read-only",
      });
      return;
    }
    const message = failureText(result, m, gt`Try again.`);
    if (message !== null) Dialog.alert(gt`Could not create a pairing link`, message);
  };

  const confirmRevoke = (collaborator: Collaborator) =>
    Dialog.confirm({
      title: gt`Revoke ${{ name: collaborator.name }}?`,
      message: gt`They are signed out at once, lose every thread you shared with them, and their unused links stop working.`,
      confirmText: gt`Revoke`,
      destructive: true,
      onConfirm: () => {
        void revoke({ environmentId, input: { collaboratorId: collaborator.id } }).then(
          (result) => {
            const message = failureText(result, m, gt`Try again.`);
            if (message !== null) Dialog.alert(gt`Could not revoke the collaborator`, message);
            else if (invite?.collaboratorId === collaborator.id) setInvite(null);
          },
        );
      },
    });

  return (
    <>
      <View
        testID="collaborator-boundary-notice"
        className="flex-row gap-2.5 rounded-2xl border border-warning-border bg-warning px-3.5 py-3"
      >
        <SymbolView
          name="exclamationmark.shield"
          size={16}
          tintColorClassName="accent-warning-foreground"
        />
        <View className="min-w-0 flex-1 gap-1">
          <Text className="font-t3-bold text-sm text-warning-foreground">
            <T>Only Read only is a security boundary</T>
          </Text>
          <Text className="text-sm text-warning-foreground">
            <T>
              A Read only collaborator can watch shared threads and nothing runs on this machine.
              Read and fork and every higher level let them make agents run here as your user. Those
              levels are guardrails for teammates you trust, not protection against someone
              malicious.
            </T>
          </Text>
        </View>
      </View>

      <ListSection
        title={gt`Your name on shared threads`}
        footer={gt`Collaborators see it beside your messages. Blank uses this machine's name.`}
      >
        <View className="flex-row gap-2 px-4 py-3">
          <TextInput
            accessibilityLabel={gt`Your name`}
            className={`${FIELD_CLASS_NAME} min-w-0 flex-1`}
            placeholderTextColorClassName="accent-foreground-muted"
            placeholder={gt`Name`}
            editable={canWrite}
            maxLength={60}
            value={name}
            onChangeText={setName}
            onEndEditing={() => {
              const next = name.trim();
              if (next !== (props.ownerDisplayName ?? "")) {
                saveSettings({ ownerDisplayName: next || null });
              }
            }}
          />
          <TextInput
            accessibilityLabel={gt`Your initials`}
            className={`${FIELD_CLASS_NAME} w-20`}
            placeholderTextColorClassName="accent-foreground-muted"
            placeholder={deriveCollaboratorInitials(name) ?? gt`Initials`}
            autoCapitalize="characters"
            autoCorrect={false}
            editable={canWrite}
            maxLength={3}
            value={initials}
            onChangeText={setInitials}
            onEndEditing={() => {
              const next = initials.trim().toUpperCase();
              if (next !== (props.ownerInitials ?? "")) {
                saveSettings({ ownerInitials: next || null });
              }
            }}
          />
        </View>
      </ListSection>

      <ListSection
        title={gt`Share levels`}
        footer={gt`The levels Share offers. A level already on a share keeps showing there.`}
      >
        {COLLABORATOR_ACCESS_LEVELS.map((level) => {
          const checked = enabledShareAccessLevels.includes(level);
          return (
            <SettingsSwitchRow
              key={level}
              label={collaboratorAccessLabel(level, m)}
              subtitle={collaboratorAccessDescription(level, m)}
              value={checked}
              disabled={!canWrite || (checked && enabledShareAccessLevels.length === 1)}
              onValueChange={(next) => {
                const [first, ...rest] = COLLABORATOR_ACCESS_LEVELS.filter((candidate) =>
                  candidate === level ? next : enabledShareAccessLevels.includes(candidate),
                );
                if (first !== undefined) {
                  saveSettings({ enabledShareAccessLevels: [first, ...rest] });
                }
              }}
            />
          );
        })}
      </ListSection>

      <ListSection
        footer={gt`Off, a collaborator's Peer Link works only over a direct route. Turning it off cuts links that use T3 Connect.`}
      >
        <SettingsSwitchRow
          label={gt`Peer Links over T3 Connect`}
          value={props.relayedPeerLinksEnabled}
          disabled={!canWrite}
          onValueChange={(next) => saveSettings({ collaboratorRelayedPeerLinksEnabled: next })}
        />
      </ListSection>

      <ListSection title={gt`Collaborators`}>
        {list.error !== null ? (
          <Text accessibilityRole="alert" className="px-4 py-3 text-sm text-danger-foreground">
            {list.error}
          </Text>
        ) : collaborators.length === 0 && !list.isPending ? (
          <Text className="px-4 py-3 text-sm text-foreground-muted">
            <T>No collaborators yet. Add one, then send them a pairing link.</T>
          </Text>
        ) : null}
        {collaborators.map((collaborator, index) =>
          editing === collaborator.id ? (
            <CollaboratorForm
              key={collaborator.id}
              first={index === 0}
              environmentId={environmentId}
              collaborator={collaborator}
              onDone={() => setEditing(null)}
            />
          ) : (
            <CollaboratorRow
              key={collaborator.id}
              first={index === 0}
              collaborator={collaborator}
              canWrite={canWrite}
              invite={invite?.collaboratorId === collaborator.id ? invite : null}
              onEdit={() => setEditing(collaborator.id)}
              onInvite={(profile) => void issueInvite(collaborator, profile)}
              onRevoke={() => confirmRevoke(collaborator)}
              onDismissInvite={() => setInvite(null)}
            />
          ),
        )}
        {editing === "new" ? (
          <CollaboratorForm
            first={collaborators.length === 0}
            environmentId={environmentId}
            collaborator={null}
            onDone={() => setEditing(null)}
          />
        ) : canWrite ? (
          <View className="border-t border-border-subtle">
            <ListActionRow
              icon="person.badge.plus"
              label={gt`Add collaborator`}
              onPress={() => setEditing("new")}
            />
          </View>
        ) : null}
      </ListSection>
    </>
  );
}

function CollaboratorRow(props: {
  readonly first: boolean;
  readonly collaborator: Collaborator;
  readonly canWrite: boolean;
  readonly invite: Invite | null;
  readonly onEdit: () => void;
  readonly onInvite: (profile: CollaboratorPairingProfile) => void;
  readonly onRevoke: () => void;
  readonly onDismissInvite: () => void;
}) {
  const gt = useGT();
  const m = useMessages();
  const { collaborator, invite } = props;
  const ceiling = RUNTIME_MODE_CHOICES.find(
    (choice) => choice.mode === collaborator.runtimeModeCeiling,
  );
  const detail = [
    collaboratorAccessLabel(collaborator.defaultAccess, m),
    ...(ceiling === undefined ? [] : [gt`Up to ${{ mode: m(ceiling.label) }}`]),
    ...(collaborator.activeSessionCount
      ? [gt`${{ count: collaborator.activeSessionCount }} signed in`]
      : []),
  ].join(" · ");
  const actions: MenuAction[] = [
    {
      id: "edit",
      title: gt({ context: "verb, edit the collaborator" })`Edit`,
      image: "square.and.pencil",
    },
    { id: "invite:workspace", title: gt`Pairing link`, image: "link" },
    { id: "invite:read-only", title: gt`Read-only pairing link`, image: "eye" },
    {
      id: "revoke",
      title: gt`Revoke`,
      image: "person.fill.xmark",
      attributes: { destructive: true },
    },
  ];
  const copy = async (value: string) => {
    if (!(await tryCopyTextWithHaptic(value, { target: "pairing link" }))) {
      Dialog.alert(gt`Could not copy`, gt`Try again.`);
    }
  };
  const share = (value: string) => {
    Share.share(Platform.OS === "ios" ? { url: value } : { message: value }).catch(
      (cause: unknown) => {
        console.error("Failed to share pairing link.", cause);
        Dialog.alert(gt`Could not share the link`, gt`Copy it instead.`);
      },
    );
  };

  return (
    <View
      testID="collaborator-row"
      className={props.first ? undefined : "border-t border-border-subtle"}
    >
      <View className="min-h-16 flex-row items-center gap-3 px-4 py-3">
        <InitialsPill initials={collaborator.initials} label={collaborator.name} size={32} />
        <View className="min-w-0 flex-1 gap-0.5">
          <Text textRole="body" numberOfLines={1} className="text-foreground">
            {collaborator.name}
          </Text>
          <Text textRole="footnote" numberOfLines={2} className="text-foreground-muted">
            {detail}
          </Text>
        </View>
        {props.canWrite ? (
          <Menu
            accessible
            accessibilityRole="button"
            accessibilityLabel={gt`${{ name: collaborator.name }} options`}
            title={collaborator.name}
            actions={actions}
            onPressAction={({ nativeEvent }) => {
              if (nativeEvent.event === "edit") props.onEdit();
              else if (nativeEvent.event === "invite:workspace") props.onInvite("workspace");
              else if (nativeEvent.event === "invite:read-only") props.onInvite("read-only");
              else if (nativeEvent.event === "revoke") props.onRevoke();
            }}
          >
            <ControlPill
              icon="ellipsis"
              accessibilityLabel={gt`${{ name: collaborator.name }} options`}
            />
          </Menu>
        ) : null}
      </View>
      {invite !== null ? (
        <View testID="collaborator-invite" className="gap-2 px-4 pb-3">
          <View className="rounded-2xl border border-input-border bg-input px-3.5 py-3">
            <Text selectable numberOfLines={3} className="text-sm text-foreground">
              {invite.link ?? invite.code}
            </Text>
          </View>
          <Text className="px-1 text-xs text-foreground-muted">
            {invite.link === null
              ? invite.readOnly
                ? gt`A read-only pairing code. They enter it with this machine's address. It works once.`
                : gt`A pairing code. They enter it with this machine's address. It works once.`
              : invite.readOnly
                ? gt`A read-only pairing link for ${{ name: collaborator.name }}. It works once.`
                : gt`A pairing link for ${{ name: collaborator.name }}. It works once.`}
          </Text>
          <View className="flex-row justify-end gap-2">
            <ControlPill variant="pill" label={gt`Done`} onPress={props.onDismissInvite} />
            <ControlPill
              variant="pill"
              icon="doc.on.doc"
              label={gt({ context: "verb, copy the link" })`Copy`}
              onPress={() => void copy(invite.link ?? invite.code)}
            />
            <ControlPill
              variant="primary"
              icon="square.and.arrow.up"
              label={gt({ context: "verb, share the link" })`Share`}
              onPress={() => share(invite.link ?? invite.code)}
            />
          </View>
        </View>
      ) : null}
    </View>
  );
}

function CollaboratorForm(props: {
  readonly first: boolean;
  readonly environmentId: EnvironmentId;
  readonly collaborator: Collaborator | null;
  readonly onDone: () => void;
}) {
  const gt = useGT();
  const m = useMessages();
  const { environmentId, collaborator } = props;
  const create = useAtomCommand(collaboratorEnvironment.create, { reportFailure: false });
  const update = useAtomCommand(collaboratorEnvironment.update, { reportFailure: false });
  const [name, setName] = useState(collaborator?.name ?? "");
  const [initials, setInitials] = useState(collaborator?.initials ?? "");
  const [defaultAccess, setDefaultAccess] = useState<CollaboratorAccessLevel>(
    collaborator?.defaultAccess ?? "read",
  );
  const [ceiling, setCeiling] = useState<RuntimeMode | typeof NO_CEILING>(
    collaborator?.runtimeModeCeiling ?? NO_CEILING,
  );
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const trimmedName = name.trim();
  const trimmedInitials = initials.trim().toUpperCase();
  const ceilingChoice = RUNTIME_MODE_CHOICES.find((choice) => choice.mode === ceiling);

  const save = async () => {
    if (trimmedName === "" || pending) return;
    setPending(true);
    setError(null);
    const result =
      collaborator === null
        ? await create({
            environmentId,
            input: {
              name: trimmedName,
              ...(trimmedInitials === "" ? {} : { initials: trimmedInitials }),
              defaultAccess,
              ...(ceiling === NO_CEILING ? {} : { runtimeModeCeiling: ceiling }),
            },
          })
        : await update({
            environmentId,
            input: {
              collaboratorId: collaborator.id,
              name: trimmedName,
              ...(trimmedInitials === "" ? {} : { initials: trimmedInitials }),
              defaultAccess,
              runtimeModeCeiling: ceiling === NO_CEILING ? null : ceiling,
            },
          });
    setPending(false);
    if (result._tag === "Success") {
      props.onDone();
      return;
    }
    setError(failureText(result, m, gt`Could not save the collaborator.`));
  };

  return (
    <View
      testID="collaborator-form"
      className={props.first ? "gap-2 px-4 py-3" : "gap-2 border-t border-border-subtle px-4 py-3"}
    >
      <Text textRole="footnote" className="text-foreground-muted">
        <T>
          Collaborators only see threads you share with them. Each share has its own level; this one
          is Share's default.
        </T>
      </Text>
      <View className="flex-row gap-2">
        <TextInput
          accessibilityLabel={gt`Name`}
          className={`${FIELD_CLASS_NAME} min-w-0 flex-1`}
          placeholderTextColorClassName="accent-foreground-muted"
          placeholder={gt`Name`}
          autoFocus
          editable={!pending}
          maxLength={60}
          value={name}
          onChangeText={setName}
        />
        <TextInput
          accessibilityLabel={gt`Initials`}
          className={`${FIELD_CLASS_NAME} w-20`}
          placeholderTextColorClassName="accent-foreground-muted"
          placeholder={deriveCollaboratorInitials(name) ?? gt`Initials`}
          autoCapitalize="characters"
          autoCorrect={false}
          editable={!pending}
          maxLength={3}
          value={initials}
          onChangeText={setInitials}
        />
      </View>
      <View className="flex-row flex-wrap items-center gap-2">
        <Text textRole="footnote" className="text-foreground-muted">
          <T>Default access</T>
        </Text>
        <Menu
          accessible
          accessibilityRole="button"
          accessibilityLabel={gt`Default access`}
          title={gt`Default access`}
          actions={COLLABORATOR_ACCESS_LEVELS.map((level) => ({
            id: level,
            title: collaboratorAccessLabel(level, m),
            subtitle: collaboratorAccessDescription(level, m),
            state: level === defaultAccess ? ("on" as const) : ("off" as const),
          }))}
          onPressAction={({ nativeEvent }) => {
            const level = COLLABORATOR_ACCESS_LEVELS.find(
              (candidate) => candidate === nativeEvent.event,
            );
            if (level !== undefined) setDefaultAccess(level);
          }}
        >
          <ControlPill
            variant="pill"
            label={collaboratorAccessLabel(defaultAccess, m)}
            disabled={pending}
          />
        </Menu>
      </View>
      <View className="flex-row flex-wrap items-center gap-2">
        <Text textRole="footnote" className="text-foreground-muted">
          <T>Highest agent permission</T>
        </Text>
        <Menu
          accessible
          accessibilityRole="button"
          accessibilityLabel={gt`Highest agent permission`}
          title={gt`Highest agent permission`}
          actions={[
            {
              id: NO_CEILING,
              title: gt`No limit`,
              state: ceiling === NO_CEILING ? ("on" as const) : ("off" as const),
            },
            ...RUNTIME_MODE_CHOICES.map((choice) => ({
              id: choice.mode,
              title: m(choice.label),
              subtitle: m(choice.description),
              state: choice.mode === ceiling ? ("on" as const) : ("off" as const),
            })),
          ]}
          onPressAction={({ nativeEvent }) => {
            if (nativeEvent.event === NO_CEILING) {
              setCeiling(NO_CEILING);
              return;
            }
            const choice = RUNTIME_MODE_CHOICES.find(
              (candidate) => candidate.mode === nativeEvent.event,
            );
            if (choice !== undefined) setCeiling(choice.mode);
          }}
        >
          <ControlPill
            variant="pill"
            label={ceilingChoice === undefined ? gt`No limit` : m(ceilingChoice.label)}
            disabled={pending}
          />
        </Menu>
      </View>
      <Text textRole="footnote" className="text-foreground-muted">
        {collaboratorAccessDescription(defaultAccess, m)}
      </Text>
      {error !== null ? (
        <Text accessibilityRole="alert" className="text-danger-foreground">
          {error}
        </Text>
      ) : null}
      <View className="flex-row justify-end gap-2">
        <ControlPill variant="pill" label={gt`Cancel`} disabled={pending} onPress={props.onDone} />
        <ControlPill
          variant="primary"
          label={collaborator === null ? gt`Add` : gt`Save`}
          disabled={pending || trimmedName === ""}
          onPress={() => void save()}
        />
      </View>
    </View>
  );
}
