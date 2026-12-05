import { useAtomValue } from "@effect/atom-react";
import {
  collaboratorAccessDescription,
  collaboratorAccessLabel,
} from "@t3tools/client-runtime/collaboration";
import { thrownErrorMessage } from "@t3tools/client-runtime/errors";
import {
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import {
  AuthMcpClientAccess,
  COLLABORATOR_ACCESS_LEVELS,
  type AuthPairingCredentialResult,
  type Collaborator,
  type CollaboratorAccessLevel,
  type CollaboratorPairingProfile,
  deriveCollaboratorInitials,
  type EnvironmentId,
  RuntimeMode,
} from "@t3tools/contracts";
import { T, useGT, useMessages, Var } from "gt-react";
import { CheckIcon, CopyIcon, PlusIcon, ShieldAlertIcon } from "lucide-react";
import type * as Cause from "effect/Cause";
import { useState } from "react";

import { useCopyToClipboard } from "~/hooks/useCopyToClipboard";
import { m as resolveMessage } from "~/i18n/messages";
import { ensureLocalApi } from "~/localApi";
import { authEnvironment } from "~/state/auth";
import { collaboratorEnvironment } from "~/state/collaborators";
import { environmentPresentations } from "~/state/presentation";
import { useEnvironmentQuery } from "~/state/query";
import { serverEnvironment } from "~/state/server";
import { useAtomCommand } from "~/state/use-atom-command";
import { accessConfig } from "../auth/ConnectAgentSurface";
import { runtimeModeConfig } from "../chat/runtimeModeConfig";
import { InitialsPill } from "../collaboration/ParticipantPills";
import { Alert, AlertDescription, AlertTitle } from "../ui/alert";
import { Button } from "../ui/button";
import { Checkbox } from "../ui/checkbox";
import {
  Dialog,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
} from "../ui/dialog";
import { Input } from "../ui/input";
import { Menu, MenuItem, MenuPopup, MenuSeparator, MenuTrigger } from "../ui/menu";
import { Select, SelectItem, SelectPopup, SelectTrigger, SelectValue } from "../ui/select";
import { toastManager } from "../ui/toast";
import { Switch } from "../ui/switch";
import { SettingsRow, SettingsSection } from "./settingsLayout";
import { useSearchableSetting } from "./settingsSearch";

function failureMessage(result: { readonly cause: Cause.Cause<unknown> }, fallback: string) {
  const error = squashAtomCommandFailure(result);
  return error instanceof Error
    ? (thrownErrorMessage(error, resolveMessage) ?? error.message)
    : fallback;
}

/**
 * Settings > Sharing & access > Collaborators: the people this machine shares threads with, the
 * owner's own name on those threads, and the levels the Share dialog offers. Shown only while
 * the Labs switch is on, to the owner.
 */
export function CollaboratorsSettings({
  environmentId,
  canWriteAccess,
  onPairingLinkCreated,
}: {
  readonly environmentId: EnvironmentId;
  readonly canWriteAccess: boolean;
  readonly onPairingLinkCreated: (result: AuthPairingCredentialResult) => void;
}) {
  const settings = useAtomValue(environmentPresentations.serverConfigsAtom).get(
    environmentId,
  )?.settings;
  const viewer = useAtomValue(collaboratorEnvironment.viewer(environmentId));
  const canList = useAtomValue(collaboratorEnvironment.canList(environmentId));
  if (viewer !== null || settings?.collaboratorSharingEnabled !== true || !canList) return null;
  return (
    <CollaboratorsSection
      environmentId={environmentId}
      canWriteAccess={canWriteAccess}
      onPairingLinkCreated={onPairingLinkCreated}
      ownerDisplayName={settings.ownerDisplayName}
      ownerInitials={settings.ownerInitials}
      enabledShareAccessLevels={settings.enabledShareAccessLevels}
      relayedPeerLinksEnabled={settings.collaboratorRelayedPeerLinksEnabled}
      linkedEnvironmentsEnabled={settings.linkedEnvironmentsEnabled}
    />
  );
}

function CollaboratorsSection({
  environmentId,
  canWriteAccess,
  onPairingLinkCreated,
  ownerDisplayName,
  ownerInitials,
  enabledShareAccessLevels,
  relayedPeerLinksEnabled,
  linkedEnvironmentsEnabled,
}: {
  readonly environmentId: EnvironmentId;
  readonly canWriteAccess: boolean;
  readonly onPairingLinkCreated: (result: AuthPairingCredentialResult) => void;
  readonly ownerDisplayName: string | null;
  readonly ownerInitials: string | null;
  readonly enabledShareAccessLevels: ReadonlyArray<CollaboratorAccessLevel>;
  readonly relayedPeerLinksEnabled: boolean;
  readonly linkedEnvironmentsEnabled: boolean;
}) {
  const gt = useGT();
  const m = useMessages();
  const searchableSetting = useSearchableSetting();
  const list = useEnvironmentQuery(collaboratorEnvironment.list({ environmentId, input: {} }));
  const collaborators = list.data?.collaborators ?? [];
  const updateSettings = useAtomCommand(serverEnvironment.updateSettings, { reportFailure: true });
  const createPairingCredential = useAtomCommand(authEnvironment.createPairingCredential, {
    reportFailure: false,
  });
  const revoke = useAtomCommand(collaboratorEnvironment.revoke, { reportFailure: false });
  const [editing, setEditing] = useState<Collaborator | "new" | null>(null);
  const [peerLinkFor, setPeerLinkFor] = useState<Collaborator | null>(null);

  const saveSettings = (patch: {
    readonly ownerDisplayName?: string | null;
    readonly ownerInitials?: string | null;
    readonly enabledShareAccessLevels?: readonly [
      CollaboratorAccessLevel,
      ...CollaboratorAccessLevel[],
    ];
    readonly collaboratorRelayedPeerLinksEnabled?: boolean;
  }) => void updateSettings({ environmentId, input: { patch } });

  const issuePairingLink = async (
    collaborator: Collaborator,
    collaboratorProfile: CollaboratorPairingProfile,
  ) => {
    const result = await createPairingCredential({
      environmentId,
      input: { label: collaborator.name, collaboratorId: collaborator.id, collaboratorProfile },
    });
    if (result._tag === "Success") {
      onPairingLinkCreated(result.value);
      toastManager.add({
        type: "success",
        title: gt`Pairing link ready`,
        description: gt`Share it with ${{ name: collaborator.name }} from Authorized clients. It works once.`,
      });
    } else if (!isAtomCommandInterrupted(result)) {
      toastManager.add({
        type: "error",
        title: gt`Could not create a pairing link`,
        description: failureMessage(result, gt`An error occurred.`),
      });
    }
  };

  const confirmRevoke = async (collaborator: Collaborator) => {
    const confirmed = await ensureLocalApi().dialogs.confirm(
      gt`Revoke ${{ name: collaborator.name }}? They are signed out at once, lose every thread you shared with them, and their unused links stop working.`,
      { variant: "destructive" },
    );
    if (!confirmed) return;
    const result = await revoke({ environmentId, input: { collaboratorId: collaborator.id } });
    if (result._tag === "Failure" && !isAtomCommandInterrupted(result)) {
      toastManager.add({
        type: "error",
        title: gt`Could not revoke the collaborator`,
        description: failureMessage(result, gt`An error occurred.`),
      });
    }
  };

  return (
    <SettingsSection
      {...searchableSetting("collaborators")}
      id="collaborators"
      title={gt`Collaborators`}
      headerAction={
        canWriteAccess ? (
          <Button size="xs" variant="default" onClick={() => setEditing("new")}>
            <PlusIcon className="size-3" />
            <T>Add collaborator</T>
          </Button>
        ) : undefined
      }
    >
      <div className="px-4 pt-3 sm:px-5">
        <Alert variant="warning">
          <ShieldAlertIcon />
          <AlertTitle>
            <T>Only Read only is a security boundary</T>
          </AlertTitle>
          <AlertDescription>
            <T>
              A Read only collaborator can watch shared threads and nothing runs on this machine.
              Read and fork and every higher level let them make agents run here as your user. Those
              levels are guardrails for teammates you trust, not protection against someone
              malicious.
            </T>
          </AlertDescription>
        </Alert>
      </div>
      <SettingsRow
        title={gt`Your name on shared threads`}
        description={gt`Collaborators see it beside your messages. Blank uses this machine's name.`}
        control={
          <div className="flex items-center gap-2">
            <Input
              key={`name:${ownerDisplayName ?? ""}`}
              size="sm"
              className="w-40"
              aria-label={gt`Your name`}
              placeholder={gt`Name`}
              defaultValue={ownerDisplayName ?? ""}
              disabled={!canWriteAccess}
              maxLength={60}
              onBlur={(event) => {
                const next = event.currentTarget.value.trim();
                if (next !== (ownerDisplayName ?? ""))
                  saveSettings({ ownerDisplayName: next || null });
              }}
            />
            <Input
              key={`initials:${ownerInitials ?? ""}`}
              size="sm"
              className="w-16"
              aria-label={gt`Your initials`}
              placeholder={deriveCollaboratorInitials(ownerDisplayName ?? "") ?? gt`Initials`}
              defaultValue={ownerInitials ?? ""}
              disabled={!canWriteAccess}
              maxLength={3}
              onBlur={(event) => {
                const next = event.currentTarget.value.trim().toUpperCase();
                if (next !== (ownerInitials ?? "")) saveSettings({ ownerInitials: next || null });
              }}
            />
          </div>
        }
      />
      <SettingsRow
        title={gt`Share dialog levels`}
        description={gt`The levels Share offers. A level already on a share keeps showing there.`}
      >
        <div className="mt-2 grid gap-2 sm:grid-cols-2">
          {COLLABORATOR_ACCESS_LEVELS.map((level) => {
            const checked = enabledShareAccessLevels.includes(level);
            const last = checked && enabledShareAccessLevels.length === 1;
            return (
              <label key={level} className="flex items-start gap-2 text-sm">
                <Checkbox
                  checked={checked}
                  disabled={!canWriteAccess || last}
                  onCheckedChange={(next) => {
                    const levels = COLLABORATOR_ACCESS_LEVELS.filter((candidate) =>
                      candidate === level
                        ? next === true
                        : enabledShareAccessLevels.includes(candidate),
                    );
                    const [first, ...rest] = levels;
                    if (first !== undefined)
                      saveSettings({ enabledShareAccessLevels: [first, ...rest] });
                  }}
                />
                <span className="min-w-0">
                  <span className="block font-medium">{collaboratorAccessLabel(level, m)}</span>
                  <span className="block text-muted-foreground text-xs">
                    {collaboratorAccessDescription(level, m)}
                  </span>
                </span>
              </label>
            );
          })}
        </div>
      </SettingsRow>
      <SettingsRow
        title={gt`Peer Links over T3 Connect`}
        description={gt`Off, a collaborator's Peer Link works only over a direct route. Turning it off cuts links that use T3 Connect.`}
        control={
          <Switch
            checked={relayedPeerLinksEnabled}
            disabled={!canWriteAccess}
            onCheckedChange={(checked) =>
              saveSettings({ collaboratorRelayedPeerLinksEnabled: Boolean(checked) })
            }
            aria-label={gt`Peer Links over T3 Connect`}
          />
        }
      />
      {list.error !== null ? (
        <p role="alert" className="px-4 py-3 text-destructive text-xs sm:px-5">
          {list.error}
        </p>
      ) : collaborators.length === 0 && !list.isPending ? (
        <p className="px-4 py-3 text-muted-foreground text-xs sm:px-5">
          <T>No collaborators yet. Add one, then send them a pairing link.</T>
        </p>
      ) : (
        <ul aria-label={gt`Collaborators`} className="divide-y divide-border">
          {collaborators.map((collaborator) => (
            <li
              key={collaborator.id}
              data-testid="collaborator-row"
              className="flex flex-wrap items-center gap-3 px-4 py-2.5 sm:px-5"
            >
              <InitialsPill initials={collaborator.initials} label={collaborator.name} />
              <div className="min-w-0 flex-1">
                <p className="truncate font-medium text-sm">{collaborator.name}</p>
                <p className="truncate text-muted-foreground text-xs">
                  {collaboratorAccessLabel(collaborator.defaultAccess, m)}
                  {collaborator.runtimeModeCeiling !== undefined
                    ? ` · ${gt`Up to ${{ mode: m(runtimeModeConfig[collaborator.runtimeModeCeiling].label) }}`}`
                    : ""}
                  {collaborator.activeSessionCount
                    ? ` · ${gt`${{ count: collaborator.activeSessionCount }} signed in`}`
                    : ""}
                </p>
              </div>
              {canWriteAccess ? (
                <div className="flex items-center gap-1.5">
                  <Button size="xs" variant="outline" onClick={() => setEditing(collaborator)}>
                    <T context="verb, edit the collaborator">Edit</T>
                  </Button>
                  <Menu>
                    <MenuTrigger
                      render={
                        <Button size="xs" variant="outline">
                          <T>Invite</T>
                        </Button>
                      }
                    />
                    <MenuPopup align="end">
                      <MenuItem onClick={() => void issuePairingLink(collaborator, "workspace")}>
                        <T>Pairing link</T>
                      </MenuItem>
                      <MenuItem onClick={() => void issuePairingLink(collaborator, "read-only")}>
                        <T>Read-only pairing link</T>
                      </MenuItem>
                      <MenuSeparator />
                      <MenuItem onClick={() => setPeerLinkFor(collaborator)}>
                        <T>Peer Link code…</T>
                      </MenuItem>
                    </MenuPopup>
                  </Menu>
                  <Button
                    size="xs"
                    variant="destructive-outline"
                    onClick={() => void confirmRevoke(collaborator)}
                  >
                    <T>Revoke</T>
                  </Button>
                </div>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {editing !== null ? (
        <CollaboratorDialog
          environmentId={environmentId}
          collaborator={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
        />
      ) : null}
      {peerLinkFor !== null ? (
        <PeerLinkCodeDialog
          environmentId={environmentId}
          collaborator={peerLinkFor}
          linkedEnvironmentsEnabled={linkedEnvironmentsEnabled}
          onClose={() => setPeerLinkFor(null)}
        />
      ) : null}
    </SettingsSection>
  );
}

const NO_CEILING = "none" as const;

function CollaboratorDialog({
  environmentId,
  collaborator,
  onClose,
}: {
  readonly environmentId: EnvironmentId;
  readonly collaborator: Collaborator | null;
  readonly onClose: () => void;
}) {
  const gt = useGT();
  const m = useMessages();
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

  const save = async () => {
    if (trimmedName === "") return;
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
      onClose();
      return;
    }
    if (!isAtomCommandInterrupted(result)) {
      setError(failureMessage(result, gt`Could not save the collaborator.`));
    }
  };

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !pending) onClose();
      }}
    >
      <DialogPopup className="max-w-md">
        <DialogHeader>
          <DialogTitle>
            {collaborator === null ? <T>Add collaborator</T> : <T>Edit collaborator</T>}
          </DialogTitle>
          <DialogDescription>
            <T>
              Collaborators only see threads you share with them. Each share has its own level; this
              one is the Share dialog&apos;s default.
            </T>
          </DialogDescription>
        </DialogHeader>
        <DialogPanel>
          <div className="flex flex-col gap-3">
            <label className="block">
              <span className="mb-1.5 block font-medium text-xs">
                <T>Name</T>
              </span>
              <Input
                autoFocus
                value={name}
                maxLength={60}
                onChange={(event) => setName(event.currentTarget.value)}
              />
            </label>
            <label className="block">
              <span className="mb-1.5 block font-medium text-xs">
                <T>Initials</T>
              </span>
              <Input
                value={initials}
                maxLength={3}
                placeholder={deriveCollaboratorInitials(name) ?? ""}
                onChange={(event) => setInitials(event.currentTarget.value)}
              />
            </label>
            <div>
              <span className="mb-1.5 block font-medium text-xs">
                <T>Default access</T>
              </span>
              <Select
                value={defaultAccess}
                onValueChange={(value) => {
                  if (value !== null) setDefaultAccess(value);
                }}
              >
                <SelectTrigger size="sm" aria-label={gt`Default access`}>
                  <SelectValue>
                    {(value: CollaboratorAccessLevel) => collaboratorAccessLabel(value, m)}
                  </SelectValue>
                </SelectTrigger>
                <SelectPopup alignItemWithTrigger={false}>
                  {COLLABORATOR_ACCESS_LEVELS.map((level) => (
                    <SelectItem key={level} value={level}>
                      {collaboratorAccessLabel(level, m)}
                    </SelectItem>
                  ))}
                </SelectPopup>
              </Select>
              <p className="mt-1 text-muted-foreground text-xs">
                {collaboratorAccessDescription(defaultAccess, m)}
              </p>
            </div>
            <div>
              <span className="mb-1.5 block font-medium text-xs">
                <T>Highest agent permission</T>
              </span>
              <Select
                value={ceiling}
                onValueChange={(value) => {
                  if (value !== null) setCeiling(value);
                }}
              >
                <SelectTrigger size="sm" aria-label={gt`Highest agent permission`}>
                  <SelectValue>
                    {(value: RuntimeMode | typeof NO_CEILING) =>
                      value === NO_CEILING ? gt`No limit` : m(runtimeModeConfig[value].label)
                    }
                  </SelectValue>
                </SelectTrigger>
                <SelectPopup alignItemWithTrigger={false}>
                  <SelectItem value={NO_CEILING}>
                    <T>No limit</T>
                  </SelectItem>
                  {RuntimeMode.literals.map((mode) => (
                    <SelectItem key={mode} value={mode}>
                      {m(runtimeModeConfig[mode].label)}
                    </SelectItem>
                  ))}
                </SelectPopup>
              </Select>
            </div>
            {error !== null ? (
              <p role="alert" className="text-destructive text-xs">
                {error}
              </p>
            ) : null}
          </div>
        </DialogPanel>
        <DialogFooter>
          <Button variant="outline" size="sm" disabled={pending} onClick={onClose}>
            <T>Cancel</T>
          </Button>
          <Button size="sm" disabled={pending || trimmedName === ""} onClick={() => void save()}>
            {collaborator === null ? <T>Add</T> : <T>Save</T>}
          </Button>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}

function PeerLinkCodeDialog({
  environmentId,
  collaborator,
  linkedEnvironmentsEnabled,
  onClose,
}: {
  readonly environmentId: EnvironmentId;
  readonly collaborator: Collaborator;
  readonly linkedEnvironmentsEnabled: boolean;
  readonly onClose: () => void;
}) {
  const gt = useGT();
  const m = useMessages();
  const createPairingCredential = useAtomCommand(authEnvironment.createPairingCredential, {
    reportFailure: false,
  });
  const [access, setAccess] = useState<AuthMcpClientAccess>("approval-required");
  const [code, setCode] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { copyToClipboard, isCopied } = useCopyToClipboard({ timeout: 1500 });

  const mint = async () => {
    setPending(true);
    setError(null);
    const result = await createPairingCredential({
      environmentId,
      input: {
        purpose: "peer-link",
        access,
        collaboratorId: collaborator.id,
        label: collaborator.name,
      },
    });
    setPending(false);
    if (result._tag === "Success") setCode(result.value.credential);
    else if (!isAtomCommandInterrupted(result)) {
      setError(failureMessage(result, gt`Could not create a code.`));
    }
  };

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !pending) onClose();
      }}
    >
      <DialogPopup className="max-w-md">
        <DialogHeader>
          <DialogTitle>
            <T>
              Peer Link code for <Var>{collaborator.name}</Var>
            </T>
          </DialogTitle>
          <DialogDescription>
            <T>
              Their agents use it once to sign in here as them. They reach only threads you share
              with them, at the lower of this level and each share&apos;s.
            </T>
          </DialogDescription>
        </DialogHeader>
        <DialogPanel>
          <div className="flex flex-col gap-3">
            {!linkedEnvironmentsEnabled ? (
              <Alert variant="info">
                <AlertDescription>
                  <T>
                    Linked environments is off in Settings &gt; Labs. Turn it on here and on their
                    machine before they use the code.
                  </T>
                </AlertDescription>
              </Alert>
            ) : null}
            {code === null ? (
              <Select
                value={access}
                onValueChange={(value) => {
                  if (value !== null) setAccess(value);
                }}
              >
                <SelectTrigger size="sm" aria-label={gt`Agent access`}>
                  <SelectValue>
                    {(value: AuthMcpClientAccess) => m(accessConfig[value].label)}
                  </SelectValue>
                </SelectTrigger>
                <SelectPopup alignItemWithTrigger={false}>
                  {AuthMcpClientAccess.literals.map((level) => (
                    <SelectItem key={level} value={level}>
                      {m(accessConfig[level].label)}
                    </SelectItem>
                  ))}
                </SelectPopup>
              </Select>
            ) : (
              <div className="flex items-center gap-2">
                <Input
                  readOnly
                  aria-label={gt({ context: "approval code" })`Code`}
                  value={code}
                  onFocus={(event) => event.currentTarget.select()}
                />
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => copyToClipboard(code, undefined)}
                >
                  {isCopied ? <CheckIcon /> : <CopyIcon />}
                  {isCopied ? gt`Copied` : gt({ context: "verb, copy the code" })`Copy`}
                </Button>
              </div>
            )}
            {error !== null ? (
              <p role="alert" className="text-destructive text-xs">
                {error}
              </p>
            ) : null}
          </div>
        </DialogPanel>
        <DialogFooter>
          {code === null ? (
            <>
              <Button variant="outline" size="sm" disabled={pending} onClick={onClose}>
                <T>Cancel</T>
              </Button>
              <Button size="sm" disabled={pending} onClick={() => void mint()}>
                <T>Create code</T>
              </Button>
            </>
          ) : (
            <Button size="sm" onClick={onClose}>
              <T context="button that closes the dialog">Done</T>
            </Button>
          )}
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
