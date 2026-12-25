/**
 * How a client shows a shared thread: what the viewer may do on it, who else is on it, and who
 * wrote each prompt. Shared by web and mobile; the server still authorizes every request.
 */
import {
  type CollaboratorAccessLevel,
  type CollaboratorId,
  canForkThread,
  canManageThreadLifecycle,
  canWriteThreadContent,
  effectiveThreadAccess,
  type MessageAuthorAttribution,
  type ThreadAccess,
  type ThreadParticipantBadge,
} from "@t3tools/contracts/collaborator";
import { EnvironmentAuthorizationError } from "@t3tools/contracts/auth";
import * as Cause from "effect/Cause";
import * as Schema from "effect/Schema";
import { mSource, msg, type M, type Msg } from "gt-i18n";

/** The principal a client acts as on one environment: null for the owner. */
export type CollaboratorViewer = CollaboratorId | null;

export interface ThreadCapabilities {
  readonly access: ThreadAccess;
  readonly isOwner: boolean;
  /** `read` and `read_fork`: the composer becomes a read-only bar. */
  readonly readOnly: boolean;
  readonly canFork: boolean;
  readonly canWriteContent: boolean;
  /** Settle, snooze, pin, rename, move, archive, delete and the rest of the lifecycle. */
  readonly canManageLifecycle: boolean;
  /** Borrowed and Collaboration are display only, so anyone who can send may switch them. */
  readonly canSwitchKind: boolean;
}

/**
 * What the viewer may do on a thread. Owners get everything; a collaborator whose shell lacks
 * `threadAccess`, or carries a level this build does not know, gets `read`.
 */
export function threadCapabilities(
  thread: { readonly threadAccess?: ThreadAccess | undefined },
  viewer: CollaboratorViewer,
): ThreadCapabilities {
  const access = effectiveThreadAccess(thread.threadAccess, { isCollaborator: viewer !== null });
  const canWriteContent = canWriteThreadContent(access);
  return {
    access,
    isOwner: access === "owner",
    readOnly: !canWriteContent,
    canFork: canForkThread(access),
    canWriteContent,
    canManageLifecycle: canManageThreadLifecycle(access),
    canSwitchKind: canWriteContent,
  };
}

/**
 * Lifecycle controls for a row, read from the shell alone so owner rows need no subscription:
 * owners never receive `threadAccess`, and collaborators always do.
 */
export const threadLifecycleAllowed = (thread: {
  readonly threadAccess?: ThreadAccess | undefined;
}): boolean => thread.threadAccess === undefined || canManageThreadLifecycle(thread.threadAccess);

/**
 * Whether the viewer may start a thread in a project. Owners always may; a collaborator needs a
 * thread there they can fork, as the server requires for `thread.create`.
 */
export function canLaunchInProject(
  project: { readonly environmentId: string; readonly id: string },
  threads: ReadonlyArray<{
    readonly environmentId: string;
    readonly projectId: string;
    readonly archivedAt?: string | null | undefined;
    readonly threadAccess?: ThreadAccess | undefined;
  }>,
  viewer: CollaboratorViewer,
): boolean {
  return (
    viewer === null ||
    threads.some(
      (thread) =>
        thread.environmentId === project.environmentId &&
        thread.projectId === project.id &&
        thread.archivedAt == null &&
        threadCapabilities(thread, viewer).canFork,
    )
  );
}

/** Pills shown beside a thread before the rest collapse into `+N`. */
const VISIBLE_PARTICIPANT_PILLS = 2;

export interface VisibleParticipants {
  readonly shown: ReadonlyArray<ThreadParticipantBadge>;
  /** Everyone else, including those the server already counted past its own cap. */
  readonly overflow: number;
}

const NO_PARTICIPANTS: VisibleParticipants = { shown: [], overflow: 0 };

/** The other people on a thread, as the viewer sees them; the viewer is never one of them. */
export function visibleParticipantsForViewer(
  thread: {
    readonly participants?: ReadonlyArray<ThreadParticipantBadge> | undefined;
    readonly participantOverflowCount?: number | undefined;
  },
  viewer: CollaboratorViewer,
  limit = VISIBLE_PARTICIPANT_PILLS,
): VisibleParticipants {
  const participants = thread.participants;
  if (participants === undefined || participants.length === 0) return NO_PARTICIPANTS;
  const others = participants.filter((participant) =>
    viewer === null
      ? participant.kind !== "owner"
      : participant.kind === "owner" || participant.collaboratorId !== viewer,
  );
  if (others.length === 0) return NO_PARTICIPANTS;
  return {
    shown: others.slice(0, limit),
    overflow: Math.max(0, others.length - limit) + (thread.participantOverflowCount ?? 0),
  };
}

/** True when `viewer` holds a share on the thread itself, so leaving it is offered. */
export function holdsDirectShare(
  thread: { readonly participants?: ReadonlyArray<ThreadParticipantBadge> | undefined },
  viewer: CollaboratorViewer,
): boolean {
  return (
    viewer !== null &&
    (thread.participants ?? []).some(
      (participant) => participant.kind === "collaborator" && participant.collaboratorId === viewer,
    )
  );
}

export interface MessageAuthorLabel {
  readonly name: string;
  readonly initials: string;
  /** Sent by an agent acting for that person through a Peer Link. */
  readonly viaAgent: boolean;
  /** Who changed the prompt while it was queued, when that was someone else. */
  readonly editedBy?: string;
  readonly isViewer: boolean;
}

function isViewerAttribution(author: MessageAuthorAttribution, viewer: CollaboratorViewer) {
  return viewer === null
    ? author.kind === "owner"
    : author.kind === "collaborator" && author.collaboratorId === viewer;
}

/**
 * The label a timeline or queue row shows for a prompt on a shared thread, or null for prompts
 * the server did not attribute (private threads, agents, schedules).
 */
export function messageAuthorLabel(
  message: {
    readonly author?: MessageAuthorAttribution | undefined;
    readonly editedBy?: MessageAuthorAttribution | undefined;
  },
  viewer: CollaboratorViewer,
): MessageAuthorLabel | null {
  const { author, editedBy } = message;
  if (author === undefined) return null;
  const editor =
    editedBy !== undefined &&
    !(
      editedBy.kind === author.kind &&
      (editedBy.kind === "owner" ||
        (author.kind === "collaborator" && editedBy.collaboratorId === author.collaboratorId))
    )
      ? editedBy.name
      : undefined;
  return {
    name: author.name,
    initials: author.initials,
    viaAgent: author.via === "peer_link",
    ...(editor === undefined ? {} : { editedBy: editor }),
    isViewer: isViewerAttribution(author, viewer),
  };
}

const ACCESS_LEVEL_LABELS: Record<CollaboratorAccessLevel, string | Msg> = {
  read: msg({ context: "collaborator access level" })`Read only`,
  read_fork: msg({ context: "collaborator access level" })`Read and fork`,
  write_content: msg({ context: "collaborator access level" })`Send messages`,
  write_full: msg({ context: "collaborator access level" })`Full access`,
};

const ACCESS_LEVEL_DESCRIPTIONS: Record<CollaboratorAccessLevel, string> = {
  read: msg("Can watch the thread. Nothing runs on this machine."),
  read_fork: msg("Can watch and fork it into their own thread, which runs agents on this machine."),
  write_content: msg("Can send messages and steer agents, but not settle, archive or delete."),
  write_full: msg("Can do everything you can on this thread."),
};

export function collaboratorAccessLabel(
  level: CollaboratorAccessLevel,
  resolve: M = mSource,
): string {
  return resolve(ACCESS_LEVEL_LABELS[level]);
}

export function collaboratorAccessDescription(
  level: CollaboratorAccessLevel,
  resolve: M = mSource,
): string {
  return resolve(ACCESS_LEVEL_DESCRIPTIONS[level]);
}

/** Levels from `read_fork` up let the collaborator make agents run as this machine's user. */
export const accessRunsAgents = (level: CollaboratorAccessLevel) => level !== "read";

/**
 * The Share dialog's levels: the host's enabled ones in canonical order, plus any level a
 * share already holds so it still shows after the host turns that level off.
 */
export function shareDialogAccessLevels(
  enabled: ReadonlyArray<CollaboratorAccessLevel>,
  assigned: ReadonlyArray<CollaboratorAccessLevel> = [],
): ReadonlyArray<CollaboratorAccessLevel> {
  const wanted = new Set([...enabled, ...assigned]);
  return (["read", "read_fork", "write_content", "write_full"] as const).filter((level) =>
    wanted.has(level),
  );
}

const isEnvironmentAuthorizationError = Schema.is(EnvironmentAuthorizationError);

/**
 * A collaborator lost the thread: it was unshared, they were revoked, or sharing went off. The
 * server words a missing thread the same way, so the client drops what it held either way.
 */
export function isCollaboratorAccessRefusal(error: unknown): boolean {
  return isEnvironmentAuthorizationError(error) && error.requiredPermission === "owner";
}

export function causeIsCollaboratorAccessRefusal(cause: Cause.Cause<unknown>): boolean {
  return cause.reasons.some(
    (reason) => Cause.isFailReason(reason) && isCollaboratorAccessRefusal(reason.error),
  );
}
