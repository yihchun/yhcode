import {
  type CollaboratorViewer,
  holdsDirectShare,
  threadCapabilities,
  visibleParticipantsForViewer,
} from "@t3tools/client-runtime/collaboration";
import type {
  ThreadAccess,
  ThreadCollaborationKind,
  ThreadParticipantBadge,
} from "@t3tools/contracts/collaborator";
import type { MenuAction } from "@react-native-menu/menu";
import { mSource, msg } from "gt-react-native";

import type { MessageResolver } from "../../i18n/messages";

export interface ThreadCollaborationMenuState {
  /** The owner, with sharing on, may open Share. */
  readonly canShare: boolean;
  /** A collaborator who holds a share on this thread or its parent. */
  readonly canLeave: boolean;
  /** The kind to offer switching from, for a shared thread the viewer may send on. */
  readonly kind: ThreadCollaborationKind | null;
  /** False hides settle, snooze, pin, rename, move, archive, delete and the rest. */
  readonly canManageLifecycle: boolean;
  /** Collaborators keep no read marks. */
  readonly isCollaborator: boolean;
  /** Starting a thread in the project needs at least Read and fork. */
  readonly canLaunch: boolean;
}

export interface CollaborationMenuThread {
  readonly threadAccess?: ThreadAccess | undefined;
  readonly collaborationKind?: ThreadCollaborationKind | undefined;
  readonly participants?: ReadonlyArray<ThreadParticipantBadge> | undefined;
  readonly participantOverflowCount?: number | undefined;
}

/**
 * What a thread's menus add or drop for sharing, or null where nothing changes: owners who
 * never share keep today's menus exactly.
 */
export function threadCollaborationMenuState(
  thread: CollaborationMenuThread,
  viewer: CollaboratorViewer,
  canShare: boolean,
): ThreadCollaborationMenuState | null {
  if (viewer === null && !canShare && thread.collaborationKind === undefined) return null;
  const capabilities = threadCapabilities(thread, viewer);
  return {
    canShare,
    canLeave:
      holdsDirectShare(thread, viewer) ||
      (viewer !== null && visibleParticipantsForViewer(thread, viewer).overflow > 0),
    kind:
      thread.collaborationKind !== undefined && capabilities.canSwitchKind
        ? thread.collaborationKind
        : null,
    canManageLifecycle: capabilities.canManageLifecycle,
    isCollaborator: viewer !== null,
    canLaunch: capabilities.canFork,
  };
}

/** Row and palette actions that change the owner's thread rather than read it. */
const LIFECYCLE_ACTION_IDS: ReadonlySet<string> = new Set([
  "pin",
  "unpin",
  "settle",
  "unsettle",
  "snooze",
  "unsnooze",
  "rename",
  "regenerate-title",
  "move-workspace",
  "continue-elsewhere",
  "turn-into-project",
  "auto-settle",
  "archive",
  "delete",
]);

export const THREAD_COLLABORATION_ACTION_IDS = {
  share: "share-collaborators",
  toBorrowed: "collaboration-kind:borrowed",
  toCollaboration: "collaboration-kind:collaboration",
  leave: "leave-thread",
} as const;

export function isLifecycleActionId(id: string): boolean {
  return LIFECYCLE_ACTION_IDS.has(id) || id.startsWith("snooze:") || id.startsWith("auto-settle:");
}

function keepsAction(id: string, state: ThreadCollaborationMenuState): boolean {
  if (!state.canManageLifecycle && isLifecycleActionId(id)) return false;
  if (state.isCollaborator && id === "mark-unread") return false;
  if (!state.canLaunch && id === "new-thread-on-branch") return false;
  return true;
}

function filterActions(
  actions: ReadonlyArray<MenuAction>,
  state: ThreadCollaborationMenuState,
): MenuAction[] {
  return actions.flatMap((action) => {
    if (!keepsAction(action.id ?? "", state)) return [];
    if (action.subactions === undefined) return [action];
    const subactions = filterActions(action.subactions, state);
    return subactions.length === 0 ? [] : [{ ...action, subactions }];
  });
}

/** The Share, Borrowed/Collaboration and Leave items a thread's state offers, in menu order. */
export function threadCollaborationMenuItems(
  state: ThreadCollaborationMenuState,
  resolve: MessageResolver = mSource,
): { readonly direct: MenuAction[]; readonly leave: MenuAction | null } {
  const direct: MenuAction[] = [];
  if (state.canShare) {
    direct.push({
      id: THREAD_COLLABORATION_ACTION_IDS.share,
      title: resolve(msg("Share with…")),
      image: "person.2",
    });
  }
  if (state.kind !== null) {
    direct.push(
      state.kind === "borrowed"
        ? {
            id: THREAD_COLLABORATION_ACTION_IDS.toCollaboration,
            title: resolve(msg("Move to Collaboration")),
            image: "arrow.left.arrow.right",
          }
        : {
            id: THREAD_COLLABORATION_ACTION_IDS.toBorrowed,
            title: resolve(msg("Switch to Borrowed")),
            image: "arrow.left.arrow.right",
          },
    );
  }
  const leave: MenuAction | null = state.canLeave
    ? {
        id: THREAD_COLLABORATION_ACTION_IDS.leave,
        title: resolve(msg("Leave thread")),
        image: "person.fill.xmark",
        attributes: { destructive: true },
      }
    : null;
  return { direct, leave };
}

/**
 * A thread row's menu as the viewer's level leaves it: lifecycle items gone below full access,
 * sharing items before the copy actions, and Leave last.
 */
export function withThreadCollaborationMenuActions(
  actions: MenuAction[],
  state: ThreadCollaborationMenuState | null,
  resolve: MessageResolver = mSource,
): MenuAction[] {
  if (state === null) return actions;
  const kept = filterActions(actions, state);
  const { direct, leave } = threadCollaborationMenuItems(state, resolve);
  const copyIndex = kept.findIndex((action) => action.id === "copy-thread");
  kept.splice(copyIndex === -1 ? kept.length : copyIndex, 0, ...direct);
  if (leave !== null) kept.push(leave);
  return kept;
}
