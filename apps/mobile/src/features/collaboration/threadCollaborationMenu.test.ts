import { CollaboratorId, type ThreadParticipantBadge } from "@t3tools/contracts/collaborator";
import type { MenuAction } from "@react-native-menu/menu";
import { describe, expect, it } from "vite-plus/test";

import {
  threadCollaborationMenuState,
  withThreadCollaborationMenuActions,
} from "./threadCollaborationMenu";

const ana = CollaboratorId.make("collab:ana");
const ben = CollaboratorId.make("collab:ben");
const owner: ThreadParticipantBadge = { kind: "owner", name: "Host", initials: "HO" };
const anaBadge: ThreadParticipantBadge = {
  kind: "collaborator",
  collaboratorId: ana,
  name: "Ana",
  initials: "AN",
  access: "read",
};

const rowMenu: MenuAction[] = [
  { id: "new-thread-on-branch", title: "New thread on main" },
  { id: "copy-thread", title: "Copy thread" },
  { id: "copy-thread-id", title: "Copy thread ID" },
  { id: "move-workspace", title: "Move to project…" },
  { id: "settle", title: "Settle" },
  { id: "snooze", title: "Snooze", subactions: [{ id: "snooze:1h", title: "1 hour" }] },
  { id: "pin", title: "Pin" },
  {
    id: "more",
    title: "More",
    subactions: [
      { id: "rename", title: "Rename" },
      { id: "mark-unread", title: "Mark unread" },
      {
        id: "auto-settle",
        title: "Auto-settle",
        subactions: [{ id: "auto-settle:enabled", title: "Follow" }],
      },
      { id: "delete", title: "Delete" },
    ],
  },
];

const ids = (actions: ReadonlyArray<MenuAction>): string[] =>
  actions.flatMap((action) => [action.id ?? "", ...ids(action.subactions ?? [])]);

describe("threadCollaborationMenuState", () => {
  it("leaves an owner who never shares with today's menu", () => {
    const state = threadCollaborationMenuState({}, null, false);
    expect(state).toBeNull();
    expect(withThreadCollaborationMenuActions(rowMenu, state)).toBe(rowMenu);
  });

  it("offers the owner Share, before the copy actions, and keeps every lifecycle item", () => {
    const actions = withThreadCollaborationMenuActions(
      rowMenu,
      threadCollaborationMenuState({}, null, true),
    );
    expect(ids(actions).slice(0, 3)).toEqual([
      "new-thread-on-branch",
      "share-collaborators",
      "copy-thread",
    ]);
    expect(ids(actions)).toEqual(expect.arrayContaining(["settle", "pin", "rename", "delete"]));
    expect(ids(actions)).not.toContain("leave-thread");
  });

  it("leaves a Read only collaborator copy and Leave only, failing closed without an access level", () => {
    const thread = { participants: [owner, anaBadge] };
    const state = threadCollaborationMenuState(thread, ana, false);
    expect(state).toMatchObject({
      canShare: false,
      canLeave: true,
      kind: null,
      canManageLifecycle: false,
      isCollaborator: true,
      canLaunch: false,
    });
    expect(ids(withThreadCollaborationMenuActions(rowMenu, state))).toEqual([
      "copy-thread",
      "copy-thread-id",
      "leave-thread",
    ]);
  });

  it("lets a Send messages collaborator switch the kind but not settle, pin or rename", () => {
    const state = threadCollaborationMenuState(
      { threadAccess: "write_content", collaborationKind: "collaboration", participants: [owner] },
      ben,
      false,
    );
    const actionIds = ids(withThreadCollaborationMenuActions(rowMenu, state));
    expect(actionIds).toContain("collaboration-kind:borrowed");
    expect(actionIds).toContain("new-thread-on-branch");
    for (const lifecycle of [
      "settle",
      "snooze",
      "snooze:1h",
      "pin",
      "rename",
      "delete",
      "move-workspace",
    ]) {
      expect(actionIds).not.toContain(lifecycle);
    }
    // Ben reaches it through a parent thread, so it is not his to leave.
    expect(actionIds).not.toContain("leave-thread");
  });

  it("offers Move to Collaboration on a borrowed thread and keeps the lifecycle at full access", () => {
    const state = threadCollaborationMenuState(
      { threadAccess: "write_full", collaborationKind: "borrowed" },
      ben,
      false,
    );
    const actionIds = ids(withThreadCollaborationMenuActions(rowMenu, state));
    expect(actionIds).toContain("collaboration-kind:collaboration");
    expect(actionIds).toEqual(expect.arrayContaining(["settle", "rename", "delete"]));
    expect(actionIds).not.toContain("mark-unread");
  });
});
