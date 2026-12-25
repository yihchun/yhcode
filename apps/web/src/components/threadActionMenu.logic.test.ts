import { describe, expect, it } from "vite-plus/test";

import type { ContextMenuItem } from "@t3tools/contracts/ipc";

import {
  buildSidebarThreadMenuItems,
  buildThreadActionMenuItems,
  type ThreadActionMenuState,
} from "./threadActionMenu.logic";

const baseState: ThreadActionMenuState = {
  canOperate: true,
  branch: null,
  isPinned: false,
  isSettled: false,
  autoSettleEnabled: true,
  isSnoozed: false,
  canSnoozeNow: true,
  isRegeneratingTitle: false,
  isRunning: false,
  hasCompletedRun: true,
  supports: {
    settlement: true,
    autoSettleOptOut: true,
    snooze: true,
    pinning: true,
    titleRegeneration: true,
  },
  snoozePresets: [
    { id: "hour", label: "In 1 hour", whenLabel: "3:00 PM", snoozedUntil: "2026-08-07T15:00:00Z" },
  ],
};

describe("buildThreadActionMenuItems", () => {
  it.each([false, true])(
    "disables both lifecycle directions without permission (reversed: %s)",
    (reversed) => {
      const items = buildThreadActionMenuItems({
        ...baseState,
        canOperate: false,
        isPinned: reversed,
        isSettled: reversed,
        isSnoozed: reversed,
      });
      const expected = reversed
        ? [
            "unpin",
            "unsettle",
            "unsnooze",
            "rename",
            "regenerate-title",
            "auto-settle",
            "archive",
            "delete",
          ]
        : [
            "pin",
            "settle",
            "snooze",
            "rename",
            "regenerate-title",
            "auto-settle",
            "archive",
            "delete",
          ];
      expect(items.filter((item) => item.disabled).map((item) => item.id)).toEqual(expected);
      expect(
        items.find((item) => item.id === "snooze")?.children?.every((child) => child.disabled) ??
          true,
      ).toBe(true);
    },
  );

  it("disables archive, moving and turning into a project while the thread is running", () => {
    const items = buildThreadActionMenuItems({
      ...baseState,
      isRunning: true,
      canTurnIntoProject: true,
      canContinueElsewhere: true,
    });
    expect(items.find((item) => item.id === "archive")?.disabled).toBe(true);
    expect(items.find((item) => item.id === "turn-into-project")?.disabled).toBe(true);
    expect(items.find((item) => item.id === "continue-elsewhere")?.disabled).toBe(true);
  });
});

describe("buildThreadActionMenuItems with collaborators", () => {
  const ids = (state: ThreadActionMenuState) =>
    buildThreadActionMenuItems(state).map((item) => item.id);
  const owner = {
    canShare: true,
    canLeave: false,
    kind: null,
    canManageLifecycle: true,
    isCollaborator: false,
    canLaunch: true,
  } as const;

  it("leaves the menu exactly as it was when sharing is not in play", () => {
    expect(ids(baseState)).not.toContain("share-collaborators");
    expect(ids({ ...baseState, collaboration: { ...owner, canShare: false } })).toEqual(
      ids(baseState),
    );
  });

  it("offers the owner Share and the kind switch beside the other actions", () => {
    const items = ids({ ...baseState, collaboration: { ...owner, kind: "collaboration" } });
    expect(items).toContain("share-collaborators");
    expect(items).toContain("collaboration-kind:borrowed");
    expect(items.indexOf("share-collaborators")).toBeLessThan(items.indexOf("copy"));
    expect(ids({ ...baseState, collaboration: { ...owner, kind: "borrowed" } })).toContain(
      "collaboration-kind:collaboration",
    );
  });

  it("hides the owner's lifecycle from a collaborator who can only send", () => {
    const items = ids({
      ...baseState,
      collaboration: {
        canShare: false,
        canLeave: true,
        kind: "collaboration",
        canManageLifecycle: false,
        isCollaborator: true,
        canLaunch: true,
      },
    });
    for (const lifecycle of ["pin", "settle", "snooze", "rename", "archive", "delete"] as const) {
      expect(items).not.toContain(lifecycle);
    }
    expect(items).not.toContain("mark-unread");
    expect(items).not.toContain("project-settings");
    expect(items).not.toContain("share-collaborators");
    expect(items.at(-1)).toBe("leave-thread");
  });

  it("keeps Leave usable without the operate scope, so a read-only collaborator can go", () => {
    const items = buildThreadActionMenuItems({
      ...baseState,
      branch: "main",
      canOperate: false,
      collaboration: {
        canShare: false,
        canLeave: true,
        kind: "collaboration",
        canManageLifecycle: false,
        isCollaborator: true,
        canLaunch: false,
      },
    });
    expect(items.find((item) => item.id === "leave-thread")?.disabled).toBeUndefined();
    expect(items.find((item) => item.id === "collaboration-kind:borrowed")?.disabled).toBe(true);
    expect(items.map((item) => item.id)).not.toContain("new-thread-on-branch");
  });
});

describe("buildSidebarThreadMenuItems", () => {
  it("keeps guest sharing, copying and triage open to read-only clients", () => {
    const items = buildSidebarThreadMenuItems({
      ...baseState,
      canOperate: false,
      canTriage: true,
      grouped: false,
      branch: "main",
      canShareWithGuest: true,
      canContinueElsewhere: true,
      canMoveWorkspace: true,
      confirmsDelete: true,
    });
    const disabled = (list: ReadonlyArray<ContextMenuItem>): string[] =>
      list.flatMap((item) => [
        ...(item.disabled ? [item.id] : []),
        ...disabled(item.children ?? []),
      ]);
    expect(disabled(items)).toEqual([
      "pin",
      "rename",
      "regenerate-title",
      "organize",
      "group",
      "move-workspace",
      "continue-elsewhere",
      "archive",
      "delete",
    ]);
  });
});
