import {
  CollaboratorId,
  type MessageAuthorAttribution,
  type ThreadParticipantBadge,
} from "@t3tools/contracts/collaborator";
import { EnvironmentAuthorizationError } from "@t3tools/contracts/auth";
import { describe, expect, it } from "@effect/vitest";

import {
  canLaunchInProject,
  causeIsCollaboratorAccessRefusal,
  holdsDirectShare,
  isCollaboratorAccessRefusal,
  messageAuthorLabel,
  shareDialogAccessLevels,
  threadCapabilities,
  visibleParticipantsForViewer,
} from "./collaboration.ts";
import * as Cause from "effect/Cause";

const ALICE = CollaboratorId.make("collab:alice");
const BOB = CollaboratorId.make("collab:bob");
const CAROL = CollaboratorId.make("collab:carol");

const owner: ThreadParticipantBadge = { kind: "owner", name: "Theo Browne", initials: "TB" };
const badge = (id: CollaboratorId, name: string, initials: string): ThreadParticipantBadge => ({
  kind: "collaborator",
  collaboratorId: id,
  name,
  initials,
  access: "write_content",
});

describe("threadCapabilities", () => {
  it("gives owners everything, whatever the shell says", () => {
    expect(threadCapabilities({ threadAccess: "read" }, null)).toMatchObject({
      access: "owner",
      isOwner: true,
      readOnly: false,
      canManageLifecycle: true,
    });
  });

  it.each([
    ["read", { readOnly: true, canFork: false, canWriteContent: false, canManageLifecycle: false }],
    ["read_fork", { readOnly: true, canFork: true, canWriteContent: false }],
    ["write_content", { readOnly: false, canWriteContent: true, canManageLifecycle: false }],
    ["write_full", { readOnly: false, canWriteContent: true, canManageLifecycle: true }],
  ] as const)("maps a collaborator's %s", (threadAccess, expected) => {
    expect(threadCapabilities({ threadAccess }, ALICE)).toMatchObject(expected);
  });

  it("fails closed to read when a collaborator's shell lacks or garbles its level", () => {
    expect(threadCapabilities({}, ALICE).access).toBe("read");
    expect(threadCapabilities({ threadAccess: "admin" as never }, ALICE).access).toBe("read");
  });
});

describe("canLaunchInProject", () => {
  const project = { environmentId: "host", id: "web" };
  const thread = (threadAccess?: "read" | "read_fork", archivedAt: string | null = null) => ({
    environmentId: "host",
    projectId: "web",
    archivedAt,
    ...(threadAccess === undefined ? {} : { threadAccess }),
  });

  it("lets owners start anywhere", () => {
    expect(canLaunchInProject(project, [], null)).toBe(true);
  });

  it("needs a thread the collaborator can fork in that project", () => {
    expect(canLaunchInProject(project, [thread("read")], ALICE)).toBe(false);
    expect(canLaunchInProject(project, [thread("read_fork", "2026-01-01")], ALICE)).toBe(false);
    expect(canLaunchInProject({ ...project, id: "api" }, [thread("read_fork")], ALICE)).toBe(false);
    expect(canLaunchInProject(project, [thread("read"), thread("read_fork")], ALICE)).toBe(true);
  });
});

describe("visibleParticipantsForViewer", () => {
  const participants = [owner, badge(ALICE, "Alice A", "AA"), badge(BOB, "Bob B", "BB")];

  it("shows nothing on a private thread", () => {
    expect(visibleParticipantsForViewer({}, null)).toEqual({ shown: [], overflow: 0 });
  });

  it("never shows the viewer", () => {
    expect(visibleParticipantsForViewer({ participants }, null).shown).toEqual(
      participants.slice(1),
    );
    expect(
      visibleParticipantsForViewer({ participants }, ALICE).shown.map((p) => p.initials),
    ).toEqual(["TB", "BB"]);
  });

  it("collapses the rest, including those past the server's cap", () => {
    const many = [...participants, badge(CAROL, "Carol C", "CC")];
    expect(
      visibleParticipantsForViewer({ participants: many, participantOverflowCount: 3 }, null),
    ).toMatchObject({ overflow: 1 + 3 });
  });

  it("knows when the viewer holds the share itself", () => {
    expect(holdsDirectShare({ participants }, ALICE)).toBe(true);
    expect(holdsDirectShare({ participants }, CAROL)).toBe(false);
    expect(holdsDirectShare({ participants }, null)).toBe(false);
  });
});

describe("messageAuthorLabel", () => {
  const alice: MessageAuthorAttribution = {
    kind: "collaborator",
    collaboratorId: ALICE,
    name: "Alice A",
    initials: "AA",
    via: "client",
  };
  const theo: MessageAuthorAttribution = { ...owner, via: "client" };

  it("labels nothing the server did not attribute", () => {
    expect(messageAuthorLabel({}, null)).toBeNull();
  });

  it("names the sender, marks the viewer, and notes agents", () => {
    expect(messageAuthorLabel({ author: alice }, ALICE)).toMatchObject({
      name: "Alice A",
      isViewer: true,
      viaAgent: false,
    });
    expect(messageAuthorLabel({ author: { ...alice, via: "peer_link" } }, null)).toMatchObject({
      viaAgent: true,
      isViewer: false,
    });
  });

  it("names a different editor, but not the sender editing their own prompt", () => {
    expect(messageAuthorLabel({ author: theo, editedBy: alice }, null)?.editedBy).toBe("Alice A");
    expect(messageAuthorLabel({ author: alice, editedBy: alice }, null)).not.toHaveProperty(
      "editedBy",
    );
  });
});

describe("shareDialogAccessLevels", () => {
  it("keeps canonical order and still offers a level a share already holds", () => {
    expect(shareDialogAccessLevels(["write_content", "read"], ["write_full"])).toEqual([
      "read",
      "write_content",
      "write_full",
    ]);
  });
});

describe("isCollaboratorAccessRefusal", () => {
  const refusal = new EnvironmentAuthorizationError({
    message: "That thread does not exist or is not shared with you.",
    requiredScope: "orchestration:read",
    requiredPermission: "owner",
  });

  it("tells a lost share from a missing scope", () => {
    expect(isCollaboratorAccessRefusal(refusal)).toBe(true);
    expect(
      isCollaboratorAccessRefusal(
        new EnvironmentAuthorizationError({ message: "no", requiredScope: "orchestration:read" }),
      ),
    ).toBe(false);
    expect(causeIsCollaboratorAccessRefusal(Cause.fail(refusal))).toBe(true);
  });
});
