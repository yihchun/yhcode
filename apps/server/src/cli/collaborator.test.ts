import { CollaboratorId, ThreadId } from "@t3tools/contracts";
import { expect, it } from "@effect/vitest";

import {
  COLLABORATOR_TRUST_NOTE,
  collaboratorCommand,
  formatCollaborator,
  formatThreadShares,
  threadShareCommands,
} from "./collaborator.ts";

it("says plainly that levels above read trust the teammate", () => {
  expect(COLLABORATOR_TRUST_NOTE).toContain("read is read-only");
  expect(COLLABORATOR_TRUST_NOTE).toContain("no protection against a malicious one");
  expect(collaboratorCommand.description).toContain(COLLABORATOR_TRUST_NOTE);
  const share = threadShareCommands.find((command) => command.name === "share");
  expect(share?.description).toContain(COLLABORATOR_TRUST_NOTE);
  expect(threadShareCommands.map((command) => command.name)).toEqual([
    "share",
    "unshare",
    "shares",
  ]);
  expect(
    collaboratorCommand.subcommands.flatMap((group) => group.commands.map((c) => c.name)),
  ).toEqual(["list", "create", "update", "revoke"]);
});

it("prints collaborators and shares on one line each", () => {
  expect(
    formatCollaborator({
      id: CollaboratorId.make("collab:bob"),
      name: "Bob Jones",
      initials: "BJ",
      defaultAccess: "read",
      runtimeModeCeiling: "auto",
      createdAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
      activeSessionCount: 2,
    }),
  ).toBe("collab:bob  Bob Jones (BJ)  default read  ceiling auto  2 session(s)");
  const threadId = ThreadId.make("thread:a");
  expect(formatThreadShares({ threadId, collaboration: null })).toBe("thread:a is not shared.");
  expect(
    formatThreadShares({
      threadId,
      collaboration: {
        kind: "borrowed",
        shares: [
          {
            collaboratorId: CollaboratorId.make("collab:bob"),
            access: "write_full",
            grantedAt: "2026-12-01T00:00:00.000Z",
            updatedAt: "2026-12-01T00:00:00.000Z",
          },
        ],
      },
    }),
  ).toBe("thread:a (borrowed)\n  collab:bob  write_full");
});
