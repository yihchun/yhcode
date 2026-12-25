import { CollaboratorId, type ThreadParticipantBadge } from "@t3tools/contracts/collaborator";
import { describe, expect, it, vi } from "vite-plus/test";

import { render } from "../../../test/render";

vi.mock("~/state/collaborators", () => ({ collaboratorEnvironment: {} }));
vi.mock("~/state/entities", () => ({ useThreadShell: () => null }));

import { MessageAuthorLine } from "./MessageAuthorLine";
import { ThreadParticipantPills } from "./ParticipantPills";

const ALICE = CollaboratorId.make("collab:alice");
const BOB = CollaboratorId.make("collab:bob");
const participants: ReadonlyArray<ThreadParticipantBadge> = [
  { kind: "owner", name: "Theo Browne", initials: "TB" },
  {
    kind: "collaborator",
    collaboratorId: ALICE,
    name: "Alice Adams",
    initials: "AA",
    access: "write_content",
  },
  { kind: "collaborator", collaboratorId: BOB, name: "Bob Brown", initials: "BB", access: "read" },
];

describe("ThreadParticipantPills", () => {
  it("renders nothing on a private thread", async () => {
    await using screen = await render(<ThreadParticipantPills thread={{}} viewer={null} />);
    expect(screen.getByTestId("thread-participant-pills").query()).toBeNull();
  });

  it("shows the other people as initials, with name and access on hover", async () => {
    await using screen = await render(
      <ThreadParticipantPills thread={{ participants }} viewer={null} />,
    );
    await expect
      .element(screen.getByRole("img", { name: "Alice Adams (Send messages)" }))
      .toHaveTextContent("AA");
    await expect.element(screen.getByRole("img", { name: "Bob Brown (Read only)" })).toBeVisible();
    // The owner never sees themselves.
    expect(screen.getByRole("img", { name: /Theo Browne/ }).query()).toBeNull();
  });

  it("shows a collaborator the owner but not themselves, and collapses the rest", async () => {
    await using screen = await render(
      <ThreadParticipantPills
        thread={{ participants, participantOverflowCount: 2 }}
        viewer={ALICE}
      />,
    );
    await expect.element(screen.getByRole("img", { name: "Theo Browne (owner)" })).toBeVisible();
    expect(screen.getByRole("img", { name: /Alice Adams/ }).query()).toBeNull();
    await expect
      .element(screen.getByRole("img", { name: "2 more people" }))
      .toHaveTextContent("+2");
  });
});

describe("MessageAuthorLine", () => {
  it("names another sender, an agent acting for them, and an editor", async () => {
    await using screen = await render(
      <MessageAuthorLine
        author={{
          name: "Alice Adams",
          initials: "AA",
          viaAgent: true,
          editedBy: "Theo Browne",
          isViewer: false,
        }}
      />,
    );
    await expect
      .element(screen.getByTestId("message-author-label"))
      .toHaveTextContent("Alice Adams via agent · edited by Theo Browne");
  });

  it("stays out of the way of the viewer's own prompts", async () => {
    await using screen = await render(
      <MessageAuthorLine
        author={{ name: "Theo Browne", initials: "TB", viaAgent: false, isViewer: true }}
      />,
    );
    expect(screen.getByTestId("message-author-label").query()).toBeNull();
  });
});
