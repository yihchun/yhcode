import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { EnvironmentId, ThreadId } from "@t3tools/contracts/baseSchemas";
import * as AsyncResult from "effect/reactivity/AsyncResult";
import { describe, expect, it, vi } from "vite-plus/test";

import { render } from "../../../test/render";

const state = vi.hoisted(() => ({
  thread: null as unknown,
  viewer: null as string | null,
  forkLatest: vi.fn(),
}));

vi.mock("~/state/entities", () => ({
  useThreadShell: () => state.thread,
  waitForThreadShell: async () => false,
}));
vi.mock("~/state/collaborators", async () => {
  const { Atom: A } = await import("effect/reactivity");
  return { collaboratorEnvironment: { viewer: () => A.make(state.viewer) } };
});
vi.mock("~/state/threads", () => ({ threadEnvironment: { forkLatest: {} } }));
vi.mock("~/state/use-atom-command", () => ({ useAtomCommand: () => state.forkLatest }));

import { CollaboratorComposerGate } from "./CollaboratorComposerGate";

const threadRef = { environmentId: EnvironmentId.make("host"), threadId: ThreadId.make("shared") };

function setup(viewer: string | null, threadAccess?: string) {
  state.viewer = viewer;
  state.thread = {
    id: threadRef.threadId,
    title: "Shared work",
    ...(threadAccess ? { threadAccess } : {}),
  };
  state.forkLatest.mockReset();
  state.forkLatest.mockResolvedValue(AsyncResult.success({ sequence: 1 }));
}

const renderGate = () =>
  render(
    <CollaboratorComposerGate threadRef={threadRef}>
      <textarea aria-label="Composer" />
    </CollaboratorComposerGate>,
  );

describe("CollaboratorComposerGate", () => {
  it("keeps the composer for the owner", async () => {
    setup(null);
    await using screen = await renderGate();
    await expect.element(screen.getByRole("textbox", { name: "Composer" })).toBeVisible();
  });

  it("gives a read-only collaborator a bar with no way to send", async () => {
    setup(CollaboratorId.make("collab:alice"), "read");
    await using screen = await renderGate();
    await expect.element(screen.getByTestId("read-only-composer-bar")).toBeVisible();
    expect(screen.getByRole("textbox", { name: "Composer" }).query()).toBeNull();
    expect(screen.getByRole("button", { name: "Fork" }).query()).toBeNull();
  });

  it("fails closed to read when a collaborator's shell carries no level", async () => {
    setup(CollaboratorId.make("collab:alice"));
    await using screen = await renderGate();
    await expect.element(screen.getByTestId("read-only-composer-bar")).toBeVisible();
  });

  it("lets a Read and fork collaborator fork from the bar", async () => {
    setup(CollaboratorId.make("collab:alice"), "read_fork");
    await using screen = await renderGate();
    await screen.getByRole("button", { name: "Fork" }).click();
    await vi.waitFor(() => expect(state.forkLatest).toHaveBeenCalledTimes(1));
    expect(state.forkLatest).toHaveBeenCalledWith(
      expect.objectContaining({
        environmentId: threadRef.environmentId,
        input: expect.objectContaining({
          sourceThreadId: threadRef.threadId,
          title: "Shared work fork",
        }),
      }),
    );
  });

  it("keeps the composer for a collaborator who can send", async () => {
    setup(CollaboratorId.make("collab:alice"), "write_content");
    await using screen = await renderGate();
    await expect.element(screen.getByRole("textbox", { name: "Composer" })).toBeVisible();
  });
});
