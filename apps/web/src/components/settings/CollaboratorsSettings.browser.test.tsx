import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { describe, expect, it, vi } from "vite-plus/test";
import { page } from "vite-plus/test/browser";

import "~/index.css";
import { render } from "../../../test/render";

const environmentId = EnvironmentId.make("host");
const ALICE = CollaboratorId.make("collab:alice");

const state = vi.hoisted(() => ({
  calls: [] as Array<{ readonly command: string; readonly target: unknown }>,
  confirm: true,
  sharingEnabled: true,
  viewer: null as string | null,
}));

vi.mock(import("~/state/collaborators"), async (original) => {
  const { Atom } = await import("effect/reactivity");
  return {
    ...(await original()),
    collaboratorEnvironment: {
      viewer: () => Atom.make(state.viewer),
      canList: () => Atom.make(true),
      list: () => null,
      create: { command: "create" },
      update: { command: "update" },
      revoke: { command: "revoke" },
    } as never,
  };
});
vi.mock(import("~/state/presentation"), async (original) => {
  const { Atom } = await import("effect/reactivity");
  const actual = await original();
  return {
    ...actual,
    environmentPresentations: {
      ...actual.environmentPresentations,
      serverConfigsAtom: Atom.make(
        new Map([
          [
            "host",
            {
              settings: {
                collaboratorSharingEnabled: state.sharingEnabled,
                enabledShareAccessLevels: ["read", "read_fork", "write_content", "write_full"],
                ownerDisplayName: "Theo Browne",
                ownerInitials: null,
              },
            },
          ],
        ]),
      ) as never,
    },
  };
});
vi.mock(import("~/state/query"), async (original) => ({
  ...(await original()),
  useEnvironmentQuery: (() => ({
    data: {
      collaborators: [
        {
          id: "collab:alice",
          name: "Alice Adams",
          initials: "AA",
          defaultAccess: "write_content",
          createdAt: "2026-12-01T00:00:00.000Z",
          updatedAt: "2026-12-01T00:00:00.000Z",
          activeSessionCount: 1,
        },
      ],
    },
    error: null,
    isPending: false,
  })) as never,
}));
vi.mock(import("~/state/server"), async (original) => {
  const actual = await original();
  return {
    ...actual,
    serverEnvironment: {
      ...actual.serverEnvironment,
      updateSettings: { command: "settings" } as never,
    },
  };
});
vi.mock(import("~/state/auth"), async (original) => ({
  ...(await original()),
  authEnvironment: { createPairingCredential: { command: "pair" } } as never,
}));
vi.mock(import("~/state/use-atom-command"), async (original) => {
  const { AsyncResult: R } = await import("effect/reactivity");
  return {
    ...(await original()),
    useAtomCommand: ((command: { readonly command: string }) => async (target: unknown) => {
      state.calls.push({ command: command.command, target });
      return R.success(
        command.command === "pair"
          ? { id: "link", credential: "PAIRCODE", expiresAt: new Date() }
          : { collaborator: {} },
      );
    }) as never,
  };
});
vi.mock(import("~/localApi"), async (original) => ({
  ...(await original()),
  ensureLocalApi: (() => ({ dialogs: { confirm: async () => state.confirm } })) as never,
}));

import { CollaboratorsSettings } from "./CollaboratorsSettings";

const calls = (command: string) => state.calls.filter((call) => call.command === command);

function reset() {
  state.calls = [];
  state.confirm = true;
  state.viewer = null;
}

const renderSection = (onPairingLinkCreated = vi.fn()) =>
  render(
    <CollaboratorsSettings
      environmentId={environmentId}
      canWriteAccess
      onPairingLinkCreated={onPairingLinkCreated}
    />,
  );

describe("CollaboratorsSettings", () => {
  it("says plainly that only Read only is a security boundary", async () => {
    reset();
    await using screen = await renderSection();
    await expect.element(screen.getByText("Only Read only is a security boundary")).toBeVisible();
    await expect.element(screen.getByText("Alice Adams")).toBeVisible();
  });

  it("is absent on a collaborator's own session", async () => {
    reset();
    state.viewer = ALICE;
    await using screen = await renderSection();
    expect(screen.getByText("Only Read only is a security boundary").query()).toBeNull();
  });

  it("adds a collaborator", async () => {
    reset();
    await using screen = await renderSection();
    await screen.getByRole("button", { name: "Add collaborator" }).click();
    await page.getByRole("textbox", { name: "Name" }).fill("Bob Brown");
    await page.getByRole("button", { name: "Add", exact: true }).click();
    await vi.waitFor(() => expect(calls("create")).toHaveLength(1));
    expect(calls("create")[0]?.target).toEqual({
      environmentId,
      input: { name: "Bob Brown", defaultAccess: "read" },
    });
  });

  it("edits a collaborator and clears their ceiling", async () => {
    reset();
    await using screen = await renderSection();
    await screen.getByRole("button", { name: "Edit" }).click();
    await page.getByRole("textbox", { name: "Name" }).fill("Alice A.");
    await page.getByRole("button", { name: "Save" }).click();
    await vi.waitFor(() => expect(calls("update")).toHaveLength(1));
    expect(calls("update")[0]?.target).toEqual({
      environmentId,
      input: {
        collaboratorId: ALICE,
        name: "Alice A.",
        initials: "AA",
        defaultAccess: "write_content",
        runtimeModeCeiling: null,
      },
    });
  });

  it("issues a read-only pairing link bound to the collaborator", async () => {
    reset();
    const onPairingLinkCreated = vi.fn();
    await using screen = await renderSection(onPairingLinkCreated);
    await screen.getByRole("button", { name: "Invite" }).click();
    await page.getByRole("menuitem", { name: "Read-only pairing link" }).click();
    await vi.waitFor(() => expect(onPairingLinkCreated).toHaveBeenCalledTimes(1));
    expect(calls("pair")[0]?.target).toEqual({
      environmentId,
      input: { label: "Alice Adams", collaboratorId: ALICE, collaboratorProfile: "read-only" },
    });
  });

  it("revokes only after the owner confirms", async () => {
    reset();
    state.confirm = false;
    await using screen = await renderSection();
    await screen.getByRole("button", { name: "Revoke" }).click();
    expect(calls("revoke")).toHaveLength(0);
    state.confirm = true;
    await screen.getByRole("button", { name: "Revoke" }).click();
    await vi.waitFor(() => expect(calls("revoke")).toHaveLength(1));
    expect(calls("revoke")[0]?.target).toEqual({ environmentId, input: { collaboratorId: ALICE } });
  });

  it("never lets the owner turn off the last Share dialog level", async () => {
    reset();
    await using screen = await renderSection();
    await screen.getByRole("checkbox", { name: /Full access/ }).click();
    await vi.waitFor(() => expect(calls("settings")).toHaveLength(1));
    expect(calls("settings")[0]?.target).toEqual({
      environmentId,
      input: { patch: { enabledShareAccessLevels: ["read", "read_fork", "write_content"] } },
    });
  });
});
