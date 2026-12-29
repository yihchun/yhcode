import { EnvironmentId, ProjectId } from "@t3tools/contracts/baseSchemas";
import type * as Atom from "effect/reactivity/Atom";
import { describe, expect, it, vi } from "vite-plus/test";
import { page, userEvent } from "vite-plus/test/browser";

import { render } from "../../test/render";
import { AppAtomRegistryProvider, appAtomRegistry } from "../rpc/atomRegistry";
import { onlyCollaboratorEnvironmentsAtom } from "../state/collaborators";
import { openCommandPalette } from "../commandPaletteBus";
import { useCommandPaletteStore } from "../commandPaletteStore";
import type { Project } from "../types";
import { CommandPalette } from "./CommandPaletteHost";

vi.mock("../state/collaborators", async (original) => {
  const actual = await original<typeof import("../state/collaborators")>();
  const { Atom } = await import("effect/reactivity");
  return { ...actual, onlyCollaboratorEnvironmentsAtom: Atom.make(false).pipe(Atom.keepAlive) };
});
vi.mock("../state/entities", async (original) => ({
  ...(await original<typeof import("../state/entities")>()),
  useProjects: (): ReadonlyArray<Project> => [
    {
      id: ProjectId.make("acme"),
      environmentId: EnvironmentId.make("host"),
      title: "Acme",
      workspaceRoot: "/work/acme",
      repositoryIdentity: null,
      defaultModelSelection: null,
      createdAt: "2026-03-01T00:00:00.000Z",
      updatedAt: "2026-03-01T00:00:00.000Z",
      scripts: [],
    },
  ],
  useVisibleThreadShells: () => [],
}));

// The mock above makes it writable.
const onlyCollaboratorAtom = onlyCollaboratorEnvironmentsAtom as Atom.Writable<boolean>;

const renderPalette = (onlyCollaborator: boolean) => {
  appAtomRegistry.set(onlyCollaboratorAtom, onlyCollaborator);
  return render(
    <AppAtomRegistryProvider>
      <CommandPalette>{null}</CommandPalette>
    </AppAtomRegistryProvider>,
  );
};

const OWNER_ONLY = ["Project settings", "Use YHcode in another app (MCP)"];

const optionName = (title: string) => new RegExp(title.replace(/[()]/g, "\\$&"));

async function search(query: string) {
  useCommandPaletteStore.setState(useCommandPaletteStore.getInitialState(), true);
  openCommandPalette({});
  const input = page.getByPlaceholder("Search commands, projects, and threads...");
  await expect.element(input).toHaveFocus();
  await userEvent.fill(input, query);
}

describe("CommandPalette for a collaborator", () => {
  it("offers the owner project settings and connecting another app", async () => {
    await using _screen = await renderPalette(false);
    for (const title of OWNER_ONLY) {
      await search(title);
      await expect.element(page.getByRole("option", { name: optionName(title) })).toBeVisible();
    }
  });

  it("offers a collaborator-only session neither, since the host refuses both", async () => {
    await using _screen = await renderPalette(true);
    for (const title of OWNER_ONLY) {
      await search(title);
      await expect
        .element(page.getByRole("option", { name: optionName(title) }))
        .not.toBeInTheDocument();
    }
  });
});
