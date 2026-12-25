import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { EnvironmentId, ThreadId } from "@t3tools/contracts/baseSchemas";
import { describe, expect, it, vi } from "vite-plus/test";
import { page, userEvent } from "vite-plus/test/browser";

import "~/index.css";
import { render } from "../../../test/render";

const threadRef = { environmentId: EnvironmentId.make("host"), threadId: ThreadId.make("shared") };
const ALICE = CollaboratorId.make("collab:alice");
const BOB = CollaboratorId.make("collab:bob");
const CAROL = CollaboratorId.make("collab:carol");

const state = vi.hoisted(() => ({
  calls: [] as Array<{ readonly command: string; readonly target: unknown }>,
  shares: [] as Array<{ collaboratorId: string; access: string }>,
}));

const collaborator = (id: string, name: string, initials: string, defaultAccess: string) => ({
  id,
  name,
  initials,
  defaultAccess,
  createdAt: "2026-12-01T00:00:00.000Z",
  updatedAt: "2026-12-01T00:00:00.000Z",
});

vi.mock(import("~/state/collaborators"), async (original) => ({
  ...(await original()),
  collaboratorEnvironment: {
    threadShares: () => "shares",
    list: () => "list",
    setShare: { command: "set" },
    removeShare: { command: "remove" },
  } as never,
}));
vi.mock(import("~/state/presentation"), async (original) => {
  const { Atom } = await import("effect/reactivity");
  const actual = await original();
  return {
    ...actual,
    environmentPresentations: {
      ...actual.environmentPresentations,
      serverConfigsAtom: Atom.make(
        new Map([["host", { settings: { enabledShareAccessLevels: ["read", "read_fork"] } }]]),
      ) as never,
    },
  };
});
vi.mock(import("~/state/query"), async (original) => ({
  ...(await original()),
  useEnvironmentQuery: ((atom: string) => ({
    data:
      atom === "list"
        ? {
            collaborators: [
              collaborator("collab:alice", "Alice Adams", "AA", "write_content"),
              collaborator("collab:bob", "Bob Brown", "BB", "read_fork"),
              {
                ...collaborator("collab:carol", "Carol Cole", "CC", "read"),
                revokedAt: "2026-12-02T00:00:00.000Z",
              },
            ],
          }
        : {
            threadId: "shared",
            collaboration:
              state.shares.length === 0
                ? null
                : {
                    kind: "collaboration",
                    shares: state.shares.map((share) => ({
                      ...share,
                      grantedAt: "2026-12-01T00:00:00.000Z",
                      updatedAt: "2026-12-01T00:00:00.000Z",
                    })),
                  },
          },
    error: null,
    isPending: false,
  })) as never,
}));
vi.mock(import("~/state/use-atom-command"), async (original) => {
  const { AsyncResult } = await import("effect/reactivity");
  return {
    ...(await original()),
    useAtomCommand: ((command: { readonly command: string }) => async (target: unknown) => {
      state.calls.push({ command: command.command, target });
      return AsyncResult.success({ threadId: "shared", collaboration: null });
    }) as never,
  };
});

import { ThreadShareDialog } from "./ThreadShareDialog";

function reset() {
  state.calls = [];
  state.shares = [];
}

const calls = (command: string) => state.calls.filter((call) => call.command === command);

describe("ThreadShareDialog", () => {
  it("shares with the chosen person at an enabled level and warns that forking runs agents", async () => {
    reset();
    await using _screen = await render(
      <ThreadShareDialog threadRef={threadRef} onClose={() => {}} />,
    );
    // Alice's default (Send messages) is turned off on this host, so the first enabled level wins.
    await expect
      .element(page.getByRole("combobox", { name: "Access" }))
      .toHaveTextContent("Read only");
    await page.getByRole("combobox", { name: "Collaborator" }).click();
    await page.getByRole("option", { name: "Bob Brown" }).click();
    await expect
      .element(page.getByRole("combobox", { name: "Access" }))
      .toHaveTextContent("Read and fork");
    await expect.element(page.getByText(/they are guardrails, not protection/)).toBeVisible();
    await page.getByRole("button", { name: "Share", exact: true }).click();
    await vi.waitFor(() => expect(calls("set")).toHaveLength(1));
    expect(calls("set")[0]?.target).toEqual({
      environmentId: threadRef.environmentId,
      input: { threadId: threadRef.threadId, collaboratorId: BOB, access: "read_fork" },
    });
  });

  it("lists who has access, keeps a level the host turned off, and removes a share", async () => {
    reset();
    state.shares = [{ collaboratorId: ALICE, access: "write_content" }];
    await using _screen = await render(
      <ThreadShareDialog threadRef={threadRef} onClose={() => {}} />,
    );
    const row = page.getByTestId("thread-share-row");
    await expect.element(row.getByText("Alice Adams")).toBeVisible();
    await expect
      .element(page.getByRole("combobox", { name: "Access for Alice Adams" }))
      .toHaveTextContent("Send messages");
    await page.getByRole("button", { name: "Remove" }).click();
    await vi.waitFor(() => expect(calls("remove")).toHaveLength(1));
    expect(calls("remove")[0]?.target).toEqual({
      environmentId: threadRef.environmentId,
      input: { threadId: threadRef.threadId, collaboratorId: ALICE },
    });
  });

  it("names a revoked person still in the shares, offers only removing them, and not sharing again", async () => {
    reset();
    state.shares = [{ collaboratorId: CAROL, access: "read_fork" }];
    await using _screen = await render(
      <ThreadShareDialog threadRef={threadRef} onClose={() => {}} />,
    );
    const row = page.getByTestId("thread-share-row");
    await expect.element(row.getByText("Carol Cole")).toBeVisible();
    await expect.element(row.getByText("No longer a collaborator")).toBeVisible();
    expect(page.getByRole("combobox", { name: "Access for Carol Cole" }).elements()).toHaveLength(
      0,
    );
    // A revoked person runs nothing, so their old level raises no warning.
    await expect
      .element(page.getByText(/they are guardrails, not protection/))
      .not.toBeInTheDocument();
    await page.getByRole("combobox", { name: "Collaborator" }).click();
    expect(page.getByRole("option", { name: "Carol Cole" }).elements()).toHaveLength(0);
    await userEvent.keyboard("{Escape}");
    await page.getByRole("button", { name: "Remove" }).click();
    await vi.waitFor(() => expect(calls("remove")).toHaveLength(1));
    expect(calls("remove")[0]?.target).toEqual({
      environmentId: threadRef.environmentId,
      input: { threadId: threadRef.threadId, collaboratorId: CAROL },
    });
  });
});
