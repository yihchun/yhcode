import { createMemoryHistory } from "@tanstack/react-router";
import { CollaboratorId } from "@t3tools/contracts";
import { DEFAULT_CLIENT_SETTINGS } from "@t3tools/contracts/settings";
import type * as Context from "effect/Context";
import { expect, it, vi } from "vite-plus/test";
import { page } from "vite-plus/test/browser";

import { AppRoot } from "~/AppRoot";
// The route loads ChatView lazily; its first transform would eat the test's timeout.
import "~/components/ChatView";
import { __resetServerAuthBootstrapForTests } from "~/environments/primary";
import { __setClientSettingsForTests } from "~/hooks/useSettings";
import { getRouter } from "~/router";
import {
  ENVIRONMENT_ID,
  installFakeEnvironment,
  threadWithHistory,
  type FakeDriver,
  type FakeThread,
} from "../../test/fakeEnvironment";
import { render } from "../../test/render";

// The socket is the only fake layer.
vi.mock("../../../../packages/client-runtime/src/connection/driver.ts", async (importOriginal) => {
  const [actual, { fakeDriver }, Layer] = await Promise.all([
    importOriginal<{ readonly ConnectionDriver: Context.Key<unknown, FakeDriver> }>(),
    import("../../test/fakeEnvironment"),
    import("effect/Layer"),
  ]);
  return { ...actual, layer: Layer.succeed(actual.ConnectionDriver, fakeDriver) };
});

vi.mock(import("~/rpc/requestLatencyState"), async (original) => ({
  ...(await original()),
  trackRpcRequestSent: () => {},
}));

const ALICE = {
  id: CollaboratorId.make("collab:alice"),
  name: "Alice Chen",
  initials: "AC",
};

async function openAsCollaborator(
  threads: ReadonlyArray<FakeThread>,
  path: string,
  options: Omit<NonNullable<Parameters<typeof installFakeEnvironment>[1]>, "collaborator"> = {},
) {
  // The page remembers who its session acts as, so it must read the collaborator afresh.
  __resetServerAuthBootstrapForTests();
  const environment = installFakeEnvironment(threads, { ...options, collaborator: ALICE });
  __setClientSettingsForTests({
    ...DEFAULT_CLIENT_SETTINGS,
    onboardingCompletedAt: "2026-01-01T00:00:00.000Z",
  });
  const router = getRouter(createMemoryHistory({ initialEntries: [path] }));
  await router.load();
  const app = await render(<AppRoot router={router} />, { router: false });
  return {
    [Symbol.asyncDispose]: async () => {
      await app[Symbol.asyncDispose]();
      environment[Symbol.dispose]();
      __resetServerAuthBootstrapForTests();
    },
  };
}

it("gives a read-only collaborator no reply or fork on responses", async () => {
  const thread = { ...threadWithHistory("watched", 1), threadAccess: "read" as const };
  await using _app = await openAsCollaborator([thread], `/${ENVIRONMENT_ID}/${thread.id}`);
  await expect.element(page.getByText("Answer 0 for watched.")).toBeVisible();
  await expect.element(page.getByText("Shared with you to read")).toBeVisible();
  expect(page.getByRole("button", { name: "Reply to this response" }).query()).toBeNull();
  expect(page.getByRole("button", { name: "Fork from this response" }).query()).toBeNull();
});

it("lets a Read and fork collaborator fork a response but not reply to it", async () => {
  const thread = { ...threadWithHistory("forkable", 1), threadAccess: "read_fork" as const };
  await using _app = await openAsCollaborator([thread], `/${ENVIRONMENT_ID}/${thread.id}`);
  await expect.element(page.getByText("Answer 0 for forkable.")).toBeVisible();
  await expect
    .element(page.getByRole("button", { name: "Fork from this response" }).first())
    .toBeInTheDocument();
  expect(page.getByRole("button", { name: "Reply to this response" }).query()).toBeNull();
});

it("lands a collaborator who cannot start threads on their shared threads, not a composer", async () => {
  const thread = { ...threadWithHistory("watched", 1), threadAccess: "read" as const };
  await using _app = await openAsCollaborator([thread], "/");
  await expect.element(page.getByText("Threads shared with you")).toBeVisible();
  expect(page.getByRole("button", { name: "Add project" }).query()).toBeNull();
  expect(page.getByRole("textbox").query()).toBeNull();
});

it("offers a collaborator no pull requests or issues, which are the owner's", async () => {
  const thread = { ...threadWithHistory("shared", 1), threadAccess: "write_content" as const };
  await using _app = await openAsCollaborator([thread], `/${ENVIRONMENT_ID}/${thread.id}`, {
    supportsIssues: true,
  });
  await expect.element(page.getByText("Answer 0 for shared.")).toBeVisible();
  // The phone-width sidebar is off-canvas, outside the accessibility tree.
  await vi.waitFor(() =>
    expect(document.querySelector('button[aria-label="Usage"]')).not.toBeNull(),
  );
  expect(document.querySelector('button[aria-label="Pull requests"]')).toBeNull();
  expect(document.querySelector('button[aria-label="Issues"]')).toBeNull();
});
