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

// Its own file: the app keeps one connection per page, and these need it refused from the start.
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

it("tells a collaborator on a shared thread that their access ended", async () => {
  const thread = { ...threadWithHistory("ended", 1), threadAccess: "write_content" as const };
  await using _app = await openAsCollaborator([thread], `/${ENVIRONMENT_ID}/${thread.id}`, {
    accessEnded: true,
  });
  await expect.element(page.getByText("Your access to Render scenarios ended")).toBeVisible();
  await expect
    .element(page.getByText(/Ask them for a new pairing link to get back in/))
    .toBeVisible();
  expect(page.getByRole("button", { name: "Reconnect" }).query()).toBeNull();
  expect(page.getByRole("button", { name: "Add project" }).query()).toBeNull();
});

it("tells a collaborator on the home screen that their access ended", async () => {
  const thread = { ...threadWithHistory("ended", 1), threadAccess: "write_content" as const };
  await using _app = await openAsCollaborator([thread], "/", { accessEnded: true });
  await expect.element(page.getByText("Your access to Render scenarios ended")).toBeVisible();
  expect(page.getByRole("button", { name: "Add project" }).query()).toBeNull();
});
