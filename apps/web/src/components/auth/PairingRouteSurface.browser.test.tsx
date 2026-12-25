import * as AsyncResult from "effect/reactivity/AsyncResult";
import { expect, it, vi } from "vite-plus/test";

import { render } from "../../../test/render";

const state = vi.hoisted(() => ({ connect: vi.fn() }));

vi.mock("../../connection/onboarding", () => ({ connectPairing: {} }));
vi.mock("../../state/use-atom-command", () => ({ useAtomCommand: () => state.connect }));
vi.mock("../../environments/primary", () => ({
  peekPairingTokenFromUrl: () => null,
  stripPairingTokenFromUrl: () => undefined,
  submitServerAuthCredential: () => Promise.resolve(),
}));
vi.mock("../../hostedPairing", () => ({
  readHostedPairingRequest: () => ({ host: "backend.example.com", token: "one-time", label: "" }),
}));

import { HostedPairingRouteSurface, PairingRouteSurface } from "./PairingRouteSurface";

const LOOPBACK_AUTH = {
  policy: "loopback-browser",
  bootstrapMethods: ["one-time-token"],
  sessionMethods: ["browser-session-cookie"],
  sessionCookieName: "t3_session",
} as const;

it("sends a link's pairing token only after the user confirms the backend", async () => {
  state.connect.mockReset();
  state.connect.mockResolvedValue(AsyncResult.success(undefined));
  await using screen = await render(<HostedPairingRouteSurface />);

  await expect.element(screen.getByText("https://backend.example.com")).toBeVisible();
  expect(state.connect).not.toHaveBeenCalled();

  await screen.getByRole("button", { name: "Add backend" }).click();
  await vi.waitFor(() =>
    expect(state.connect).toHaveBeenCalledExactlyOnceWith({
      host: "backend.example.com",
      pairingCode: "one-time",
    }),
  );
});

it("tells a collaborator their access ended and still takes a new pairing link", async () => {
  await using screen = await render(
    <PairingRouteSurface auth={LOOPBACK_AUTH} onAuthenticated={() => {}} accessEnded />,
  );

  await expect.element(screen.getByText("Your access to this environment ended")).toBeVisible();
  await expect
    .element(screen.getByText(/Ask them for a new pairing link to get back in/))
    .toBeVisible();
  await expect.element(screen.getByLabelText("Pairing token")).toBeEnabled();
});

it("says nothing about ended access to a browser that never paired", async () => {
  await using screen = await render(
    <PairingRouteSurface auth={LOOPBACK_AUTH} onAuthenticated={() => {}} />,
  );

  await expect.element(screen.getByLabelText("Pairing token")).toBeVisible();
  expect(screen.getByText("Your access to this environment ended").query()).toBeNull();
});
