import {
  BearerConnectionProfile,
  BearerConnectionTarget,
  connectionCatalogDisplayUrl,
  connectionRoutes,
  entryWithRoutes,
  isLearned,
  mergeLearnedRoutes,
  RelayConnectionTarget,
  type ConnectionCatalogEntry,
  type EnvironmentPresentation,
} from "@t3tools/client-runtime/connection";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import * as Option from "effect/Option";
import * as AsyncResult from "effect/reactivity/AsyncResult";
import type { ReactNode } from "react";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vite-plus/test";

const { Children, harness } = vi.hoisted(() => ({
  Children: ({ children }: { children?: ReactNode }) => <>{children}</>,
  harness: {
    cloudEnabled: false,
    presentation: null as EnvironmentPresentation | null,
    serverConfig: null as unknown,
  },
}));

vi.mock("react-native", () => ({
  Platform: { OS: "ios" },
  View: Children,
  Pressable: ({
    children,
    onPress,
    accessibilityLabel,
  }: {
    children?: ReactNode;
    onPress?: () => void;
    accessibilityLabel?: string;
  }) => (
    <button type="button" aria-label={accessibilityLabel} onClick={() => onPress?.()}>
      {children}
    </button>
  ),
}));
vi.mock("@effect/atom-react", () => ({
  useAtomValue: (atom: { readonly kind?: string }) =>
    atom?.kind === "presentation" ? harness.presentation : harness.serverConfig,
}));
vi.mock("../cloud/publicConfig", () => ({
  hasCloudPublicConfig: () => harness.cloudEnabled,
}));
vi.mock("../../i18n/messages", () => ({
  m: (value: unknown) => String(value ?? ""),
}));
vi.mock("../../components/ui/Dialog", () => ({ alert: vi.fn() }));
vi.mock("../../components/ui/AppSymbol", () => ({ SymbolView: () => null }));
vi.mock("../../components/ui/AppText", () => ({
  AppText: ({ children }: { children?: ReactNode }) => <span>{children}</span>,
  AppTextInput: ({
    accessibilityLabel,
    value,
    onChangeText,
  }: {
    accessibilityLabel?: string;
    value?: string;
    onChangeText?: (value: string) => void;
  }) => (
    <input
      aria-label={accessibilityLabel}
      value={value ?? ""}
      onChange={(event) => onChangeText?.(event.currentTarget.value)}
    />
  ),
}));
vi.mock("../../components/EnvironmentMachineSymbol", () => ({
  EnvironmentMachineSymbol: () => null,
}));
vi.mock("../../components/ui/Button", () => ({
  Button: ({ label, onPress }: { label: string; onPress?: () => void }) => (
    <button type="button" onClick={() => onPress?.()}>
      {label}
    </button>
  ),
}));
vi.mock("../../components/ui/IconButton", () => ({ IconButton: () => null }));
vi.mock("../../components/ui/ThemedSwitch", () => ({ ThemedSwitch: () => null }));
vi.mock("../../state/server", () => ({
  serverEnvironment: {
    configValueAtom: () => ({ kind: "serverConfig" }),
  },
}));
vi.mock("../../state/presentation", () => ({
  environmentPresentations: {
    presentationAtom: () => ({ kind: "presentation" }),
  },
}));
vi.mock("./ConnectionDiagnosisDetails", () => ({
  ConnectionDiagnosisDetails: () => null,
  useConnectionDiagnosis: () => ({ diagnosis: null, state: { attempt: 0 } }),
}));
vi.mock("./ConnectionStatusDot", () => ({ ConnectionStatusDot: () => null }));
vi.mock("./ConnectionTraceId", () => ({ ConnectionTraceId: () => null }));
vi.mock("./environmentStatusText", () => ({ environmentStatusText: () => "Connected" }));

import { ConnectionEnvironmentRow } from "./ConnectionEnvironmentRow";
import type { ConnectedEnvironmentSummary } from "../../state/remote-runtime-types";

const makeSummary = (
  environmentId: EnvironmentId,
  displayUrl: string,
  isRelayManaged: boolean,
): ConnectedEnvironmentSummary => ({
  environmentId,
  environmentLabel: "Home Box",
  displayUrl,
  isEnabled: true,
  isPinned: false,
  isRelayManaged,
  connectionState: "connected",
  connectionError: null,
  connectionErrorTraceId: null,
});

it("prefills and saves the saved HTTPS route instead of a higher-priority learned LAN route, and hides the editor for relay-only entries without Connect", async () => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  const envId = EnvironmentId.make("env-rn-mixed");
  const savedTarget = new BearerConnectionTarget({
    environmentId: envId,
    label: "Home Box",
    connectionId: "bearer:saved",
  });
  const savedProfile = new BearerConnectionProfile({
    connectionId: "bearer:saved",
    environmentId: envId,
    label: "Home Box",
    httpBaseUrl: "https://box.example/",
    wsBaseUrl: "wss://box.example/",
  });
  const mixedEntry: ConnectionCatalogEntry = {
    target: savedTarget,
    profile: Option.some(savedProfile),
    alternateRoutes: [
      {
        target: new RelayConnectionTarget({ environmentId: envId, label: "Home Box" }),
        profile: Option.none(),
      },
    ],
    enabled: true,
  };
  const mergedMixed = mergeLearnedRoutes({
    entry: mixedEntry,
    activeRoute: { target: savedTarget, profile: Option.some(savedProfile) },
    reported: [{ httpBaseUrl: "https://192.168.1.42:3773/" }],
    allowInsecure: true,
  });
  expect(mergedMixed).not.toBeNull();
  const mixedWithLearnedLan = entryWithRoutes(mixedEntry, mergedMixed!);
  expect(isLearned(connectionRoutes(mixedWithLearnedLan)[0]!)).toBe(true);
  expect(connectionCatalogDisplayUrl(mixedWithLearnedLan)).toBe("https://192.168.1.42:3773/");

  const container = document.createElement("div");
  const root = createRoot(container);
  const onUpdate = vi.fn(async () => AsyncResult.success(undefined));
  const onToggle = vi.fn();

  try {
    // 1. Mixed saved HTTPS + relay + learned LAN with Connect disabled: edits https://box.example/
    harness.cloudEnabled = false;
    harness.presentation = { entry: mixedWithLearnedLan } as unknown as EnvironmentPresentation;
    act(() =>
      root.render(
        <ConnectionEnvironmentRow
          key="mixed-cloud-off"
          environment={makeSummary(envId, "https://192.168.1.42:3773/", true)}
          expanded
          onToggle={onToggle}
          onReconnect={vi.fn()}
          onRemove={vi.fn()}
          onSetEnabled={vi.fn()}
          onUpdate={onUpdate}
        />,
      ),
    );

    const urlInput = container.querySelector<HTMLInputElement>('input[aria-label="URL"]');
    expect(urlInput).not.toBeNull();
    expect(urlInput!.value).toBe("https://box.example/");
    expect(container.textContent).not.toContain("Managed by T3 Connect");
    expect(container.textContent).not.toContain("192.168.1.42");

    const saveButton = Array.from(container.querySelectorAll("button")).find((btn) =>
      btn.textContent?.includes("SAVE"),
    );
    expect(saveButton).toBeDefined();
    await act(async () => {
      saveButton!.click();
    });
    expect(onUpdate).toHaveBeenCalledWith(envId, { displayUrl: "https://box.example/" });

    // 2. Relay-only + learned LAN with Connect disabled: hides editor, Save, and Connect notice.
    const relayEnvId = EnvironmentId.make("env-rn-relay-only");
    const relayOnly: ConnectionCatalogEntry = {
      target: new RelayConnectionTarget({ environmentId: relayEnvId, label: "Relay Only" }),
      profile: Option.none(),
      enabled: true,
    };
    const mergedRelay = mergeLearnedRoutes({
      entry: relayOnly,
      activeRoute: { target: relayOnly.target, profile: Option.none() },
      reported: [{ httpBaseUrl: "https://192.168.1.42:3773/" }],
      allowInsecure: true,
    });
    expect(mergedRelay).not.toBeNull();
    harness.presentation = {
      entry: entryWithRoutes(relayOnly, mergedRelay!),
    } as unknown as EnvironmentPresentation;
    act(() =>
      root.render(
        <ConnectionEnvironmentRow
          key="relay-only-cloud-off"
          environment={makeSummary(relayEnvId, "https://192.168.1.42:3773/", true)}
          expanded
          onToggle={onToggle}
          onReconnect={vi.fn()}
          onRemove={vi.fn()}
          onSetEnabled={vi.fn()}
          onUpdate={onUpdate}
        />,
      ),
    );
    expect(container.querySelector('input[aria-label="URL"]')).toBeNull();
    expect(
      Array.from(container.querySelectorAll("button")).find((btn) =>
        btn.textContent?.includes("SAVE"),
      ),
    ).toBeUndefined();
    expect(container.textContent).not.toContain("Managed by T3 Connect");

    // 3. With Connect enabled: relay-managed entry shows Connect notice and hides URL editor.
    harness.cloudEnabled = true;
    harness.presentation = { entry: mixedWithLearnedLan } as unknown as EnvironmentPresentation;
    act(() =>
      root.render(
        <ConnectionEnvironmentRow
          key="mixed-cloud-on"
          environment={makeSummary(envId, "https://192.168.1.42:3773/", true)}
          expanded
          onToggle={onToggle}
          onReconnect={vi.fn()}
          onRemove={vi.fn()}
          onSetEnabled={vi.fn()}
          onUpdate={onUpdate}
        />,
      ),
    );
    expect(container.querySelector('input[aria-label="URL"]')).toBeNull();
    expect(container.textContent).toContain("Managed by T3 Connect");

    // 4. Direct-only saved HTTPS + learned LAN with Connect enabled: edits https://box.example/.
    const directOnlyEntry: ConnectionCatalogEntry = {
      target: savedTarget,
      profile: Option.some(savedProfile),
      enabled: true,
    };
    const mergedDirect = mergeLearnedRoutes({
      entry: directOnlyEntry,
      activeRoute: { target: savedTarget, profile: Option.some(savedProfile) },
      reported: [{ httpBaseUrl: "https://192.168.1.42:3773/" }],
      allowInsecure: true,
    });
    expect(mergedDirect).not.toBeNull();
    harness.presentation = {
      entry: entryWithRoutes(directOnlyEntry, mergedDirect!),
    } as unknown as EnvironmentPresentation;
    act(() =>
      root.render(
        <ConnectionEnvironmentRow
          key="direct-cloud-on"
          environment={makeSummary(envId, "https://192.168.1.42:3773/", false)}
          expanded
          onToggle={onToggle}
          onReconnect={vi.fn()}
          onRemove={vi.fn()}
          onSetEnabled={vi.fn()}
          onUpdate={onUpdate}
        />,
      ),
    );
    const directInput = container.querySelector<HTMLInputElement>('input[aria-label="URL"]');
    expect(directInput).not.toBeNull();
    expect(directInput!.value).toBe("https://box.example/");
    expect(container.textContent).not.toContain("192.168.1.42");
  } finally {
    act(() => root.unmount());
  }
});
