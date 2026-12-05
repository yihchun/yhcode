import { RegistryContext, RegistryProvider } from "@effect/atom-react";
import {
  EnvironmentId,
  type T3ExportResult,
  type T3ImportResult,
  type T3ImportStatus,
} from "@t3tools/contracts";
import { Atom, AtomRegistry } from "effect/reactivity";
import type { ReactNode } from "react";
import { expect, it, vi } from "vite-plus/test";
import { page, userEvent } from "vite-plus/test/browser";

import "~/index.css";
import { act, render } from "../../../test/render";

const state = vi.hoisted(() => ({
  envId: "env-local",
  scopeKind: "all" as "all" | "environment" | "project",
  t3Migration: true,
  canExport: true,
  canImport: true,
  importStatus: null as T3ImportStatus | null,
  connectedIds: null as unknown,
  exportToT3: vi.fn(),
  importFromT3: vi.fn(),
  completeOnboarding: vi.fn().mockResolvedValue(undefined),
}));

const envId = EnvironmentId.make(state.envId);

vi.mock(import("../../onboarding/firstRun"), async (original) => ({
  ...(await original()),
  completeOnboarding: state.completeOnboarding,
}));

vi.mock(import("../../state/environments"), async (original) => {
  const actual = await original();
  const { useAtomValue } = await import("@effect/atom-react");
  const { Atom } = await import("effect/reactivity");
  const { EnvironmentId } = await import("@t3tools/contracts");
  const connectedIds = Atom.make<ReadonlyArray<EnvironmentId>>([EnvironmentId.make(state.envId)]);
  state.connectedIds = connectedIds;
  return {
    ...actual,
    useConnectedEnvironmentIds: () => useAtomValue(connectedIds),
  };
});

vi.mock(import("../../state/server"), async (original) => {
  const actual = await original();
  const Effect = await import("effect/Effect");
  const { Atom: At } = await import("effect/reactivity");
  const statusAtom = At.make(
    Effect.suspend(() =>
      state.importStatus === null ? Effect.never : Effect.succeed(state.importStatus),
    ),
  );
  const configAtom = At.make(() => ({
    environment: {
      capabilities: {
        t3Migration: state.t3Migration,
      },
    },
  }));
  const exportPermAtom = At.make(() => state.canExport);
  const importPermAtom = At.make(() => state.canImport);
  return {
    ...actual,
    serverEnvironment: {
      ...actual.serverEnvironment,
      configValueAtom: (() => configAtom) as never,
      t3ImportStatus: (() => statusAtom) as never,
      exportToT3: {
        ...actual.serverEnvironment.exportToT3,
        permissionAtom: () => exportPermAtom,
      },
      importFromT3: {
        ...actual.serverEnvironment.importFromT3,
        permissionAtom: () => importPermAtom,
      },
    },
  };
});

vi.mock(import("../../state/use-atom-command"), async (original) => ({
  ...(await original()),
  useAtomCommand: ((command: unknown) => {
    if (command === serverEnvironment.importFromT3) return state.importFromT3;
    return state.exportToT3;
  }) as never,
}));

vi.mock(import("./SettingsScopeContext"), async (original) => ({
  ...(await original()),
  useSettingsScope: (() => {
    const environment = {
      environmentId: envId,
      label: "This Mac",
      serverConfig: {
        environment: {
          capabilities: {
            t3Migration: state.t3Migration,
          },
        },
      },
    };
    return {
      scope:
        state.scopeKind === "project"
          ? { kind: "project", projectKey: "p" }
          : { kind: state.scopeKind, environmentIds: [envId] },
      environment,
      environments: [environment],
      connectedEnvironments: [environment],
      targets: [],
      target: null,
    };
  }) as never,
}));

vi.mock(import("./settingsLayout"), async (original) => ({
  ...(await original()),
  SettingsSection: (({ title, children }: { title: ReactNode; children: ReactNode }) => (
    <section>
      <h2>{title}</h2>
      {children}
    </section>
  )) as never,
  SettingsRow: (({
    title,
    description,
    control,
    children,
  }: {
    title: ReactNode;
    description?: ReactNode;
    control?: ReactNode;
    children?: ReactNode;
  }) => (
    <div>
      <h3>{title}</h3>
      <div>{description}</div>
      <div>{control}</div>
      {children}
    </div>
  )) as never,
}));

vi.mock(import("../ui/toast"), async (original) => {
  const actual = await original();
  return { ...actual, toastManager: { ...actual.toastManager, add: vi.fn() } };
});

import { serverEnvironment } from "../../state/server";
import { T3MigrationWelcomeSection } from "../onboarding/T3MigrationWelcomeSection";
import { T3MigrationSettings } from "./T3MigrationSettings";

function resetState() {
  state.scopeKind = "all";
  state.t3Migration = true;
  state.canExport = true;
  state.canImport = true;
  state.importStatus = {
    available: true,
    sourceStateDir: "/Users/test/.t3/userdata",
    projectCount: 3,
    threadCount: 11,
    databaseBytes: 2 * 1024 * 1024,
    targetHasData: false,
    canRestart: true,
    importCommand: "yhcode migrate from-t3 --base-dir /Users/test/.yhcode",
  };
  state.exportToT3.mockReset();
  state.importFromT3.mockReset();
  state.completeOnboarding.mockClear();
}

it("exports YHcode back to T3 Code with a scoped folder name and displays the exported folder path", async () => {
  resetState();
  const exportResult: T3ExportResult = {
    exportDir: "/Users/test/.yhcode/exports/my-backup",
    projectCount: 2,
    threadCount: 5,
    migrationHead: 129,
    copiedItems: ["statev2.sqlite", "settings.json"],
  };
  state.exportToT3.mockResolvedValue({ _tag: "Success", value: exportResult });

  await using screen = await render(
    <RegistryProvider>
      <T3MigrationSettings />
    </RegistryProvider>,
  );

  const folderInput = page.getByLabelText("Export folder name for T3 Code");
  await userEvent.fill(folderInput, "my-backup");
  await userEvent.click(page.getByRole("button", { name: "Export for T3 Code" }));

  expect(state.exportToT3).toHaveBeenCalledWith({
    environmentId: envId,
    input: { folderName: "my-backup" },
  });
  await expect.element(page.getByText("/Users/test/.yhcode/exports/my-backup")).toBeVisible();
  expect(screen.container.textContent).toContain("RESTORE_TO_T3CODE.txt");
});

it("confirms and starts a T3 Code migration from Settings and clears Restarting after reconnect", async () => {
  resetState();
  const registry = AtomRegistry.make();
  const connectedAtom = state.connectedIds as Atom.Writable<ReadonlyArray<EnvironmentId>>;
  registry.set(connectedAtom, [envId]);
  const importResult: T3ImportResult = {
    restarting: true,
    projectCount: 3,
    threadCount: 11,
    copiedItems: ["statev2.sqlite"],
  };
  state.importFromT3.mockResolvedValue({ _tag: "Success", value: importResult });

  await using _screen = await render(
    <RegistryContext.Provider value={registry}>
      <T3MigrationSettings />
    </RegistryContext.Provider>,
  );

  await userEvent.click(page.getByRole("button", { name: "Migrate from T3 Code" }));
  await expect.element(page.getByText("Replace YHcode data with T3 Code snapshot?")).toBeVisible();
  await userEvent.click(page.getByRole("button", { name: "Restart and migrate" }));

  expect(state.importFromT3).toHaveBeenCalledWith({
    environmentId: envId,
    input: { overwrite: true },
  });
  await expect.element(page.getByRole("button", { name: "Restarting…" })).toBeDisabled();

  // Disconnect then reconnect resets the button label cleanly.
  await act(() => {
    registry.set(connectedAtom, []);
  });
  await act(() => {
    registry.set(connectedAtom, [envId]);
  });
  await expect.element(page.getByRole("button", { name: "Migrate from T3 Code" })).toBeEnabled();
  registry.dispose();
});

it("hides migration settings when capability or permissions are absent", async () => {
  resetState();
  state.canExport = false;
  state.canImport = false;
  await using screen = await render(
    <RegistryProvider>
      <T3MigrationSettings />
    </RegistryProvider>,
  );
  expect(screen.container.textContent).toBe("");

  state.canExport = true;
  state.canImport = true;
  state.t3Migration = false;
  await using screen2 = await render(
    <RegistryProvider>
      <T3MigrationSettings />
    </RegistryProvider>,
  );
  expect(screen2.container.textContent).toBe("");
});

it("offers first-run T3 Code migration with overwrite: false and completes onboarding only after verified apply on reconnect", async () => {
  resetState();
  const registry = AtomRegistry.make();
  const connectedAtom = state.connectedIds as Atom.Writable<ReadonlyArray<EnvironmentId>>;
  registry.set(connectedAtom, [envId]);
  let resolveImport!: (value: { _tag: "Success"; value: T3ImportResult }) => void;
  state.importFromT3.mockImplementation(
    () =>
      new Promise((resolve) => {
        resolveImport = resolve;
      }),
  );

  const onMigrated = vi.fn();
  await using screen = await render(
    <RegistryContext.Provider value={registry}>
      <T3MigrationWelcomeSection environmentId={envId} isPrimary={true} onMigrated={onMigrated} />
    </RegistryContext.Provider>,
  );

  await expect.element(page.getByText("Migrate your existing T3 Code data")).toBeVisible();
  expect(screen.container.textContent).toContain("3 projects");
  expect(screen.container.textContent).toContain("11 threads");

  await userEvent.click(page.getByRole("button", { name: "Migrate from T3 Code" }));
  await expect.element(page.getByText("Migrate from T3 Code?")).toBeVisible();
  await userEvent.click(page.getByRole("button", { name: "Restart and migrate" }));

  // Transient disconnect while staging RPC is still in flight must NOT trigger onMigrated or completeOnboarding.
  await act(() => {
    registry.set(connectedAtom, []);
  });
  await act(() => {
    registry.set(connectedAtom, [envId]);
  });
  expect(state.completeOnboarding).not.toHaveBeenCalled();
  expect(onMigrated).not.toHaveBeenCalled();

  await act(async () => {
    resolveImport({
      _tag: "Success",
      value: {
        restarting: true,
        projectCount: 3,
        threadCount: 11,
        copiedItems: ["statev2.sqlite"],
      },
    });
  });

  expect(state.importFromT3).toHaveBeenCalledWith({
    environmentId: envId,
    input: { overwrite: false },
  });
  // Staging RPC success alone must NOT mark onboarding complete before restart applies.
  expect(state.completeOnboarding).not.toHaveBeenCalled();
  expect(onMigrated).not.toHaveBeenCalled();

  // First simulate a failed apply reported after restart: stays on WelcomePage without dismissing onboarding.
  state.importStatus = {
    ...state.importStatus!,
    targetHasData: false,
    lastFailure: "Simulated apply failure on restart",
  };
  await act(() => {
    registry.set(connectedAtom, []);
  });
  await act(() => {
    registry.set(connectedAtom, [envId]);
  });
  expect(state.completeOnboarding).not.toHaveBeenCalled();
  expect(onMigrated).not.toHaveBeenCalled();
  await expect.element(page.getByRole("button", { name: "Migrate from T3 Code" })).toBeEnabled();

  // Now retry and verify post-reconnect success (targetHasData: true, no lastFailure) finalizes onboarding.
  state.importFromT3.mockResolvedValue({
    _tag: "Success",
    value: {
      restarting: true,
      projectCount: 3,
      threadCount: 11,
      copiedItems: ["statev2.sqlite"],
    },
  });
  await userEvent.click(page.getByRole("button", { name: "Migrate from T3 Code" }));
  await userEvent.click(page.getByRole("button", { name: "Restart and migrate" }));
  const { lastFailure: _omitFailure, ...clearedStatus } = state.importStatus!;
  state.importStatus = {
    ...clearedStatus,
    targetHasData: true,
  };
  await act(() => {
    registry.set(connectedAtom, []);
  });
  await act(() => {
    registry.set(connectedAtom, [envId]);
  });
  await vi.waitFor(() => {
    expect(state.completeOnboarding).toHaveBeenCalledTimes(1);
    expect(onMigrated).toHaveBeenCalledTimes(1);
  });
  registry.dispose();
});

it("hides first-run WelcomePage migration when target already has data or source is empty", async () => {
  resetState();
  state.importStatus = { ...state.importStatus!, targetHasData: true };
  await using screen = await render(
    <RegistryProvider>
      <T3MigrationWelcomeSection environmentId={envId} isPrimary={true} />
    </RegistryProvider>,
  );
  expect(screen.container.textContent).toBe("");

  state.importStatus = {
    ...state.importStatus!,
    targetHasData: false,
    projectCount: 0,
    threadCount: 0,
  };
  await using screen2 = await render(
    <RegistryProvider>
      <T3MigrationWelcomeSection environmentId={envId} isPrimary={true} />
    </RegistryProvider>,
  );
  expect(screen2.container.textContent).toBe("");
});

it("lets the user skip first-run T3 Code migration on WelcomePage", async () => {
  resetState();
  await using screen = await render(
    <RegistryProvider>
      <T3MigrationWelcomeSection environmentId={envId} isPrimary={true} />
    </RegistryProvider>,
  );

  await expect.element(page.getByText("Migrate your existing T3 Code data")).toBeVisible();
  await userEvent.click(page.getByRole("button", { name: "Skip" }));
  expect(screen.container.textContent).toBe("");
});
