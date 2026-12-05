import { RegistryProvider } from "@effect/atom-react";
import {
  EnvironmentId,
  type T3ExportResult,
  type T3ImportResult,
  type T3ImportStatus,
} from "@t3tools/contracts";
import { AsyncResult, Atom } from "effect/reactivity";
import type { ReactNode } from "react";
import { expect, it, vi } from "vite-plus/test";
import { page, userEvent } from "vite-plus/test/browser";

import "~/index.css";
import { render } from "../../../test/render";

const envId = EnvironmentId.make("env-local");

const state = vi.hoisted(() => ({
  scopeKind: "all" as "all" | "environment" | "project",
  t3Migration: true,
  canMaintain: true,
  importStatus: null as T3ImportStatus | null,
  exportToT3: vi.fn(),
  importFromT3: vi.fn(),
}));

vi.mock(import("../../state/server"), async (original) => {
  const actual = await original();
  return {
    ...actual,
    serverEnvironment: {
      ...actual.serverEnvironment,
      configValueAtom: (() =>
        Atom.make(() => ({
          environment: {
            capabilities: {
              t3Migration: state.t3Migration,
            },
          },
        }))) as never,
      t3ImportStatus: (() =>
        Atom.make(() =>
          state.importStatus === null
            ? AsyncResult.initial<T3ImportStatus, Error>()
            : AsyncResult.success<T3ImportStatus, Error>(state.importStatus),
        )) as never,
      exportToT3: {
        ...actual.serverEnvironment.exportToT3,
        permissionAtom: () => Atom.make(() => state.canMaintain),
      },
      importFromT3: {
        ...actual.serverEnvironment.importFromT3,
        permissionAtom: () => Atom.make(() => state.canMaintain),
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
  state.canMaintain = true;
  state.importStatus = {
    available: true,
    sourceStateDir: "/Users/test/.t3/userdata",
    projectCount: 3,
    threadCount: 11,
    databaseBytes: 2 * 1024 * 1024,
    canRestart: true,
    importCommand: "yhcode migrate from-t3 --base-dir /Users/test/.yhcode",
  };
  state.exportToT3.mockReset();
  state.importFromT3.mockReset();
}

it("exports YHcode back to T3 Code and displays the exported folder path", async () => {
  resetState();
  const exportResult: T3ExportResult = {
    exportDir: "/Users/test/Desktop/t3-backup",
    projectCount: 2,
    threadCount: 5,
    migrationHead: 42,
    copiedItems: ["statev2.sqlite", "settings.json"],
  };
  state.exportToT3.mockResolvedValue({ _tag: "Success", value: exportResult });

  await using screen = await render(
    <RegistryProvider>
      <T3MigrationSettings />
    </RegistryProvider>,
  );

  const folderInput = page.getByLabelText("Export folder for T3 Code");
  await userEvent.fill(folderInput, "~/Desktop/t3-backup");
  await userEvent.click(page.getByRole("button", { name: "Export for T3 Code" }));

  expect(state.exportToT3).toHaveBeenCalledWith({
    environmentId: envId,
    input: { destinationDir: "~/Desktop/t3-backup" },
  });
  await expect.element(page.getByText("/Users/test/Desktop/t3-backup")).toBeVisible();
  expect(screen.container.textContent).toContain("RESTORE_TO_T3CODE.txt");
});

it("confirms and starts a T3 Code migration from Settings", async () => {
  resetState();
  const importResult: T3ImportResult = {
    restarting: true,
    projectCount: 3,
    threadCount: 11,
    copiedItems: ["statev2.sqlite"],
  };
  state.importFromT3.mockResolvedValue({ _tag: "Success", value: importResult });

  await using _screen = await render(
    <RegistryProvider>
      <T3MigrationSettings />
    </RegistryProvider>,
  );

  await userEvent.click(page.getByRole("button", { name: "Migrate from T3 Code" }));
  await expect.element(page.getByText("Replace YHcode data with T3 Code snapshot?")).toBeVisible();
  await userEvent.click(page.getByRole("button", { name: "Restart and migrate" }));

  expect(state.importFromT3).toHaveBeenCalledWith({
    environmentId: envId,
    input: { overwrite: true },
  });
});

it("hides migration settings when capability or permission is absent", async () => {
  resetState();
  state.canMaintain = false;
  await using screen = await render(
    <RegistryProvider>
      <T3MigrationSettings />
    </RegistryProvider>,
  );
  expect(screen.container.textContent).toBe("");

  state.canMaintain = true;
  state.t3Migration = false;
  await using screen2 = await render(
    <RegistryProvider>
      <T3MigrationSettings />
    </RegistryProvider>,
  );
  expect(screen2.container.textContent).toBe("");
});

it("offers first-run T3 Code migration on WelcomePage and lets the user confirm or skip", async () => {
  resetState();
  state.importFromT3.mockResolvedValue({
    _tag: "Success",
    value: {
      restarting: true,
      projectCount: 3,
      threadCount: 11,
      copiedItems: ["statev2.sqlite"],
    },
  });

  const onMigrated = vi.fn();
  await using screen = await render(
    <RegistryProvider>
      <T3MigrationWelcomeSection environmentId={envId} isPrimary={true} onMigrated={onMigrated} />
    </RegistryProvider>,
  );

  await expect.element(page.getByText("Migrate your existing T3 Code data")).toBeVisible();
  expect(screen.container.textContent).toContain("3 projects");
  expect(screen.container.textContent).toContain("11 threads");

  await userEvent.click(page.getByRole("button", { name: "Migrate from T3 Code" }));
  await expect.element(page.getByText("Migrate from T3 Code?")).toBeVisible();
  await userEvent.click(page.getByRole("button", { name: "Restart and migrate" }));

  expect(state.importFromT3).toHaveBeenCalledWith({
    environmentId: envId,
    input: { overwrite: true },
  });
  expect(onMigrated).toHaveBeenCalledTimes(1);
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
