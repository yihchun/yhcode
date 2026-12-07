import type { EnvironmentId } from "@t3tools/contracts";
import { expect, it } from "vite-plus/test";

import { findAppBarMenuItem } from "../../components/ui/menuActionItems";
import type { WorkspaceEnvironment } from "../../state/workspaceModel";
import { buildHomeListFilterMenuItems, homeListFilterEnvironments } from "./home-list-filter-menu";

function environment(
  environmentId: string,
  environmentLabel: string,
  isEnabled: boolean,
): WorkspaceEnvironment {
  return {
    environmentId: environmentId as EnvironmentId,
    environmentLabel,
    displayUrl: "",
    isRelayManaged: false,
    isPinned: false,
    isEnabled,
    connectionState: isEnabled ? "connected" : "available",
    connectionError: null,
    connectionErrorTraceId: null,
  };
}

it("offers only switched-on environments, sorted by label", () => {
  expect(
    homeListFilterEnvironments([
      environment("env-studio", "Studio", true),
      environment("env-laptop", "Laptop", false),
      environment("env-desk", "Desk", true),
    ]),
  ).toEqual([
    { environmentId: "env-desk", label: "Desk", connectionState: "connected", isPinned: false },
    { environmentId: "env-studio", label: "Studio", connectionState: "connected", isPinned: false },
  ]);
});

it("filters to an environment whose ID is all instead of resetting on Android", () => {
  const changes: (EnvironmentId | null)[] = [];
  const items = buildHomeListFilterMenuItems({
    environments: [{ environmentId: "all" as EnvironmentId, label: "Alpha" }],
    projects: [],
    selectedEnvironmentId: null,
    selectedProjectKey: null,
    onEnvironmentChange: (environmentId) => changes.push(environmentId),
    onProjectChange: () => {},
  });
  findAppBarMenuItem(items, "environment:all")?.onPress();
  expect(changes).toEqual(["all"]);
});

it("adds the owner's borrowed toggle only when offered, with the hidden count", () => {
  const base = {
    environments: [],
    projects: [],
    selectedEnvironmentId: null,
    selectedProjectKey: null,
    onEnvironmentChange: () => {},
    onProjectChange: () => {},
  };
  expect(findAppBarMenuItem(buildHomeListFilterMenuItems(base), "borrowed:toggle")).toBeUndefined();

  const toggles: boolean[] = [];
  const hiddenItems = buildHomeListFilterMenuItems({
    ...base,
    borrowed: { hidden: true, count: 3, onToggle: () => toggles.push(true) },
  });
  const toggle = findAppBarMenuItem(hiddenItems, "borrowed:toggle");
  expect(toggle?.title).toBe("Show borrowed (3)");
  toggle?.onPress();
  expect(toggles).toEqual([true]);
  expect(
    findAppBarMenuItem(
      buildHomeListFilterMenuItems({
        ...base,
        borrowed: { hidden: false, count: 3, onToggle: () => {} },
      }),
      "borrowed:toggle",
    )?.title,
  ).toBe("Hide borrowed");
});
