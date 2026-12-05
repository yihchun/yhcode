import {
  DEFAULT_SERVER_SETTINGS,
  ProviderInstanceId,
  resolveProjectProviderInstanceEnabled,
  type ServerConfig,
} from "@t3tools/contracts";
import { expect, it } from "@effect/vitest";

import { projectServerConfigForCollaborator } from "./serverConfigProjection.ts";

it("tells a collaborator nothing about the host's folders, routes, editors or settings", () => {
  const config = {
    environment: { environmentId: "env" },
    auth: {},
    cwd: "/Users/owner/secret",
    hostname: "owners-mac",
    keybindingsConfigPath: "/Users/owner/.t3/keybindings.json",
    keybindings: [{ key: "mod+k" }],
    issues: [{ kind: "x" }],
    providers: [
      {
        instanceId: "codex",
        driver: "codex",
        enabled: true,
        workspaceSnapshots: [{ cwd: "/Users/owner/secret" }],
      },
    ],
    availableEditors: ["cursor"],
    remoteOpenTargets: [{ id: "ssh" }],
    directEndpoints: [{ url: "https://10.0.0.2" }],
    observability: { logsDirectoryPath: "/Users/owner/.t3/logs", otlpTracesUrl: "https://otel" },
    settings: { ...DEFAULT_SERVER_SETTINGS, ownerDisplayName: "Alice", mcpServers: { x: {} } },
    scratchWorkspaceRoot: "/Users/owner/scratch",
    newProjectsRoot: "/Users/owner/code",
    threadFind: true,
  } as unknown as ServerConfig;
  const projected = projectServerConfigForCollaborator(config);
  const wire = JSON.stringify(projected);
  for (const secret of ["/Users/owner", "owners-mac", "10.0.0.2", "cursor", "otel", "mod+k"]) {
    expect(wire).not.toContain(secret);
  }
  expect(projected.providers).toEqual([{ instanceId: "codex", driver: "codex", enabled: true }]);
  expect(projected.settings.ownerDisplayName).toBe("Alice");
  expect(projected.threadFind).toBe(true);
});

it("keeps the host's enabled instances on, so a shared thread's composer keeps its provider", () => {
  const config = {
    providers: [
      { instanceId: "devReplay", driver: "devReplay", enabled: true },
      { instanceId: "codex", driver: "codex", enabled: false },
    ],
    observability: {},
    settings: DEFAULT_SERVER_SETTINGS,
  } as unknown as ServerConfig;
  const { settings } = projectServerConfigForCollaborator(config);
  const enabled = (instanceId: string) =>
    resolveProjectProviderInstanceEnabled(settings, null, ProviderInstanceId.make(instanceId));
  expect(enabled("devReplay")).toBe(true);
  expect(enabled("codex")).toBe(false);
});
