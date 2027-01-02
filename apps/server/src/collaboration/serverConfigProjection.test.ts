// oxlint-disable effecttsgo/node-builtin-import -- The test recomputes the plain digest it must not match.
import * as NodeCrypto from "node:crypto";

import {
  DEFAULT_SERVER_SETTINGS,
  resolveProjectProviderInstanceEnabled,
} from "@t3tools/contracts/settings";
import { ProviderInstanceId } from "@t3tools/contracts/providerInstance";
import type { ServerConfig } from "@t3tools/contracts/server";
import { expect, it } from "@effect/vitest";

import { projectServerConfigForCollaborator } from "./serverConfigProjection.ts";

it("tells a collaborator nothing about the host's folders, routes, editors or settings", () => {
  const config = {
    environment: { environmentId: "env", capabilities: { peerLinks: true, issues: true } },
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
        installed: true,
        version: "0.99.1-owner",
        status: "ready",
        checkedAt: "2026-12-05T00:00:00.000Z",
        message: "Signed in as owner@example.com",
        auth: {
          status: "authenticated",
          email: "owner@example.com",
          endpoint: "https://llm.internal.example",
          profileId: "profile-owner",
          workspaceId: "workspace-owner",
        },
        runtimePaths: { homePath: "/Users/owner/.codex", shadowHomePath: null },
        continuation: { groupKey: "codex:home:/Users/owner/.codex" },
        models: [],
        slashCommands: [{ name: "review" }],
        skills: [{ name: "deploy", path: "/Users/owner/.codex/skills/deploy", enabled: true }],
        usageLimits: { windows: [] },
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
    threadFindServerSkills: true,
  } as unknown as ServerConfig;
  const projected = projectServerConfigForCollaborator(config);
  const wire = JSON.stringify(projected);
  for (const secret of [
    "/Users/owner",
    "owners-mac",
    "10.0.0.2",
    "cursor",
    "otel",
    "mod+k",
    "owner@example.com",
    "llm.internal.example",
    "profile-owner",
    "workspace-owner",
    "0.99.1-owner",
    "usageLimits",
  ]) {
    expect(wire).not.toContain(secret);
  }
  expect(projected.providers).toEqual([
    {
      instanceId: "codex",
      driver: "codex",
      enabled: true,
      installed: true,
      version: null,
      status: "ready",
      auth: { status: "authenticated" },
      checkedAt: "2026-12-05T00:00:00.000Z",
      models: [],
      slashCommands: [{ name: "review" }],
      skills: [{ name: "deploy", path: "deploy", enabled: true }],
      continuation: { groupKey: expect.stringMatching(/^[0-9a-f]{64}$/) },
    },
  ]);
  expect(projected.settings.ownerDisplayName).toBe("Alice");
  expect(projected.environment.capabilities).toEqual({
    peerLinks: false,
    captainClaims: false,
    issues: false,
    gitHubIssueSummaries: false,
    gitLabIssueSummaries: false,
    guestShareList: false,
    wrappedHistory: false,
  });
  expect(projected.threadFind).toBe(true);
  expect(projected.threadFindServerSkills).toBe(true);
});

it("keeps the host's enabled instances on, so a shared thread's composer keeps its provider", () => {
  const config = {
    providers: [
      { instanceId: "devReplay", driver: "devReplay", enabled: true, auth: {}, skills: [] },
      { instanceId: "codex", driver: "codex", enabled: false, auth: {}, skills: [] },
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

it("keeps providers that share a home in one continuation group without naming the home", () => {
  const provider = (instanceId: string, groupKey: string) => ({
    instanceId,
    driver: "claudeAgent",
    enabled: true,
    auth: {},
    skills: [],
    continuation: { groupKey },
  });
  const config = {
    providers: [
      provider("claude", "claude:home:/Users/owner/.claude"),
      provider("claude-work", "claude:home:/Users/owner/.claude"),
      provider("claude-other", "claude:home:/Users/owner/.claude-other"),
    ],
    observability: {},
    settings: DEFAULT_SERVER_SETTINGS,
  } as unknown as ServerConfig;
  const [first, second, other] = projectServerConfigForCollaborator(config).providers.map(
    (entry) => entry.continuation?.groupKey,
  );
  expect(first).toBe(second);
  expect(first).not.toBe(other);
  expect(first).not.toContain("/Users/owner");
  // A plain digest of a guessed home would confirm it offline.
  const plain = NodeCrypto.createHash("sha256")
    .update("claude:home:/Users/owner/.claude")
    .digest("hex");
  expect(first).not.toBe(plain);
  expect(projectServerConfigForCollaborator(config).providers[0]?.continuation?.groupKey).toBe(
    first,
  );
});
