// oxlint-disable effecttsgo/node-builtin-import -- A pure projection; a digest needs no service.
import * as NodeCrypto from "node:crypto";

import { DEFAULT_SERVER_SETTINGS } from "@t3tools/contracts/settings";
import type { ProviderInstanceConfigMap } from "@t3tools/contracts/providerInstance";
import type { ServerConfig, ServerProvider } from "@t3tools/contracts/server";

// Clients compare continuation keys only within one provider list, so a key that lasts as long
// as this process serves, and a collaborator cannot confirm a guessed home folder offline.
const continuationKeySecret = NodeCrypto.randomBytes(32);

const pick = <K extends keyof ServerConfig>(
  config: ServerConfig,
  keys: ReadonlyArray<K>,
): Partial<Pick<ServerConfig, K>> =>
  Object.fromEntries(
    keys.flatMap((key) => (config[key] === undefined ? [] : [[key, config[key]]])),
  ) as Partial<Pick<ServerConfig, K>>;

/**
 * What a collaborator's composer and model picker need from a provider. Account, endpoint, path,
 * version and usage details stay on the host; auth keeps only whether it is signed in.
 */
const projectProvider = (provider: ServerProvider): ServerProvider => ({
  instanceId: provider.instanceId,
  driver: provider.driver,
  ...(provider.displayName === undefined ? {} : { displayName: provider.displayName }),
  ...(provider.accentColor === undefined ? {} : { accentColor: provider.accentColor }),
  ...(provider.iconUrl === undefined ? {} : { iconUrl: provider.iconUrl }),
  ...(provider.badgeLabel === undefined ? {} : { badgeLabel: provider.badgeLabel }),
  // The key names the provider's home folder; clients only compare keys, so a keyed digest serves.
  ...(provider.continuation === undefined
    ? {}
    : {
        continuation: {
          groupKey: NodeCrypto.createHmac("sha256", continuationKeySecret)
            .update(provider.continuation.groupKey)
            .digest("hex"),
        },
      }),
  ...(provider.showInteractionModeToggle === undefined
    ? {}
    : { showInteractionModeToggle: provider.showInteractionModeToggle }),
  ...(provider.reportsContextWindow === undefined
    ? {}
    : { reportsContextWindow: provider.reportsContextWindow }),
  ...(provider.supportedRuntimeModes === undefined
    ? {}
    : { supportedRuntimeModes: provider.supportedRuntimeModes }),
  ...(provider.supportsConversationRollback === undefined
    ? {}
    : { supportsConversationRollback: provider.supportsConversationRollback }),
  enabled: provider.enabled,
  installed: provider.installed,
  version: null,
  status: provider.status,
  auth: { status: provider.auth.status },
  checkedAt: provider.checkedAt,
  ...(provider.availability === undefined ? {} : { availability: provider.availability }),
  models: provider.models,
  ...(provider.subProviders === undefined ? {} : { subProviders: provider.subProviders }),
  ...(provider.modelsRetained === undefined ? {} : { modelsRetained: provider.modelsRetained }),
  ...(provider.modelsIncomplete === undefined
    ? {}
    : { modelsIncomplete: provider.modelsIncomplete }),
  slashCommands: provider.slashCommands,
  // A skill's file lives in the owner's home, which the collaborator cannot open anyway.
  skills: provider.skills.map(({ path: _path, ...skill }) => ({ ...skill, path: skill.name })),
});

/**
 * Peer links, captains that reach through them, issues, Wrapped and guest links are the owner's, so a collaborator's client must
 * not offer them.
 */
const projectEnvironment = (
  environment: ServerConfig["environment"],
): ServerConfig["environment"] =>
  environment?.capabilities === undefined
    ? environment
    : {
        ...environment,
        capabilities: {
          ...environment.capabilities,
          peerLinks: false,
          captainClaims: false,
          issues: false,
          gitHubIssueSummaries: false,
          gitLabIssueSummaries: false,
          guestShareList: false,
          wrappedHistory: false,
        },
      };

/**
 * What a collaborator's client is told about this host: enough to render shared threads and pick
 * a model, nothing about its folders, keybindings, editors, routes, accounts, telemetry or
 * settings. An allowlist, so a new config field stays on the host until someone decides. The
 * required fields carry neutral values so older clients still decode it.
 */
export const projectServerConfigForCollaborator = (config: ServerConfig): ServerConfig => ({
  environment: projectEnvironment(config.environment),
  auth: config.auth,
  cwd: "~",
  keybindingsConfigPath: "~",
  keybindings: [],
  issues: [],
  providers: config.providers.map(projectProvider),
  availableEditors: [],
  observability: {
    logsDirectoryPath: "~",
    localTracingEnabled: false,
    otlpTracesEnabled: false,
    otlpMetricsEnabled: false,
    otlpLogsEnabled: false,
  },
  settings: {
    ...DEFAULT_SERVER_SETTINGS,
    // Clients resolve which instances are on from settings; without this the default settings
    // leave only Codex and Claude on, and a shared thread's composer falls back to one of them.
    providerInstances: Object.fromEntries(
      config.providers.map((provider) => [
        provider.instanceId,
        { driver: provider.driver, enabled: provider.enabled },
      ]),
    ) satisfies ProviderInstanceConfigMap,
    collaboratorSharingEnabled: true,
    ...(config.settings.ownerDisplayName === undefined
      ? {}
      : { ownerDisplayName: config.settings.ownerDisplayName }),
    ...(config.settings.ownerInitials === undefined
      ? {}
      : { ownerInitials: config.settings.ownerInitials }),
  },
  // Wire capabilities the shared-thread views read.
  ...pick(config, [
    "shellResumeCompletionMarker",
    "shellThreadFamilies",
    "threadLinkMetadata",
    "shellOlderSettled",
    "threadResumeCompletionMarker",
    "threadSnapshotPagination",
    "threadFind",
    "threadFindProgressive",
    "threadFindServerSkills",
    "serverTime",
  ]),
});
