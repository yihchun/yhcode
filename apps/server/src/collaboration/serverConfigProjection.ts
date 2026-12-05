import { DEFAULT_SERVER_SETTINGS, type ServerConfig } from "@t3tools/contracts";

/**
 * What a collaborator's client is told about this host: enough to render shared threads and pick
 * a model, nothing about its folders, keybindings, editors, routes, telemetry or settings. The
 * required fields carry neutral values so older clients still decode it.
 */
export const projectServerConfigForCollaborator = (config: ServerConfig): ServerConfig => {
  const {
    hostname: _hostname,
    remoteOpenTargets: _remoteOpenTargets,
    directEndpoints: _directEndpoints,
    scratchWorkspaceRoot: _scratchWorkspaceRoot,
    newProjectsRoot: _newProjectsRoot,
    lastEventLoopStall: _lastEventLoopStall,
    managedPolicy: _managedPolicy,
    ...rest
  } = config;
  return {
    ...rest,
    cwd: "~",
    keybindingsConfigPath: "~",
    keybindings: [],
    issues: [],
    availableEditors: [],
    providers: config.providers.map(
      ({ workspaceSnapshots: _workspaceSnapshots, ...provider }) => provider,
    ),
    observability: {
      logsDirectoryPath: "~",
      localTracingEnabled: false,
      otlpTracesEnabled: false,
      otlpMetricsEnabled: false,
      otlpLogsEnabled: false,
    },
    settings: {
      ...DEFAULT_SERVER_SETTINGS,
      collaboratorSharingEnabled: true,
      ...(config.settings.ownerDisplayName === undefined
        ? {}
        : { ownerDisplayName: config.settings.ownerDisplayName }),
      ...(config.settings.ownerInitials === undefined
        ? {}
        : { ownerInitials: config.settings.ownerInitials }),
    },
  };
};
