import {
  type CollaboratorAccessLevel,
  type CollaboratorId,
  threadAccessAtLeast,
} from "@t3tools/contracts/collaborator";
import { COLLABORATOR_WS_METHODS, WS_METHODS, type WsRpcGroup } from "@t3tools/contracts/rpc";
import { EnvironmentAuthorizationError } from "@t3tools/contracts/auth";
import { ORCHESTRATION_V2_WS_METHODS } from "@t3tools/contracts/orchestrationV2";
import type { ThreadId } from "@t3tools/contracts/baseSchemas";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import type * as Scope from "effect/Scope";
import * as Stream from "effect/Stream";
import type * as Rpc from "effect/rpc/Rpc";
import type * as RpcGroup from "effect/rpc/RpcGroup";

import {
  affectsCollaborator,
  type CollaboratorService,
} from "../collaboration/CollaboratorService.ts";
import {
  collaboratorFileTarget,
  type ThreadAccessService,
} from "../collaboration/ThreadAccessService.ts";
import {
  type CollaboratorRpcGate,
  requiredScopeForRpcMethod,
  type WsRpcMethod,
} from "./RpcAuthorization.ts";

type PayloadOf<M extends WsRpcMethod> = Rpc.Payload<
  Rpc.ExtractTag<RpcGroup.Rpcs<typeof WsRpcGroup>, M>
>;

/**
 * What a collaborator's session may call. Anything a rule cannot scope to the collaborator's
 * visible threads and roots is `owner_only`, so a new method is refused until someone decides.
 */
export type CollaboratorRpcRule<P> =
  /** Host administration and anything not yet scoped to shared threads. */
  | "owner_only"
  /** Discloses nothing about threads, projects or the host. */
  | "open"
  /** The handler scopes or authorizes each request itself. */
  | "scoped"
  | {
      readonly thread: CollaboratorAccessLevel;
      /** Some payloads carry a plain string id; an unknown one resolves to no access. */
      readonly threadId: (payload: P) => string | undefined;
      /** Allowed without a thread, as for a theme the client renders alone. */
      readonly threadOptional?: true;
      /** Must be exactly the thread's own workspace when given. */
      readonly cwd?: (payload: P) => string | null | undefined;
      /** A folder the call runs in, which must resolve inside the thread's own workspace. */
      readonly within?: (payload: P) => string | undefined;
      /**
       * A terminal the call reaches, or with no id every terminal on the thread. One already
       * running keeps the folder it started in, which the payload need not name, so that folder
       * must still be the thread's workspace too.
       */
      readonly terminalId?: (payload: P) => string | undefined;
      /** A stream that forwards the terminal: checked again whenever that terminal changes. */
      readonly watchesTerminal?: true;
    }
  | {
      /** `read` needs a visible root; `write` needs `cwd` to be a `write_content` thread's workspace. */
      readonly path: "read" | "write";
      readonly cwd: (payload: P) => string;
      /** A path under `cwd` the call reads, which must resolve inside a visible root too. */
      readonly file?: (payload: P) => string | undefined;
      /** Changes what a checkout has out, which every thread sharing it must allow. */
      readonly switchesCheckout?: (payload: P) => boolean;
      /**
       * A thread the call reads or writes for, which needs `write_content`. `cwd` must be its
       * workspace, or with `inProject` a folder of its project.
       */
      readonly forThread?: {
        readonly threadId: (payload: P) => string | undefined;
        readonly inProject?: true;
      };
    };

const read = <P extends { readonly threadId: string }>() => ({
  thread: "read" as const,
  threadId: (payload: P) => payload.threadId,
});
const writeContent = <P extends { readonly threadId: string }>() => ({
  thread: "write_content" as const,
  threadId: (payload: P) => payload.threadId,
});
const readPath = <P extends { readonly cwd: string }>() => ({
  path: "read" as const,
  cwd: (payload: P) => payload.cwd,
});
const writePath = <P extends { readonly cwd: string }>() => ({
  path: "write" as const,
  cwd: (payload: P) => payload.cwd,
});

export const COLLABORATOR_RPC_POLICY = {
  [COLLABORATOR_WS_METHODS.collaboratorsList]: "owner_only",
  [COLLABORATOR_WS_METHODS.collaboratorsCreate]: "owner_only",
  [COLLABORATOR_WS_METHODS.collaboratorsUpdate]: "owner_only",
  [COLLABORATOR_WS_METHODS.collaboratorsRevoke]: "owner_only",
  [COLLABORATOR_WS_METHODS.threadSharesList]: "owner_only",
  [COLLABORATOR_WS_METHODS.threadSharesSet]: "owner_only",
  [COLLABORATOR_WS_METHODS.threadSharesRemove]: "owner_only",
  // The orchestrator also requires a direct share and names the granting ancestor otherwise.
  [COLLABORATOR_WS_METHODS.threadSharesLeave]: read(),
  [COLLABORATOR_WS_METHODS.threadSharesSetCollaborationKind]: writeContent(),

  [ORCHESTRATION_V2_WS_METHODS.dispatchCommand]: "scoped",
  [ORCHESTRATION_V2_WS_METHODS.launchThread]: "scoped",
  [ORCHESTRATION_V2_WS_METHODS.subscribeShell]: "scoped",
  [ORCHESTRATION_V2_WS_METHODS.searchThreads]: "scoped",
  [ORCHESTRATION_V2_WS_METHODS.getThreadTitles]: "scoped",
  [ORCHESTRATION_V2_WS_METHODS.getThreadLinkMetadata]: "scoped",
  [ORCHESTRATION_V2_WS_METHODS.getThreadFamily]: "scoped",
  [ORCHESTRATION_V2_WS_METHODS.getWorktreeThreadIds]: "scoped",
  [ORCHESTRATION_V2_WS_METHODS.getArchivedShellSnapshot]: "scoped",
  [ORCHESTRATION_V2_WS_METHODS.getOlderSettledThreads]: "scoped",
  [ORCHESTRATION_V2_WS_METHODS.subscribeThread]: read(),
  [ORCHESTRATION_V2_WS_METHODS.getThreadProjection]: read(),
  [ORCHESTRATION_V2_WS_METHODS.getTurnItem]: read(),
  [ORCHESTRATION_V2_WS_METHODS.getTurnDiff]: read(),
  [ORCHESTRATION_V2_WS_METHODS.getFullThreadDiff]: read(),
  [ORCHESTRATION_V2_WS_METHODS.getNativeChildWork]: read(),
  [ORCHESTRATION_V2_WS_METHODS.subscribeCommandOutput]: read(),
  [ORCHESTRATION_V2_WS_METHODS.subscribePromptSuggestion]: read(),
  [ORCHESTRATION_V2_WS_METHODS.searchThread]: read(),
  [ORCHESTRATION_V2_WS_METHODS.searchThreadStream]: read(),
  [ORCHESTRATION_V2_WS_METHODS.forceStopThread]: writeContent(),
  [ORCHESTRATION_V2_WS_METHODS.getWorkflowScript]: "owner_only",
  [ORCHESTRATION_V2_WS_METHODS.stopWorkflow]: "owner_only",

  [WS_METHODS.serverProbe]: "open",
  [WS_METHODS.serverGetNpmRelease]: "open",
  [WS_METHODS.subscribeServerLifecycle]: "open",
  [WS_METHODS.serverGetConfig]: "scoped",
  [WS_METHODS.subscribeServerConfig]: "scoped",
  [WS_METHODS.serverGetProviderRuntimeModeLimits]: {
    path: "read",
    cwd: (payload) => payload.cwd,
  },

  [WS_METHODS.subscribeWorktreeSetup]: read(),
  [WS_METHODS.worktreeSetupCancel]: writeContent(),
  [WS_METHODS.assetsCreateUrl]: "scoped",
  [WS_METHODS.assetsPersistChatAttachments]: writeContent(),
  [WS_METHODS.attachmentsCreateUploadUrl]: "scoped",
  [WS_METHODS.attachmentsDelete]: "scoped",

  [WS_METHODS.projectsListEntries]: {
    ...readPath(),
    file: (payload) => payload.directoryPath,
  },
  [WS_METHODS.projectsListIgnoredFiles]: readPath(),
  [WS_METHODS.projectsReadFile]: {
    ...readPath(),
    file: (payload) => payload.relativePath,
  },
  [WS_METHODS.projectsSearchContents]: readPath(),
  [WS_METHODS.projectsSearchEntries]: readPath(),
  [WS_METHODS.projectsWriteFile]: writePath(),
  [WS_METHODS.subscribeVcsStatus]: readPath(),
  [WS_METHODS.subscribeVcsBranch]: readPath(),
  [WS_METHODS.vcsRefreshStatus]: readPath(),
  [WS_METHODS.vcsRefreshBranch]: readPath(),
  [WS_METHODS.vcsListRefs]: readPath(),
  [WS_METHODS.reviewGetBranchCommits]: readPath(),
  [WS_METHODS.reviewGetDiffPreview]: readPath(),
  [WS_METHODS.reviewGetDiffFileContents]: readPath(),
  [WS_METHODS.workspaceTaskFolder]: {
    path: "read",
    cwd: (payload) => payload.worktreePath,
  },
  [WS_METHODS.vcsPull]: writePath(),
  [WS_METHODS.vcsInit]: writePath(),
  [WS_METHODS.vcsCreateWorktree]: writePath(),
  [WS_METHODS.vcsCreateRef]: {
    ...writePath(),
    switchesCheckout: (payload) => payload.switchRef === true,
  },
  [WS_METHODS.vcsSwitchRef]: { ...writePath(), switchesCheckout: () => true },
  [WS_METHODS.gitRunStackedAction]: {
    ...writePath(),
    switchesCheckout: () => true,
    // Its history goes into the commit and pull request, which is then linked to it.
    forThread: { threadId: (payload) => payload.threadId },
  },
  [WS_METHODS.gitPreparePullRequestThread]: {
    ...writePath(),
    switchesCheckout: (payload) => payload.mode === "local",
    // A worktree for the thread, made from its project's checkout, runs the setup script for it.
    forThread: { threadId: (payload) => payload.threadId, inProject: true },
  },
  // Removal checks every thread on the worktree itself; see the handler.
  [WS_METHODS.vcsRemoveWorktree]: "scoped",
  [WS_METHODS.gitResolvePullRequest]: "owner_only",

  [WS_METHODS.terminalObserve]: {
    ...read(),
    terminalId: (payload) => payload.terminalId,
    watchesTerminal: true,
  },
  // The shell starts in `cwd`; `worktreePath` names the checkout it leases.
  [WS_METHODS.terminalOpen]: {
    ...writeContent(),
    cwd: (payload) => payload.worktreePath ?? payload.cwd,
    within: (payload) => payload.cwd,
    terminalId: (payload) => payload.terminalId,
  },
  [WS_METHODS.terminalAttach]: {
    ...writeContent(),
    cwd: (payload) => payload.worktreePath ?? payload.cwd,
    within: (payload) => payload.cwd,
    terminalId: (payload) => payload.terminalId,
    watchesTerminal: true,
  },
  [WS_METHODS.terminalWrite]: { ...writeContent(), terminalId: (payload) => payload.terminalId },
  [WS_METHODS.terminalResize]: { ...writeContent(), terminalId: (payload) => payload.terminalId },
  [WS_METHODS.terminalClear]: { ...writeContent(), terminalId: (payload) => payload.terminalId },
  // Without an id it closes every terminal on the thread, so each must be in its workspace.
  [WS_METHODS.terminalClose]: { ...writeContent(), terminalId: (payload) => payload.terminalId },
  [WS_METHODS.subscribeTerminalMetadata]: "owner_only",

  [WS_METHODS.previewList]: read(),
  [WS_METHODS.previewOpen]: writeContent(),
  [WS_METHODS.previewResize]: writeContent(),
  [WS_METHODS.previewAdjust]: writeContent(),
  [WS_METHODS.previewClose]: writeContent(),
  [WS_METHODS.subscribeHtmlPreviewTheme]: {
    thread: "read",
    threadId: (payload) => payload.threadId,
    threadOptional: true,
  },
  [WS_METHODS.previewReportStatus]: "owner_only",
  [WS_METHODS.previewClearProfile]: "owner_only",
  [WS_METHODS.previewReportProfiles]: "owner_only",
  [WS_METHODS.previewStopLocalServer]: "owner_only",
  [WS_METHODS.subscribePreviewEvents]: "owner_only",
  [WS_METHODS.subscribeDiscoveredLocalServers]: "owner_only",

  [WS_METHODS.deviceOpen]: writeContent(),
  [WS_METHODS.deviceClose]: writeContent(),
  // These name a device, not a thread, so nothing ties them to a share.
  [WS_METHODS.deviceShutdown]: "owner_only",
  [WS_METHODS.deviceAction]: "owner_only",
  [WS_METHODS.deviceDetail]: "owner_only",
  [WS_METHODS.deviceList]: "owner_only",
  [WS_METHODS.subscribeDeviceState]: "owner_only",
  [WS_METHODS.deviceConfigure]: "owner_only",
  [WS_METHODS.deviceTestHost]: "owner_only",
  [WS_METHODS.deviceEasAccount]: "owner_only",
  [WS_METHODS.deviceSimlockIdentity]: "owner_only",

  [WS_METHODS.issuesList]: "owner_only",
  [WS_METHODS.issuesDetail]: "owner_only",
  [WS_METHODS.issuesSummaries]: "owner_only",
  [WS_METHODS.issuesComments]: "owner_only",
  [WS_METHODS.issuesTemplates]: "owner_only",
  [WS_METHODS.issuesCandidates]: "owner_only",
  [WS_METHODS.issuesLinkedThreads]: "owner_only",
  [WS_METHODS.issuesCreate]: "owner_only",
  [WS_METHODS.issuesComment]: "owner_only",
  [WS_METHODS.issuesUpdate]: "owner_only",
  [WS_METHODS.issuesSetState]: "owner_only",
  [WS_METHODS.issuesReact]: "owner_only",
  [WS_METHODS.issueTrackersList]: "owner_only",
  [WS_METHODS.issueTrackersConnect]: "owner_only",
  [WS_METHODS.issueTrackersBindProject]: "owner_only",

  [WS_METHODS.pullRequestsList]: "owner_only",
  [WS_METHODS.pullRequestsListStats]: "owner_only",
  [WS_METHODS.pullRequestsFilterOptions]: "owner_only",
  [WS_METHODS.pullRequestsSummary]: "owner_only",
  [WS_METHODS.pullRequestsRouting]: "owner_only",
  [WS_METHODS.pullRequestsRoutingIdentity]: "owner_only",
  [WS_METHODS.pullRequestsStack]: "owner_only",
  [WS_METHODS.pullRequestsLinkedThreads]: "owner_only",
  [WS_METHODS.pullRequestsDetail]: "owner_only",
  [WS_METHODS.pullRequestsPreview]: "owner_only",
  [WS_METHODS.pullRequestsChecks]: "owner_only",
  [WS_METHODS.pullRequestsActivity]: "owner_only",
  [WS_METHODS.pullRequestsArtifacts]: "owner_only",
  [WS_METHODS.pullRequestsReviewGuide]: "owner_only",
  [WS_METHODS.pullRequestsGenerateReviewGuide]: "owner_only",
  [WS_METHODS.pullRequestsThreadComments]: "owner_only",
  [WS_METHODS.pullRequestsDiffFileContents]: "owner_only",
  [WS_METHODS.pullRequestsFilesViewed]: "owner_only",
  [WS_METHODS.pullRequestsChangeBreakdown]: "owner_only",
  [WS_METHODS.pullRequestsSetFilesViewed]: "owner_only",
  [WS_METHODS.pullRequestsRunAction]: "owner_only",
  [WS_METHODS.pullRequestsUpdate]: "owner_only",
  [WS_METHODS.pullRequestsComment]: "owner_only",
  [WS_METHODS.pullRequestsUpdateComment]: "owner_only",
  [WS_METHODS.pullRequestsSubmitReview]: "owner_only",
  [WS_METHODS.pullRequestsReplyToThread]: "owner_only",
  [WS_METHODS.pullRequestsSetThreadResolution]: "owner_only",
  [WS_METHODS.pullRequestsSetReaction]: "owner_only",
  [WS_METHODS.pullRequestsInvalidate]: "owner_only",
  [WS_METHODS.pullRequestsReportState]: "owner_only",
  [WS_METHODS.pullRequestsSubscribeRefreshes]: "owner_only",
  [WS_METHODS.pullRequestsSubscribeLinkedThreadRefreshes]: "owner_only",
  [WS_METHODS.pullRequestsReviewerCandidates]: "owner_only",
  [WS_METHODS.pullRequestsRequestReviewers]: "owner_only",
  [WS_METHODS.pullRequestsLabelCandidates]: "owner_only",
  [WS_METHODS.pullRequestsSetLabels]: "owner_only",

  [WS_METHODS.guestShareCreate]: "owner_only",
  [WS_METHODS.guestShareList]: "owner_only",
  [WS_METHODS.toolsList]: "owner_only",
  [WS_METHODS.toolsAgentMcpServers]: "owner_only",
  [WS_METHODS.serverRefreshProviders]: "owner_only",
  [WS_METHODS.serverUpdateProvider]: "owner_only",
  [WS_METHODS.providerConsumeResetCredit]: "owner_only",
  [WS_METHODS.providerAuthStart]: "owner_only",
  [WS_METHODS.providerAuthComplete]: "owner_only",
  [WS_METHODS.chatGptReconnectProfile]: "owner_only",
  [WS_METHODS.chatGptImportProfile]: "owner_only",
  [WS_METHODS.chatGptHandoffSubscribe]: "owner_only",
  [WS_METHODS.providerAuthRespond]: "owner_only",
  [WS_METHODS.providerAuthCancel]: "owner_only",
  [WS_METHODS.providerAuthRemoveMethod]: "owner_only",
  [WS_METHODS.providerAuthLogout]: "owner_only",
  [WS_METHODS.providerAuthSubscribe]: "owner_only",
  [WS_METHODS.providerInstallStart]: "owner_only",
  [WS_METHODS.providerInstallCancel]: "owner_only",
  [WS_METHODS.providerInstallSubscribe]: "owner_only",
  [WS_METHODS.providerInstallRemove]: "owner_only",
  [WS_METHODS.providerMcpSignInStart]: "owner_only",
  [WS_METHODS.providerMcpSignInComplete]: "owner_only",
  [WS_METHODS.mcpGatewayServers]: "owner_only",
  [WS_METHODS.mcpServerIcons]: "owner_only",
  [WS_METHODS.mcpGatewaySignInStart]: "owner_only",
  [WS_METHODS.mcpGatewaySignInComplete]: "owner_only",
  [WS_METHODS.mcpGatewaySignOut]: "owner_only",
  [WS_METHODS.providerUploadFeedback]: "owner_only",
  [WS_METHODS.mcpAppsCallTool]: "owner_only",
  [WS_METHODS.mcpAppsToolInfo]: "owner_only",
  [WS_METHODS.mcpAppsReadResource]: "owner_only",
  [WS_METHODS.mcpAppsUpdateModelContext]: "owner_only",
  [WS_METHODS.serverUpdateServer]: "owner_only",
  [WS_METHODS.serverUpdateServerWithProgress]: "owner_only",
  [WS_METHODS.serverCommitDesktopUpdate]: "owner_only",
  [WS_METHODS.serverUpsertKeybinding]: "owner_only",
  [WS_METHODS.serverRemoveKeybinding]: "owner_only",
  [WS_METHODS.serverRunStorageCleanup]: "owner_only",
  [WS_METHODS.serverGetStorageCleanupReport]: "owner_only",
  [WS_METHODS.serverGetDatabaseStorage]: "owner_only",
  [WS_METHODS.serverReclaimDatabaseSpace]: "owner_only",
  [WS_METHODS.serverGetT3ImportStatus]: "owner_only",
  [WS_METHODS.serverImportFromT3]: "owner_only",
  [WS_METHODS.serverExportToT3]: "owner_only",
  [WS_METHODS.serverGetSettings]: "owner_only",
  [WS_METHODS.serverUpdateSettings]: "owner_only",
  [WS_METHODS.serverDiscoverSourceControl]: "owner_only",
  [WS_METHODS.serverCheckSecretSource]: "owner_only",
  [WS_METHODS.serverSearchAcpRegistry]: "owner_only",
  [WS_METHODS.serverPrepareAcpRegistryAgent]: "owner_only",
  [WS_METHODS.serverUninstallAcpRegistryManagedBinary]: "owner_only",
  [WS_METHODS.serverAcceptAcpRegistryUrlAuth]: "owner_only",
  [WS_METHODS.serverListAcpRegistrySessions]: "owner_only",
  [WS_METHODS.serverImportAcpRegistrySession]: "owner_only",
  [WS_METHODS.serverDeleteAcpRegistrySession]: "owner_only",
  [WS_METHODS.serverListAcpRegistryProviders]: "owner_only",
  [WS_METHODS.serverSetAcpRegistryProvider]: "owner_only",
  [WS_METHODS.serverDisableAcpRegistryProvider]: "owner_only",
  [WS_METHODS.serverLogoutAcpRegistry]: "owner_only",
  [WS_METHODS.serverGetTraceDiagnostics]: "owner_only",
  [WS_METHODS.serverGetProcessDiagnostics]: "owner_only",
  [WS_METHODS.serverGetHostResources]: "owner_only",
  [WS_METHODS.serverGetProcessResourceHistory]: "owner_only",
  [WS_METHODS.serverGetResourceTelemetryHistory]: "owner_only",
  [WS_METHODS.serverRetryResourceTelemetry]: "owner_only",
  [WS_METHODS.serverCheckOtlpEndpoint]: "owner_only",
  [WS_METHODS.serverSetTelemetryTier]: "owner_only",
  [WS_METHODS.serverReportClientError]: "owner_only",
  [WS_METHODS.serverListTextGeneratorModels]: "owner_only",
  [WS_METHODS.serverPrepareTriage]: "owner_only",
  [WS_METHODS.serverGetUsageSummary]: "owner_only",
  [WS_METHODS.serverGetWrappedHistory]: "owner_only",
  [WS_METHODS.serverRefreshUsageRates]: "owner_only",
  [WS_METHODS.serverSignalProcess]: "owner_only",
  [WS_METHODS.serverReportClientActivity]: "owner_only",
  [WS_METHODS.subscribeResourceTelemetry]: "owner_only",
  [WS_METHODS.subscribeAuthAccess]: "owner_only",
  [WS_METHODS.cloudGetRelayClientStatus]: "owner_only",
  [WS_METHODS.cloudInstallRelayClient]: "owner_only",

  [WS_METHODS.peerLinksList]: "owner_only",
  [WS_METHODS.peerLinksNames]: "owner_only",
  [WS_METHODS.peerLinksLink]: "owner_only",
  [WS_METHODS.peerLinksUnlink]: "owner_only",
  [WS_METHODS.peerLinksSubscribeThread]: "owner_only",
  [WS_METHODS.peerLinksThreadHistoryPage]: "owner_only",
  [WS_METHODS.peerLinksThreadItem]: "owner_only",
  [WS_METHODS.peerLinksPairClient]: "owner_only",
  [WS_METHODS.peerLinksPairLink]: "owner_only",
  [WS_METHODS.peerLinksAnswerRequest]: "owner_only",
  [WS_METHODS.threadHandoffOptions]: "owner_only",
  [WS_METHODS.threadHandoffStart]: "owner_only",
  [WS_METHODS.threadHandoffAdopt]: "owner_only",
  [WS_METHODS.threadHandoffCancel]: "owner_only",
  // Drives a linked environment through the owner's peer link.
  [WS_METHODS.captainsMoveLinkedThread]: "owner_only",
  [WS_METHODS.secretsAnswerRequest]: "owner_only",
  [WS_METHODS.secretsStorePasted]: "owner_only",
  [WS_METHODS.agentFeedbackAnswerRequest]: "owner_only",

  [WS_METHODS.workflowsSubscribe]: "owner_only",
  [WS_METHODS.workflowsCounts]: "owner_only",
  [WS_METHODS.workflowsGet]: "owner_only",
  [WS_METHODS.workflowsAbout]: "owner_only",
  [WS_METHODS.workflowsAnswer]: "owner_only",
  [WS_METHODS.workflowsResume]: "owner_only",
  [WS_METHODS.workflowsCancel]: "owner_only",
  [WS_METHODS.workflowsGetDefinition]: "owner_only",
  [WS_METHODS.workflowsSaveDefinition]: "owner_only",
  [WS_METHODS.workflowsDeleteDefinition]: "owner_only",
  [WS_METHODS.homeWidgetsSubscribe]: "owner_only",
  [WS_METHODS.homeWidgetsDelete]: "owner_only",
  [WS_METHODS.homeWidgetsApplyEdits]: "owner_only",
  [WS_METHODS.scheduledTasksSubscribe]: "owner_only",
  [WS_METHODS.scheduledTasksUpsert]: "owner_only",
  [WS_METHODS.scheduledTasksSetEnabled]: "owner_only",
  [WS_METHODS.scheduledTasksDelete]: "owner_only",
  [WS_METHODS.scheduledTasksRunNow]: "owner_only",
  [WS_METHODS.scheduledTasksRotateWebhookToken]: "owner_only",
  [WS_METHODS.scheduledTasksListWebhookDeliveries]: "owner_only",
  [WS_METHODS.scheduledTasksGetWebhookDelivery]: "owner_only",

  [WS_METHODS.sourceControlLookupRepository]: "owner_only",
  [WS_METHODS.sourceControlCloneRepository]: "owner_only",
  [WS_METHODS.sourceControlPublishRepository]: "owner_only",
  [WS_METHODS.sourceControlPublishHost]: "owner_only",
  [WS_METHODS.sourceControlSignInStart]: "owner_only",
  [WS_METHODS.sourceControlSignInWait]: "owner_only",
  [WS_METHODS.sourceControlSignInCancel]: "owner_only",
  [WS_METHODS.sourceControlAppAccess]: "owner_only",
  [WS_METHODS.sourceControlStarred]: "owner_only",
  [WS_METHODS.sourceControlStar]: "owner_only",
  [WS_METHODS.projectCloneStart]: "owner_only",
  [WS_METHODS.projectCloneCancel]: "owner_only",
  [WS_METHODS.projectCloneRetry]: "owner_only",
  [WS_METHODS.subscribeProjectClones]: "owner_only",
  [WS_METHODS.projectsEnsureScratch]: "owner_only",
  [WS_METHODS.projectsCreateNew]: "owner_only",
  [WS_METHODS.projectsCreateFromThread]: "owner_only",
  [WS_METHODS.projectsMutate]: "owner_only",
  [WS_METHODS.threadsMoveWorkspace]: "owner_only",
  [WS_METHODS.shellOpenInEditor]: "owner_only",
  [WS_METHODS.filesystemBrowse]: "owner_only",
  [WS_METHODS.filesystemGetMetadata]: "owner_only",
  [WS_METHODS.workspaceListFolders]: "owner_only",
  [WS_METHODS.workspaceScanFolders]: "owner_only",
  [WS_METHODS.workspaceAddTaskFolderRepository]: "owner_only",
  [WS_METHODS.workspaceLayoutCommands]: "owner_only",
  [WS_METHODS.workspaceApproveLayoutCommands]: "owner_only",
  [WS_METHODS.agentSessionsScan]: "owner_only",
  [WS_METHODS.agentSessionsImport]: "owner_only",
} as const satisfies { readonly [M in WsRpcMethod]: CollaboratorRpcRule<PayloadOf<M>> };

const refusal = (method: string, message: string) =>
  new EnvironmentAuthorizationError({
    message,
    requiredScope: requiredScopeForRpcMethod(method),
    requiredPermission: "owner",
  });

/** The same refusal whether a thread is missing or unshared, so a collaborator learns neither. */
export const threadNotVisibleMessage = "That thread does not exist or is not shared with you.";

/**
 * Completes when a collaborator's socket must close: a revoke, a sign-out or sharing turned off.
 * Revocation ends the session too, but a failed cascade can leave its row live, and a change
 * published between authenticating and subscribing went unheard, so this checks once after.
 */
export const collaboratorAccessEnded = (
  collaboratorId: CollaboratorId,
  access: ThreadAccessService["Service"],
  collaborators: CollaboratorService["Service"],
): Effect.Effect<void> =>
  Effect.scoped(
    Effect.gen(function* () {
      const changes = yield* collaborators.subscribeChanges;
      if (!(yield* access.isActive(collaboratorId).pipe(Effect.orElseSucceed(() => false)))) {
        return;
      }
      yield* changes.pipe(
        Stream.filter(
          (change) =>
            change.type !== "shares.updated" && affectsCollaborator(collaboratorId)(change),
        ),
        Stream.runHead,
      );
    }),
  );

type StoredTerminalLocation = { readonly cwd: string; readonly worktreePath: string | null };

/**
 * Where a thread's terminal by that id started, if it has one; with no id, all of its terminals.
 * None for one whose start could not be located, or whose folder there is no longer the same.
 */
export type StoredTerminalLookup = (
  threadId: string,
  terminalId: string | undefined,
) => Effect.Effect<ReadonlyArray<StoredTerminalLocation | null>>;

/**
 * Subscribes at once to changes of a thread's terminal by that id (all of them with none): a
 * terminal reopened in another folder, or started under an id that had none.
 */
export type TerminalChangeSubscription = (
  threadId: string,
  terminalId: string | undefined,
) => Effect.Effect<Stream.Stream<void>, never, Scope.Scope>;

/** Whether every one of these terminals still runs in the thread's workspace; none never does. */
export const terminalsInThreadWorkspace = (
  access: ThreadAccessService["Service"],
  threadId: ThreadId,
  terminals: ReadonlyArray<StoredTerminalLocation | null>,
) =>
  Effect.forEach(terminals, (terminal) =>
    terminal === null
      ? Effect.succeed(false)
      : Effect.zipWith(
          access.threadWorkspaceContains(threadId, terminal.cwd),
          terminal.worktreePath === null
            ? Effect.succeed(true)
            : access.isThreadWorkspace(threadId, terminal.worktreePath),
          (inside, checkout) => inside && checkout,
        ),
  ).pipe(Effect.map((checks) => checks.every(Boolean)));

export const terminalOutsideWorkspace = (method: string) =>
  refusal(method, "That folder is not this thread's workspace.");

/**
 * Checks each request against the policy for a collaborator's session. A thread- or
 * folder-scoped call, streams included, then ends as soon as an unshare or revocation takes that
 * access away.
 */
export const makeCollaboratorRpcGate = (
  collaboratorId: CollaboratorId,
  access: ThreadAccessService["Service"],
  collaborators: CollaboratorService["Service"],
  storedTerminal: StoredTerminalLookup,
  terminalChanges: TerminalChangeSubscription = () => Effect.succeed(Stream.empty),
): CollaboratorRpcGate => {
  const actor = { kind: "collaborator", collaboratorId, via: "client" } as const;
  const ownerOnly = (method: string) =>
    refusal(method, "Only the owner of this environment can do that.");

  /** Fails when the rule refuses; succeeds with the recheck that keeps the call allowed. */
  const authorize = Effect.fnUntraced(function* (
    method: string,
    rule: Exclude<CollaboratorRpcRule<never>, string>,
    input: never,
  ) {
    if ("thread" in rule) {
      const requested = rule.threadId(input);
      const threadId = requested as ThreadId | undefined;
      if (threadId === undefined) {
        if (rule.threadOptional === true) return Effect.succeed(true);
        return yield* refusal(method, threadNotVisibleMessage);
      }
      const level = yield* access.resolve(actor, threadId);
      if (level === "none") return yield* refusal(method, threadNotVisibleMessage);
      if (!threadAccessAtLeast(level, rule.thread)) {
        return yield* refusal(method, "Your access to this thread does not allow that.");
      }
      const cwd = rule.cwd?.(input);
      const isWorkspace =
        cwd == null ? Effect.succeed(true) : access.isThreadWorkspace(threadId, cwd);
      const within = rule.within?.(input);
      const isWithin =
        within === undefined
          ? Effect.succeed(true)
          : access.threadWorkspaceContains(threadId, within);
      const terminalInWorkspace =
        rule.terminalId === undefined
          ? Effect.succeed(true)
          : storedTerminal(threadId, rule.terminalId(input)).pipe(
              Effect.flatMap((stored) => terminalsInThreadWorkspace(access, threadId, stored)),
            );
      if (!(yield* isWorkspace) || !(yield* isWithin) || !(yield* terminalInWorkspace)) {
        return yield* terminalOutsideWorkspace(method);
      }
      // Moving the thread's workspace takes its folders away as surely as an unshare.
      return Effect.all([
        access.allows(actor, threadId, rule.thread),
        isWorkspace,
        isWithin,
        terminalInWorkspace,
      ]).pipe(Effect.map((checks) => checks.every(Boolean)));
    }
    const cwd = rule.cwd(input);
    if (rule.path === "read") {
      const file = rule.file?.(input);
      const target = file === undefined ? cwd : collaboratorFileTarget(cwd, file);
      if (target === undefined) return yield* refusal(method, "That file is not shared with you.");
      const isVisible = (value: string) =>
        access.visibleRootFor(collaboratorId, value).pipe(Effect.map(Option.isSome));
      // A link under the folder may point out of every visible root, so the target is checked too.
      const visible = Effect.zipWith(isVisible(cwd), isVisible(target), (a, b) => a && b);
      if (!(yield* visible)) return yield* refusal(method, "That folder is not shared with you.");
      return visible;
    }
    const writable = access
      .writableThreadForCwd(collaboratorId, cwd)
      .pipe(Effect.map(Option.isSome));
    if (!(yield* writable)) {
      return yield* refusal(method, "That folder is not a workspace you can change.");
    }
    if (
      rule.switchesCheckout?.(input) === true &&
      !(yield* access.mayChangeCheckout(collaboratorId, cwd))
    ) {
      return yield* refusal(
        method,
        "Another thread uses this checkout, so only someone with full access to all of them can switch it.",
      );
    }
    const forThreadId = rule.forThread?.threadId(input) as ThreadId | undefined;
    if (forThreadId === undefined) return writable;
    if (!(yield* access.allows(actor, forThreadId, "write_content"))) {
      return yield* refusal(method, threadNotVisibleMessage);
    }
    const belongs =
      rule.forThread?.inProject === true
        ? access.visibleThreads(collaboratorId).pipe(
            Effect.flatMap((visible) => {
              const projectId = visible.get(forThreadId)?.projectId;
              return projectId === undefined
                ? Effect.succeed(false)
                : access
                    .visibleRootFor(collaboratorId, cwd, projectId)
                    .pipe(Effect.map(Option.isSome));
            }),
          )
        : access.isThreadWorkspace(forThreadId, cwd);
    if (!(yield* belongs)) {
      return yield* refusal(method, "That folder is not this thread's workspace.");
    }
    return Effect.all([writable, access.allows(actor, forThreadId, "write_content"), belongs]).pipe(
      Effect.map((checks) => checks.every(Boolean)),
    );
  });

  return (method, payload, effect) => {
    if (!Object.hasOwn(COLLABORATOR_RPC_POLICY, method)) {
      return Effect.fail(ownerOnly(method));
    }
    // Each rule's extractors were checked against its own method's payload above.
    const rule = COLLABORATOR_RPC_POLICY[method as WsRpcMethod] as CollaboratorRpcRule<never>;
    // These check no thread or folder, but still only while this collaborator is let in at all.
    if (rule === "open" || rule === "scoped") {
      return access.isActive(collaboratorId).pipe(
        Effect.orElseSucceed(() => false),
        Effect.flatMap((active) =>
          active
            ? Effect.void
            : Effect.fail(refusal(method, "Your access to this environment has ended.")),
        ),
        Effect.andThen(effect),
      );
    }
    if (rule === "owner_only") return Effect.fail(ownerOnly(method));
    const failedCheck = () => Effect.fail(refusal(method, "Failed to check your access."));
    return Effect.scoped(
      Effect.gen(function* () {
        const changes = yield* collaborators.subscribeChanges;
        // Subscribed before the check, so a terminal that changes in between still wakes it.
        const watchedThreadId =
          "thread" in rule && rule.watchesTerminal === true
            ? rule.threadId(payload as never)
            : undefined;
        const terminalChanged =
          watchedThreadId === undefined || !("thread" in rule)
            ? Stream.empty
            : yield* terminalChanges(watchedThreadId, rule.terminalId?.(payload as never));
        const stillAllowed = yield* authorize(method, rule, payload as never).pipe(
          Effect.catchTags({ ThreadAccessError: failedCheck }),
        );
        const lost = changes.pipe(
          Stream.filter(affectsCollaborator(collaboratorId)),
          Stream.map(() => undefined),
          Stream.merge(terminalChanged),
          Stream.mapEffect(() => stillAllowed.pipe(Effect.orElseSucceed(() => false))),
          Stream.filter((allowed) => !allowed),
          Stream.runHead,
          Effect.andThen(Effect.fail(refusal(method, threadNotVisibleMessage))),
        );
        return yield* Effect.raceFirst(effect, lost);
      }),
    );
  };
};
