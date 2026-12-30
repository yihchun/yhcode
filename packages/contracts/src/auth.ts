import * as Schema from "effect/Schema";
import * as HttpApiSchema from "effect/http-api/HttpApiSchema";

import {
  AuthSessionId,
  ForwardCompatibleArray,
  ClientSurface,
  ClientWebDeployment,
  TrimmedNonEmptyString,
  EnvironmentId,
} from "./baseSchemas.ts";
import { RuntimeMode } from "./providerPolicy.ts";
import { CollaboratorId, CollaboratorSessionSummary } from "./collaborator.ts";

export const ServerAuthPolicy = Schema.Literals([
  "desktop-managed-local",
  "loopback-browser",
  "remote-reachable",
  "unsafe-no-auth",
]);
export type ServerAuthPolicy = typeof ServerAuthPolicy.Type;

export const ServerAuthBootstrapMethod = Schema.Literals(["desktop-bootstrap", "one-time-token"]);
export type ServerAuthBootstrapMethod = typeof ServerAuthBootstrapMethod.Type;

export const ServerAuthSessionMethod = Schema.Literals([
  "browser-session-cookie",
  "bearer-access-token",
  "dpop-access-token",
]);
export type ServerAuthSessionMethod = typeof ServerAuthSessionMethod.Type;

export const AuthOrchestrationReadScope = "orchestration:read" as const;
export const AuthOrchestrationOperateScope = "orchestration:operate" as const;
export const AuthSettingsWriteScope = "settings:write" as const;
// Also decides where credentials go: secret providers, references, and key-bearing endpoints.
export const AuthProvidersManageScope = "providers:manage" as const;
export const AuthEnvironmentMaintainScope = "environment:maintain" as const;
export const AuthPreviewOperateScope = "preview:operate" as const;
export const AuthDiagnosticsReadScope = "diagnostics:read" as const;
export const AuthTerminalReadScope = "terminal:read" as const;
export const AuthTerminalOperateScope = "terminal:operate" as const;
export const AuthSourceControlWriteScope = "source-control:write" as const;
export const AuthFilesystemReadScope = "filesystem:read" as const;
export const AuthFilesystemWriteScope = "filesystem:write" as const;
/** Retained for decoding existing credentials; grants no current RPC access. */
const AuthReviewWriteScope = "review:write" as const;
export const AuthAccessReadScope = "access:read" as const;
export const AuthAccessWriteScope = "access:write" as const;
export const AuthRelayReadScope = "relay:read" as const;
export const AuthRelayWriteScope = "relay:write" as const;
export const AuthRelayConfigureScope = "relay:configure" as const;
export const AuthEnvironmentScope = Schema.Literals([
  AuthOrchestrationReadScope,
  AuthOrchestrationOperateScope,
  AuthSettingsWriteScope,
  AuthProvidersManageScope,
  AuthEnvironmentMaintainScope,
  AuthPreviewOperateScope,
  AuthDiagnosticsReadScope,
  AuthTerminalReadScope,
  AuthTerminalOperateScope,
  AuthFilesystemReadScope,
  AuthFilesystemWriteScope,
  AuthReviewWriteScope,
  AuthSourceControlWriteScope,
  AuthAccessReadScope,
  AuthAccessWriteScope,
  AuthRelayReadScope,
  AuthRelayWriteScope,
  AuthRelayConfigureScope,
]);
export type AuthEnvironmentScope = typeof AuthEnvironmentScope.Type;
export const AuthEnvironmentScopes = Schema.Array(AuthEnvironmentScope);
export type AuthEnvironmentScopes = typeof AuthEnvironmentScopes.Type;

export const AuthGrantScope = Schema.Literals(
  AuthEnvironmentScope.literals.filter((scope) => scope !== AuthReviewWriteScope),
);
export type AuthGrantScope = typeof AuthGrantScope.Type;
export const AuthGrantScopes = Schema.Array(AuthGrantScope);
export type AuthGrantScopes = typeof AuthGrantScopes.Type;

const legacyScopes = new Set<AuthEnvironmentScope>([
  AuthOrchestrationReadScope,
  AuthOrchestrationOperateScope,
  AuthTerminalOperateScope,
  AuthReviewWriteScope,
  AuthAccessReadScope,
  AuthAccessWriteScope,
  AuthRelayReadScope,
  AuthRelayWriteScope,
]);

export function authScopeResponse(scopes: ReadonlyArray<AuthEnvironmentScope>) {
  return { scopes: scopes.filter((scope) => legacyScopes.has(scope)), permissions: scopes };
}

const authScopeResponseFields = {
  scopes: AuthEnvironmentScopes,
  permissions: Schema.optionalKey(ForwardCompatibleArray(AuthEnvironmentScope)),
};

// Client-only fallback for old servers. Servers never expand grants; empty permissions grant nothing.
const legacyParents: Partial<Record<AuthEnvironmentScope, AuthEnvironmentScope>> = {
  [AuthFilesystemReadScope]: AuthOrchestrationReadScope,
  [AuthDiagnosticsReadScope]: AuthOrchestrationReadScope,
  [AuthSettingsWriteScope]: AuthOrchestrationOperateScope,
  [AuthProvidersManageScope]: AuthOrchestrationOperateScope,
  [AuthEnvironmentMaintainScope]: AuthOrchestrationOperateScope,
  [AuthPreviewOperateScope]: AuthOrchestrationOperateScope,
  [AuthSourceControlWriteScope]: AuthOrchestrationOperateScope,
  [AuthFilesystemWriteScope]: AuthOrchestrationOperateScope,
  [AuthTerminalReadScope]: AuthTerminalOperateScope,
};

/** Keep permission denials decodable by clients with the original scope enum. */
export function authScopeRequiredResponse(requiredPermission: AuthEnvironmentScope) {
  return {
    requiredScope:
      requiredPermission === AuthRelayConfigureScope
        ? AuthRelayWriteScope
        : (legacyParents[requiredPermission] ?? requiredPermission),
    requiredPermission,
  };
}

export interface SessionGrantInput {
  readonly authenticated: boolean;
  readonly scopes?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly permissions?: ReadonlyArray<AuthEnvironmentScope> | undefined;
  readonly auth?: { readonly serverUpdateScope?: string | undefined } | undefined;
}

export function sessionGrantsScope(
  session: SessionGrantInput,
  scope: AuthEnvironmentScope,
): boolean {
  if (!session.authenticated) return false;
  if (session.permissions !== undefined) return session.permissions.includes(scope);
  if (session.scopes?.includes(scope)) return true;
  if (session.auth?.serverUpdateScope !== undefined) return false;
  const parent = legacyParents[scope];
  return parent !== undefined && session.scopes?.includes(parent) === true;
}

export function sessionHasLegacyPermissions(session: SessionGrantInput): boolean {
  const permissions = session.permissions;
  return (
    session.authenticated &&
    permissions !== undefined &&
    permissions.every((scope) => legacyScopes.has(scope)) &&
    Object.values(legacyParents).some((parent) => permissions.includes(parent))
  );
}

// Shell and full-access agent scopes already confer access and relay authority.
export const AuthStandardClientScopes = [
  AuthOrchestrationReadScope,
  AuthOrchestrationOperateScope,
  AuthSettingsWriteScope,
  AuthProvidersManageScope,
  AuthEnvironmentMaintainScope,
  AuthPreviewOperateScope,
  AuthDiagnosticsReadScope,
  AuthTerminalReadScope,
  AuthTerminalOperateScope,
  AuthSourceControlWriteScope,
  AuthFilesystemReadScope,
  AuthFilesystemWriteScope,
  AuthRelayReadScope,
  AuthAccessReadScope,
  AuthAccessWriteScope,
  AuthRelayWriteScope,
] as const;

export const AuthAdministrativeClientScopes = [
  ...AuthStandardClientScopes,
  AuthRelayConfigureScope,
] as const;

/** A read-only collaborator: a real boundary, with nothing that runs on this machine. */
export const AuthCollaboratorReadOnlyScopes = [
  AuthOrchestrationReadScope,
  AuthFilesystemReadScope,
] as const satisfies ReadonlyArray<AuthGrantScope>;

/** A workspace collaborator, with no administration of this environment. */
export const AuthCollaboratorWorkspaceScopes = [
  AuthOrchestrationReadScope,
  AuthOrchestrationOperateScope,
  AuthFilesystemReadScope,
  AuthFilesystemWriteScope,
  AuthSourceControlWriteScope,
  AuthTerminalReadScope,
  AuthTerminalOperateScope,
  AuthPreviewOperateScope,
] as const satisfies ReadonlyArray<AuthGrantScope>;

export const CollaboratorPairingProfile = Schema.Literals(["workspace", "read-only"]);
export type CollaboratorPairingProfile = typeof CollaboratorPairingProfile.Type;

/** A collaborator pairing's scopes: its profile, narrowed by any requested scopes. */
export function collaboratorPairingScopes(
  profile: CollaboratorPairingProfile,
  requested?: ReadonlyArray<AuthGrantScope>,
): ReadonlyArray<AuthGrantScope> {
  const allowed: ReadonlyArray<AuthGrantScope> =
    profile === "read-only" ? AuthCollaboratorReadOnlyScopes : AuthCollaboratorWorkspaceScopes;
  return requested === undefined ? allowed : allowed.filter((scope) => requested.includes(scope));
}

/** Comma-separated, as in `CLIENT_CAPABILITIES_QUERY_PARAM`. */
export function hasClientCapability(capabilities: string | undefined, capability: string): boolean {
  return capabilities?.split(",").some((entry) => entry.trim() === capability) ?? false;
}

export const AuthTokenExchangeGrantType =
  "urn:ietf:params:oauth:grant-type:token-exchange" as const;
export const AuthAccessTokenType = "urn:ietf:params:oauth:token-type:access_token" as const;
export const AuthEnvironmentBootstrapTokenType =
  "urn:t3:params:oauth:token-type:environment-bootstrap" as const;

export const ServerAuthDescriptor = Schema.Struct({
  policy: ServerAuthPolicy,
  bootstrapMethods: Schema.Array(ServerAuthBootstrapMethod),
  sessionMethods: Schema.Array(ServerAuthSessionMethod),
  sessionCookieName: TrimmedNonEmptyString,
  /** Older servers omit this and authorize self-updates with orchestration:operate. */
  serverUpdateScope: Schema.optionalKey(Schema.Literal(AuthEnvironmentMaintainScope)),
});
export type ServerAuthDescriptor = typeof ServerAuthDescriptor.Type;

const clientCapabilitiesField = {
  /** Comma-separated wire shapes the client understands; see `hasClientCapability`. */
  capabilities: Schema.optionalKey(Schema.String),
};

export const AuthBrowserSessionRequest = Schema.Struct({
  credential: TrimmedNonEmptyString,
  ...clientCapabilitiesField,
});
export type AuthBrowserSessionRequest = typeof AuthBrowserSessionRequest.Type;

export const AuthBrowserSessionResult = Schema.Struct({
  authenticated: Schema.Literal(true),
  ...authScopeResponseFields,
  sessionMethod: ServerAuthSessionMethod,
  expiresAt: Schema.DateTimeUtc,
  collaborator: Schema.optionalKey(CollaboratorSessionSummary),
});
export type AuthBrowserSessionResult = typeof AuthBrowserSessionResult.Type;

export const AuthClientMetadataDeviceType = Schema.Literals([
  "desktop",
  "mobile",
  "tablet",
  "bot",
  "unknown",
]);
export type AuthClientMetadataDeviceType = typeof AuthClientMetadataDeviceType.Type;

export const AuthClientPresentationMetadata = Schema.Struct({
  label: Schema.optionalKey(TrimmedNonEmptyString),
  deviceType: Schema.optionalKey(AuthClientMetadataDeviceType),
  os: Schema.optionalKey(TrimmedNonEmptyString),
  osMajorVersion: Schema.optionalKey(Schema.Int),
  deviceModel: Schema.optionalKey(TrimmedNonEmptyString),
  surface: Schema.optionalKey(ClientSurface),
  webDeployment: Schema.optionalKey(ClientWebDeployment),
  browser: Schema.optionalKey(TrimmedNonEmptyString),
  appVersion: Schema.optionalKey(TrimmedNonEmptyString),
});
export type AuthClientPresentationMetadata = typeof AuthClientPresentationMetadata.Type;

export const AuthTokenExchangeRequest = Schema.Struct({
  grant_type: Schema.Literal(AuthTokenExchangeGrantType),
  subject_token: TrimmedNonEmptyString,
  /** An access token renews its own session, with a DPoP proof from the key it is bound to. */
  subject_token_type: Schema.Literals([AuthEnvironmentBootstrapTokenType, AuthAccessTokenType]),
  requested_token_type: Schema.Literal(AuthAccessTokenType),
  scope: Schema.optionalKey(TrimmedNonEmptyString),
  /** The account sign-in a T3 Connect session comes from. Only that sign-in can renew it. */
  account_session: Schema.optionalKey(TrimmedNonEmptyString),
  /** Proves that sign-in is still live, to renew the session while T3 Connect is out. */
  account_token: Schema.optionalKey(TrimmedNonEmptyString),
  client_label: Schema.optionalKey(TrimmedNonEmptyString),
  client_device_type: Schema.optionalKey(AuthClientMetadataDeviceType),
  client_os: Schema.optionalKey(TrimmedNonEmptyString),
  ...clientCapabilitiesField,
}).pipe(HttpApiSchema.asFormUrlEncoded());
export type AuthTokenExchangeRequest = typeof AuthTokenExchangeRequest.Type;

export const AuthAccessTokenResult = Schema.Struct({
  access_token: TrimmedNonEmptyString,
  issued_token_type: Schema.Literal(AuthAccessTokenType),
  token_type: Schema.Literals(["Bearer", "DPoP"]),
  expires_in: Schema.Number,
  scope: TrimmedNonEmptyString,
  /** 256-bit base64url key issued once on direct TLS pairing to authenticate later cert changes. */
  pinKey: Schema.optionalKey(TrimmedNonEmptyString),
  collaborator: Schema.optionalKey(CollaboratorSessionSummary),
});
export type AuthAccessTokenResult = typeof AuthAccessTokenResult.Type;

export const AuthWebSocketTicketResult = Schema.Struct({
  ticket: Schema.RedactedFromValue(TrimmedNonEmptyString),
  expiresAt: Schema.DateTimeUtc,
});
export type AuthWebSocketTicketResult = typeof AuthWebSocketTicketResult.Type;

/**
 * Media routes share a ticket across requests; RPC uses a separate ticket.
 * Use a path segment so the DPoP mint proof covers it; `htu` excludes query parameters,
 * which could be stripped to change the ticket's use.
 * Older clients mint at the bare path and receive tickets valid for either use.
 */
export const AuthWebSocketTicketUse = Schema.Literals(["rpc", "media"]);
export type AuthWebSocketTicketUse = typeof AuthWebSocketTicketUse.Type;

export const AuthWebSocketTicketParams = Schema.Struct({ use: AuthWebSocketTicketUse });

export const AuthMcpClientAccess = Schema.Literals([
  "read-only",
  "approval-required",
  "auto-accept-edits",
  "auto",
  "full-access",
]);
export type AuthMcpClientAccess = typeof AuthMcpClientAccess.Type;

/** The scopes an agent session gets for an access level, and a pairing code must carry. */
export const mcpClientScopes = (access: AuthMcpClientAccess): ReadonlyArray<AuthGrantScope> =>
  access === "read-only"
    ? [AuthOrchestrationReadScope]
    : access === "full-access"
      ? [
          AuthOrchestrationReadScope,
          AuthOrchestrationOperateScope,
          AuthSettingsWriteScope,
          AuthSourceControlWriteScope,
        ]
      : [AuthOrchestrationReadScope, AuthOrchestrationOperateScope];

/** A collaborator's agent never changes this environment's settings, even at `full-access`. */
export const collaboratorMcpClientScopes = (
  access: AuthMcpClientAccess,
): ReadonlyArray<AuthGrantScope> =>
  mcpClientScopes(access).filter((scope) => scope !== AuthSettingsWriteScope);

/** The random part of a one-time pairing code: characters from this 32-symbol alphabet. */
export const PAIRING_CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
export const LEGACY_PAIRING_CODE_LENGTH = 12;
export const PAIRING_CODE_LENGTH = 20;
export const LONG_LIVED_PAIRING_CODE_LENGTH = 28;
export const PAIRING_CODE_LONG_LIVED_THRESHOLD_MS = 15 * 60 * 1000;
export const PAIRING_CODE_MAX_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const PAIRING_CODE_ACCEPTED_LENGTHS = [
  LEGACY_PAIRING_CODE_LENGTH,
  PAIRING_CODE_LENGTH,
  LONG_LIVED_PAIRING_CODE_LENGTH,
] as const;
export type PairingCodeTokenLength = (typeof PAIRING_CODE_ACCEPTED_LENGTHS)[number];

export const TlsIdentityAlgorithm = Schema.Literals(["ml-dsa-65", "p256"]);
export type TlsIdentityAlgorithm = typeof TlsIdentityAlgorithm.Type;
export const TLS_IDENTITY_ALGORITHM_PRIORITY: ReadonlyArray<TlsIdentityAlgorithm> = [
  "ml-dsa-65",
  "p256",
];

export const ServerTlsPinInfo = Schema.Struct({
  alg: TlsIdentityAlgorithm,
  pin: TrimmedNonEmptyString,
});
export type ServerTlsPinInfo = typeof ServerTlsPinInfo.Type;

export const AUTH_KEY_PIN_PATH = "/api/auth/key-pin" as const;

export const AuthKeyPinRequest = Schema.Union([
  Schema.Struct({
    v: Schema.Literal(1),
    nonce: TrimmedNonEmptyString,
    codeId: TrimmedNonEmptyString,
  }),
  Schema.Struct({
    v: Schema.Literal(1),
    nonce: TrimmedNonEmptyString,
    sessionId: AuthSessionId,
  }),
  Schema.Struct({
    v: Schema.Literal(1),
    nonce: TrimmedNonEmptyString,
    tokenClaims: TrimmedNonEmptyString,
  }),
]);
export type AuthKeyPinRequest = typeof AuthKeyPinRequest.Type;

export const AuthKeyPinResponse = Schema.Struct({
  environmentId: EnvironmentId,
  algorithms: Schema.Array(TlsIdentityAlgorithm),
  mac: TrimmedNonEmptyString,
});
export type AuthKeyPinResponse = typeof AuthKeyPinResponse.Type;

const MCP_APPROVAL_CODE_PREFIXES = {
  "read-only": "READ",
  "approval-required": "SUPERVISED",
  "auto-accept-edits": "EDITS",
  auto: "AUTO",
  "full-access": "FULL",
} as const satisfies Record<AuthMcpClientAccess, string>;

const PAIRING_CODE_CHAR_PATTERN = new RegExp(`^[${PAIRING_CODE_ALPHABET}]+$`, "i");
const MCP_APPROVAL_CODE_PREFIX_PATTERN = new RegExp(
  `^(${Object.values(MCP_APPROVAL_CODE_PREFIXES).join("|")})-(.+)$`,
  "i",
);

const isAcceptedPairingCodeLength = (length: number): length is PairingCodeTokenLength =>
  length === LEGACY_PAIRING_CODE_LENGTH ||
  length === PAIRING_CODE_LENGTH ||
  length === LONG_LIVED_PAIRING_CODE_LENGTH;

/** A pairing code that approves one agent sign-in at `access`, such as `AUTO-Q8RZ3NWD5KTC...`. */
export const mcpApprovalCode = (access: AuthMcpClientAccess, token: string): string =>
  `${MCP_APPROVAL_CODE_PREFIXES[access]}-${token}`;

export interface NormalizedPairingCode {
  readonly normalized: string;
  readonly token: string;
  readonly tokenLength: PairingCodeTokenLength;
  readonly access?: AuthMcpClientAccess;
}

/**
 * Normalizes a 12-, 20-, or 28-character pairing code (stripping grouping dashes and spaces from
 * the random token part, upper-casing, and preserving any `<LEVEL>-` MCP approval prefix).
 */
export function normalizePairingCode(code: string): NormalizedPairingCode | undefined {
  const trimmed = code.trim();
  const prefixed = MCP_APPROVAL_CODE_PREFIX_PATTERN.exec(trimmed);
  if (prefixed !== null) {
    const prefix = prefixed[1]!.toUpperCase();
    const access = AuthMcpClientAccess.literals.find(
      (level) => MCP_APPROVAL_CODE_PREFIXES[level] === prefix,
    );
    const compact = prefixed[2]!.replace(/[\s-]/g, "");
    // Random unprefixed codes can start with `READ-` or `FULL-`; fall through if the remainder is
    // not a valid token length so valid 20/28-char random codes are not rejected.
    if (
      access !== undefined &&
      isAcceptedPairingCodeLength(compact.length) &&
      PAIRING_CODE_CHAR_PATTERN.test(compact)
    ) {
      const token = compact.toUpperCase();
      return {
        normalized: mcpApprovalCode(access, token),
        token,
        tokenLength: token.length as PairingCodeTokenLength,
        access,
      };
    }
  }
  const compact = trimmed.replace(/[\s-]/g, "");
  if (!isAcceptedPairingCodeLength(compact.length) || !PAIRING_CODE_CHAR_PATTERN.test(compact)) {
    return undefined;
  }
  const token = compact.toUpperCase();
  return {
    normalized: token,
    token,
    tokenLength: token.length as PairingCodeTokenLength,
  };
}

/** Formats a pairing code in four-character dash-separated groups for display. */
export function formatPairingCode(code: string): string {
  const parsed = normalizePairingCode(code);
  if (parsed === undefined) return code;
  const grouped = parsed.token.replace(/(.{4})(?=.)/g, "$1-");
  return parsed.access !== undefined
    ? `${MCP_APPROVAL_CODE_PREFIXES[parsed.access]}-${grouped}`
    : grouped;
}

export type PairingCodeTransportPolicy = "require-pin" | "legacy-plaintext" | "other";

/**
 * Classifies what TLS transport policy a client must enforce for a pairing credential based on the
 * length of its random token part. Only upgraded servers issue 20- and 28-character codes.
 */
export function classifyPairingCodePolicy(code: string): PairingCodeTransportPolicy {
  const parsed = normalizePairingCode(code);
  if (parsed === undefined) return "other";
  return parsed.tokenLength === LEGACY_PAIRING_CODE_LENGTH ? "legacy-plaintext" : "require-pin";
}

/** The level a code approves and the code as issued, or undefined for any other code. */
export function parseMcpApprovalCode(
  code: string,
): { readonly access: AuthMcpClientAccess; readonly code: string } | undefined {
  const parsed = normalizePairingCode(code);
  if (parsed === undefined || parsed.access === undefined) return undefined;
  return { access: parsed.access, code: parsed.normalized };
}

export const AuthPairingCredentialResult = Schema.Struct({
  id: TrimmedNonEmptyString,
  credential: TrimmedNonEmptyString,
  label: Schema.optionalKey(TrimmedNonEmptyString),
  expiresAt: Schema.DateTimeUtc,
  purpose: Schema.optionalKey(Schema.Literal("peer-link")),
  /** Set when the code approves one agent sign-in at this level. Older servers omit it. */
  access: Schema.optionalKey(AuthMcpClientAccess),
  collaboratorId: Schema.optionalKey(CollaboratorId),
});
export type AuthPairingCredentialResult = typeof AuthPairingCredentialResult.Type;

const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/**
 * A short code both sides show for a T3 Connect device, read from its proof key thumbprint.
 * The waiting device and the approver compare it so an approval lands on the device in hand.
 */
export function connectDeviceVerificationCode(proofKeyThumbprint: string): string {
  let code = "";
  for (const character of proofKeyThumbprint.slice(0, 8)) {
    const value = Math.max(0, BASE64URL_ALPHABET.indexOf(character));
    code += PAIRING_CODE_ALPHABET[value % PAIRING_CODE_ALPHABET.length]!;
  }
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}

export const AuthClientMetadata = Schema.Struct({
  label: Schema.optionalKey(TrimmedNonEmptyString),
  ipAddress: Schema.optionalKey(TrimmedNonEmptyString),
  userAgent: Schema.optionalKey(TrimmedNonEmptyString),
  deviceType: AuthClientMetadataDeviceType,
  os: Schema.optionalKey(TrimmedNonEmptyString),
  browser: Schema.optionalKey(TrimmedNonEmptyString),
});
export type AuthClientMetadata = typeof AuthClientMetadata.Type;

/** A T3 Connect device waiting for someone on this environment to approve it. */
export const AuthConnectDeviceRequest = Schema.Struct({
  verificationCode: TrimmedNonEmptyString,
  /** What the device said about itself when it first asked. Absent until it does. */
  client: Schema.optionalKey(AuthClientMetadata),
});
export type AuthConnectDeviceRequest = typeof AuthConnectDeviceRequest.Type;

export const AuthPairingLink = Schema.Struct({
  id: TrimmedNonEmptyString,
  ...authScopeResponseFields,
  subject: TrimmedNonEmptyString,
  label: Schema.optionalKey(TrimmedNonEmptyString),
  createdAt: Schema.DateTimeUtc,
  expiresAt: Schema.DateTimeUtc,
  /** Set while a T3 Connect device waits for approval. Older servers never send it. */
  connectDeviceRequest: Schema.optionalKey(AuthConnectDeviceRequest),
  collaboratorId: Schema.optionalKey(CollaboratorId),
});
export type AuthPairingLink = typeof AuthPairingLink.Type;

/** A T3 Connect device key this environment trusts to connect without asking again. */
export const AuthConnectDevice = Schema.Struct({
  proofKeyThumbprint: TrimmedNonEmptyString,
  verificationCode: TrimmedNonEmptyString,
  client: Schema.optionalKey(AuthClientMetadata),
  approvedAt: Schema.DateTimeUtc,
});
export type AuthConnectDevice = typeof AuthConnectDevice.Type;

export const AuthClientSession = Schema.Struct({
  sessionId: AuthSessionId,
  subject: TrimmedNonEmptyString,
  ...authScopeResponseFields,
  method: ServerAuthSessionMethod,
  client: AuthClientMetadata,
  issuedAt: Schema.DateTimeUtc,
  expiresAt: Schema.DateTimeUtc,
  lastConnectedAt: Schema.NullOr(Schema.DateTimeUtc),
  connected: Schema.Boolean,
  current: Schema.Boolean,
  collaboratorId: Schema.optionalKey(CollaboratorId),
  /**
   * The device key the session is bound to, which `AuthConnectDevice` names too. Revoking a session
   * that has one ends every session of that key. Absent without a key, and from older servers.
   */
  proofKeyThumbprint: Schema.optionalKey(TrimmedNonEmptyString),
});
export type AuthClientSession = typeof AuthClientSession.Type;

export const AuthAccessSnapshot = Schema.Struct({
  pairingLinks: Schema.Array(AuthPairingLink),
  clientSessions: Schema.Array(AuthClientSession),
  /** Older servers omit it; they have no device approval. */
  connectDevices: Schema.optionalKey(Schema.Array(AuthConnectDevice)),
});
export type AuthAccessSnapshot = typeof AuthAccessSnapshot.Type;

export const AuthAccessStreamSnapshotEvent = Schema.Struct({
  version: Schema.Literal(1),
  revision: Schema.Number,
  type: Schema.Literal("snapshot"),
  payload: AuthAccessSnapshot,
});
export type AuthAccessStreamSnapshotEvent = typeof AuthAccessStreamSnapshotEvent.Type;

export const AuthAccessStreamPairingLinkUpsertedEvent = Schema.Struct({
  version: Schema.Literal(1),
  revision: Schema.Number,
  type: Schema.Literal("pairingLinkUpserted"),
  payload: AuthPairingLink,
});
export type AuthAccessStreamPairingLinkUpsertedEvent =
  typeof AuthAccessStreamPairingLinkUpsertedEvent.Type;

export const AuthAccessStreamPairingLinkRemovedEvent = Schema.Struct({
  version: Schema.Literal(1),
  revision: Schema.Number,
  type: Schema.Literal("pairingLinkRemoved"),
  payload: Schema.Struct({
    id: TrimmedNonEmptyString,
  }),
});
export type AuthAccessStreamPairingLinkRemovedEvent =
  typeof AuthAccessStreamPairingLinkRemovedEvent.Type;

export class AuthAccessStreamError extends Schema.TaggedError<AuthAccessStreamError>()(
  "AuthAccessStreamError",
  {
    message: Schema.String,
  },
) {}

export class EnvironmentAuthorizationError extends Schema.TaggedError<EnvironmentAuthorizationError>()(
  "EnvironmentAuthorizationError",
  {
    message: Schema.String,
    requiredScope: AuthEnvironmentScope,
    requiredPermission: Schema.optionalKey(Schema.String),
  },
) {}

export const AuthAccessStreamClientUpsertedEvent = Schema.Struct({
  version: Schema.Literal(1),
  revision: Schema.Number,
  type: Schema.Literal("clientUpserted"),
  payload: AuthClientSession,
});
export type AuthAccessStreamClientUpsertedEvent = typeof AuthAccessStreamClientUpsertedEvent.Type;

export const AuthAccessStreamClientRemovedEvent = Schema.Struct({
  version: Schema.Literal(1),
  revision: Schema.Number,
  type: Schema.Literal("clientRemoved"),
  payload: Schema.Struct({
    sessionId: AuthSessionId,
  }),
});
export type AuthAccessStreamClientRemovedEvent = typeof AuthAccessStreamClientRemovedEvent.Type;

export const AuthAccessStreamEvent = Schema.Union([
  AuthAccessStreamSnapshotEvent,
  AuthAccessStreamPairingLinkUpsertedEvent,
  AuthAccessStreamPairingLinkRemovedEvent,
  AuthAccessStreamClientUpsertedEvent,
  AuthAccessStreamClientRemovedEvent,
]);
export type AuthAccessStreamEvent = typeof AuthAccessStreamEvent.Type;

export const AuthRevokePairingLinkInput = Schema.Struct({
  id: TrimmedNonEmptyString,
});
export type AuthRevokePairingLinkInput = typeof AuthRevokePairingLinkInput.Type;

export const AuthRevokeClientSessionInput = Schema.Struct({
  sessionId: AuthSessionId,
});
export type AuthRevokeClientSessionInput = typeof AuthRevokeClientSessionInput.Type;

export const AuthApproveConnectDeviceInput = Schema.Struct({
  pairingLinkId: TrimmedNonEmptyString,
});
export type AuthApproveConnectDeviceInput = typeof AuthApproveConnectDeviceInput.Type;

export const AuthApproveConnectDeviceResult = Schema.Struct({
  approved: Schema.Boolean,
});
export type AuthApproveConnectDeviceResult = typeof AuthApproveConnectDeviceResult.Type;

export const AuthRevokeConnectDeviceInput = Schema.Struct({
  proofKeyThumbprint: TrimmedNonEmptyString,
});
export type AuthRevokeConnectDeviceInput = typeof AuthRevokeConnectDeviceInput.Type;

export const AuthRevokeConnectDeviceResult = Schema.Struct({
  revoked: Schema.Boolean,
});
export type AuthRevokeConnectDeviceResult = typeof AuthRevokeConnectDeviceResult.Type;

const pairingCredentialFields = {
  label: Schema.optionalKey(TrimmedNonEmptyString),
  scopes: Schema.optionalKey(AuthGrantScopes),
  /** Binds the credential to this collaborator; `scopes` then only narrow its profile. */
  collaboratorId: Schema.optionalKey(CollaboratorId),
  /** With `collaboratorId` on a direct pairing; defaults to `workspace`. */
  collaboratorProfile: Schema.optionalKey(CollaboratorPairingProfile),
  /** How long the code stays unspent; the server's default when absent. */
  ttlMs: Schema.optionalKey(
    Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: PAIRING_CODE_MAX_TTL_MS })),
  ),
};

export const AuthCreatePairingCredentialInput = Schema.Union([
  Schema.Struct({
    ...pairingCredentialFields,
    access: Schema.optionalKey(AuthMcpClientAccess),
    purpose: Schema.optionalKey(Schema.Undefined),
    /**
     * Only a proof from the requesting session's own DPoP key can redeem the code, so a code
     * read off a plain-HTTP network is useless to anyone else. Hosts advertise `sessionKeyPairing`.
     */
    bindToSessionKey: Schema.optionalKey(Schema.Literal(true)),
  }),
  Schema.Struct({
    ...pairingCredentialFields,
    access: AuthMcpClientAccess,
    purpose: Schema.Literal("peer-link"),
  }),
]);
export type AuthCreatePairingCredentialInput = typeof AuthCreatePairingCredentialInput.Type;

/**
 * A collaborator's pairing link. Its own route, so a server without collaborators answers 404
 * instead of ignoring `collaboratorId` and minting an owner's link.
 */
export const AuthCreateCollaboratorPairingCredentialInput = Schema.Union([
  Schema.Struct({
    ...pairingCredentialFields,
    collaboratorId: CollaboratorId,
    access: Schema.optionalKey(AuthMcpClientAccess),
    purpose: Schema.optionalKey(Schema.Undefined),
  }),
  Schema.Struct({
    ...pairingCredentialFields,
    collaboratorId: CollaboratorId,
    access: AuthMcpClientAccess,
    purpose: Schema.Literal("peer-link"),
  }),
]);
export type AuthCreateCollaboratorPairingCredentialInput =
  typeof AuthCreateCollaboratorPairingCredentialInput.Type;

export const AuthSessionState = Schema.Struct({
  authenticated: Schema.Boolean,
  auth: ServerAuthDescriptor,
  scopes: Schema.optionalKey(AuthEnvironmentScopes),
  permissions: authScopeResponseFields.permissions,
  sessionMethod: Schema.optionalKey(ServerAuthSessionMethod),
  /** This client's own session, so it can tell what it did from what another client did. */
  sessionId: Schema.optionalKey(AuthSessionId),
  expiresAt: Schema.optionalKey(Schema.DateTimeUtc),
  /** Present only on a collaborator's session; owner sessions omit it. */
  collaborator: Schema.optionalKey(CollaboratorSessionSummary),
  /**
   * On an unauthenticated answer: the credential was this host's own, for a collaborator whose
   * access ended (revoked, or sharing turned off). A credential this host never signed omits it.
   */
  collaboratorAccessEnded: Schema.optionalKey(Schema.Literal(true)),
});
export type AuthSessionState = typeof AuthSessionState.Type;

export const AuthMcpProtectedResourceMetadata = Schema.Struct({
  resource: Schema.String,
  authorization_servers: Schema.Array(Schema.String),
  scopes_supported: Schema.Array(AuthEnvironmentScope),
  bearer_methods_supported: Schema.Array(Schema.Literal("header")),
  resource_name: Schema.String,
});
export type AuthMcpProtectedResourceMetadata = typeof AuthMcpProtectedResourceMetadata.Type;

export const AuthMcpAuthorizationServerMetadata = Schema.Struct({
  issuer: Schema.String,
  authorization_endpoint: Schema.String,
  token_endpoint: Schema.String,
  registration_endpoint: Schema.String,
  // Older environments do not serve one.
  revocation_endpoint: Schema.optionalKey(Schema.String),
  response_types_supported: Schema.Array(Schema.Literal("code")),
  grant_types_supported: Schema.Array(Schema.Literal("authorization_code")),
  code_challenge_methods_supported: Schema.Array(Schema.Literal("S256")),
  token_endpoint_auth_methods_supported: Schema.Array(Schema.Literal("none")),
  scopes_supported: Schema.Array(AuthEnvironmentScope),
  authorization_response_iss_parameter_supported: Schema.Boolean,
});
export type AuthMcpAuthorizationServerMetadata = typeof AuthMcpAuthorizationServerMetadata.Type;

/**
 * The `software_id` another T3 Code environment registers with when it links
 * to this one. Its session is then a peer link: the work it starts here stays
 * within that link. Claiming it only ever adds limits.
 */
export const MCP_PEER_LINK_SOFTWARE_ID = "t3code-peer-link";

export const AuthMcpClientRegistration = Schema.Struct({
  client_name: Schema.optionalKey(Schema.String),
  software_id: Schema.optionalKey(Schema.String),
  redirect_uris: Schema.optionalKey(Schema.Array(Schema.String)),
  token_endpoint_auth_method: Schema.optionalKey(Schema.String),
});
export type AuthMcpClientRegistration = typeof AuthMcpClientRegistration.Type;

export const AuthMcpRegisteredClient = Schema.Struct({
  client_id: Schema.String,
  client_name: Schema.String,
  redirect_uris: Schema.Array(Schema.String),
  grant_types: Schema.Array(Schema.Literal("authorization_code")),
  response_types: Schema.Array(Schema.Literal("code")),
  token_endpoint_auth_method: Schema.Literal("none"),
}).pipe(HttpApiSchema.status(201));
export type AuthMcpRegisteredClient = typeof AuthMcpRegisteredClient.Type;

export class AuthMcpRegistrationError extends Schema.Error<AuthMcpRegistrationError>(
  "AuthMcpRegistrationError",
)(
  {
    error: Schema.Literals(["invalid_client_metadata", "invalid_redirect_uri"]),
    error_description: Schema.String,
  },
  { httpApiStatus: 400 },
) {
  override get message(): string {
    return this.error_description;
  }
}

/** Fields are optional here because the server validates them. */
export const AuthMcpAuthorizationRequest = Schema.Struct({
  response_type: Schema.optionalKey(Schema.String),
  client_id: Schema.optionalKey(Schema.String),
  redirect_uri: Schema.optionalKey(Schema.String),
  code_challenge: Schema.optionalKey(Schema.String),
  code_challenge_method: Schema.optionalKey(Schema.String),
  state: Schema.optionalKey(Schema.RedactedFromValue(Schema.String)),
  resource: Schema.optionalKey(Schema.String),
});
export type AuthMcpAuthorizationRequest = typeof AuthMcpAuthorizationRequest.Type;

/** Server-validated request details, trusted by the client only for display. */
export const AuthMcpApprovalDetails = Schema.Struct({
  /** Self-declared by the client, so shown as such. */
  clientName: Schema.String,
  redirectHost: Schema.String,
  environmentHost: Schema.String,
  csrfToken: Schema.optionalKey(Schema.String),
  /** Only scopes held by this session qualify; others need a pairing code. Absent with `csrfToken`. */
  oneClickAccess: Schema.optionalKey(Schema.Array(AuthMcpClientAccess)),
  /** A managed policy's runtime-mode ceiling; the page loads without the server's config. */
  runtimeModeCeiling: Schema.optionalKey(
    Schema.Struct({ organization: Schema.String, maxRuntimeMode: RuntimeMode }),
  ),
});
export type AuthMcpApprovalDetails = typeof AuthMcpApprovalDetails.Type;

export const AuthMcpApprovalRedirect = Schema.Struct({
  redirectTo: Schema.String,
});
export type AuthMcpApprovalRedirect = typeof AuthMcpApprovalRedirect.Type;

export const AuthMcpApprovalDecision = Schema.Union([
  Schema.TaggedStruct("deny", {}),
  Schema.TaggedStruct("pairing-code", {
    access: AuthMcpClientAccess,
    code: TrimmedNonEmptyString,
  }),
  Schema.TaggedStruct("browser-session", {
    access: AuthMcpClientAccess,
    csrfToken: Schema.String,
  }),
]);
export type AuthMcpApprovalDecision = typeof AuthMcpApprovalDecision.Type;

export const AuthMcpApprovalDecisionRequest = Schema.Struct({
  authorization: AuthMcpAuthorizationRequest,
  decision: AuthMcpApprovalDecision,
});
export type AuthMcpApprovalDecisionRequest = typeof AuthMcpApprovalDecisionRequest.Type;

export class AuthMcpApprovalError extends Schema.TaggedError<AuthMcpApprovalError>()(
  "AuthMcpApprovalError",
  { message: Schema.String },
  { httpApiStatus: 400 },
) {}

export const AuthMcpTokenRequest = Schema.Struct({
  grant_type: Schema.optionalKey(Schema.String),
  code: Schema.optionalKey(Schema.RedactedFromValue(Schema.String)),
  redirect_uri: Schema.optionalKey(Schema.String),
  client_id: Schema.optionalKey(Schema.String),
  code_verifier: Schema.optionalKey(Schema.RedactedFromValue(Schema.String)),
  resource: Schema.optionalKey(Schema.String),
}).pipe(HttpApiSchema.asFormUrlEncoded());
export type AuthMcpTokenRequest = typeof AuthMcpTokenRequest.Type;

/** RFC 7009: the holder of an access token ends its session. */
export const AuthMcpRevokeRequest = Schema.Struct({
  token: Schema.optionalKey(Schema.RedactedFromValue(Schema.String)),
  token_type_hint: Schema.optionalKey(Schema.String),
}).pipe(HttpApiSchema.asFormUrlEncoded());
export type AuthMcpRevokeRequest = typeof AuthMcpRevokeRequest.Type;

export const AuthMcpTokenResult = Schema.Struct({
  access_token: Schema.String,
  token_type: Schema.Literal("Bearer"),
  expires_in: Schema.Number,
  scope: Schema.String,
  /** 256-bit base64url key issued once on direct TLS pairing to authenticate later cert changes. */
  pinKey: Schema.optionalKey(TrimmedNonEmptyString),
  /** Set when the token acts as one of the issuing host's collaborators. */
  collaborator_id: Schema.optionalKey(CollaboratorId),
});
export type AuthMcpTokenResult = typeof AuthMcpTokenResult.Type;

export class AuthMcpTokenError extends Schema.Error<AuthMcpTokenError>("AuthMcpTokenError")(
  {
    error: Schema.Literals([
      "invalid_request",
      "invalid_client",
      "invalid_grant",
      "unsupported_grant_type",
    ]),
    error_description: Schema.String,
  },
  { httpApiStatus: 400 },
) {
  override get message(): string {
    return this.error_description;
  }
}
