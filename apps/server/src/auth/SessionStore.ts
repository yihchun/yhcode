import {
  AuthAdministrativeClientScopes,
  AuthStandardClientScopes,
  AuthEnvironmentScopes,
  AuthWebSocketTicketUse,
  type AuthClientMetadata,
  type AuthClientSession,
  type AuthEnvironmentScope,
  type ServerAuthSessionMethod,
} from "@t3tools/contracts/auth";
import { AuthSessionId } from "@t3tools/contracts/baseSchemas";
import { RuntimeMode } from "@t3tools/contracts/providerPolicy";
import * as Context from "effect/Context";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as PubSub from "effect/PubSub";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";
import * as Option from "effect/Option";

import * as ServerConfig from "../config.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import * as AuthSessions from "../persistence/AuthSessions.ts";
import type {
  ServerAuthInternalError,
  ServerAuthInvalidCredentialError,
} from "./EnvironmentAuth.ts";
import * as PayloadSigner from "./PayloadSigner.ts";
import * as ServerSecretStore from "./ServerSecretStore.ts";
import {
  REUSABLE_DEV_SESSION_EXPIRES_AT,
  REUSABLE_DEV_SESSION_PREFIX,
  resolveReusableDevAuth,
} from "./ReusableDevAuth.ts";
import {
  base64UrlDecodeUtf8,
  base64UrlEncode,
  resolveLegacySessionCookieName,
  resolveSessionCookieName,
} from "./utils.ts";
import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { deriveSessionPinKey, encodePinKey } from "@t3tools/shared/keyPin";
import * as Deferred from "effect/Deferred";
import * as SqlClient from "effect/sql/SqlClient";
import * as SqlError from "effect/sql/SqlError";

/**
 * Who a session acts as. Every issuance names one, so no path can mint a collaborator's
 * credential as the owner's by leaving it out.
 */
export type SessionPrincipal =
  | { readonly kind: "owner" }
  | { readonly kind: "collaborator"; readonly collaboratorId: CollaboratorId };

export const OWNER_PRINCIPAL: SessionPrincipal = { kind: "owner" };

export const sessionPrincipalOf = (collaboratorId: CollaboratorId | undefined): SessionPrincipal =>
  collaboratorId === undefined ? OWNER_PRINCIPAL : { kind: "collaborator", collaboratorId };

const collaboratorIdOf = (principal: SessionPrincipal) =>
  principal.kind === "collaborator" ? principal.collaboratorId : undefined;

export interface IssuedSession {
  readonly sessionId: AuthSessionId;
  readonly token: string;
  readonly method: ServerAuthSessionMethod;
  readonly client: AuthClientMetadata;
  readonly expiresAt: DateTime.DateTime;
  readonly scopes: ReadonlyArray<AuthEnvironmentScope>;
  readonly proofKeyThumbprint?: string;
  readonly collaboratorId?: CollaboratorId;
}

export interface VerifiedSession {
  readonly sessionId: AuthSessionId;
  readonly token: string;
  readonly method: ServerAuthSessionMethod;
  readonly client: AuthClientMetadata;
  readonly expiresAt?: DateTime.DateTime;
  readonly subject: string;
  readonly scopes: ReadonlyArray<AuthEnvironmentScope>;
  readonly proofKeyThumbprint?: string;
  readonly runtimeModeCeiling?: RuntimeMode;
  /** An MCP client that is another T3 Code environment's peer link. */
  readonly peerLink?: true;
  /** Set on a collaborator's session; absent on the owner's. */
  readonly collaboratorId?: CollaboratorId;
}

export interface VerifiedWebSocketTicket extends VerifiedSession {
  readonly audience?: AuthWebSocketTicketUse;
}

export type SessionCredentialChange =
  | {
      readonly type: "clientUpserted";
      readonly clientSession: AuthClientSession;
    }
  | {
      readonly type: "clientRemoved";
      readonly sessionId: AuthSessionId;
    };

export class MalformedSessionTokenError extends Schema.TaggedError<MalformedSessionTokenError>()(
  "MalformedSessionTokenError",
  {},
) {
  override get message(): string {
    return "Malformed session token.";
  }
}

export class InvalidSessionTokenSignatureError extends Schema.TaggedError<InvalidSessionTokenSignatureError>()(
  "InvalidSessionTokenSignatureError",
  {},
) {
  override get message(): string {
    return "Invalid session token signature.";
  }
}

export class InvalidSessionTokenPayloadError extends Schema.TaggedError<InvalidSessionTokenPayloadError>()(
  "InvalidSessionTokenPayloadError",
  {
    cause: Schema.Defect(),
  },
) {
  override get message(): string {
    return "Invalid session token payload.";
  }
}

export class SessionTokenExpiredError extends Schema.TaggedError<SessionTokenExpiredError>()(
  "SessionTokenExpiredError",
  {
    sessionId: AuthSessionId,
    expiresAt: Schema.DateTimeUtc,
    observedAt: Schema.DateTimeUtc,
  },
) {
  override get message(): string {
    return "Session token expired.";
  }
}

export class UnknownSessionTokenError extends Schema.TaggedError<UnknownSessionTokenError>()(
  "UnknownSessionTokenError",
  {
    sessionId: AuthSessionId,
  },
) {
  override get message(): string {
    return "Unknown session token.";
  }
}

export class SessionTokenNotRenewableError extends Schema.TaggedError<SessionTokenNotRenewableError>()(
  "SessionTokenNotRenewableError",
  {
    sessionId: AuthSessionId,
  },
) {
  override get message(): string {
    return "Session token cannot be renewed with this key.";
  }
}

export class SessionTokenRevokedError extends Schema.TaggedError<SessionTokenRevokedError>()(
  "SessionTokenRevokedError",
  {
    sessionId: AuthSessionId,
    revokedAt: Schema.DateTimeUtc,
    /** The collaborator a verified token acted as, so the client can be told their access ended. */
    collaboratorId: Schema.optionalKey(CollaboratorId),
  },
) {
  override get message(): string {
    return "Session token revoked.";
  }
}

export class InvalidSessionExpirationClaimError extends Schema.TaggedError<InvalidSessionExpirationClaimError>()(
  "InvalidSessionExpirationClaimError",
  {
    sessionId: AuthSessionId,
    expirationClaim: Schema.Number,
  },
) {
  override get message(): string {
    return "Invalid `exp` claim";
  }
}

export class MalformedWebSocketTokenError extends Schema.TaggedError<MalformedWebSocketTokenError>()(
  "MalformedWebSocketTokenError",
  {},
) {
  override get message(): string {
    return "Malformed websocket token.";
  }
}

export class InvalidWebSocketTokenSignatureError extends Schema.TaggedError<InvalidWebSocketTokenSignatureError>()(
  "InvalidWebSocketTokenSignatureError",
  {},
) {
  override get message(): string {
    return "Invalid websocket token signature.";
  }
}

export class InvalidWebSocketTokenPayloadError extends Schema.TaggedError<InvalidWebSocketTokenPayloadError>()(
  "InvalidWebSocketTokenPayloadError",
  {
    cause: Schema.Defect(),
  },
) {
  override get message(): string {
    return "Invalid websocket token payload.";
  }
}

export class WebSocketTokenExpiredError extends Schema.TaggedError<WebSocketTokenExpiredError>()(
  "WebSocketTokenExpiredError",
  {
    sessionId: AuthSessionId,
    expiresAt: Schema.DateTimeUtc,
    observedAt: Schema.DateTimeUtc,
  },
) {
  override get message(): string {
    return "Websocket token expired.";
  }
}

export class UnknownWebSocketSessionError extends Schema.TaggedError<UnknownWebSocketSessionError>()(
  "UnknownWebSocketSessionError",
  {
    sessionId: AuthSessionId,
  },
) {
  override get message(): string {
    return "Unknown websocket session.";
  }
}

export class WebSocketSessionExpiredError extends Schema.TaggedError<WebSocketSessionExpiredError>()(
  "WebSocketSessionExpiredError",
  {
    sessionId: AuthSessionId,
    expiresAt: Schema.DateTimeUtc,
    observedAt: Schema.DateTimeUtc,
  },
) {
  override get message(): string {
    return "Websocket session expired.";
  }
}

export class WebSocketSessionRevokedError extends Schema.TaggedError<WebSocketSessionRevokedError>()(
  "WebSocketSessionRevokedError",
  {
    sessionId: AuthSessionId,
    revokedAt: Schema.DateTimeUtc,
  },
) {
  override get message(): string {
    return "Websocket session revoked.";
  }
}

export const SessionCredentialInvalidError = Schema.Union([
  MalformedSessionTokenError,
  InvalidSessionTokenSignatureError,
  InvalidSessionTokenPayloadError,
  SessionTokenExpiredError,
  UnknownSessionTokenError,
  SessionTokenRevokedError,
  SessionTokenNotRenewableError,
  InvalidSessionExpirationClaimError,
  MalformedWebSocketTokenError,
  InvalidWebSocketTokenSignatureError,
  InvalidWebSocketTokenPayloadError,
  WebSocketTokenExpiredError,
  UnknownWebSocketSessionError,
  WebSocketSessionExpiredError,
  WebSocketSessionRevokedError,
]);
export type SessionCredentialInvalidError = typeof SessionCredentialInvalidError.Type;
export const isSessionCredentialInvalidError = Schema.is(SessionCredentialInvalidError);

const sessionCredentialInternalErrorContext = {
  cause: Schema.Defect(),
};

export class SessionClaimsEncodingError extends Schema.TaggedError<SessionClaimsEncodingError>()(
  "SessionClaimsEncodingError",
  {
    sessionId: AuthSessionId,
    operation: Schema.Literals(["encode_session_claims", "encode_websocket_claims"]),
    ...sessionCredentialInternalErrorContext,
  },
) {
  override get message(): string {
    return "Failed to encode claims";
  }
}

export class SessionCredentialIssueError extends Schema.TaggedError<SessionCredentialIssueError>()(
  "SessionCredentialIssueError",
  {
    sessionId: Schema.optional(AuthSessionId),
    ...sessionCredentialInternalErrorContext,
  },
) {
  override get message(): string {
    return "Failed to issue session credential.";
  }
}

export class SessionCredentialVerificationError extends Schema.TaggedError<SessionCredentialVerificationError>()(
  "SessionCredentialVerificationError",
  {
    sessionId: AuthSessionId,
    ...sessionCredentialInternalErrorContext,
  },
) {
  override get message(): string {
    return "Failed to verify session credential.";
  }
}

export class WebSocketTokenIssueError extends Schema.TaggedError<WebSocketTokenIssueError>()(
  "WebSocketTokenIssueError",
  {
    sessionId: AuthSessionId,
    ...sessionCredentialInternalErrorContext,
  },
) {
  override get message(): string {
    return "Failed to issue websocket token.";
  }
}

export class WebSocketTokenVerificationError extends Schema.TaggedError<WebSocketTokenVerificationError>()(
  "WebSocketTokenVerificationError",
  {
    sessionId: AuthSessionId,
    ...sessionCredentialInternalErrorContext,
  },
) {
  override get message(): string {
    return "Failed to verify websocket token.";
  }
}

export class ActiveSessionsListError extends Schema.TaggedError<ActiveSessionsListError>()(
  "ActiveSessionsListError",
  {
    ...sessionCredentialInternalErrorContext,
  },
) {
  override get message(): string {
    return "Failed to list active sessions.";
  }
}

export class SessionRevocationError extends Schema.TaggedError<SessionRevocationError>()(
  "SessionRevocationError",
  {
    sessionId: AuthSessionId,
    ...sessionCredentialInternalErrorContext,
  },
) {
  override get message(): string {
    return "Failed to revoke session.";
  }
}

export class OtherSessionsRevocationError extends Schema.TaggedError<OtherSessionsRevocationError>()(
  "OtherSessionsRevocationError",
  {
    currentSessionId: AuthSessionId,
    ...sessionCredentialInternalErrorContext,
  },
) {
  override get message(): string {
    return "Failed to revoke other sessions.";
  }
}

export class ProofKeySessionsError extends Schema.TaggedError<ProofKeySessionsError>()(
  "ProofKeySessionsError",
  {
    operation: Schema.Literals(["lookup", "revoke"]),
    ...sessionCredentialInternalErrorContext,
  },
) {
  override get message(): string {
    return `Failed to ${this.operation} sessions by proof key.`;
  }
}

export class CollaboratorSessionsRevocationError extends Schema.TaggedError<CollaboratorSessionsRevocationError>()(
  "CollaboratorSessionsRevocationError",
  {
    ...sessionCredentialInternalErrorContext,
  },
) {
  override get message(): string {
    return "Failed to revoke a collaborator's sessions.";
  }
}

export const SessionCredentialInternalError = Schema.Union([
  SessionClaimsEncodingError,
  SessionCredentialIssueError,
  SessionCredentialVerificationError,
  WebSocketTokenIssueError,
  WebSocketTokenVerificationError,
  ActiveSessionsListError,
  SessionRevocationError,
  OtherSessionsRevocationError,
  ProofKeySessionsError,
  CollaboratorSessionsRevocationError,
]);
export type SessionCredentialInternalError = typeof SessionCredentialInternalError.Type;

export const SessionCredentialError = Schema.Union([
  SessionCredentialInvalidError,
  SessionCredentialInternalError,
]);
export type SessionCredentialError = typeof SessionCredentialError.Type;

/** T3 Connect let a device in. Sessions renewed during an outage keep their first approval. */
export interface ConnectApproval {
  readonly approvedAt: number;
  /** The account sign-in on that device. */
  readonly signInId: string;
}

export class SessionStore extends Context.Service<
  SessionStore,
  {
    readonly cookieName: string;
    readonly legacyCookieName: string | undefined;
    readonly issue: (input: {
      readonly principal: SessionPrincipal;
      readonly ttl?: Duration.Duration;
      readonly subject?: string;
      readonly method?: ServerAuthSessionMethod;
      readonly scopes?: ReadonlyArray<AuthEnvironmentScope>;
      readonly client?: AuthClientMetadata;
      readonly proofKeyThumbprint?: string;
      readonly runtimeModeCeiling?: RuntimeMode;
      readonly peerLink?: boolean;
      readonly replaceActiveForSubjectAndMethod?: boolean;
      readonly replaceSessionId?: AuthSessionId;
      /** Keeps the session alive this long past each renewal; `ttl` then bounds only the token. */
      readonly renewalWindow?: Duration.Duration;
      readonly connectApproval?: ConnectApproval;
    }) => Effect.Effect<IssuedSession, SessionCredentialInternalError>;
    /** The approval behind a T3 Connect session, even an expired one, unless it was revoked. */
    readonly readConnectApproval: (
      token: string,
      proofKeyThumbprint: string,
    ) => Effect.Effect<ConnectApproval, SessionCredentialError>;
    /** Trades a renewable token, even an expired one, for a fresh token on the same session. */
    readonly renew: (
      token: string,
      input: {
        readonly proofKeyThumbprint: string;
        readonly ttl: Duration.Duration;
        readonly renewalWindow: Duration.Duration;
        readonly consumeProof: Effect.Effect<
          void,
          ServerAuthInvalidCredentialError | ServerAuthInternalError
        >;
      },
    ) => Effect.Effect<
      IssuedSession,
      SessionCredentialError | ServerAuthInvalidCredentialError | ServerAuthInternalError
    >;
    readonly verify: (token: string) => Effect.Effect<VerifiedSession, SessionCredentialError>;
    /** Checks that a session row is still present, unrevoked, and unexpired. */
    readonly verifyActive: (
      sessionId: AuthSessionId,
    ) => Effect.Effect<void, SessionCredentialError>;
    /**
     * Moves a live session's expiry to `expiresAt` unless it is already within `step` of it, and
     * returns the expiry it now has. None when it is revoked, expired or missing.
     */
    readonly extend: (
      sessionId: AuthSessionId,
      expiresAt: DateTime.Utc,
      step: Duration.Duration,
    ) => Effect.Effect<Option.Option<DateTime.Utc>, SessionCredentialInternalError>;
    readonly issueWebSocketToken: (
      sessionId: AuthSessionId,
      input?: {
        readonly ttl?: Duration.Duration;
        readonly audience?: AuthWebSocketTicketUse;
        readonly proofKeyThumbprint?: string;
        /** The session's collaborator; verification checks it against the session row. */
        readonly collaboratorId?: CollaboratorId;
      },
    ) => Effect.Effect<
      {
        readonly token: string;
        readonly expiresAt: DateTime.DateTime;
      },
      SessionCredentialInternalError
    >;
    readonly verifyWebSocketToken: (
      token: string,
    ) => Effect.Effect<VerifiedWebSocketTicket, SessionCredentialError>;
    readonly listActive: () => Effect.Effect<
      ReadonlyArray<AuthClientSession>,
      SessionCredentialInternalError
    >;
    readonly streamChanges: Stream.Stream<SessionCredentialChange>;
    /** Completes when a live socket's session is revoked or expires without a renewal for its DPoP key. */
    readonly awaitInvalidation: (
      sessionId: AuthSessionId,
      proofKeyThumbprint?: string,
    ) => Effect.Effect<void, SessionCredentialVerificationError>;
    /** Whether a session is unrevoked (its collaborator's revoke included) and unexpired. */
    readonly isActive: (sessionId: AuthSessionId) => Effect.Effect<boolean>;
    readonly revoke: (
      sessionId: AuthSessionId,
    ) => Effect.Effect<boolean, SessionCredentialInternalError>;
    readonly revokeAllExcept: (
      sessionId: AuthSessionId,
    ) => Effect.Effect<number, SessionCredentialInternalError>;
    readonly proofKeyThumbprintOf: (
      sessionId: AuthSessionId,
    ) => Effect.Effect<Option.Option<string>, SessionCredentialInternalError>;
    /** Revokes every session bound to this DPoP key, so a device it belongs to is cut off now. */
    readonly revokeByProofKey: (
      proofKeyThumbprint: string,
    ) => Effect.Effect<number, SessionCredentialInternalError>;
    /** Revokes every session that acts as this collaborator. */
    readonly revokeByCollaborator: (
      collaboratorId: CollaboratorId,
    ) => Effect.Effect<number, SessionCredentialInternalError>;
    /** Holds `isActive` reads until an enclosing transactional revocation commits or rolls back. */
    readonly withRevocationGate?: <A, E, R>(
      effect: Effect.Effect<A, E, R>,
    ) => Effect.Effect<A, E, R>;
    /** Enters the revocation gate once the SQLite writer is owned; returns an idempotent release fn. */
    readonly enterRevocationGate?: () => () => void;
    readonly markConnected: (sessionId: AuthSessionId) => Effect.Effect<void, never>;
    readonly markDisconnected: (sessionId: AuthSessionId) => Effect.Effect<void, never>;
    /** Derives the 256-bit base64url pin key for a session just issued on a direct TLS socket. */
    readonly derivePinKeyForIssuedSession: (sessionId: AuthSessionId) => Effect.Effect<string>;
    /** Derives the raw 32-byte pin key for a live, non-revoked session (never reusable dev). */
    readonly deriveActiveSessionPinKey: (
      sessionId: AuthSessionId,
    ) => Effect.Effect<Option.Option<Uint8Array>, SessionCredentialInternalError>;
    /** Rebuilds the full signed session token from its claims segment if the session is live. */
    readonly rebuildActiveSessionTokenFromClaims: (
      tokenClaims: string,
    ) => Effect.Effect<Option.Option<string>, SessionCredentialInternalError>;
  }
>()("t3/auth/SessionStore") {}

export const SIGNING_SECRET_NAME = "server-signing-key";
const DEFAULT_SESSION_TTL = Duration.days(30);
const DEFAULT_WEBSOCKET_TOKEN_TTL = Duration.minutes(5);

const SessionClaims = Schema.Struct({
  // Collaborator sessions are v3, which servers that predate collaborators refuse.
  v: Schema.Literals([1, 2, 3]),
  kind: Schema.Literal("session"),
  sid: AuthSessionId,
  sub: Schema.String,
  scopes: AuthEnvironmentScopes,
  method: Schema.Literals(["browser-session-cookie", "bearer-access-token", "dpop-access-token"]),
  jkt: Schema.optionalKey(Schema.String),
  rtc: Schema.optionalKey(RuntimeMode),
  /** Signed, so a client cannot shed its peer link's limits. */
  plk: Schema.optionalKey(Schema.Literal(1)),
  /** Signed, so only sessions issued as renewable can renew. */
  rnw: Schema.optionalKey(Schema.Literal(1)),
  /** The collaborator this session acts as, matched against its row on every use. */
  cid: Schema.optionalKey(CollaboratorId),
  /** Signed, so a client can't change when T3 Connect approved it or for which sign-in. */
  cap: Schema.optionalKey(Schema.Struct({ at: Schema.Number, sid: Schema.String })),
  iat: Schema.Number,
  exp: Schema.Number,
});
type SessionClaims = typeof SessionClaims.Type;

const WebSocketClaims = Schema.Struct({
  v: Schema.Literals([1, 2]),
  kind: Schema.Literal("websocket"),
  sid: AuthSessionId,
  aud: Schema.optionalKey(AuthWebSocketTicketUse),
  jkt: Schema.optionalKey(Schema.String),
  cid: Schema.optionalKey(CollaboratorId),
  iat: Schema.Number,
  exp: Schema.Number,
});
type WebSocketClaims = typeof WebSocketClaims.Type;

const decodeSessionClaims = Schema.decodeUnknownEffect(Schema.fromJsonString(SessionClaims));
const decodeWebSocketClaims = Schema.decodeUnknownEffect(Schema.fromJsonString(WebSocketClaims));

function createDefaultClientMetadata(): AuthClientMetadata {
  return {
    deviceType: "unknown",
  };
}

function toClientMetadata(record: {
  readonly label: string | null;
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
  readonly deviceType: AuthClientMetadata["deviceType"];
  readonly os: string | null;
  readonly browser: string | null;
}): AuthClientMetadata {
  return {
    ...(record.label ? { label: record.label } : {}),
    ...(record.ipAddress ? { ipAddress: record.ipAddress } : {}),
    ...(record.userAgent ? { userAgent: record.userAgent } : {}),
    deviceType: record.deviceType,
    ...(record.os ? { os: record.os } : {}),
    ...(record.browser ? { browser: record.browser } : {}),
  };
}

function toAuthClientSession(input: Omit<AuthClientSession, "current">): AuthClientSession {
  return {
    ...input,
    current: false,
  };
}

const sameCollaborator = (
  claimed: CollaboratorId | undefined,
  row: { readonly collaboratorId: CollaboratorId | null },
) => (claimed ?? null) === row.collaboratorId;

const collaboratorField = (row: { readonly collaboratorId: CollaboratorId | null }) =>
  row.collaboratorId === null ? {} : { collaboratorId: row.collaboratorId };

export const make = Effect.gen(function* () {
  const random = yield* SecureRandom.SecureRandom;
  const sql = yield* SqlClient.SqlClient;
  const serverConfig = yield* ServerConfig.ServerConfig;
  const serverEnvironment = yield* ServerEnvironment.ServerEnvironmentIdentity;
  const secretStore = yield* ServerSecretStore.ServerSecretStore;
  const authSessions = yield* AuthSessions.AuthSessionRepository;
  const signingSecret = yield* secretStore.getOrCreateRandom(SIGNING_SECRET_NAME, 32);
  const signer = yield* PayloadSigner.fromSecret(signingSecret);
  const connectedSessionsRef = yield* Ref.make(new Map<AuthSessionId, number>());
  const changesPubSub = yield* PubSub.unbounded<SessionCredentialChange>();
  // Newest session per DPoP key. A live socket moves to it at expiry, so a
  // client that renews its short-lived token keeps its socket.
  const latestSessionByProofKey = new Map<string, AuthSessionId>();
  const cookieInput = {
    mode: serverConfig.mode,
    port: serverConfig.port,
    host: serverConfig.host,
    instanceKey: serverConfig.stateDir,
    environmentId: yield* serverEnvironment.getEnvironmentId,
    development: serverConfig.devUrl !== undefined,
  } as const;
  const cookieName = resolveSessionCookieName(cookieInput);
  const legacyCookieName = resolveLegacySessionCookieName(cookieInput);
  const devAuth = resolveReusableDevAuth(serverConfig);
  if (devAuth) {
    yield* authSessions
      .createIfAbsent({
        sessionId: devAuth.sessionId,
        subject: "reusable-dev-token",
        scopes: AuthAdministrativeClientScopes,
        method: "browser-session-cookie",
        client: {
          label: "Reusable dev token",
          ipAddress: null,
          userAgent: null,
          deviceType: "unknown",
          os: null,
          browser: null,
        },
        issuedAt: yield* DateTime.now,
        expiresAt: REUSABLE_DEV_SESSION_EXPIRES_AT,
      })
      .pipe(
        Effect.mapError(
          (cause) => new SessionCredentialIssueError({ sessionId: devAuth.sessionId, cause }),
        ),
      );
  }

  const MAX_TRACKED_REVOKED_SESSIONS = 10_000;
  const revokedSessionIdsCache = new Set<AuthSessionId>();
  let revocationVersion = 0;
  let inFlightRevocations = 0;
  let revocationsIdle = Deferred.makeUnsafe<void>();
  Deferred.doneUnsafe(revocationsIdle, Effect.void);

  const markRevokedSessions = (sessionIds: Iterable<AuthSessionId>) => {
    let marked = false;
    for (const id of sessionIds) {
      marked = true;
      if (revokedSessionIdsCache.has(id)) {
        revokedSessionIdsCache.delete(id);
      } else if (revokedSessionIdsCache.size >= MAX_TRACKED_REVOKED_SESSIONS) {
        const oldest = revokedSessionIdsCache.values().next().value;
        if (oldest !== undefined) revokedSessionIdsCache.delete(oldest);
      }
      revokedSessionIdsCache.add(id);
    }
    if (marked) {
      revocationVersion += 1;
    }
  };

  const enterRevocationGate = (): (() => void) => {
    revocationVersion += 1;
    if (inFlightRevocations === 0) {
      revocationsIdle = Deferred.makeUnsafe<void>();
    }
    inFlightRevocations += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      revocationVersion += 1;
      inFlightRevocations = Math.max(0, inFlightRevocations - 1);
      if (inFlightRevocations === 0) {
        Deferred.doneUnsafe(revocationsIdle, Effect.void);
      }
    };
  };

  const withRevocationGate = <A, E, R>(effect: Effect.Effect<A, E, R>): Effect.Effect<A, E, R> =>
    Effect.acquireUseRelease(
      Effect.sync(enterRevocationGate),
      () => effect,
      (release) => Effect.sync(release),
    );

  // Acquires the SQLite writer before entering the revocation gate so callers that read sessions
  // inside a write transaction can never invert lock order with a waiting revocation.
  const runTransactionalRevocation = <A, E>(
    body: Effect.Effect<A, E>,
    mapSqlError: (cause: SqlError.SqlError) => E,
  ): Effect.Effect<A, E> =>
    Effect.suspend(() => {
      let releaseGate: (() => void) | undefined;
      return sql
        .withTransaction(
          Effect.uninterruptible(
            Effect.gen(function* () {
              releaseGate = enterRevocationGate();
              return yield* body;
            }),
          ),
        )
        .pipe(
          Effect.catchIf(SqlError.isSqlError, (cause) => Effect.fail(mapSqlError(cause))),
          Effect.ensuring(
            Effect.sync(() => {
              releaseGate?.();
            }),
          ),
        );
    });

  const emitUpsert = (clientSession: AuthClientSession) =>
    PubSub.publish(changesPubSub, {
      type: "clientUpserted",
      clientSession,
    }).pipe(Effect.asVoid);

  const emitRemoved = (sessionId: AuthSessionId) =>
    PubSub.publish(changesPubSub, {
      type: "clientRemoved",
      sessionId,
    }).pipe(Effect.asVoid);

  const loadActiveSession = Effect.fn("SessionStore.loadActiveSession")(function* (
    sessionId: AuthSessionId,
  ) {
    const row = yield* authSessions.getById({ sessionId });
    if (Option.isNone(row) || row.value.revokedAt !== null) {
      return Option.none<AuthClientSession>();
    }

    const connectedSessions = yield* Ref.get(connectedSessionsRef);
    const connected = connectedSessions.has(row.value.sessionId);
    const now = yield* DateTime.now;
    if (!connected && row.value.expiresAt.epochMilliseconds <= now.epochMilliseconds) {
      return Option.none<AuthClientSession>();
    }
    return Option.some(
      toAuthClientSession({
        sessionId: row.value.sessionId,
        subject: row.value.subject,
        scopes: row.value.scopes,
        method: row.value.method,
        client: toClientMetadata(row.value.client),
        issuedAt: row.value.issuedAt,
        expiresAt: row.value.expiresAt,
        lastConnectedAt: row.value.lastConnectedAt,
        connected,
        ...(row.value.proofKeyThumbprint
          ? { proofKeyThumbprint: row.value.proofKeyThumbprint }
          : {}),
        ...collaboratorField(row.value),
      }),
    );
  });

  const markConnected: SessionStore["Service"]["markConnected"] = (sessionId) =>
    Ref.modify(connectedSessionsRef, (current) => {
      const next = new Map(current);
      const wasDisconnected = !next.has(sessionId);
      next.set(sessionId, (next.get(sessionId) ?? 0) + 1);
      return [wasDisconnected, next] as const;
    }).pipe(
      Effect.flatMap((wasDisconnected) =>
        wasDisconnected
          ? DateTime.now.pipe(
              Effect.flatMap((lastConnectedAt) =>
                authSessions.setLastConnectedAt({
                  sessionId,
                  lastConnectedAt,
                }),
              ),
            )
          : Effect.void,
      ),
      Effect.flatMap(() => loadActiveSession(sessionId)),
      Effect.flatMap((session) =>
        Option.isSome(session) ? emitUpsert(session.value) : Effect.void,
      ),
      Effect.catchCause((cause) =>
        Effect.logError("Failed to publish connected-session auth update.").pipe(
          Effect.annotateLogs({
            sessionId,
            cause,
          }),
        ),
      ),
      Effect.withSpan("SessionStore.markConnected"),
    );

  const markDisconnected: SessionStore["Service"]["markDisconnected"] = (sessionId) =>
    Ref.update(connectedSessionsRef, (current) => {
      const next = new Map(current);
      const remaining = (next.get(sessionId) ?? 0) - 1;
      if (remaining > 0) {
        next.set(sessionId, remaining);
      } else {
        next.delete(sessionId);
      }
      return next;
    }).pipe(
      Effect.flatMap(() => loadActiveSession(sessionId)),
      Effect.flatMap((session) =>
        Option.isSome(session) ? emitUpsert(session.value) : emitRemoved(sessionId),
      ),
      Effect.catchCause((cause) =>
        Effect.logError("Failed to publish disconnected-session auth update.").pipe(
          Effect.annotateLogs({
            sessionId,
            cause,
          }),
        ),
      ),
      Effect.withSpan("SessionStore.markDisconnected"),
    );

  const encodeClaims = Schema.encodeEffect(Schema.fromJsonString(SessionClaims));
  const signClaims = Effect.fnUntraced(function* (claims: SessionClaims) {
    const encodedPayload = yield* encodeClaims(claims).pipe(
      Effect.map(base64UrlEncode),
      Effect.mapError(
        (cause) =>
          new SessionCredentialIssueError({
            sessionId: claims.sid,
            cause: new SessionClaimsEncodingError({
              sessionId: claims.sid,
              operation: "encode_session_claims",
              cause,
            }),
          }),
      ),
    );
    return `${encodedPayload}.${yield* signer.sign(encodedPayload)}`;
  });
  const issue: SessionStore["Service"]["issue"] = Effect.fn("SessionStore.issue")(
    function* (input) {
      const sessionId = AuthSessionId.make(
        yield* random
          .uuidV4()
          .pipe(Effect.mapError((cause) => new SessionCredentialIssueError({ cause }))),
      );
      const issuedAt = yield* DateTime.now;
      const expiresAt = DateTime.add(issuedAt, {
        milliseconds: Duration.toMillis(input.ttl ?? DEFAULT_SESSION_TTL),
      });
      const sessionExpiresAt = input.renewalWindow
        ? DateTime.add(issuedAt, { milliseconds: Duration.toMillis(input.renewalWindow) })
        : expiresAt;
      const collaboratorId = collaboratorIdOf(input.principal);
      const claims: SessionClaims = {
        v: collaboratorId === undefined ? 1 : 3,
        kind: "session",
        sid: sessionId,
        sub: input.subject ?? "browser",
        scopes: input.scopes ?? AuthStandardClientScopes,
        method: input.method ?? "browser-session-cookie",
        ...(input.proofKeyThumbprint ? { jkt: input.proofKeyThumbprint } : {}),
        ...(input.runtimeModeCeiling ? { rtc: input.runtimeModeCeiling } : {}),
        ...(input.peerLink === true ? { plk: 1 as const } : {}),
        ...(input.renewalWindow ? { rnw: 1 as const } : {}),
        ...(collaboratorId === undefined ? {} : { cid: collaboratorId }),
        ...(input.connectApproval
          ? { cap: { at: input.connectApproval.approvedAt, sid: input.connectApproval.signInId } }
          : {}),
        iat: issuedAt.epochMilliseconds,
        exp: expiresAt.epochMilliseconds,
      };

      const token = yield* signClaims(claims);
      const client = input.client ?? createDefaultClientMetadata();
      const sessionRecord = {
        sessionId,
        subject: claims.sub,
        scopes: claims.scopes,
        method: claims.method,
        client: {
          label: client.label ?? null,
          ipAddress: client.ipAddress ?? null,
          userAgent: client.userAgent ?? null,
          deviceType: client.deviceType,
          os: client.os ?? null,
          browser: client.browser ?? null,
        },
        issuedAt,
        expiresAt: sessionExpiresAt,
        ...(claims.jkt ? { proofKeyThumbprint: claims.jkt } : {}),
        ...(collaboratorId === undefined ? {} : { collaboratorId }),
      } satisfies AuthSessions.CreateAuthSessionInput;
      const isReplacing =
        input.replaceSessionId !== undefined || input.replaceActiveForSubjectAndMethod;
      const runIssueWrite = Effect.gen(function* () {
        const replacedSessionIds = yield* (
          isReplacing
            ? authSessions.createReplacingActive({
                session: sessionRecord,
                revokedAt: issuedAt,
                ...(input.replaceSessionId !== undefined
                  ? { replaceSessionId: input.replaceSessionId }
                  : {}),
              })
            : authSessions.create(sessionRecord).pipe(Effect.as([] as ReadonlyArray<AuthSessionId>))
        ).pipe(Effect.mapError((cause) => new SessionCredentialIssueError({ sessionId, cause })));
        yield* sql.afterCommit(
          Effect.gen(function* () {
            if (replacedSessionIds.length > 0) {
              markRevokedSessions(replacedSessionIds);
            }
            if (claims.jkt) latestSessionByProofKey.set(claims.jkt, sessionId);
            if (replacedSessionIds.length > 0) {
              yield* Ref.update(connectedSessionsRef, (current) => {
                const next = new Map(current);
                for (const replacedSessionId of replacedSessionIds) {
                  next.delete(replacedSessionId);
                }
                return next;
              });
              yield* Effect.forEach(replacedSessionIds, emitRemoved, {
                concurrency: "unbounded",
                discard: true,
              });
            }
            yield* emitUpsert(
              toAuthClientSession({
                sessionId,
                subject: claims.sub,
                scopes: claims.scopes,
                method: claims.method,
                client,
                issuedAt,
                expiresAt: sessionExpiresAt,
                lastConnectedAt: null,
                connected: false,
                ...(collaboratorId === undefined ? {} : { collaboratorId }),
                ...(claims.jkt ? { proofKeyThumbprint: claims.jkt } : {}),
              }),
            );
          }),
        );
      });
      yield* isReplacing
        ? runTransactionalRevocation(
            runIssueWrite,
            (cause) => new SessionCredentialIssueError({ sessionId, cause }),
          )
        : runIssueWrite;

      return {
        sessionId,
        token,
        method: claims.method,
        client,
        expiresAt: expiresAt,
        scopes: claims.scopes,
        ...(claims.jkt ? { proofKeyThumbprint: claims.jkt } : {}),
        ...(collaboratorId === undefined ? {} : { collaboratorId }),
      } satisfies IssuedSession;
    },
  );

  const verify: SessionStore["Service"]["verify"] = Effect.fn("SessionStore.verify")(
    function* (token) {
      if (devAuth?.matches(token)) {
        const row = yield* authSessions
          .getById({ sessionId: devAuth.sessionId })
          .pipe(
            Effect.mapError(
              (cause) =>
                new SessionCredentialVerificationError({ sessionId: devAuth.sessionId, cause }),
            ),
          );
        if (Option.isNone(row)) {
          return yield* new UnknownSessionTokenError({ sessionId: devAuth.sessionId });
        }
        if (row.value.revokedAt !== null) {
          return yield* new SessionTokenRevokedError({
            sessionId: devAuth.sessionId,
            revokedAt: row.value.revokedAt,
          });
        }
        const observedAt = yield* DateTime.now;
        if (row.value.expiresAt.epochMilliseconds <= observedAt.epochMilliseconds) {
          return yield* new SessionTokenExpiredError({
            sessionId: devAuth.sessionId,
            expiresAt: row.value.expiresAt,
            observedAt,
          });
        }
        return {
          sessionId: row.value.sessionId,
          token,
          method: row.value.method,
          client: toClientMetadata(row.value.client),
          expiresAt: row.value.expiresAt,
          subject: row.value.subject,
          scopes: row.value.scopes,
        } satisfies VerifiedSession;
      }
      const [encodedPayload, signature, extra] = token.split(".");
      if (!encodedPayload || !signature || extra !== undefined) {
        return yield* new MalformedSessionTokenError({});
      }

      if (!(yield* signer.verify(encodedPayload, signature))) {
        return yield* new InvalidSessionTokenSignatureError({});
      }

      const claims = yield* decodeSessionClaims(base64UrlDecodeUtf8(encodedPayload)).pipe(
        Effect.mapError((cause) => new InvalidSessionTokenPayloadError({ cause })),
      );

      const observedAt = yield* DateTime.now;
      const expiresAt = DateTime.make(claims.exp);
      if (Option.isNone(expiresAt)) {
        return yield* new InvalidSessionExpirationClaimError({
          sessionId: claims.sid,
          expirationClaim: claims.exp,
        });
      }
      // A peer link's session renews while it is used and its token is never
      // reissued, so the session row holds its deadline, not the token.
      const rowHoldsDeadline = claims.plk === 1;

      const row = yield* authSessions
        .getById({ sessionId: claims.sid })
        .pipe(
          Effect.mapError(
            (cause) => new SessionCredentialVerificationError({ sessionId: claims.sid, cause }),
          ),
        );
      if (Option.isNone(row)) {
        return yield* new UnknownSessionTokenError({ sessionId: claims.sid });
      }
      if (row.value.revokedAt !== null) {
        return yield* new SessionTokenRevokedError({
          sessionId: claims.sid,
          revokedAt: row.value.revokedAt,
          ...(sameCollaborator(claims.cid, row.value) ? collaboratorField(row.value) : {}),
        });
      }
      if (!sameCollaborator(claims.cid, row.value)) {
        return yield* new UnknownSessionTokenError({ sessionId: claims.sid });
      }
      if (!rowHoldsDeadline && claims.exp <= observedAt.epochMilliseconds) {
        return yield* new SessionTokenExpiredError({
          sessionId: claims.sid,
          expiresAt: expiresAt.value,
          observedAt,
        });
      }
      if (row.value.expiresAt.epochMilliseconds <= observedAt.epochMilliseconds) {
        return yield* new SessionTokenExpiredError({
          sessionId: claims.sid,
          expiresAt: row.value.expiresAt,
          observedAt,
        });
      }

      return {
        sessionId: claims.sid,
        token,
        method: claims.method,
        client: toClientMetadata(row.value.client),
        expiresAt: rowHoldsDeadline ? row.value.expiresAt : expiresAt.value,
        subject: claims.sub,
        scopes: row.value.scopes,
        ...(claims.jkt ? { proofKeyThumbprint: claims.jkt } : {}),
        ...(claims.rtc ? { runtimeModeCeiling: claims.rtc } : {}),
        ...(claims.plk === 1 ? { peerLink: true as const } : {}),
        ...collaboratorField(row.value),
      } satisfies VerifiedSession;
    },
  );

  const verifyActive: SessionStore["Service"]["verifyActive"] = Effect.fn(
    "SessionStore.verifyActive",
  )(function* (sessionId) {
    const row = yield* authSessions
      .getById({ sessionId })
      .pipe(
        Effect.mapError((cause) => new SessionCredentialVerificationError({ sessionId, cause })),
      );
    if (Option.isNone(row)) {
      return yield* new UnknownSessionTokenError({ sessionId });
    }
    if (row.value.revokedAt !== null) {
      return yield* new SessionTokenRevokedError({
        sessionId,
        revokedAt: row.value.revokedAt,
      });
    }
    const observedAt = yield* DateTime.now;
    if (row.value.expiresAt.epochMilliseconds <= observedAt.epochMilliseconds) {
      return yield* new SessionTokenExpiredError({
        sessionId,
        expiresAt: row.value.expiresAt,
        observedAt,
      });
    }
  });

  const extend: SessionStore["Service"]["extend"] = Effect.fn("SessionStore.extend")(
    function* (sessionId, expiresAt, step) {
      const now = yield* DateTime.now;
      // The step is checked in the update, so of two uses that read the same expiry one writes.
      const extended = yield* authSessions.extend({
        sessionId,
        expiresAt,
        now,
        onlyIfExpiresBy: DateTime.subtract(expiresAt, { milliseconds: Duration.toMillis(step) }),
      });
      if (!extended) {
        const row = yield* authSessions.getById({ sessionId });
        return Option.filter(
          Option.map(row, (current) => current.expiresAt),
          (current) =>
            Option.exists(row, (session) => session.revokedAt === null) &&
            DateTime.isGreaterThan(current, now),
        );
      }
      const session = yield* loadActiveSession(sessionId);
      if (Option.isSome(session)) yield* emitUpsert(session.value);
      return Option.some(expiresAt);
    },
    (effect, sessionId) =>
      Effect.mapError(
        effect,
        (cause) => new SessionCredentialVerificationError({ sessionId, cause }),
      ),
  );

  const readConnectApproval: SessionStore["Service"]["readConnectApproval"] = Effect.fn(
    "SessionStore.readConnectApproval",
  )(function* (token, proofKeyThumbprint) {
    const [encodedPayload, signature, extra] = token.split(".");
    if (!encodedPayload || !signature || extra !== undefined) {
      return yield* new MalformedSessionTokenError({});
    }
    if (!(yield* signer.verify(encodedPayload, signature))) {
      return yield* new InvalidSessionTokenSignatureError({});
    }
    const { sid, jkt, cap, cid } = yield* decodeSessionClaims(
      base64UrlDecodeUtf8(encodedPayload),
    ).pipe(Effect.mapError((cause) => new InvalidSessionTokenPayloadError({ cause })));
    if (cap === undefined || jkt !== proofKeyThumbprint) {
      return yield* new SessionTokenNotRenewableError({ sessionId: sid });
    }
    const row = yield* authSessions
      .getById({ sessionId: sid })
      .pipe(
        Effect.mapError(
          (cause) => new SessionCredentialVerificationError({ sessionId: sid, cause }),
        ),
      );
    if (Option.isNone(row)) return yield* new UnknownSessionTokenError({ sessionId: sid });
    const { revokedAt } = row.value;
    if (revokedAt !== null)
      return yield* new SessionTokenRevokedError({ sessionId: sid, revokedAt });
    if (!sameCollaborator(cid, row.value)) {
      return yield* new SessionTokenNotRenewableError({ sessionId: sid });
    }
    return { approvedAt: cap.at, signInId: cap.sid };
  });

  const renew: SessionStore["Service"]["renew"] = Effect.fn("SessionStore.renew")(
    function* (token, input) {
      const [encodedPayload, signature, extra] = token.split(".");
      if (!encodedPayload || !signature || extra !== undefined) {
        return yield* new MalformedSessionTokenError({});
      }
      if (!(yield* signer.verify(encodedPayload, signature))) {
        return yield* new InvalidSessionTokenSignatureError({});
      }
      const claims = yield* decodeSessionClaims(base64UrlDecodeUtf8(encodedPayload)).pipe(
        Effect.mapError((cause) => new InvalidSessionTokenPayloadError({ cause })),
      );
      // The token's own expiry is ignored here: the session row's expiry is the renewal window.
      if (claims.rnw !== 1 || claims.jkt !== input.proofKeyThumbprint) {
        return yield* new SessionTokenNotRenewableError({ sessionId: claims.sid });
      }
      const row = yield* authSessions
        .getById({ sessionId: claims.sid })
        .pipe(
          Effect.mapError(
            (cause) => new SessionCredentialVerificationError({ sessionId: claims.sid, cause }),
          ),
        );
      if (Option.isNone(row)) {
        return yield* new UnknownSessionTokenError({ sessionId: claims.sid });
      }
      if (row.value.revokedAt !== null) {
        return yield* new SessionTokenRevokedError({
          sessionId: claims.sid,
          revokedAt: row.value.revokedAt,
          ...(sameCollaborator(claims.cid, row.value) ? collaboratorField(row.value) : {}),
        });
      }
      if (!sameCollaborator(claims.cid, row.value)) {
        return yield* new SessionTokenNotRenewableError({ sessionId: claims.sid });
      }
      const now = yield* DateTime.now;
      if (row.value.expiresAt.epochMilliseconds <= now.epochMilliseconds) {
        return yield* new SessionTokenExpiredError({
          sessionId: claims.sid,
          expiresAt: row.value.expiresAt,
          observedAt: now,
        });
      }
      yield* input.consumeProof;
      const expiresAt = DateTime.add(now, { milliseconds: Duration.toMillis(input.ttl) });
      const extended = yield* authSessions
        .extend({
          sessionId: claims.sid,
          expiresAt: DateTime.add(now, { milliseconds: Duration.toMillis(input.renewalWindow) }),
          now,
        })
        .pipe(
          Effect.mapError(
            (cause) => new SessionCredentialIssueError({ sessionId: claims.sid, cause }),
          ),
        );
      // A revoke can land between the read above and the update.
      if (!extended) {
        return yield* new SessionTokenNotRenewableError({ sessionId: claims.sid });
      }
      const renewedToken = yield* signClaims({
        ...claims,
        iat: now.epochMilliseconds,
        exp: expiresAt.epochMilliseconds,
      });
      const session = yield* loadActiveSession(claims.sid).pipe(
        Effect.mapError(
          (cause) => new SessionCredentialVerificationError({ sessionId: claims.sid, cause }),
        ),
      );
      if (Option.isSome(session)) yield* emitUpsert(session.value);
      return {
        sessionId: claims.sid,
        token: renewedToken,
        method: claims.method,
        client: toClientMetadata(row.value.client),
        expiresAt,
        scopes: row.value.scopes,
        proofKeyThumbprint: input.proofKeyThumbprint,
        ...collaboratorField(row.value),
      } satisfies IssuedSession;
    },
  );

  const encodeWsClaims = Schema.encodeEffect(Schema.fromJsonString(WebSocketClaims));
  const issueWebSocketToken: SessionStore["Service"]["issueWebSocketToken"] = Effect.fn(
    "SessionStore.issueWebSocketToken",
  )(function* (sessionId, input) {
    const issuedAt = yield* DateTime.now;
    const expiresAt = DateTime.add(issuedAt, {
      milliseconds: Duration.toMillis(input?.ttl ?? DEFAULT_WEBSOCKET_TOKEN_TTL),
    });
    const claims: WebSocketClaims = {
      v: input?.collaboratorId === undefined ? 1 : 2,
      kind: "websocket",
      sid: sessionId,
      ...(input?.audience ? { aud: input.audience } : {}),
      ...(input?.proofKeyThumbprint ? { jkt: input.proofKeyThumbprint } : {}),
      ...(input?.collaboratorId === undefined ? {} : { cid: input.collaboratorId }),
      iat: issuedAt.epochMilliseconds,
      exp: expiresAt.epochMilliseconds,
    };
    const encodedPayload = yield* encodeWsClaims(claims).pipe(
      Effect.map(base64UrlEncode),
      Effect.mapError(
        (cause) =>
          new WebSocketTokenIssueError({
            sessionId,
            cause: new SessionClaimsEncodingError({
              sessionId,
              operation: "encode_websocket_claims",
              cause,
            }),
          }),
      ),
    );
    const signature = yield* signer.sign(encodedPayload);
    return {
      token: `${encodedPayload}.${signature}`,
      expiresAt,
    };
  });

  const verifyWebSocketToken: SessionStore["Service"]["verifyWebSocketToken"] = Effect.fn(
    "SessionStore.verifyWebSocketToken",
  )(function* (token) {
    const [encodedPayload, signature, extra] = token.split(".");
    if (!encodedPayload || !signature || extra !== undefined) {
      return yield* new MalformedWebSocketTokenError({});
    }

    if (!(yield* signer.verify(encodedPayload, signature))) {
      return yield* new InvalidWebSocketTokenSignatureError({});
    }

    const claims = yield* decodeWebSocketClaims(base64UrlDecodeUtf8(encodedPayload)).pipe(
      Effect.mapError((cause) => new InvalidWebSocketTokenPayloadError({ cause })),
    );
    if (claims.sid.startsWith(REUSABLE_DEV_SESSION_PREFIX) && claims.sid !== devAuth?.sessionId) {
      return yield* new UnknownWebSocketSessionError({ sessionId: claims.sid });
    }

    const observedAt = yield* DateTime.now;
    const expiresAt = DateTime.make(claims.exp);
    if (Option.isNone(expiresAt)) {
      return yield* new InvalidSessionExpirationClaimError({
        sessionId: claims.sid,
        expirationClaim: claims.exp,
      });
    }
    if (claims.exp <= observedAt.epochMilliseconds) {
      return yield* new WebSocketTokenExpiredError({
        sessionId: claims.sid,
        expiresAt: expiresAt.value,
        observedAt,
      });
    }

    const row = yield* authSessions
      .getById({ sessionId: claims.sid })
      .pipe(
        Effect.mapError(
          (cause) => new WebSocketTokenVerificationError({ sessionId: claims.sid, cause }),
        ),
      );
    if (Option.isNone(row)) {
      return yield* new UnknownWebSocketSessionError({ sessionId: claims.sid });
    }
    if (row.value.revokedAt !== null) {
      return yield* new WebSocketSessionRevokedError({
        sessionId: claims.sid,
        revokedAt: row.value.revokedAt,
      });
    }
    if (!sameCollaborator(claims.cid, row.value)) {
      return yield* new UnknownWebSocketSessionError({ sessionId: claims.sid });
    }
    if (row.value.expiresAt.epochMilliseconds <= observedAt.epochMilliseconds) {
      return yield* new WebSocketSessionExpiredError({
        sessionId: claims.sid,
        expiresAt: row.value.expiresAt,
        observedAt,
      });
    }

    return {
      sessionId: row.value.sessionId,
      token,
      method: row.value.method,
      client: toClientMetadata(row.value.client),
      expiresAt: row.value.expiresAt,
      subject: row.value.subject,
      scopes: row.value.scopes,
      ...(claims.aud ? { audience: claims.aud } : {}),
      ...(claims.jkt ? { proofKeyThumbprint: claims.jkt } : {}),
      ...collaboratorField(row.value),
    } satisfies VerifiedWebSocketTicket;
  });

  const listActive: SessionStore["Service"]["listActive"] = Effect.fn("SessionStore.listActive")(
    function* () {
      const now = yield* DateTime.now;
      const connectedSessions = yield* Ref.get(connectedSessionsRef);
      const rows = yield* authSessions.listActive({
        now,
        connectedSessionIds: Array.from(connectedSessions.keys()),
      });

      return rows.map((row) =>
        toAuthClientSession({
          sessionId: row.sessionId,
          subject: row.subject,
          scopes: row.scopes,
          method: row.method,
          client: toClientMetadata(row.client),
          issuedAt: row.issuedAt,
          expiresAt: row.expiresAt,
          lastConnectedAt: row.lastConnectedAt,
          connected: connectedSessions.has(row.sessionId),
          ...(row.proofKeyThumbprint ? { proofKeyThumbprint: row.proofKeyThumbprint } : {}),
          ...collaboratorField(row),
        }),
      );
    },
    Effect.mapError((cause) => new ActiveSessionsListError({ cause })),
  );

  const revoke: SessionStore["Service"]["revoke"] = Effect.fn("SessionStore.revoke")(
    function* (sessionId) {
      const revokedAt = yield* DateTime.now;
      return yield* runTransactionalRevocation(
        Effect.gen(function* () {
          const wasRevoked = yield* authSessions
            .revoke({
              sessionId,
              revokedAt,
            })
            .pipe(Effect.mapError((cause) => new SessionRevocationError({ sessionId, cause })));
          if (wasRevoked) {
            yield* sql.afterCommit(
              Effect.sync(() => {
                markRevokedSessions([sessionId]);
              }).pipe(
                Effect.andThen(
                  Ref.update(connectedSessionsRef, (current) => {
                    const next = new Map(current);
                    next.delete(sessionId);
                    return next;
                  }),
                ),
                Effect.andThen(emitRemoved(sessionId)),
              ),
            );
          }
          return wasRevoked;
        }),
        (cause) => new SessionRevocationError({ sessionId, cause }),
      );
    },
  );

  const proofKeyThumbprintOf: SessionStore["Service"]["proofKeyThumbprintOf"] = (sessionId) =>
    authSessions
      .getProofKeyThumbprint({ sessionId })
      .pipe(Effect.mapError((cause) => new ProofKeySessionsError({ operation: "lookup", cause })));

  const revokeByProofKey: SessionStore["Service"]["revokeByProofKey"] = Effect.fn(
    "SessionStore.revokeByProofKey",
  )(function* (proofKeyThumbprint) {
    const revokedAt = yield* DateTime.now;
    const revokedSessionIds = yield* runTransactionalRevocation(
      Effect.gen(function* () {
        const ids = yield* authSessions
          .revokeByProofKey({ proofKeyThumbprint, revokedAt })
          .pipe(
            Effect.mapError((cause) => new ProofKeySessionsError({ operation: "revoke", cause })),
          );
        if (ids.length > 0) {
          yield* sql.afterCommit(
            Effect.sync(() => {
              markRevokedSessions(ids);
            }).pipe(
              Effect.andThen(
                Ref.update(connectedSessionsRef, (current) => {
                  const next = new Map(current);
                  for (const revokedSessionId of ids) next.delete(revokedSessionId);
                  return next;
                }),
              ),
              Effect.andThen(Effect.forEach(ids, emitRemoved, { discard: true })),
            ),
          );
        }
        return ids;
      }),
      (cause) => new ProofKeySessionsError({ operation: "revoke", cause }),
    );
    return revokedSessionIds.length;
  });

  const revokeByCollaborator: SessionStore["Service"]["revokeByCollaborator"] = Effect.fn(
    "SessionStore.revokeByCollaborator",
  )(function* (collaboratorId) {
    const revokedAt = yield* DateTime.now;
    const revokedSessionIds = yield* runTransactionalRevocation(
      Effect.gen(function* () {
        const ids = yield* authSessions
          .revokeByCollaborator({ collaboratorId, revokedAt })
          .pipe(Effect.mapError((cause) => new CollaboratorSessionsRevocationError({ cause })));
        // Callers run this inside a sign-out's transaction. A socket woken before the commit would
        // read the row on another connection, find it live and sleep until expiry; a rollback must
        // leave the sessions connected.
        yield* sql.afterCommit(
          Effect.sync(() => {
            markRevokedSessions(ids);
          }).pipe(
            Effect.andThen(
              Ref.update(connectedSessionsRef, (current) => {
                const next = new Map(current);
                for (const revokedSessionId of ids) next.delete(revokedSessionId);
                return next;
              }),
            ),
            Effect.andThen(Effect.forEach(ids, emitRemoved, { discard: true })),
          ),
        );
        return ids;
      }),
      (cause) => new CollaboratorSessionsRevocationError({ cause }),
    );
    return revokedSessionIds.length;
  });

  const revokeAllExcept: SessionStore["Service"]["revokeAllExcept"] = Effect.fn(
    "SessionStore.revokeAllExcept",
  )(function* (sessionId) {
    const revokedAt = yield* DateTime.now;
    const revokedSessionIds = yield* runTransactionalRevocation(
      Effect.gen(function* () {
        const ids = yield* authSessions
          .revokeAllExcept({
            currentSessionId: sessionId,
            revokedAt,
          })
          .pipe(
            Effect.mapError(
              (cause) => new OtherSessionsRevocationError({ currentSessionId: sessionId, cause }),
            ),
          );
        if (ids.length > 0) {
          yield* sql.afterCommit(
            Effect.sync(() => {
              markRevokedSessions(ids);
            }).pipe(
              Effect.andThen(
                Ref.update(connectedSessionsRef, (current) => {
                  const next = new Map(current);
                  for (const revokedSessionId of ids) {
                    next.delete(revokedSessionId);
                  }
                  return next;
                }),
              ),
              Effect.andThen(
                Effect.forEach(ids, (revokedSessionId) => emitRemoved(revokedSessionId), {
                  concurrency: "unbounded",
                  discard: true,
                }),
              ),
            ),
          );
        }
        return ids;
      }),
      (cause) => new OtherSessionsRevocationError({ currentSessionId: sessionId, cause }),
    );
    return revokedSessionIds.length;
  });

  const isActive: SessionStore["Service"]["isActive"] = Effect.fn("SessionStore.isActive")(
    function* (sessionId) {
      while (true) {
        if (revokedSessionIdsCache.has(sessionId)) return false;
        if (inFlightRevocations > 0) {
          yield* Deferred.await(revocationsIdle);
          continue;
        }
        const versionBefore = revocationVersion;
        const active = yield* Effect.all([authSessions.getById({ sessionId }), DateTime.now]).pipe(
          Effect.map(
            ([row, now]) =>
              Option.isSome(row) &&
              row.value.revokedAt === null &&
              row.value.expiresAt.epochMilliseconds > now.epochMilliseconds,
          ),
          Effect.orElseSucceed(() => false),
        );
        if (!active || revokedSessionIdsCache.has(sessionId)) return false;
        if (inFlightRevocations > 0 || revocationVersion !== versionBefore) {
          continue;
        }
        return true;
      }
    },
  );

  const awaitInvalidation = Effect.fn(function* (
    sessionId: AuthSessionId,
    proofKeyThumbprint?: string,
  ) {
    return yield* Effect.scoped(
      Effect.gen(function* () {
        // Subscribe before reading: revocation can race with the WebSocket upgrade.
        const subscription = yield* PubSub.subscribe(changesPubSub);
        const readRow = (id: AuthSessionId) =>
          authSessions
            .getById({ sessionId: id })
            .pipe(
              Effect.mapError(
                (cause) => new SessionCredentialVerificationError({ sessionId: id, cause }),
              ),
            );
        const original = yield* readRow(sessionId);
        if (Option.isNone(original)) return;
        // Media tickets carry no proof key, so their streams follow the session's own.
        const renewalKey =
          proofKeyThumbprint ??
          Option.getOrUndefined(
            yield* authSessions
              .getProofKeyThumbprint({ sessionId })
              .pipe(
                Effect.mapError(
                  (cause) => new SessionCredentialVerificationError({ sessionId, cause }),
                ),
              ),
          );
        // Revoking any session the socket has used closes it. Events only wake this loop
        // and the rows decide: revocations are written before they are published, and
        // clientRemoved also reports an expired session losing its last socket.
        const chain = [sessionId];
        const nextRemoval = Effect.gen(function* () {
          while (true) {
            const change = yield* PubSub.take(subscription);
            if (change.type === "clientRemoved" && chain.includes(change.sessionId)) return;
          }
        });
        let current = original.value;
        while (true) {
          const rows = yield* Effect.forEach(chain, readRow);
          if (rows.some((row) => Option.isNone(row) || row.value.revokedAt !== null)) return;
          // Renewal moves a session's expiry in place, so the snapshot can be stale.
          const currentRow = rows.at(-1);
          if (currentRow !== undefined && Option.isSome(currentRow)) current = currentRow.value;
          const now = yield* DateTime.now;
          const remaining = current.expiresAt.epochMilliseconds - now.epochMilliseconds;
          if (remaining > 0) {
            yield* Effect.raceFirst(nextRemoval, Effect.sleep(Duration.millis(remaining)));
            continue;
          }
          // A renewal can land between the read above and the clock sample.
          const latest = yield* readRow(current.sessionId);
          if (
            Option.isSome(latest) &&
            latest.value.expiresAt.epochMilliseconds > current.expiresAt.epochMilliseconds
          ) {
            current = latest.value;
            continue;
          }
          const successorId =
            renewalKey === undefined ? undefined : latestSessionByProofKey.get(renewalKey);
          if (successorId === undefined || successorId === current.sessionId) return;
          const successor = yield* readRow(successorId);
          // The socket keeps its original scopes, so the renewal must still grant all of them.
          if (
            Option.isNone(successor) ||
            successor.value.subject !== original.value.subject ||
            successor.value.collaboratorId !== original.value.collaboratorId ||
            !original.value.scopes.every((scope) => successor.value.scopes.includes(scope))
          ) {
            return;
          }
          chain.push(successorId);
          current = successor.value;
        }
      }),
    );
  });

  const derivePinKeyForIssuedSession: SessionStore["Service"]["derivePinKeyForIssuedSession"] = (
    sessionId,
  ) => Effect.sync(() => encodePinKey(deriveSessionPinKey(signingSecret, sessionId)));

  const deriveActiveSessionPinKey: SessionStore["Service"]["deriveActiveSessionPinKey"] = Effect.fn(
    "SessionStore.deriveActiveSessionPinKey",
  )(function* (sessionId) {
    if (sessionId.startsWith(REUSABLE_DEV_SESSION_PREFIX)) {
      return Option.none<Uint8Array>();
    }
    const row = yield* authSessions
      .getById({ sessionId })
      .pipe(
        Effect.mapError((cause) => new SessionCredentialVerificationError({ sessionId, cause })),
      );
    if (Option.isNone(row) || row.value.revokedAt !== null) {
      return Option.none<Uint8Array>();
    }
    const now = yield* DateTime.now;
    if (row.value.expiresAt.epochMilliseconds <= now.epochMilliseconds) {
      return Option.none<Uint8Array>();
    }
    return Option.some(deriveSessionPinKey(signingSecret, sessionId));
  });

  const rebuildActiveSessionTokenFromClaims: SessionStore["Service"]["rebuildActiveSessionTokenFromClaims"] =
    Effect.fn("SessionStore.rebuildActiveSessionTokenFromClaims")(function* (tokenClaims) {
      if (tokenClaims.length === 0 || tokenClaims.includes(".")) {
        return Option.none<string>();
      }
      const decodedPayload = yield* Effect.try({
        try: () => base64UrlDecodeUtf8(tokenClaims),
        catch: () => "invalid-base64url" as const,
      }).pipe(Effect.option);
      if (Option.isNone(decodedPayload)) return Option.none<string>();
      const claims = yield* decodeSessionClaims(decodedPayload.value).pipe(
        Effect.asSome,
        Effect.catch(() => Effect.succeedNone),
      );
      if (Option.isNone(claims)) return Option.none<string>();
      const parsed = claims.value;
      if (parsed.sid.startsWith(REUSABLE_DEV_SESSION_PREFIX)) {
        return Option.none<string>();
      }
      const now = yield* DateTime.now;
      // Peer-link and DPoP sessions have short-lived or sliding tokens backed by the row deadline.
      const rowHoldsDeadline = parsed.plk === 1 || parsed.jkt !== undefined;
      if (!rowHoldsDeadline && parsed.exp <= now.epochMilliseconds) {
        return Option.none<string>();
      }
      const row = yield* authSessions
        .getById({ sessionId: parsed.sid })
        .pipe(
          Effect.mapError(
            (cause) => new SessionCredentialVerificationError({ sessionId: parsed.sid, cause }),
          ),
        );
      if (
        Option.isNone(row) ||
        row.value.revokedAt !== null ||
        row.value.expiresAt.epochMilliseconds <= now.epochMilliseconds ||
        row.value.subject !== parsed.sub ||
        row.value.method !== parsed.method ||
        !sameCollaborator(parsed.cid, row.value)
      ) {
        return Option.none<string>();
      }
      if (parsed.jkt !== undefined) {
        const storedThumbprint = yield* authSessions
          .getProofKeyThumbprint({ sessionId: parsed.sid })
          .pipe(
            Effect.mapError(
              (cause) => new SessionCredentialVerificationError({ sessionId: parsed.sid, cause }),
            ),
          );
        if (Option.getOrUndefined(storedThumbprint) !== parsed.jkt) {
          return Option.none<string>();
        }
      }
      const signature = yield* signer.sign(tokenClaims);
      return Option.some(`${tokenClaims}.${signature}`);
    });

  return SessionStore.of({
    cookieName,
    legacyCookieName,
    issue,
    readConnectApproval,
    renew,
    extend,
    verify,
    verifyActive,
    issueWebSocketToken,
    verifyWebSocketToken,
    listActive,
    awaitInvalidation,
    isActive,
    get streamChanges() {
      return Stream.fromPubSub(changesPubSub);
    },
    revoke,
    revokeAllExcept,
    proofKeyThumbprintOf,
    revokeByProofKey,
    revokeByCollaborator,
    withRevocationGate,
    enterRevocationGate,
    markConnected,
    markDisconnected,
    derivePinKeyForIssuedSession,
    deriveActiveSessionPinKey,
    rebuildActiveSessionTokenFromClaims,
  });
});

export const layer = Layer.effect(SessionStore, make).pipe(Layer.provideMerge(AuthSessions.layer));
