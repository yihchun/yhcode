import {
  AuthMcpClientAccess,
  AuthMcpRegistrationError,
  AuthMcpTokenError,
  MCP_PEER_LINK_SOFTWARE_ID,
  classifyPairingCodePolicy,
  normalizePairingCode,
  type TlsIdentityAlgorithm,
} from "@t3tools/contracts/auth";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ExecutionEnvironmentCapabilities } from "@t3tools/contracts/environment";
import { EnvironmentHttpApi } from "@t3tools/contracts/environmentHttp";
import { managedCapabilityDenial } from "@t3tools/contracts/managedPolicy";
import {
  type PeerLink,
  type PeerLinkCreateInput,
  type PeerLinkName,
  type PeerLinkSummary,
  PeerLinkError,
  type PeerLinkTransportPosture,
} from "@t3tools/contracts/peerLink";
import * as NodeSqliteClient from "@t3tools/shared/nodeSqliteClient";
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Digest from "effect/crypto/Digest";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Base64Url from "effect/encoding/Base64Url";
import * as Hex from "effect/encoding/Hex";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import * as Schedule from "effect/Schedule";
import * as Schema from "effect/Schema";
import * as SqlClient from "effect/sql/SqlClient";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientError from "effect/http/HttpClientError";
import * as HttpApi from "effect/http-api/HttpApi";
import * as HttpApiClient from "effect/http-api/HttpApiClient";
import { isLocalLoopbackHost } from "@t3tools/shared/hostClassification";
import * as HostProcess from "@t3tools/shared/HostProcess";

import * as ServerSecretStore from "../auth/ServerSecretStore.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import * as ServerSettings from "../serverSettings.ts";
import * as PeerNameLookup from "./PeerNameLookup.ts";
import {
  isAlgorithmUpgrade,
  KEY_PIN_CODE_DEADLINE_MS,
  sessionIdFromToken,
  StoredTlsPin,
} from "@t3tools/shared/keyPin";
import {
  bootstrapKeyPin,
  createPinnedTlsContext,
  detectNodeTlsCapabilities,
  type PinnedTlsContext,
  PinnedTlsError,
} from "@t3tools/shared/pinnedTlsClient";
import * as Deferred from "effect/Deferred";
import * as Exit from "effect/Exit";

const PeerHttpApi = HttpApi.make(EnvironmentHttpApi.identifier)
  .add(EnvironmentHttpApi.groups.metadata)
  .add(EnvironmentHttpApi.groups.mcpOAuth)
  .annotateMerge(EnvironmentHttpApi.annotations);

/** The redirect registered for a link. Nothing ever listens there: the code comes back in the response. */
const LINK_REDIRECT_URI = "http://127.0.0.1/t3code-peer-link";
/**
 * How long a peer's descriptor or MCP handshake may take before a route counts
 * as unreachable. A tailnet or relayed route to a machine that is waking up takes longer.
 */
export const probeTimeout = (origin: string) =>
  isLocalLoopbackHost(new URL(origin).hostname) ? Duration.seconds(3) : Duration.seconds(10);
/** How long a listing waits on a link's addresses; a real call still gives a waking peer `probeTimeout`. */
const LIST_PROBE_TIMEOUT = Duration.seconds(3);
/**
 * One failing peer holds up the whole listing, so this is shorter than a real call's retry delay.
 * It must still outlast a network drop of up to 0.4 s, or a live peer lists as unreachable.
 */
const LIST_PROBE_RETRY_DELAY = Duration.millis(500);
const CODE_DEADLINE_PRUNE_AGE_MS = 24 * 60 * 60 * 1000;

const isPinnedTlsError = Schema.is(PinnedTlsError);

/** Node's TLS verification code in a failed request's cause chain, if any. */
const certificateErrorCode = (error: unknown) => {
  let current = error;
  for (let depth = 0; depth < 8 && Predicate.isObject(current); depth++) {
    if (isPinnedTlsError(current) && current.reason === "certificate_rejected") {
      return "PINNED_CERT_REJECTED";
    }
    if (
      Predicate.hasProperty(current, "code") &&
      typeof current.code === "string" &&
      /CERT|SELF_SIGNED|UNABLE_TO_(GET|VERIFY)|INVALID_(CA|PURPOSE)|PATH_LENGTH_EXCEEDED|HOSTNAME_MISMATCH/.test(
        current.code,
      )
    ) {
      return current.code;
    }
    if (HttpClientError.isHttpClientError(current)) {
      current = current.reason;
      continue;
    }
    current = Predicate.hasProperty(current, "cause") ? current.cause : undefined;
  }
  return undefined;
};

/** A usable link: where to reach the peer, its token, and the transport bound to its TLS pin. */
export interface ResolvedPeerLink {
  readonly link: PeerLink;
  /** The first address that answered as this peer. */
  readonly url: string;
  readonly token: string;
  /** What the peer said it can do when it answered. */
  readonly capabilities: ExecutionEnvironmentCapabilities;
  /** Pinned TLS client for pinned http:// routes; standard client for https:// or legacy links. */
  readonly httpClient: HttpClient.HttpClient;
}

/** What a link's session is called in the peer's Connections, before this environment's label. */
export const LINK_CLIENT_NAME_PREFIX = "YHcode · ";
/** Links paired before the rename, and links from T3 Code itself, still carry this one. */
const LEGACY_LINK_CLIENT_NAME_PREFIX = "T3 Code · ";

/** The environment's own label inside a link session's name. */
export const linkClientEnvironmentLabel = (label: string): string => {
  const prefix = [LINK_CLIENT_NAME_PREFIX, LEGACY_LINK_CLIENT_NAME_PREFIX].find((candidate) =>
    label.startsWith(candidate),
  );
  return prefix === undefined ? label : label.slice(prefix.length);
};

export interface PeerLinkTlsClientConfig {
  readonly supportedAlgorithms?: ReadonlyArray<TlsIdentityAlgorithm>;
  readonly ecdhCurveOverride?: string;
}

/** Test hook to narrow supported TLS identity algorithms or curves on this peer client. */
export const PeerLinkTlsConfig = Context.Reference<PeerLinkTlsClientConfig>(
  "t3/peer/PeerLinks/TlsConfig",
  { defaultValue: () => ({}) },
);

/**
 * Links from this environment to others. Linking signs this environment in to
 * the peer's `/mcp` as an outside agent with a pairing code from the peer, the
 * same MCP OAuth flow an outside agent uses, without a browser. Direct `http://`
 * routes authenticate and pin the peer's TLS 1.3 certificate via `/api/auth/key-pin`.
 */
export class PeerLinks extends Context.Service<
  PeerLinks,
  {
    /** Why links are off here, when a managed policy switches them off; links stay unlinkable. */
    readonly disabled?: string | undefined;
    readonly link: (input: PeerLinkCreateInput) => Effect.Effect<PeerLink, PeerLinkError>;
    /**
     * Links like `link`, except that a machine whose link has not expired is
     * left as it is, with its pairing code unused.
     */
    readonly linkUnlessLinked: (
      input: PeerLinkCreateInput,
    ) => Effect.Effect<{ readonly link: PeerLink; readonly alreadyLinked: boolean }, PeerLinkError>;
    readonly list: Effect.Effect<ReadonlyArray<PeerLinkSummary>, PeerLinkError>;
    /** One link as `list` shows it, asking only that peer. */
    readonly summary: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<Option.Option<PeerLinkSummary>, PeerLinkError>;
    /** The unexpired links' names, from what is stored, without asking any peer. */
    readonly names: Effect.Effect<ReadonlyArray<PeerLinkName>, PeerLinkError>;
    /** The stored link, without asking the peer whether it answers. */
    readonly get: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<Option.Option<PeerLink>, PeerLinkError>;
    /** Forgets the link here, then asks the peer to end the link's session. */
    readonly unlink: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<{ readonly removed: boolean; readonly endedThere: boolean }, PeerLinkError>;
    /** An address that answers as the linked peer, with its token and pinned transport, ready to call. */
    readonly resolve: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<ResolvedPeerLink, PeerLinkError>;
    /** Records the outcome of a call, so listing shows whether the peer answered last time. */
    readonly recordOutcome: (
      environmentId: EnvironmentId,
      outcome: { readonly error: string | null },
    ) => Effect.Effect<void>;
    /** Records a later end the peer gives the link's session: using a link renews it there. */
    readonly recordExpiry: (
      environmentId: EnvironmentId,
      expiresAt: DateTime.Utc,
    ) => Effect.Effect<void>;
  }
>()("t3/peer/PeerLinks") {}

interface PeerLinkRow {
  readonly environment_id: string;
  readonly secret_name: string;
  readonly label: string;
  readonly urls_json: string;
  readonly access: string;
  readonly linked_at: string;
  readonly expires_at: string;
  readonly last_reached_at: string | null;
  readonly last_error: string | null;
  readonly fenced: number;
  readonly key_pin_json: string | null;
  readonly pinned_urls_json: string | null;
  readonly pin_key_secret_name: string | null;
  /** The peer's collaborator this link's session acts as; null when it acts as the peer's owner. */
  readonly peer_collaborator_id: string | null;
}

const decodeUrls = Schema.decodeUnknownEffect(Schema.fromJsonString(Schema.Array(Schema.String)));
const encodeUrls = Schema.encodeEffect(Schema.fromJsonString(Schema.Array(Schema.String)));
const decodeAccess = Schema.decodeUnknownEffect(AuthMcpClientAccess);
const decodeStoredPin = Schema.decodeUnknownOption(Schema.fromJsonString(StoredTlsPin));
const encodeStoredPin = (pin: StoredTlsPin) => JSON.stringify(pin);

/** Fails with a fixed storage error that keeps its cause; the log gets the details. */
const failStorage = (cause: unknown) =>
  Effect.logWarning("Peer link storage failed", cause).pipe(
    Effect.andThen(
      Effect.fail(
        new PeerLinkError({
          reason: "storage",
          message:
            "Linked environments could not be read or saved here. The server log has details.",
          cause,
        }),
      ),
    ),
  );

/** Normalizes an http:// or https:// address to its origin. */
const normalizePeerOrigin = (url: string) => {
  const parsed = URL.parse(url);
  if (parsed === null || (parsed.protocol !== "https:" && parsed.protocol !== "http:")) {
    return Effect.fail(
      new PeerLinkError({
        reason: "unreachable",
        // Never the address as given: it may hold a username, password or query.
        message: "That address is not an http or https address.",
      }),
    );
  }
  return Effect.succeed(parsed.origin);
};

const isDirectHttp = (origin: string) => {
  const parsed = URL.parse(origin);
  return parsed !== null && parsed.protocol === "http:";
};

/** The system error under a failed connection, such as ECONNREFUSED or ENOTFOUND. */
const connectionCode = (cause: unknown) =>
  [cause, Predicate.hasProperty(cause, "cause") ? cause.cause : undefined]
    .map((error) => (Predicate.hasProperty(error, "code") ? error.code : undefined))
    .find(Predicate.isString);

/** What a silent linked peer reads as, wherever it is told. */
export const didNotAnswer = (peer: {
  readonly label: string;
  readonly urls: ReadonlyArray<string>;
}) => `${peer.label} did not answer at ${peer.urls.join(", ")}.`;

/**
 * No address of a linked peer answered as that peer. It names the peer and the addresses tried,
 * so a caller that says more about the failure builds its own sentence from them. Clients
 * receive it as the `PeerLinkError` it is.
 */
export class LinkedPeerSilent extends PeerLinkError.extend<LinkedPeerSilent>("LinkedPeerSilent")({
  label: Schema.String,
  urls: Schema.Array(Schema.String),
}) {
  static at(peer: { readonly label: string; readonly urls: ReadonlyArray<string> }) {
    return new LinkedPeerSilent({
      reason: "unreachable",
      message: didNotAnswer(peer),
      label: peer.label,
      urls: peer.urls,
    });
  }
}
export const isLinkedPeerSilent = Schema.is(LinkedPeerSilent);

/** Why `origin` did not answer as T3 Code, short enough for a toast. Never echoes a body. */
const probeFailure = (
  origin: string,
  error: HttpClientError.HttpClientError | Schema.SchemaError | Cause.TimeoutError,
  timeout: Duration.Duration,
) => {
  const unreachable = (message: string) => new PeerLinkError({ reason: "unreachable", message });
  const certificate = certificateErrorCode(error);
  if (certificate !== undefined) {
    return unreachable(`${origin} presented a certificate this machine rejected (${certificate}).`);
  }
  if (Cause.isTimeoutError(error)) {
    return unreachable(`${origin} did not answer within ${Duration.toSeconds(timeout)} seconds.`);
  }
  if (HttpClientError.isHttpClientError(error) && error.reason._tag === "TransportError") {
    const code = connectionCode(error.reason.cause);
    return unreachable(
      code === undefined ? `${origin} did not answer.` : `${origin} did not answer (${code}).`,
    );
  }
  return new PeerLinkError({
    reason: "not_a_t3_environment",
    message: `${origin} answered, but not as a YHcode environment this version understands.`,
  });
};

function mapBootstrapPinError(origin: string, error: PinnedTlsError): PeerLinkError {
  switch (error.reason) {
    case "code_deadline_expired":
      return new PeerLinkError({
        reason: "pairing_rejected",
        message:
          "This pairing code's 15-minute verification window expired. Revoke it on the peer and generate a new one.",
        cause: error,
      });
    case "credential_rejected":
      return new PeerLinkError({
        reason: "pairing_rejected",
        message:
          "The peer rejected the pairing code during key pinning. Check the code and try again.",
        cause: error,
      });
    case "mac_mismatch":
    case "algorithm_downgrade":
      return new PeerLinkError({
        reason: "pairing_rejected",
        message:
          "The peer failed to prove ownership of its TLS certificate. Revoke the pairing code on the peer and get a new one.",
        cause: error,
      });
    case "wrong_environment":
      return new PeerLinkError({
        reason: "unreachable",
        message: `${origin} answered as another environment.`,
        ...(error.environmentId !== undefined ? { answeredAs: error.environmentId } : {}),
        cause: error,
      });
    case "rate_limited":
      return new PeerLinkError({
        reason: "unreachable",
        message: `${origin} rate-limited key-pin verification. Wait a moment and try again.`,
        cause: error,
      });
    case "old_server":
    case "not_direct_tls":
    case "tls_handshake_failed":
    case "pq_kem_required":
    case "psk_dhe_ke_required":
      return new PeerLinkError({
        reason: "unreachable",
        message: `Something blocked the encrypted TLS connection to ${origin}. Nothing was sent in clear.`,
        cause: error,
      });
    case "connect_failed": {
      const code = connectionCode(error.cause);
      return new PeerLinkError({
        reason: "unreachable",
        message:
          code === undefined ? `${origin} did not answer.` : `${origin} did not answer (${code}).`,
        cause: error,
      });
    }
    default:
      return new PeerLinkError({
        reason: "unreachable",
        message: error.message,
        cause: error,
      });
  }
}

function transportPostureFor(
  urls: ReadonlyArray<string>,
  pin: StoredTlsPin | undefined,
  isOwnLoopback: (host: string) => boolean,
): PeerLinkTransportPosture {
  if (pin !== undefined) {
    // Emit `pqKem: true` for v0.1.14–v0.1.17 clients whose schema requires the boolean field.
    return { mode: "pinned", alg: pin.alg, pqKem: true };
  }
  if (urls.length > 0 && urls.every((url) => URL.parse(url)?.protocol === "https:")) {
    return { mode: "https" };
  }
  if (
    urls.length > 0 &&
    urls.every((url) => {
      const parsed = URL.parse(url);
      return parsed !== null && isOwnLoopback(parsed.hostname);
    })
  ) {
    return { mode: "loopback" };
  }
  return { mode: "plaintext" };
}

/** Whether a host is this machine's own loopback. Tests serve their peers there, so they narrow it. */
export const LoopbackHost = Context.Reference<(host: string) => boolean>(
  "t3/peer/PeerLinks/LoopbackHost",
  { defaultValue: () => isLocalLoopbackHost },
);

/** Whether a peer holds a linked agent to its limits and keeps its work within its link. */
const linkLimitsHold = (peer: { readonly capabilities: ExecutionEnvironmentCapabilities }) =>
  peer.capabilities.mcpModeLimitHeader === true && peer.capabilities.linkFence === true;

const make = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  const secrets = yield* ServerSecretStore.ServerSecretStore;
  const random = yield* SecureRandom.SecureRandom;
  const digest = yield* Digest.Digest;
  const httpClient = yield* HttpClient.HttpClient;
  const environment = yield* ServerEnvironment.ServerEnvironment;
  const serverSettings = yield* ServerSettings.ServerSettingsService;
  const isOwnLoopback = yield* LoopbackHost;
  const tlsConfig = yield* PeerLinkTlsConfig;
  const disabled = managedCapabilityDenial(serverSettings.managedPolicy, "linkedEnvironments");

  /** Per-environment active TLS pin contexts; destroyed on pin change, unlink, or shutdown. */
  const pinnedContexts = new Map<
    EnvironmentId,
    { readonly pinHash: string; readonly context: PinnedTlsContext }
  >();
  /** Environments whose P-256 -> ML-DSA-65 silent upgrade was already checked in this process. */
  const upgradeCheckedInProcess = new Set<EnvironmentId>();
  /** Single-flight deduplication for concurrent `pinKey` re-pins per `(environmentId, url)`. */
  type RepinOutcome =
    | { readonly _tag: "Pinned"; readonly pin: StoredTlsPin }
    | { readonly _tag: "DefinitiveFailure" }
    | { readonly _tag: "TransientFailure" };

  const repinInFlight = new Map<string, Deferred.Deferred<RepinOutcome>>();

  const destroyPinnedContext = (environmentId: EnvironmentId) => {
    const existing = pinnedContexts.get(environmentId);
    if (existing !== undefined) {
      pinnedContexts.delete(environmentId);
      existing.context.destroy();
    }
    upgradeCheckedInProcess.delete(environmentId);
  };

  yield* Effect.addFinalizer(() =>
    Effect.sync(() => {
      for (const entry of pinnedContexts.values()) {
        entry.context.destroy();
      }
      pinnedContexts.clear();
      upgradeCheckedInProcess.clear();
      repinInFlight.clear();
    }),
  );

  const tryCreatePinnedContext = (pin: StoredTlsPin): PinnedTlsContext | undefined => {
    try {
      return createPinnedTlsContext(pin, {
        lookup: (hostname, options, callback) => peerNames.lookup(hostname, options, callback),
        ...(tlsConfig.ecdhCurveOverride !== undefined
          ? { ecdhCurveOverride: tlsConfig.ecdhCurveOverride }
          : {}),
      });
    } catch {
      return undefined;
    }
  };

  const getOrCreatePinnedContext = (
    environmentId: EnvironmentId,
    pin: StoredTlsPin,
  ): PinnedTlsContext | undefined => {
    const existing = pinnedContexts.get(environmentId);
    if (
      existing !== undefined &&
      existing.pinHash === pin.pin &&
      existing.context.pin.alg === pin.alg
    ) {
      return existing.context;
    }
    if (existing !== undefined) {
      existing.context.destroy();
      pinnedContexts.delete(environmentId);
    }
    const context = tryCreatePinnedContext(pin);
    if (context === undefined) {
      return undefined;
    }
    pinnedContexts.set(environmentId, { pinHash: pin.pin, context });
    return context;
  };

  /** A fresh name for one link's token or pin key; the row records it. */
  const newSecretName = (prefix: "peer-link-" | "peer-link-pin-") =>
    random.randomBytes(16).pipe(
      Effect.map((bytes) => `${prefix}${Hex.encode(bytes)}`),
      Effect.orDie,
    );

  // Only the origin checked may receive a pairing code or token:
  // a redirect could forward them anywhere, including plain http.
  // Their connections look names up through the peer gate, so names the resolver does not
  // answer cannot hold up other outbound requests.
  const clock = yield* Clock.clockWith(Effect.succeed);
  const peerNameResolver =
    (yield* PeerNameLookup.Resolver) ??
    (yield* Effect.acquireRelease(
      Effect.all({
        executable: HostProcess.ExecutablePath,
        isExecutable: HostProcess.IsExecutable,
        environment: HostProcess.Environment,
        platform: HostProcess.Platform,
      }).pipe(Effect.map(PeerNameLookup.makeWorkerResolver)),
      (resolver) => Effect.sync(resolver.close),
    ));
  const peerNames = PeerNameLookup.make(peerNameResolver, () => clock.currentTimeMillisUnsafe());
  const peerFetch = yield* Effect.acquireRelease(
    Effect.sync(() => PeerNameLookup.makeFetch(peerNames.lookup)),
    (made) => Effect.promise(() => made.close()),
  );
  const peerHttpClient = HttpClient.transform(httpClient, (response) =>
    response.pipe(
      Effect.provideService(FetchHttpClient.RequestInit, { redirect: "manual" }),
      Effect.provideService(FetchHttpClient.Fetch, peerFetch.fetch),
    ),
  );

  const clientFor = (origin: string, transport: HttpClient.HttpClient = peerHttpClient) =>
    HttpApiClient.make(PeerHttpApi, { baseUrl: origin }).pipe(
      Effect.provideService(HttpClient.HttpClient, transport),
    );

  const probeRaw = (
    origin: string,
    transport: HttpClient.HttpClient = peerHttpClient,
    retryDelay = Duration.seconds(1),
  ) => {
    const timeout = probeTimeout(origin);
    return clientFor(origin, transport).pipe(
      Effect.flatMap((client) => client.metadata.descriptor()),
      // A brief network drop must not list a live peer as down; the timeout still bounds both tries.
      Effect.retry({
        times: 1,
        schedule: Schedule.spaced(retryDelay),
        while: (error) => certificateErrorCode(error) === undefined,
      }),
      Effect.timeout(timeout),
    );
  };

  /** The environment answering at `origin`, or why nothing there answers as T3 Code. */
  const probe = (
    origin: string,
    transport: HttpClient.HttpClient = peerHttpClient,
    retryDelay?: Duration.Duration,
  ) => {
    const timeout = probeTimeout(origin);
    return probeRaw(origin, transport, retryDelay).pipe(
      // No cause: a decode error can carry the response body to the client.
      Effect.mapError((error) => probeFailure(origin, error, timeout)),
    );
  };

  /** Durable 15-minute code deadline starting only when the first key-pin request is sent. */
  const codeHashFor = (normalizedCode: string) =>
    digest
      .digest(Digest.sha256, new TextEncoder().encode(`t3-code-deadline-v1\0${normalizedCode}`))
      .pipe(Effect.map(Hex.encode), Effect.orDie);

  const checkAndStartCodeDeadline = Effect.fn("PeerLinks.checkAndStartCodeDeadline")(function* (
    codeHash: string,
  ) {
    const nowMs = yield* Clock.currentTimeMillis;
    const existing = yield* sql<{ deadline_ms: number }>`
      SELECT deadline_ms FROM peer_link_code_deadlines WHERE code_hash = ${codeHash}
    `.pipe(Effect.orElseSucceed(() => [] as ReadonlyArray<{ deadline_ms: number }>));
    const deadlineMs = existing[0]?.deadline_ms;
    if (deadlineMs !== undefined) {
      if (nowMs >= deadlineMs) {
        return yield* new PinnedTlsError({
          reason: "code_deadline_expired",
          message: "The 15-minute verification deadline for this pairing code has expired.",
        });
      }
      return deadlineMs;
    }
    const nextDeadline = nowMs + KEY_PIN_CODE_DEADLINE_MS;
    yield* sql`
      INSERT OR IGNORE INTO peer_link_code_deadlines (code_hash, deadline_ms)
      VALUES (${codeHash}, ${nextDeadline})
    `.pipe(Effect.ignore);
    yield* sql`
      DELETE FROM peer_link_code_deadlines WHERE deadline_ms < ${nowMs - CODE_DEADLINE_PRUNE_AGE_MS}
    `.pipe(Effect.ignore);
    return nextDeadline;
  });

  const assertWithinCodeDeadline = Effect.fn("PeerLinks.assertWithinCodeDeadline")(function* (
    codeHash: string,
  ) {
    const nowMs = yield* Clock.currentTimeMillis;
    const existing = yield* sql<{ deadline_ms: number }>`
      SELECT deadline_ms FROM peer_link_code_deadlines WHERE code_hash = ${codeHash}
    `.pipe(Effect.orElseSucceed(() => [] as ReadonlyArray<{ deadline_ms: number }>));
    const deadlineMs = existing[0]?.deadline_ms;
    if (deadlineMs !== undefined && nowMs >= deadlineMs) {
      return yield* new PinnedTlsError({
        reason: "code_deadline_expired",
        message:
          "The 15-minute verification deadline for this pairing code expired before the server answered.",
      });
    }
  });

  type RowPinState =
    | { readonly _tag: "Unpinned" }
    | { readonly _tag: "Pinned"; readonly pin: StoredTlsPin }
    | { readonly _tag: "Invalid" };

  const rowUrls = (row: PeerLinkRow) => decodeUrls(row.pinned_urls_json ?? row.urls_json);

  // Any row with `key_pin_json !== null` or `pinned_urls_json !== null` is pinned state: never
  // collapse an undecodable/future-algorithm pin to "Unpinned" (which would fail open to HTTP).
  const rowPinState = (row: {
    readonly key_pin_json: string | null;
    readonly pinned_urls_json: string | null;
  }): RowPinState => {
    if (row.key_pin_json === null) {
      return row.pinned_urls_json !== null ? { _tag: "Invalid" } : { _tag: "Unpinned" };
    }
    const decoded = decodeStoredPin(row.key_pin_json);
    return Option.isSome(decoded) ? { _tag: "Pinned", pin: decoded.value } : { _tag: "Invalid" };
  };

  const transportForUrl = (
    environmentId: EnvironmentId,
    url: string,
    pinState: RowPinState,
  ): Option.Option<HttpClient.HttpClient> => {
    if (isDirectHttp(url)) {
      if (pinState._tag !== "Pinned") return Option.none();
      const ctx = getOrCreatePinnedContext(environmentId, pinState.pin);
      return ctx === undefined ? Option.none() : Option.some(ctx.httpClient);
    }
    return Option.some(peerHttpClient);
  };

  /** Whether `url` answers as `environmentId`, counting any failure as no. */
  const answersAs = Effect.fn("PeerLinks.answersAs")(function* (
    url: string,
    environmentId: EnvironmentId,
    transport: HttpClient.HttpClient = peerHttpClient,
    retryDelay?: Duration.Duration,
  ) {
    const found = yield* probe(url, transport, retryDelay).pipe(Effect.option);
    return Option.filter(found, (peer) => peer.environmentId === environmentId);
  });

  const toLink = Effect.fn("PeerLinks.toLink")(function* (row: PeerLinkRow) {
    const urls = yield* rowUrls(row);
    const pinState = rowPinState(row);
    const transport =
      pinState._tag === "Invalid" && urls.some((url) => isDirectHttp(url))
        ? undefined
        : transportPostureFor(
            urls,
            pinState._tag === "Pinned" ? pinState.pin : undefined,
            isOwnLoopback,
          );
    return {
      environmentId: EnvironmentId.make(row.environment_id),
      label: row.label,
      urls,
      access: yield* decodeAccess(row.access),
      linkedAt: DateTime.makeUnsafe(row.linked_at),
      // Its token predates link fencing, so the peer would not fence its work:
      // like an expired link, only a new pairing code brings it back.
      expiresAt: DateTime.makeUnsafe(row.fenced === 1 ? row.expires_at : row.linked_at),
      lastReachedAt: row.last_reached_at === null ? null : DateTime.makeUnsafe(row.last_reached_at),
      lastError: row.last_error,
      ...(transport !== undefined ? { transport } : {}),
    } satisfies PeerLink;
  }, Effect.catch(failStorage));

  const readRows = sql<PeerLinkRow>`
    SELECT * FROM peer_environment_links ORDER BY label, environment_id
  `.pipe(NodeSqliteClient.readOnly, Effect.catch(failStorage));

  const readRow = (environmentId: EnvironmentId) =>
    sql<PeerLinkRow>`
      SELECT * FROM peer_environment_links WHERE environment_id = ${environmentId}
    `.pipe(
      NodeSqliteClient.readOnly,
      Effect.catch(failStorage),
      Effect.map((rows) => Option.fromNullishOr(rows[0])),
    );

  /** Signs in to the peer's `/mcp` with a pairing code: register, decide, exchange. */
  const signIn = Effect.fn("PeerLinks.signIn")(
    function* (
      origin: string,
      input: PeerLinkCreateInput,
      clientName: string,
      transport: HttpClient.HttpClient,
    ) {
      const client = yield* clientFor(origin, transport);
      const wireCode =
        normalizePairingCode(input.pairingCode)?.normalized ?? input.pairingCode.trim();
      const registered = yield* client.mcpOAuth
        .register({
          payload: {
            client_name: clientName,
            redirect_uris: [LINK_REDIRECT_URI],
            software_id: MCP_PEER_LINK_SOFTWARE_ID,
          },
        })
        .pipe(
          Effect.catchIf(Schema.is(AuthMcpRegistrationError), (error) =>
            Effect.fail(
              new PeerLinkError({
                reason: "pairing_rejected",
                message: `The peer refused to register this environment: ${error.message}`,
              }),
            ),
          ),
        );
      const verifier = Base64Url.encode(yield* random.randomBytes(32));
      const challenge = Base64Url.encode(
        yield* digest.digest(Digest.sha256, new TextEncoder().encode(verifier)).pipe(Effect.orDie),
      );
      const state = Base64Url.encode(yield* random.randomBytes(16));
      const resource = `${origin}/mcp`;
      const decided = yield* client.mcpOAuth
        .decision({
          headers: {},
          payload: {
            authorization: {
              response_type: "code",
              client_id: registered.client_id,
              redirect_uri: LINK_REDIRECT_URI,
              code_challenge: challenge,
              code_challenge_method: "S256",
              state: Redacted.make(state),
              resource,
            },
            decision: { _tag: "pairing-code", access: input.access, code: wireCode },
          },
        })
        .pipe(
          Effect.catchTags({
            AuthMcpApprovalError: (error) =>
              Effect.fail(
                new PeerLinkError({ reason: "pairing_rejected", message: error.message }),
              ),
          }),
        );
      const redirect = URL.parse(decided.redirectTo);
      if (redirect === null) {
        return yield* new PeerLinkError({
          reason: "incompatible",
          message: `${origin} answered the sign-in with an address this version cannot read. Update both environments.`,
        });
      }
      const code = redirect.searchParams.get("code");
      if (code === null || redirect.searchParams.get("state") !== state) {
        return yield* new PeerLinkError({
          reason: "pairing_rejected",
          message:
            redirect.searchParams.get("error_description") ??
            "The peer did not approve the link. Check the pairing code and try again.",
        });
      }
      return yield* client.mcpOAuth
        .token({
          payload: {
            grant_type: "authorization_code",
            code: Redacted.make(code),
            redirect_uri: LINK_REDIRECT_URI,
            client_id: registered.client_id,
            code_verifier: Redacted.make(verifier),
            resource,
          },
        })
        .pipe(
          Effect.catchIf(Schema.is(AuthMcpTokenError), (error) =>
            Effect.fail(
              new PeerLinkError({
                reason: "pairing_rejected",
                message: `The peer refused the sign-in: ${error.message}`,
              }),
            ),
          ),
        );
    },
    (effect, origin) =>
      effect.pipe(
        Effect.catchTags({
          SchemaError: (cause) =>
            Effect.fail(
              new PeerLinkError({
                reason: "incompatible",
                message: `${origin} answered in a shape this version does not understand. Update both environments.`,
                cause,
              }),
            ),
          HttpClientError: (cause) =>
            Effect.fail(
              new PeerLinkError({
                reason: "unreachable",
                message: `${origin} stopped answering while linking.`,
                cause,
              }),
            ),
        }),
      ),
  );

  interface CheckedCandidate {
    readonly origin: string;
    readonly descriptor: Awaited<ReturnType<typeof probe>> extends Effect.Effect<infer A, any, any>
      ? A
      : never;
    readonly pin: StoredTlsPin | undefined;
  }

  /**
   * Checks one candidate address during linking according to the pairing-code policy:
   * - `https://` uses standard CA-validated transport.
   * - Direct `http://` (including loopback / `ssh -L`) requires a 20/28-char code and MUST pin
   *   via `/api/auth/key-pin` (no plaintext fallback).
   */
  const checkLinkCandidate = Effect.fn("PeerLinks.checkLinkCandidate")(function* (input: {
    readonly url: string;
    readonly pairingCode: string;
    readonly expectedEnvironmentId?: EnvironmentId;
    readonly expectedLabel?: string;
    readonly rejectOwnLoopback: boolean;
    readonly codeHash?: string;
  }) {
    const origin = yield* normalizePeerOrigin(input.url);
    const hostname = new URL(origin).hostname;
    if (input.rejectOwnLoopback && isOwnLoopback(hostname)) {
      return yield* new PeerLinkError({
        reason: "unreachable",
        message: `${origin} is this machine, not ${input.expectedLabel ?? input.expectedEnvironmentId ?? "the peer"}.`,
      });
    }

    if (!isDirectHttp(origin)) {
      const descriptor = yield* probe(origin, peerHttpClient);
      if (
        input.expectedEnvironmentId !== undefined &&
        descriptor.environmentId !== input.expectedEnvironmentId
      ) {
        return yield* new PeerLinkError({
          reason: "unreachable",
          message: `${origin} answered as another environment, ${descriptor.label}.`,
          answeredAs: descriptor.label,
        });
      }
      return { origin, descriptor, pin: undefined };
    }

    // Direct http:// requires a 20- or 28-character code and pinned TLS; legacy plaintext is refused.
    const policy = classifyPairingCodePolicy(input.pairingCode);
    if (policy !== "require-pin") {
      return yield* new PeerLinkError({
        reason: "pairing_rejected",
        message: `${origin} uses a legacy pairing code and cannot encrypt direct HTTP connections. Upgrade the peer or connect over HTTPS.`,
      });
    }

    // 20- or 28-character code: MUST pin via direct TLS 1.3; never fall back to plain HTTP.
    const bootstrapped = yield* bootstrapKeyPin({
      baseUrl: origin,
      credential: { kind: "pairing-code", code: input.pairingCode },
      ...(input.expectedEnvironmentId !== undefined
        ? { expectedEnvironmentId: input.expectedEnvironmentId }
        : {}),
      ...(tlsConfig.supportedAlgorithms !== undefined
        ? { supportedAlgorithms: tlsConfig.supportedAlgorithms }
        : {}),
      ...(tlsConfig.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: tlsConfig.ecdhCurveOverride }
        : {}),
      ...(input.codeHash !== undefined
        ? {
            onBeforeSendRequest: () =>
              checkAndStartCodeDeadline(input.codeHash!).pipe(Effect.asVoid),
            onAfterResponse: () => assertWithinCodeDeadline(input.codeHash!),
          }
        : {}),
    }).pipe(Effect.mapError((error) => mapBootstrapPinError(origin, error)));

    const tempContext = createPinnedTlsContext(
      bootstrapped.pin,
      tlsConfig.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: tlsConfig.ecdhCurveOverride }
        : undefined,
    );
    const descriptor = yield* probe(origin, tempContext.httpClient).pipe(
      Effect.ensuring(Effect.sync(() => tempContext.destroy())),
    );
    if (descriptor.environmentId !== bootstrapped.environmentId) {
      return yield* new PeerLinkError({
        reason: "pairing_rejected",
        message: `${origin} reported a different environment id than it authenticated during key pinning.`,
      });
    }
    return {
      origin,
      descriptor,
      pin: tempContext.pin,
    };
  });

  const linkWith = Effect.fn("PeerLinks.link")(function* (
    input: PeerLinkCreateInput,
    keepLinked: boolean,
  ) {
    if (disabled !== undefined) {
      return yield* new PeerLinkError({ reason: "disabled", message: disabled });
    }
    const urls = [input.url, ...(input.alternateUrls ?? [])];
    const normalizedCode = normalizePairingCode(input.pairingCode);
    const codeHash =
      normalizedCode !== undefined && classifyPairingCodePolicy(input.pairingCode) === "require-pin"
        ? yield* codeHashFor(normalizedCode.normalized)
        : undefined;

    let primary: string;
    let peer: CheckedCandidate["descriptor"];
    let origins: ReadonlyArray<string>;
    let chosenPin: StoredTlsPin | undefined;

    if (keepLinked && input.expectedEnvironmentId === undefined) {
      const candidateOrigin = yield* normalizePeerOrigin(urls[0]!);
      const now = yield* DateTime.now;
      const existingRows = yield* readRows;
      for (const existingRow of existingRows) {
        if (existingRow.peer_collaborator_id !== null) continue;
        const existing = yield* toLink(existingRow);
        if (!DateTime.isGreaterThan(existing.expiresAt, now)) continue;
        if (!existing.urls.includes(candidateOrigin)) continue;
        const pinState = rowPinState(existingRow);
        const transport = transportForUrl(existing.environmentId, candidateOrigin, pinState);
        if (Option.isNone(transport)) continue;
        const matched = yield* answersAs(candidateOrigin, existing.environmentId, transport.value);
        if (Option.isSome(matched)) {
          return { link: existing, alreadyLinked: true };
        }
      }
    }

    if (input.expectedEnvironmentId === undefined) {
      const checkedPrimary = yield* checkLinkCandidate({
        url: urls[0]!,
        pairingCode: input.pairingCode,
        rejectOwnLoopback: false,
        ...(codeHash !== undefined ? { codeHash } : {}),
      });
      primary = checkedPrimary.origin;
      peer = checkedPrimary.descriptor;
      chosenPin = checkedPrimary.pin;

      // Normalize any alternate URLs and ensure none violate transport policy.
      // Any direct HTTP alternate MUST pin via direct TLS 1.3; unencrypted HTTP alternates are refused.
      const extraOrigins: string[] = [];
      const codePolicy = classifyPairingCodePolicy(input.pairingCode);
      for (const altUrl of urls.slice(1)) {
        const altOrigin = yield* normalizePeerOrigin(altUrl);
        if (isDirectHttp(altOrigin) && chosenPin === undefined) {
          if (codePolicy === "require-pin") {
            const checkedAlt = yield* checkLinkCandidate({
              url: altOrigin,
              pairingCode: input.pairingCode,
              expectedEnvironmentId: peer.environmentId,
              expectedLabel: peer.label,
              rejectOwnLoopback: true,
              ...(codeHash !== undefined ? { codeHash } : {}),
            }).pipe(Effect.result);
            if (Result.isFailure(checkedAlt)) {
              // When primary is already a working https:// origin, drop optional HTTP alternates
              // that only failed network reachability; still surface wrong-environment and TLS
              // policy/security rejections.
              const isOptionalUnreachable =
                checkedAlt.failure.reason === "unreachable" &&
                checkedAlt.failure.answeredAs === undefined &&
                (!isPinnedTlsError(checkedAlt.failure.cause) ||
                  checkedAlt.failure.cause.reason === "connect_failed");
              if (primary.startsWith("https:") && isOptionalUnreachable) {
                continue;
              }
              return yield* checkedAlt.failure;
            }
            if (checkedAlt.success.pin !== undefined) {
              chosenPin = checkedAlt.success.pin;
            }
          } else {
            return yield* new PeerLinkError({
              reason: "pairing_rejected",
              message: `${altOrigin} uses unencrypted HTTP and requires TLS pinning. Upgrade the peer or connect over HTTPS.`,
            });
          }
        }
        extraOrigins.push(altOrigin);
      }
      origins = [...new Set([primary, ...extraOrigins])];
    } else {
      const name = input.expectedLabel ?? input.expectedEnvironmentId;
      const checked = yield* Effect.forEach(
        urls,
        (url) =>
          checkLinkCandidate({
            url,
            pairingCode: input.pairingCode,
            expectedEnvironmentId: input.expectedEnvironmentId!,
            expectedLabel: name,
            rejectOwnLoopback: true,
            ...(codeHash !== undefined ? { codeHash } : {}),
          }).pipe(Effect.result),
        { concurrency: "unbounded" },
      );
      const matching = checked.flatMap((result) =>
        Result.isSuccess(result) ? [result.success] : [],
      );
      const first = matching[0];
      if (first === undefined) {
        const failures = checked.flatMap((result) =>
          Result.isFailure(result) ? [result.failure] : [],
        );
        // Surface structured policy refusals (plaintext opt-in or code rejection) cleanly.
        const plaintextFailure = failures.find((f) => f.reason === "plaintext_opt_in_required");
        if (plaintextFailure !== undefined) return yield* plaintextFailure;
        const pairingFailure = failures.find((f) => f.reason === "pairing_rejected");
        if (pairingFailure !== undefined) return yield* pairingFailure;
        const answeredAs = failures.find((failure) => failure.answeredAs !== undefined)?.answeredAs;
        return yield* new PeerLinkError({
          reason: "unreachable",
          message: `This environment could not reach ${name}: ${failures.map((failure) => failure.message).join(" ")}`,
          ...(answeredAs === undefined ? {} : { answeredAs }),
        });
      }
      primary = first.origin;
      peer = first.descriptor;
      chosenPin = matching.find((item) => item.pin !== undefined)?.pin;
      const keptOrigins =
        primary.startsWith("https:") && chosenPin === undefined
          ? matching.filter((found) => !isDirectHttp(found.origin)).map((found) => found.origin)
          : matching.map((found) => found.origin);
      origins = [...new Set(keptOrigins)];
    }

    const row = yield* readRow(peer.environmentId);
    const stored = Option.isSome(row) ? yield* toLink(row.value) : undefined;
    const current =
      stored !== undefined && DateTime.isGreaterThan(stored.expiresAt, yield* DateTime.now)
        ? stored
        : undefined;
    // A collaborator's link is never kept: the peer may have revoked or re-scoped that
    // collaborator, and the new code may act as someone else.
    const keptPrincipal = Option.isSome(row) && row.value.peer_collaborator_id === null;
    if (keepLinked && current !== undefined && keptPrincipal) {
      return { link: current, alreadyLinked: true };
    }
    if (
      input.expectedEnvironmentId === undefined &&
      current !== undefined &&
      !current.urls.includes(primary)
    ) {
      return yield* new PeerLinkError({
        reason: "pairing_rejected",
        message: `${primary} answers as ${current.label}, which is already linked at another address. If ${current.label} moved, forget that link first.`,
      });
    }
    const self = yield* environment.getDescriptor;
    if (peer.environmentId === self.environmentId) {
      return yield* new PeerLinkError({
        reason: "self",
        message: "That address is this environment.",
      });
    }
    if (!linkLimitsHold(peer)) {
      return yield* new PeerLinkError({
        reason: "incompatible",
        message: `${peer.label} runs a YHcode version that cannot keep a linked agent's limits. Update it, then link again.`,
      });
    }

    const signInPinnedContext =
      chosenPin !== undefined && isDirectHttp(primary)
        ? createPinnedTlsContext(
            chosenPin,
            tlsConfig.ecdhCurveOverride !== undefined
              ? { ecdhCurveOverride: tlsConfig.ecdhCurveOverride }
              : undefined,
          )
        : undefined;

    const issued = yield* signIn(
      primary,
      input,
      `${LINK_CLIENT_NAME_PREFIX}${self.label}`,
      signInPinnedContext !== undefined ? signInPinnedContext.httpClient : peerHttpClient,
    ).pipe(Effect.ensuring(Effect.sync(() => signInPinnedContext?.destroy())));

    const effectivePin = signInPinnedContext !== undefined ? signInPinnedContext.pin : chosenPin;

    const now = yield* DateTime.now;
    const linked: PeerLink = {
      environmentId: peer.environmentId,
      label: peer.label,
      urls: origins,
      access: input.access,
      linkedAt: now,
      expiresAt: DateTime.add(now, { seconds: issued.expires_in }),
      lastReachedAt: now,
      lastError: null,
      transport: transportPostureFor(origins, effectivePin, isOwnLoopback),
    };

    const secretName = yield* newSecretName("peer-link-");
    yield* secrets
      .set(secretName, new TextEncoder().encode(issued.access_token))
      .pipe(Effect.catch(failStorage));

    const pinKeySecretName =
      effectivePin !== undefined && issued.pinKey !== undefined
        ? yield* newSecretName("peer-link-pin-")
        : null;
    if (pinKeySecretName !== null && issued.pinKey !== undefined) {
      yield* secrets.set(pinKeySecretName, new TextEncoder().encode(issued.pinKey)).pipe(
        Effect.catch(failStorage),
        Effect.onError(() => secrets.remove(secretName).pipe(Effect.ignore)),
      );
    }

    // Downgrade-safe storage: pinned links write `[]` into `urls_json` and keep addresses in
    // `pinned_urls_json`, so an older server never sends the token over plain HTTP.
    const previous = yield* Effect.gen(function* () {
      const encodedOrigins = yield* encodeUrls(origins).pipe(Effect.catch(failStorage));
      const urlsJson = effectivePin !== undefined ? "[]" : encodedOrigins;
      const pinnedUrlsJson = effectivePin !== undefined ? encodedOrigins : null;
      const keyPinJson = effectivePin !== undefined ? encodeStoredPin(effectivePin) : null;
      const previous = yield* readRow(peer.environmentId);
      yield* sql`
        INSERT INTO peer_environment_links (
          environment_id, secret_name, label, urls_json, access, linked_at, expires_at,
          last_reached_at, last_error, fenced, key_pin_json, pinned_urls_json, pin_key_secret_name,
          peer_collaborator_id
        ) VALUES (
          ${linked.environmentId}, ${secretName}, ${linked.label}, ${urlsJson}, ${linked.access},
          ${DateTime.formatIso(linked.linkedAt)}, ${DateTime.formatIso(linked.expiresAt)},
          ${DateTime.formatIso(now)}, NULL, 1, ${keyPinJson}, ${pinnedUrlsJson}, ${pinKeySecretName},
          ${issued.collaborator_id ?? null}
        )
        ON CONFLICT (environment_id) DO UPDATE SET
          secret_name = excluded.secret_name,
          fenced = excluded.fenced,
          label = excluded.label,
          urls_json = excluded.urls_json,
          access = excluded.access,
          linked_at = excluded.linked_at,
          expires_at = excluded.expires_at,
          last_reached_at = excluded.last_reached_at,
          last_error = NULL,
          key_pin_json = excluded.key_pin_json,
          pinned_urls_json = excluded.pinned_urls_json,
          pin_key_secret_name = excluded.pin_key_secret_name,
          peer_collaborator_id = excluded.peer_collaborator_id
      `.pipe(Effect.catch(failStorage));
      return previous;
    }).pipe(
      Effect.onError(() =>
        Effect.all(
          [
            secrets.remove(secretName).pipe(Effect.ignore),
            ...(pinKeySecretName !== null
              ? [secrets.remove(pinKeySecretName).pipe(Effect.ignore)]
              : []),
          ],
          { discard: true },
        ),
      ),
    );

    // Discard any old pinned TLS context (closing old sockets and session tickets).
    destroyPinnedContext(peer.environmentId);
    if (Option.isSome(previous)) {
      // Linking again replaces the old token and ends its session there, as unlinking does.
      // A racing link may leave its own behind; it is unused either way.
      if (previous.value.secret_name !== secretName) {
        const token = yield* secrets
          .get(previous.value.secret_name)
          .pipe(Effect.orElseSucceed(() => Option.none()));
        yield* secrets.remove(previous.value.secret_name).pipe(Effect.ignore);
        if (Option.isSome(token)) {
          const urls = yield* rowUrls(previous.value).pipe(
            Effect.orElseSucceed(() => [] as ReadonlyArray<string>),
          );
          yield* revokeAtPeer(
            peer.environmentId,
            urls,
            new TextDecoder().decode(token.value),
            rowPinState(previous.value),
          );
        }
      }
      if (
        previous.value.pin_key_secret_name !== null &&
        previous.value.pin_key_secret_name !== pinKeySecretName
      ) {
        yield* secrets.remove(previous.value.pin_key_secret_name).pipe(Effect.ignore);
      }
    }

    return { link: linked, alreadyLinked: false };
  });

  const link: PeerLinks["Service"]["link"] = (input) =>
    linkWith(input, false).pipe(Effect.map((result) => result.link));
  const linkUnlessLinked: PeerLinks["Service"]["linkUnlessLinked"] = (input) =>
    linkWith(input, true);

  /** A peer's label follows its machine name, so the link takes the one its own address answers with. */
  const withLabel = (link: PeerLink, label: string) =>
    label === link.label
      ? Effect.succeed(link)
      : sql`
          UPDATE peer_environment_links SET label = ${label}
          WHERE environment_id = ${link.environmentId}
        `.pipe(Effect.ignoreCause({ log: true }), Effect.as({ ...link, label }));

  const statusOf = Effect.fn("PeerLinks.statusOf")(function* (
    row: PeerLinkRow,
    link: PeerLink,
    now: DateTime.Utc,
  ): Effect.fn.Return<PeerLinkSummary> {
    const expired = DateTime.isLessThanOrEqualTo(link.expiresAt, now);
    if (disabled !== undefined) {
      return { ...link, status: expired ? "expired" : "unreachable", lastError: disabled };
    }
    if (expired) return { ...link, status: "expired" };
    // A race over no addresses never settles.
    if (link.urls.length === 0) return { ...link, status: "unreachable" };
    const pinState = rowPinState(row);
    const answered = yield* Effect.raceAll(
      link.urls.map((url) =>
        Effect.fromOption(transportForUrl(link.environmentId, url, pinState)).pipe(
          Effect.flatMap((transport) =>
            answersAs(url, link.environmentId, transport, LIST_PROBE_RETRY_DELAY),
          ),
          Effect.flatMap(Effect.fromOption),
        ),
      ),
    ).pipe(Effect.timeoutOption(LIST_PROBE_TIMEOUT), Effect.orElseSucceed(Option.none));
    if (Option.isNone(answered)) return { ...link, status: "unreachable" };
    return { ...(yield* withLabel(link, answered.value.label)), status: "reachable" };
  });

  const list: PeerLinks["Service"]["list"] = Effect.gen(function* () {
    const rows = yield* readRows;
    const links = yield* Effect.forEach(rows, (row) =>
      toLink(row).pipe(Effect.map((link) => ({ row, link }))),
    );
    const now = yield* DateTime.now;
    return yield* Effect.forEach(links, ({ row, link }) => statusOf(row, link, now), {
      concurrency: "unbounded",
    });
  });

  const names: PeerLinks["Service"]["names"] = Effect.gen(function* () {
    const links = yield* Effect.forEach(yield* readRows, toLink);
    const now = yield* DateTime.now;
    return links.flatMap((link) =>
      DateTime.isGreaterThan(link.expiresAt, now)
        ? [{ environmentId: link.environmentId, label: link.label }]
        : [],
    );
  });

  const get: PeerLinks["Service"]["get"] = (environmentId) =>
    readRow(environmentId).pipe(
      Effect.flatMap(
        Option.match({
          onNone: () => Effect.succeedNone,
          onSome: (row) => Effect.asSome(toLink(row)),
        }),
      ),
    );

  const summary: PeerLinks["Service"]["summary"] = Effect.fn("PeerLinks.summary")(
    function* (environmentId) {
      const row = yield* readRow(environmentId);
      if (Option.isNone(row)) return Option.none();
      const link = yield* toLink(row.value);
      return Option.some(yield* statusOf(row.value, link, yield* DateTime.now));
    },
  );

  /** Best effort: a peer that is gone or too old to revoke lets its session expire instead. */
  const revokeAtPeer = Effect.fn("PeerLinks.revokeAtPeer")(
    function* (
      environmentId: EnvironmentId,
      urls: ReadonlyArray<string>,
      token: string,
      pinState: RowPinState,
    ) {
      if (urls.length === 0) return false;
      const tempContext =
        pinState._tag === "Pinned" ? tryCreatePinnedContext(pinState.pin) : undefined;
      const usableUrls = urls.filter((url) => {
        if (!isDirectHttp(url)) return true;
        return pinState._tag === "Pinned" && tempContext !== undefined;
      });
      if (usableUrls.length === 0) {
        tempContext?.destroy();
        return false;
      }
      return yield* Effect.raceAll(
        usableUrls.map((url) => {
          const transport =
            tempContext !== undefined && isDirectHttp(url)
              ? tempContext.httpClient
              : peerHttpClient;
          return answersAs(url, environmentId, transport).pipe(
            Effect.flatMap(Effect.fromOption),
            Effect.andThen(clientFor(url, transport)),
            Effect.flatMap((client) =>
              client.mcpOAuth
                .revoke({ payload: { token: Redacted.make(token) } })
                .pipe(Effect.timeout(probeTimeout(url))),
            ),
          );
        }),
      ).pipe(Effect.as(true), Effect.ensuring(Effect.sync(() => tempContext?.destroy())));
    },
    Effect.catchCause((cause) =>
      Effect.logDebug("The unlinked peer did not revoke the link's session", { cause }).pipe(
        Effect.as(false),
      ),
    ),
  );

  const unlink: PeerLinks["Service"]["unlink"] = Effect.fn("PeerLinks.unlink")(
    function* (environmentId) {
      const deleted = yield* sql<{
        secret_name: string;
        urls_json: string;
        pinned_urls_json: string | null;
        key_pin_json: string | null;
        pin_key_secret_name: string | null;
      }>`
        DELETE FROM peer_environment_links WHERE environment_id = ${environmentId}
        RETURNING secret_name, urls_json, pinned_urls_json, key_pin_json, pin_key_secret_name
      `.pipe(Effect.catch(failStorage));
      destroyPinnedContext(environmentId);
      let endedThere = false;
      for (const row of deleted) {
        const token = yield* secrets
          .get(row.secret_name)
          .pipe(
            Effect.catch((cause) =>
              Effect.logWarning("Could not read the unlinked peer's token", { cause }).pipe(
                Effect.as(Option.none()),
              ),
            ),
          );
        yield* secrets.remove(row.secret_name).pipe(Effect.catch(failStorage));
        if (row.pin_key_secret_name !== null) {
          yield* secrets.remove(row.pin_key_secret_name).pipe(Effect.ignore);
        }
        if (Option.isSome(token)) {
          const urls = yield* decodeUrls(row.pinned_urls_json ?? row.urls_json).pipe(
            Effect.orElseSucceed(() => [] as ReadonlyArray<string>),
          );
          const pinState = rowPinState(row);
          endedThere = yield* revokeAtPeer(
            environmentId,
            urls,
            new TextDecoder().decode(token.value),
            pinState,
          );
        }
      }
      return { removed: deleted.length > 0, endedThere };
    },
  );

  /**
   * Attempts silent re-pin (for cert rotation or p256 -> ml-dsa-65 upgrade) using the stored pinKey.
   * Single-flight per `(environmentId, url)` and compare-and-swaps SQLite so concurrent resolvers
   * share the result without collapsing reachable alternate origins onto an unreachable first URL.
   */
  const tryRepinWithPinKey = Effect.fn("PeerLinks.tryRepinWithPinKey")(function* (input: {
    readonly environmentId: EnvironmentId;
    readonly url: string;
    readonly token: string;
    readonly currentPin: StoredTlsPin;
    readonly targetSupportedAlgorithms?: ReadonlyArray<TlsIdentityAlgorithm>;
  }): Effect.fn.Return<RepinOutcome> {
    const flightKey = `${input.environmentId}\0${input.url}`;
    const existingFlight = repinInFlight.get(flightKey);
    if (existingFlight !== undefined) {
      return yield* Deferred.await(existingFlight);
    }

    const flight = yield* Deferred.make<RepinOutcome>();
    repinInFlight.set(flightKey, flight);

    const work: Effect.Effect<RepinOutcome> = Effect.gen(function* () {
      const freshRowRes = yield* readRow(input.environmentId).pipe(Effect.result);
      if (Result.isFailure(freshRowRes)) return { _tag: "TransientFailure" };
      if (Option.isNone(freshRowRes.success)) return { _tag: "DefinitiveFailure" };
      const freshRow = freshRowRes.success.value;
      if (freshRow.pin_key_secret_name === null) return { _tag: "DefinitiveFailure" };
      const freshPinState = rowPinState(freshRow);
      if (freshPinState._tag === "Invalid") return { _tag: "DefinitiveFailure" };
      const freshPin = freshPinState._tag === "Pinned" ? freshPinState.pin : input.currentPin;

      const sessionId = sessionIdFromToken(input.token);
      if (sessionId === undefined) return { _tag: "DefinitiveFailure" };
      const pinKeyRes = yield* secrets.get(freshRow.pin_key_secret_name).pipe(Effect.result);
      if (Result.isFailure(pinKeyRes)) return { _tag: "TransientFailure" };
      if (Option.isNone(pinKeyRes.success)) return { _tag: "DefinitiveFailure" };
      const pinKey = new TextDecoder().decode(pinKeyRes.success.value);

      const repinned = yield* bootstrapKeyPin({
        baseUrl: input.url,
        credential: { kind: "pin-key", sessionId, pinKey },
        expectedEnvironmentId: input.environmentId,
        previousAlg: freshPin.alg,
        ...(input.targetSupportedAlgorithms !== undefined
          ? { supportedAlgorithms: input.targetSupportedAlgorithms }
          : tlsConfig.supportedAlgorithms !== undefined
            ? { supportedAlgorithms: tlsConfig.supportedAlgorithms }
            : {}),
        ...(tlsConfig.ecdhCurveOverride !== undefined
          ? { ecdhCurveOverride: tlsConfig.ecdhCurveOverride }
          : {}),
      }).pipe(Effect.result);
      if (Result.isFailure(repinned)) {
        return repinned.failure.reason === "connect_failed" ||
          repinned.failure.reason === "tls_handshake_failed" ||
          repinned.failure.reason === "context_closed"
          ? { _tag: "TransientFailure" }
          : { _tag: "DefinitiveFailure" };
      }

      const nextPin: StoredTlsPin = repinned.success.pin;
      const expectedCurrentJson = freshRow.key_pin_json;
      const expectedPinKeySecret = freshRow.pin_key_secret_name;
      // CAS: apply only if neither the pin nor the pinKey secret was replaced concurrently.
      const updatedRows = yield* sql<{ environment_id: string }>`
        UPDATE peer_environment_links
        SET key_pin_json = ${encodeStoredPin(nextPin)}
        WHERE environment_id = ${freshRow.environment_id}
          AND key_pin_json = ${expectedCurrentJson}
          AND pin_key_secret_name = ${expectedPinKeySecret}
        RETURNING environment_id
      `.pipe(Effect.orElseSucceed(() => [] as ReadonlyArray<{ environment_id: string }>));
      if (updatedRows.length === 0) {
        const latestRowRes = yield* readRow(input.environmentId).pipe(Effect.result);
        if (Result.isFailure(latestRowRes)) return { _tag: "TransientFailure" };
        if (Option.isNone(latestRowRes.success)) return { _tag: "DefinitiveFailure" };
        const latestState = rowPinState(latestRowRes.success.value);
        return latestState._tag === "Pinned"
          ? { _tag: "Pinned", pin: latestState.pin }
          : { _tag: "DefinitiveFailure" };
      }

      destroyPinnedContext(input.environmentId);
      return { _tag: "Pinned", pin: nextPin };
    });

    return yield* work.pipe(
      Effect.onExit((exit) =>
        Deferred.succeed(
          flight,
          Exit.isSuccess(exit) ? exit.value : ({ _tag: "TransientFailure" } as const),
        ),
      ),
      Effect.ensuring(
        Effect.sync(() => {
          if (repinInFlight.get(flightKey) === flight) {
            repinInFlight.delete(flightKey);
          }
        }),
      ),
    );
  });

  /** Upgrades a pre-existing unpinned http:// link on first connect via tokenClaims (no pinKey). */
  const tryUpgradeLegacyLink = Effect.fn("PeerLinks.tryUpgradeLegacyLink")(function* (input: {
    readonly row: PeerLinkRow;
    readonly url: string;
    readonly token: string;
    readonly urls: ReadonlyArray<string>;
  }): Effect.fn.Return<RowPinState> {
    const rereadPinState = () =>
      readRow(EnvironmentId.make(input.row.environment_id)).pipe(
        Effect.map((opt) =>
          Option.isSome(opt) ? rowPinState(opt.value) : { _tag: "Invalid" as const },
        ),
        Effect.orElseSucceed((): RowPinState => ({ _tag: "Invalid" })),
      );
    const bootstrapped = yield* bootstrapKeyPin({
      baseUrl: input.url,
      credential: { kind: "token-claims", sessionToken: input.token },
      expectedEnvironmentId: EnvironmentId.make(input.row.environment_id),
      ...(tlsConfig.supportedAlgorithms !== undefined
        ? { supportedAlgorithms: tlsConfig.supportedAlgorithms }
        : {}),
      ...(tlsConfig.ecdhCurveOverride !== undefined
        ? { ecdhCurveOverride: tlsConfig.ecdhCurveOverride }
        : {}),
    }).pipe(Effect.result);
    if (Result.isFailure(bootstrapped)) {
      const latestState = yield* rereadPinState();
      if (latestState._tag === "Pinned") {
        // A concurrent fiber already upgraded and pinned the link.
        return latestState;
      }
      if (latestState._tag === "Invalid") {
        return { _tag: "Invalid" };
      }
      // Never fall back to cleartext HTTP on any failure (including legacy pre-TLS peers).
      return { _tag: "Invalid" };
    }

    const pin = bootstrapped.success.pin;
    const encodedOrigins = yield* encodeUrls(input.urls).pipe(
      Effect.orElseSucceed(() => input.row.urls_json),
    );
    // CAS: only upgrade if still unpinned; set urls_json = '[]' and keep URLs in pinned_urls_json.
    const updated = yield* sql<{ environment_id: string }>`
      UPDATE peer_environment_links
      SET key_pin_json = ${encodeStoredPin(pin)},
          pinned_urls_json = ${encodedOrigins},
          urls_json = '[]'
      WHERE environment_id = ${input.row.environment_id}
        AND key_pin_json IS NULL
        AND pinned_urls_json IS NULL
      RETURNING environment_id
    `.pipe(Effect.orElseSucceed(() => [] as ReadonlyArray<{ environment_id: string }>));
    if (updated.length === 0) {
      // Concurrent upgrade won the CAS or row became invalid: never fall back to plaintext.
      const latestState = yield* rereadPinState();
      return latestState._tag === "Pinned" ? latestState : { _tag: "Invalid" };
    }
    return { _tag: "Pinned", pin };
  });

  const resolveUrlForLink = Effect.fn("PeerLinks.resolveUrlForLink")(function* (input: {
    readonly row: PeerLinkRow;
    readonly environmentId: EnvironmentId;
    readonly url: string;
    readonly token: string;
    readonly urls: ReadonlyArray<string>;
    readonly initialPinState: RowPinState;
  }) {
    let activePinState: RowPinState = input.initialPinState;
    const directHttp = isDirectHttp(input.url);

    if (activePinState._tag === "Invalid" && directHttp) {
      return Option.none();
    }

    // 1. Pre-upgrade unpinned http:// link: attempt silent upgrade via tokenClaims (never cached as "no TLS").
    if (activePinState._tag === "Unpinned" && directHttp) {
      activePinState = yield* tryUpgradeLegacyLink({
        row: input.row,
        url: input.url,
        token: input.token,
        urls: input.urls,
      });
      if (activePinState._tag === "Invalid") {
        return Option.none();
      }
    }

    // 2. Silent p256 -> ml-dsa-65 upgrade when this runtime supports ML-DSA and we hold a pinKey.
    if (
      activePinState._tag === "Pinned" &&
      directHttp &&
      input.row.pin_key_secret_name !== null &&
      !upgradeCheckedInProcess.has(input.environmentId)
    ) {
      const currentPin = activePinState.pin;
      const supported =
        tlsConfig.supportedAlgorithms ?? detectNodeTlsCapabilities().supportedAlgorithms;
      if (supported.some((alg) => isAlgorithmUpgrade(currentPin.alg, alg))) {
        const upgraded = yield* tryRepinWithPinKey({
          environmentId: input.environmentId,
          url: input.url,
          token: input.token,
          currentPin,
          targetSupportedAlgorithms: supported,
        });
        // Mark checked once the peer actually answered (upgraded or definitive rejection), so
        // unreachable alternate URLs still probe while 401/429/mac_mismatch stop repeating.
        if (upgraded._tag === "Pinned") {
          upgradeCheckedInProcess.add(input.environmentId);
          activePinState = { _tag: "Pinned", pin: upgraded.pin };
        } else if (upgraded._tag === "DefinitiveFailure") {
          upgradeCheckedInProcess.add(input.environmentId);
        }
      }
    }

    const transportOpt = transportForUrl(input.environmentId, input.url, activePinState);
    if (Option.isNone(transportOpt)) {
      return Option.none();
    }
    const transport = transportOpt.value;
    const probed = yield* probeRaw(input.url, transport).pipe(Effect.result);
    if (Result.isSuccess(probed)) {
      if (probed.success.environmentId !== input.environmentId) {
        return Option.none();
      }
      return Option.some({
        url: input.url,
        peer: probed.success,
        transport,
        pin: activePinState._tag === "Pinned" ? activePinState.pin : undefined,
      });
    }

    // 3. Certificate changed on a pinned route: attempt silent re-pin via pinKey (never via token!).
    if (
      activePinState._tag === "Pinned" &&
      directHttp &&
      input.row.pin_key_secret_name !== null &&
      certificateErrorCode(probed.failure) !== undefined
    ) {
      const repinned = yield* tryRepinWithPinKey({
        environmentId: input.environmentId,
        url: input.url,
        token: input.token,
        currentPin: activePinState.pin,
      });
      if (repinned._tag === "Pinned") {
        const nextPinState: RowPinState = { _tag: "Pinned", pin: repinned.pin };
        const nextTransportOpt = transportForUrl(input.environmentId, input.url, nextPinState);
        if (Option.isNone(nextTransportOpt)) return Option.none();
        const nextTransport = nextTransportOpt.value;
        const retryPeer = yield* answersAs(input.url, input.environmentId, nextTransport);
        if (Option.isSome(retryPeer)) {
          return Option.some({
            url: input.url,
            peer: retryPeer.value,
            transport: nextTransport,
            pin: repinned.pin,
          });
        }
      }
    }

    return Option.none();
  });

  const resolve: PeerLinks["Service"]["resolve"] = Effect.fn("PeerLinks.resolve")(
    function* (environmentId) {
      if (disabled !== undefined) {
        return yield* new PeerLinkError({ reason: "disabled", message: disabled });
      }
      const notLinked = new PeerLinkError({
        reason: "unknown_link",
        message: `This environment is not linked to ${environmentId}. t3_environment_links lists the linked ones.`,
      });
      let row = yield* readRow(environmentId);
      if (Option.isNone(row)) return yield* notLinked;
      let link = yield* toLink(row.value);
      let stored: Option.Option<Uint8Array> = Option.none();
      for (let attempt = 0; attempt < 2; attempt += 1) {
        if (DateTime.isLessThanOrEqualTo(link.expiresAt, yield* DateTime.now)) {
          return yield* new PeerLinkError({
            reason: "expired",
            message: `The link to ${link.label} expired. Link it again with a new pairing code from ${link.label}.`,
          });
        }
        stored = yield* secrets.get(row.value.secret_name).pipe(Effect.catch(failStorage));
        if (Option.isSome(stored)) break;
        const latest = yield* readRow(environmentId);
        // An unlink between the two reads removes the row before its secret.
        if (Option.isNone(latest)) return yield* notLinked;
        // A concurrent link renewal rotates the secret_name and removes the previous secret.
        if (latest.value.secret_name !== row.value.secret_name) {
          row = latest;
          link = yield* toLink(row.value);
          continue;
        }
        return yield* new PeerLinkError({
          reason: "unknown_link",
          message: `The link to ${link.label} lost its credential. Link it again.`,
        });
      }
      if (Option.isNone(stored)) {
        return yield* new PeerLinkError({
          reason: "unknown_link",
          message: `The link to ${link.label} lost its credential. Link it again.`,
        });
      }
      const token = new TextDecoder().decode(stored.value);
      const initialPinState = rowPinState(row.value);

      const answered =
        link.urls.length === 0
          ? Option.none()
          : yield* Effect.raceAll(
              link.urls.map((url) =>
                resolveUrlForLink({
                  row: row.value,
                  environmentId,
                  url,
                  token,
                  urls: link.urls,
                  initialPinState,
                }).pipe(Effect.flatMap(Effect.fromOption)),
              ),
            ).pipe(Effect.option);
      if (Option.isNone(answered)) {
        return yield* LinkedPeerSilent.at(link);
      }
      const { url, peer, transport, pin: resolvedPin } = answered.value;
      if (!linkLimitsHold(peer)) {
        return yield* new PeerLinkError({
          reason: "incompatible",
          message: `${link.label} runs a YHcode version that cannot keep a linked agent's limits. Update it, then link again.`,
        });
      }
      const updatedLink = {
        ...(yield* withLabel(link, peer.label)),
        transport: transportPostureFor(link.urls, resolvedPin, isOwnLoopback),
      };
      return {
        link: updatedLink,
        url,
        token,
        capabilities: peer.capabilities,
        httpClient: transport,
      };
    },
  );

  const recordOutcome: PeerLinks["Service"]["recordOutcome"] = (environmentId, outcome) =>
    DateTime.now.pipe(
      Effect.flatMap((now) =>
        outcome.error === null
          ? sql`
              UPDATE peer_environment_links
              SET last_reached_at = ${DateTime.formatIso(now)}, last_error = NULL
              WHERE environment_id = ${environmentId}
            `
          : sql`
              UPDATE peer_environment_links SET last_error = ${outcome.error}
              WHERE environment_id = ${environmentId}
            `,
      ),
      Effect.asVoid,
      Effect.ignoreCause({ log: true }),
    );

  const recordExpiry: PeerLinks["Service"]["recordExpiry"] = (environmentId, expiresAt) =>
    sql`
      UPDATE peer_environment_links SET expires_at = ${DateTime.formatIso(expiresAt)}
      WHERE environment_id = ${environmentId} AND expires_at < ${DateTime.formatIso(expiresAt)}
    `.pipe(Effect.asVoid, Effect.ignoreCause({ log: true }));

  return PeerLinks.of({
    disabled,
    link,
    linkUnlessLinked,
    list,
    summary,
    names,
    get,
    unlink,
    resolve,
    recordOutcome,
    recordExpiry,
  });
});

export const layer = Layer.effect(PeerLinks, make);
