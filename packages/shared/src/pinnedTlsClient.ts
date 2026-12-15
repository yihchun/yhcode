// oxlint-disable effecttsgo/node-builtin-import, effecttsgo/global-timers, effecttsgo/global-timers-in-effect -- Low-level Node TLS 1.3 socket and pinned-agent transport adapter.
import {
  AUTH_KEY_PIN_PATH,
  AuthKeyPinRequest,
  AuthKeyPinResponse,
  type AuthSessionId,
  type EnvironmentId,
  LEGACY_PAIRING_CODE_LENGTH,
  normalizePairingCode,
  type ServerTlsPinInfo,
  type TlsIdentityAlgorithm,
} from "@t3tools/contracts";
import * as Base64 from "effect/encoding/Base64";
import * as Effect from "effect/Effect";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientError from "effect/http/HttpClientError";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";
import * as NodeCrypto from "node:crypto";
import * as NodeHttp from "node:http";
import * as NodeStream from "node:stream";
import * as NodeTls from "node:tls";

import {
  canonicalizeTlsAlgorithms,
  computeCertPin,
  computeKeyPinCodeId,
  computeKeyPinMac,
  constantTimeEqualBase64Url,
  decodePinKey,
  deriveKeyPinKey,
  encodeCertPem,
  encodeKeyPinNonce,
  extractCertSpkiAlgorithm,
  highestMutualTlsAlgorithm,
  isAlgorithmDowngrade,
  isHybridPqKemGroup,
  KEY_PIN_NONCE_BYTES,
  type StoredTlsPin,
} from "./keyPin.ts";
import { generateSelfSignedTlsIdentity } from "./selfSignedCert.ts";

export const OPENSSL_HYBRID_PQ_ECDH_CURVE =
  "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519:P-256:P-384";
const OPENSSL_STRICT_PQ_ECDH_CURVE = "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768";
const BORINGSSL_HYBRID_PQ_ECDH_CURVE = "X25519MLKEM768:X25519:P-256:P-384";
const BORINGSSL_STRICT_PQ_ECDH_CURVE = "X25519MLKEM768";
export const CLASSICAL_ECDH_CURVE = "X25519:P-256:P-384";
export const PREFERRED_TLS13_CIPHERS =
  "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";

const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;
const MAX_KEY_PIN_RESPONSE_BYTES = 8 * 1024;

export interface NodeTlsCapabilities {
  readonly supportsMlDsaTls: boolean;
  /** True only when `tls.Server` accepts dual `[ml-dsa-65, p256]` certs on one context (OpenSSL 3.5+, not BoringSSL). */
  readonly supportsDualCertMlDsaServer: boolean;
  readonly supportsHybridPqKem: boolean;
  readonly supportedAlgorithms: ReadonlyArray<TlsIdentityAlgorithm>;
  readonly ecdhCurve: string;
  readonly strictPqEcdhCurve: string | undefined;
  readonly ciphers: string;
}

let cachedCapabilities: NodeTlsCapabilities | undefined;

function supportsEcdhCurve(ecdhCurve: string): boolean {
  try {
    NodeTls.createSecureContext({
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      ecdhCurve,
    });
    return true;
  } catch {
    return false;
  }
}

function probeMlDsaTlsSupport(): {
  readonly supportsClient: boolean;
  readonly supportsDualCertServer: boolean;
} {
  try {
    const mldsa = generateSelfSignedTlsIdentity("ml-dsa-65");
    NodeTls.createSecureContext({
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      cert: mldsa.certPem,
      key: mldsa.privateKeyPem,
      sigalgs: "mldsa65:ecdsa_secp256r1_sha256",
    });
    let supportsDualCertServer = false;
    try {
      const p256 = generateSelfSignedTlsIdentity("p256");
      NodeTls.createSecureContext({
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        cert: [mldsa.certPem, p256.certPem],
        key: [mldsa.privateKeyPem, p256.privateKeyPem],
      });
      supportsDualCertServer = true;
    } catch {
      supportsDualCertServer = false;
    }
    return { supportsClient: true, supportsDualCertServer };
  } catch {
    return { supportsClient: false, supportsDualCertServer: false };
  }
}

export function detectNodeTlsCapabilities(): NodeTlsCapabilities {
  if (cachedCapabilities !== undefined) return cachedCapabilities;
  const mlDsa = probeMlDsaTlsSupport();
  const hasOpensslPq = supportsEcdhCurve(OPENSSL_HYBRID_PQ_ECDH_CURVE);
  const hasBoringsslPq = !hasOpensslPq && supportsEcdhCurve(BORINGSSL_HYBRID_PQ_ECDH_CURVE);

  const ecdhCurve = hasOpensslPq
    ? OPENSSL_HYBRID_PQ_ECDH_CURVE
    : hasBoringsslPq
      ? BORINGSSL_HYBRID_PQ_ECDH_CURVE
      : CLASSICAL_ECDH_CURVE;
  const strictPqEcdhCurve = hasOpensslPq
    ? OPENSSL_STRICT_PQ_ECDH_CURVE
    : hasBoringsslPq
      ? BORINGSSL_STRICT_PQ_ECDH_CURVE
      : undefined;

  cachedCapabilities = {
    supportsMlDsaTls: mlDsa.supportsClient,
    supportsDualCertMlDsaServer: mlDsa.supportsDualCertServer,
    supportsHybridPqKem: hasOpensslPq || hasBoringsslPq,
    supportedAlgorithms: mlDsa.supportsClient ? ["ml-dsa-65", "p256"] : ["p256"],
    ecdhCurve,
    strictPqEcdhCurve,
    ciphers: PREFERRED_TLS13_CIPHERS,
  };
  return cachedCapabilities;
}

export const PinnedTlsErrorReason = Schema.Literals([
  "connect_failed",
  "old_server",
  "tls_handshake_failed",
  "certificate_rejected",
  "unsupported_certificate_algorithm",
  "pq_kem_required",
  "psk_dhe_ke_required",
  "not_direct_tls",
  "rate_limited",
  "credential_rejected",
  "code_deadline_expired",
  "invalid_response",
  "mac_mismatch",
  "wrong_environment",
  "algorithm_downgrade",
  "pin_mismatch",
  "context_closed",
  "invalid_pin",
  "non_http_url",
]);
export type PinnedTlsErrorReason = typeof PinnedTlsErrorReason.Type;

export class PinnedTlsError extends Schema.TaggedError<PinnedTlsError>()("PinnedTlsError", {
  reason: PinnedTlsErrorReason,
  message: Schema.String,
  environmentId: Schema.optionalKey(Schema.String),
  cause: Schema.optionalKey(Schema.Defect()),
}) {}

const errorCodeOf = (error: unknown): string | undefined => {
  if (typeof error !== "object" || error === null) return undefined;
  const direct = "code" in error && typeof error.code === "string" ? error.code : undefined;
  if (direct !== undefined) return direct;
  if ("cause" in error) return errorCodeOf(error.cause);
  return undefined;
};

const errorMessageOf = (error: unknown): string =>
  error instanceof Error ? error.message : String(error);

function isOldServerTlsHandshakeError(error: unknown): boolean {
  const code = errorCodeOf(error);
  const message = errorMessageOf(error);
  return (
    code === "ERR_SSL_WRONG_VERSION_NUMBER" ||
    code === "ERR_SSL_HTTP_REQUEST" ||
    code === "ERR_SSL_PACKET_LENGTH_TOO_LONG" ||
    /wrong version number|http request/i.test(message)
  );
}

const CONNECT_ERROR_CODES = new Set([
  "ECONNREFUSED",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ENOTFOUND",
  "EAI_AGAIN",
  "ETIMEDOUT",
  "ECONNRESET",
  "EPIPE",
]);

const isPinnedTlsError = Schema.is(PinnedTlsError);

function classifyTlsConnectError(
  error: unknown,
  url: string,
  pinnedAlg?: TlsIdentityAlgorithm,
): PinnedTlsError {
  if (isPinnedTlsError(error)) return error;
  if (isOldServerTlsHandshakeError(error)) {
    return new PinnedTlsError({
      reason: "old_server",
      message: `The server at ${url} does not speak TLS on this port.`,
      cause: error,
    });
  }
  const code = errorCodeOf(error);
  if (code !== undefined && CONNECT_ERROR_CODES.has(code)) {
    return new PinnedTlsError({
      reason: "connect_failed",
      message: `Could not reach ${url} (${code}).`,
      cause: error,
    });
  }
  if (
    pinnedAlg === "ml-dsa-65" &&
    code !== undefined &&
    (code === "ERR_SSL_NO_COMMON_SIGNATURE_ALGORITHMS" || /ALERT_HANDSHAKE_FAILURE$/.test(code))
  ) {
    return new PinnedTlsError({
      reason: "algorithm_downgrade",
      message: `The server at ${url} failed to negotiate the pinned ML-DSA-65 TLS 1.3 handshake (it may have switched to a P-256-only runtime or lack compatible TLS 1.3 parameters). Switch back to an ML-DSA-capable server or re-pair.`,
      cause: error,
    });
  }
  if (
    code !== undefined &&
    /CERT|SELF_SIGNED|UNABLE_TO_(GET|VERIFY)|INVALID_(CA|PURPOSE)|PATH_LENGTH_EXCEEDED|HOSTNAME_MISMATCH/.test(
      code,
    )
  ) {
    return new PinnedTlsError({
      reason: "certificate_rejected",
      message: `Server certificate for ${url} did not match the pinned certificate (${code}).`,
      cause: error,
    });
  }
  return new PinnedTlsError({
    reason: "tls_handshake_failed",
    message: `TLS 1.3 handshake with ${url} failed: ${errorMessageOf(error)}`,
    cause: error,
  });
}

function parseHttpTarget(baseUrl: string):
  | {
      readonly url: URL;
      readonly host: string;
      readonly port: number;
    }
  | undefined {
  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "http:") return undefined;
  const port = parsed.port.length > 0 ? Number.parseInt(parsed.port, 10) : 80;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined;
  return {
    url: parsed,
    host: parsed.hostname.replace(/^\[|\]$/g, ""),
    port,
  };
}

function sigalgsForSupportedAlgorithms(
  supportedAlgorithms: ReadonlyArray<TlsIdentityAlgorithm> | undefined,
  capabilities: NodeTlsCapabilities,
): string | undefined {
  if (supportedAlgorithms === undefined) return undefined;
  const canonical = canonicalizeTlsAlgorithms(supportedAlgorithms);
  const wantMlDsa = canonical.includes("ml-dsa-65") && capabilities.supportsMlDsaTls;
  const wantP256 = canonical.includes("p256");
  // BoringSSL omits `mldsa65` from its default signature_algorithms list unless explicitly named.
  if (wantMlDsa && wantP256) return "mldsa65:ecdsa_secp256r1_sha256";
  if (wantMlDsa) return "mldsa65";
  if (wantP256) return "ecdsa_secp256r1_sha256";
  return undefined;
}

function readEphemeralGroupName(socket: NodeTls.TLSSocket): string | undefined {
  const info = socket.getEphemeralKeyInfo();
  if (info === null || typeof info !== "object") return undefined;
  if ("name" in info && typeof info.name === "string" && info.name.length > 0) {
    return info.name;
  }
  return undefined;
}

interface BootstrapTlsSocketResult {
  readonly socket: NodeTls.TLSSocket;
  readonly certDer: Uint8Array;
  readonly certAlg: TlsIdentityAlgorithm;
  readonly pin: string;
  readonly kemGroup: string;
  readonly pqKem: boolean;
  /** Any socket error or premature close observed after `secureConnect` before request adoption. */
  readonly getPostHandshakeError: () => unknown;
  readonly isPostHandshakeClosed: () => boolean;
}

function openBootstrapTlsSocket(input: {
  readonly baseUrl: string;
  readonly requirePqKem: boolean;
  readonly supportedAlgorithms: ReadonlyArray<TlsIdentityAlgorithm>;
  readonly ecdhCurveOverride?: string;
  readonly timeoutMs?: number;
}): Effect.Effect<BootstrapTlsSocketResult, PinnedTlsError> {
  return Effect.callback<BootstrapTlsSocketResult, PinnedTlsError>((resume) => {
    const target = parseHttpTarget(input.baseUrl);
    if (target === undefined) {
      resume(
        Effect.fail(
          new PinnedTlsError({
            reason: "non_http_url",
            message: `Pinned TLS bootstrap requires an http:// URL, got ${input.baseUrl}.`,
          }),
        ),
      );
      return;
    }

    const capabilities = detectNodeTlsCapabilities();
    const ecdhCurve =
      input.ecdhCurveOverride ??
      (input.requirePqKem ? capabilities.strictPqEcdhCurve : capabilities.ecdhCurve);
    if (ecdhCurve === undefined) {
      resume(
        Effect.fail(
          new PinnedTlsError({
            reason: "pq_kem_required",
            message: "This Node runtime does not support hybrid post-quantum key exchange.",
          }),
        ),
      );
      return;
    }

    const sigalgs = sigalgsForSupportedAlgorithms(input.supportedAlgorithms, capabilities);
    const timeoutMs = input.timeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
    let settled = false;

    let socket: NodeTls.TLSSocket;
    try {
      const secureContext = NodeTls.createSecureContext({
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        ecdhCurve,
        ciphers: capabilities.ciphers,
        ...(sigalgs !== undefined ? { sigalgs } : {}),
      });
      // Bootstrap carries no credentials, no session ticket, and never joins a connection pool.
      socket = NodeTls.connect({
        host: target.host,
        port: target.port,
        secureContext,
        rejectUnauthorized: false,
        ALPNProtocols: ["http/1.1"],
      });
    } catch (error) {
      resume(Effect.fail(classifyTlsConnectError(error, input.baseUrl)));
      return;
    }

    const fail = (error: PinnedTlsError) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resume(Effect.fail(error));
    };

    const timer = setTimeout(() => {
      fail(
        new PinnedTlsError({
          reason: "connect_failed",
          message: `Timed out connecting to ${input.baseUrl}.`,
        }),
      );
    }, timeoutMs);

    socket.on("error", (error) => {
      fail(classifyTlsConnectError(error, input.baseUrl));
    });

    socket.once("close", () => {
      fail(
        new PinnedTlsError({
          reason: "tls_handshake_failed",
          message: `Connection closed during TLS handshake with ${input.baseUrl}.`,
        }),
      );
    });

    socket.once("secureConnect", () => {
      if (settled) return;
      if (socket.getProtocol() !== "TLSv1.3") {
        fail(
          new PinnedTlsError({
            reason: "tls_handshake_failed",
            message: `Server at ${input.baseUrl} did not negotiate TLS 1.3.`,
          }),
        );
        return;
      }

      const kemGroup = readEphemeralGroupName(socket);
      if (kemGroup === undefined) {
        fail(
          new PinnedTlsError({
            reason: "psk_dhe_ke_required",
            message: `Server at ${input.baseUrl} did not perform an ephemeral key exchange.`,
          }),
        );
        return;
      }
      const pqKem = isHybridPqKemGroup(kemGroup);
      if (input.requirePqKem && !pqKem) {
        fail(
          new PinnedTlsError({
            reason: "pq_kem_required",
            message: `Server at ${input.baseUrl} negotiated classical key exchange (${kemGroup}) when post-quantum key exchange is required.`,
          }),
        );
        return;
      }

      const peerCert = socket.getPeerCertificate(true);
      if (!peerCert || !Buffer.isBuffer(peerCert.raw) || peerCert.raw.byteLength === 0) {
        fail(
          new PinnedTlsError({
            reason: "certificate_rejected",
            message: `Server at ${input.baseUrl} presented no certificate.`,
          }),
        );
        return;
      }

      const certDer = Uint8Array.from(peerCert.raw);
      const certAlg = extractCertSpkiAlgorithm(certDer);
      if (certAlg === undefined || !input.supportedAlgorithms.includes(certAlg)) {
        fail(
          new PinnedTlsError({
            reason: "unsupported_certificate_algorithm",
            message: `Server at ${input.baseUrl} presented an unsupported certificate algorithm.`,
          }),
        );
        return;
      }

      settled = true;
      clearTimeout(timer);
      socket.removeAllListeners("error");
      socket.removeAllListeners("close");
      // Keep an error listener attached for the socket's entire lifetime so a peer TCP RST or TLS
      // alert during async `onBeforeSendRequest` I/O or `fetchAndVerifyLearnedPin` never crashes
      // the process with an uncaught `error` event.
      let postHandshakeError: unknown;
      let postHandshakeClosed = false;
      socket.on("error", (err) => {
        if (postHandshakeError === undefined) {
          postHandshakeError = err;
        }
      });
      socket.once("close", () => {
        postHandshakeClosed = true;
      });
      resume(
        Effect.succeed({
          socket,
          certDer,
          certAlg,
          pin: computeCertPin(certDer),
          kemGroup,
          pqKem,
          getPostHandshakeError: () => postHandshakeError,
          isPostHandshakeClosed: () => postHandshakeClosed,
        }),
      );
    });

    return Effect.sync(() => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        socket.destroy();
      }
    });
  });
}

const encodeKeyPinRequestJson = Schema.encodeSync(Schema.fromJsonString(AuthKeyPinRequest));

function sendBootstrapKeyPinRequest(input: {
  readonly bootstrap: BootstrapTlsSocketResult;
  readonly baseUrl: string;
  readonly body: AuthKeyPinRequest;
  readonly timeoutMs?: number;
}): Effect.Effect<{ readonly status: number; readonly text: string }, PinnedTlsError> {
  return Effect.callback((resume) => {
    const priorError = input.bootstrap.getPostHandshakeError();
    if (priorError !== undefined) {
      resume(Effect.fail(classifyTlsConnectError(priorError, input.baseUrl)));
      return;
    }
    if (input.bootstrap.socket.destroyed || input.bootstrap.isPostHandshakeClosed()) {
      resume(
        Effect.fail(
          new PinnedTlsError({
            reason: "connect_failed",
            message: `Connection to ${input.baseUrl} closed before key-pin request was sent.`,
          }),
        ),
      );
      return;
    }

    const target = new URL(AUTH_KEY_PIN_PATH, input.baseUrl);
    const payload = Buffer.from(encodeKeyPinRequestJson(input.body), "utf8");
    const timeoutMs = input.timeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
    let settled = false;

    const singleSocketAgent = new (class extends NodeHttp.Agent {
      override createConnection() {
        return input.bootstrap.socket;
      }
    })({ keepAlive: false });

    const req = NodeHttp.request(
      {
        protocol: "http:",
        hostname: target.hostname,
        port: target.port.length > 0 ? Number.parseInt(target.port, 10) : 80,
        path: `${target.pathname}${target.search}`,
        method: "POST",
        agent: singleSocketAgent,
        headers: {
          host: target.host,
          "content-type": "application/json",
          "content-length": String(payload.byteLength),
          connection: "close",
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          total += chunk.byteLength;
          if (total > MAX_KEY_PIN_RESPONSE_BYTES) {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              req.destroy();
              resume(
                Effect.fail(
                  new PinnedTlsError({
                    reason: "invalid_response",
                    message: `Key-pin response from ${input.baseUrl} exceeded size limit.`,
                  }),
                ),
              );
            }
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resume(
            Effect.succeed({
              status: res.statusCode ?? 0,
              text: Buffer.concat(chunks).toString("utf8"),
            }),
          );
        });
        res.on("error", (error) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resume(
            Effect.fail(
              new PinnedTlsError({
                reason: "connect_failed",
                message: `Key-pin response failed from ${input.baseUrl}: ${error.message}`,
                cause: error,
              }),
            ),
          );
        });
      },
    );

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      req.destroy();
      resume(
        Effect.fail(
          new PinnedTlsError({
            reason: "connect_failed",
            message: `Key-pin request to ${input.baseUrl} timed out.`,
          }),
        ),
      );
    }, timeoutMs);

    req.on("error", (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resume(
        Effect.fail(
          new PinnedTlsError({
            reason: "connect_failed",
            message: `Key-pin request to ${input.baseUrl} failed: ${error.message}`,
            cause: error,
          }),
        ),
      );
    });

    req.end(payload);

    return Effect.sync(() => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        req.destroy();
      }
    });
  });
}

export type KeyPinCredential =
  | { readonly kind: "pairing-code"; readonly code: string }
  | { readonly kind: "pin-key"; readonly sessionId: AuthSessionId; readonly pinKey: string }
  | { readonly kind: "token-claims"; readonly sessionToken: string };

export interface BootstrapKeyPinResult {
  readonly environmentId: EnvironmentId;
  readonly pin: StoredTlsPin;
  readonly serverAlgorithms: ReadonlyArray<TlsIdentityAlgorithm>;
  readonly kemGroup: string;
}

const decodeKeyPinResponse = Schema.decodeUnknownOption(Schema.fromJsonString(AuthKeyPinResponse));

export const bootstrapKeyPin = Effect.fn("PinnedTlsClient.bootstrapKeyPin")(function* (input: {
  readonly baseUrl: string;
  readonly credential: KeyPinCredential;
  readonly expectedEnvironmentId?: EnvironmentId;
  readonly previousAlg?: TlsIdentityAlgorithm;
  readonly requirePqKem?: boolean;
  readonly supportedAlgorithms?: ReadonlyArray<TlsIdentityAlgorithm>;
  readonly ecdhCurveOverride?: string;
  readonly timeoutMs?: number;
  /** Runs after TLS handshake completes and right before sending POST /api/auth/key-pin. */
  readonly onBeforeSendRequest?: (info: {
    readonly pqKem: boolean;
  }) => Effect.Effect<void, PinnedTlsError>;
  /** Runs after receiving the MAC response and before accepting the pin. */
  readonly onAfterResponse?: () => Effect.Effect<void, PinnedTlsError>;
}) {
  const capabilities = detectNodeTlsCapabilities();
  const supportedAlgorithms = canonicalizeTlsAlgorithms(
    input.supportedAlgorithms ?? capabilities.supportedAlgorithms,
  );
  if (supportedAlgorithms.length === 0) {
    return yield* new PinnedTlsError({
      reason: "unsupported_certificate_algorithm",
      message: "No supported TLS identity algorithms were configured.",
    });
  }

  const nonceBytes = Uint8Array.from(NodeCrypto.randomBytes(KEY_PIN_NONCE_BYTES));
  const nonce = encodeKeyPinNonce(nonceBytes);

  let requestBody: AuthKeyPinRequest;
  let derivedKey: Uint8Array;
  switch (input.credential.kind) {
    case "pairing-code": {
      const normalized = normalizePairingCode(input.credential.code);
      if (normalized === undefined || normalized.tokenLength === LEGACY_PAIRING_CODE_LENGTH) {
        return yield* new PinnedTlsError({
          reason: "credential_rejected",
          message: "Only 20- and 28-character pairing codes can authenticate a TLS key pin.",
        });
      }
      derivedKey = deriveKeyPinKey(normalized.normalized, nonceBytes);
      requestBody = {
        v: 1,
        nonce,
        codeId: computeKeyPinCodeId(normalized.normalized, nonceBytes),
      };
      break;
    }
    case "pin-key": {
      const pinKeyBytes = decodePinKey(input.credential.pinKey);
      if (pinKeyBytes === undefined) {
        return yield* new PinnedTlsError({
          reason: "credential_rejected",
          message: "The stored pin key is malformed.",
        });
      }
      derivedKey = deriveKeyPinKey(pinKeyBytes, nonceBytes);
      requestBody = {
        v: 1,
        nonce,
        sessionId: input.credential.sessionId,
      };
      break;
    }
    case "token-claims": {
      const dotIndex = input.credential.sessionToken.indexOf(".");
      const tokenClaims = dotIndex > 0 ? input.credential.sessionToken.slice(0, dotIndex) : "";
      if (tokenClaims.length === 0) {
        return yield* new PinnedTlsError({
          reason: "credential_rejected",
          message: "The session token cannot be used to bootstrap a key pin.",
        });
      }
      derivedKey = deriveKeyPinKey(input.credential.sessionToken, nonceBytes);
      requestBody = {
        v: 1,
        nonce,
        tokenClaims,
      };
      break;
    }
  }

  return yield* Effect.uninterruptibleMask((restore) =>
    restore(
      openBootstrapTlsSocket({
        baseUrl: input.baseUrl,
        requirePqKem: input.requirePqKem === true,
        supportedAlgorithms,
        ...(input.ecdhCurveOverride !== undefined
          ? { ecdhCurveOverride: input.ecdhCurveOverride }
          : {}),
        ...(input.timeoutMs !== undefined ? { timeoutMs: input.timeoutMs } : {}),
      }),
    ).pipe(
      Effect.flatMap((bootstrap) =>
        restore(
          Effect.gen(function* () {
            if (input.onBeforeSendRequest !== undefined) {
              yield* input.onBeforeSendRequest({ pqKem: bootstrap.pqKem });
            }

            const response = yield* sendBootstrapKeyPinRequest({
              bootstrap,
              baseUrl: input.baseUrl,
              body: requestBody,
              ...(input.timeoutMs !== undefined ? { timeoutMs: input.timeoutMs } : {}),
            });

            if (input.onAfterResponse !== undefined) {
              yield* input.onAfterResponse();
            }

            if (response.status === 421) {
              return yield* new PinnedTlsError({
                reason: "not_direct_tls",
                message: `The server at ${input.baseUrl} refused key pinning because TLS did not terminate directly on it.`,
              });
            }
            if (response.status === 429) {
              return yield* new PinnedTlsError({
                reason: "rate_limited",
                message: `Too many key-pin attempts against ${input.baseUrl}. Wait a moment and retry.`,
              });
            }
            if (response.status === 401) {
              return yield* new PinnedTlsError({
                reason: "credential_rejected",
                message: `The server at ${input.baseUrl} rejected the credential during key pinning.`,
              });
            }
            if (response.status === 404 || response.status === 405) {
              return yield* new PinnedTlsError({
                reason: "old_server",
                message: `The server at ${input.baseUrl} does not implement key pinning.`,
              });
            }
            if (response.status >= 500) {
              return yield* new PinnedTlsError({
                reason: "connect_failed",
                message: `The server at ${input.baseUrl} returned HTTP ${response.status} during key pinning.`,
              });
            }
            if (response.status !== 200) {
              return yield* new PinnedTlsError({
                reason: "invalid_response",
                message: `Unexpected key-pin status ${response.status} from ${input.baseUrl}.`,
              });
            }

            const decoded = decodeKeyPinResponse(response.text);
            if (decoded._tag === "None") {
              return yield* new PinnedTlsError({
                reason: "invalid_response",
                message: `The server at ${input.baseUrl} did not return a valid key-pin response.`,
              });
            }

            const body = decoded.value;
            const serverAlgorithms = canonicalizeTlsAlgorithms(body.algorithms);
            if (
              serverAlgorithms.length === 0 ||
              serverAlgorithms.length !== body.algorithms.length ||
              serverAlgorithms.some((alg, index) => body.algorithms[index] !== alg)
            ) {
              return yield* new PinnedTlsError({
                reason: "invalid_response",
                message: `The server at ${input.baseUrl} returned an invalid TLS algorithm list.`,
              });
            }

            const expectedMac = computeKeyPinMac({
              key: derivedKey,
              environmentId: body.environmentId,
              pin: bootstrap.pin,
              algorithms: serverAlgorithms,
            });
            if (expectedMac === undefined || !constantTimeEqualBase64Url(expectedMac, body.mac)) {
              return yield* new PinnedTlsError({
                reason: "mac_mismatch",
                message:
                  "The server failed to prove ownership of its TLS certificate. Revoke the pairing code and get a new one.",
              });
            }

            if (
              input.expectedEnvironmentId !== undefined &&
              body.environmentId !== input.expectedEnvironmentId
            ) {
              return yield* new PinnedTlsError({
                reason: "wrong_environment",
                environmentId: body.environmentId,
                message: `The server at ${input.baseUrl} authenticated as another environment (${body.environmentId}).`,
              });
            }

            const highestMutual = highestMutualTlsAlgorithm(supportedAlgorithms, serverAlgorithms);
            if (highestMutual === undefined || bootstrap.certAlg !== highestMutual) {
              return yield* new PinnedTlsError({
                reason: "algorithm_downgrade",
                message: `TLS identity downgrade detected: received ${bootstrap.certAlg} when ${highestMutual ?? "none"} is mutually supported.`,
              });
            }

            if (
              input.previousAlg !== undefined &&
              isAlgorithmDowngrade(input.previousAlg, bootstrap.certAlg)
            ) {
              return yield* new PinnedTlsError({
                reason: "algorithm_downgrade",
                message: `Refused to downgrade pinned server identity from ${input.previousAlg} to ${bootstrap.certAlg}.`,
              });
            }

            return {
              environmentId: body.environmentId,
              pin: {
                certDerBase64: Base64.encode(bootstrap.certDer),
                alg: bootstrap.certAlg,
                pin: bootstrap.pin,
                pqKem: input.requirePqKem === true || bootstrap.pqKem,
              },
              serverAlgorithms,
              kemGroup: bootstrap.kemGroup,
            } satisfies BootstrapKeyPinResult;
          }),
        ).pipe(Effect.ensuring(Effect.sync(() => bootstrap.socket.destroy()))),
      ),
    ),
  );
});

/**
 * Fetches a direct-route certificate on a credential-free bootstrap TLS connection and validates it
 * against a pin list received over a trusted `https://` route (T3 Connect or Tailscale Serve).
 */
export const fetchAndVerifyLearnedPin = Effect.fn("PinnedTlsClient.fetchAndVerifyLearnedPin")(
  function* (input: {
    readonly baseUrl: string;
    readonly reportedPins: ReadonlyArray<ServerTlsPinInfo>;
    readonly requirePqKem?: boolean;
    readonly supportedAlgorithms?: ReadonlyArray<TlsIdentityAlgorithm>;
    readonly ecdhCurveOverride?: string;
    readonly timeoutMs?: number;
  }) {
    const capabilities = detectNodeTlsCapabilities();
    const supportedAlgorithms = canonicalizeTlsAlgorithms(
      input.supportedAlgorithms ?? capabilities.supportedAlgorithms,
    );
    const targetAlg = highestMutualTlsAlgorithm(
      supportedAlgorithms,
      input.reportedPins.map((entry) => entry.alg),
    );
    if (targetAlg === undefined) {
      return yield* new PinnedTlsError({
        reason: "unsupported_certificate_algorithm",
        message: "No reported TLS pin matches a certificate algorithm this runtime supports.",
      });
    }
    const targetPin = input.reportedPins.find((entry) => entry.alg === targetAlg);
    if (targetPin === undefined) {
      return yield* new PinnedTlsError({
        reason: "pin_mismatch",
        message: "Reported TLS pin disappeared during selection.",
      });
    }

    return yield* Effect.uninterruptibleMask((restore) =>
      restore(
        openBootstrapTlsSocket({
          baseUrl: input.baseUrl,
          requirePqKem: input.requirePqKem === true,
          supportedAlgorithms: [targetAlg],
          ...(input.ecdhCurveOverride !== undefined
            ? { ecdhCurveOverride: input.ecdhCurveOverride }
            : {}),
          ...(input.timeoutMs !== undefined ? { timeoutMs: input.timeoutMs } : {}),
        }),
      ).pipe(
        Effect.flatMap((bootstrap) =>
          restore(
            Effect.gen(function* () {
              if (bootstrap.certAlg !== targetAlg || bootstrap.pin !== targetPin.pin) {
                return yield* new PinnedTlsError({
                  reason: "pin_mismatch",
                  message: `The certificate at ${input.baseUrl} did not match the trusted pin reported for ${targetAlg}.`,
                });
              }
              return {
                certDerBase64: Base64.encode(bootstrap.certDer),
                alg: bootstrap.certAlg,
                pin: bootstrap.pin,
                pqKem: input.requirePqKem === true || bootstrap.pqKem,
              } satisfies StoredTlsPin;
            }),
          ).pipe(Effect.ensuring(Effect.sync(() => bootstrap.socket.destroy()))),
        ),
      ),
    );
  },
);

export interface PinnedTlsContextOptions {
  readonly strictPqKem?: boolean;
  readonly ecdhCurveOverride?: string;
  readonly timeoutMs?: number;
  readonly onPqKemRatcheted?: () => void;
  readonly onHandshake?: (info: {
    readonly resumed: boolean;
    readonly kemGroup: string;
    readonly pqKem: boolean;
  }) => void;
}

export interface PinnedTlsContext {
  readonly pin: StoredTlsPin;
  readonly agent: NodeHttp.Agent;
  readonly httpClient: HttpClient.HttpClient;
  readonly fetch: typeof fetch;
  readonly openSocket: (input: {
    readonly host: string;
    readonly port: number;
    readonly timeoutMs?: number;
    readonly signal?: AbortSignal;
  }) => Promise<NodeTls.TLSSocket>;
  readonly destroy: () => void;
}

function buildPinnedSecureContext(input: {
  readonly certPem: string;
  readonly alg: TlsIdentityAlgorithm;
  readonly requirePqKem: boolean;
  readonly ecdhCurveOverride?: string;
}): NodeTls.SecureContext {
  const capabilities = detectNodeTlsCapabilities();
  const ecdhCurve =
    input.ecdhCurveOverride ??
    (input.requirePqKem ? capabilities.strictPqEcdhCurve : capabilities.ecdhCurve);
  if (ecdhCurve === undefined) {
    throw new PinnedTlsError({
      reason: "pq_kem_required",
      message: "This Node runtime does not support hybrid post-quantum key exchange.",
    });
  }
  // Match signature_algorithms to the pinned algorithm so a dual-cert [ML-DSA-65, P-256] server
  // presents the matching cert (e.g. P-256 for an existing P-256 pin before silent ML-DSA upgrade).
  const sigalgs = capabilities.supportsMlDsaTls
    ? sigalgsForSupportedAlgorithms([input.alg], capabilities)
    : undefined;
  return NodeTls.createSecureContext({
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
    ca: [input.certPem],
    ecdhCurve,
    ciphers: capabilities.ciphers,
    ...(sigalgs !== undefined ? { sigalgs } : {}),
  });
}

function nodeResponseToWebResponse(requestMethod: string, res: NodeHttp.IncomingMessage): Response {
  const headers = new globalThis.Headers();
  for (const [name, value] of Object.entries(res.headers)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const item of value) headers.append(name, item);
    } else {
      headers.set(name, value);
    }
  }
  const status = res.statusCode ?? 500;
  const nullBody =
    requestMethod === "HEAD" || status === 204 || status === 205 || status === 304 || status < 200;
  if (nullBody) {
    res.resume();
    return new Response(null, { status, statusText: res.statusMessage ?? "", headers });
  }
  const body = NodeStream.Readable.toWeb(res) as ReadableStream<Uint8Array>;
  return new Response(body, { status, statusText: res.statusMessage ?? "", headers });
}

function makePinnedNodeHttpClient(agent: NodeHttp.Agent): HttpClient.HttpClient {
  return HttpClient.make((request, url, signal) => {
    if (url.protocol !== "http:") {
      return Effect.fail(
        new HttpClientError.HttpClientError({
          reason: new HttpClientError.TransportError({
            request,
            description: `Pinned TLS HTTP client only accepts http:// URLs, got ${url.protocol}`,
          }),
        }),
      );
    }

    const sendWithBody = (
      body:
        | { readonly _tag: "none" }
        | { readonly _tag: "bytes"; readonly bytes: Uint8Array; readonly contentType?: string }
        | { readonly _tag: "stream"; readonly stream: ReadableStream<Uint8Array> },
    ) =>
      Effect.callback<HttpClientResponse.HttpClientResponse, HttpClientError.HttpClientError>(
        (resume) => {
          const headers: Record<string, string> = { ...request.headers };
          if (body._tag === "bytes") {
            if (body.contentType !== undefined && headers["content-type"] === undefined) {
              headers["content-type"] = body.contentType;
            }
            if (headers["content-length"] === undefined) {
              headers["content-length"] = String(body.bytes.byteLength);
            }
          }
          const port = url.port.length > 0 ? Number.parseInt(url.port, 10) : 80;
          let settled = false;
          const requestAbort = new AbortController();
          const req = NodeHttp.request(
            {
              protocol: "http:",
              hostname: url.hostname.replace(/^\[|\]$/g, ""),
              port,
              path: `${url.pathname}${url.search}`,
              method: request.method,
              headers,
              agent,
              signal: requestAbort.signal,
            },
            (res) => {
              if (settled) return;
              settled = true;
              const webResponse = nodeResponseToWebResponse(request.method, res);
              resume(Effect.succeed(HttpClientResponse.fromWeb(request, webResponse)));
            },
          );

          const onAbort = () => {
            requestAbort.abort();
            req.destroy(new Error("Request aborted"));
          };
          if (signal.aborted) {
            onAbort();
            return;
          }
          signal.addEventListener("abort", onAbort, { once: true });

          req.on("error", (cause) => {
            signal.removeEventListener("abort", onAbort);
            if (settled) return;
            settled = true;
            resume(
              Effect.fail(
                new HttpClientError.HttpClientError({
                  reason: new HttpClientError.TransportError({ request, cause }),
                }),
              ),
            );
          });

          if (body._tag === "none") {
            req.end();
          } else if (body._tag === "bytes") {
            req.end(body.bytes);
          } else {
            const readable = NodeStream.Readable.fromWeb(
              body.stream as Parameters<typeof NodeStream.Readable.fromWeb>[0],
            );
            readable.on("error", (cause) => req.destroy(cause));
            readable.pipe(req);
          }

          return Effect.sync(() => {
            signal.removeEventListener("abort", onAbort);
            if (!settled) {
              settled = true;
              requestAbort.abort();
              req.destroy();
            }
          });
        },
      );

    switch (request.body._tag) {
      case "Empty":
        return sendWithBody({ _tag: "none" });
      case "Uint8Array":
        return sendWithBody({
          _tag: "bytes",
          bytes: request.body.body,
          ...(request.body.contentType !== undefined
            ? { contentType: request.body.contentType }
            : {}),
        });
      case "Raw": {
        const raw = request.body.body;
        if (raw instanceof Uint8Array) {
          return sendWithBody({ _tag: "bytes", bytes: raw });
        }
        if (typeof raw === "string") {
          return sendWithBody({ _tag: "bytes", bytes: new TextEncoder().encode(raw) });
        }
        return Effect.fail(
          new HttpClientError.HttpClientError({
            reason: new HttpClientError.EncodeError({
              request,
              description: "Unsupported raw HTTP body for pinned TLS client",
            }),
          }),
        );
      }
      case "FormData": {
        const formData = request.body.formData;
        return Effect.tryPromise({
          try: async () => {
            const serialized = new Request("http://localhost", {
              method: "POST",
              body: formData,
            });
            const contentType = serialized.headers.get("content-type") ?? undefined;
            const bytes = new Uint8Array(await serialized.arrayBuffer());
            return { _tag: "bytes" as const, bytes, ...(contentType ? { contentType } : {}) };
          },
          catch: (cause) =>
            new HttpClientError.HttpClientError({
              reason: new HttpClientError.EncodeError({ request, cause }),
            }),
        }).pipe(Effect.flatMap(sendWithBody));
      }
      case "Stream": {
        const stopped = Effect.callback<void>((resume) => {
          const onAbort = () => resume(Effect.interrupt);
          if (signal.aborted) {
            onAbort();
            return;
          }
          signal.addEventListener("abort", onAbort, { once: true });
          return Effect.sync(() => signal.removeEventListener("abort", onAbort));
        });
        return Effect.flatMap(
          Stream.toReadableStreamEffect(Stream.interruptWhen(request.body.stream, stopped)),
          (stream) => sendWithBody({ _tag: "stream", stream }),
        );
      }
    }
  });
}

function makePinnedFetch(agent: NodeHttp.Agent): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request =
      input instanceof Request && init === undefined ? input : new Request(input, init);
    const url = new URL(request.url);
    if (url.protocol !== "http:") {
      throw new PinnedTlsError({
        reason: "non_http_url",
        message: `Pinned TLS fetch only accepts http:// URLs, got ${url.protocol}`,
      });
    }
    const headers: Record<string, string> = {};
    request.headers.forEach((value, key) => {
      headers[key] = value;
    });
    let bodyBytes: Uint8Array | undefined;
    if (request.body !== null) {
      bodyBytes = new Uint8Array(await request.arrayBuffer());
      if (headers["content-length"] === undefined) {
        headers["content-length"] = String(bodyBytes.byteLength);
      }
    }
    const port = url.port.length > 0 ? Number.parseInt(url.port, 10) : 80;
    const signal = request.signal;
    return await new Promise<Response>((resolve, reject) => {
      let settled = false;
      const requestAbort = new AbortController();
      let activeResponse: NodeHttp.IncomingMessage | undefined;

      const onAbort = () => {
        const abortReason =
          signal.reason instanceof Error ? signal.reason : new Error("Request aborted");
        requestAbort.abort(abortReason);
        req.destroy(abortReason);
        activeResponse?.destroy(abortReason);
        if (!settled) {
          settled = true;
          reject(abortReason);
        }
      };

      const req = NodeHttp.request(
        {
          protocol: "http:",
          hostname: url.hostname.replace(/^\[|\]$/g, ""),
          port,
          path: `${url.pathname}${url.search}`,
          method: request.method,
          headers,
          agent,
          signal: requestAbort.signal,
        },
        (res) => {
          activeResponse = res;
          res.once("close", () => {
            signal.removeEventListener("abort", onAbort);
          });
          if (settled) return;
          settled = true;
          resolve(nodeResponseToWebResponse(request.method, res));
        },
      );

      req.on("error", (cause) => {
        signal.removeEventListener("abort", onAbort);
        if (settled) return;
        settled = true;
        reject(cause);
      });

      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });

      if (bodyBytes !== undefined) {
        req.end(bodyBytes);
      } else {
        req.end();
      }
    });
  }) as typeof fetch;
}

export function createPinnedTlsContext(
  initialPin: StoredTlsPin,
  options?: PinnedTlsContextOptions,
): PinnedTlsContext {
  const decodedDer = Base64.decode(initialPin.certDerBase64);
  if (Result.isFailure(decodedDer) || decodedDer.success.byteLength === 0) {
    throw new PinnedTlsError({
      reason: "invalid_pin",
      message: "Stored TLS certificate DER is malformed.",
    });
  }
  const certDer = decodedDer.success;
  const computedPin = computeCertPin(certDer);
  const certAlg = extractCertSpkiAlgorithm(certDer);
  if (computedPin !== initialPin.pin || certAlg !== initialPin.alg) {
    throw new PinnedTlsError({
      reason: "invalid_pin",
      message: "Stored TLS certificate did not match its recorded pin hash or algorithm.",
    });
  }

  const certPem = encodeCertPem(certDer);
  let pqKemRequired = initialPin.pqKem || options?.strictPqKem === true;
  let currentPin: StoredTlsPin = { ...initialPin, pqKem: pqKemRequired };
  let secureContext = buildPinnedSecureContext({
    certPem,
    alg: initialPin.alg,
    requirePqKem: pqKemRequired,
    ...(options?.ecdhCurveOverride !== undefined
      ? { ecdhCurveOverride: options.ecdhCurveOverride }
      : {}),
  });
  let sessionTicket: Buffer | undefined;
  let destroyed = false;
  const activeSockets = new Set<NodeTls.TLSSocket>();
  const pqSockets = new WeakSet<NodeTls.TLSSocket>();

  const openSocket: PinnedTlsContext["openSocket"] = ({ host, port, timeoutMs, signal }) =>
    new Promise<NodeTls.TLSSocket>((resolve, reject) => {
      if (destroyed) {
        reject(
          new PinnedTlsError({
            reason: "context_closed",
            message: "Pinned TLS context has been closed.",
          }),
        );
        return;
      }

      const targetUrl = `http://${host}:${port}`;
      if (signal?.aborted) {
        reject(
          new PinnedTlsError({
            reason: "connect_failed",
            message: `Aborted connecting to ${targetUrl}.`,
          }),
        );
        return;
      }

      const offeredTicket = sessionTicket;
      const contextAtConnect = secureContext;
      let settled = false;
      let validated = false;
      let socketNegotiatedPq = false;

      let socket: NodeTls.TLSSocket;
      try {
        socket = NodeTls.connect({
          host,
          port,
          secureContext: contextAtConnect,
          rejectUnauthorized: true,
          checkServerIdentity: () => undefined,
          ALPNProtocols: ["http/1.1"],
          ...(offeredTicket !== undefined ? { session: offeredTicket } : {}),
        });
      } catch (error) {
        reject(classifyTlsConnectError(error, targetUrl));
        return;
      }

      const fail = (error: PinnedTlsError) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        socket.destroy();
        reject(error);
      };

      const onAbort = () => {
        fail(
          new PinnedTlsError({
            reason: "connect_failed",
            message: `Aborted connecting to ${targetUrl}.`,
          }),
        );
      };
      signal?.addEventListener("abort", onAbort, { once: true });

      activeSockets.add(socket);
      socket.once("close", () => {
        activeSockets.delete(socket);
        signal?.removeEventListener("abort", onAbort);
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(
            new PinnedTlsError({
              reason: "tls_handshake_failed",
              message: `Connection closed during TLS handshake with ${targetUrl}.`,
            }),
          );
        }
      });

      const timer = setTimeout(
        () => {
          fail(
            new PinnedTlsError({
              reason: "connect_failed",
              message: `Timed out connecting to ${targetUrl}.`,
            }),
          );
        },
        timeoutMs ?? options?.timeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS,
      );

      socket.on("session", (ticket: Buffer) => {
        // Store tickets only for validated PQ handshakes so a classical-KEX ticket can never be
        // resumed into a post-quantum handshake (matching `tickets.spthy`).
        if (destroyed || !validated || !socketNegotiatedPq) return;
        sessionTicket = ticket;
      });

      socket.once("error", (error) => {
        fail(classifyTlsConnectError(error, targetUrl, initialPin.alg));
      });

      socket.once("secureConnect", () => {
        if (settled) return;
        if (destroyed) {
          fail(
            new PinnedTlsError({
              reason: "context_closed",
              message: "Pinned TLS context was closed during handshake.",
            }),
          );
          return;
        }
        if (!socket.authorized) {
          fail(
            new PinnedTlsError({
              reason: "certificate_rejected",
              message: `Server certificate for ${targetUrl} was not authorized.`,
            }),
          );
          return;
        }
        // Self-signed certs carry CA:TRUE + keyCertSign; verify exact leaf DER pin on full handshakes.
        if (!socket.isSessionReused()) {
          const peerCert = socket.getPeerCertificate(true);
          if (
            !peerCert ||
            !Buffer.isBuffer(peerCert.raw) ||
            computeCertPin(Uint8Array.from(peerCert.raw)) !== initialPin.pin
          ) {
            fail(
              new PinnedTlsError({
                reason: "certificate_rejected",
                message: `Server certificate for ${targetUrl} did not match the exact pinned certificate.`,
              }),
            );
            return;
          }
        }
        if (socket.getProtocol() !== "TLSv1.3") {
          fail(
            new PinnedTlsError({
              reason: "tls_handshake_failed",
              message: `Server at ${targetUrl} did not negotiate TLS 1.3.`,
            }),
          );
          return;
        }

        const kemGroup = readEphemeralGroupName(socket);
        if (kemGroup === undefined) {
          fail(
            new PinnedTlsError({
              reason: "psk_dhe_ke_required",
              message: `Server at ${targetUrl} did not negotiate ephemeral key exchange (psk_dhe_ke).`,
            }),
          );
          return;
        }

        const negotiatedPq = isHybridPqKemGroup(kemGroup);
        if (pqKemRequired && !negotiatedPq) {
          fail(
            new PinnedTlsError({
              reason: "pq_kem_required",
              message: `Server at ${targetUrl} negotiated classical key exchange (${kemGroup}) after post-quantum KEM ratchet engaged.`,
            }),
          );
          return;
        }
        if (!pqKemRequired && negotiatedPq && socket.isSessionReused()) {
          fail(
            new PinnedTlsError({
              reason: "pq_kem_required",
              message: `Server at ${targetUrl} resumed a non-PQ session into post-quantum key exchange; a full handshake is required.`,
            }),
          );
          return;
        }

        socketNegotiatedPq = negotiatedPq;
        if (negotiatedPq) {
          pqSockets.add(socket);
        }
        if (!pqKemRequired && negotiatedPq) {
          // Ratchet: discard classical tickets, close any idle classical sockets, and require PQ KEMs.
          sessionTicket = undefined;
          pqKemRequired = true;
          currentPin = { ...currentPin, pqKem: true };
          for (const other of activeSockets) {
            if (other !== socket && !pqSockets.has(other)) {
              other.destroy();
            }
          }
          try {
            secureContext = buildPinnedSecureContext({
              certPem,
              alg: initialPin.alg,
              requirePqKem: true,
              ...(options?.ecdhCurveOverride !== undefined
                ? { ecdhCurveOverride: options.ecdhCurveOverride }
                : {}),
            });
          } catch {
            // Keep validating negotiatedPq on every secureConnect even with an explicit curve override.
          }
          options?.onPqKemRatcheted?.();
        }

        validated = true;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        options?.onHandshake?.({
          resumed: socket.isSessionReused(),
          kemGroup,
          pqKem: negotiatedPq,
        });
        resolve(socket);
      });
    });

  class PinnedTlsAgent extends NodeHttp.Agent {
    override createConnection(
      connectOptions: NodeHttp.ClientRequestArgs,
      callback?: (error: Error | null, stream: NodeStream.Duplex) => void,
    ): NodeStream.Duplex | null | undefined {
      const host = String(connectOptions.host ?? connectOptions.hostname ?? "127.0.0.1").replace(
        /^\[|\]$/g,
        "",
      );
      const port = Number(connectOptions.port ?? 80);
      const signal = connectOptions.signal;
      const notifyError = callback as
        | ((error: Error | null, stream?: NodeStream.Duplex) => void)
        | undefined;
      // Wait for secureConnect and policy validation before handing the socket to http.ClientRequest
      // so zero application bytes are buffered or sent to an unauthorized peer.
      openSocket({ host, port, ...(signal !== undefined ? { signal } : {}) }).then(
        (socket) => callback?.(null, socket),
        (error) => notifyError?.(error instanceof Error ? error : new Error(String(error))),
      );
      return undefined;
    }
  }

  const agent = new PinnedTlsAgent({ keepAlive: true, maxSockets: 16 });
  const httpClient = makePinnedNodeHttpClient(agent);
  const pinnedFetch = makePinnedFetch(agent);

  return {
    get pin() {
      return currentPin;
    },
    agent,
    httpClient,
    fetch: pinnedFetch,
    openSocket,
    destroy: () => {
      if (destroyed) return;
      destroyed = true;
      sessionTicket = undefined;
      for (const socket of activeSockets) {
        socket.destroy();
      }
      activeSockets.clear();
      agent.destroy();
    },
  };
}
