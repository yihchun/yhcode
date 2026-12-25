import type { AuthKeyPinRequest, AuthKeyPinResponse } from "@t3tools/contracts/auth";
import { AuthSessionId } from "@t3tools/contracts/baseSchemas";
import {
  computeKeyPinCodeId,
  computeKeyPinMac,
  constantTimeEqualBase64Url,
  decodeKeyPinNonce,
  deriveKeyPinKey,
} from "@t3tools/shared/keyPin";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as NodeNet from "node:net";

import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import * as PairingGrantStore from "./PairingGrantStore.ts";
import * as ServerTlsIdentity from "./ServerTlsIdentity.ts";
import * as SessionStore from "./SessionStore.ts";

export const KEY_PIN_MAX_BODY_BYTES = 2048;
const KEY_PIN_MAX_CONCURRENT = 16;
const KEY_PIN_RATE_LIMIT_MAX_REQUESTS = 30;
const KEY_PIN_LOOPBACK_RATE_LIMIT_MAX_REQUESTS = 120;
const KEY_PIN_RATE_LIMIT_WINDOW_MS = 60_000;
const KEY_PIN_MAX_TRACKED_ADDRESSES = 1024;
const KEY_PIN_LOOPBACK_BUCKET_KEY = "__loopback__";
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

export type ParsedKeyPinRequest =
  | {
      readonly selector: "codeId";
      readonly nonceBytes: Uint8Array;
      readonly codeId: string;
    }
  | {
      readonly selector: "sessionId";
      readonly nonceBytes: Uint8Array;
      readonly sessionId: AuthSessionId;
    }
  | {
      readonly selector: "tokenClaims";
      readonly nonceBytes: Uint8Array;
      readonly tokenClaims: string;
    };

export class KeyPinBadRequestError extends Schema.TaggedError<KeyPinBadRequestError>()(
  "KeyPinBadRequestError",
  { message: Schema.String },
) {}

export class KeyPinUnauthorizedError extends Schema.TaggedError<KeyPinUnauthorizedError>()(
  "KeyPinUnauthorizedError",
  { message: Schema.String },
) {}

export class KeyPinRateLimitedError extends Schema.TaggedError<KeyPinRateLimitedError>()(
  "KeyPinRateLimitedError",
  { message: Schema.String },
) {}

export class KeyPinInternalError extends Schema.TaggedError<KeyPinInternalError>()(
  "KeyPinInternalError",
  { cause: Schema.Defect() },
) {
  override get message(): string {
    return "Failed to evaluate key-pin request.";
  }
}

export type KeyPinError =
  | KeyPinBadRequestError
  | KeyPinUnauthorizedError
  | KeyPinRateLimitedError
  | KeyPinInternalError;

const decodeAuthSessionId = Schema.decodeUnknownOption(AuthSessionId);

/**
 * Strictly validates and parses a `POST /api/auth/key-pin` JSON body.
 * Enforces the byte cap, exact `v: 1`, exact 16-byte nonce, and exactly one selector field.
 */
export function parseKeyPinBody(bodyBytes: Uint8Array): ParsedKeyPinRequest | undefined {
  if (bodyBytes.byteLength === 0 || bodyBytes.byteLength > KEY_PIN_MAX_BODY_BYTES) {
    return undefined;
  }
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bodyBytes));
  } catch {
    return undefined;
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== 3) return undefined;
  if (obj.v !== 1 || typeof obj.nonce !== "string") return undefined;

  const nonceBytes = decodeKeyPinNonce(obj.nonce);
  if (nonceBytes === undefined) return undefined;

  const hasCodeId = "codeId" in obj;
  const hasSessionId = "sessionId" in obj;
  const hasTokenClaims = "tokenClaims" in obj;
  const selectorCount = Number(hasCodeId) + Number(hasSessionId) + Number(hasTokenClaims);
  if (selectorCount !== 1) return undefined;

  if (hasCodeId) {
    if (
      typeof obj.codeId !== "string" ||
      obj.codeId.length === 0 ||
      obj.codeId.length > 128 ||
      !BASE64URL_PATTERN.test(obj.codeId)
    ) {
      return undefined;
    }
    return { selector: "codeId", nonceBytes, codeId: obj.codeId };
  }

  if (hasSessionId) {
    if (typeof obj.sessionId !== "string" || obj.sessionId.length > 256) return undefined;
    const sessionId = decodeAuthSessionId(obj.sessionId);
    if (Option.isNone(sessionId)) return undefined;
    return { selector: "sessionId", nonceBytes, sessionId: sessionId.value };
  }

  if (
    typeof obj.tokenClaims !== "string" ||
    obj.tokenClaims.length === 0 ||
    obj.tokenClaims.length > 1536 ||
    obj.tokenClaims.includes(".") ||
    !BASE64URL_PATTERN.test(obj.tokenClaims)
  ) {
    return undefined;
  }
  return { selector: "tokenClaims", nonceBytes, tokenClaims: obj.tokenClaims };
}

function isLoopbackRemoteAddress(remoteAddress: string | undefined): boolean {
  if (remoteAddress === undefined) return false;
  const normalized = remoteAddress.trim().toLowerCase();
  if (normalized === "::1" || normalized === "127.0.0.1") return true;
  if (normalized.startsWith("127.")) return NodeNet.isIPv4(normalized);
  if (normalized.startsWith("::ffff:")) {
    const mapped = normalized.slice("::ffff:".length);
    return mapped.startsWith("127.") && NodeNet.isIPv4(mapped);
  }
  return false;
}

export interface KeyPinServiceConfig {
  readonly maxConcurrent?: number;
  readonly rateLimitMaxRequests?: number;
  readonly loopbackRateLimitMaxRequests?: number;
  readonly rateLimitWindowMs?: number;
}

export class KeyPinService extends Context.Service<
  KeyPinService,
  {
    readonly answer: (input: {
      readonly parsed: ParsedKeyPinRequest;
      readonly certPin: string;
      readonly remoteAddress: string | undefined;
    }) => Effect.Effect<AuthKeyPinResponse, KeyPinError>;
  }
>()("t3/auth/KeyPinService") {}

const makeWithConfig = Effect.fn("KeyPinService.makeWithConfig")(function* (
  config?: KeyPinServiceConfig,
) {
  const serverEnvironment = yield* ServerEnvironment.ServerEnvironment;
  const tlsIdentity = yield* ServerTlsIdentity.ServerTlsIdentity;
  const pairingGrants = yield* PairingGrantStore.PairingGrantStore;
  const sessions = yield* SessionStore.SessionStore;

  const maxConcurrent = config?.maxConcurrent ?? KEY_PIN_MAX_CONCURRENT;
  const rateLimitMax = config?.rateLimitMaxRequests ?? KEY_PIN_RATE_LIMIT_MAX_REQUESTS;
  const loopbackRateLimitMax =
    config?.loopbackRateLimitMaxRequests ?? KEY_PIN_LOOPBACK_RATE_LIMIT_MAX_REQUESTS;
  const rateLimitWindowMs = config?.rateLimitWindowMs ?? KEY_PIN_RATE_LIMIT_WINDOW_MS;

  const inFlightRef = yield* Ref.make(0);
  const rateBucketsRef = yield* Ref.make(new Map<string, ReadonlyArray<number>>());

  const checkRateLimit = Effect.fn("KeyPinService.checkRateLimit")(function* (
    remoteAddress: string | undefined,
  ) {
    if (remoteAddress === undefined) {
      return true;
    }
    // Loopback shares one higher-ceiling bucket: generous enough for multiple `ssh -L` clients
    // while bounding local co-tenant CPU/concurrency abuse on shared machines.
    const isLoopback = isLoopbackRemoteAddress(remoteAddress);
    const bucketKey = isLoopback ? KEY_PIN_LOOPBACK_BUCKET_KEY : remoteAddress;
    const limit = isLoopback ? loopbackRateLimitMax : rateLimitMax;
    const now = yield* Clock.currentTimeMillis;
    const cutoff = now - rateLimitWindowMs;
    return yield* Ref.modify(rateBucketsRef, (current) => {
      const next = new Map(current);
      if (next.size >= KEY_PIN_MAX_TRACKED_ADDRESSES) {
        for (const [key, timestamps] of next) {
          const kept = timestamps.filter((ts) => ts > cutoff);
          if (kept.length === 0) next.delete(key);
          else next.set(key, kept);
        }
        if (next.size >= KEY_PIN_MAX_TRACKED_ADDRESSES) {
          for (const candidateKey of next.keys()) {
            if (candidateKey !== KEY_PIN_LOOPBACK_BUCKET_KEY) {
              next.delete(candidateKey);
              break;
            }
          }
        }
      }
      const existing = (next.get(bucketKey) ?? []).filter((ts) => ts > cutoff);
      if (existing.length >= limit) {
        next.set(bucketKey, existing);
        return [false, next] as const;
      }
      next.set(bucketKey, [...existing, now]);
      return [true, next] as const;
    });
  });

  const acquireConcurrencySlot = Ref.modify(inFlightRef, (current) =>
    current >= maxConcurrent ? ([false, current] as const) : ([true, current + 1] as const),
  );
  const releaseConcurrencySlot = Ref.update(inFlightRef, (current) => Math.max(0, current - 1));

  const resolveKey = Effect.fn("KeyPinService.resolveKey")(
    function* (parsed: ParsedKeyPinRequest) {
      switch (parsed.selector) {
        case "codeId": {
          const activeCredentials = yield* pairingGrants.listActivePinCredentials();
          let matchedKey: Uint8Array | undefined;
          for (const credential of activeCredentials) {
            const candidateId = computeKeyPinCodeId(credential, parsed.nonceBytes);
            if (
              constantTimeEqualBase64Url(candidateId, parsed.codeId) &&
              matchedKey === undefined
            ) {
              matchedKey = deriveKeyPinKey(credential, parsed.nonceBytes);
            }
          }
          return Option.fromNullishOr(matchedKey);
        }
        case "sessionId": {
          const pinKey = yield* sessions.deriveActiveSessionPinKey(parsed.sessionId);
          return Option.map(pinKey, (bytes) => deriveKeyPinKey(bytes, parsed.nonceBytes));
        }
        case "tokenClaims": {
          const token = yield* sessions.rebuildActiveSessionTokenFromClaims(parsed.tokenClaims);
          return Option.map(token, (rebuilt) => deriveKeyPinKey(rebuilt, parsed.nonceBytes));
        }
      }
    },
    Effect.mapError((cause) => new KeyPinInternalError({ cause })),
  );

  const answer: KeyPinService["Service"]["answer"] = Effect.fn("KeyPinService.answer")(function* ({
    parsed,
    certPin,
    remoteAddress,
  }) {
    if (!(yield* checkRateLimit(remoteAddress))) {
      return yield* new KeyPinRateLimitedError({
        message: "Too many key-pin requests from this address.",
      });
    }
    const acquired = yield* acquireConcurrencySlot;
    if (!acquired) {
      return yield* new KeyPinRateLimitedError({
        message: "Too many concurrent key-pin requests.",
      });
    }
    return yield* Effect.gen(function* () {
      const derivedKey = yield* resolveKey(parsed);
      if (Option.isNone(derivedKey)) {
        return yield* new KeyPinUnauthorizedError({
          message: "Unknown, expired, consumed, or revoked credential.",
        });
      }
      const environmentId = yield* serverEnvironment.getEnvironmentId;
      const mac = computeKeyPinMac({
        key: derivedKey.value,
        environmentId,
        pin: certPin,
        algorithms: tlsIdentity.algorithms,
      });
      if (mac === undefined) {
        return yield* new KeyPinInternalError({
          cause: new Error("Failed to compute key-pin MAC for server identity."),
        });
      }
      return {
        environmentId,
        algorithms: [...tlsIdentity.algorithms],
        mac,
      } satisfies AuthKeyPinResponse;
    }).pipe(Effect.ensuring(releaseConcurrencySlot));
  });

  return KeyPinService.of({ answer });
});

export const layer = Layer.effect(KeyPinService, makeWithConfig());

export const layerWithConfig = (config: KeyPinServiceConfig) =>
  Layer.effect(KeyPinService, makeWithConfig(config));

// Keep type re-export reachable without unused import warnings.
export type { AuthKeyPinRequest };
