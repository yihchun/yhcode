import { describe, expect, it } from "@effect/vitest";
import { AuthAccessTokenType } from "@t3tools/contracts/auth";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  computeCertPin,
  computeKeyPinMac,
  deriveKeyPinKey,
  decodeKeyPinNonce,
  encodePinKey,
  extractCertSpkiAlgorithm,
  KEY_PIN_CODE_DEADLINE_MS,
} from "@t3tools/shared/keyPin";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Option from "effect/Option";
import * as Scheduler from "effect/Scheduler";
import * as Base64 from "effect/encoding/Base64";
import * as Base64Url from "effect/encoding/Base64Url";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as TestClock from "effect/testing/TestClock";

import { createMobilePinnedTlsGateway, type PinnedTlsNativeBridge } from "./pinnedTls.ts";
import { createMobilePinnedTlsStore } from "./pinnedTlsStore.ts";

const randomTestBytes = (length: number): Uint8Array => {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
};

// Minimal valid DER X.509 certificate wrapper around a real SubjectPublicKeyInfo (ML-DSA-65 or P-256).
function derTag(tag: number, content: Uint8Array): Uint8Array {
  const len = content.byteLength;
  const header =
    len < 0x80
      ? Uint8Array.from([tag, len])
      : len < 0x100
        ? Uint8Array.from([tag, 0x81, len])
        : Uint8Array.from([tag, 0x82, (len >> 8) & 0xff, len & 0xff]);
  const out = new Uint8Array(header.byteLength + len);
  out.set(header, 0);
  out.set(content, header.byteLength);
  return out;
}

function concatBytes(...parts: ReadonlyArray<Uint8Array>): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function makeFakeCertDer(alg: "ml-dsa-65" | "p256", seedByte: number): Uint8Array {
  const spki =
    alg === "ml-dsa-65"
      ? derTag(
          0x30,
          concatBytes(
            derTag(
              0x30,
              derTag(0x06, Uint8Array.from([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12])),
            ),
            derTag(0x03, Uint8Array.from([0x00, seedByte, 0x01, 0x02])),
          ),
        )
      : derTag(
          0x30,
          concatBytes(
            derTag(
              0x30,
              concatBytes(
                derTag(0x06, Uint8Array.from([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01])),
                derTag(0x06, Uint8Array.from([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07])),
              ),
            ),
            derTag(0x03, Uint8Array.from([0x00, 0x04, seedByte, 0x05])),
          ),
        );

  const tbs = derTag(
    0x30,
    concatBytes(
      derTag(0x02, Uint8Array.from([seedByte])), // serialNumber
      derTag(0x30, Uint8Array.from([0x06, 0x01, 0x01])), // signature
      derTag(0x30, Uint8Array.from([])), // issuer
      derTag(0x30, Uint8Array.from([])), // validity
      derTag(0x30, Uint8Array.from([])), // subject
      spki,
    ),
  );
  return derTag(0x30, tbs);
}

function makeFakeSessionToken(sid: string): string {
  const payload = Base64Url.encode(new TextEncoder().encode(JSON.stringify({ sid })));
  return `${payload}.fakesig`;
}

function makeMemoryStorage() {
  const map = new Map<string, string>();
  return {
    map,
    storage: {
      getItem: (key: string) => map.get(key),
      setItem: (key: string, value: string) => {
        map.set(key, value);
      },
      removeItem: (key: string) => {
        map.delete(key);
      },
    },
  };
}

const ENV_ID = EnvironmentId.make("env-mobile-1");
const PAIRING_CODE_20 = "ABCDEFGHJKLMNPQRSTUV"; // 20 chars
const PAIRING_CODE_12 = "ABCDEFGHJKLM"; // legacy 12 chars

describe("mobile-nitro pinned PQ TLS gateway", () => {
  it("extracts synthetic cert algorithms cleanly", () => {
    expect(extractCertSpkiAlgorithm(makeFakeCertDer("ml-dsa-65", 1))).toBe("ml-dsa-65");
    expect(extractCertSpkiAlgorithm(makeFakeCertDer("p256", 2))).toBe("p256");
  });

  it.effect(
    "completes ML-DSA-65 + X25519MLKEM768 pairing, persists to Keychain, and recovers forwarders after suspend",
    () =>
      Effect.gen(function* () {
        const mldsaDer = makeFakeCertDer("ml-dsa-65", 11);
        const mldsaDerB64 = Base64.encode(mldsaDer);
        const mldsaPin = computeCertPin(mldsaDer);
        const pinKeyBytes = randomTestBytes(32);
        const pinKeyStr = encodePinKey(pinKeyBytes);
        const { storage } = makeMemoryStorage();
        const store = createMobilePinnedTlsStore(storage);

        let nextPort = 41000;
        const alive = new Set<string>();
        const stopped: string[] = [];

        const native: PinnedTlsNativeBridge = {
          getCapabilities: () => ({
            available: true,
            supportedAlgorithms: ["ml-dsa-65", "p256"],
            opensslVersion: "OpenSSL 3.5.0",
          }),
          probeKeyPin: async (_host, _port, requestJson) => {
            const req = JSON.parse(requestJson) as { nonce: string };
            const nonce = decodeKeyPinNonce(req.nonce)!;
            const key = deriveKeyPinKey(PAIRING_CODE_20, nonce);
            const mac = computeKeyPinMac({
              key,
              environmentId: ENV_ID,
              pin: mldsaPin,
              algorithms: ["ml-dsa-65", "p256"],
            })!;
            return {
              status: 200,
              body: JSON.stringify({
                environmentId: ENV_ID,
                algorithms: ["ml-dsa-65", "p256"],
                mac,
              }),
              certDerBase64: mldsaDerB64,
              kemGroup: "X25519MLKEM768",
              errorReason: "",
              errorMessage: "",
            };
          },
          startForwarder: async (forwardId) => {
            const port = nextPort++;
            alive.add(forwardId);
            return { port, errorReason: "", errorMessage: "" };
          },
          isForwarderAlive: (forwardId) => alive.has(forwardId),
          consumeCertRejected: () => false,
          stopForwarder: (forwardId) => {
            alive.delete(forwardId);
            stopped.push(forwardId);
          },
          stopAllForwarders: () => alive.clear(),
        };

        const httpClient = HttpClient.make((req) => {
          if (req.url.endsWith("/.well-known/t3/environment")) {
            return Effect.succeed(
              HttpClientResponse.fromWeb(
                req,
                new Response(
                  JSON.stringify({
                    environmentId: ENV_ID,
                    label: "nuyek",
                    platform: { os: "linux", arch: "x64" },
                    serverVersion: "0.1.18",
                    orchestrationProtocolVersion: 2,
                    capabilities: {},
                  }),
                  { status: 200, headers: { "content-type": "application/json" } },
                ),
              ),
            );
          }
          if (req.url.endsWith("/oauth/token")) {
            return Effect.succeed(
              HttpClientResponse.fromWeb(
                req,
                new Response(
                  JSON.stringify({
                    access_token: makeFakeSessionToken("sess-1"),
                    issued_token_type: AuthAccessTokenType,
                    token_type: "Bearer",
                    expires_in: 3600,
                    scope: "environment:read",
                    pinKey: pinKeyStr,
                  }),
                  { status: 200, headers: { "content-type": "application/json" } },
                ),
              ),
            );
          }
          return Effect.succeed(
            HttpClientResponse.fromWeb(req, new Response("not found", { status: 404 })),
          );
        });

        let idCounter = 0;
        const gateway = createMobilePinnedTlsGateway({
          native,
          store,
          httpClient,
          randomBytes: (n) => randomTestBytes(n),
          randomId: () => `id-${++idCounter}`,
        });

        expect(gateway.isAvailable).toBe(true);

        const boot = yield* gateway.bootstrapPairing({
          remoteHttpBaseUrl: "http://new.cecehu.com:3773",
          pairingCode: PAIRING_CODE_20,
        });
        expect(boot.environmentId).toBe(ENV_ID);
        expect(boot.posture).toEqual({ mode: "pinned", alg: "ml-dsa-65", pin: mldsaPin });
        expect(boot.localHttpBaseUrl).toBe("http://127.0.0.1:41000");

        const redeemed = yield* gateway.redeemPairing({
          forwardClaim: boot.forwardClaim,
          pairingCode: PAIRING_CODE_20,
        });
        expect(redeemed.posture).toEqual({ mode: "pinned", alg: "ml-dsa-65", pin: mldsaPin });
        expect("pinKey" in redeemed).toBe(false);

        // Pin stays staged in memory until catalog registration commits the claim.
        expect(yield* gateway.getPosture(ENV_ID)).toBeNull();
        yield* gateway.commitForwardClaim(boot.forwardClaim, Effect.void);
        expect(yield* gateway.getPosture(ENV_ID)).toEqual({
          mode: "pinned",
          alg: "ml-dsa-65",
          pin: mldsaPin,
        });

        // Reuses live forwarder when healthy.
        const fwd1 = yield* gateway.ensureForward({
          environmentId: ENV_ID,
          remoteHttpBaseUrl: "http://new.cecehu.com:3773",
        });
        expect(fwd1.localHttpBaseUrl).toBe("http://127.0.0.1:41000");

        // Simulates iOS reclaiming the socket while backgrounded -> restarts seamlessly.
        alive.clear();
        const fwd2 = yield* gateway.ensureForward({
          environmentId: ENV_ID,
          remoteHttpBaseUrl: "http://new.cecehu.com:3773",
        });
        expect(fwd2.localHttpBaseUrl).toBe("http://127.0.0.1:41001");

        // Forget tears down forwarder and wipes Keychain pin.
        yield* gateway.forgetEnvironment(ENV_ID);
        expect(stopped.length).toBeGreaterThanOrEqual(2);
        expect(yield* gateway.getPosture(ENV_ID)).toBeNull();
      }),
  );

  it.effect(
    "rejects legacy 12-char codes, classical KEMs, CRQC P-256 downgrades, and expired 15m deadlines",
    () =>
      Effect.gen(function* () {
        const p256Der = makeFakeCertDer("p256", 21);
        const p256DerB64 = Base64.encode(p256Der);
        const p256Pin = computeCertPin(p256Der);
        const { storage } = makeMemoryStorage();
        const store = createMobilePinnedTlsStore(storage);

        let mode: "classical_kem" | "downgrade" | "ok" = "classical_kem";
        const native: PinnedTlsNativeBridge = {
          getCapabilities: () => ({
            available: true,
            supportedAlgorithms: ["ml-dsa-65", "p256"],
            opensslVersion: "OpenSSL 3.5.0",
          }),
          probeKeyPin: async (_host, _port, requestJson) => {
            const req = JSON.parse(requestJson) as { nonce: string };
            const nonce = decodeKeyPinNonce(req.nonce)!;
            const key = deriveKeyPinKey(PAIRING_CODE_20, nonce);
            const algs =
              mode === "downgrade" ? (["ml-dsa-65", "p256"] as const) : (["p256"] as const);
            const mac = computeKeyPinMac({
              key,
              environmentId: ENV_ID,
              pin: p256Pin,
              algorithms: algs,
            })!;
            return {
              status: 200,
              body: JSON.stringify({ environmentId: ENV_ID, algorithms: algs, mac }),
              certDerBase64: p256DerB64,
              kemGroup: mode === "classical_kem" ? "X25519" : "X25519MLKEM768",
              errorReason: "",
              errorMessage: "",
            };
          },
          startForwarder: async () => ({ port: 42000, errorReason: "", errorMessage: "" }),
          isForwarderAlive: () => true,
          consumeCertRejected: () => false,
          stopForwarder: () => {},
          stopAllForwarders: () => {},
        };

        const httpClient = HttpClient.make((req) =>
          Effect.succeed(HttpClientResponse.fromWeb(req, new Response("{}", { status: 200 }))),
        );

        const gateway = createMobilePinnedTlsGateway({
          native,
          store,
          httpClient,
          randomBytes: (n) => randomTestBytes(n),
          randomId: () => "id-1",
        });

        // 1. Legacy 12-char code fails closed.
        const legacyErr = yield* Effect.flip(
          gateway.bootstrapPairing({
            remoteHttpBaseUrl: "http://new.cecehu.com:3773",
            pairingCode: PAIRING_CODE_12,
          }),
        );
        expect(legacyErr._tag).toBe("ConnectionBlockedError");

        // 2. Classical X25519 KEM fails closed.
        const kemErr = yield* Effect.flip(
          gateway.bootstrapPairing({
            remoteHttpBaseUrl: "http://new.cecehu.com:3773",
            pairingCode: PAIRING_CODE_20,
          }),
        );
        expect(kemErr.detail).toContain("post-quantum");

        // 3. CRQC presenting P-256 on a dual-cert server fails closed as algorithm downgrade.
        mode = "downgrade";
        const downgradeErr = yield* Effect.flip(
          gateway.bootstrapPairing({
            remoteHttpBaseUrl: "http://new.cecehu.com:3773",
            pairingCode: PAIRING_CODE_20,
          }),
        );
        expect(downgradeErr.detail).toContain("p256");

        // 4. Durable 15-minute deadline rejects code reuse past window.
        yield* TestClock.adjust(`${KEY_PIN_CODE_DEADLINE_MS + 1_000} millis`);
        mode = "ok";
        const expiredErr = yield* Effect.flip(
          gateway.bootstrapPairing({
            remoteHttpBaseUrl: "http://new.cecehu.com:3773",
            pairingCode: PAIRING_CODE_20,
          }),
        );
        expect(expiredErr.detail).toContain("15-minute");
      }),
  );

  it.effect(
    "enforces ML-DSA-65 -> P-256 ratchet, upgrades P-256 -> ML-DSA-65 via pinKey, and retires pinKey on trusted HTTPS replacement",
    () =>
      Effect.gen(function* () {
        const p256Der = makeFakeCertDer("p256", 31);
        const p256DerB64 = Base64.encode(p256Der);
        const p256Pin = computeCertPin(p256Der);
        const mldsaDer1 = makeFakeCertDer("ml-dsa-65", 32);
        const mldsaDer1B64 = Base64.encode(mldsaDer1);
        const mldsaPin1 = computeCertPin(mldsaDer1);
        const mldsaDer2 = makeFakeCertDer("ml-dsa-65", 33);
        const mldsaDer2B64 = Base64.encode(mldsaDer2);
        const mldsaPin2 = computeCertPin(mldsaDer2);

        const pinKeyBytes = randomTestBytes(32);
        const pinKeyStr = encodePinKey(pinKeyBytes);
        const { storage } = makeMemoryStorage();
        const store = createMobilePinnedTlsStore(storage);

        yield* store.savePin({
          environmentId: ENV_ID,
          entry: {
            pin: { certDerBase64: p256DerB64, alg: "p256", pin: p256Pin },
            sessionId: "sess-upgrade" as never,
            pinKey: pinKeyStr,
          },
        });

        let serverCertB64 = mldsaDer1B64;
        let serverPin = mldsaPin1;

        const native: PinnedTlsNativeBridge = {
          getCapabilities: () => ({
            available: true,
            supportedAlgorithms: ["ml-dsa-65", "p256"],
            opensslVersion: "OpenSSL 3.5.0",
          }),
          probeKeyPin: async (_host, _port, requestJson) => {
            const req = JSON.parse(requestJson) as { nonce?: string };
            if (!req.nonce) {
              return {
                status: 400,
                body: "{}",
                certDerBase64: serverCertB64,
                kemGroup: "X25519MLKEM768",
                errorReason: "",
                errorMessage: "",
              };
            }
            const nonce = decodeKeyPinNonce(req.nonce)!;
            const key = deriveKeyPinKey(pinKeyBytes, nonce);
            const mac = computeKeyPinMac({
              key,
              environmentId: ENV_ID,
              pin: serverPin,
              algorithms: ["ml-dsa-65", "p256"],
            })!;
            return {
              status: 200,
              body: JSON.stringify({
                environmentId: ENV_ID,
                algorithms: ["ml-dsa-65", "p256"],
                mac,
              }),
              certDerBase64: serverCertB64,
              kemGroup: "X25519MLKEM768",
              errorReason: "",
              errorMessage: "",
            };
          },
          startForwarder: async () => ({ port: 43000, errorReason: "", errorMessage: "" }),
          isForwarderAlive: () => true,
          consumeCertRejected: () => false,
          stopForwarder: () => {},
          stopAllForwarders: () => {},
        };

        const httpClient = HttpClient.make((req) =>
          Effect.succeed(HttpClientResponse.fromWeb(req, new Response("{}", { status: 200 }))),
        );

        const gateway = createMobilePinnedTlsGateway({
          native,
          store,
          httpClient,
          randomBytes: (n) => randomTestBytes(n),
          randomId: () => "id-u",
        });

        // 1. Over a pinned route, stronger advertised ML-DSA-65 triggers a pinKey-authenticated upgrade.
        const upgraded = yield* gateway.syncReportedPins({
          environmentId: ENV_ID,
          remoteHttpBaseUrls: ["http://new.cecehu.com:3773"],
          reportedPins: [
            { alg: "ml-dsa-65", pin: mldsaPin1 },
            { alg: "p256", pin: p256Pin },
          ],
          viaTrustedHttps: false,
        });
        expect(upgraded).toEqual({ mode: "pinned", alg: "ml-dsa-65", pin: mldsaPin1 });

        // 1b. A relay can report its own key and its own probe address. Without trusted HTTPS that
        // neither replaces the pin, retires `pinKey`, nor fills an empty slot.
        serverCertB64 = mldsaDer2B64;
        const relayReport = {
          remoteHttpBaseUrls: ["http://rogue.example.com:3773"],
          reportedPins: [{ alg: "ml-dsa-65" as const, pin: mldsaPin2 }],
          viaTrustedHttps: false,
        };
        expect(yield* gateway.syncReportedPins({ environmentId: ENV_ID, ...relayReport })).toEqual({
          mode: "pinned",
          alg: "ml-dsa-65",
          pin: mldsaPin1,
        });
        const storedAfterRelay = Option.getOrThrow(yield* store.getPin(ENV_ID));
        expect(storedAfterRelay.pin.pin).toBe(mldsaPin1);
        expect(storedAfterRelay.pinKey).toBeDefined();
        const unpinnedEnvId = EnvironmentId.make("env-unpinned");
        expect(
          yield* gateway.syncReportedPins({ environmentId: unpinnedEnvId, ...relayReport }),
        ).toBeNull();
        expect(Option.isNone(yield* store.getPin(unpinnedEnvId))).toBe(true);
        serverCertB64 = mldsaDer1B64;

        // 2. Over trusted HTTPS, server offering only P-256 CANNOT downgrade ML-DSA-65.
        const refusedDowngrade = yield* gateway.syncReportedPins({
          environmentId: ENV_ID,
          remoteHttpBaseUrls: ["http://new.cecehu.com:3773"],
          reportedPins: [{ alg: "p256", pin: p256Pin }],
          viaTrustedHttps: true,
        });
        expect(refusedDowngrade).toEqual({ mode: "pinned", alg: "ml-dsa-65", pin: mldsaPin1 });

        // 3. Over trusted HTTPS, a rotated ML-DSA-65 cert replaces the pin AND retires `pinKey`.
        serverCertB64 = mldsaDer2B64;
        serverPin = mldsaPin2;
        const replaced = yield* gateway.syncReportedPins({
          environmentId: ENV_ID,
          remoteHttpBaseUrls: ["http://new.cecehu.com:3773"],
          reportedPins: [{ alg: "ml-dsa-65", pin: mldsaPin2 }],
          viaTrustedHttps: true,
        });
        expect(replaced).toEqual({ mode: "pinned", alg: "ml-dsa-65", pin: mldsaPin2 });

        const storedAfter = yield* store.getPin(ENV_ID);
        expect(storedAfter._tag).toBe("Some");
        if (storedAfter._tag === "Some") {
          expect(storedAfter.value.pin.pin).toBe(mldsaPin2);
          expect(storedAfter.value.pinKey).toBeUndefined();
          expect(storedAfter.value.sessionId).toBeUndefined();
        }
      }),
  );

  it.effect(
    "rolls back staged Keychain pin and stops forwarder when catalog commit fails or claim is released",
    () =>
      Effect.gen(function* () {
        const mldsaDer = makeFakeCertDer("ml-dsa-65", 41);
        const mldsaDerB64 = Base64.encode(mldsaDer);
        const mldsaPin = computeCertPin(mldsaDer);
        const { storage } = makeMemoryStorage();
        const store = createMobilePinnedTlsStore(storage);

        const alive = new Set<string>();
        const stopped: string[] = [];
        let port = 44000;
        const native: PinnedTlsNativeBridge = {
          getCapabilities: () => ({
            available: true,
            supportedAlgorithms: ["ml-dsa-65", "p256"],
            opensslVersion: "OpenSSL 3.5.0",
          }),
          probeKeyPin: async (_host, _port, requestJson) => {
            const req = JSON.parse(requestJson) as { nonce: string };
            const nonce = decodeKeyPinNonce(req.nonce)!;
            const key = deriveKeyPinKey(PAIRING_CODE_20, nonce);
            const mac = computeKeyPinMac({
              key,
              environmentId: ENV_ID,
              pin: mldsaPin,
              algorithms: ["ml-dsa-65"],
            })!;
            return {
              status: 200,
              body: JSON.stringify({ environmentId: ENV_ID, algorithms: ["ml-dsa-65"], mac }),
              certDerBase64: mldsaDerB64,
              kemGroup: "X25519MLKEM768",
              errorReason: "",
              errorMessage: "",
            };
          },
          startForwarder: async (forwardId) => {
            alive.add(forwardId);
            return { port: port++, errorReason: "", errorMessage: "" };
          },
          isForwarderAlive: (forwardId) => alive.has(forwardId),
          consumeCertRejected: () => false,
          stopForwarder: (forwardId) => {
            alive.delete(forwardId);
            stopped.push(forwardId);
          },
          stopAllForwarders: () => alive.clear(),
        };

        const httpClient = HttpClient.make((req) => {
          if (req.url.endsWith("/.well-known/t3/environment")) {
            return Effect.succeed(
              HttpClientResponse.fromWeb(
                req,
                new Response(
                  JSON.stringify({
                    environmentId: ENV_ID,
                    label: "nuyek",
                    platform: { os: "linux", arch: "x64" },
                    serverVersion: "0.1.18",
                    orchestrationProtocolVersion: 2,
                    capabilities: {},
                  }),
                  { status: 200, headers: { "content-type": "application/json" } },
                ),
              ),
            );
          }
          return Effect.succeed(
            HttpClientResponse.fromWeb(
              req,
              new Response(
                JSON.stringify({
                  access_token: makeFakeSessionToken("sess-rollback"),
                  issued_token_type: AuthAccessTokenType,
                  token_type: "Bearer",
                  expires_in: 3600,
                  scope: "environment:read",
                }),
                { status: 200, headers: { "content-type": "application/json" } },
              ),
            ),
          );
        });

        let id = 0;
        const gateway = createMobilePinnedTlsGateway({
          native,
          store,
          httpClient,
          randomBytes: (n) => randomTestBytes(n),
          randomId: () => `rb-${++id}`,
        });

        const boot = yield* gateway.bootstrapPairing({
          remoteHttpBaseUrl: "http://new.cecehu.com:3773",
          pairingCode: PAIRING_CODE_20,
        });
        yield* gateway.redeemPairing({
          forwardClaim: boot.forwardClaim,
          pairingCode: PAIRING_CODE_20,
        });

        // Duplicate redeem on already-redeemed claim fails closed.
        const dupErr = yield* Effect.flip(
          gateway.redeemPairing({
            forwardClaim: boot.forwardClaim,
            pairingCode: PAIRING_CODE_20,
          }),
        );
        expect(dupErr._tag).toBe("ConnectionBlockedError");

        // Failed catalog write discards the pending claim, stops the forwarder, and writes no pin.
        const commitErr = yield* Effect.flip(
          gateway.commitForwardClaim(boot.forwardClaim, Effect.fail("catalog-write-failed")),
        );
        expect(commitErr).toBe("catalog-write-failed");
        expect(yield* gateway.getPosture(ENV_ID)).toBeNull();
        expect(alive.size).toBe(0);
        expect(stopped.length).toBe(1);
      }),
  );

  it.effect(
    "does not resurrect a forgotten environment during in-flight trusted-HTTPS syncReportedPins",
    () =>
      Effect.gen(function* () {
        const mldsaDer = makeFakeCertDer("ml-dsa-65", 51);
        const mldsaDerB64 = Base64.encode(mldsaDer);
        const mldsaPin = computeCertPin(mldsaDer);
        const { storage } = makeMemoryStorage();
        const store = createMobilePinnedTlsStore(storage);

        let resolveProbe!: () => void;
        const probeStarted = new Promise<void>((r) => {
          resolveProbe = r;
        });
        let releaseProbe!: () => void;
        const probeGate = new Promise<void>((r) => {
          releaseProbe = r;
        });

        const native: PinnedTlsNativeBridge = {
          getCapabilities: () => ({
            available: true,
            supportedAlgorithms: ["ml-dsa-65", "p256"],
            opensslVersion: "OpenSSL 3.5.0",
          }),
          probeKeyPin: async () => {
            resolveProbe();
            await probeGate;
            return {
              status: 400,
              body: "{}",
              certDerBase64: mldsaDerB64,
              kemGroup: "X25519MLKEM768",
              errorReason: "",
              errorMessage: "",
            };
          },
          startForwarder: async () => ({ port: 45000, errorReason: "", errorMessage: "" }),
          isForwarderAlive: () => true,
          consumeCertRejected: () => false,
          stopForwarder: () => {},
          stopAllForwarders: () => {},
        };

        const gateway = createMobilePinnedTlsGateway({
          native,
          store,
          httpClient: HttpClient.make((req) =>
            Effect.succeed(HttpClientResponse.fromWeb(req, new Response("{}", { status: 200 }))),
          ),
          randomBytes: (n) => randomTestBytes(n),
          randomId: () => "sync-1",
        });

        // Malformed candidate pin lacking "sha256:" prefix is ignored.
        const ignored = yield* gateway.syncReportedPins({
          environmentId: ENV_ID,
          remoteHttpBaseUrls: ["http://new.cecehu.com:3773"],
          reportedPins: [{ alg: "ml-dsa-65", pin: mldsaPin.slice(7) }],
          viaTrustedHttps: true,
        });
        expect(ignored).toBeNull();

        // Start syncReportedPins, forget the environment while probe is in flight, then complete probe.
        const syncFiber = yield* Effect.forkChild(
          gateway.syncReportedPins({
            environmentId: ENV_ID,
            remoteHttpBaseUrls: ["http://new.cecehu.com:3773"],
            reportedPins: [{ alg: "ml-dsa-65", pin: mldsaPin }],
            viaTrustedHttps: true,
          }),
        );
        yield* Effect.promise(() => probeStarted);
        yield* gateway.forgetEnvironment(ENV_ID);
        releaseProbe();
        const result = yield* Fiber.await(syncFiber);
        expect(result._tag).toBe("Success");
        expect(yield* gateway.getPosture(ENV_ID)).toBeNull();
      }),
  );

  it.effect(
    "auto-repins via single-flight pinKey probe on cert rotation and fails closed on unauthenticated mismatch",
    () =>
      Effect.gen(function* () {
        const mldsaDer1 = makeFakeCertDer("ml-dsa-65", 61);
        const mldsaDer1B64 = Base64.encode(mldsaDer1);
        const mldsaPin1 = computeCertPin(mldsaDer1);
        const mldsaDer2 = makeFakeCertDer("ml-dsa-65", 62);
        const mldsaDer2B64 = Base64.encode(mldsaDer2);
        const mldsaPin2 = computeCertPin(mldsaDer2);

        const pinKeyBytes = randomTestBytes(32);
        const pinKeyStr = encodePinKey(pinKeyBytes);
        const { storage } = makeMemoryStorage();
        const store = createMobilePinnedTlsStore(storage);

        yield* store.savePin({
          environmentId: ENV_ID,
          entry: {
            pin: { certDerBase64: mldsaDer1B64, alg: "ml-dsa-65", pin: mldsaPin1 },
            sessionId: "sess-rot" as never,
            pinKey: pinKeyStr,
          },
        });

        let nextPort = 46000;
        let probeCalls = 0;
        let allowValidMac = true;
        let gateProbe = true;
        let notifyProbeStarted!: () => void;
        const probeStarted = new Promise<void>((r) => {
          notifyProbeStarted = r;
        });
        let releaseProbe!: () => void;
        const probeGate = new Promise<void>((r) => {
          releaseProbe = r;
        });
        const alive = new Set<string>();
        const rejected = new Set<string>();
        const startedCerts: string[] = [];

        const native: PinnedTlsNativeBridge = {
          getCapabilities: () => ({
            available: true,
            supportedAlgorithms: ["ml-dsa-65", "p256"],
            opensslVersion: "OpenSSL 3.5.0",
          }),
          probeKeyPin: async (_host, _port, requestJson) => {
            probeCalls += 1;
            if (gateProbe) {
              gateProbe = false;
              notifyProbeStarted();
              await probeGate;
            }
            const req = JSON.parse(requestJson) as { nonce: string };
            const nonce = decodeKeyPinNonce(req.nonce)!;
            const key = deriveKeyPinKey(pinKeyBytes, nonce);
            const mac = allowValidMac
              ? computeKeyPinMac({
                  key,
                  environmentId: ENV_ID,
                  pin: mldsaPin2,
                  algorithms: ["ml-dsa-65"],
                })!
              : "wrong-mac-value";
            return {
              status: 200,
              body: JSON.stringify({ environmentId: ENV_ID, algorithms: ["ml-dsa-65"], mac }),
              certDerBase64: mldsaDer2B64,
              kemGroup: "X25519MLKEM768",
              errorReason: "",
              errorMessage: "",
            };
          },
          startForwarder: async (forwardId, _host, _port, certDerBase64) => {
            alive.add(forwardId);
            startedCerts.push(certDerBase64);
            return { port: nextPort++, errorReason: "", errorMessage: "" };
          },
          isForwarderAlive: (forwardId) => alive.has(forwardId),
          consumeCertRejected: (forwardId) => {
            if (!rejected.has(forwardId)) return false;
            rejected.delete(forwardId);
            return true;
          },
          stopForwarder: (forwardId) => {
            alive.delete(forwardId);
          },
          stopAllForwarders: () => alive.clear(),
        };

        let id = 0;
        const gateway = createMobilePinnedTlsGateway({
          native,
          store,
          httpClient: HttpClient.make((req) =>
            Effect.succeed(HttpClientResponse.fromWeb(req, new Response("{}", { status: 200 }))),
          ),
          randomBytes: (n) => randomTestBytes(n),
          randomId: () => `rot-${++id}`,
        });

        const first = yield* gateway.ensureForward({
          environmentId: ENV_ID,
          remoteHttpBaseUrl: "http://new.cecehu.com:3773",
        });
        expect(first.posture.pin).toBe(mldsaPin1);
        expect(startedCerts[0]).toBe(mldsaDer1B64);

        // Simulate server cert rotation with two concurrent ensureForward callers:
        // caller A consumes certRejected and starts single-flight repin; caller B must wait
        // and receive the exact same rotated forwarder instead of the stale rejected one.
        rejected.add("rot-1");
        const concurrentFiber = yield* Effect.forkChild(
          Effect.all(
            [
              gateway.ensureForward({
                environmentId: ENV_ID,
                remoteHttpBaseUrl: "http://new.cecehu.com:3773",
              }),
              gateway.ensureForward({
                environmentId: ENV_ID,
                remoteHttpBaseUrl: "http://new.cecehu.com:3773",
              }),
            ],
            { concurrency: "unbounded" },
          ),
        );
        yield* Effect.promise(() => probeStarted);
        releaseProbe();
        const [rotatedA, rotatedB] = yield* Fiber.join(concurrentFiber);
        expect(probeCalls).toBe(1);
        expect(rotatedA.posture.pin).toBe(mldsaPin2);
        expect(rotatedB.posture.pin).toBe(mldsaPin2);
        expect(rotatedA.localHttpBaseUrl).toBe(rotatedB.localHttpBaseUrl);
        expect(rotatedA.localHttpBaseUrl).not.toBe(first.localHttpBaseUrl);
        expect(startedCerts[1]).toBe(mldsaDer2B64);

        // Simulate unauthenticated attacker cert mismatch (bad MAC): fails closed.
        allowValidMac = false;
        rejected.add("rot-2");
        const err = yield* Effect.flip(
          gateway.ensureForward({
            environmentId: ENV_ID,
            remoteHttpBaseUrl: "http://new.cecehu.com:3773",
          }),
        );
        expect(err._tag).toBe("ConnectionBlockedError");
        expect(err.detail).toContain("did not match");
      }),
  );

  it.live("never strands a re-pin flight when its owner is interrupted", () =>
    Effect.gen(function* () {
      const certOf = (alg: "ml-dsa-65" | "p256", seedByte: number) => {
        const der = makeFakeCertDer(alg, seedByte);
        return { certDerBase64: Base64.encode(der), alg, pin: computeCertPin(der) };
      };
      const stored = certOf("p256", 61);
      const next = certOf("ml-dsa-65", 62);
      const pinKeyBytes = randomTestBytes(32);
      const target = { environmentId: ENV_ID, remoteHttpBaseUrl: "http://new.cecehu.com:3773" };

      // Interrupts the owner after `steps` scheduler turns, then repeats the call. Returns whether
      // the owner got as far as its probe, which never answers.
      const interruptAfter = Effect.fnUntraced(function* (
        operation: "ensureForward" | "syncReportedPins",
        steps: number,
      ) {
        const store = createMobilePinnedTlsStore(makeMemoryStorage().storage);
        yield* store.savePin({
          environmentId: ENV_ID,
          entry: {
            pin: stored,
            sessionId: "sess-repin" as never,
            pinKey: encodePinKey(pinKeyBytes),
          },
        });
        let certRejected = false;
        let ownerProbing = false;
        let ownerDone = false;
        const native: PinnedTlsNativeBridge = {
          getCapabilities: () => ({
            available: true,
            supportedAlgorithms: ["ml-dsa-65", "p256"],
            opensslVersion: "OpenSSL 3.5.0",
          }),
          probeKeyPin: (_host, _port, requestJson) => {
            if (!ownerDone) {
              ownerProbing = true;
              return new Promise(() => {});
            }
            const nonce = decodeKeyPinNonce((JSON.parse(requestJson) as { nonce: string }).nonce)!;
            const algorithms = ["ml-dsa-65", "p256"] as const;
            const mac = computeKeyPinMac({
              key: deriveKeyPinKey(pinKeyBytes, nonce),
              environmentId: ENV_ID,
              pin: next.pin,
              algorithms,
            })!;
            return Promise.resolve({
              status: 200,
              body: JSON.stringify({ environmentId: ENV_ID, algorithms, mac }),
              certDerBase64: next.certDerBase64,
              kemGroup: "X25519MLKEM768",
              errorReason: "",
              errorMessage: "",
            });
          },
          startForwarder: async () => ({ port: 48000, errorReason: "", errorMessage: "" }),
          isForwarderAlive: () => true,
          consumeCertRejected: () => certRejected,
          stopForwarder: () => {},
          stopAllForwarders: () => {},
        };
        const gateway = createMobilePinnedTlsGateway({
          native,
          store,
          httpClient: HttpClient.make(() => Effect.die("unused")),
          randomBytes: (n) => randomTestBytes(n),
          randomId: () => "id-repin",
        });
        const run =
          operation === "ensureForward"
            ? gateway.ensureForward(target).pipe(Effect.asVoid, Effect.ignore)
            : gateway
                .syncReportedPins({
                  environmentId: ENV_ID,
                  remoteHttpBaseUrls: [target.remoteHttpBaseUrl],
                  reportedPins: [{ alg: next.alg, pin: next.pin }],
                  viaTrustedHttps: false,
                })
                .pipe(Effect.asVoid);

        yield* gateway.ensureForward(target);
        certRejected = operation === "ensureForward";
        const owner = yield* run.pipe(
          Effect.provideService(Scheduler.MaxOpsBeforeYield, 1),
          Effect.forkChild,
        );
        for (let step = 0; step < steps; step++) yield* Effect.yieldNow;
        yield* Fiber.interrupt(owner);
        ownerDone = true;
        const reached = ownerProbing;

        const repeated = yield* run.pipe(Effect.timeoutOption("1 second"));
        expect(Option.isSome(repeated), `${operation} interrupted after ${steps} turns`).toBe(true);
        certRejected = false;
        yield* gateway.syncReportedPins({
          environmentId: ENV_ID,
          remoteHttpBaseUrls: [target.remoteHttpBaseUrl],
          reportedPins: [{ alg: next.alg, pin: next.pin }],
          viaTrustedHttps: false,
        });
        expect(yield* gateway.getPosture(ENV_ID)).toEqual({
          mode: "pinned",
          alg: next.alg,
          pin: next.pin,
        });
        return reached;
      });

      for (const operation of ["ensureForward", "syncReportedPins"] as const) {
        let steps = 0;
        while (!(yield* interruptAfter(operation, steps))) {
          steps += 1;
          expect(steps).toBeLessThan(1_000);
        }
      }
    }),
  );

  it.effect(
    "rejects bad MAC, descriptor environment mismatch, and recovers from corrupt Keychain on forget",
    () =>
      Effect.gen(function* () {
        const mldsaDer = makeFakeCertDer("ml-dsa-65", 71);
        const mldsaDerB64 = Base64.encode(mldsaDer);
        const mldsaPin = computeCertPin(mldsaDer);
        const { map, storage } = makeMemoryStorage();
        const store = createMobilePinnedTlsStore(storage);

        let badMac = true;
        const native: PinnedTlsNativeBridge = {
          getCapabilities: () => ({
            available: true,
            supportedAlgorithms: ["ml-dsa-65"],
            opensslVersion: "OpenSSL 3.5.0",
          }),
          probeKeyPin: async (_host, _port, requestJson) => {
            const req = JSON.parse(requestJson) as { nonce: string };
            const nonce = decodeKeyPinNonce(req.nonce)!;
            const key = deriveKeyPinKey(PAIRING_CODE_20, nonce);
            const mac = badMac
              ? "tampered-mac"
              : computeKeyPinMac({
                  key,
                  environmentId: ENV_ID,
                  pin: mldsaPin,
                  algorithms: ["ml-dsa-65"],
                })!;
            return {
              status: 200,
              body: JSON.stringify({ environmentId: ENV_ID, algorithms: ["ml-dsa-65"], mac }),
              certDerBase64: mldsaDerB64,
              kemGroup: "X25519MLKEM768",
              errorReason: "",
              errorMessage: "",
            };
          },
          startForwarder: async () => ({ port: 47000, errorReason: "", errorMessage: "" }),
          isForwarderAlive: () => true,
          consumeCertRejected: () => false,
          stopForwarder: () => {},
          stopAllForwarders: () => {},
        };

        const httpClient = HttpClient.make((req) =>
          Effect.succeed(
            HttpClientResponse.fromWeb(
              req,
              new Response(
                JSON.stringify({
                  environmentId: EnvironmentId.make("env-different-machine"),
                  label: "other",
                  platform: { os: "linux", arch: "x64" },
                  serverVersion: "0.1.18",
                  orchestrationProtocolVersion: 2,
                  capabilities: {},
                }),
                { status: 200, headers: { "content-type": "application/json" } },
              ),
            ),
          ),
        );

        const gateway = createMobilePinnedTlsGateway({
          native,
          store,
          httpClient,
          randomBytes: (n) => randomTestBytes(n),
          randomId: () => "err-1",
        });

        const macErr = yield* Effect.flip(
          gateway.bootstrapPairing({
            remoteHttpBaseUrl: "http://new.cecehu.com:3773",
            pairingCode: PAIRING_CODE_20,
          }),
        );
        expect(macErr.detail).toContain("prove ownership");

        badMac = false;
        const mismatchErr = yield* Effect.flip(
          gateway.bootstrapPairing({
            remoteHttpBaseUrl: "http://new.cecehu.com:3773",
            pairingCode: PAIRING_CODE_20,
          }),
        );
        expect(mismatchErr.detail).toContain("did not match authenticated pin environment");

        // Corrupt Keychain payload can still be cleared by forgetEnvironment.
        map.set("yhcode.pinned-tls-pins.v1", "{corrupt-json");
        const corruptStore = createMobilePinnedTlsStore(storage);
        const corruptGateway = createMobilePinnedTlsGateway({
          native,
          store: corruptStore,
          httpClient,
          randomBytes: (n) => randomTestBytes(n),
          randomId: () => "err-2",
        });
        yield* corruptGateway.forgetEnvironment(ENV_ID);
        expect(yield* corruptGateway.getPosture(ENV_ID)).toBeNull();
      }),
  );
});
