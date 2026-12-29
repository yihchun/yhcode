import { hkdf } from "@noble/hashes/hkdf";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha2";
import { AuthSessionId, TrimmedNonEmptyString } from "@t3tools/contracts/baseSchemas";
import { TLS_IDENTITY_ALGORITHM_PRIORITY, TlsIdentityAlgorithm } from "@t3tools/contracts/auth";
import * as Base64 from "effect/encoding/Base64";
import * as Base64Url from "effect/encoding/Base64Url";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";

const KEY_PIN_HKDF_INFO = new TextEncoder().encode("t3-key-pin-v1");
const PIN_KEY_HKDF_SALT = new TextEncoder().encode("t3-pin-key-v1");
const KEY_PIN_CODE_ID_LABEL = new TextEncoder().encode("id");

export const KEY_PIN_NONCE_BYTES = 16;
const PIN_KEY_BYTES = 32;
export const KEY_PIN_CODE_DEADLINE_MS = 15 * 60 * 1000;
const KEY_PIN_PREFIX = "sha256:" as const;

const BASE64URL_UNPADDED_PATTERN = /^[A-Za-z0-9_-]+$/;

const HYBRID_PQ_KEM_GROUPS = new Set(["x25519mlkem768", "secp384r1mlkem1024", "secp256r1mlkem768"]);

const OID_ML_DSA_65 = Uint8Array.from([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]);
const OID_EC_PUBLIC_KEY = Uint8Array.from([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
const OID_SECP256R1 = Uint8Array.from([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);

const utf8 = (value: string): Uint8Array => new TextEncoder().encode(value);

// Unknown legacy fields (such as `pqKem`) are stripped on decode; hybrid PQ KEM is always required.
export const StoredTlsPin = Schema.Struct({
  certDerBase64: TrimmedNonEmptyString,
  alg: TlsIdentityAlgorithm,
  pin: TrimmedNonEmptyString,
});
export type StoredTlsPin = typeof StoredTlsPin.Type;

function constantTimeEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  let diff = 0;
  for (let index = 0; index < left.byteLength; index += 1) {
    diff |= left[index]! ^ right[index]!;
  }
  return diff === 0;
}

export function constantTimeEqualBase64Url(left: string, right: string): boolean {
  if (!BASE64URL_UNPADDED_PATTERN.test(left) || !BASE64URL_UNPADDED_PATTERN.test(right)) {
    return false;
  }
  const leftDecoded = Base64Url.decode(left);
  const rightDecoded = Base64Url.decode(right);
  if (Result.isFailure(leftDecoded) || Result.isFailure(rightDecoded)) return false;
  if (
    Base64Url.encode(leftDecoded.success) !== left ||
    Base64Url.encode(rightDecoded.success) !== right
  ) {
    return false;
  }
  return constantTimeEqual(leftDecoded.success, rightDecoded.success);
}

export function encodeKeyPinNonce(bytes: Uint8Array): string {
  if (bytes.byteLength !== KEY_PIN_NONCE_BYTES) {
    throw new RangeError(`Key-pin nonce must be ${KEY_PIN_NONCE_BYTES} bytes.`);
  }
  return Base64Url.encode(bytes);
}

export function decodeKeyPinNonce(nonce: string): Uint8Array | undefined {
  if (!BASE64URL_UNPADDED_PATTERN.test(nonce)) return undefined;
  const decoded = Base64Url.decode(nonce);
  if (Result.isFailure(decoded) || decoded.success.byteLength !== KEY_PIN_NONCE_BYTES) {
    return undefined;
  }
  return Base64Url.encode(decoded.success) === nonce ? decoded.success : undefined;
}

export function encodePinKey(bytes: Uint8Array): string {
  if (bytes.byteLength !== PIN_KEY_BYTES) {
    throw new RangeError(`Pin key must be ${PIN_KEY_BYTES} bytes.`);
  }
  return Base64Url.encode(bytes);
}

export function decodePinKey(pinKey: string): Uint8Array | undefined {
  if (!BASE64URL_UNPADDED_PATTERN.test(pinKey)) return undefined;
  const decoded = Base64Url.decode(pinKey);
  if (Result.isFailure(decoded) || decoded.success.byteLength !== PIN_KEY_BYTES) {
    return undefined;
  }
  return Base64Url.encode(decoded.success) === pinKey ? decoded.success : undefined;
}

export function computeCertPin(certDer: Uint8Array): string {
  return `${KEY_PIN_PREFIX}${Base64Url.encode(sha256(certDer))}`;
}

export function hashPairingCodeForDeadline(normalizedCode: string): string {
  const digest = sha256(utf8(normalizedCode));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function deriveSessionPinKey(signingSecret: Uint8Array, sessionId: string): Uint8Array {
  return hkdf(sha256, signingSecret, PIN_KEY_HKDF_SALT, utf8(sessionId), PIN_KEY_BYTES);
}

const TokenSessionIdClaims = Schema.fromJsonString(Schema.Struct({ sid: AuthSessionId }));
const decodeTokenSessionIdClaims = Schema.decodeUnknownOption(TokenSessionIdClaims);

export function sessionIdFromToken(token: string): AuthSessionId | undefined {
  const dot = token.indexOf(".");
  if (dot <= 0) return undefined;
  const decoded = Base64Url.decode(token.slice(0, dot));
  if (Result.isFailure(decoded)) return undefined;
  const json = new TextDecoder().decode(decoded.success);
  return Option.match(decodeTokenSessionIdClaims(json), {
    onNone: () => undefined,
    onSome: (claims) => claims.sid,
  });
}

export function deriveKeyPinKey(ikm: Uint8Array | string, nonce: Uint8Array): Uint8Array {
  if (nonce.byteLength !== KEY_PIN_NONCE_BYTES) {
    throw new RangeError(`Key-pin nonce must be ${KEY_PIN_NONCE_BYTES} bytes.`);
  }
  const input = typeof ikm === "string" ? utf8(ikm) : ikm;
  return hkdf(sha256, input, nonce, KEY_PIN_HKDF_INFO, 32);
}

export function computeKeyPinCodeId(normalizedPairingCode: string, nonce: Uint8Array): string {
  const key = deriveKeyPinKey(normalizedPairingCode, nonce);
  return Base64Url.encode(hmac(sha256, key, KEY_PIN_CODE_ID_LABEL));
}

export function canonicalizeTlsAlgorithms(
  algorithms: ReadonlyArray<TlsIdentityAlgorithm>,
): ReadonlyArray<TlsIdentityAlgorithm> {
  const present = new Set(algorithms);
  return TLS_IDENTITY_ALGORITHM_PRIORITY.filter((alg) => present.has(alg));
}

function hasForbiddenMacSeparator(value: string): boolean {
  return value.includes("\0") || value.includes(",");
}

export function computeKeyPinMac(input: {
  readonly key: Uint8Array;
  readonly environmentId: string;
  readonly pin: string;
  readonly algorithms: ReadonlyArray<TlsIdentityAlgorithm>;
}): string | undefined {
  const canonicalAlgorithms = canonicalizeTlsAlgorithms(input.algorithms);
  if (
    canonicalAlgorithms.length === 0 ||
    hasForbiddenMacSeparator(input.environmentId) ||
    hasForbiddenMacSeparator(input.pin) ||
    canonicalAlgorithms.some(hasForbiddenMacSeparator)
  ) {
    return undefined;
  }
  const message = `pin\0${input.environmentId}\0${input.pin}\0${canonicalAlgorithms.join(",")}`;
  return Base64Url.encode(hmac(sha256, input.key, utf8(message)));
}

export function highestMutualTlsAlgorithm(
  clientSupported: ReadonlyArray<TlsIdentityAlgorithm>,
  serverAlgorithms: ReadonlyArray<TlsIdentityAlgorithm>,
): TlsIdentityAlgorithm | undefined {
  const serverSet = new Set(serverAlgorithms);
  const clientSet = new Set(clientSupported);
  return TLS_IDENTITY_ALGORITHM_PRIORITY.find((alg) => clientSet.has(alg) && serverSet.has(alg));
}

export function isAlgorithmDowngrade(
  current: TlsIdentityAlgorithm,
  candidate: TlsIdentityAlgorithm,
): boolean {
  return (
    TLS_IDENTITY_ALGORITHM_PRIORITY.indexOf(candidate) >
    TLS_IDENTITY_ALGORITHM_PRIORITY.indexOf(current)
  );
}

export function isAlgorithmUpgrade(
  current: TlsIdentityAlgorithm,
  candidate: TlsIdentityAlgorithm,
): boolean {
  return (
    TLS_IDENTITY_ALGORITHM_PRIORITY.indexOf(candidate) <
    TLS_IDENTITY_ALGORITHM_PRIORITY.indexOf(current)
  );
}

export function isHybridPqKemGroup(groupName: string | undefined): boolean {
  if (groupName === undefined) return false;
  return HYBRID_PQ_KEM_GROUPS.has(groupName.trim().toLowerCase());
}

export function encodeCertPem(certDer: Uint8Array): string {
  const base64 = Base64.encode(certDer);
  const lines = base64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
}

export function decodeCertPem(certPem: string): Uint8Array | undefined {
  const match =
    /-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----/.exec(certPem);
  if (match === null) return undefined;
  const decoded = Base64.decode(match[1]!.replace(/\s+/g, ""));
  return Result.isSuccess(decoded) ? decoded.success : undefined;
}

interface DerElement {
  readonly tag: number;
  readonly value: Uint8Array;
  readonly nextOffset: number;
}

function readDerElement(bytes: Uint8Array, offset: number): DerElement | undefined {
  if (offset >= bytes.byteLength) return undefined;
  const tag = bytes[offset]!;
  if (offset + 1 >= bytes.byteLength) return undefined;
  const lengthByte = bytes[offset + 1]!;
  let length = 0;
  let valueStart = offset + 2;
  if ((lengthByte & 0x80) === 0) {
    length = lengthByte;
  } else {
    const octets = lengthByte & 0x7f;
    if (octets === 0 || octets > 4 || offset + 2 + octets > bytes.byteLength) {
      return undefined;
    }
    if (bytes[offset + 2] === 0) return undefined;
    for (let index = 0; index < octets; index += 1) {
      length = length * 256 + bytes[offset + 2 + index]!;
    }
    if (length < 0x80) return undefined;
    valueStart = offset + 2 + octets;
  }
  const end = valueStart + length;
  if (end > bytes.byteLength) return undefined;
  return {
    tag,
    value: bytes.subarray(valueStart, end),
    nextOffset: end,
  };
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  for (let index = 0; index < left.byteLength; index += 1) {
    if (left[index] !== right[index]) return false;
  }
  return true;
}

/**
 * Extracts the supported T3 TLS identity algorithm from an X.509 certificate's
 * SubjectPublicKeyInfo AlgorithmIdentifier OID.
 */
export function extractCertSpkiAlgorithm(certDer: Uint8Array): TlsIdentityAlgorithm | undefined {
  const cert = readDerElement(certDer, 0);
  if (cert === undefined || cert.tag !== 0x30 || cert.nextOffset !== certDer.byteLength) {
    return undefined;
  }
  const tbs = readDerElement(cert.value, 0);
  if (tbs === undefined || tbs.tag !== 0x30) return undefined;

  let cursor = 0;
  const first = readDerElement(tbs.value, cursor);
  if (first === undefined) return undefined;
  if (first.tag === 0xa0) {
    cursor = first.nextOffset;
  }
  // Skip serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE), validity (SEQUENCE), subject (SEQUENCE).
  const expectedTags = [0x02, 0x30, 0x30, 0x30, 0x30] as const;
  for (const expectedTag of expectedTags) {
    const field = readDerElement(tbs.value, cursor);
    if (field === undefined || field.tag !== expectedTag) return undefined;
    cursor = field.nextOffset;
  }

  const spki = readDerElement(tbs.value, cursor);
  if (spki === undefined || spki.tag !== 0x30) return undefined;
  const algorithmIdentifier = readDerElement(spki.value, 0);
  if (algorithmIdentifier === undefined || algorithmIdentifier.tag !== 0x30) return undefined;
  const algOid = readDerElement(algorithmIdentifier.value, 0);
  if (algOid === undefined || algOid.tag !== 0x06) return undefined;

  if (bytesEqual(algOid.value, OID_ML_DSA_65)) {
    return algOid.nextOffset === algorithmIdentifier.value.byteLength ? "ml-dsa-65" : undefined;
  }
  if (bytesEqual(algOid.value, OID_EC_PUBLIC_KEY)) {
    const curveOid = readDerElement(algorithmIdentifier.value, algOid.nextOffset);
    if (
      curveOid !== undefined &&
      curveOid.tag === 0x06 &&
      curveOid.nextOffset === algorithmIdentifier.value.byteLength &&
      bytesEqual(curveOid.value, OID_SECP256R1)
    ) {
      return "p256";
    }
  }
  return undefined;
}
