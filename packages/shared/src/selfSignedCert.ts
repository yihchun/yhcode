// oxlint-disable effecttsgo/node-builtin-import -- X.509 DER/SPKI self-signed certificate generation uses node:crypto.
import * as NodeCrypto from "node:crypto";
import type { TlsIdentityAlgorithm } from "@t3tools/contracts/auth";

import { encodeCertPem } from "./keyPin.ts";

// RFC 5280 §4.1.2.5: 99991231235959Z means no well-defined expiration date.
const NEVER_EXPIRES_NOT_BEFORE = "000101000000Z";
const NEVER_EXPIRES_NOT_AFTER = "99991231235959Z";

const OID_CN = [0x55, 0x04, 0x03] as const;
const OID_ECDSA_SHA256 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] as const;
const OID_ML_DSA_65 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12] as const;
const OID_KEY_USAGE = [0x55, 0x1d, 0x0f] as const;
const OID_BASIC_CONSTRAINTS = [0x55, 0x1d, 0x13] as const;
const OID_EXT_KEY_USAGE = [0x55, 0x1d, 0x25] as const;
const OID_SERVER_AUTH = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01] as const;

function derLength(length: number): Buffer {
  if (length < 0x80) return Buffer.from([length]);
  const octets: number[] = [];
  let value = length;
  while (value > 0) {
    octets.unshift(value & 0xff);
    value >>>= 8;
  }
  return Buffer.from([0x80 | octets.length, ...octets]);
}

function derTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

const derSequence = (...items: Buffer[]): Buffer => derTlv(0x30, Buffer.concat(items));
const derSet = (...items: Buffer[]): Buffer => derTlv(0x31, Buffer.concat(items));
const derOid = (bytes: ReadonlyArray<number>): Buffer => derTlv(0x06, Buffer.from(bytes));
const derUtf8 = (value: string): Buffer => derTlv(0x0c, Buffer.from(value, "utf8"));
const derBooleanTrue = (): Buffer => derTlv(0x01, Buffer.from([0xff]));
const derOctetString = (value: Buffer): Buffer => derTlv(0x04, value);
const derBitString = (value: Buffer, unusedBits = 0): Buffer =>
  derTlv(0x03, Buffer.concat([Buffer.from([unusedBits]), value]));

function derInteger(value: Buffer): Buffer {
  let trimmed = value;
  while (trimmed.length > 1 && trimmed[0] === 0 && (trimmed[1]! & 0x80) === 0) {
    trimmed = trimmed.subarray(1);
  }
  if ((trimmed[0]! & 0x80) !== 0) {
    trimmed = Buffer.concat([Buffer.from([0x00]), trimmed]);
  }
  return derTlv(0x02, trimmed);
}

function derTime(date: Date | "notBefore" | "notAfter"): Buffer {
  if (date === "notBefore") {
    return derTlv(0x17, Buffer.from(NEVER_EXPIRES_NOT_BEFORE, "ascii"));
  }
  if (date === "notAfter") {
    return derTlv(0x18, Buffer.from(NEVER_EXPIRES_NOT_AFTER, "ascii"));
  }
  const yyyy = date.getUTCFullYear();
  const pad2 = (n: number) => String(n).padStart(2, "0");
  const rest =
    pad2(date.getUTCMonth() + 1) +
    pad2(date.getUTCDate()) +
    pad2(date.getUTCHours()) +
    pad2(date.getUTCMinutes()) +
    pad2(date.getUTCSeconds()) +
    "Z";
  if (yyyy >= 1950 && yyyy <= 2049) {
    return derTlv(0x17, Buffer.from(`${pad2(yyyy % 100)}${rest}`, "ascii"));
  }
  return derTlv(0x18, Buffer.from(`${String(yyyy).padStart(4, "0")}${rest}`, "ascii"));
}

export interface GeneratedTlsIdentityKeypair {
  readonly alg: TlsIdentityAlgorithm;
  /** RFC 9881 seed-only PKCS#8 DER for ml-dsa-65; PKCS#8 DER for p256. */
  readonly privateKeyDer: Uint8Array;
  readonly privateKeyPem: string;
  readonly certDer: Uint8Array;
  readonly certPem: string;
}

export function generateSelfSignedTlsIdentity(
  alg: TlsIdentityAlgorithm,
  options?: {
    readonly commonName?: string;
    readonly notBefore?: Date;
    readonly notAfter?: Date;
  },
): GeneratedTlsIdentityKeypair {
  const keyPair =
    alg === "ml-dsa-65"
      ? NodeCrypto.generateKeyPairSync("ml-dsa-65")
      : NodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });

  const sigAlg = derSequence(derOid(alg === "ml-dsa-65" ? OID_ML_DSA_65 : OID_ECDSA_SHA256));
  const version = derTlv(0xa0, derInteger(Buffer.from([0x02])));
  const serialBytes = NodeCrypto.randomBytes(16);
  // Ensure positive non-zero serial number with top bit clear.
  serialBytes[0] = (serialBytes[0]! & 0x7f) | 0x01;
  const serial = derInteger(serialBytes);
  const subject = derSequence(
    derSet(derSequence(derOid(OID_CN), derUtf8(options?.commonName ?? "t3-code"))),
  );
  const validity = derSequence(
    derTime(options?.notBefore ?? "notBefore"),
    derTime(options?.notAfter ?? "notAfter"),
  );
  const spki = keyPair.publicKey.export({ format: "der", type: "spki" });

  // BasicConstraints (critical, CA:TRUE) allows pinning the self-signed cert as sole `ca`.
  const basicConstraints = derSequence(
    derOid(OID_BASIC_CONSTRAINTS),
    derBooleanTrue(),
    derOctetString(derSequence(derBooleanTrue())),
  );
  // KeyUsage (critical): digitalSignature (bit 0 = 0x80) | keyCertSign (bit 5 = 0x04) = 0x84, 2 unused bits.
  const keyUsage = derSequence(
    derOid(OID_KEY_USAGE),
    derBooleanTrue(),
    derOctetString(derBitString(Buffer.from([0x84]), 2)),
  );
  const extKeyUsage = derSequence(
    derOid(OID_EXT_KEY_USAGE),
    derOctetString(derSequence(derOid(OID_SERVER_AUTH))),
  );
  const extensions = derTlv(0xa3, derSequence(basicConstraints, keyUsage, extKeyUsage));

  const tbs = derSequence(version, serial, sigAlg, subject, validity, subject, spki, extensions);
  const signature =
    alg === "ml-dsa-65"
      ? NodeCrypto.sign(null, tbs, keyPair.privateKey)
      : NodeCrypto.sign("sha256", tbs, keyPair.privateKey);
  const certDer = Uint8Array.from(derSequence(tbs, sigAlg, derBitString(signature)));
  const privateKeyDer = Uint8Array.from(
    keyPair.privateKey.export({ format: "der", type: "pkcs8" }),
  );
  const privateKeyPem = keyPair.privateKey.export({ format: "pem", type: "pkcs8" }).toString();

  return {
    alg,
    privateKeyDer,
    privateKeyPem,
    certDer,
    certPem: encodeCertPem(certDer),
  };
}

export function encodePkcs8PrivateKeyPem(privateKeyDer: Uint8Array): string {
  const base64 = Buffer.from(privateKeyDer).toString("base64");
  const lines = base64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----\n`;
}
