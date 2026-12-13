// oxlint-disable effecttsgo/node-builtin-import -- Cryptographic pin and SPKI tests generate real keys with node:crypto.
import * as NodeCrypto from "node:crypto";
import { describe, expect, it } from "vite-plus/test";

import {
  canonicalizeTlsAlgorithms,
  computeCertPin,
  computeKeyPinCodeId,
  computeKeyPinMac,
  constantTimeEqualBase64Url,
  decodeCertPem,
  decodeKeyPinNonce,
  decodePinKey,
  deriveKeyPinKey,
  deriveSessionPinKey,
  encodeCertPem,
  encodeKeyPinNonce,
  encodePinKey,
  extractCertSpkiAlgorithm,
  highestMutualTlsAlgorithm,
  isAlgorithmDowngrade,
  isAlgorithmUpgrade,
  isHybridPqKemGroup,
} from "./keyPin.ts";

function derLen(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const derTlv = (tag: number, content: Buffer): Buffer =>
  Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
const derSeq = (...items: Buffer[]) => derTlv(0x30, Buffer.concat(items));
const derSet = (...items: Buffer[]) => derTlv(0x31, Buffer.concat(items));
const derOid = (bytes: ReadonlyArray<number>) => derTlv(0x06, Buffer.from(bytes));
const derInt = (buf: Buffer) =>
  derTlv(0x02, (buf[0]! & 0x80) !== 0 ? Buffer.concat([Buffer.from([0]), buf]) : buf);

function buildTestCertDer(alg: "ml-dsa-65" | "p256"): Uint8Array {
  const keyPair =
    alg === "ml-dsa-65"
      ? NodeCrypto.generateKeyPairSync("ml-dsa-65")
      : NodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const sigAlg = derSeq(
    derOid(
      alg === "ml-dsa-65"
        ? [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]
        : [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    ),
  );
  const name = derSeq(derSet(derSeq(derOid([0x55, 0x04, 0x03]), derTlv(0x0c, Buffer.from("t3")))));
  const validity = derSeq(
    derTlv(0x17, Buffer.from("000101000000Z", "ascii")),
    derTlv(0x18, Buffer.from("99991231235959Z", "ascii")),
  );
  const spki = keyPair.publicKey.export({ format: "der", type: "spki" });
  const tbs = derSeq(
    derTlv(0xa0, derInt(Buffer.from([0x02]))),
    derInt(NodeCrypto.randomBytes(8)),
    sigAlg,
    name,
    validity,
    name,
    spki,
  );
  const sig =
    alg === "ml-dsa-65"
      ? NodeCrypto.sign(null, tbs, keyPair.privateKey)
      : NodeCrypto.sign("sha256", tbs, keyPair.privateKey);
  return Uint8Array.from(derSeq(tbs, sigAlg, derTlv(0x03, Buffer.concat([Buffer.from([0]), sig]))));
}

describe("keyPin crypto and policy", () => {
  it("validates 16-byte canonical base64url nonces and 32-byte pin keys", () => {
    const nonceBytes = Uint8Array.from(NodeCrypto.randomBytes(16));
    const nonce = encodeKeyPinNonce(nonceBytes);
    expect(decodeKeyPinNonce(nonce)).toEqual(nonceBytes);
    expect(decodeKeyPinNonce(`${nonce}=`)).toBeUndefined();
    expect(decodeKeyPinNonce(encodeKeyPinNonce(nonceBytes).slice(0, 20))).toBeUndefined();

    const signingSecret = Uint8Array.from(NodeCrypto.randomBytes(32));
    const pinKey = deriveSessionPinKey(signingSecret, "session-1");
    expect(pinKey.byteLength).toBe(32);
    expect(decodePinKey(encodePinKey(pinKey))).toEqual(pinKey);
    expect(deriveSessionPinKey(signingSecret, "session-2")).not.toEqual(pinKey);
  });

  it("derives distinct codeIds per nonce and binds environmentId, pin, and algorithms into the MAC", () => {
    const n1 = Uint8Array.from(NodeCrypto.randomBytes(16));
    const n2 = Uint8Array.from(NodeCrypto.randomBytes(16));
    const code = "ABCDEFGHJKLMNPQRSTUV";
    expect(computeKeyPinCodeId(code, n1)).not.toBe(computeKeyPinCodeId(code, n2));

    const key = deriveKeyPinKey(code, n1);
    const certDer = buildTestCertDer("ml-dsa-65");
    const pin = computeCertPin(certDer);
    expect(pin.startsWith("sha256:")).toBe(true);

    const macDual = computeKeyPinMac({
      key,
      environmentId: "env-a",
      pin,
      algorithms: ["p256", "ml-dsa-65"],
    });
    const macCanonical = computeKeyPinMac({
      key,
      environmentId: "env-a",
      pin,
      algorithms: ["ml-dsa-65", "p256"],
    });
    const macP256Only = computeKeyPinMac({
      key,
      environmentId: "env-a",
      pin,
      algorithms: ["p256"],
    });
    const macOtherEnv = computeKeyPinMac({
      key,
      environmentId: "env-b",
      pin,
      algorithms: ["ml-dsa-65", "p256"],
    });

    expect(macDual).toBeDefined();
    expect(constantTimeEqualBase64Url(macDual!, macCanonical!)).toBe(true);
    expect(constantTimeEqualBase64Url(macDual!, macP256Only!)).toBe(false);
    expect(constantTimeEqualBase64Url(macDual!, macOtherEnv!)).toBe(false);
    expect(
      computeKeyPinMac({ key, environmentId: "env\0bad", pin, algorithms: ["p256"] }),
    ).toBeUndefined();
    expect(
      computeKeyPinMac({ key, environmentId: "env,bad", pin, algorithms: ["p256"] }),
    ).toBeUndefined();
  });

  it("extracts SPKI algorithms from ML-DSA-65 and P-256 certificates and round-trips PEM", () => {
    const mldsaDer = buildTestCertDer("ml-dsa-65");
    const p256Der = buildTestCertDer("p256");
    expect(extractCertSpkiAlgorithm(mldsaDer)).toBe("ml-dsa-65");
    expect(extractCertSpkiAlgorithm(p256Der)).toBe("p256");
    expect(decodeCertPem(encodeCertPem(mldsaDer))).toEqual(mldsaDer);
    expect(extractCertSpkiAlgorithm(Uint8Array.from([0x30, 0x00]))).toBeUndefined();
  });

  it("enforces algorithm priority, ratchet ordering, and hybrid PQ KEM classification", () => {
    expect(canonicalizeTlsAlgorithms(["p256", "ml-dsa-65", "p256"])).toEqual(["ml-dsa-65", "p256"]);
    expect(highestMutualTlsAlgorithm(["ml-dsa-65", "p256"], ["p256", "ml-dsa-65"])).toBe(
      "ml-dsa-65",
    );
    expect(highestMutualTlsAlgorithm(["p256"], ["ml-dsa-65", "p256"])).toBe("p256");
    expect(highestMutualTlsAlgorithm(["ml-dsa-65", "p256"], ["p256"])).toBe("p256");
    expect(isAlgorithmDowngrade("ml-dsa-65", "p256")).toBe(true);
    expect(isAlgorithmDowngrade("p256", "ml-dsa-65")).toBe(false);
    expect(isAlgorithmUpgrade("p256", "ml-dsa-65")).toBe(true);
    expect(isAlgorithmUpgrade("ml-dsa-65", "p256")).toBe(false);

    expect(isHybridPqKemGroup("X25519MLKEM768")).toBe(true);
    expect(isHybridPqKemGroup("SecP384r1MLKEM1024")).toBe(true);
    expect(isHybridPqKemGroup("SecP256r1MLKEM768")).toBe(true);
    expect(isHybridPqKemGroup("X25519")).toBe(false);
    expect(isHybridPqKemGroup("prime256v1")).toBe(false);
    expect(isHybridPqKemGroup(undefined)).toBe(false);
  });
});
