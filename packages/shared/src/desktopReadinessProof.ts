import {
  ServerTlsPinInfo,
  TLS_IDENTITY_ALGORITHM_PRIORITY,
  type ServerTlsPinInfo as ServerTlsPinInfoValue,
} from "@t3tools/contracts/auth";
import * as Mac from "effect/crypto/Mac";
import * as Effect from "effect/Effect";
import * as Hex from "effect/encoding/Hex";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";

/** Where a backend launched without a control channel proves which launch it belongs to. */
export const DESKTOP_READINESS_PROOF_PATH = "/.well-known/t3/desktop-readiness";
export const DESKTOP_READINESS_CHALLENGE_PARAM = "challenge";
export const DESKTOP_READINESS_TLS_PARAM = "tls";
export const DESKTOP_READINESS_CHALLENGE_MAX_LENGTH = 128;

const PIN_PATTERN = /^sha256:[A-Za-z0-9_-]{43}$/;

const DesktopReadinessTlsProofPayload = Schema.Struct({
  v: Schema.Literal(2),
  pins: Schema.Array(ServerTlsPinInfo),
  proof: Schema.String,
});
const decodeDesktopReadinessTlsProofPayload = Schema.decodeUnknownOption(
  Schema.fromJsonString(DesktopReadinessTlsProofPayload),
);

const utf8 = (value: string) => new TextEncoder().encode(value);

function canonicalizeReadinessTlsPins(
  pins: ReadonlyArray<ServerTlsPinInfoValue>,
): ReadonlyArray<ServerTlsPinInfoValue> | null {
  if (pins.length === 0) return null;
  const byAlg = new Map<ServerTlsPinInfoValue["alg"], ServerTlsPinInfoValue>();
  for (const entry of pins) {
    if (!PIN_PATTERN.test(entry.pin) || byAlg.has(entry.alg)) {
      return null;
    }
    byAlg.set(entry.alg, entry);
  }
  const ordered: Array<ServerTlsPinInfoValue> = [];
  for (const alg of TLS_IDENTITY_ALGORITHM_PRIORITY) {
    const entry = byAlg.get(alg);
    if (entry !== undefined) {
      ordered.push(entry);
    }
  }
  return ordered.length === pins.length ? ordered : null;
}

function serializeCanonicalReadinessPins(pins: ReadonlyArray<ServerTlsPinInfoValue>): string {
  return pins.map((entry) => `${entry.alg}:${entry.pin}`).join(",");
}

export const desktopReadinessProof = Effect.fn("desktopReadinessProof.derive")(function* (
  secret: string,
  challenge: string,
) {
  const mac = yield* Mac.Mac;
  const key = yield* Mac.key(Mac.hmacSha256, utf8(secret));
  return Hex.encode(yield* mac.sign(key, utf8(`t3-desktop-readiness:${challenge}`)));
}, Effect.orDie);

export const isValidDesktopReadinessProof = Effect.fn("desktopReadinessProof.isValid")(function* (
  secret: string,
  challenge: string,
  proof: string,
) {
  return Mac.timingSafeEqual(
    utf8(yield* desktopReadinessProof(secret, challenge)),
    utf8(proof.trim()),
  );
});

export const desktopReadinessTlsProof = Effect.fn("desktopReadinessProof.deriveTls")(function* (
  secret: string,
  challenge: string,
  pins: ReadonlyArray<ServerTlsPinInfoValue>,
) {
  const canonical = canonicalizeReadinessTlsPins(pins);
  if (canonical === null) {
    return yield* Effect.die("desktopReadinessTlsProof requires valid non-empty TLS pins");
  }
  const mac = yield* Mac.Mac;
  const key = yield* Mac.key(Mac.hmacSha256, utf8(secret));
  const payload = `t3-desktop-readiness-v2:${challenge}:${serializeCanonicalReadinessPins(canonical)}`;
  return Hex.encode(yield* mac.sign(key, utf8(payload)));
}, Effect.orDie);

export const verifyDesktopReadinessTlsProof = Effect.fn("desktopReadinessProof.verifyTls")(
  function* (secret: string, challenge: string, body: string) {
    const decoded = decodeDesktopReadinessTlsProofPayload(body);
    if (Option.isNone(decoded)) {
      return Option.none<ReadonlyArray<ServerTlsPinInfoValue>>();
    }
    const canonical = canonicalizeReadinessTlsPins(decoded.value.pins);
    if (canonical === null) {
      return Option.none<ReadonlyArray<ServerTlsPinInfoValue>>();
    }
    const expected = yield* desktopReadinessTlsProof(secret, challenge, canonical);
    if (!Mac.timingSafeEqual(utf8(expected), utf8(decoded.value.proof.trim()))) {
      return Option.none<ReadonlyArray<ServerTlsPinInfoValue>>();
    }
    return Option.some(canonical);
  },
);
