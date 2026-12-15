import * as PlatformNodeCrypto from "@effect/platform-node/NodeCrypto";
import { describe, expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";

import {
  desktopReadinessProof,
  desktopReadinessTlsProof,
  isValidDesktopReadinessProof,
  verifyDesktopReadinessTlsProof,
} from "./desktopReadinessProof.ts";

describe("desktop readiness proof", () => {
  it.effect("is valid only for the launch secret and challenge it was derived from", () =>
    Effect.gen(function* () {
      const proof = yield* desktopReadinessProof("launch-secret", "challenge-1");

      expect(yield* isValidDesktopReadinessProof("launch-secret", "challenge-1", proof)).toBe(true);
      expect(
        yield* isValidDesktopReadinessProof("launch-secret", "challenge-1", `${proof}\n`),
      ).toBe(true);
      expect(yield* isValidDesktopReadinessProof("launch-secret", "challenge-2", proof)).toBe(
        false,
      );
      expect(yield* isValidDesktopReadinessProof("other-secret", "challenge-1", proof)).toBe(false);
      expect(yield* isValidDesktopReadinessProof("launch-secret", "challenge-1", "{}")).toBe(false);
    }).pipe(Effect.provide(PlatformNodeCrypto.layerMac)),
  );

  it.effect("authenticates TLS pins in v2 readiness proof and rejects tampering or downgrade", () =>
    Effect.gen(function* () {
      const pins = [
        { alg: "p256" as const, pin: `sha256:${"A".repeat(43)}` },
        { alg: "ml-dsa-65" as const, pin: `sha256:${"B".repeat(43)}` },
      ];
      const proof = yield* desktopReadinessTlsProof("launch-secret", "challenge-1", pins);
      const body = JSON.stringify({ v: 2, pins, proof });

      const verified = yield* verifyDesktopReadinessTlsProof("launch-secret", "challenge-1", body);
      expect(verified).toEqual(
        Option.some([
          { alg: "ml-dsa-65", pin: `sha256:${"B".repeat(43)}` },
          { alg: "p256", pin: `sha256:${"A".repeat(43)}` },
        ]),
      );

      // Tampering with pins, secret, challenge, or returning legacy v1 proof fails closed.
      const tampered = JSON.stringify({
        v: 2,
        pins: [{ alg: "p256", pin: `sha256:${"C".repeat(43)}` }],
        proof,
      });
      expect(
        Option.isNone(
          yield* verifyDesktopReadinessTlsProof("launch-secret", "challenge-1", tampered),
        ),
      ).toBe(true);
      expect(
        Option.isNone(yield* verifyDesktopReadinessTlsProof("other-secret", "challenge-1", body)),
      ).toBe(true);
      expect(
        Option.isNone(yield* verifyDesktopReadinessTlsProof("launch-secret", "challenge-2", body)),
      ).toBe(true);
      expect(
        Option.isNone(
          yield* verifyDesktopReadinessTlsProof(
            "launch-secret",
            "challenge-1",
            yield* desktopReadinessProof("launch-secret", "challenge-1"),
          ),
        ),
      ).toBe(true);
    }).pipe(Effect.provide(PlatformNodeCrypto.layerMac)),
  );
});
