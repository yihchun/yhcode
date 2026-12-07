import * as NodeEvents from "node:events";
import { describe, expect, it } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";

import * as Claims from "./SshOnboardingClaims.ts";

function openRenderer() {
  const events = new NodeEvents.EventEmitter();
  const renderer = Object.assign(events, {
    isDestroyed: () => false,
  }) as unknown as Parameters<typeof Claims.watchDocument>[0];
  return {
    renderer,
    startReload: () =>
      events.emit("did-start-navigation", { isMainFrame: true, isSameDocument: false }),
    reload: () => events.emit("did-navigate"),
  };
}

describe("desktop SSH onboarding claims", () => {
  it.effect.each(["before", "after"] as const)(
    "releases the claim when setup completes %s a reload",
    (order) =>
      Effect.gen(function* () {
        const { renderer, reload } = openRenderer();
        const document = Claims.watchDocument(renderer);
        const settled = yield* Deferred.make<boolean>();
        const track = Claims.track(renderer, document, "claim", (retain) =>
          Deferred.succeed(settled, retain).pipe(Effect.asVoid),
        );
        if (order === "before") yield* track;
        reload();
        if (order === "after") yield* track;
        expect(yield* Deferred.await(settled)).toBe(false);
      }),
  );

  it.effect.each([true])("settles an in-flight write after reload with %s", (stored) =>
    Effect.gen(function* () {
      const { renderer, reload } = openRenderer();
      const document = Claims.watchDocument(renderer);
      const settled = yield* Deferred.make<boolean>();
      yield* Claims.track(renderer, document, "claim", (retain) =>
        Deferred.succeed(settled, retain).pipe(Effect.asVoid),
      );
      const started = yield* Deferred.make<void>();
      const result = yield* Deferred.make<boolean>();
      const write = yield* Effect.forkChild(
        Claims.save(
          renderer,
          "claim",
          Deferred.succeed(started, undefined).pipe(Effect.andThen(Deferred.await(result))),
        ),
      );

      yield* Deferred.await(started);
      reload();
      expect(yield* Deferred.isDone(settled)).toBe(false);
      yield* Deferred.succeed(result, stored);
      expect(yield* Fiber.join(write)).toBe(stored);
      expect(yield* Deferred.await(settled)).toBe(stored);
    }),
  );

  it.effect("preserves claim ownership on retryable save and failed rollback", () =>
    Effect.gen(function* () {
      const { renderer } = openRenderer();
      const document = Claims.watchDocument(renderer);
      let saveAttempts = 0;
      let writeCalls = 0;
      yield* Claims.track(renderer, document, "retry-claim", {
        finish: () => Effect.succeed(true),
        save: (write) =>
          Effect.gen(function* () {
            saveAttempts += 1;
            if (saveAttempts === 1) {
              return { saved: false, retryable: true };
            }
            const ok = yield* write;
            return { saved: ok, retryable: false };
          }),
      });

      const writeCatalog = Effect.sync(() => {
        writeCalls += 1;
        return true;
      });
      expect(yield* Claims.save(renderer, "retry-claim", writeCatalog)).toBe(false);
      expect(writeCalls).toBe(0);
      expect(yield* Claims.save(renderer, "retry-claim", writeCatalog)).toBe(true);
      expect(writeCalls).toBe(1);
      // Claim is deleted once finalized non-retryably.
      expect(yield* Claims.save(renderer, "retry-claim", writeCatalog)).toBe(false);
      expect(writeCalls).toBe(1);

      let finishAttempts = 0;
      yield* Claims.track(renderer, document, "rollback-claim", {
        finish: () =>
          Effect.sync(() => {
            finishAttempts += 1;
            return finishAttempts >= 2;
          }),
      });
      expect(yield* Claims.finish(renderer, "rollback-claim")).toBe(false);
      expect(yield* Claims.finish(renderer, "rollback-claim")).toBe(true);
      expect(finishAttempts).toBe(2);
      // Subsequent finish is a no-op once removed.
      expect(yield* Claims.finish(renderer, "rollback-claim")).toBe(true);
      expect(finishAttempts).toBe(2);

      let staleWriteCalls = 0;
      yield* Claims.track(renderer, document, "stale-claim", {
        finish: () => Effect.succeed(true),
        save: () => Effect.succeed({ saved: false, retryable: false }),
      });
      expect(
        yield* Claims.save(
          renderer,
          "stale-claim",
          Effect.sync(() => {
            staleWriteCalls += 1;
            return true;
          }),
        ),
      ).toBe(false);
      expect(staleWriteCalls).toBe(0);
    }),
  );
});
