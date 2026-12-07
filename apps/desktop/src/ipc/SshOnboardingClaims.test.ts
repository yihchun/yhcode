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
            return { saved: ok === true || ok === "stored", retryable: false };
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

  it.effect(
    "retries abandoned and detached rollbacks in the main process until rollback succeeds",
    () =>
      Effect.gen(function* () {
        // 1. Renderer navigates away (abandon) while rollback fails twice, then succeeds on 3rd attempt.
        const { renderer: r1, reload: reload1 } = openRenderer();
        const doc1 = Claims.watchDocument(r1);
        const abandonedResolved = yield* Deferred.make<number>();
        let abandonAttempts = 0;
        yield* Claims.track(r1, doc1, "abandoned-retry", {
          finish: () =>
            Effect.gen(function* () {
              abandonAttempts += 1;
              if (abandonAttempts < 3) return false;
              yield* Deferred.succeed(abandonedResolved, abandonAttempts);
              return true;
            }),
        });
        reload1();
        expect(yield* Deferred.await(abandonedResolved)).toBe(3);

        // 2. Renderer navigates away during an in-flight retryable save whose initial rollback fails.
        const { renderer: r2, reload: reload2 } = openRenderer();
        const doc2 = Claims.watchDocument(r2);
        const saveEntered = yield* Deferred.make<void>();
        const releaseSave = yield* Deferred.make<void>();
        const detachedResolved = yield* Deferred.make<number>();
        let detachedAttempts = 0;
        yield* Claims.track(r2, doc2, "detached-save-retry", {
          finish: () =>
            Effect.gen(function* () {
              detachedAttempts += 1;
              if (detachedAttempts < 2) return false;
              yield* Deferred.succeed(detachedResolved, detachedAttempts);
              return true;
            }),
          save: () =>
            Deferred.succeed(saveEntered, undefined).pipe(
              Effect.andThen(Deferred.await(releaseSave)),
              Effect.as({ saved: false, retryable: true }),
            ),
        });
        const saveFiber = yield* Effect.forkChild(
          Claims.save(r2, "detached-save-retry", Effect.succeed(true)),
          { startImmediately: true },
        );
        yield* Deferred.await(saveEntered);
        reload2();
        yield* Deferred.succeed(releaseSave, undefined);
        expect(yield* Fiber.join(saveFiber)).toBe(false);
        expect(yield* Deferred.await(detachedResolved)).toBe(2);
      }),
  );

  it.effect(
    "retries failed explicit finish rollbacks for both detached and live renderers without overlapping",
    () =>
      Effect.gen(function* () {
        // 1. R10-B6a: reload() while explicit finish() is in flight and returns false transfers
        // rollback ownership to the main-process retry queue until rollback succeeds.
        const { renderer: r1, reload: reload1 } = openRenderer();
        const doc1 = Claims.watchDocument(r1);
        const firstFinishEntered = yield* Deferred.make<void>();
        const releaseFirstFinish = yield* Deferred.make<void>();
        const detachedFinishResolved = yield* Deferred.make<number>();
        let r1Attempts = 0;
        yield* Claims.track(r1, doc1, "detached-finish-claim", {
          retryBackoff: { initialDelayMs: 5, maxDelayMs: 10 },
          finish: () =>
            Effect.gen(function* () {
              r1Attempts += 1;
              if (r1Attempts === 1) {
                yield* Deferred.succeed(firstFinishEntered, undefined);
                yield* Deferred.await(releaseFirstFinish);
                return false;
              }
              if (r1Attempts < 3) return false;
              yield* Deferred.succeed(detachedFinishResolved, r1Attempts);
              return true;
            }),
        });
        const finishFiber = yield* Effect.forkChild(Claims.finish(r1, "detached-finish-claim"), {
          startImmediately: true,
        });
        yield* Deferred.await(firstFinishEntered);
        reload1();
        yield* Deferred.succeed(releaseFirstFinish, undefined);
        expect(yield* Fiber.join(finishFiber)).toBe(false);
        expect(yield* Deferred.await(detachedFinishResolved)).toBe(3);

        // 2. R10-B6b: failed finish() on a LIVE renderer returns false and schedules background
        // retry; a concurrent explicit retry joins the in-flight background attempt without
        // overlapping and both document + retry queue clean up once it succeeds.
        const { renderer: r2 } = openRenderer();
        const doc2 = Claims.watchDocument(r2);
        const bgAttemptEntered = yield* Deferred.make<void>();
        const releaseBgAttempt = yield* Deferred.make<void>();
        let r2Attempts = 0;
        let activeCalls = 0;
        let maxConcurrentCalls = 0;
        yield* Claims.track(r2, doc2, "live-finish-claim", {
          retryBackoff: { initialDelayMs: 5, maxDelayMs: 10 },
          finish: () =>
            Effect.gen(function* () {
              r2Attempts += 1;
              activeCalls += 1;
              maxConcurrentCalls = Math.max(maxConcurrentCalls, activeCalls);
              if (r2Attempts === 1) {
                activeCalls -= 1;
                return false;
              }
              yield* Deferred.succeed(bgAttemptEntered, undefined);
              yield* Deferred.await(releaseBgAttempt);
              activeCalls -= 1;
              return true;
            }),
        });
        expect(yield* Claims.finish(r2, "live-finish-claim")).toBe(false);
        // Wait for the background retry to start attempt #2.
        yield* Deferred.await(bgAttemptEntered);
        // Explicit retry while background retry is in flight MUST NOT overlap and MUST observe true.
        const concurrentRetry = yield* Effect.forkChild(Claims.finish(r2, "live-finish-claim"), {
          startImmediately: true,
        });
        yield* Deferred.succeed(releaseBgAttempt, undefined);
        expect(yield* Fiber.join(concurrentRetry)).toBe(true);
        expect(maxConcurrentCalls).toBe(1);
        expect(r2Attempts).toBe(2);
        // Once settled, subsequent explicit finish is a clean no-op.
        expect(yield* Claims.finish(r2, "live-finish-claim")).toBe(true);
        expect(r2Attempts).toBe(2);
      }),
  );

  it.effect(
    "retries abandoned rollbacks past 20 attempts until resolved and halts cleanly on shutdown",
    () =>
      Effect.gen(function* () {
        // 1. R10-B7: must NOT drop an unresolved abandoned claim after 20 attempts.
        const { renderer: r1, reload: reload1 } = openRenderer();
        const doc1 = Claims.watchDocument(r1);
        const resolvedPastCap = yield* Deferred.make<number>();
        let attempts = 0;
        yield* Claims.track(r1, doc1, "past-20-claim", {
          retryBackoff: { initialDelayMs: 1, maxDelayMs: 2 },
          finish: () =>
            Effect.gen(function* () {
              attempts += 1;
              if (attempts < 25) return false;
              yield* Deferred.succeed(resolvedPastCap, attempts);
              return true;
            }),
        });
        reload1();
        expect(yield* Deferred.await(resolvedPastCap)).toBe(25);

        // 2. stopAbandonedClaims interrupts the infinite retry loop cleanly for app shutdown.
        const { renderer: r2, reload: reload2 } = openRenderer();
        const doc2 = Claims.watchDocument(r2);
        const secondAttemptSeen = yield* Deferred.make<void>();
        let shutdownAttempts = 0;
        yield* Claims.track(r2, doc2, "shutdown-stop-claim", {
          retryBackoff: { initialDelayMs: 5, maxDelayMs: 10 },
          finish: () =>
            Effect.gen(function* () {
              shutdownAttempts += 1;
              if (shutdownAttempts >= 2) {
                yield* Deferred.succeed(secondAttemptSeen, undefined);
              }
              return false;
            }),
        });
        reload2();
        yield* Deferred.await(secondAttemptSeen);
        yield* Claims.stopAbandonedClaims;
        expect(shutdownAttempts).toBeGreaterThanOrEqual(2);
      }),
  );

  it.effect(
    "R11-B6: honors finish called during in-flight retryable save and prevents post-shutdown retry restart",
    () =>
      Effect.gen(function* () {
        // 1. Explicit finish() while save() is in flight and save() returns retryable: true ->
        // finish() awaits save completion, triggers rollback, and retries until rollback succeeds.
        const { renderer: r1 } = openRenderer();
        const doc1 = Claims.watchDocument(r1);
        const save1Entered = yield* Deferred.make<void>();
        const releaseSave1 = yield* Deferred.make<void>();
        const rollback1Resolved = yield* Deferred.make<number>();
        let rollback1Attempts = 0;
        yield* Claims.track(r1, doc1, "finish-during-save", {
          retryBackoff: { initialDelayMs: 5, maxDelayMs: 10 },
          finish: () =>
            Effect.gen(function* () {
              rollback1Attempts += 1;
              if (rollback1Attempts < 2) return false;
              yield* Deferred.succeed(rollback1Resolved, rollback1Attempts);
              return true;
            }),
          save: () =>
            Deferred.succeed(save1Entered, undefined).pipe(
              Effect.andThen(Deferred.await(releaseSave1)),
              Effect.as({ saved: false, retryable: true }),
            ),
        });
        const saveFiber1 = yield* Effect.forkChild(
          Claims.save(r1, "finish-during-save", Effect.succeed(true)),
          { startImmediately: true },
        );
        yield* Deferred.await(save1Entered);
        const finishFiber1 = yield* Effect.forkChild(Claims.finish(r1, "finish-during-save"), {
          startImmediately: true,
        });
        // Yield once so finishFiber1 registers releaseRequested before save1 completes.
        yield* Effect.yieldNow;
        yield* Deferred.succeed(releaseSave1, undefined);
        expect(yield* Fiber.join(saveFiber1)).toBe(false);
        expect(yield* Fiber.join(finishFiber1)).toBe(false);
        expect(yield* Deferred.await(rollback1Resolved)).toBe(2);
        // Claim is detached and settled.
        expect(yield* Claims.finish(r1, "finish-during-save")).toBe(true);
        expect(rollback1Attempts).toBe(2);

        // 2. If finish() is interrupted while waiting on in-flight save(), save() still rolls back.
        const { renderer: r2 } = openRenderer();
        const doc2 = Claims.watchDocument(r2);
        const save2Entered = yield* Deferred.make<void>();
        const releaseSave2 = yield* Deferred.make<void>();
        const rollback2Called = yield* Deferred.make<void>();
        yield* Claims.track(r2, doc2, "interrupted-finish-during-save", {
          finish: () => Deferred.succeed(rollback2Called, undefined).pipe(Effect.as(true)),
          save: () =>
            Deferred.succeed(save2Entered, undefined).pipe(
              Effect.andThen(Deferred.await(releaseSave2)),
              Effect.as({ saved: false, retryable: true }),
            ),
        });
        const saveFiber2 = yield* Effect.forkChild(
          Claims.save(r2, "interrupted-finish-during-save", Effect.succeed(true)),
          { startImmediately: true },
        );
        yield* Deferred.await(save2Entered);
        const finishFiber2 = yield* Effect.forkChild(
          Claims.finish(r2, "interrupted-finish-during-save"),
          { startImmediately: true },
        );
        yield* Effect.yieldNow;
        yield* Fiber.interrupt(finishFiber2);
        yield* Deferred.succeed(releaseSave2, undefined);
        expect(yield* Fiber.join(saveFiber2)).toBe(false);
        yield* Deferred.await(rollback2Called);

        // 3. stopAbandonedClaims called while runClaimFinish is in flight MUST NOT allow that
        // in-flight claim to spawn a new retry loop after stopAbandonedClaims completes.
        const { renderer: r3 } = openRenderer();
        const doc3 = Claims.watchDocument(r3);
        const finish3Entered = yield* Deferred.make<void>();
        const releaseFinish3 = yield* Deferred.make<void>();
        let r3Attempts = 0;
        yield* Claims.track(r3, doc3, "stop-while-finish-in-flight", {
          retryBackoff: { initialDelayMs: 5, maxDelayMs: 10 },
          finish: () =>
            Effect.gen(function* () {
              r3Attempts += 1;
              if (r3Attempts === 1) {
                yield* Deferred.succeed(finish3Entered, undefined);
                yield* Deferred.await(releaseFinish3);
              }
              return false;
            }),
        });
        const finishFiber3 = yield* Effect.forkChild(
          Claims.finish(r3, "stop-while-finish-in-flight"),
          { startImmediately: true },
        );
        yield* Deferred.await(finish3Entered);
        yield* Claims.stopAbandonedClaims;
        yield* Deferred.succeed(releaseFinish3, undefined);
        expect(yield* Fiber.join(finishFiber3)).toBe(false);
        // Track a brand-new post-shutdown claim whose first retry finishes after >15ms;
        // verify the pre-shutdown claim was NEVER retried a second time.
        const { renderer: r4, reload: reload4 } = openRenderer();
        const doc4 = Claims.watchDocument(r4);
        const postStopResolved = yield* Deferred.make<void>();
        let r4Attempts = 0;
        yield* Claims.track(r4, doc4, "post-stop-canary", {
          retryBackoff: { initialDelayMs: 20, maxDelayMs: 20 },
          finish: () =>
            Effect.gen(function* () {
              r4Attempts += 1;
              if (r4Attempts < 2) return false;
              yield* Deferred.succeed(postStopResolved, undefined);
              return true;
            }),
        });
        reload4();
        yield* Deferred.await(postStopResolved);
        expect(r3Attempts).toBe(1);
      }),
  );

  it.effect(
    "R15-B1: compareAndSet preserves both SSH and pinned-TLS claims across CAS conflicts until retry stores or renderer abandons",
    () =>
      Effect.gen(function* () {
        // 1. Plain SSH claim (finish only): conflict does NOT finish/tear down tunnel; retry stores and retains.
        const { renderer: rSsh } = openRenderer();
        const docSsh = Claims.watchDocument(rSsh);
        const sshFinishes: Array<boolean> = [];
        yield* Claims.track(rSsh, docSsh, "ssh-cas-claim", (retain) =>
          Effect.sync(() => {
            sshFinishes.push(retain);
            return true;
          }),
        );
        expect(
          yield* Claims.compareAndSet(rSsh, "ssh-cas-claim", Effect.succeed("conflict" as const)),
        ).toBe("conflict");
        expect(sshFinishes).toEqual([]);
        expect(
          yield* Claims.compareAndSet(rSsh, "ssh-cas-claim", Effect.succeed("stored" as const)),
        ).toBe("stored");
        expect(sshFinishes).toEqual([true]);

        // 2. Pinned-TLS claim (save handler): conflict keeps claim alive; retry stores and settles.
        const { renderer: rTls } = openRenderer();
        const docTls = Claims.watchDocument(rTls);
        const tlsFinishes: Array<boolean> = [];
        yield* Claims.track(rTls, docTls, "tls-cas-claim", {
          finish: (retain) =>
            Effect.sync(() => {
              tlsFinishes.push(retain);
              return true;
            }),
          save: (write) =>
            write.pipe(
              Effect.map((outcome) =>
                outcome === "conflict"
                  ? { saved: false, retryable: true, conflict: true }
                  : { saved: outcome === "stored" || outcome === true, retryable: false },
              ),
            ),
        });
        expect(
          yield* Claims.compareAndSet(rTls, "tls-cas-claim", Effect.succeed("conflict" as const)),
        ).toBe("conflict");
        expect(tlsFinishes).toEqual([]);
        expect(
          yield* Claims.compareAndSet(rTls, "tls-cas-claim", Effect.succeed("stored" as const)),
        ).toBe("stored");
        expect(tlsFinishes).toEqual([]);

        // 3. Renderer navigating away after a conflict still abandons and rolls back the preserved claim.
        const { renderer: rAbandon, reload: reloadAbandon } = openRenderer();
        const docAbandon = Claims.watchDocument(rAbandon);
        const abandoned = yield* Deferred.make<boolean>();
        yield* Claims.track(rAbandon, docAbandon, "ssh-cas-abandon", (retain) =>
          Deferred.succeed(abandoned, retain).pipe(Effect.as(true)),
        );
        expect(
          yield* Claims.compareAndSet(
            rAbandon,
            "ssh-cas-abandon",
            Effect.succeed("conflict" as const),
          ),
        ).toBe("conflict");
        reloadAbandon();
        expect(yield* Deferred.await(abandoned)).toBe(false);
      }),
  );
});
