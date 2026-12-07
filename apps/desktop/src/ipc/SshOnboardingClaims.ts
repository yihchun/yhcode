import * as Clock from "effect/Clock";
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";

type Renderer = Pick<Electron.WebContents, "on" | "removeListener" | "isDestroyed">;

export type ClaimCatalogWriteResult = boolean | "stored" | "conflict" | "unavailable";

export interface ClaimHandlers {
  readonly finish: (retain: boolean) => Effect.Effect<boolean | void>;
  readonly save?: <E, R>(
    write: Effect.Effect<ClaimCatalogWriteResult, E, R>,
  ) => Effect.Effect<
    { readonly saved: boolean; readonly retryable: boolean; readonly conflict?: boolean },
    E,
    R
  >;
  readonly retryBackoff?: {
    readonly initialDelayMs?: number;
    readonly maxDelayMs?: number;
  };
}

type Claim = {
  readonly finish: (retain: boolean) => Effect.Effect<boolean | void>;
  readonly save?: ClaimHandlers["save"];
  readonly retryInitialDelayMs: number;
  readonly retryMaxDelayMs: number;
  readonly lifecycleGen: number;
  saving: boolean;
  settled: boolean;
  releaseRequested: boolean;
  saveDone: Deferred.Deferred<void> | undefined;
  inFlightFinish: Deferred.Deferred<boolean> | undefined;
};

const ABANDONED_RETRY_INITIAL_DELAY_MS = 25;
const ABANDONED_RETRY_MAX_DELAY_MS = 5_000;

interface RetryClaimEntry {
  readonly claim: Claim;
  document?: Map<string, Claim>;
  token?: string;
  attempts: number;
  nextRetryAtMs: number | undefined;
}

const retryClaims = new Map<Claim, RetryClaimEntry>();
let retryLoopFiber: Fiber.Fiber<void, never> | undefined;
let retryLoopToken: object | undefined;
let stopGeneration = 0;

const startAbandonedRetryLoop = () => {
  if (retryLoopToken !== undefined || retryClaims.size === 0) return;
  const token = {};
  const startStopGen = stopGeneration;
  retryLoopToken = token;
  retryLoopFiber = Effect.runFork(
    Effect.gen(function* () {
      while (retryClaims.size > 0) {
        if (stopGeneration !== startStopGen) break;
        const now = yield* Clock.currentTimeMillis;
        let earliest = Number.POSITIVE_INFINITY;
        for (const entry of retryClaims.values()) {
          if (entry.nextRetryAtMs === undefined) {
            entry.nextRetryAtMs = now + entry.claim.retryInitialDelayMs;
          }
          if (entry.nextRetryAtMs < earliest) earliest = entry.nextRetryAtMs;
        }
        const delayMs = earliest - now;
        if (delayMs > 0) {
          yield* Effect.sleep(Duration.millis(delayMs));
        }
        if (stopGeneration !== startStopGen) break;
        const tickNow = yield* Clock.currentTimeMillis;
        for (const entry of Array.from(retryClaims.values())) {
          if (stopGeneration !== startStopGen) break;
          if (entry.claim.settled || entry.claim.lifecycleGen !== stopGeneration) {
            retryClaims.delete(entry.claim);
            continue;
          }
          if (entry.nextRetryAtMs === undefined || entry.nextRetryAtMs > tickNow) continue;
          if (entry.claim.saving) {
            entry.nextRetryAtMs =
              (yield* Clock.currentTimeMillis) + entry.claim.retryInitialDelayMs;
            continue;
          }
          const deferred = yield* Deferred.make<boolean>();
          let succeeded = false;
          entry.claim.saving = true;
          entry.claim.inFlightFinish = deferred;
          yield* Effect.uninterruptible(
            Effect.gen(function* () {
              const exit = yield* Effect.exit(entry.claim.finish(false));
              succeeded = Exit.isSuccess(exit) && exit.value !== false;
            }).pipe(
              Effect.ensuring(
                Effect.gen(function* () {
                  entry.claim.saving = false;
                  if (entry.claim.inFlightFinish === deferred) {
                    entry.claim.inFlightFinish = undefined;
                  }
                  if (succeeded) {
                    entry.claim.settled = true;
                    retryClaims.delete(entry.claim);
                    if (
                      entry.document !== undefined &&
                      entry.token !== undefined &&
                      entry.document.get(entry.token) === entry.claim
                    ) {
                      entry.document.delete(entry.token);
                    }
                  } else if (entry.claim.lifecycleGen !== stopGeneration) {
                    retryClaims.delete(entry.claim);
                  } else {
                    entry.attempts += 1;
                    const backoffMs = Math.min(
                      entry.claim.retryInitialDelayMs * 2 ** Math.min(entry.attempts - 1, 20),
                      entry.claim.retryMaxDelayMs,
                    );
                    entry.nextRetryAtMs = (yield* Clock.currentTimeMillis) + backoffMs;
                  }
                  yield* Deferred.succeed(deferred, succeeded);
                }),
              ),
            ),
          );
        }
      }
    }).pipe(
      Effect.ensuring(
        Effect.sync(() => {
          if (retryLoopToken === token) {
            retryLoopToken = undefined;
            retryLoopFiber = undefined;
          }
          if (stopGeneration === startStopGen && retryClaims.size > 0) {
            startAbandonedRetryLoop();
          }
        }),
      ),
    ),
  );
};

const enqueueRetryClaim = (claim: Claim, document?: Map<string, Claim>, token?: string) => {
  if (claim.settled || claim.lifecycleGen !== stopGeneration) return;
  const existing = retryClaims.get(claim);
  if (existing !== undefined) {
    if (document === undefined) {
      delete existing.document;
      delete existing.token;
    }
    return;
  }
  retryClaims.set(claim, {
    claim,
    ...(document !== undefined ? { document } : {}),
    ...(token !== undefined ? { token } : {}),
    attempts: 1,
    nextRetryAtMs: undefined,
  });
  startAbandonedRetryLoop();
};

export const stopAbandonedClaims: Effect.Effect<void> = Effect.suspend(() => {
  stopGeneration += 1;
  retryClaims.clear();
  const fiber = retryLoopFiber;
  retryLoopFiber = undefined;
  retryLoopToken = undefined;
  return fiber !== undefined ? Fiber.interrupt(fiber) : Effect.void;
});

const documents = new WeakMap<Renderer, Map<string, Claim>>();

const readInFlightFinish = (claim: Claim): Deferred.Deferred<boolean> | undefined =>
  claim.inFlightFinish;

const runClaimFinish = Effect.fn("desktop.sshOnboarding.runClaimFinish")(function* (
  claim: Claim,
  liveOwnership?: {
    readonly renderer: Renderer;
    readonly document: Map<string, Claim>;
    readonly token: string;
  },
) {
  return yield* Effect.uninterruptibleMask((restore) =>
    Effect.gen(function* () {
      if (claim.settled) return true;
      const existingFinish = readInFlightFinish(claim);
      if (existingFinish !== undefined) {
        return yield* restore(Deferred.await(existingFinish));
      }
      if (claim.saving && claim.saveDone !== undefined) {
        // Explicit release arrived while save() is in flight: mark releaseRequested so save()
        // rolls back even if this caller is interrupted, then await completion.
        claim.releaseRequested = true;
        yield* restore(Deferred.await(claim.saveDone));
        if (claim.settled) return true;
        const afterSaveFinish = readInFlightFinish(claim);
        if (afterSaveFinish !== undefined) {
          return yield* restore(Deferred.await(afterSaveFinish));
        }
      }
      if (claim.saving) return false;
      const deferred = yield* Deferred.make<boolean>();
      let succeeded = false;
      claim.saving = true;
      claim.inFlightFinish = deferred;
      yield* Effect.gen(function* () {
        const exit = yield* Effect.exit(claim.finish(false));
        succeeded = Exit.isSuccess(exit) && exit.value !== false;
      }).pipe(
        Effect.ensuring(
          Effect.gen(function* () {
            claim.saving = false;
            if (claim.inFlightFinish === deferred) {
              claim.inFlightFinish = undefined;
            }
            if (succeeded) {
              claim.settled = true;
              retryClaims.delete(claim);
              if (
                liveOwnership !== undefined &&
                liveOwnership.document.get(liveOwnership.token) === claim
              ) {
                liveOwnership.document.delete(liveOwnership.token);
              }
            } else if (liveOwnership !== undefined) {
              if (
                documents.get(liveOwnership.renderer) !== liveOwnership.document ||
                claim.releaseRequested
              ) {
                liveOwnership.document.delete(liveOwnership.token);
                enqueueRetryClaim(claim);
              } else {
                enqueueRetryClaim(claim, liveOwnership.document, liveOwnership.token);
              }
            } else {
              enqueueRetryClaim(claim);
            }
            yield* Deferred.succeed(deferred, succeeded);
          }),
        ),
      );
      return succeeded;
    }),
  );
});

export function watchDocument(renderer: Renderer) {
  const existing = documents.get(renderer);
  if (existing !== undefined) return existing;
  const claims = new Map<string, Claim>();
  if (renderer.isDestroyed()) return claims;
  documents.set(renderer, claims);

  const abandon = () => {
    documents.delete(renderer);
    renderer.removeListener("did-navigate", abandon);
    renderer.removeListener("render-process-gone", abandon);
    renderer.removeListener("destroyed", abandon);
    for (const [token, claim] of Array.from(claims.entries())) {
      if (claim.settled) {
        claims.delete(token);
        continue;
      }
      if (!claim.saving) {
        claims.delete(token);
        if (claim.lifecycleGen === stopGeneration) {
          Effect.runFork(runClaimFinish(claim));
        }
      }
    }
  };
  // The old main frame can still invoke IPC until a cross-document navigation commits.
  renderer.on("did-navigate", abandon);
  renderer.on("render-process-gone", abandon);
  renderer.on("destroyed", abandon);
  return claims;
}

export const track = Effect.fn("desktop.sshOnboarding.track")(function* (
  renderer: Renderer,
  document: ReturnType<typeof watchDocument>,
  token: string,
  handlers: Claim["finish"] | ClaimHandlers,
) {
  const normalized: ClaimHandlers =
    typeof handlers === "function" ? { finish: handlers } : handlers;
  const claim: Claim = {
    finish: normalized.finish,
    ...(normalized.save !== undefined ? { save: normalized.save } : {}),
    retryInitialDelayMs:
      normalized.retryBackoff?.initialDelayMs ?? ABANDONED_RETRY_INITIAL_DELAY_MS,
    retryMaxDelayMs: normalized.retryBackoff?.maxDelayMs ?? ABANDONED_RETRY_MAX_DELAY_MS,
    lifecycleGen: stopGeneration,
    saving: false,
    settled: false,
    releaseRequested: false,
    saveDone: undefined,
    inFlightFinish: undefined,
  };
  if (documents.get(renderer) !== document) {
    yield* runClaimFinish(claim);
    return;
  }
  document.set(token, claim);
});

export const finish = Effect.fn("desktop.sshOnboarding.finish")(function* (
  renderer: Renderer,
  token: string,
) {
  const document = documents.get(renderer);
  if (document === undefined) return true;
  const claim = document.get(token);
  if (claim === undefined) return true;
  return yield* runClaimFinish(claim, { renderer, document, token });
});

export const save = Effect.fn("desktop.sshOnboarding.save")(function* <E, R>(
  renderer: Renderer,
  token: string,
  write: Effect.Effect<boolean, E, R>,
) {
  const saveDone = yield* Deferred.make<void>();
  const document = documents.get(renderer);
  if (document === undefined) return false;
  const claim = document.get(token);
  if (claim === undefined || claim.saving || claim.settled) return false;
  // A detached document cannot tell whether its write reached disk.
  claim.saving = true;
  claim.saveDone = saveDone;
  if (claim.save !== undefined) {
    const saveClaim = claim.save;
    return yield* Effect.uninterruptible(
      Effect.gen(function* () {
        const exit = yield* Effect.exit(saveClaim(write));
        const detachAndRelease = Effect.gen(function* () {
          claim.saving = false;
          claim.saveDone = undefined;
          document.delete(token);
          yield* Deferred.succeed(saveDone, undefined);
          const released = yield* runClaimFinish(claim);
          if (!released) {
            enqueueRetryClaim(claim);
          }
        });
        if (Exit.isSuccess(exit)) {
          const result = exit.value;
          if (result.retryable) {
            if (documents.get(renderer) !== document || claim.releaseRequested) {
              // The renderer navigated away or requested release while save was in flight:
              // detach and roll back (transferring failures to the main-process retry queue).
              yield* detachAndRelease;
            } else {
              claim.saving = false;
              claim.saveDone = undefined;
              yield* Deferred.succeed(saveDone, undefined);
            }
          } else {
            claim.saving = false;
            claim.saveDone = undefined;
            claim.settled = true;
            retryClaims.delete(claim);
            document.delete(token);
            yield* Deferred.succeed(saveDone, undefined);
          }
          return result.saved;
        }
        if (documents.get(renderer) !== document || claim.releaseRequested) {
          yield* detachAndRelease;
        } else {
          claim.saving = false;
          claim.saveDone = undefined;
          yield* Deferred.succeed(saveDone, undefined);
        }
        return yield* Effect.failCause(exit.cause);
      }),
    );
  }
  return yield* write.pipe(
    Effect.onExit((exit) =>
      Effect.gen(function* () {
        const retain = Exit.isSuccess(exit) && exit.value;
        const releaseExit = yield* Effect.exit(claim.finish(retain));
        claim.saving = false;
        claim.saveDone = undefined;
        if (Exit.isSuccess(releaseExit) && releaseExit.value !== false) {
          claim.settled = true;
          retryClaims.delete(claim);
          document.delete(token);
        } else if (documents.get(renderer) !== document || claim.releaseRequested) {
          document.delete(token);
          if (!retain) {
            enqueueRetryClaim(claim);
          }
        } else if (!retain) {
          enqueueRetryClaim(claim, document, token);
        }
        yield* Deferred.succeed(saveDone, undefined);
      }),
    ),
    Effect.uninterruptible,
  );
});

export const compareAndSet = Effect.fn("desktop.sshOnboarding.compareAndSet")(function* <E, R>(
  renderer: Renderer,
  token: string,
  write: Effect.Effect<"stored" | "conflict" | "unavailable", E, R>,
) {
  const saveDone = yield* Deferred.make<void>();
  const document = documents.get(renderer);
  if (document === undefined) return "unavailable" as const;
  const claim = document.get(token);
  if (claim === undefined || claim.saving || claim.settled) return "unavailable" as const;
  claim.saving = true;
  claim.saveDone = saveDone;
  const detachAndRelease = Effect.gen(function* () {
    claim.saving = false;
    claim.saveDone = undefined;
    document.delete(token);
    yield* Deferred.succeed(saveDone, undefined);
    const released = yield* runClaimFinish(claim);
    if (!released) {
      enqueueRetryClaim(claim);
    }
  });
  if (claim.save !== undefined) {
    const saveClaim = claim.save;
    return yield* Effect.uninterruptible(
      Effect.gen(function* () {
        const exit = yield* Effect.exit(saveClaim(write));
        if (Exit.isSuccess(exit)) {
          const result = exit.value;
          if (result.retryable) {
            if (documents.get(renderer) !== document || claim.releaseRequested) {
              yield* detachAndRelease;
              return "unavailable" as const;
            }
            claim.saving = false;
            claim.saveDone = undefined;
            yield* Deferred.succeed(saveDone, undefined);
            return result.conflict === true ? ("conflict" as const) : ("unavailable" as const);
          }
          claim.saving = false;
          claim.saveDone = undefined;
          claim.settled = true;
          retryClaims.delete(claim);
          document.delete(token);
          yield* Deferred.succeed(saveDone, undefined);
          return result.saved ? ("stored" as const) : ("unavailable" as const);
        }
        if (documents.get(renderer) !== document || claim.releaseRequested) {
          yield* detachAndRelease;
        } else {
          claim.saving = false;
          claim.saveDone = undefined;
          yield* Deferred.succeed(saveDone, undefined);
        }
        return yield* Effect.failCause(exit.cause);
      }),
    );
  }
  return yield* Effect.uninterruptible(
    Effect.gen(function* () {
      const exit = yield* Effect.exit(write);
      if (Exit.isSuccess(exit) && exit.value === "conflict") {
        if (documents.get(renderer) !== document || claim.releaseRequested) {
          yield* detachAndRelease;
          return "unavailable" as const;
        }
        claim.saving = false;
        claim.saveDone = undefined;
        yield* Deferred.succeed(saveDone, undefined);
        return "conflict" as const;
      }
      const retain = Exit.isSuccess(exit) && exit.value === "stored";
      const releaseExit = yield* Effect.exit(claim.finish(retain));
      claim.saving = false;
      claim.saveDone = undefined;
      if (Exit.isSuccess(releaseExit) && releaseExit.value !== false) {
        claim.settled = true;
        retryClaims.delete(claim);
        document.delete(token);
      } else if (documents.get(renderer) !== document || claim.releaseRequested) {
        document.delete(token);
        if (!retain) {
          enqueueRetryClaim(claim);
        }
      } else if (!retain) {
        enqueueRetryClaim(claim, document, token);
      }
      yield* Deferred.succeed(saveDone, undefined);
      if (Exit.isFailure(exit)) {
        return yield* Effect.failCause(exit.cause);
      }
      return exit.value;
    }),
  );
});
