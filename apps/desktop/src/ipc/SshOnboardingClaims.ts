import * as Clock from "effect/Clock";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";

type Renderer = Pick<Electron.WebContents, "on" | "removeListener" | "isDestroyed">;

export interface ClaimHandlers {
  readonly finish: (retain: boolean) => Effect.Effect<boolean | void>;
  readonly save?: <E, R>(
    write: Effect.Effect<boolean, E, R>,
  ) => Effect.Effect<{ readonly saved: boolean; readonly retryable: boolean }, E, R>;
}

type Claim = {
  readonly finish: (retain: boolean) => Effect.Effect<boolean | void>;
  readonly save?: ClaimHandlers["save"];
  saving: boolean;
};

const ABANDONED_RETRY_INITIAL_DELAY_MS = 25;
const ABANDONED_RETRY_MAX_DELAY_MS = 5_000;
const ABANDONED_RETRY_MAX_ATTEMPTS = 20;

interface AbandonedClaimEntry {
  readonly finish: Claim["finish"];
  attempts: number;
  nextRetryAtMs: number;
}

const abandonedClaims = new Set<AbandonedClaimEntry>();
let abandonedRetryRunning = false;

const startAbandonedRetryLoop = () => {
  if (abandonedRetryRunning || abandonedClaims.size === 0) return;
  abandonedRetryRunning = true;
  Effect.runFork(drainAbandonedClaims);
};

const drainAbandonedClaims: Effect.Effect<void> = Effect.gen(function* () {
  while (abandonedClaims.size > 0) {
    const now = yield* Clock.currentTimeMillis;
    let earliest = Number.POSITIVE_INFINITY;
    for (const entry of abandonedClaims) {
      if (entry.nextRetryAtMs < earliest) earliest = entry.nextRetryAtMs;
    }
    const delayMs = earliest - now;
    if (delayMs > 0) {
      yield* Effect.sleep(Duration.millis(delayMs));
    }
    const tickNow = yield* Clock.currentTimeMillis;
    for (const entry of Array.from(abandonedClaims)) {
      if (entry.nextRetryAtMs > tickNow) continue;
      const exit = yield* Effect.exit(entry.finish(false).pipe(Effect.uninterruptible));
      if (Exit.isSuccess(exit) && exit.value !== false) {
        abandonedClaims.delete(entry);
        continue;
      }
      entry.attempts += 1;
      if (entry.attempts >= ABANDONED_RETRY_MAX_ATTEMPTS) {
        abandonedClaims.delete(entry);
        continue;
      }
      const backoffMs = Math.min(
        ABANDONED_RETRY_INITIAL_DELAY_MS * 2 ** (entry.attempts - 1),
        ABANDONED_RETRY_MAX_DELAY_MS,
      );
      entry.nextRetryAtMs = (yield* Clock.currentTimeMillis) + backoffMs;
    }
  }
}).pipe(
  Effect.ensuring(
    Effect.sync(() => {
      abandonedRetryRunning = false;
      if (abandonedClaims.size > 0) {
        startAbandonedRetryLoop();
      }
    }),
  ),
);

const enqueueAbandonedClaim = (finish: Claim["finish"]) => {
  Effect.runFork(
    Clock.currentTimeMillis.pipe(
      Effect.tap((now) =>
        Effect.sync(() => {
          abandonedClaims.add({
            finish,
            attempts: 1,
            nextRetryAtMs: now + ABANDONED_RETRY_INITIAL_DELAY_MS,
          });
          startAbandonedRetryLoop();
        }),
      ),
    ),
  );
};

const documents = new WeakMap<Renderer, Map<string, Claim>>();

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
    for (const [token, claim] of claims) {
      if (!claim.saving) {
        claim.saving = true;
        Effect.runFork(
          claim.finish(false).pipe(
            Effect.onExit((exit) =>
              Effect.sync(() => {
                claim.saving = false;
                claims.delete(token);
                if (!Exit.isSuccess(exit) || exit.value === false) {
                  enqueueAbandonedClaim(claim.finish);
                }
              }),
            ),
            Effect.uninterruptible,
          ),
        );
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
  if (documents.get(renderer) !== document) {
    const exit = yield* Effect.exit(normalized.finish(false).pipe(Effect.uninterruptible));
    if (!Exit.isSuccess(exit) || exit.value === false) {
      enqueueAbandonedClaim(normalized.finish);
    }
    return;
  }
  document.set(token, {
    finish: normalized.finish,
    ...(normalized.save !== undefined ? { save: normalized.save } : {}),
    saving: false,
  });
});

export const finish = Effect.fn("desktop.sshOnboarding.finish")(function* (
  renderer: Renderer,
  token: string,
) {
  const document = documents.get(renderer);
  const claim = document?.get(token);
  if (claim === undefined) return true;
  if (claim.saving) return false;
  claim.saving = true;
  const result = yield* claim.finish(false).pipe(
    Effect.onExit((exit) =>
      Effect.sync(() => {
        claim.saving = false;
        if (Exit.isSuccess(exit) && exit.value !== false) {
          document?.delete(token);
        }
      }),
    ),
    Effect.uninterruptible,
  );
  return result !== false;
});

export const save = Effect.fn("desktop.sshOnboarding.save")(function* <E, R>(
  renderer: Renderer,
  token: string,
  write: Effect.Effect<boolean, E, R>,
) {
  const document = documents.get(renderer);
  const claim = document?.get(token);
  if (claim === undefined || claim.saving) return false;
  // A detached document cannot tell whether its write reached disk.
  claim.saving = true;
  if (claim.save !== undefined) {
    const saveClaim = claim.save;
    return yield* Effect.uninterruptible(
      Effect.gen(function* () {
        const exit = yield* Effect.exit(saveClaim(write));
        if (Exit.isSuccess(exit)) {
          const result = exit.value;
          if (result.retryable) {
            if (documents.get(renderer) !== document) {
              // The renderer navigated away while save was in flight: transfer failed rollbacks to
              // the main-process retry queue so unretained pins cannot linger without an owner.
              const releaseExit = yield* Effect.exit(claim.finish(false));
              claim.saving = false;
              document?.delete(token);
              if (!Exit.isSuccess(releaseExit) || releaseExit.value === false) {
                enqueueAbandonedClaim(claim.finish);
              }
            } else {
              claim.saving = false;
            }
          } else {
            document?.delete(token);
          }
          return result.saved;
        }
        if (documents.get(renderer) !== document) {
          const releaseExit = yield* Effect.exit(claim.finish(false));
          claim.saving = false;
          document?.delete(token);
          if (!Exit.isSuccess(releaseExit) || releaseExit.value === false) {
            enqueueAbandonedClaim(claim.finish);
          }
        } else {
          claim.saving = false;
        }
        return yield* Effect.failCause(exit.cause);
      }),
    );
  }
  return yield* write.pipe(
    Effect.onExit((exit) =>
      Effect.gen(function* () {
        const releaseExit = yield* Effect.exit(claim.finish(Exit.isSuccess(exit) && exit.value));
        claim.saving = false;
        if (Exit.isSuccess(releaseExit) && releaseExit.value !== false) {
          document?.delete(token);
        } else if (documents.get(renderer) !== document) {
          document?.delete(token);
          enqueueAbandonedClaim(claim.finish);
        }
      }),
    ),
    Effect.uninterruptible,
  );
});
