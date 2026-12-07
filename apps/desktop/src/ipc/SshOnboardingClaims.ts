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
                if (Exit.isSuccess(exit) && exit.value !== false) {
                  claims.delete(token);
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
    yield* normalized.finish(false);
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
              // The renderer already navigated away while save was in flight; release if possible.
              const released = yield* claim.finish(false);
              claim.saving = false;
              if (released !== false) {
                document?.delete(token);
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
          const released = yield* claim.finish(false);
          claim.saving = false;
          if (released !== false) {
            document?.delete(token);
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
        const finished = yield* claim.finish(Exit.isSuccess(exit) && exit.value);
        claim.saving = false;
        if (finished !== false) {
          document?.delete(token);
        }
      }),
    ),
    Effect.uninterruptible,
  );
});
