import { AuthSessionId, CollaboratorId, ThreadId } from "@t3tools/contracts";
import * as Option from "effect/Option";
import { expect, it } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Stream from "effect/Stream";

import * as SessionStore from "../auth/SessionStore.ts";
import { assetGrantHolds, assetGrantLost, collaboratorAssetGrant } from "./CollaboratorAssets.ts";
import { CollaboratorService } from "./CollaboratorService.ts";
import { uploadTargetAllowed, uploadTargetLost } from "./CollaboratorUploads.ts";
import { ThreadAccessService } from "./ThreadAccessService.ts";

const bob = CollaboratorId.make("collab:bob");
const thread = ThreadId.make("thread:shared");
const liveSession = AuthSessionId.make("session:live");
const revokedSession = AuthSessionId.make("session:revoked");

const layer = (revoked: Effect.Effect<void>) =>
  Layer.mergeAll(
    // Bob is a collaborator again with full access: sharing was turned back on.
    Layer.mock(ThreadAccessService)({
      isActive: () => Effect.succeed(true),
      allows: () => Effect.succeed(true),
    }),
    Layer.mock(CollaboratorService)({ subscribeChanges: Effect.succeed(Stream.never) }),
    Layer.mock(SessionStore.SessionStore)({
      cookieName: "t3_session",
      legacyCookieName: undefined,
      isActive: (sessionId) => Effect.succeed(sessionId === liveSession),
      awaitInvalidation: (sessionId) => (sessionId === revokedSession ? Effect.void : revoked),
    }),
  );

it.effect("a collaborator's asset and upload URLs die with the session that minted them", () =>
  Effect.gen(function* () {
    const grant = (sessionId: AuthSessionId) => ({
      collaboratorId: bob,
      sessionId,
      target: { kind: "thread" as const, threadId: thread },
    });
    expect(yield* assetGrantHolds(grant(liveSession))).toBe(true);
    expect(yield* assetGrantHolds(grant(revokedSession))).toBe(false);

    const upload = (sessionId: AuthSessionId) => ({
      collaboratorId: bob,
      sessionId,
      threadId: thread,
    });
    expect(yield* uploadTargetAllowed(upload(liveSession))).toBe(true);
    expect(yield* uploadTargetAllowed(upload(revokedSession))).toBe(false);
  }).pipe(Effect.provide(layer(Effect.never))),
);

it.effect("revoking the minting session stops a collaborator's open download and upload", () =>
  Effect.gen(function* () {
    const revoked = yield* Deferred.make<void>();
    yield* Effect.gen(function* () {
      const download = yield* assetGrantLost({
        collaboratorId: bob,
        sessionId: liveSession,
        target: { kind: "open" },
      }).pipe(Effect.forkScoped);
      const upload = yield* uploadTargetLost({
        collaboratorId: bob,
        sessionId: liveSession,
        threadId: thread,
      }).pipe(Effect.forkScoped);
      yield* Deferred.succeed(revoked, undefined);
      yield* Fiber.join(download);
      yield* Fiber.join(upload);
    }).pipe(Effect.provide(layer(Deferred.await(revoked))));
  }),
);

it.effect("never grants a collaborator a home, absolute or drive path in a shared thread", () =>
  Effect.gen(function* () {
    const grant = (filePath: string, tag: "media-file" | "workspace-file" = "media-file") =>
      collaboratorAssetGrant(
        bob,
        liveSession,
        { _tag: tag, threadId: thread, path: filePath },
        "/work/shared",
      ).pipe(Effect.map(Option.isSome));
    expect(yield* grant("src/a.png")).toBe(true);
    for (const filePath of [
      "C:\\Users\\owner\\.ssh\\id_rsa",
      "c:/Users/owner/.ssh/id_rsa",
      "\\\\server\\share\\a.png",
      "~/.ssh/id_rsa",
      "/etc/passwd",
    ]) {
      expect(yield* grant(filePath)).toBe(false);
      expect(yield* grant(filePath, "workspace-file")).toBe(false);
    }
  }).pipe(
    Effect.provide(
      Layer.mock(ThreadAccessService)({
        allows: () => Effect.succeed(true),
        visibleRootFor: (_id, target) =>
          Effect.succeed(
            target.startsWith("/work/shared/")
              ? Option.some({ projectId: "project:shared" as never, rootPath: "/work/shared" })
              : Option.none(),
          ),
      }),
    ),
  ),
);
