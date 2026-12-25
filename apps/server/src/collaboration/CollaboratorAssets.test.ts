import { AuthSessionId, ProjectId, ThreadId } from "@t3tools/contracts/baseSchemas";
import { CollaboratorId } from "@t3tools/contracts/collaborator";
import * as Option from "effect/Option";
import { expect, it } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Stream from "effect/Stream";

import * as SessionStore from "../auth/SessionStore.ts";
import { assetGrantHolds, assetGrantLost, collaboratorAssetGrant } from "./CollaboratorAssets.ts";
import {
  AttachmentUploadRepository,
  type AttachmentUploadRecord,
} from "../persistence/AttachmentUploads.ts";
import { CollaboratorService } from "./CollaboratorService.ts";
import { uploadTargetAllowed, uploadTargetLost } from "./CollaboratorUploads.ts";
import { collaboratorFileTarget, ThreadAccessService } from "./ThreadAccessService.ts";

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

it.effect("grants a collaborator only host paths inside a shared folder", () =>
  Effect.gen(function* () {
    const grant = (filePath: string, tag: "media-file" | "workspace-file" = "media-file") =>
      collaboratorAssetGrant(
        bob,
        liveSession,
        { _tag: tag, threadId: thread, path: filePath },
        "/work/shared",
      ).pipe(Effect.map(Option.isSome));
    expect(yield* grant("src/a.png")).toBe(true);
    // A markdown image or file preview names its file by its absolute path on the host.
    expect(yield* grant("/work/shared/docs/a.png")).toBe(true);
    expect(yield* grant("/work/shared/index.html", "workspace-file")).toBe(true);
    for (const filePath of [
      "C:\\Users\\owner\\.ssh\\id_rsa",
      "c:/Users/owner/.ssh/id_rsa",
      "\\\\server\\share\\a.png",
      "//server/share/a.png",
      "~/.ssh/id_rsa",
      "/etc/passwd",
      "/work/shared/../../etc/passwd",
      "../outside.png",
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

it("reads an absolute path as one only on the platform it belongs to", () => {
  const target = (file: string, platform: NodeJS.Platform) =>
    collaboratorFileTarget("/work", file, { hostAbsolute: platform });
  expect(target("/work/a.png", "linux")).toBe("/work/a.png");
  expect(target("C:\\work\\a.png", "linux")).toBeUndefined();
  expect(target("C:\\work\\a.png", "win32")).toBe("C:\\work\\a.png");
  expect(target("/work/a.png", "win32")).toBeUndefined();
  expect(target("\\\\server\\share\\a.png", "win32")).toBeUndefined();
  expect(target("C:a.png", "win32")).toBeUndefined();
  expect(collaboratorFileTarget("/work", "/work/a.png")).toBeUndefined();
});

it.effect("a collaborator opens their own pending upload only while they may still send it", () =>
  Effect.gen(function* () {
    const carol = CollaboratorId.make("collab:carol");
    const bobsUpload = "pending-00000000-0000-4000-8000-0000000000b0-png";
    const bobsDraftUpload = "pending-00000000-0000-4000-8000-0000000000b1-png";
    const carolsUpload = "pending-00000000-0000-4000-8000-0000000000c0-png";
    const record = (
      attachmentId: string,
      ownerCollaboratorId: CollaboratorId,
      target: Pick<AttachmentUploadRecord, "targetThreadId" | "targetProjectId">,
    ): AttachmentUploadRecord => ({
      attachmentId,
      ownerCollaboratorId,
      createdAt: "2026-12-05T00:00:00.000Z",
      ...target,
    });
    const records = new Map([
      [bobsUpload, record(bobsUpload, bob, { targetThreadId: thread, targetProjectId: null })],
      [
        bobsDraftUpload,
        record(bobsDraftUpload, bob, {
          targetThreadId: null,
          targetProjectId: ProjectId.make("project:shared"),
        }),
      ],
      [
        carolsUpload,
        record(carolsUpload, carol, { targetThreadId: thread, targetProjectId: null }),
      ],
    ]);
    let writable = true;
    const grant = (attachmentId: string) =>
      collaboratorAssetGrant(bob, liveSession, { _tag: "attachment", attachmentId }, undefined);
    yield* Effect.gen(function* () {
      const own = yield* grant(bobsUpload);
      expect(Option.getOrUndefined(own)?.target).toEqual({
        kind: "pending_upload",
        attachmentId: bobsUpload,
      });
      expect(Option.isSome(yield* grant(bobsDraftUpload))).toBe(true);
      expect(Option.isNone(yield* grant(carolsUpload))).toBe(true);
      expect(yield* assetGrantHolds(Option.getOrThrow(own))).toBe(true);
      // Unshared down to read: the upload can no longer be sent there, so it no longer opens.
      writable = false;
      expect(yield* assetGrantHolds(Option.getOrThrow(own))).toBe(false);
      expect(Option.isNone(yield* grant(bobsUpload))).toBe(true);
    }).pipe(
      Effect.provide(
        Layer.mergeAll(
          Layer.mock(ThreadAccessService)({
            allows: (_actor, _threadId, level) => Effect.succeed(level === "read" || writable),
            canLaunchInProject: () => Effect.succeed(true),
          }),
          Layer.mock(AttachmentUploadRepository)({
            get: (id) => Effect.succeed(Option.fromNullishOr(records.get(id))),
          }),
          Layer.mock(SessionStore.SessionStore)({
            cookieName: "t3_session",
            legacyCookieName: undefined,
            isActive: () => Effect.succeed(true),
          }),
        ),
      ),
    );
  }),
);
