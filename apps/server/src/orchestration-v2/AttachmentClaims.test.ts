import * as DocumentText from "../provider/DocumentText.ts";
// oxlint-disable effecttsgo/node-builtin-import -- seeds and lists attachment files synchronously to assert what a claim keeps
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";

import * as NodeServices from "@effect/platform-node/NodeServices";
import { describe, expect, it } from "@effect/vitest";
import {
  ChatAttachmentId,
  CollaboratorId,
  ProjectId,
  ThreadId,
  type ChatAttachment,
} from "@t3tools/contracts";
import * as Option from "effect/Option";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";

import {
  createPendingAttachmentId,
  parseThreadSegmentFromAttachmentId,
} from "../attachmentStore.ts";
import { CommandAccessActor } from "../collaboration/CommandAccessActor.ts";
import { extractedTextPath } from "../attachmentPaths.ts";
import * as ServerConfig from "../config.ts";
import * as AttachmentUploads from "../persistence/AttachmentUploads.ts";
import * as SqlitePersistence from "../persistence/Sqlite.ts";
import {
  attachmentIsPendingUpload,
  claimPendingAttachments,
  forgetAcceptedUploads,
  releaseClaimedAttachments,
} from "./AttachmentClaims.ts";

const layerTest = Layer.mergeAll(NodeServices.layer).pipe(
  Layer.provideMerge(ServerConfig.layerTest(process.cwd(), { prefix: "t3-attachment-claims-" })),
  Layer.provideMerge(DocumentText.layer.pipe(Layer.provideMerge(NodeServices.layer))),
);

const stagePendingUpload = Effect.fn("test.stagePendingUpload")(function* (input: {
  readonly name: string;
  readonly bytes: Uint8Array;
  readonly mimeType: string;
}) {
  const config = yield* ServerConfig.ServerConfig;
  const pendingId = createPendingAttachmentId();
  const attachment: ChatAttachment = {
    type: "image",
    id: ChatAttachmentId.make(pendingId!),
    name: input.name,
    mimeType: input.mimeType,
    sizeBytes: input.bytes.byteLength,
  };
  yield* Effect.sync(() => {
    NodeFS.mkdirSync(config.attachmentsDir, { recursive: true });
    NodeFS.writeFileSync(NodePath.join(config.attachmentsDir, `${pendingId}.png`), input.bytes);
  });
  return attachment;
});

describe("AttachmentClaims", () => {
  it.effect("copies a pending document's extraction without parsing it again", () =>
    Effect.gen(function* () {
      const config = yield* ServerConfig.ServerConfig;
      const pendingId = createPendingAttachmentId("docx");
      const path = NodePath.join(config.attachmentsDir, pendingId + ".docx");
      NodeFS.writeFileSync(path, "invalid document");
      NodeFS.writeFileSync(extractedTextPath(path), "North calibration: 946");
      const claimed = yield* claimPendingAttachments({
        threadId: "thread-document",
        attachments: [
          {
            type: "file",
            id: ChatAttachmentId.make(pendingId),
            name: "calibration.docx",
            mimeType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            sizeBytes: 16,
          },
        ],
      });
      expect(claimed.claimedPaths).toHaveLength(2);
      expect(NodeFS.readFileSync(claimed.claimedPaths[1]!, "utf8")).toBe("North calibration: 946");
      const documents = yield* DocumentText.DocumentText;
      expect(yield* documents.ensure(claimed.claimedPaths[0]!)).toBe(claimed.claimedPaths[1]);
      yield* releaseClaimedAttachments(claimed.claimedPaths);
      expect(NodeFS.existsSync(claimed.claimedPaths[1]!)).toBe(false);
      expect(NodeFS.existsSync(extractedTextPath(path))).toBe(true);
    }).pipe(Effect.provide(layerTest)),
  );

  it.effect("rejects oversized image batches before copying a pending upload", () =>
    Effect.gen(function* () {
      const pending = yield* stagePendingUpload({
        name: "pending.png",
        bytes: new Uint8Array([1]),
        mimeType: "image/png",
      });
      const images: ChatAttachment[] = Array.from({ length: 9 }, (_, index) => ({
        type: "image",
        id: ChatAttachmentId.make(`existing-image-${index}`),
        name: `${index}.png`,
        mimeType: "image/png",
        sizeBytes: 10 * 1024 * 1024,
      }));
      const result = yield* Effect.exit(
        claimPendingAttachments({
          threadId: "thread-image-budget",
          attachments: [pending, ...images],
        }),
      );
      expect(result._tag).toBe("Failure");
      if (result._tag === "Failure") expect(String(result.cause)).toContain("80 MiB");
      const config = yield* ServerConfig.ServerConfig;
      expect(NodeFS.readdirSync(config.attachmentsDir)).toHaveLength(1);
    }).pipe(Effect.provide(layerTest)),
  );

  it.effect("claims a pending upload into the thread store and rewrites the id", () =>
    Effect.gen(function* () {
      const pending = yield* stagePendingUpload({
        name: "screenshot.png",
        bytes: new Uint8Array([1, 2, 3, 4]),
        mimeType: "image/png",
      });
      const config = yield* ServerConfig.ServerConfig;

      const claimed = yield* claimPendingAttachments({
        threadId: "thread-claims-1",
        attachments: [pending],
      });

      expect(claimed.attachments).toHaveLength(1);
      const attachment = claimed.attachments[0]!;
      expect(attachmentIsPendingUpload(attachment)).toBe(false);
      expect(parseThreadSegmentFromAttachmentId(attachment.id)).toBe("thread-claims-1");
      expect(claimed.claimedPaths).toHaveLength(1);
      expect(NodeFS.existsSync(claimed.claimedPaths[0]!)).toBe(true);
      const pendingFiles = NodeFS.readdirSync(config.attachmentsDir).filter((entry) =>
        entry.startsWith("pending-"),
      );
      expect(pendingFiles).toHaveLength(1);
    }).pipe(Effect.provide(layerTest)),
  );

  it.effect(
    "refreshes extracted RTF text when claiming a pending upload from before the update",
    () =>
      Effect.gen(function* () {
        const { attachmentsDir } = yield* ServerConfig.ServerConfig;
        const id = ChatAttachmentId.make(createPendingAttachmentId("rtf"));
        const path = NodePath.join(attachmentsDir, `${id}.rtf`);
        const source = String.raw`{\rtf1\ansi{\fonttbl{\f0\cpg21866 KOI8;}{\f1\cpg28605 Arial;}}\f0 \'a6\'a7 \f1 49 \'a4 {\field{\*\fldinst MACROBUTTON None n\u228\'e4me}}}`;
        NodeFS.mkdirSync(attachmentsDir, { recursive: true });
        NodeFS.writeFileSync(path, source);
        NodeFS.writeFileSync(`${path}.txt`, "¦§ 49 ¤");
        NodeFS.writeFileSync(NodePath.join(attachmentsDir, `${id}.rtf-v2.txt`), "ії 49 ¤");
        NodeFS.writeFileSync(NodePath.join(attachmentsDir, `${id}.rtf-v3.txt`), "ії 49 € ");
        NodeFS.writeFileSync(NodePath.join(attachmentsDir, `${id}.rtf-v4.txt`), "ії 49 € ");
        NodeFS.writeFileSync(NodePath.join(attachmentsDir, `${id}.rtf-v5.txt`), "stale\tcolumn");

        const claimed = yield* claimPendingAttachments({
          threadId: "thread-claims-rtf",
          attachments: [
            {
              type: "file",
              id,
              name: "legacy.rtf",
              mimeType: "application/rtf",
              sizeBytes: source.length,
            },
          ],
        });

        expect(claimed.claimedPaths).toHaveLength(2);
        expect(NodeFS.readFileSync(claimed.claimedPaths[1]!, "utf8")).toBe("ії 49 € näme");
      }).pipe(Effect.provide(layerTest)),
  );

  it.effect("rejects a size mismatch and cleans up earlier claims from the batch", () =>
    Effect.gen(function* () {
      const good = yield* stagePendingUpload({
        name: "one.png",
        bytes: new Uint8Array([1, 2, 3, 4]),
        mimeType: "image/png",
      });
      const staged = yield* stagePendingUpload({
        name: "two.png",
        bytes: new Uint8Array([1, 2, 3, 4]),
        mimeType: "image/png",
      });
      const mismatched = { ...staged, sizeBytes: 999 };
      const config = yield* ServerConfig.ServerConfig;

      const result = yield* Effect.exit(
        claimPendingAttachments({
          threadId: "thread-claims-4",
          attachments: [good, mismatched],
        }),
      );

      expect(result._tag).toBe("Failure");
      if (result._tag === "Failure") {
        const error = result.cause;
        expect(String(error)).toContain("stored size does not match");
      }
      const claimedFiles = NodeFS.readdirSync(config.attachmentsDir).filter((entry) =>
        entry.startsWith("thread-claims-4-"),
      );
      expect(claimedFiles).toHaveLength(0);
    }).pipe(Effect.provide(layerTest)),
  );

  it.effect("rejects duplicate attachment ids before copying anything", () =>
    Effect.gen(function* () {
      const pending = yield* stagePendingUpload({
        name: "dupe.png",
        bytes: new Uint8Array([5, 5, 5]),
        mimeType: "image/png",
      });
      const config = yield* ServerConfig.ServerConfig;

      const result = yield* Effect.exit(
        claimPendingAttachments({
          threadId: "thread-claims-dupe",
          attachments: [pending, pending],
        }),
      );

      expect(result._tag).toBe("Failure");
      if (result._tag === "Failure") {
        expect(String(result.cause)).toContain("Duplicate attachment ids");
      }
      expect(
        NodeFS.readdirSync(config.attachmentsDir).filter((entry) =>
          entry.startsWith("thread-claims-dupe-"),
        ),
      ).toHaveLength(0);
      expect(
        NodeFS.readdirSync(config.attachmentsDir).filter((entry) => entry.startsWith("pending-")),
      ).toHaveLength(1);
    }).pipe(Effect.provide(layerTest)),
  );

  it.effect("rolls back a copy that finishes after the claim is interrupted", () =>
    Effect.gen(function* () {
      const pending = yield* stagePendingUpload({
        name: "interrupt.png",
        bytes: new Uint8Array([7, 7, 7]),
        mimeType: "image/png",
      });
      const config = yield* ServerConfig.ServerConfig;
      const fileSystem = yield* FileSystem.FileSystem;

      const copyArgs = yield* Deferred.make<readonly [string, string]>();
      const copyDone = yield* Deferred.make<void>();
      // fs.copyFile cannot be cancelled; its separate writer must finish after the awaiting effect is interrupted.
      const gatedFileSystem = Object.create(fileSystem, {
        copyFile: {
          value: (from: string, to: string) =>
            Deferred.succeed(copyArgs, [from, to] as const).pipe(
              Effect.andThen(Deferred.await(copyDone)),
            ),
        },
      }) as FileSystem.FileSystem;

      const claimFiber = yield* claimPendingAttachments({
        threadId: "thread-claims-interrupt",
        attachments: [pending],
      }).pipe(Effect.provideService(FileSystem.FileSystem, gatedFileSystem), Effect.forkChild);

      const [sourcePath, claimedPath] = yield* Deferred.await(copyArgs);
      claimFiber.interruptUnsafe();
      const writer = yield* fileSystem
        .copyFile(sourcePath, claimedPath)
        .pipe(Effect.ensuring(Deferred.succeed(copyDone, undefined)), Effect.forkChild);

      const exit = yield* Fiber.await(claimFiber);
      const writerExit = yield* Fiber.await(writer);
      expect(Exit.isSuccess(writerExit)).toBe(true);

      expect(Exit.hasInterrupts(exit)).toBe(true);
      expect(NodeFS.existsSync(claimedPath)).toBe(false);
      expect(NodeFS.existsSync(sourcePath)).toBe(true);
      expect(
        NodeFS.readdirSync(config.attachmentsDir).filter((entry) => entry.startsWith("pending-")),
      ).toHaveLength(1);
    }).pipe(Effect.provide(layerTest)),
  );

  it.effect("rolls back an extracted sidecar published while the claim is interrupted", () =>
    Effect.gen(function* () {
      const pending = yield* stagePendingUpload({
        name: "interrupt.png",
        bytes: new Uint8Array([7]),
        mimeType: "image/png",
      });
      const started = yield* Deferred.make<string>();
      const publish = yield* Deferred.make<void>();
      const fileSystem = yield* FileSystem.FileSystem;
      const claimFiber = yield* claimPendingAttachments({
        threadId: "thread-extraction-interrupt",
        attachments: [pending],
      }).pipe(
        Effect.provideService(
          DocumentText.DocumentText,
          DocumentText.DocumentText.of({
            ensure: (path) =>
              Deferred.succeed(started, path).pipe(
                Effect.andThen(Deferred.await(publish)),
                Effect.andThen(fileSystem.writeFileString(path + ".txt", "extracted")),
                Effect.as(path + ".txt"),
                Effect.orDie,
                Effect.uninterruptible,
              ),
          }),
        ),
        Effect.forkChild,
      );
      const claimedPath = yield* Deferred.await(started);
      claimFiber.interruptUnsafe();
      yield* Deferred.succeed(publish, undefined);
      expect(Exit.hasInterrupts(yield* Fiber.await(claimFiber))).toBe(true);
      expect(NodeFS.existsSync(claimedPath)).toBe(false);
      expect(NodeFS.existsSync(claimedPath + ".txt")).toBe(false);
      const config = yield* ServerConfig.ServerConfig;
      expect(NodeFS.readdirSync(config.attachmentsDir)).toHaveLength(1);
    }).pipe(Effect.provide(layerTest)),
  );

  it.effect("lets a collaborator send only uploads they made for this thread or its draft", () =>
    Effect.gen(function* () {
      const uploads = yield* AttachmentUploads.AttachmentUploadRepository;
      const bob = CollaboratorId.make("collab:bob");
      const carol = CollaboratorId.make("collab:carol");
      const project = ProjectId.make("project:uploads");
      const bytes = new Uint8Array([137, 80, 78, 71]);
      const stage = Effect.fn("test.stageOwned")(function* (
        owner: CollaboratorId | null,
        target: { readonly threadId?: string; readonly projectId?: ProjectId },
      ) {
        const attachment = yield* stagePendingUpload({
          name: "a.png",
          bytes,
          mimeType: "image/png",
        });
        yield* uploads.record({
          attachmentId: attachment.id,
          ownerCollaboratorId: owner,
          targetThreadId: target.threadId === undefined ? null : ThreadId.make(target.threadId),
          targetProjectId: target.projectId ?? null,
          createdAt: "2026-12-01T00:00:00.000Z",
        });
        return attachment;
      });
      const asBob = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
        effect.pipe(
          Effect.provideService(CommandAccessActor, {
            kind: "collaborator",
            collaboratorId: bob,
            via: "client",
          }),
        );
      const claim = (
        attachment: ChatAttachment,
        threadId = "thread-uploads",
        projectId?: ProjectId,
      ) => claimPendingAttachments({ threadId, projectId, attachments: [attachment] });

      const own = yield* stage(bob, { threadId: "thread-uploads" });
      const claimed = yield* asBob(claim(own));
      yield* releaseClaimedAttachments(claimed.claimedPaths);
      // Someone else's upload, one for another thread, and one with no record are all refused.
      for (const foreign of [
        yield* stage(carol, { threadId: "thread-uploads" }),
        yield* stage(bob, { threadId: "thread-other" }),
        yield* stagePendingUpload({ name: "a.png", bytes, mimeType: "image/png" }),
      ]) {
        expect(Exit.isFailure(yield* Effect.exit(asBob(claim(foreign))))).toBe(true);
      }
      // A draft upload goes only into a new thread of the project it was made for.
      const draft = yield* stage(bob, { projectId: project });
      expect(Exit.isFailure(yield* Effect.exit(asBob(claim(draft, "thread-new"))))).toBe(true);
      const launched = yield* asBob(claim(draft, "thread-new", project));
      yield* releaseClaimedAttachments(launched.claimedPaths);
      // The owner is never checked.
      const unrecorded = yield* stagePendingUpload({ name: "a.png", bytes, mimeType: "image/png" });
      yield* releaseClaimedAttachments((yield* claim(unrecorded)).claimedPaths);

      // Once a send is accepted the upload is the message's, and its record ends.
      yield* forgetAcceptedUploads([own]);
      expect(Option.isNone(yield* uploads.get(own.id))).toBe(true);
    }).pipe(
      Effect.provide(
        layerTest.pipe(
          Layer.provideMerge(
            AttachmentUploads.layer.pipe(Layer.provide(SqlitePersistence.layerMemory)),
          ),
        ),
      ),
    ),
  );
});
