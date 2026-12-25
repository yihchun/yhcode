import { assert, it } from "@effect/vitest";
import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { ProjectId, ThreadId } from "@t3tools/contracts/baseSchemas";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";

import {
  AttachmentUploadRepository,
  layer as attachmentUploadRepositoryLayer,
} from "./AttachmentUploads.ts";
import * as Sqlite from "./Sqlite.ts";

const layer = it.layer(attachmentUploadRepositoryLayer.pipe(Layer.provide(Sqlite.layerMemory)));

layer("AttachmentUploadRepository", (it) => {
  it.effect("remembers who uploaded an attachment and where it is meant to go", () =>
    Effect.gen(function* () {
      const repository = yield* AttachmentUploadRepository;
      const collaboratorUpload = {
        attachmentId: "attachment-1",
        ownerCollaboratorId: CollaboratorId.make("collab:bob"),
        targetThreadId: ThreadId.make("thread-1"),
        targetProjectId: null,
        createdAt: "2026-12-01T00:00:00.000Z",
      };
      const ownerDraftUpload = {
        attachmentId: "attachment-2",
        ownerCollaboratorId: null,
        targetThreadId: null,
        targetProjectId: ProjectId.make("project-1"),
        createdAt: "2026-12-01T00:00:00.000Z",
      };
      yield* repository.record(collaboratorUpload);
      yield* repository.record(ownerDraftUpload);

      assert.deepStrictEqual(
        yield* repository.get("attachment-1"),
        Option.some(collaboratorUpload),
      );
      assert.deepStrictEqual(yield* repository.get("attachment-2"), Option.some(ownerDraftUpload));

      const takeover = yield* Effect.exit(
        repository.record({ ...collaboratorUpload, ownerCollaboratorId: null }),
      );
      assert.isTrue(Exit.isFailure(takeover));
      assert.deepStrictEqual(
        yield* repository.get("attachment-1"),
        Option.some(collaboratorUpload),
      );

      yield* repository.remove("attachment-1");
      assert.isTrue(Option.isNone(yield* repository.get("attachment-1")));
      assert.isTrue(Option.isNone(yield* repository.get("missing")));
    }),
  );
});
