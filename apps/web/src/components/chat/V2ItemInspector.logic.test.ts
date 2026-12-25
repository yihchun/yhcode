import { ThreadId } from "@t3tools/contracts/baseSchemas";
import { expect, it } from "vite-plus/test";

import { fileChangeInspectorPaths, inspectorThreadReads } from "./V2ItemInspector.logic";

it("shows one absolute path for a routine edit", () => {
  const item = {
    fileName: "/repo/src/edited.ts",
    changes: [{ operation: "update", path: "src/edited.ts" }],
  };
  expect(fileChangeInspectorPaths(item, "/repo")).toEqual({
    filePath: "/repo/src/edited.ts",
    lines: [],
  });
  expect(fileChangeInspectorPaths({ fileName: "src/edited.ts" }, "D:\\repo")).toEqual({
    filePath: "D:\\repo\\src\\edited.ts",
    lines: [],
  });
});

it("shows the absolute paths on both sides of a rename", () => {
  const item = {
    fileName: "/repo/src/new-name.ts",
    changes: [{ operation: "update", path: "/repo/src/new-name.ts", oldPath: "src/old-name.ts" }],
  };
  expect(fileChangeInspectorPaths(item, "/repo").lines.map(({ text }) => text)).toEqual([
    "update /repo/src/old-name.ts → /repo/src/new-name.ts",
  ]);
});

it("reads a fork's inherited command through the fork instead of streaming the source", () => {
  const fork = ThreadId.make("thread:fork");
  const source = ThreadId.make("thread:source");
  const command = { type: "command_execution" } as const;
  const reads = (sourceThreadId: ThreadId, sourceStreamsOutput?: boolean) =>
    inspectorThreadReads({
      environmentStreamsOutput: true,
      sourceStreamsOutput,
      conversationThreadId: fork,
      projectedItem: { item: command as never, sourceThreadId },
    });
  expect(reads(source)).toEqual({ threadId: fork, streamsOutput: false });
  expect(reads(fork)).toEqual({ threadId: fork, streamsOutput: true });
  // A guest or linked view keeps reading through its own source.
  expect(reads(source, true)).toEqual({ threadId: source, streamsOutput: true });
});
