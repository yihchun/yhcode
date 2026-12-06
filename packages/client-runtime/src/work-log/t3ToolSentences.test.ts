import {
  T3_MCP_TOOL_NAMES,
  resolveT3McpToolDefinition,
} from "@t3tools/shared/t3McpToolPresentation";
import { describe, expect, it } from "vite-plus/test";

import { t3ToolSentence } from "./t3ToolSentences.ts";

// Tools that never had sentences and render the English fallback. Shrink this list; never grow it.
const TOOLS_WITHOUT_SENTENCES = [
  "pull_request_read",
  "pull_request_list",
  "pull_request_create",
  "pull_request_update",
  "pull_request_respond",
  "pull_request_review",
  "ci_logs",
  "ci_rerun",
  "pull_request_merge",
  "t3_workflow",
  "t3_submit_output",
  "t3_thread_handoff",
  "t3_thread_import",
];

describe("t3ToolSentence", () => {
  it("keys a sentence by every T3 MCP tool's current labels", () => {
    const missing = [...T3_MCP_TOOL_NAMES].filter((name) => {
      const definition = resolveT3McpToolDefinition(name);
      return definition === null || t3ToolSentence(definition.labels) === undefined;
    });
    expect(missing).toEqual(TOOLS_WITHOUT_SENTENCES);
  });
});
