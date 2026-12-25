import { type EnvironmentId, ThreadId } from "@t3tools/contracts/baseSchemas";

export function questionAttachmentDraftPrefix(
  environmentId: EnvironmentId,
  threadId: ThreadId,
): string {
  return `${encodeURIComponent(JSON.stringify(environmentId))}:question-${encodeURIComponent(JSON.stringify(threadId))}-`;
}

/** The thread a question's attachment draft answers in, or null for any other draft. */
export function questionAttachmentDraftThreadId(draftId: string): ThreadId | null {
  const encoded =
    /^[^:]*:question-(%22(?:%5C(?:%[0-9A-Fa-f]{2}|[^%])|[^%]|%(?!22|5[Cc]))*%22)-/.exec(
      draftId,
    )?.[1];
  if (encoded === undefined) return null;
  try {
    return ThreadId.make(JSON.parse(decodeURIComponent(encoded)));
  } catch {
    return null;
  }
}
