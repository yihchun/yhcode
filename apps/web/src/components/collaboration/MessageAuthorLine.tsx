import type { MessageAuthorLabel } from "@t3tools/client-runtime/collaboration";
import { useGT } from "gt-react";

/**
 * Who sent a prompt on a shared thread, above its bubble or queue row. The viewer's own plain
 * prompts need no line; an agent acting for someone, or an edit by someone else, always shows.
 */
export function MessageAuthorLine({
  author,
  testId = "message-author-label",
}: {
  readonly author: MessageAuthorLabel | null;
  readonly testId?: string;
}) {
  const gt = useGT();
  if (author === null || (author.isViewer && !author.viaAgent && author.editedBy === undefined)) {
    return null;
  }
  const name = author.isViewer
    ? gt({ context: "author of the user's own message" })`You`
    : author.name;
  return (
    <p className="me-1 text-2xs text-muted-foreground/70" data-testid={testId}>
      {author.viaAgent ? gt`${{ name }} via agent` : name}
      {author.editedBy !== undefined ? ` · ${gt`edited by ${{ name: author.editedBy }}`}` : null}
    </p>
  );
}
