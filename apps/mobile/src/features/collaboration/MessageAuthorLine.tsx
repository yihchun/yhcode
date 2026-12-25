import { useAtomValue } from "@effect/atom-react";
import { type MessageAuthorLabel, messageAuthorLabel } from "@t3tools/client-runtime/collaboration";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { MessageAuthorAttribution } from "@t3tools/contracts/collaborator";
import { useGT } from "gt-react-native";

import { AppText as Text } from "../../components/ui/AppText";
import { cn } from "../../lib/cn";
import { collaboratorEnvironment } from "../../state/collaborators";

/** The words an author line shows, or null where the viewer's own plain prompt needs none. */
export function useMessageAuthorText(author: MessageAuthorLabel | null): string | null {
  const gt = useGT();
  if (author === null || (author.isViewer && !author.viaAgent && author.editedBy === undefined)) {
    return null;
  }
  const name = author.isViewer
    ? gt({ context: "author of the user's own message" })`You`
    : author.name;
  const sender = author.viaAgent ? gt`${{ name }} via agent` : name;
  return author.editedBy === undefined
    ? sender
    : `${sender} · ${gt`edited by ${{ name: author.editedBy }}`}`;
}

/**
 * Who sent a prompt on a shared thread, above its bubble or queue row. Render it only for
 * messages the server attributed, so private threads add no subscription.
 */
export function MessageAuthorLine(props: {
  readonly environmentId: EnvironmentId;
  readonly message: {
    readonly author?: MessageAuthorAttribution | undefined;
    readonly editedBy?: MessageAuthorAttribution | undefined;
  };
  readonly className?: string;
}) {
  const viewer = useAtomValue(collaboratorEnvironment.viewer(props.environmentId));
  const text = useMessageAuthorText(messageAuthorLabel(props.message, viewer));
  if (text === null) return null;
  return (
    <Text
      testID="message-author-label"
      numberOfLines={1}
      className={cn("font-t3-medium text-2xs text-foreground-muted", props.className)}
    >
      {text}
    </Text>
  );
}
