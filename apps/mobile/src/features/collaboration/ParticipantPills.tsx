import { useAtomValue } from "@effect/atom-react";
import {
  type CollaboratorViewer,
  collaboratorAccessLabel,
  visibleParticipantsForViewer,
} from "@t3tools/client-runtime/collaboration";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type {
  ThreadCollaborationKind,
  ThreadParticipantBadge,
} from "@t3tools/contracts/collaborator";
import { part, plural, useGT, useMessages } from "gt-react-native";
import { View } from "react-native";

import { AppText as Text } from "../../components/ui/AppText";
import { cn } from "../../lib/cn";
import { collaboratorEnvironment } from "../../state/collaborators";

export interface PillThread {
  readonly participants?: ReadonlyArray<ThreadParticipantBadge> | undefined;
  readonly participantOverflowCount?: number | undefined;
  readonly collaborationKind?: ThreadCollaborationKind | undefined;
}

/** One person as Outlook shows them: their initials in a circle. */
export function InitialsPill(props: {
  readonly initials: string;
  readonly label: string;
  /** A borrowed thread's pills read quieter, so collaboration threads stand out. */
  readonly borrowed?: boolean;
  readonly size?: number;
}) {
  const size = props.size ?? 20;
  return (
    <View
      accessible
      accessibilityRole="image"
      accessibilityLabel={props.label}
      className={cn(
        "items-center justify-center rounded-full border",
        props.borrowed === true
          ? "border-dashed border-foreground-tertiary bg-transparent"
          : "border-card bg-secondary",
      )}
      style={{ width: size, height: size }}
    >
      <Text
        className={cn(
          "font-t3-medium",
          props.borrowed === true ? "text-foreground-tertiary" : "text-secondary-foreground",
        )}
        style={{ fontSize: Math.round(size * 0.42), lineHeight: Math.round(size * 0.5) }}
        maxFontSizeMultiplier={1.2}
        numberOfLines={1}
      >
        {props.initials}
      </Text>
    </View>
  );
}

/** What VoiceOver and the people list say for one participant. */
export function useParticipantLabel() {
  const gt = useGT();
  const m = useMessages();
  const ownerLabel = gt({ context: "the person who owns this machine" })`owner`;
  return (participant: ThreadParticipantBadge) =>
    participant.kind === "owner"
      ? `${participant.name} (${ownerLabel})`
      : `${participant.name} (${collaboratorAccessLabel(participant.access, m)})`;
}

/**
 * The other people on a shared thread. Private threads carry no participants, so this renders
 * nothing there and owners who never share see no change.
 */
export function ThreadParticipantPills(props: {
  readonly thread: PillThread;
  readonly viewer: CollaboratorViewer;
  readonly size?: number;
}) {
  const gt = useGT();
  const participantLabel = useParticipantLabel();
  const { shown, overflow } = visibleParticipantsForViewer(props.thread, props.viewer);
  if (shown.length === 0) return null;
  const borrowed = props.thread.collaborationKind === "borrowed";
  return (
    <View testID="thread-participant-pills" className="flex-row items-center">
      {shown.map((participant, index) => (
        <View
          key={participant.kind === "owner" ? "owner" : participant.collaboratorId}
          style={index === 0 ? undefined : { marginStart: -4 }}
        >
          <InitialsPill
            initials={participant.initials}
            label={participantLabel(participant)}
            borrowed={borrowed}
            {...(props.size === undefined ? {} : { size: props.size })}
          />
        </View>
      ))}
      {overflow > 0 ? (
        <View style={{ marginStart: -4 }}>
          <InitialsPill
            initials={`+${overflow}`}
            label={gt`${plural(
              { count: overflow },
              {
                one: part`${{ count: overflow }} more person`,
                other: part`${{ count: overflow }} more people`,
              },
            )}`}
            borrowed={borrowed}
            {...(props.size === undefined ? {} : { size: props.size })}
          />
        </View>
      ) : null}
    </View>
  );
}

/**
 * Pills for a thread row. Render it only for threads that carry participants, so private
 * threads add no subscription.
 */
export function SharedThreadPills(props: {
  readonly thread: PillThread & { readonly environmentId: EnvironmentId };
  readonly size?: number;
}) {
  const viewer = useAtomValue(collaboratorEnvironment.viewer(props.thread.environmentId));
  return (
    <ThreadParticipantPills
      thread={props.thread}
      viewer={viewer}
      {...(props.size === undefined ? {} : { size: props.size })}
    />
  );
}
