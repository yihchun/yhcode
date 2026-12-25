import { useAtomValue } from "@effect/atom-react";
import { useNavigation } from "@react-navigation/native";
import { visibleParticipantsForViewer } from "@t3tools/client-runtime/collaboration";
import type { EnvironmentId, ThreadId } from "@t3tools/contracts/baseSchemas";
import { useGT } from "gt-react-native";
import { Pressable, View } from "react-native";

import { AppText as Text } from "../../components/ui/AppText";
import { Button } from "../../components/ui/Button";
import * as Dialog from "../../components/ui/Dialog";
import { canShareWithCollaboratorsAtom, collaboratorEnvironment } from "../../state/collaborators";
import { type PillThread, ThreadParticipantPills, useParticipantLabel } from "./ParticipantPills";

/**
 * The people on a shared thread, above the composer, and the owner's way into Share. Private
 * threads carry no participants and render nothing.
 */
export function ThreadCollaborationBar(props: {
  readonly environmentId: EnvironmentId;
  readonly threadId: ThreadId;
  readonly thread: PillThread;
}) {
  if (props.thread.participants === undefined) return null;
  return <ThreadCollaborationBarContent {...props} />;
}

function ThreadCollaborationBarContent(props: {
  readonly environmentId: EnvironmentId;
  readonly threadId: ThreadId;
  readonly thread: PillThread;
}) {
  const gt = useGT();
  const navigation = useNavigation();
  const viewer = useAtomValue(collaboratorEnvironment.viewer(props.environmentId));
  const canShare = useAtomValue(canShareWithCollaboratorsAtom(props.environmentId));
  const participantLabel = useParticipantLabel();
  const { shown, overflow } = visibleParticipantsForViewer(props.thread, viewer, Infinity);
  if (shown.length === 0 && !canShare) return null;
  const borrowed = props.thread.collaborationKind === "borrowed";
  const summary =
    shown.length === 0 ? gt`Not shared yet` : borrowed ? gt`Borrowed thread` : gt`Shared thread`;
  const showPeople = () =>
    Dialog.alert(
      gt`People on this thread`,
      [
        ...shown.map(participantLabel),
        ...(overflow > 0 ? [gt`and ${{ count: overflow }} more`] : []),
      ].join("\n"),
    );

  return (
    <View testID="thread-collaboration-bar" className="flex-row items-center gap-2 px-4 pb-2">
      <Pressable
        accessibilityRole="button"
        accessibilityLabel={gt`${{ summary }}. Show people.`}
        disabled={shown.length === 0}
        onPress={showPeople}
        className="min-w-0 flex-1 flex-row items-center gap-2 active:opacity-70"
      >
        <ThreadParticipantPills thread={props.thread} viewer={viewer} />
        <Text className="min-w-0 shrink text-xs text-foreground-muted" numberOfLines={1}>
          {summary}
        </Text>
      </Pressable>
      {canShare ? (
        <Button
          label={gt({ context: "verb, open the share sheet" })`Share`}
          tone="text"
          onPress={() =>
            navigation.navigate("ThreadCollaboratorShare", {
              environmentId: props.environmentId,
              threadId: props.threadId,
            })
          }
        />
      ) : null}
    </View>
  );
}
