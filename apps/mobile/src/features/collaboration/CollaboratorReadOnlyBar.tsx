import { useAtomValue } from "@effect/atom-react";
import { type ThreadCapabilities, threadCapabilities } from "@t3tools/client-runtime/collaboration";
import { scopeThreadRef } from "@t3tools/client-runtime/environment";
import { isAtomCommandInterrupted } from "@t3tools/client-runtime/state/runtime";
import { type EnvironmentId, ThreadId } from "@t3tools/contracts/baseSchemas";
import type { ThreadAccess } from "@t3tools/contracts/collaborator";
import * as Haptics from "expo-haptics";
import { T, useGT } from "gt-react-native";
import { useState } from "react";
import { View } from "react-native";

import { SymbolView } from "../../components/ui/AppSymbol";
import { AppText as Text } from "../../components/ui/AppText";
import { Button } from "../../components/ui/Button";
import * as Dialog from "../../components/ui/Dialog";
import { uuidv4 } from "../../lib/uuid";
import { collaboratorEnvironment } from "../../state/collaborators";
import { threadEnvironment } from "../../state/threads";
import { useAtomCommand } from "../../state/use-atom-command";
import { useSelectWorkspaceDetail } from "../layout/workspace/useSelectWorkspaceDetail";
import { ReadOnlyComposerBar } from "../threads/ReadOnlyComposerBar";
import { waitForThreadShell, watchShownPage } from "../threads/threadForkNavigation";

/**
 * What a collaborator may do on the open thread, or null for the owner. Drafts are the viewer's
 * own new threads, so they never gate.
 */
export function useCollaboratorThreadCapabilities(
  environmentId: EnvironmentId,
  thread: { readonly threadAccess?: ThreadAccess | undefined },
  draft: boolean,
): ThreadCapabilities | null {
  const viewer = useAtomValue(collaboratorEnvironment.viewer(environmentId));
  if (viewer === null || draft) return null;
  return threadCapabilities(thread, viewer);
}

/** Where a Read only or Read and fork collaborator's composer would be. */
export function CollaboratorReadOnlyBar(props: {
  readonly environmentId: EnvironmentId;
  readonly threadId: ThreadId;
  readonly title: string;
  readonly canFork: boolean;
}) {
  const gt = useGT();
  const forkLatest = useAtomCommand(threadEnvironment.forkLatest, { reportFailure: false });
  const selectDetail = useSelectWorkspaceDetail();
  const [forking, setForking] = useState(false);

  const fork = async () => {
    const targetThreadId = ThreadId.make(uuidv4());
    const stillOnSourcePage = watchShownPage();
    setForking(true);
    void Haptics.selectionAsync();
    const result = await forkLatest({
      environmentId: props.environmentId,
      input: {
        sourceThreadId: props.threadId,
        targetThreadId,
        title: gt`${{ title: props.title }} fork`,
        creationSource: "mobile",
      },
    });
    if (result._tag !== "Success") {
      setForking(false);
      if (!isAtomCommandInterrupted(result)) {
        Dialog.alert(
          gt`Could not fork the thread`,
          gt`Reconnect and check the thread list before trying again.`,
        );
      }
      return;
    }
    const ready = await waitForThreadShell(scopeThreadRef(props.environmentId, targetThreadId));
    setForking(false);
    if (ready && stillOnSourcePage()) {
      selectDetail({
        name: "Thread",
        params: { environmentId: props.environmentId, threadId: targetThreadId },
      });
    }
  };

  return (
    <View testID="read-only-composer-bar">
      <ReadOnlyComposerBar>
        <View accessible className="min-w-0 flex-1 gap-0.5">
          <View className="min-w-0 flex-row items-center gap-1.5">
            <SymbolView name="eye" size={14} tintColorClassName="accent-foreground-muted" />
            <Text numberOfLines={1} className="min-w-0 shrink font-t3-bold text-sm text-foreground">
              <T>Shared with you to read</T>
            </Text>
          </View>
          <Text numberOfLines={2} className="font-sans text-xs text-foreground-secondary">
            {props.canFork ? (
              <T>Fork it to continue in a thread of your own.</T>
            ) : (
              <T>Ask its owner for more access to send messages.</T>
            )}
          </Text>
        </View>
        {props.canFork ? (
          <Button
            label={gt({ context: "verb, fork the thread" })`Fork`}
            icon="arrow.triangle.branch"
            tone="secondary"
            loading={forking}
            disabled={forking}
            onPress={() => void fork()}
          />
        ) : null}
      </ReadOnlyComposerBar>
    </View>
  );
}
