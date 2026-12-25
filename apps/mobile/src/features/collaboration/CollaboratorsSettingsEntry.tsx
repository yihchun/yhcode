import { useAtomValue } from "@effect/atom-react";
import { useNavigation } from "@react-navigation/native";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { useGT } from "gt-react-native";

import { ListRow } from "../../components/ui/ListRow";
import { collaboratorEnvironment } from "../../state/collaborators";
import { environmentServerConfigsAtom } from "../../state/server";
import { SettingsSection } from "../settings/components/SettingsSection";

/**
 * The environment's way into its collaborators, for the owner while sharing is on there.
 * Everyone else sees the page unchanged.
 */
export function CollaboratorsSettingsEntry(props: { readonly environmentId: EnvironmentId }) {
  const gt = useGT();
  const navigation = useNavigation();
  const { environmentId } = props;
  const enabled = useAtomValue(
    environmentServerConfigsAtom,
    (configs) => configs.get(environmentId)?.settings.collaboratorSharingEnabled === true,
  );
  const viewer = useAtomValue(collaboratorEnvironment.viewer(environmentId));
  const canList = useAtomValue(collaboratorEnvironment.canList(environmentId));
  if (!enabled || viewer !== null || !canList) return null;
  return (
    <SettingsSection title={gt`Sharing`}>
      <ListRow
        icon="person.2"
        label={gt`Collaborators`}
        description={gt`People you share single threads with`}
        onPress={() => navigation.navigate("SettingsCollaborators", { environmentId })}
      />
    </SettingsSection>
  );
}
