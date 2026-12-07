import { type EnvironmentPresentation, hasRelayRoute } from "@t3tools/client-runtime/connection";

/**
 * Splits environments into pinned, local, and cloud sections. When T3 Connect is disabled, saved
 * relay and mixed direct+relay entries stay under local so they remain reachable and removable.
 */
export function partitionEnvironmentsForSettings(
  presentations: ReadonlyArray<EnvironmentPresentation>,
  cloudEnabled: boolean,
): {
  readonly pinned: ReadonlyArray<EnvironmentPresentation>;
  readonly local: ReadonlyArray<EnvironmentPresentation>;
  readonly cloud: ReadonlyArray<EnvironmentPresentation>;
} {
  const pinned: Array<EnvironmentPresentation> = [];
  const local: Array<EnvironmentPresentation> = [];
  const cloud: Array<EnvironmentPresentation> = [];
  for (const presentation of presentations) {
    if (presentation.entry.pinned === true) {
      pinned.push(presentation);
    } else if (cloudEnabled && hasRelayRoute(presentation.entry)) {
      cloud.push(presentation);
    } else {
      local.push(presentation);
    }
  }
  return { pinned, local, cloud };
}

/** Whether removing an environment should show T3 Connect account deregistration guidance. */
export function usesCloudRemovalCopy(
  entry: EnvironmentPresentation["entry"],
  cloudEnabled: boolean,
): boolean {
  return cloudEnabled && hasRelayRoute(entry);
}
