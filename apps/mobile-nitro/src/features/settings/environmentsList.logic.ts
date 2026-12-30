import { type EnvironmentPresentation, hasRelayRoute } from "@t3tools/client-runtime/connection";

/** Whether removing an environment should show T3 Connect account deregistration guidance. */
export function usesCloudRemovalCopy(
  entry: EnvironmentPresentation["entry"],
  cloudEnabled: boolean,
): boolean {
  return cloudEnabled && hasRelayRoute(entry);
}
