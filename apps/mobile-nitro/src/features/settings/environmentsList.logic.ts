import {
  type EnvironmentPresentation,
  hasRelayRoute,
  routeHttpBaseUrl,
  savedEditableBearerRoute,
} from "@t3tools/client-runtime/connection";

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

export type EnvironmentRowUrlMode = "cloud-managed" | "editable" | "none";

/**
 * Resolves how a settings row displays and edits an environment URL. When T3 Connect is disabled,
 * mixed direct+relay entries expose their saved direct URL editor and relay-only entries omit
 * the "Managed by T3 Connect" notice.
 */
export function environmentRowUrlState(
  entry: EnvironmentPresentation["entry"],
  cloudEnabled: boolean,
): {
  readonly mode: EnvironmentRowUrlMode;
  readonly displayUrl: string;
} {
  if (cloudEnabled && hasRelayRoute(entry)) {
    return { mode: "cloud-managed", displayUrl: "" };
  }
  const editable = savedEditableBearerRoute(entry);
  if (editable === undefined) {
    return { mode: "none", displayUrl: "" };
  }
  return { mode: "editable", displayUrl: routeHttpBaseUrl(editable) ?? "" };
}
