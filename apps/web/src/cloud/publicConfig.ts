import { relayClerkTokenOptions } from "@t3tools/shared/relayAuth";
import type { TelemetryTier } from "@t3tools/contracts/settings";
import { makeConsent } from "@t3tools/shared/relayTracing";
import * as Schema from "effect/Schema";

export class CloudPublicConfigMissingError extends Schema.TaggedError<CloudPublicConfigMissingError>()(
  "CloudPublicConfigMissingError",
  {
    key: Schema.Literal("T3CODE_CLERK_JWT_TEMPLATE"),
  },
) {
  override get message(): string {
    return `${this.key} is not configured.`;
  }
}

export interface CloudPublicConfig {
  readonly clerkPublishableKey: string | null;
  readonly clerkJwtTemplate: string | null;
  readonly relayUrl: string | null;
  readonly relayTracing: {
    readonly tracesUrl: string | null;
    readonly tracesDataset: string | null;
    readonly tracesToken: string | null;
  };
}

export function trimNonEmpty(value: string | undefined): string | null {
  return value?.trim() || null;
}

const DISABLED_CLOUD_PUBLIC_CONFIG: CloudPublicConfig = {
  clerkPublishableKey: null,
  clerkJwtTemplate: null,
  relayUrl: null,
  relayTracing: {
    tracesUrl: null,
    tracesDataset: null,
    tracesToken: null,
  },
};

export function resolveCloudPublicConfig(): CloudPublicConfig {
  return DISABLED_CLOUD_PUBLIC_CONFIG;
}

let clientTelemetryTier: TelemetryTier | null = null;

/** Fork builds never send relay traces. */
export const relayTracingConsent = makeConsent(() => false);

export function setServerRelayTelemetry(_allowed: boolean | null): void {}

export function setClientTelemetryTier(tier: TelemetryTier | null): void {
  clientTelemetryTier = tier;
}

export const getClientTelemetryTier = () => clientTelemetryTier;

// The settings store imports the connection modules, so it registers its reader here instead.
let readClientLabs: () => ReadonlyArray<string> = () => [];
export function setClientLabsReader(read: () => ReadonlyArray<string>): void {
  readClientLabs = read;
}
/** Names of the Labs toggles that are on in this browser, sent to hosts at Full only. */
export const getClientLabs = () => (clientTelemetryTier === "full" ? readClientLabs() : []);

export function relayTelemetryEnabled(): boolean | null {
  return false;
}

export function resolveRelayTracingConfig(): {
  readonly tracesUrl: string;
  readonly tracesDataset: string;
  readonly tracesToken: string;
} | null {
  return null;
}

export function hasCloudPublicConfig(): boolean {
  return false;
}

export function resolveRelayClerkTokenOptions() {
  const { clerkJwtTemplate } = resolveCloudPublicConfig();
  if (!clerkJwtTemplate) {
    throw new CloudPublicConfigMissingError({ key: "T3CODE_CLERK_JWT_TEMPLATE" });
  }
  return relayClerkTokenOptions(clerkJwtTemplate);
}
