import {
  BearerConnectionProfile,
  BearerConnectionTarget,
  RelayConnectionTarget,
  type ConnectionCatalogEntry,
  type EnvironmentPresentation,
} from "@t3tools/client-runtime/connection";
import { EnvironmentId } from "@t3tools/contracts";
import { describe, expect, it } from "@effect/vitest";
import * as Option from "effect/Option";

import {
  environmentRowUrlState,
  partitionEnvironmentsForSettings,
  usesCloudRemovalCopy,
} from "./environmentsList.logic.ts";

const makePresentation = (entry: ConnectionCatalogEntry): EnvironmentPresentation =>
  ({ entry }) as unknown as EnvironmentPresentation;

const directEnvId = EnvironmentId.make("env-direct");
const mixedDirectPrimaryId = EnvironmentId.make("env-mixed-direct");
const mixedRelayPrimaryId = EnvironmentId.make("env-mixed-relay");
const relayOnlyId = EnvironmentId.make("env-relay-only");
const pinnedRelayId = EnvironmentId.make("env-pinned-relay");

const directProfile = (environmentId: EnvironmentId, connectionId: string) =>
  Option.some(
    new BearerConnectionProfile({
      connectionId,
      environmentId,
      label: "Box",
      httpBaseUrl: "https://box.tail.ts.net",
      wsBaseUrl: "wss://box.tail.ts.net",
    }),
  );

const directEntry: ConnectionCatalogEntry = {
  target: new BearerConnectionTarget({
    environmentId: directEnvId,
    label: "Direct Box",
    connectionId: "bearer-direct",
  }),
  profile: directProfile(directEnvId, "bearer-direct"),
  enabled: true,
};

const mixedDirectPrimaryEntry: ConnectionCatalogEntry = {
  target: new BearerConnectionTarget({
    environmentId: mixedDirectPrimaryId,
    label: "Mixed Direct Primary",
    connectionId: "bearer-mixed-1",
  }),
  profile: directProfile(mixedDirectPrimaryId, "bearer-mixed-1"),
  alternateRoutes: [
    {
      target: new RelayConnectionTarget({
        environmentId: mixedDirectPrimaryId,
        label: "Mixed Direct Primary",
      }),
      profile: Option.none(),
    },
  ],
  enabled: true,
};

const mixedRelayPrimaryEntry: ConnectionCatalogEntry = {
  target: new RelayConnectionTarget({
    environmentId: mixedRelayPrimaryId,
    label: "Mixed Relay Primary",
  }),
  profile: Option.none(),
  alternateRoutes: [
    {
      target: new BearerConnectionTarget({
        environmentId: mixedRelayPrimaryId,
        label: "Mixed Relay Primary",
        connectionId: "bearer-mixed-2",
      }),
      profile: directProfile(mixedRelayPrimaryId, "bearer-mixed-2"),
    },
  ],
  enabled: true,
};

const relayOnlyEntry: ConnectionCatalogEntry = {
  target: new RelayConnectionTarget({
    environmentId: relayOnlyId,
    label: "Obsolete Relay",
  }),
  profile: Option.none(),
  enabled: true,
};

const pinnedRelayEntry: ConnectionCatalogEntry = {
  target: new RelayConnectionTarget({
    environmentId: pinnedRelayId,
    label: "Pinned Relay",
  }),
  profile: Option.none(),
  enabled: true,
  pinned: true,
};

describe("environmentsList.logic", () => {
  it("keeps mixed direct+relay and relay-only saved entries visible under local with local removal copy when Connect is disabled", () => {
    const presentations = [
      makePresentation(directEntry),
      makePresentation(mixedDirectPrimaryEntry),
      makePresentation(mixedRelayPrimaryEntry),
      makePresentation(relayOnlyEntry),
      makePresentation(pinnedRelayEntry),
    ];

    const partitioned = partitionEnvironmentsForSettings(presentations, false);
    expect(partitioned.pinned.map((p) => p.entry.target.environmentId)).toEqual([pinnedRelayId]);
    expect(partitioned.local.map((p) => p.entry.target.environmentId)).toEqual([
      directEnvId,
      mixedDirectPrimaryId,
      mixedRelayPrimaryId,
      relayOnlyId,
    ]);
    expect(partitioned.cloud).toEqual([]);

    expect(usesCloudRemovalCopy(mixedDirectPrimaryEntry, false)).toBe(false);
    expect(usesCloudRemovalCopy(mixedRelayPrimaryEntry, false)).toBe(false);
    expect(usesCloudRemovalCopy(relayOnlyEntry, false)).toBe(false);

    expect(environmentRowUrlState(directEntry, false)).toEqual({
      mode: "editable",
      displayUrl: "https://box.tail.ts.net",
    });
    expect(environmentRowUrlState(mixedDirectPrimaryEntry, false)).toEqual({
      mode: "editable",
      displayUrl: "https://box.tail.ts.net",
    });
    expect(environmentRowUrlState(mixedRelayPrimaryEntry, false)).toEqual({
      mode: "editable",
      displayUrl: "https://box.tail.ts.net",
    });
    expect(environmentRowUrlState(relayOnlyEntry, false)).toEqual({
      mode: "none",
      displayUrl: "",
    });
  });

  it("places unpinned relay and mixed entries under cloud when Connect is enabled", () => {
    const presentations = [
      makePresentation(directEntry),
      makePresentation(mixedDirectPrimaryEntry),
      makePresentation(relayOnlyEntry),
    ];

    const partitioned = partitionEnvironmentsForSettings(presentations, true);
    expect(partitioned.local.map((p) => p.entry.target.environmentId)).toEqual([directEnvId]);
    expect(partitioned.cloud.map((p) => p.entry.target.environmentId)).toEqual([
      mixedDirectPrimaryId,
      relayOnlyId,
    ]);

    expect(usesCloudRemovalCopy(directEntry, true)).toBe(false);
    expect(usesCloudRemovalCopy(mixedDirectPrimaryEntry, true)).toBe(true);
    expect(usesCloudRemovalCopy(relayOnlyEntry, true)).toBe(true);

    expect(environmentRowUrlState(directEntry, true)).toEqual({
      mode: "editable",
      displayUrl: "https://box.tail.ts.net",
    });
    expect(environmentRowUrlState(mixedDirectPrimaryEntry, true)).toEqual({
      mode: "cloud-managed",
      displayUrl: "",
    });
    expect(environmentRowUrlState(relayOnlyEntry, true)).toEqual({
      mode: "cloud-managed",
      displayUrl: "",
    });
  });
});
