import {
  BearerConnectionProfile,
  BearerConnectionTarget,
  canEditRouteAddress,
  connectionRouteId,
  connectionRoutes,
  entryWithRoutes,
  isLearned,
  mergeLearnedRoutes,
  RelayConnectionTarget,
  type ConnectionCatalogEntry,
} from "@t3tools/client-runtime/connection";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { describe, expect, it } from "@effect/vitest";
import * as Option from "effect/Option";

import { usesCloudRemovalCopy } from "./environmentsList.logic.ts";

const directEnvId = EnvironmentId.make("env-direct");
const mixedDirectPrimaryId = EnvironmentId.make("env-mixed-direct");
const mixedRelayPrimaryId = EnvironmentId.make("env-mixed-relay");
const relayOnlyId = EnvironmentId.make("env-relay-only");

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

const editableRouteIds = (entry: ConnectionCatalogEntry, connectEnabled: boolean) =>
  connectionRoutes(entry)
    .map(({ target }) => connectionRouteId(target))
    .filter((routeId) => canEditRouteAddress(entry, routeId, connectEnabled));

describe("saved entries with T3 Connect routes", () => {
  it("use local removal copy and keep the typed address editable when Connect is disabled", () => {
    for (const entry of [mixedDirectPrimaryEntry, mixedRelayPrimaryEntry, relayOnlyEntry]) {
      expect(usesCloudRemovalCopy(entry, false)).toBe(false);
    }
    expect(editableRouteIds(directEntry, false)).toEqual(["bearer-direct"]);
    expect(editableRouteIds(mixedDirectPrimaryEntry, false)).toEqual(["bearer-mixed-1"]);
    expect(editableRouteIds(mixedRelayPrimaryEntry, false)).toEqual(["bearer-mixed-2"]);
    expect(editableRouteIds(relayOnlyEntry, false)).toEqual([]);
  });

  it("use account removal copy when Connect is enabled", () => {
    expect(usesCloudRemovalCopy(directEntry, true)).toBe(false);
    expect(usesCloudRemovalCopy(mixedDirectPrimaryEntry, true)).toBe(true);
    expect(usesCloudRemovalCopy(relayOnlyEntry, true)).toBe(true);
  });

  it("edit the saved HTTPS address instead of a higher-priority learned LAN route", () => {
    const merged = mergeLearnedRoutes({
      entry: mixedDirectPrimaryEntry,
      activeRoute: {
        target: mixedDirectPrimaryEntry.target,
        profile: mixedDirectPrimaryEntry.profile,
      },
      reported: [{ httpBaseUrl: "https://192.168.1.42:3773/" }],
      allowInsecure: true,
    });
    expect(merged).not.toBeNull();
    const entry = entryWithRoutes(mixedDirectPrimaryEntry, merged!);
    expect(isLearned(connectionRoutes(entry)[0]!)).toBe(true);
    expect(editableRouteIds(entry, false)).toEqual(["bearer-mixed-1"]);
  });
});
