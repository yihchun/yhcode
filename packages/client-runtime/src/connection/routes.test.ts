import { AuthAccessTokenResult } from "@t3tools/contracts/auth";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  ExecutionEnvironmentDescriptor,
  ORCHESTRATION_PROTOCOL_VERSION,
} from "@t3tools/contracts/environment";
import { describe, expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Stream from "effect/Stream";
import * as SubscriptionRef from "effect/SubscriptionRef";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import { mSource } from "gt-i18n";
import type { M } from "gt-i18n";

import * as RemoteEnvironmentAuthorization from "../authorization/service.ts";
import * as ClientCapabilities from "../platform/capabilities.ts";
import * as ManagedRelay from "../relay/managedRelay.ts";
import * as ConnectionCredentialStore from "./credentialStore.ts";
import {
  BearerConnectionCredential,
  BearerConnectionProfile,
  DpopConnectionCredential,
  PinnedTlsConnectionProfile,
  type ConnectionCatalogEntry,
  type ConnectionRoute,
} from "./catalog.ts";
import {
  BearerConnectionTarget,
  ConnectionBlockedError,
  PinnedTlsConnectionTarget,
  RelayConnectionTarget,
} from "./model.ts";
import * as ConnectionOnboarding from "./onboarding.ts";
import * as ConnectionProfileStore from "./profileStore.ts";
import * as EnvironmentRegistry from "./registry.ts";
import * as ConnectionResolver from "./resolver.ts";
import { pullRequestRoutingConnectionKey } from "./pullRequestRoutingPermissions.ts";
import {
  canEditRouteAddress,
  connectionRouteId,
  connectionRouteKind,
  connectionRouteTransportPosture,
  connectionRouteLabelText,
  credentialConnectionId,
  insertRoute,
  entryWithRoutes,
  mergeLearnedRoutes,
  reportsTrustedTlsPins,
  isDirectUploadConnection,
  routeKeepsItsHost,
  routesAfterRemoving,
  sendsTokenInClear,
  upsertRoute,
  usableRoutes,
} from "./routes.ts";

const ENVIRONMENT_ID = EnvironmentId.make("environment-1");

function direct(id: string, httpBaseUrl: string): ConnectionRoute {
  return {
    target: new BearerConnectionTarget({
      environmentId: ENVIRONMENT_ID,
      label: "Desk",
      connectionId: id,
    }),
    profile: Option.some(
      new BearerConnectionProfile({
        connectionId: id,
        environmentId: ENVIRONMENT_ID,
        label: "Desk",
        httpBaseUrl,
        wsBaseUrl: httpBaseUrl.replace(/^http/, "ws"),
      }),
    ),
  };
}

const RELAY: ConnectionRoute = {
  target: new RelayConnectionTarget({ environmentId: ENVIRONMENT_ID, label: "Desk" }),
  profile: Option.none(),
};
const LAN = direct("lan", "http://192.168.1.10:3773/");
const TAILNET = direct("tailnet", "https://desk.tail1234.ts.net/");
const PUBLIC = direct("public", "https://desk.example.com/");

function learned(id: string, httpBaseUrl: string): ConnectionRoute {
  const route = direct(id, httpBaseUrl);
  const profile = Option.getOrThrow(route.profile) as BearerConnectionProfile;
  return {
    target: route.target,
    profile: Option.some(new BearerConnectionProfile({ ...profile, learned: true })),
  };
}

describe("connection routes", () => {
  it("knows which addresses reach the same machine on every network", () => {
    const tailnetIp = direct("ts-ip", "http://100.101.102.103:3773/");
    const profile = Option.getOrThrow(tailnetIp.profile) as BearerConnectionProfile;
    const marked = {
      target: tailnetIp.target,
      profile: Option.some(new BearerConnectionProfile({ ...profile, network: "tailscale" })),
    };
    expect(routeKeepsItsHost(PUBLIC)).toBe(true);
    expect(routeKeepsItsHost(direct("ts-tls", "https://desk.tail1234.ts.net/"))).toBe(true);
    expect(routeKeepsItsHost(direct("lo", "http://127.0.0.1:3773/"))).toBe(true);
    // With Tailscale down, a plain http tailnet address can reach another host:
    // carrier networks use 100.64.0.0/10 too, and nothing proves who answers.
    expect(routeKeepsItsHost(direct("ts", "http://desk.tail1234.ts.net:3773/"))).toBe(false);
    expect(routeKeepsItsHost(marked)).toBe(false);
    expect(routeKeepsItsHost(tailnetIp)).toBe(false);
    expect(routeKeepsItsHost(LAN)).toBe(false);
    expect(routeKeepsItsHost(direct("http", "http://desk.example.com/"))).toBe(false);
    expect(routeKeepsItsHost(RELAY)).toBe(false);
  });

  it("takes large uploads on direct loopback, LAN and Tailscale routes", () => {
    const connection = (route: ConnectionRoute, httpBaseUrl: string) => ({
      target: route.target,
      httpBaseUrl,
    });
    const direct = (httpBaseUrl: string) => isDirectUploadConnection(connection(LAN, httpBaseUrl));
    expect(direct("http://127.0.0.1:3773/")).toBe(true);
    expect(direct("https://desk.tail1234.ts.net/")).toBe(true);
    expect(direct("http://100.101.102.103:3773/")).toBe(true);
    expect(direct("http://192.168.1.10:3773/")).toBe(true);
    expect(direct("http://desk:3773/")).toBe(true);
    expect(direct("https://desk.example.com/")).toBe(false);
    expect(isDirectUploadConnection(connection(LAN, "https://desk.example.com/"), true)).toBe(true);
    // A relay's address says nothing about the path the bytes take.
    expect(isDirectUploadConnection(connection(RELAY, "http://127.0.0.1:3773/"), true)).toBe(false);
    expect(isDirectUploadConnection(null)).toBe(false);
  });

  it("translates the Tailscale HTTPS label", () => {
    const resolve: M = (encodedMsg, options) => {
      const english = mSource(encodedMsg, options);
      return `[${english}]` as typeof english;
    };
    expect(connectionRouteLabelText(TAILNET, resolve)).toBe("[Tailscale HTTPS]");
    expect(
      connectionRouteLabelText(direct("ts", "http://desk.tail1234.ts.net:3773/"), resolve),
    ).toBe("Tailscale");
  });

  it("lets only the typed address be edited, also when it is the first route", () => {
    const entry = entryWithRoutes({ ...LAN, enabled: true } as ConnectionCatalogEntry, [
      LAN,
      learned("tailnet", "https://desk.tail1234.ts.net/"),
    ]);
    expect(canEditRouteAddress(entry, "lan")).toBe(true);
    expect(canEditRouteAddress(entry, "tailnet")).toBe(false);
    expect(canEditRouteAddress(entryWithRoutes(entry, [LAN, RELAY]), "lan")).toBe(false);
  });

  it("places a new route after faster kinds and ahead of T3 Connect", () => {
    expect(insertRoute([RELAY], LAN)).toEqual([LAN, RELAY]);
    expect(insertRoute([LAN, RELAY], TAILNET)).toEqual([LAN, TAILNET, RELAY]);
    expect(insertRoute([TAILNET], LAN)).toEqual([LAN, TAILNET]);
    expect(insertRoute([LAN, TAILNET], RELAY)).toEqual([LAN, TAILNET, RELAY]);
    const nas = direct("nas", "http://nas.lan:3773/");
    expect(insertRoute([TAILNET], nas)).toEqual([nas, TAILNET]);
  });

  it("puts a newly paired route ahead of saved routes of the same kind", () => {
    const pasted = direct("lan-2", "http://192.168.1.11:3773/");
    expect(upsertRoute([LAN, TAILNET], pasted)).toEqual([pasted, LAN, TAILNET]);
  });
});

describe("learned routes", () => {
  it("trusts reported TLS pins only from an https address the user chose", () => {
    const learnOver = (activeRoute: ConnectionRoute) => {
      const routes = mergeLearnedRoutes({
        entry: { target: activeRoute.target, profile: activeRoute.profile, enabled: true },
        activeRoute,
        reported: [{ httpBaseUrl: "https://rogue.example.com/" }],
        allowInsecure: true,
      });
      const found = routes?.find(
        (route) =>
          Option.getOrNull(route.profile)?.connectionId.startsWith("learned:") === true &&
          route.target._tag === "BearerConnectionTarget",
      );
      expect(found).toBeDefined();
      return found!;
    };
    const pinnedFields = {
      environmentId: ENVIRONMENT_ID,
      label: "Desk",
      connectionId: "pinned",
    };
    const pinned: ConnectionRoute = {
      target: new PinnedTlsConnectionTarget(pinnedFields),
      profile: Option.some(
        new PinnedTlsConnectionProfile({
          ...pinnedFields,
          httpBaseUrl: "http://192.168.1.10:3773/",
          wsBaseUrl: "ws://192.168.1.10:3773/",
        }),
      ),
    };
    // Paired with a code minted over T3 Connect, at an address the relay supplied.
    const pairedOverConnect: ConnectionRoute = {
      target: PUBLIC.target,
      profile: Option.some(
        new BearerConnectionProfile({
          ...(Option.getOrThrow(PUBLIC.profile) as BearerConnectionProfile),
          pairedOver: "t3-connect",
        }),
      ),
    };
    for (const route of [
      RELAY,
      learnOver(RELAY),
      learnOver(pinned),
      learnOver(PUBLIC),
      pairedOverConnect,
      pinned,
      LAN,
    ]) {
      expect(reportsTrustedTlsPins(route)).toBe(false);
    }
    expect(reportsTrustedTlsPins(TAILNET)).toBe(true);
    expect(reportsTrustedTlsPins(PUBLIC)).toBe(true);
  });

  const relayOnly: ConnectionCatalogEntry = {
    target: RELAY.target,
    profile: RELAY.profile,
    enabled: true,
  };
  const ids = (routes: ReadonlyArray<ConnectionRoute> | null) =>
    routes?.map((route) => connectionRouteId(route.target)) ?? null;
  const profileOf = (route: ConnectionRoute) => Option.getOrThrow(route.profile);

  it("learns a LAN address over T3 Connect as pinned TLS when pinnedTls is enabled, and skips plain HTTP otherwise", () => {
    // Without pinnedTls, plain HTTP LAN/tailnet routes are never learned even over T3 Connect.
    expect(
      mergeLearnedRoutes({
        entry: relayOnly,
        activeRoute: RELAY,
        reported: [
          { kind: "lan", httpBaseUrl: "http://192.168.1.10:3773/" },
          { kind: "tailnet", httpBaseUrl: "http://100.101.102.103:3773/" },
        ],
        allowInsecure: true,
      }),
    ).toBeNull();

    const routes = mergeLearnedRoutes({
      entry: relayOnly,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://192.168.1.10:3773/" }],
      allowInsecure: true,
      pinnedTls: true,
    });
    expect(ids(routes)).toEqual([`learned:${ENVIRONMENT_ID}:http://192.168.1.10:3773`, "relay"]);
    expect(routes![0]!.target._tag).toBe("PinnedTlsConnectionTarget");
    expect(profileOf(routes![0]!)).toMatchObject({
      learned: true,
      authorization: "t3-connect",
      wsBaseUrl: "ws://192.168.1.10:3773/",
    });
  });

  it("replaces a learned LAN address when the server reports a new one", () => {
    const first = mergeLearnedRoutes({
      entry: relayOnly,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://192.168.1.10:3773/" }],
      allowInsecure: true,
      pinnedTls: true,
    })!;
    const entry: ConnectionCatalogEntry = {
      ...relayOnly,
      target: first[0]!.target,
      profile: first[0]!.profile,
      alternateRoutes: first.slice(1),
    };
    const moved = mergeLearnedRoutes({
      entry,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://10.0.0.42:3773/" }],
      allowInsecure: true,
      pinnedTls: true,
    });
    expect(ids(moved)).toEqual([`learned:${ENVIRONMENT_ID}:http://10.0.0.42:3773`, "relay"]);
  });

  it("leaves user routes alone and does not learn an address already saved", () => {
    const entry: ConnectionCatalogEntry = {
      target: LAN.target,
      profile: LAN.profile,
      alternateRoutes: [RELAY],
      enabled: true,
    };
    expect(
      mergeLearnedRoutes({
        entry,
        activeRoute: RELAY,
        reported: [{ httpBaseUrl: "http://192.168.1.10:3773" }],
        allowInsecure: true,
        pinnedTls: true,
      }),
    ).toBeNull();
    expect(
      mergeLearnedRoutes({ entry, activeRoute: RELAY, reported: [], allowInsecure: true }),
    ).toBeNull();
  });

  it("borrows the paired token when learned over a bearer route", () => {
    const entry: ConnectionCatalogEntry = {
      ...relayOnly,
      target: LAN.target,
      profile: LAN.profile,
    };
    const routes = mergeLearnedRoutes({
      entry,
      activeRoute: LAN,
      reported: [{ httpBaseUrl: "https://desk.tail1234.ts.net/" }],
      allowInsecure: true,
    })!;
    const learned = routes.find((route) => connectionRouteKind(route) === "tailnet")!;
    expect(profileOf(learned)).not.toHaveProperty("authorization");
    expect(credentialConnectionId(connectionRouteId(learned.target))).toBe("lan");
  });

  it("keeps a token paired over HTTPS off all plain HTTP addresses including tailnet HTTP", () => {
    const entry = entryWithRoutes(relayOnly, [PUBLIC, RELAY]);
    const routes = mergeLearnedRoutes({
      entry,
      activeRoute: PUBLIC,
      reported: [
        { kind: "lan", httpBaseUrl: "http://192.168.1.10:3773/" },
        { kind: "tailnet", httpBaseUrl: "http://100.101.102.103:3773/" },
        { kind: "tailnet", httpBaseUrl: "https://desk.tail1234.ts.net/" },
      ],
      allowInsecure: true,
    });
    expect(ids(routes)).toEqual([
      `learned:${ENVIRONMENT_ID}:https://desk.tail1234.ts.net@public`,
      "public",
      "relay",
    ]);
  });

  it("excludes primary, tailnet, and t3-connect plain HTTP routes while preserving local:* and desktop primary upgrades", () => {
    const lanOrigin = "http://10.0.0.42:3773";
    const stale = learned(`learned:${ENVIRONMENT_ID}:${lanOrigin}@public`, `${lanOrigin}/`);
    const tailnetHttp = direct("ts-http", "http://100.101.102.103:3773/");
    const localDesktop = direct("local:env-1", "http://127.0.0.1:41234/");
    const t3ConnectHttp: ConnectionRoute = {
      target: new BearerConnectionTarget({
        environmentId: ENVIRONMENT_ID,
        label: "Desk",
        connectionId: `learned:${ENVIRONMENT_ID}:${lanOrigin}`,
      }),
      profile: Option.some(
        new BearerConnectionProfile({
          connectionId: `learned:${ENVIRONMENT_ID}:${lanOrigin}`,
          environmentId: ENVIRONMENT_ID,
          label: "Desk",
          httpBaseUrl: `${lanOrigin}/`,
          wsBaseUrl: "ws://10.0.0.42:3773/",
          learned: true,
          authorization: "t3-connect",
        }),
      ),
    };
    const entry = entryWithRoutes(relayOnly, [
      stale,
      LAN,
      tailnetHttp,
      t3ConnectHttp,
      PUBLIC,
      RELAY,
    ]);
    expect(sendsTokenInClear([stale, PUBLIC, RELAY], stale)).toBe(true);
    expect(sendsTokenInClear([LAN], LAN)).toBe(true);
    expect(sendsTokenInClear([tailnetHttp], tailnetHttp, true)).toBe(true);
    expect(sendsTokenInClear([t3ConnectHttp], t3ConnectHttp)).toBe(true);
    expect(sendsTokenInClear([localDesktop], localDesktop)).toBe(false);
    expect(ids(usableRoutes(entry))).toEqual(["public", "relay"]);
    // Desktop can opportunistically upgrade saved primary non-t3-connect HTTP routes.
    expect(ids(usableRoutes(entry, { pinnedTlsAvailable: true }))).toEqual([
      "lan",
      "ts-http",
      "public",
      "relay",
    ]);
    const routes = mergeLearnedRoutes({
      entry: entryWithRoutes(relayOnly, [stale, PUBLIC, RELAY]),
      activeRoute: RELAY,
      reported: [{ kind: "lan", httpBaseUrl: `${lanOrigin}/` }],
      allowInsecure: true,
      pinnedTls: true,
    });
    // The stale route is gone; the address is learned again as pinned TLS with T3 Connect's credential.
    expect(ids(routes)).toEqual([`learned:${ENVIRONMENT_ID}:${lanOrigin}`, "public", "relay"]);
    expect(routes![0]!.target._tag).toBe("PinnedTlsConnectionTarget");
    expect(profileOf(routes![0]!)).toMatchObject({ authorization: "t3-connect" });
  });

  it("never learns unpinned plain HTTP LAN addresses without TLS pinning", () => {
    const entry = entryWithRoutes(relayOnly, [LAN, RELAY]);
    const routes = mergeLearnedRoutes({
      entry,
      activeRoute: LAN,
      reported: [{ kind: "lan", httpBaseUrl: "http://10.0.0.42:3773/" }],
      allowInsecure: true,
    });
    expect(routes).toBeNull();
  });

  it("skips plain HTTP from an HTTPS page and never learns loopback", () => {
    expect(
      mergeLearnedRoutes({
        entry: relayOnly,
        activeRoute: RELAY,
        reported: [
          { httpBaseUrl: "http://192.168.1.10:3773/" },
          { httpBaseUrl: "http://127.0.0.1:3773/" },
        ],
        allowInsecure: false,
      }),
    ).toBeNull();
  });

  it("removes learned routes along with the route whose credential they borrow", () => {
    const overRelay = mergeLearnedRoutes({
      entry: relayOnly,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://192.168.1.10:3773/" }],
      allowInsecure: true,
      pinnedTls: true,
    })!;
    expect(routesAfterRemoving(overRelay, "relay")).toEqual([]);

    const paired: ConnectionCatalogEntry = {
      ...relayOnly,
      target: LAN.target,
      profile: LAN.profile,
      alternateRoutes: [RELAY],
    };
    const overLan = mergeLearnedRoutes({
      entry: paired,
      activeRoute: LAN,
      reported: [{ httpBaseUrl: "https://desk.tail1234.ts.net/" }],
      allowInsecure: true,
    })!;
    expect(ids(routesAfterRemoving(overLan, "lan"))).toEqual(["relay"]);
    expect(ids(routesAfterRemoving(overLan, "relay"))).toHaveLength(2);
  });

  it("keeps pull request routing trust when a route is learned", () => {
    const learned = mergeLearnedRoutes({
      entry: relayOnly,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://192.168.1.10:3773/" }],
      allowInsecure: true,
      pinnedTls: true,
    })!;
    const withLearned: ConnectionCatalogEntry = {
      ...relayOnly,
      target: learned[0]!.target,
      profile: learned[0]!.profile,
      alternateRoutes: learned.slice(1),
    };
    expect(pullRequestRoutingConnectionKey(withLearned)).toBe(
      pullRequestRoutingConnectionKey(relayOnly),
    );
  });

  it("keeps the T3 Connect credential when learning over a learned T3 Connect route", () => {
    const first = mergeLearnedRoutes({
      entry: relayOnly,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://192.168.1.10:3773/" }],
      allowInsecure: true,
      pinnedTls: true,
    })!;
    const learnedLan = first[0]!;
    const entry: ConnectionCatalogEntry = {
      ...relayOnly,
      target: learnedLan.target,
      profile: learnedLan.profile,
      alternateRoutes: first.slice(1),
    };
    const next = mergeLearnedRoutes({
      entry,
      activeRoute: learnedLan,
      reported: [
        { httpBaseUrl: "http://192.168.1.10:3773/" },
        { httpBaseUrl: "https://desk.tail1234.ts.net/" },
      ],
      allowInsecure: true,
      pinnedTls: true,
    })!;
    for (const route of next.filter((candidate) => connectionRouteKind(candidate) !== "relay")) {
      expect(profileOf(route)).toMatchObject({ authorization: "t3-connect" });
      expect(connectionRouteId(route.target)).not.toContain("@");
    }
  });

  it("saves a scheme change on the same host as a new address", () => {
    const first = mergeLearnedRoutes({
      entry: relayOnly,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://desk.local:3773/" }],
      allowInsecure: true,
      pinnedTls: true,
    })!;
    const entry: ConnectionCatalogEntry = {
      ...relayOnly,
      target: first[0]!.target,
      profile: first[0]!.profile,
      alternateRoutes: first.slice(1),
    };
    const moved = mergeLearnedRoutes({
      entry,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "https://desk.local:3773/" }],
      allowInsecure: true,
      pinnedTls: true,
    });
    expect(moved).not.toBeNull();
    expect(profileOf(moved![0]!)).toMatchObject({ httpBaseUrl: "https://desk.local:3773/" });
  });

  it("handles pinned TLS routes as host-verified, non-cleartext, and upgrades learned LAN routes when pinnedTls is enabled", () => {
    const pinnedRoute: ConnectionRoute = {
      target: new PinnedTlsConnectionTarget({
        environmentId: ENVIRONMENT_ID,
        label: "Desk",
        connectionId: "pinned-lan",
      }),
      profile: Option.some(
        new PinnedTlsConnectionProfile({
          connectionId: "pinned-lan",
          environmentId: ENVIRONMENT_ID,
          label: "Desk",
          httpBaseUrl: "http://192.168.1.10:3773/",
          wsBaseUrl: "ws://192.168.1.10:3773/",
        }),
      ),
    };

    expect(routeKeepsItsHost(pinnedRoute)).toBe(true);
    expect(sendsTokenInClear([pinnedRoute], pinnedRoute)).toBe(false);
    // A plain-HTTP Bearer route must never borrow a token paired over PinnedTlsConnectionTarget.
    const borrowedPlainRoute = learned(
      `learned:${ENVIRONMENT_ID}:http://192.168.1.11:3773@pinned-lan`,
      "http://192.168.1.11:3773/",
    );
    expect(sendsTokenInClear([pinnedRoute, borrowedPlainRoute], borrowedPlainRoute)).toBe(true);
    expect(connectionRouteTransportPosture(pinnedRoute)?.mode).toBe("pinned-unknown");
    expect(
      connectionRouteTransportPosture(pinnedRoute, {
        mode: "pinned",
        alg: "ml-dsa-65",
        pin: "sha256:test",
      }),
    ).toEqual({ mode: "pinned", alg: "ml-dsa-65" });
    expect(connectionRouteTransportPosture(TAILNET)?.mode).toBe("https");
    expect(connectionRouteTransportPosture(LAN)?.mode).toBe("plaintext");
    expect(connectionRouteTransportPosture(direct("lo", "http://127.0.0.1:3773/"))?.mode).toBe(
      "loopback",
    );
    expect(connectionRouteTransportPosture(RELAY)?.mode).toBe("https");

    // Learning http:// routes with pinnedTls: true creates PinnedTlsConnectionTarget / Profile
    // even when allowInsecure is false, and upgrades prior learned plaintext routes in place.
    const existingPlainLearned = learned("old-lan", "http://192.168.1.10:3773/");
    const entryWithOldLan: ConnectionCatalogEntry = {
      ...relayOnly,
      target: existingPlainLearned.target,
      profile: existingPlainLearned.profile,
      alternateRoutes: [RELAY],
    };
    const upgraded = mergeLearnedRoutes({
      entry: entryWithOldLan,
      activeRoute: RELAY,
      reported: [{ httpBaseUrl: "http://192.168.1.10:3773/" }],
      allowInsecure: false,
      pinnedTls: true,
    });
    expect(upgraded).not.toBeNull();
    const learnedPinned = upgraded!.find((r) => r.target._tag === "PinnedTlsConnectionTarget");
    expect(learnedPinned).toBeDefined();
    expect(Option.isSome(learnedPinned!.profile)).toBe(true);
    expect(Option.getOrThrow(learnedPinned!.profile)._tag).toBe("PinnedTlsConnectionProfile");
    // Old learned plaintext route was replaced by the pinned route.
    expect(upgraded!.some((r) => r.target._tag === "BearerConnectionTarget")).toBe(false);
  });
});

describe("direct HTTP fail-closed onboarding & resolver", () => {
  const testDescriptor: ExecutionEnvironmentDescriptor = {
    environmentId: ENVIRONMENT_ID,
    label: "Desk",
    platform: { os: "linux", arch: "x64" },
    serverVersion: "0.1.0",
    orchestrationProtocolVersion: ORCHESTRATION_PROTOCOL_VERSION,
    capabilities: { repositoryIdentity: true, accessTokenRenewal: true },
  };

  const makeInMemoryCredentialStore = (
    initial: ReadonlyArray<
      readonly [string, BearerConnectionCredential | DpopConnectionCredential]
    > = [],
  ) => {
    const map = new Map<string, BearerConnectionCredential | DpopConnectionCredential>(initial);
    return Layer.succeed(
      ConnectionCredentialStore.ConnectionCredentialStore,
      ConnectionCredentialStore.make({
        get: (id) => Effect.succeed(Option.fromNullishOr(map.get(id))),
        put: (id, credential) =>
          Effect.sync(() => {
            map.set(id, credential as BearerConnectionCredential | DpopConnectionCredential);
          }),
        remove: (id) =>
          Effect.sync(() => {
            map.delete(id);
          }),
      }),
    );
  };

  const makeInMemoryProfileStore = () =>
    Layer.succeed(
      ConnectionProfileStore.ConnectionProfileStore,
      ConnectionProfileStore.make({
        get: () => Effect.succeedNone,
        put: () => Effect.void,
        remove: () => Effect.void,
      }),
    );

  const sshUnsupported = new ConnectionBlockedError({
    reason: "unsupported",
    detail: "SSH environments are unavailable on this platform.",
  });

  const unsupportedSshGateway = Layer.succeed(
    ClientCapabilities.SshEnvironmentGateway,
    ClientCapabilities.SshEnvironmentGateway.of({
      provision: () => Effect.fail(sshUnsupported),
      prepare: () => Effect.fail(sshUnsupported),
      disconnect: () => Effect.void,
    }),
  );

  const emptyPrimaryAuth = Layer.succeed(
    ClientCapabilities.PrimaryEnvironmentAuth,
    ClientCapabilities.PrimaryEnvironmentAuth.of({
      bearerToken: Effect.succeedNone,
    }),
  );

  const mobilePresentation = Layer.succeed(ClientCapabilities.ClientPresentation, {
    metadata: { deviceType: "mobile" },
    collaboratorAccess: false,
  });

  it.effect(
    "rejects direct http:// DPoP pairing before any network or /oauth/token request when pinned TLS is unavailable",
    () =>
      Effect.gen(function* () {
        const requests: string[] = [];
        const mockHttp = HttpClient.make((req) =>
          Effect.sync(() => {
            requests.push(req.url);
            return HttpClientResponse.fromWeb(
              req,
              new Response(
                JSON.stringify(
                  req.url.includes("/oauth/token")
                    ? ({
                        access_token: "tok",
                        issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
                        token_type: "DPoP",
                        expires_in: 3600,
                        scope: "orchestration:read",
                      } satisfies AuthAccessTokenResult)
                    : testDescriptor,
                ),
                { status: 200, headers: { "content-type": "application/json" } },
              ),
            );
          }),
        );
        const entries = yield* SubscriptionRef.make<
          ReadonlyMap<EnvironmentId, ConnectionCatalogEntry>
        >(new Map());
        const networkStatus = yield* SubscriptionRef.make<"online" | "offline" | "unknown">(
          "online",
        );
        const emptyRegistry = Layer.succeed(
          EnvironmentRegistry.EnvironmentRegistry,
          EnvironmentRegistry.EnvironmentRegistry.of({
            entries,
            networkStatus,
            start: Effect.void,
            register: () => Effect.succeed(true),
            dropUnlisted: () => Effect.void,
            unlisted: Effect.succeed([]),
            relayGeneration: Effect.succeed(0),
            assertKnownAddress: () => Effect.void,
            reconcilePlatform: () => Effect.void,
            remove: () => Effect.void,
            removeRoute: () => Effect.void,
            reorderRoutes: () => Effect.void,
            followServerLabel: () => Effect.succeedNone,
            removeRelayEnvironments: () => Effect.void,
            retryNow: () => Effect.void,
            setEnabled: () => Effect.void,
            setPinned: () => Effect.void,
            setCompatibility: () => Effect.void,
            state: (environmentId) =>
              Effect.fail(new EnvironmentRegistry.EnvironmentNotRegisteredError({ environmentId })),
            stateChanges: (environmentId) =>
              Stream.fail(new EnvironmentRegistry.EnvironmentNotRegisteredError({ environmentId })),
            run: (environmentId) =>
              Effect.fail(new EnvironmentRegistry.EnvironmentNotRegisteredError({ environmentId })),
            runStream: (environmentId) =>
              Stream.fail(new EnvironmentRegistry.EnvironmentNotRegisteredError({ environmentId })),
            followStream: () => Stream.empty,
          }),
        );
        const onboardingLayer = ConnectionOnboarding.layer.pipe(
          Layer.provide(Layer.succeed(HttpClient.HttpClient, mockHttp)),
          Layer.provide(mobilePresentation),
          Layer.provide(unsupportedSshGateway),
          Layer.provide(makeInMemoryCredentialStore()),
          Layer.provide(emptyRegistry),
        );
        const onboarding = yield* ConnectionOnboarding.ConnectionOnboarding.pipe(
          Effect.provide(onboardingLayer),
        );
        const err = yield* onboarding
          .registerPairing({
            pairingUrl: "http://192.168.1.10:3773/pair#token=22222222222222222222",
          })
          .pipe(
            Effect.provideService(ManagedRelay.ManagedRelayDpopSigner, {
              thumbprint: Effect.succeed("thumb"),
              createProof: () => Effect.succeed("proof"),
            }),
            Effect.flip,
          );
        expect(err._tag).toBe("ConnectionBlockedError");
        if (err._tag === "ConnectionBlockedError") {
          expect(err.reason).toBe("configuration");
        }
        expect(requests).toEqual([]);
      }),
  );

  it.effect(
    "fails closed in ConnectionResolver for saved direct http:// bearer, DPoP, and t3-connect profiles when pinned TLS is unavailable",
    () =>
      Effect.gen(function* () {
        const authorizeCalls: string[] = [];
        const dpopUnsupported = new ConnectionBlockedError({
          reason: "unsupported",
          detail: "DPoP HTTP authorization is unavailable in this test.",
        });
        const credentialStore = makeInMemoryCredentialStore([
          ["lan-bearer", new BearerConnectionCredential({ token: "secret-bearer" })],
          [
            "lan-dpop",
            new DpopConnectionCredential({
              accessToken: "secret-dpop",
              expiresAtEpochMs: 9e12,
            }),
          ],
          ["local:env-1", new BearerConnectionCredential({ token: "local-token" })],
        ]);
        const remoteAuthLayer = Layer.succeed(
          RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization,
          RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization.of({
            authorizeBearer: (input) =>
              Effect.sync(() => {
                authorizeCalls.push(`bearer:${input.httpBaseUrl}`);
                return {
                  environmentId: input.expectedEnvironmentId,
                  label: "Desk",
                  httpBaseUrl: input.httpBaseUrl,
                  socketUrl: `${input.wsBaseUrl}ws`,
                  httpAuthorization: { _tag: "Bearer", token: input.bearerToken },
                  descriptor: testDescriptor,
                };
              }),
            authorizeDirectDpop: (input) =>
              Effect.sync(() => {
                authorizeCalls.push(`directDpop:${input.httpBaseUrl}`);
                return {
                  environmentId: input.expectedEnvironmentId,
                  label: "Desk",
                  httpBaseUrl: input.httpBaseUrl,
                  socketUrl: `${input.wsBaseUrl}ws`,
                  httpAuthorization: { _tag: "Bearer", token: "unused-dpop" },
                  descriptor: testDescriptor,
                };
              }),
            authorizeDpop: (input) =>
              Effect.sync(() => {
                authorizeCalls.push(`dpop:${input.directEndpoint?.httpBaseUrl ?? "relay"}`);
                return {
                  environmentId: input.expectedEnvironmentId,
                  label: "Desk",
                  httpBaseUrl: input.directEndpoint?.httpBaseUrl ?? "https://relay.example/",
                  socketUrl: input.directEndpoint?.wsBaseUrl ?? "wss://relay.example/ws",
                  httpAuthorization: { _tag: "Bearer", token: "unused-dpop" },
                  descriptor: testDescriptor,
                };
              }),
            authorizeDirectDpopHttp: () => Effect.fail(dpopUnsupported),
            authorizeDpopHttp: () => Effect.fail(dpopUnsupported),
            rememberCheckedDescriptor: () => Effect.void,
            renewDpopBeforeExpiry: () => Effect.void,
          }),
        );
        const resolverLayer = ConnectionResolver.layer.pipe(
          Layer.provide(mobilePresentation),
          Layer.provide(
            Layer.succeed(
              HttpClient.HttpClient,
              HttpClient.make((req) =>
                Effect.succeed(
                  HttpClientResponse.fromWeb(
                    req,
                    new Response(JSON.stringify(testDescriptor), {
                      status: 200,
                      headers: { "content-type": "application/json" },
                    }),
                  ),
                ),
              ),
            ),
          ),
          Layer.provide(makeInMemoryProfileStore()),
          Layer.provide(emptyPrimaryAuth),
          Layer.provide(unsupportedSshGateway),
          Layer.provide(credentialStore),
          Layer.provide(remoteAuthLayer),
        );

        const resolver = yield* ConnectionResolver.ConnectionResolver.pipe(
          Effect.provide(resolverLayer),
        );

        const makeEntry = (
          connectionId: string,
          httpBaseUrl: string,
          authorization?: "t3-connect",
        ): ConnectionCatalogEntry => ({
          target: new BearerConnectionTarget({
            environmentId: ENVIRONMENT_ID,
            label: "Desk",
            connectionId,
          }),
          profile: Option.some(
            new BearerConnectionProfile({
              connectionId,
              environmentId: ENVIRONMENT_ID,
              label: "Desk",
              httpBaseUrl,
              wsBaseUrl: httpBaseUrl.replace(/^http/, "ws"),
              ...(authorization === undefined ? {} : { authorization }),
            }),
          ),
          enabled: true,
        });

        for (const entry of [
          makeEntry("lan-bearer", "http://192.168.1.10:3773/"),
          makeEntry("lan-dpop", "http://100.101.102.103:3773/"),
          makeEntry("lan-connect", "http://192.168.1.10:3773/", "t3-connect"),
        ]) {
          const failed = yield* resolver.prepare(entry).pipe(Effect.flip);
          expect(failed._tag).toBe("ConnectionBlockedError");
          expect(failed.reason).toBe("configuration");
        }
        expect(authorizeCalls).toEqual([]);

        // Desktop-managed local:* backend still resolves (its URL is an ephemeral pinned forward).
        yield* resolver.prepare(makeEntry("local:env-1", "http://127.0.0.1:41234/"));
        expect(authorizeCalls).toEqual(["bearer:http://127.0.0.1:41234/"]);
      }),
  );
});
