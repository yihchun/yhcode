import { EnvironmentId, ForwardCompatibleArray } from "@t3tools/contracts/baseSchemas";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";

import {
  type ConnectionRegistration,
  ConnectionCredential,
  ConnectionProfile,
} from "../connection/catalog.ts";
import { type ConnectionTarget, PersistedConnectionTarget } from "../connection/model.ts";
import { connectionRouteId, RELAY_ROUTE_ID, routesAfterRemoving } from "../connection/routes.ts";
import * as TokenStore from "../authorization/tokenStore.ts";
import { StoredPullRequestRoutingPermission } from "../connection/pullRequestRoutingPermissions.ts";

export const StoredConnectionCredential = Schema.Struct({
  connectionId: Schema.String,
  credential: ConnectionCredential,
});
export type StoredConnectionCredential = typeof StoredConnectionCredential.Type;

export const StoredLastConnectedRoute = Schema.Struct({
  environmentId: EnvironmentId,
  routeId: Schema.String,
});
export type StoredLastConnectedRoute = typeof StoredLastConnectedRoute.Type;

const StoredHeaderAddress = Schema.Struct({
  environmentId: EnvironmentId,
  httpBaseUrl: Schema.String,
});
// Leases and hotspots give a machine new addresses. The older ones only cost a ticket request.
const MAX_HEADER_ADDRESSES_PER_ENVIRONMENT = 8;

export const ConnectionCatalogDocument = Schema.Struct({
  schemaVersion: Schema.Literal(1),
  targets: Schema.Array(PersistedConnectionTarget),
  profiles: Schema.Array(ConnectionProfile),
  credentials: Schema.Array(StoredConnectionCredential),
  remoteDpopTokens: Schema.Array(TokenStore.RemoteDpopAccessToken),
  // Pull request routing grants. The field name predates the rename and stays, so older and
  // newer clients sharing this document keep reading and revoking the same grants.
  githubRoutingPermissions: Schema.optionalKey(Schema.Array(StoredPullRequestRoutingPermission)),
  disabledEnvironmentIds: Schema.Array(EnvironmentId).pipe(
    Schema.withDecodingDefaultKey(Effect.succeed([])),
  ),
  // Environments removed on this device. T3 Connect does not add these back by itself.
  removedEnvironmentIds: Schema.optionalKey(Schema.Array(EnvironmentId)),
  // Environments mid-removal (pin deletion / catalog cleanup pending); never connect or enable.
  removingEnvironmentIds: Schema.optionalKey(Schema.Array(EnvironmentId)),
  // Environments the T3 Connect account stopped listing. Their data stays for when it lists them
  // again, and goes with a sign-out.
  unlistedEnvironmentIds: Schema.optionalKey(Schema.Array(EnvironmentId)),
  pinnedEnvironmentIds: Schema.Array(EnvironmentId).pipe(
    Schema.withDecodingDefaultKey(Effect.succeed([])),
  ),
  lastConnectedRoutes: Schema.optionalKey(Schema.Array(StoredLastConnectedRoute)),
  /** What `HeaderAddressStore` keeps. */
  headerAddresses: Schema.optionalKey(Schema.Array(StoredHeaderAddress)),
});
export type ConnectionCatalogDocument = typeof ConnectionCatalogDocument.Type;

/**
 * Fault-tolerant decoder for persisted catalogs: an undecodable future target or profile record
 * drops only that route/environment instead of discarding unrelated environments.
 */
export const ConnectionCatalogDocumentLenient = Schema.Struct({
  schemaVersion: Schema.Literal(1),
  targets: ForwardCompatibleArray(PersistedConnectionTarget),
  profiles: ForwardCompatibleArray(ConnectionProfile),
  credentials: ForwardCompatibleArray(StoredConnectionCredential),
  remoteDpopTokens: ForwardCompatibleArray(TokenStore.RemoteDpopAccessToken),
  githubRoutingPermissions: Schema.optionalKey(
    ForwardCompatibleArray(StoredPullRequestRoutingPermission),
  ),
  disabledEnvironmentIds: ForwardCompatibleArray(EnvironmentId).pipe(
    Schema.withDecodingDefaultKey(Effect.succeed([])),
  ),
  removedEnvironmentIds: Schema.optionalKey(ForwardCompatibleArray(EnvironmentId)),
  removingEnvironmentIds: Schema.optionalKey(ForwardCompatibleArray(EnvironmentId)),
  pinnedEnvironmentIds: ForwardCompatibleArray(EnvironmentId).pipe(
    Schema.withDecodingDefaultKey(Effect.succeed([])),
  ),
  lastConnectedRoutes: Schema.optionalKey(ForwardCompatibleArray(StoredLastConnectedRoute)),
});

const decodeStrictCatalogJson = Schema.decodeUnknownEffect(
  Schema.fromJsonString(ConnectionCatalogDocument),
);
const decodeLenientCatalogJson = Schema.decodeUnknownEffect(
  Schema.fromJsonString(ConnectionCatalogDocumentLenient),
);

/**
 * Decodes a persisted catalog JSON string. If strict decoding fails only because of individual
 * undecodable entries (e.g. a future record kind after a downgrade), drops only those entries
 * and any targets whose required profile could not decode.
 */
export function decodeConnectionCatalogDocumentRecoverable(
  raw: string,
): Effect.Effect<
  { readonly document: ConnectionCatalogDocument; readonly droppedUnknownEntries: boolean },
  Schema.SchemaError
> {
  return decodeStrictCatalogJson(raw).pipe(
    Effect.map((document) => ({ document, droppedUnknownEntries: false })),
    Effect.catch(() =>
      decodeLenientCatalogJson(raw).pipe(
        Effect.map((decoded) => {
          const profileIds = new Set(decoded.profiles.map((profile) => profile.connectionId));
          const targets = decoded.targets.filter((target) => {
            const id = connectionIdOf(target);
            return id === null || profileIds.has(id);
          });
          const keptIds = new Set(targets.flatMap((target) => connectionIdOf(target) ?? []));
          const keptEnvs = new Set(targets.map((target) => target.environmentId));
          return {
            document: {
              ...decoded,
              targets,
              profiles: decoded.profiles.filter((profile) => keptIds.has(profile.connectionId)),
              credentials: decoded.credentials.filter((cred) => keptIds.has(cred.connectionId)),
              disabledEnvironmentIds: decoded.disabledEnvironmentIds.filter((id) =>
                keptEnvs.has(id),
              ),
              // Platform-provided environments have no persisted target, so pins cannot be pruned by keptEnvs.
              pinnedEnvironmentIds: decoded.pinnedEnvironmentIds,
              ...(decoded.lastConnectedRoutes === undefined
                ? {}
                : {
                    lastConnectedRoutes: decoded.lastConnectedRoutes.filter((entry) =>
                      keptEnvs.has(entry.environmentId),
                    ),
                  }),
            } satisfies ConnectionCatalogDocument,
            droppedUnknownEntries: true,
          };
        }),
      ),
    ),
  );
}

export const EMPTY_CONNECTION_CATALOG_DOCUMENT: ConnectionCatalogDocument = Object.freeze({
  schemaVersion: 1,
  targets: [],
  profiles: [],
  credentials: [],
  remoteDpopTokens: [],
  disabledEnvironmentIds: [],
  pinnedEnvironmentIds: [],
});

export function replaceCatalogValue<A>(
  values: ReadonlyArray<A>,
  key: (value: A) => string,
  next: A,
): ReadonlyArray<A> {
  const nextKey = key(next);
  return [...values.filter((value) => key(value) !== nextKey), next];
}

export function removeCatalogValue<A>(
  values: ReadonlyArray<A>,
  key: (value: A) => string,
  removedKey: string,
): ReadonlyArray<A> {
  return values.filter((value) => key(value) !== removedKey);
}

function connectionIdOf(target: ConnectionTarget): string | null {
  switch (target._tag) {
    case "PrimaryConnectionTarget":
    case "RelayConnectionTarget":
      return null;
    case "BearerConnectionTarget":
    case "SshConnectionTarget":
    case "PinnedTlsConnectionTarget":
      return target.connectionId;
  }
}

function routeKey(target: ConnectionTarget): string {
  return connectionIdOf(target) ?? target._tag;
}

function removeRouteMetadata(
  document: ConnectionCatalogDocument,
  removed: ReadonlyArray<ConnectionTarget>,
): ConnectionCatalogDocument {
  const connectionIds = new Set(removed.flatMap((target) => connectionIdOf(target) ?? []));
  const relayRemoved = removed.some((target) => target._tag === "RelayConnectionTarget");
  const environmentIds = new Set(removed.map((target) => target.environmentId));
  return {
    ...document,
    profiles: document.profiles.filter((value) => !connectionIds.has(value.connectionId)),
    credentials: document.credentials.filter((value) => !connectionIds.has(value.connectionId)),
    remoteDpopTokens: relayRemoved
      ? document.remoteDpopTokens.filter((value) => !environmentIds.has(value.environmentId))
      : document.remoteDpopTokens,
  };
}

export function catalogRoutes(
  document: ConnectionCatalogDocument,
  environmentId: EnvironmentId,
): ReadonlyArray<PersistedConnectionTarget> {
  return document.targets.filter((target) => target.environmentId === environmentId);
}

/**
 * Records owned by a dropped route go with it; the environment keeps its
 * position in the catalog. An empty list leaves the environment's other records
 * in place; use `removeConnectionFromCatalog` to forget the environment.
 */
export function setRoutesInCatalog(
  document: ConnectionCatalogDocument,
  environmentId: EnvironmentId,
  routes: ReadonlyArray<PersistedConnectionTarget>,
): ConnectionCatalogDocument {
  const kept = new Set(routes.map(routeKey));
  const dropped = catalogRoutes(document, environmentId).filter(
    (target) => !kept.has(routeKey(target)),
  );
  const firstIndex = document.targets.findIndex((target) => target.environmentId === environmentId);
  const others = document.targets.filter((target) => target.environmentId !== environmentId);
  const insertAt =
    firstIndex === -1
      ? others.length
      : document.targets.slice(0, firstIndex).filter((t) => t.environmentId !== environmentId)
          .length;
  const keptRouteIds = new Set(routes.map(connectionRouteId));
  const lastConnectedRoutes =
    document.lastConnectedRoutes === undefined
      ? undefined
      : document.lastConnectedRoutes.filter(
          (entry) => entry.environmentId !== environmentId || keptRouteIds.has(entry.routeId),
        );
  return {
    ...removeRouteMetadata(document, dropped),
    targets: [...others.slice(0, insertAt), ...routes, ...others.slice(insertAt)],
    ...(lastConnectedRoutes === undefined ? {} : { lastConnectedRoutes }),
    ...(document.headerAddresses === undefined || routes.length > 0
      ? {}
      : {
          headerAddresses: document.headerAddresses.filter(
            (entry) => entry.environmentId !== environmentId,
          ),
        }),
  };
}

function withoutRemovingEnvironmentId(
  document: ConnectionCatalogDocument,
  environmentId: EnvironmentId,
): ConnectionCatalogDocument {
  if (document.removingEnvironmentIds?.includes(environmentId) !== true) {
    return document;
  }
  const remaining = document.removingEnvironmentIds.filter((id) => id !== environmentId);
  const { removingEnvironmentIds: _dropped, ...rest } = document;
  return remaining.length === 0 ? rest : { ...rest, removingEnvironmentIds: remaining };
}

export function markConnectionRemovingInCatalog(
  document: ConnectionCatalogDocument,
  environmentId: EnvironmentId,
): ConnectionCatalogDocument {
  const alreadyRemoving = document.removingEnvironmentIds?.includes(environmentId) === true;
  const registered = document.targets.some((target) => target.environmentId === environmentId);
  const alreadyDisabled = !registered || document.disabledEnvironmentIds.includes(environmentId);
  if (alreadyRemoving && alreadyDisabled) {
    return document;
  }
  const disabled = alreadyDisabled
    ? document
    : setConnectionEnabledInCatalog(document, environmentId, false);
  if (alreadyRemoving) {
    return disabled;
  }
  return {
    ...disabled,
    removingEnvironmentIds: [...(disabled.removingEnvironmentIds ?? []), environmentId],
  };
}

export function registerConnectionInCatalog(
  document: ConnectionCatalogDocument,
  registration: ConnectionRegistration,
  routes: ReadonlyArray<PersistedConnectionTarget> = [registration.target],
): ConnectionCatalogDocument {
  const environmentId = registration.target.environmentId;
  const routed = setRoutesInCatalog(document, environmentId, routes);
  const clearedRemoving =
    routed.removingEnvironmentIds?.includes(environmentId) === true
      ? setConnectionEnabledInCatalog(
          withoutRemovingEnvironmentId(routed, environmentId),
          environmentId,
          true,
        )
      : routed;
  const next = { ...clearedRemoving };
  for (const key of ["removedEnvironmentIds", "unlistedEnvironmentIds"] as const) {
    const ids = clearedRemoving[key];
    if (ids?.includes(environmentId)) next[key] = ids.filter((id) => id !== environmentId);
  }

  switch (registration._tag) {
    case "RelayConnectionRegistration":
      return next;
    case "BearerConnectionRegistration":
    case "SshConnectionRegistration":
    case "PinnedTlsConnectionRegistration":
      return {
        ...next,
        profiles: replaceCatalogValue(
          next.profiles,
          (value) => value.connectionId,
          registration.profile,
        ),
        credentials: replaceCatalogValue(next.credentials, (value) => value.connectionId, {
          connectionId: registration.target.connectionId,
          credential: registration.credential,
        }),
      };
  }
}

/** What is left of an environment's routes without T3 Connect. */
export function routesWithoutConnect(
  targets: ReadonlyArray<PersistedConnectionTarget>,
  profileOf: (connectionId: string) => ConnectionProfile | undefined,
): ReadonlyArray<PersistedConnectionTarget> {
  const kept = routesAfterRemoving(
    targets.map((target) => ({
      target,
      profile: Option.fromUndefinedOr(profileOf(routeKey(target))),
    })),
    RELAY_ROUTE_ID,
  );
  return targets.filter((target) => kept.some((route) => route.target === target));
}

/** Records the removal, so T3 Connect discovery does not add the environment back. */
export function removeConnectionFromCatalog(
  document: ConnectionCatalogDocument,
  environmentId: EnvironmentId,
  options?: { readonly preservePin?: boolean; readonly connectOnly?: boolean },
): ConnectionCatalogDocument {
  if (options?.connectOnly === true) {
    const kept = routesWithoutConnect(catalogRoutes(document, environmentId), (connectionId) =>
      document.profiles.find((profile) => profile.connectionId === connectionId),
    );
    const next = setRoutesInCatalog(document, environmentId, kept);
    if (kept.length > 0) return next;
    const switchedOn = setConnectionEnabledInCatalog(next, environmentId, true);
    return {
      // Added again it is a new machine, neither switched off nor pinned.
      ...setConnectionPinnedInCatalog(switchedOn, environmentId, false),
      unlistedEnvironmentIds: [
        ...(next.unlistedEnvironmentIds ?? []).filter((id) => id !== environmentId),
        environmentId,
      ],
    };
  }
  const next = withoutRemovingEnvironmentId(
    setRoutesInCatalog(document, environmentId, []),
    environmentId,
  );
  return {
    ...next,
    removedEnvironmentIds: [
      ...(next.removedEnvironmentIds ?? []).filter((id) => id !== environmentId),
      environmentId,
    ],
    remoteDpopTokens: removeCatalogValue(
      next.remoteDpopTokens,
      (value) => value.environmentId,
      environmentId,
    ),
    disabledEnvironmentIds: removeCatalogValue(
      next.disabledEnvironmentIds,
      (value) => value,
      environmentId,
    ),
    pinnedEnvironmentIds: options?.preservePin
      ? next.pinnedEnvironmentIds
      : removeCatalogValue(next.pinnedEnvironmentIds, (value) => value, environmentId),
    ...(next.githubRoutingPermissions === undefined
      ? {}
      : {
          githubRoutingPermissions: next.githubRoutingPermissions.filter(
            (permission) => permission.environmentId !== environmentId,
          ),
        }),
  };
}

export function setConnectionEnabledInCatalog(
  document: ConnectionCatalogDocument,
  environmentId: EnvironmentId,
  enabled: boolean,
): ConnectionCatalogDocument {
  const registered = document.targets.some((target) => target.environmentId === environmentId);
  const without = removeCatalogValue(
    document.disabledEnvironmentIds,
    (value) => value,
    environmentId,
  );
  return {
    ...document,
    disabledEnvironmentIds: registered && !enabled ? [...without, environmentId] : without,
  };
}

export function forgetRemovedConnectionsInCatalog(
  document: ConnectionCatalogDocument,
): ConnectionCatalogDocument {
  const { removedEnvironmentIds: _removed, unlistedEnvironmentIds: _unlisted, ...rest } = document;
  return rest;
}

export function setConnectionPinnedInCatalog(
  document: ConnectionCatalogDocument,
  environmentId: EnvironmentId,
  pinned: boolean,
): ConnectionCatalogDocument {
  const alreadyPinned = document.pinnedEnvironmentIds.includes(environmentId);
  if (alreadyPinned === pinned) {
    return document;
  }
  const without = removeCatalogValue(
    document.pinnedEnvironmentIds,
    (value) => value,
    environmentId,
  );
  return {
    ...document,
    pinnedEnvironmentIds: pinned ? [...without, environmentId] : without,
  };
}

export function lastConnectedRoutesFromCatalog(
  document: ConnectionCatalogDocument,
): ReadonlyMap<EnvironmentId, string> {
  return new Map(
    (document.lastConnectedRoutes ?? []).map((entry) => [entry.environmentId, entry.routeId]),
  );
}

export function setLastConnectedRouteInCatalog(
  document: ConnectionCatalogDocument,
  environmentId: EnvironmentId,
  routeId: string | null,
): ConnectionCatalogDocument {
  const existing = document.lastConnectedRoutes ?? [];
  const current = existing.find((entry) => entry.environmentId === environmentId)?.routeId ?? null;
  if (current === routeId) return document;
  if (routeId === null) {
    return {
      ...document,
      lastConnectedRoutes: removeCatalogValue(
        existing,
        (value) => value.environmentId,
        environmentId,
      ),
    };
  }
  const hasRoute = document.targets.some(
    (target) => target.environmentId === environmentId && connectionRouteId(target) === routeId,
  );
  if (!hasRoute) return document;
  return {
    ...document,
    lastConnectedRoutes: replaceCatalogValue(existing, (value) => value.environmentId, {
      environmentId,
      routeId,
    }),
  };
}

export function setHeaderAddressInCatalog(
  document: ConnectionCatalogDocument,
  environmentId: EnvironmentId,
  httpBaseUrl: string,
  opens: boolean,
): ConnectionCatalogDocument {
  // Removed while it connected.
  if (!document.targets.some((target) => target.environmentId === environmentId)) return document;
  const others = (document.headerAddresses ?? []).filter(
    (entry) => entry.environmentId !== environmentId,
  );
  const own = (document.headerAddresses ?? []).filter(
    (entry) => entry.environmentId === environmentId && entry.httpBaseUrl !== httpBaseUrl,
  );
  if (opens) own.push({ environmentId, httpBaseUrl });
  return {
    ...document,
    headerAddresses: [...others, ...own.slice(-MAX_HEADER_ADDRESSES_PER_ENVIRONMENT)],
  };
}

export function markDpopTunnelFailedInCatalog(
  document: ConnectionCatalogDocument,
  environmentId: EnvironmentId,
  tunnelUrl: string,
): ConnectionCatalogDocument {
  return {
    ...document,
    remoteDpopTokens: document.remoteDpopTokens.map((token) =>
      token.environmentId === environmentId && token.endpoint.httpBaseUrl === tunnelUrl
        ? new TokenStore.RemoteDpopAccessToken({ ...token, tunnelFailed: true })
        : token,
    ),
  };
}

export function putRemoteDpopTokenInCatalog(
  document: ConnectionCatalogDocument,
  token: TokenStore.RemoteDpopAccessToken,
): ConnectionCatalogDocument {
  const registered = document.targets.some(
    (target) =>
      target._tag === "RelayConnectionTarget" && target.environmentId === token.environmentId,
  );
  if (!registered) {
    return document;
  }
  return {
    ...document,
    remoteDpopTokens: replaceCatalogValue(
      document.remoteDpopTokens,
      (value) => value.environmentId,
      token,
    ),
  };
}
