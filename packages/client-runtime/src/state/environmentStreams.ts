import type { EnvironmentId as EnvironmentIdType } from "@t3tools/contracts/baseSchemas";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Stream from "effect/Stream";
import * as SubscriptionRef from "effect/SubscriptionRef";
import { type ConnectionActorKey, connectionActorKey } from "../connection/actor.ts";
import * as EnvironmentRegistry from "../connection/registry.ts";
import type * as EnvironmentSupervisor from "../connection/supervisor.ts";

export function runStreamInEnvironment<A, E, R>(
  environmentId: EnvironmentIdType,
  stream: Stream.Stream<A, E, R>,
): Stream.Stream<
  A,
  E | EnvironmentRegistry.EnvironmentNotRegisteredError,
  EnvironmentRegistry.EnvironmentRegistry | Exclude<R, EnvironmentSupervisor.EnvironmentSupervisor>
> {
  return Stream.unwrap(
    EnvironmentRegistry.EnvironmentRegistry.pipe(
      Effect.map((registry) => registry.runStream(environmentId, stream)),
    ),
  );
}

export function followStreamInEnvironment<A, E, R>(
  environmentId: EnvironmentIdType,
  stream: Stream.Stream<A, E, R>,
  options?: {
    readonly onRemoved?: Stream.Stream<
      A,
      E,
      Exclude<R, EnvironmentSupervisor.EnvironmentSupervisor>
    >;
  },
): Stream.Stream<
  A,
  E,
  EnvironmentRegistry.EnvironmentRegistry | Exclude<R, EnvironmentSupervisor.EnvironmentSupervisor>
> {
  return Stream.unwrap(
    EnvironmentRegistry.EnvironmentRegistry.pipe(
      Effect.map((registry) => registry.followStream(environmentId, stream, options)),
    ),
  );
}

/**
 * Whether the environment is still registered, for a save that can run after it was removed and its
 * cache cleared. Only a removal counts: an environment the registry never listed still saves.
 */
export const environmentRegistration = Effect.fn("EnvironmentStreams.environmentRegistration")(
  function* (environmentId: EnvironmentIdType) {
    const registry = yield* Effect.serviceOption(EnvironmentRegistry.EnvironmentRegistry);
    const isRegistered = Option.match(registry, {
      onNone: () => Effect.succeed(true),
      onSome: ({ entries }) =>
        SubscriptionRef.get(entries).pipe(Effect.map((current) => current.has(environmentId))),
    });
    return (yield* isRegistered) ? isRegistered : Effect.succeed(true);
  },
);

/** Emits each environment ID when it leaves `registry.entries` or switches principal. */
export function removedEnvironmentIds(
  registry: EnvironmentRegistry.EnvironmentRegistry["Service"],
): Stream.Stream<EnvironmentIdType> {
  return SubscriptionRef.changes(registry.entries).pipe(
    Stream.mapAccum(
      () => undefined as ReadonlyMap<EnvironmentIdType, ConnectionActorKey> | undefined,
      (previous, entries) => {
        const current = new Map<EnvironmentIdType, ConnectionActorKey>(
          [...entries].map(([id, entry]) => [id, connectionActorKey(entry.target)] as const),
        );
        const removed: Array<EnvironmentIdType> = [];
        if (previous !== undefined) {
          for (const [id, actor] of previous) {
            const nextActor = current.get(id);
            if (nextActor === undefined || nextActor !== actor) removed.push(id);
          }
        }
        return [current, removed] as const;
      },
    ),
  );
}
