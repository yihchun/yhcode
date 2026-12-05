import { DEFAULT_SERVER_SETTINGS, type ServerSettings } from "@t3tools/contracts";
import { expect, it } from "@effect/vitest";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as PubSub from "effect/PubSub";
import * as Ref from "effect/Ref";
import * as Queue from "effect/Queue";
import * as Stream from "effect/Stream";
import * as TestClock from "effect/testing/TestClock";

import { linkSettingsTurnedOff } from "./linkThreadHttp.ts";

const on: ServerSettings = { ...DEFAULT_SERVER_SETTINGS, linkedEnvironmentsEnabled: true };

const settingsFrom = (changes: Queue.Queue<ServerSettings, Cause.Done>) => ({
  subscribeChanges: Effect.succeed(Stream.fromQueue(changes)),
  getSettings: Effect.succeed(on),
});

it.effect("turning Linked environments off ends a link's stream at once", () =>
  Effect.gen(function* () {
    const changes = yield* Queue.unbounded<ServerSettings, Cause.Done>();
    const watching = yield* linkSettingsTurnedOff(settingsFrom(changes)).pipe(Effect.forkScoped);
    yield* Queue.offerAll(changes, [on, { ...on, collaboratorSharingEnabled: true }]);
    yield* TestClock.adjust("1 minute");
    expect(watching.pollUnsafe()).toBeUndefined();

    yield* Queue.offer(changes, { ...on, linkedEnvironmentsEnabled: false });
    yield* Fiber.join(watching);
  }),
);

it.effect("a settings stream that ends never reads as turning links off", () =>
  Effect.gen(function* () {
    const changes = yield* Queue.unbounded<ServerSettings, Cause.Done>();
    const watching = yield* linkSettingsTurnedOff(settingsFrom(changes)).pipe(Effect.forkScoped);
    yield* Queue.offer(changes, on);
    yield* Queue.end(changes);
    yield* TestClock.adjust("1 minute");
    expect(watching.pollUnsafe()).toBeUndefined();
  }),
);

it.effect("links turned off before the watch subscribes still end the stream", () =>
  Effect.gen(function* () {
    // A non-replaying change stream, like the server's: a change before subscribing is gone.
    const changes = yield* PubSub.unbounded<ServerSettings>();
    const current = yield* Ref.make(on);
    const settings = {
      subscribeChanges: PubSub.subscribe(changes).pipe(Effect.map(Stream.fromSubscription)),
      getSettings: Ref.get(current),
    };
    // Admitted while on; turned off before the stream's watch starts.
    const off = { ...on, linkedEnvironmentsEnabled: false };
    yield* Ref.set(current, off);
    yield* PubSub.publish(changes, off);
    yield* linkSettingsTurnedOff(settings);
  }),
);
