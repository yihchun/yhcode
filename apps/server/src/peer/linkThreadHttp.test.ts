import { DEFAULT_SERVER_SETTINGS, type ServerSettings } from "@t3tools/contracts";
import { expect, it } from "@effect/vitest";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Queue from "effect/Queue";
import * as Stream from "effect/Stream";
import * as TestClock from "effect/testing/TestClock";

import { linkSettingsTurnedOff } from "./linkThreadHttp.ts";

const on: ServerSettings = {
  ...DEFAULT_SERVER_SETTINGS,
  linkedEnvironmentsEnabled: true,
  collaboratorRelayedPeerLinksEnabled: true,
};

const settingsFrom = (changes: Queue.Queue<ServerSettings, Cause.Done>) => ({
  streamChanges: Stream.fromQueue(changes),
});

it.effect(
  "turning relayed collaborator Peer Links off ends a relayed collaborator's stream at once",
  () =>
    Effect.gen(function* () {
      const relayedChanges = yield* Queue.unbounded<ServerSettings, Cause.Done>();
      const directChanges = yield* Queue.unbounded<ServerSettings, Cause.Done>();
      const relayed = yield* linkSettingsTurnedOff(settingsFrom(relayedChanges), true).pipe(
        Effect.forkScoped,
      );
      const direct = yield* linkSettingsTurnedOff(settingsFrom(directChanges), false).pipe(
        Effect.forkScoped,
      );
      const relayedOff = { ...on, collaboratorRelayedPeerLinksEnabled: false };
      yield* Queue.offerAll(relayedChanges, [on, relayedOff]);
      yield* Queue.offerAll(directChanges, [on, relayedOff]);
      yield* Fiber.join(relayed);
      yield* TestClock.adjust("1 minute");
      expect(direct.pollUnsafe()).toBeUndefined();

      yield* Queue.offer(directChanges, { ...on, linkedEnvironmentsEnabled: false });
      yield* Fiber.join(direct);
    }),
);

it.effect("a settings stream that ends never reads as turning links off", () =>
  Effect.gen(function* () {
    const changes = yield* Queue.unbounded<ServerSettings, Cause.Done>();
    const watching = yield* linkSettingsTurnedOff(settingsFrom(changes), true).pipe(
      Effect.forkScoped,
    );
    yield* Queue.offer(changes, on);
    yield* Queue.end(changes);
    yield* TestClock.adjust("1 minute");
    expect(watching.pollUnsafe()).toBeUndefined();
  }),
);
