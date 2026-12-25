import * as NodeWS from "@effect/platform-node/NodeWS";
import { expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Queue from "effect/Queue";
import * as Stream from "effect/Stream";

import * as DesktopBrowserChannel from "./DesktopBrowserChannel.ts";

it.effect("protects unknown desktop visibility until an explicit hidden report arrives", () =>
  Effect.gen(function* () {
    const input = yield* Queue.unbounded<Uint8Array>();
    yield* Effect.gen(function* () {
      const channel = yield* DesktopBrowserChannel.DesktopBrowserChannel;
      const key = { threadId: "thread-1", tabId: "tab-1" };
      const send = (event: object) =>
        Queue.offer(input, new TextEncoder().encode(`${JSON.stringify(event)}\n`));

      expect(channel.isShown(key)).toBe(true);
      yield* send({ type: "attached", ...key });
      yield* channel.awaitAttached(key, "5 seconds");
      expect(channel.isShown(key)).toBe(true);

      yield* send({ type: "shown", ...key, shown: false });
      yield* send({ type: "recording", ...key, recording: true });
      yield* send({ type: "attached", threadId: key.threadId, tabId: "sentinel-1" });
      yield* channel.awaitAttached({ threadId: key.threadId, tabId: "sentinel-1" }, "5 seconds");
      expect(channel.isShown(key)).toBe(false);
      expect(channel.isRecording(key)).toBe(true);

      const shown = yield* channel.awaitShown(key, "5 seconds").pipe(Effect.forkChild);
      yield* send({ type: "shown", ...key, shown: true });
      expect(yield* Fiber.join(shown)).toBe(true);
      expect(channel.isShown(key)).toBe(true);

      yield* send({ type: "shown", ...key, shown: false });
      yield* send({ type: "detached", ...key });
      yield* send({ type: "attached", threadId: key.threadId, tabId: "sentinel-3" });
      yield* channel.awaitAttached({ threadId: key.threadId, tabId: "sentinel-3" }, "5 seconds");
      expect(channel.isShown(key)).toBe(true);
      expect(channel.isRecording(key)).toBe(false);
    }).pipe(
      Effect.provideServiceEffect(
        DesktopBrowserChannel.DesktopBrowserChannel,
        DesktopBrowserChannel.makeFromInput(Stream.fromQueue(input), () => Effect.void),
      ),
    );
  }),
);

it.live("endpoint accepts loopback clients without Origin and rejects cross-origin upgrades", () =>
  Effect.scoped(
    Effect.gen(function* () {
      const input = yield* Queue.unbounded<Uint8Array>();
      yield* Effect.gen(function* () {
        const channel = yield* DesktopBrowserChannel.DesktopBrowserChannel;
        const key = { threadId: "thread-1", tabId: "tab-origin" };
        yield* Queue.offer(
          input,
          new TextEncoder().encode(`${JSON.stringify({ type: "attached", ...key })}\n`),
        );
        yield* channel.awaitAttached(key, "5 seconds");

        const url = yield* channel.endpoint(key);

        // Browser-originated WebSocket with an Origin header is rejected.
        const rejected = yield* Effect.promise(
          () =>
            new Promise<boolean>((resolve) => {
              const ws = new NodeWS.WebSocket(url, {
                headers: { origin: "https://evil.example" },
              });
              ws.once("open", () => {
                ws.close();
                resolve(false);
              });
              ws.once("error", () => resolve(true));
              ws.once("unexpected-response", () => resolve(true));
            }),
        );
        expect(rejected).toBe(true);

        // Playwright connectOverCDP sends no Origin header and must succeed without crashing.
        const accepted = yield* Effect.promise(
          () =>
            new Promise<boolean>((resolve) => {
              const ws = new NodeWS.WebSocket(url);
              ws.once("open", () => {
                ws.close();
                resolve(true);
              });
              ws.once("error", () => resolve(false));
            }),
        );
        expect(accepted).toBe(true);
      }).pipe(
        Effect.provideServiceEffect(
          DesktopBrowserChannel.DesktopBrowserChannel,
          DesktopBrowserChannel.makeFromInput(Stream.fromQueue(input), () => Effect.void),
        ),
      );
    }),
  ),
);
