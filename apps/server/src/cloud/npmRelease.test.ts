import { expect, it } from "@effect/vitest";
import { ServerNpmReleaseError } from "@t3tools/contracts/server";
import * as Effect from "effect/Effect";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as Result from "effect/Result";
import * as TestClock from "effect/testing/TestClock";

import * as NpmRelease from "./npmRelease.ts";

const nightly = "0.1.5-nightly.20261030.1";
const stable = "0.1.4";
const index = JSON.stringify([
  { tag_name: "v0.1.6-nightly.20261031.1", draft: true },
  { tag_name: `v${nightly}` },
  { tag_name: "v0.1.5-preview.20261030.1" },
  { tag_name: `v${stable}` },
]);

const makeService = (respond: (url: string) => Response, urls: string[] = []) =>
  NpmRelease.make().pipe(
    Effect.provideService(
      HttpClient.HttpClient,
      HttpClient.make((request) => {
        urls.push(request.url);
        return Effect.succeed(HttpClientResponse.fromWeb(request, respond(request.url)));
      }),
    ),
  );

it.effect.each([
  { spec: "nightly", expected: nightly },
  { spec: "latest", expected: stable },
])("reads the newest $spec release from the fork's GitHub Releases", ({ spec, expected }) =>
  Effect.gen(function* () {
    const urls: string[] = [];
    const service = yield* makeService(() => new Response(index), urls);
    expect(yield* service.get({ spec })).toEqual({ version: expected });
    expect(yield* service.get({ spec })).toEqual({ version: expected });
    expect(urls).toEqual([
      "https://api.github.com/repos/yihchun/yhcode/releases?per_page=100&page=1",
    ]);
    yield* TestClock.adjust("5 minutes");
    yield* service.get({ spec });
    expect(urls).toHaveLength(2);
  }),
);

it.effect("reports an exact version as published only when its tag exists", () =>
  Effect.gen(function* () {
    const urls: string[] = [];
    const service = yield* makeService(
      (url) =>
        url.endsWith(`/tags/v${nightly}`)
          ? new Response("{}")
          : new Response("{}", { status: 404 }),
      urls,
    );
    expect(yield* service.get({ spec: nightly })).toEqual({ version: nightly });
    expect(yield* service.get({ spec: "9.9.9" })).toBeNull();
    expect(urls[0]).toBe(`https://api.github.com/repos/yihchun/yhcode/releases/tags/v${nightly}`);
  }),
);

it.effect("returns null when no release is on the track", () =>
  Effect.gen(function* () {
    const service = yield* makeService((url) =>
      url.endsWith("page=1")
        ? new Response(JSON.stringify([{ tag_name: "v1.0.0" }]))
        : new Response("[]"),
    );
    expect(yield* service.get({ spec: "nightly" })).toBeNull();
  }),
);

it.effect.each([
  () => new Response("not json"),
  () => new Response("{}", { status: 403 }),
  () => new Response("{}", { status: 500 }),
])("reports an unavailable lookup rather than an unpublished release", (respond) =>
  Effect.gen(function* () {
    const service = yield* makeService(respond);
    const found = yield* service.get({ spec: "latest" }).pipe(Effect.result);
    expect(Result.isFailure(found)).toBe(true);
    if (Result.isFailure(found)) expect(found.failure).toBeInstanceOf(ServerNpmReleaseError);
  }),
);

it.effect.each(["--registry=https://example.com", "../other", "other-package@latest", "*", ""])(
  "rejects invalid release specs before any request: %s",
  (spec) =>
    Effect.gen(function* () {
      const service = yield* makeService(() => {
        throw new Error("invalid specs must not reach GitHub");
      });
      expect(Result.isFailure(yield* service.get({ spec }).pipe(Effect.result))).toBe(true);
    }),
);

it.effect("retries a failed lookup sooner than a successful one", () =>
  Effect.gen(function* () {
    let calls = 0;
    const service = yield* makeService(() =>
      ++calls === 1 ? new Response("{}", { status: 403 }) : new Response(index),
    );
    expect(Result.isFailure(yield* service.get({ spec: "latest" }).pipe(Effect.result))).toBe(true);
    yield* TestClock.adjust("30 seconds");
    expect(yield* service.get({ spec: "latest" })).toEqual({ version: stable });
    yield* TestClock.adjust("4 minutes");
    yield* service.get({ spec: "latest" });
    expect(calls).toBe(2);
  }),
);
