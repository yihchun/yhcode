import {
  ServerNpmReleaseError,
  ServerNpmReleaseInput,
  type ServerNpmRelease,
} from "@t3tools/contracts/server";
import * as Cache from "effect/Cache";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as HttpClient from "effect/http/HttpClient";

import {
  cliReleaseByTagUrl,
  cliReleaseIndexPageUrl,
  newestCliReleaseVersion,
} from "@t3tools/shared/cliRelease";
import * as HttpClientRequest from "effect/http/HttpClientRequest";

const ReleaseIndex = Schema.Array(
  Schema.Struct({ tag_name: Schema.String, draft: Schema.optional(Schema.Boolean) }),
);
const decodeReleaseIndex = Schema.decodeUnknownOption(Schema.fromJsonString(ReleaseIndex));
const decodeInput = Schema.decodeUnknownEffect(ServerNpmReleaseInput);

// Matches `yhcode update`, so both find a stable release behind many nightlies.
const RELEASE_INDEX_MAX_PAGES = 10;

/**
 * Newest release on a track, or whether an exact version is published. This fork publishes to its
 * own GitHub Releases (the source `yhcode update` installs from), not to upstream's npm `t3` package.
 */
export class NpmRelease extends Context.Service<
  NpmRelease,
  {
    readonly get: (
      input: ServerNpmReleaseInput,
    ) => Effect.Effect<ServerNpmRelease | null, ServerNpmReleaseError>;
  }
>()("t3/cloud/npmRelease") {}

export const make = Effect.fn("NpmRelease.make")(function* () {
  const http = yield* HttpClient.HttpClient;
  const unreachable = new ServerNpmReleaseError({
    reason: "GitHub Releases could not be reached.",
  });
  const fetchJson = Effect.fn("NpmRelease.fetch")(function* (url: string) {
    return yield* Effect.gen(function* () {
      const response = yield* http.execute(
        HttpClientRequest.get(url).pipe(
          HttpClientRequest.setHeader("Accept", "application/vnd.github+json"),
        ),
      );
      if (response.status === 404) return Option.none<string>();
      if (response.status < 200 || response.status >= 300) {
        yield* Effect.logInfo("release lookup failed", { status: response.status });
        return yield* unreachable;
      }
      return Option.some(yield* response.text);
    }).pipe(
      Effect.timeout(Duration.seconds(15)),
      Effect.mapError(() => unreachable),
    );
  });
  const cache = yield* Cache.makeWith(
    Effect.fn("NpmRelease.lookup")(function* (spec: string) {
      if (spec !== "latest" && spec !== "nightly") {
        const found = yield* fetchJson(cliReleaseByTagUrl(spec));
        return Option.isSome(found) ? { version: spec } : null;
      }
      const channel = spec === "nightly" ? "nightly" : "stable";
      for (let page = 1; page <= RELEASE_INDEX_MAX_PAGES; page += 1) {
        const body = yield* fetchJson(cliReleaseIndexPageUrl(page));
        if (Option.isNone(body)) return null;
        const releases = Option.getOrUndefined(decodeReleaseIndex(body.value));
        if (releases === undefined) {
          return yield* new ServerNpmReleaseError({
            reason: "GitHub returned an unexpected release index.",
          });
        }
        const version = newestCliReleaseVersion(releases, channel);
        if (version !== undefined) return { version };
        if (releases.length === 0) break;
      }
      return null;
    }),
    {
      capacity: 32,
      // Unauthenticated GitHub API calls are rate limited per IP; a failure retries sooner.
      timeToLive: (exit) => (Exit.isSuccess(exit) ? Duration.minutes(5) : Duration.seconds(30)),
    },
  );
  return NpmRelease.of({
    get: Effect.fn("NpmRelease.get")(function* (input) {
      const { spec } = yield* decodeInput(input).pipe(
        Effect.mapError(
          // oxlint-disable-next-line t3code/require-error-cause -- RPC wire error with no cause field; the reason already names the invalid input
          () => new ServerNpmReleaseError({ reason: "Invalid release version or track." }),
        ),
      );
      return yield* Cache.get(cache, spec);
    }),
  });
});

export const layer = Layer.effect(NpmRelease, make());
