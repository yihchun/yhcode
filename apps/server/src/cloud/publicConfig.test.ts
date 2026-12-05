import { assert, it } from "@effect/vitest";
import * as ConfigProvider from "effect/ConfigProvider";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";

import {
  hasCloudPublicConfig,
  hostedAppUrlConfig,
  makeCloudCliOAuthConfig,
  makeRelayUrlConfig,
  resolveRelayClientTracingConfig,
} from "./publicConfig.ts";

const provideEnv = (env: Readonly<Record<string, string>>) =>
  Effect.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env })));

it.effect("disables relay URL config even when runtime or fallback values are supplied", () =>
  Effect.gen(function* () {
    const error = yield* makeRelayUrlConfig("https://embedded.example.test").pipe(
      provideEnv({ T3CODE_RELAY_URL: "https://runtime.example.test" }),
      Effect.flip,
    );
    assert.include(error.message, "T3 Connect is disabled in YHcode.");
    assert.isFalse(hasCloudPublicConfig);
  }),
);

it.effect("rejects malformed or insecure hosted app URLs", () =>
  Effect.gen(function* () {
    for (const value of [
      "app.t3.codes",
      "http://app.t3.codes",
      "https://app.t3.codes/nested",
      "https://app.t3.codes?alias=true",
    ]) {
      const result = yield* hostedAppUrlConfig.pipe(
        provideEnv({ T3CODE_HOSTED_APP_URL: value }),
        Effect.result,
      );
      assert.isTrue(Result.isFailure(result), value);
    }
  }),
);

it.effect("disables Clerk CLI OAuth config in YHcode", () =>
  Effect.gen(function* () {
    const error = yield* makeCloudCliOAuthConfig({
      clerkPublishableKeyFallback: "pk_test_Y2xlcmsuZXhhbXBsZS50ZXN0JA==",
      clerkCliOAuthClientIdFallback: "oauth_client_embedded",
    }).pipe(provideEnv({}), Effect.flip);

    assert.include(error.message, "T3 Connect is disabled in YHcode.");
  }),
);

it("disables relay tracing even when runtime credentials are configured", () => {
  const fallback = {
    tracesUrl: "https://embedded.example.test/v1/traces",
    tracesDataset: "embedded-dataset",
    tracesToken: "embedded-token",
  };
  const env = {
    T3CODE_TELEMETRY_ENABLED: "true",
    T3CODE_OTEL_SDK_DISABLED: "false",
    T3CODE_RELAY_CLIENT_OTLP_TRACES_URL: "https://runtime.example.test/v1/traces",
    T3CODE_RELAY_CLIENT_OTLP_TRACES_DATASET: "runtime-dataset",
    T3CODE_RELAY_CLIENT_OTLP_TRACES_TOKEN: "runtime-token",
  };

  assert.equal(resolveRelayClientTracingConfig(env, fallback), null);
});
