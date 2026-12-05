import { describe, expect, it } from "vite-plus/test";

import {
  hasCloudPublicConfig,
  hasTracingPublicConfig,
  resolveCloudPublicConfig,
} from "./publicConfig";

describe("resolveCloudPublicConfig", () => {
  it("keeps T3 Connect and relay observability disabled in YHcode", () => {
    const config = resolveCloudPublicConfig({
      clerk: { publishableKey: "pk_test_example", jwtTemplate: "t3-relay" },
      relay: { url: "https://relay.example.test" },
      observability: {
        tracesUrl: "https://traces.example.test/v1/traces",
        tracesDataset: "dataset",
        tracesToken: "token",
      },
    });

    expect(config).toEqual({
      clerk: {
        publishableKey: null,
        jwtTemplate: null,
      },
      relay: {
        url: null,
      },
      observability: {
        tracesUrl: null,
        tracesDataset: null,
        tracesToken: null,
      },
    });
    expect(hasCloudPublicConfig()).toBe(false);
    expect(hasTracingPublicConfig(config)).toBe(false);
  });
});
