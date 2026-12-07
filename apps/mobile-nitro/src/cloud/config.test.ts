import { describe, expect, it } from "@effect/vitest";

import {
  CLERK_PUBLISHABLE_KEY,
  CLERK_RELAY_JWT_TEMPLATE,
  hasCloudPublicConfig,
  RELAY_URL,
} from "./config.ts";

describe("mobile-nitro cloud config", () => {
  it("disables T3 Connect, Clerk, and hosted relay configuration in YHcode builds", () => {
    expect(hasCloudPublicConfig()).toBe(false);
    expect(CLERK_PUBLISHABLE_KEY).toBeNull();
    expect(CLERK_RELAY_JWT_TEMPLATE).toBeNull();
    expect(RELAY_URL).toBeNull();
  });
});
