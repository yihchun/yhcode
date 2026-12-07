import { afterEach, describe, expect, it, vi } from "vite-plus/test";

import packageJson from "../package.json" with { type: "json" };
import { printCliVersion } from "./cliVersion.ts";

describe("printCliVersion", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
  });

  it("prints yhcode v<version> in plain mode so SSH host-runtime reuse matches", () => {
    vi.stubEnv("NO_COLOR", "1");
    vi.stubEnv("FORCE_COLOR", "");
    const chunks: Array<string> = [];
    vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
      chunks.push(String(chunk));
      return true;
    });

    printCliVersion();

    expect(chunks.join("")).toBe(`yhcode v${packageJson.version}\n`);
  });

  it("prints yhcode in color mode when FORCE_COLOR is enabled", () => {
    vi.stubEnv("NO_COLOR", "");
    vi.stubEnv("FORCE_COLOR", "1");
    vi.stubEnv("TERM", "xterm-256color");
    const chunks: Array<string> = [];
    vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
      chunks.push(String(chunk));
      return true;
    });

    printCliVersion();

    expect(chunks.join("")).toBe(
      `\x1b[1myhcode\x1b[0m \x1b[2mv\x1b[0m\x1b[1m${packageJson.version}\x1b[0m\n`,
    );
  });
});
