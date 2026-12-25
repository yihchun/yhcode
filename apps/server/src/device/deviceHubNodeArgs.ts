import { rawAsset } from "../rawAsset.ts";

// Wraps expo-device-hub's loopback http.Server in ephemeral pinned PQ TLS 1.3 and emits its pin.
export const DEVICE_HUB_TLS_PRELOAD = rawAsset("device/deviceHubTlsPreload.raw.mjs");

// expo-device-hub detaches emulators without hiding their Windows console. Closing that
// console terminates the emulator; keep the workaround scoped to the hub process.
const WINDOWS_EMULATOR_PRELOAD = rawAsset("device/windowsEmulator.raw.mjs");

export const deviceHubNodeArgs = (entryPath: string, platform: NodeJS.Platform): string[] => [
  "--import",
  `data:text/javascript,${encodeURIComponent(DEVICE_HUB_TLS_PRELOAD)}`,
  ...(platform === "win32"
    ? ["--import", `data:text/javascript,${encodeURIComponent(WINDOWS_EMULATOR_PRELOAD)}`]
    : []),
  entryPath,
];
