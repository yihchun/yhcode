#!/usr/bin/env node

// Android masks a 72dp safe area inside 108dp; full-bleed backgrounds and a separate wordmark avoid double silhouettes/cropping.

import * as NodeRuntime from "@effect/platform-node/NodeRuntime";
import * as NodeServices from "@effect/platform-node/NodeServices";
import * as Console from "effect/Console";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import sharp from "sharp";

type IconVariant = "dev" | "nightly" | "prod";

const ADAPTIVE_CANVAS = 432;
const NOTIFICATION_CANVAS = 96;
const ARTBOARD = 128;
// The YH letters' bounds within the 128pt artboard every layer SVG shares.
const TEXT = { x: 30.208, y: 44.288, width: 67.584, height: 39.424 };
// Keeps the bracket corners inside the 66dp circle every launcher mask preserves.
const ARTBOARD_FRACTION = 0.65;
const NOTIFICATION_TEXT_FRACTION = 0.8;
const SVG_DENSITY = 300;
const MOBILE_ASSETS = "apps/mobile/assets";
const NITRO_DRAWABLES = "apps/mobile-nitro/android/app/src/main/res/drawable-nodpi";

export class AndroidIconRenderError extends Schema.TaggedError<AndroidIconRenderError>()(
  "AndroidIconRenderError",
  { layer: Schema.String, cause: Schema.Defect() },
) {}

const artboardTransform = (size: number) => {
  const scale = (size * ARTBOARD_FRACTION) / ARTBOARD;
  const offset = (size * (1 - ARTBOARD_FRACTION)) / 2;
  return `translate(${offset.toFixed(3)} ${offset.toFixed(3)}) scale(${scale.toFixed(4)})`;
};

const textTransform = (size: number) => {
  const scale = (size * NOTIFICATION_TEXT_FRACTION) / TEXT.width;
  const tx = (size - TEXT.width * scale) / 2 - TEXT.x * scale;
  const ty = (size - TEXT.height * scale) / 2 - TEXT.y * scale;
  return `translate(${tx.toFixed(3)} ${ty.toFixed(3)}) scale(${scale.toFixed(4)})`;
};

const canvasSvg = (size: number, inner: string) =>
  `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" fill="none">${inner}</svg>`;

const whiteInk = (paths: string) =>
  paths.replace(/(fill|stroke)="#[0-9A-Fa-f]{6}"/g, '$1="#FFFFFF"');

const rasterize = (layer: string, svg: string, width: number, height = width) =>
  Effect.tryPromise({
    try: () =>
      sharp(Buffer.from(svg), { density: SVG_DENSITY }).resize(width, height).png().toBuffer(),
    catch: (cause) => new AndroidIconRenderError({ layer, cause }),
  });

const readLayerSource = Effect.fn("androidIcons.readLayerSource")(function* (
  repositoryRoot: string,
  variant: IconVariant,
  file: string,
) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  return yield* fs.readFileString(
    path.join(repositoryRoot, "assets", variant, "app-icon.icon", "Assets", file),
  );
});

const readLayerPaths = Effect.fn("androidIcons.readLayerPaths")(function* (
  repositoryRoot: string,
  variant: IconVariant,
  file: string,
) {
  const source = yield* readLayerSource(repositoryRoot, variant, file);
  return (source.match(/<path[^>]*\/>/g) ?? []).join("");
});

const renderForeground = Effect.fn("androidIcons.renderForeground")(function* (
  repositoryRoot: string,
  variant: IconVariant,
  ink: "color" | "white" = "color",
) {
  const paths =
    (yield* readLayerPaths(repositoryRoot, variant, "brackets.svg")) +
    (yield* readLayerPaths(repositoryRoot, variant, "text.svg"));
  return yield* rasterize(
    `${variant}-foreground`,
    canvasSvg(
      ADAPTIVE_CANVAS,
      `<g transform="${artboardTransform(ADAPTIVE_CANVAS)}">${ink === "white" ? whiteInk(paths) : paths}</g>`,
    ),
    ADAPTIVE_CANVAS,
  );
});

const renderNotificationIcon = Effect.fn("androidIcons.renderNotificationIcon")(function* (
  repositoryRoot: string,
) {
  const paths = whiteInk(yield* readLayerPaths(repositoryRoot, "prod", "text.svg"));
  return yield* rasterize(
    "notification",
    canvasSvg(
      NOTIFICATION_CANVAS,
      `<g transform="${textTransform(NOTIFICATION_CANVAS)}">${paths}</g>`,
    ),
    NOTIFICATION_CANVAS,
  );
});

const renderBackground = Effect.fn("androidIcons.renderBackground")(function* (
  repositoryRoot: string,
  variant: IconVariant,
) {
  const source = yield* readLayerSource(repositoryRoot, variant, "background.svg");
  return yield* rasterize(`${variant}-background`, source, ADAPTIVE_CANVAS);
});

const exportAndroidIcons = Effect.gen(function* () {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const repositoryRoot = path.resolve(import.meta.dirname, "..");
  const prodForeground = yield* renderForeground(repositoryRoot, "prod");
  const outputs = [
    [`${MOBILE_ASSETS}/android-icon-foreground.png`, prodForeground],
    [
      `${MOBILE_ASSETS}/android-icon-foreground-dev.png`,
      yield* renderForeground(repositoryRoot, "dev"),
    ],
    [
      `${MOBILE_ASSETS}/android-icon-foreground-nightly.png`,
      yield* renderForeground(repositoryRoot, "nightly"),
    ],
    [
      `${MOBILE_ASSETS}/android-icon-mark.png`,
      yield* renderForeground(repositoryRoot, "prod", "white"),
    ],
    [
      `${MOBILE_ASSETS}/android-icon-background-dev.png`,
      yield* renderBackground(repositoryRoot, "dev"),
    ],
    [
      `${MOBILE_ASSETS}/android-icon-background-nightly.png`,
      yield* renderBackground(repositoryRoot, "nightly"),
    ],
    [
      `${MOBILE_ASSETS}/android-notification-icon.png`,
      yield* renderNotificationIcon(repositoryRoot),
    ],
    [`${NITRO_DRAWABLES}/ic_launcher_foreground.png`, prodForeground],
  ] as const;
  for (const [output, contents] of outputs) {
    yield* fs.writeFile(path.join(repositoryRoot, output), contents);
    yield* Console.log(`wrote ${output}`);
  }
});

if (import.meta.main) {
  exportAndroidIcons.pipe(Effect.provide(NodeServices.layer), NodeRuntime.runMain);
}
