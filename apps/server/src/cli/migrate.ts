import { T3ExportResult, T3ImportResult, T3MigrationError } from "@t3tools/contracts/t3Migration";
import * as Console from "effect/Console";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import * as Argument from "effect/cli/Argument";
import * as Command from "effect/cli/Command";
import * as Flag from "effect/cli/Flag";
import * as GlobalFlag from "effect/cli/GlobalFlag";
import * as CliError from "effect/cli/CliError";

import * as ServerConfig from "../config.ts";
import * as T3CodeMigration from "../persistence/T3CodeMigration.ts";
import * as ServerOwnership from "../serverOwnership.ts";
import { projectLocationFlags, resolveCliAuthConfig } from "./config.ts";

const jsonFlag = Flag.Boolean("json").pipe(
  Flag.withDescription("Emit JSON instead of human-readable output."),
  Flag.withDefault(false),
);

const encodeImportResult = Schema.encodeEffect(Schema.fromJsonString(T3ImportResult));
const encodeExportResult = Schema.encodeEffect(Schema.fromJsonString(T3ExportResult));
const isMigrationError = Schema.is(T3MigrationError);

const fromT3Command = Command.make("from-t3", {
  ...projectLocationFlags,
  from: Flag.String("from").pipe(
    Flag.withDescription(
      "Path to a T3 Code data directory or userdata folder (defaults to ~/.t3).",
    ),
    Flag.optional,
  ),
  overwrite: Flag.Boolean("overwrite").pipe(
    Flag.withDescription(
      "Replace existing YHcode projects and threads if the database is non-empty.",
    ),
    Flag.withDefault(false),
  ),
  json: jsonFlag,
}).pipe(
  Command.withShortDescription("Copy projects, threads, and settings from T3 Code into YHcode."),
  Command.withDescription(
    "Import a read-only snapshot from T3 Code (~/.t3) into YHcode without modifying ~/.t3. Stop YHcode first; sessions, pairing links, peer links, secrets, and worktrees are not copied.",
  ),
  Command.withHandler((flags) =>
    Effect.gen(function* () {
      const logLevel = yield* GlobalFlag.LogLevel;
      const config = yield* resolveCliAuthConfig(flags, logLevel, {
        quietLogs: flags.json,
        prepareDirectories: false,
      });

      // Validate source and target paths before creating directories or opening ownership locks.
      yield* T3CodeMigration.validateImportPaths({
        targetBaseDir: config.baseDir,
        targetStateDir: config.stateDir,
        sourcePath: Option.getOrUndefined(flags.from),
      }).pipe(
        Effect.catchIf(isMigrationError, (error) =>
          Effect.fail(new CliError.UserError({ cause: error, userMessage: error.message })),
        ),
      );

      yield* ServerConfig.ensureServerDirectories(config);

      const result = yield* ServerOwnership.holdServerOwnershipLock(
        config.serverRuntimeStatePath,
      ).pipe(
        Effect.catchTags({
          ServerAlreadyRunningError: (cause) =>
            Effect.fail(
              new CliError.UserError({
                cause,
                userMessage:
                  "Stop the YHcode server and desktop app before running `yhcode migrate from-t3`.",
              }),
            ),
        }),
        Effect.andThen(
          T3CodeMigration.importFromT3Offline({
            targetBaseDir: config.baseDir,
            targetStateDir: config.stateDir,
            sourcePath: Option.getOrUndefined(flags.from),
            overwrite: flags.overwrite,
          }).pipe(
            Effect.catchIf(isMigrationError, (error) =>
              Effect.fail(new CliError.UserError({ cause: error, userMessage: error.message })),
            ),
          ),
        ),
        Effect.scoped,
      );

      if (flags.json) {
        yield* Console.log(yield* encodeImportResult(result));
        return;
      }

      yield* Console.log(
        `Migrated ${result.projectCount} project(s) and ${result.threadCount} thread(s) into ${config.stateDir}.`,
      );
      yield* Console.log(`Copied: ${result.copiedItems.join(", ")}`);
      yield* Console.log(
        "~/.t3 was not modified. Sessions, pairing links, peer links, and secrets were not copied.",
      );
    }),
  ),
);

const toT3Command = Command.make("to-t3", {
  ...projectLocationFlags,
  destination: Argument.String("destination").pipe(
    Argument.withDescription(
      "Output folder for the T3 Code export (defaults to ~/.yhcode/exports/t3code-export-<timestamp>).",
    ),
    Argument.optional,
  ),
  json: jsonFlag,
}).pipe(
  Command.withShortDescription("Export a sanitized YHcode snapshot compatible with T3 Code."),
  Command.withDescription(
    "Create a live-safe, upstream-compatible T3 Code snapshot outside ~/.t3. Strips YHcode-only schema extensions, auth sessions, pairing links, peer links, and secrets.",
  ),
  Command.withHandler((flags) =>
    Effect.gen(function* () {
      const logLevel = yield* GlobalFlag.LogLevel;
      const path = yield* Path.Path;
      const config = yield* resolveCliAuthConfig(flags, logLevel, {
        quietLogs: flags.json,
        prepareDirectories: false,
      });

      const result = yield* T3CodeMigration.exportToT3Snapshot({
        sourceBaseDir: config.baseDir,
        sourceStateDir: config.stateDir,
        sourceDbPath: config.dbPath,
        worktreesDir: config.worktreesDir,
        destinationDir: Option.getOrUndefined(flags.destination),
      }).pipe(
        Effect.catchIf(isMigrationError, (error) =>
          Effect.fail(new CliError.UserError({ cause: error, userMessage: error.message })),
        ),
      );

      if (flags.json) {
        yield* Console.log(yield* encodeExportResult(result));
        return;
      }

      yield* Console.log(
        `Exported ${result.projectCount} project(s) and ${result.threadCount} thread(s) to ${result.exportDir}.`,
      );
      yield* Console.log(`Included: ${result.copiedItems.join(", ")}`);
      yield* Console.log(
        `Restore instructions: ${path.join(result.exportDir, "RESTORE_TO_T3CODE.txt")}`,
      );
    }),
  ),
);

export const migrateCommand = Command.make("migrate").pipe(
  Command.withShortDescription("Migrate data between T3 Code and YHcode."),
  Command.withDescription(
    "Import from T3 Code (~/.t3) into YHcode, or export YHcode data back into a T3 Code-compatible snapshot.",
  ),
  Command.withSubcommands([fromT3Command, toT3Command]),
);
