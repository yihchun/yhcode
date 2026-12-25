import {
  AuthAccessReadScope,
  AuthAccessWriteScope,
  type AuthEnvironmentScope,
  AuthSettingsWriteScope,
} from "@t3tools/contracts/auth";
import {
  type Collaborator,
  CollaboratorAccessLevel,
  CollaboratorId,
  CollaboratorInitials,
  CollaboratorName,
  type ThreadSharesResult,
} from "@t3tools/contracts/collaborator";
import { EnvironmentHttpBadRequestError } from "@t3tools/contracts/environmentConnectHttp";
import { EnvironmentInternalError } from "@t3tools/contracts/environmentHttp";
import { RuntimeMode } from "@t3tools/contracts/providerPolicy";
import { ThreadId } from "@t3tools/contracts/baseSchemas";
import { fromJsonStringPretty } from "@t3tools/shared/schemaJson";
import * as Console from "effect/Console";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as References from "effect/References";
import * as Schema from "effect/Schema";
import * as Argument from "effect/cli/Argument";
import * as Command from "effect/cli/Command";
import * as Flag from "effect/cli/Flag";
import * as GlobalFlag from "effect/cli/GlobalFlag";
import * as CliError from "effect/cli/CliError";

import * as ServerConfig from "../config.ts";
import { readLiveServerRuntimeState } from "../serverRuntimeState.ts";
import { authLocationFlags, type CliAuthLocationFlags, resolveCliAuthConfig } from "./config.ts";
import * as RunningServer from "./runningServer.ts";

/** Said wherever access is granted, in the words YHSECURITY.md uses. */
export const COLLABORATOR_TRUST_NOTE =
  "read is read-only. read_fork, write_content and write_full let the collaborator make agents run as you on this machine, so they trust the teammate and are no protection against a malicious one.";

export class CollaboratorServerNotRunningError extends Schema.TaggedError<CollaboratorServerNotRunningError>()(
  "CollaboratorServerNotRunningError",
  { baseDir: Schema.String },
) {
  override get message(): string {
    return `No YHcode server is running for ${this.baseDir}. Collaborators and shares live in the running server; start it and retry.`;
  }
}

const encodeJson = Schema.encodeSync(fromJsonStringPretty(Schema.Unknown));

const isBadRequest = Schema.is(EnvironmentHttpBadRequestError);
const isInternalError = Schema.is(EnvironmentInternalError);

export const SHARING_TURNED_ON_NOTE = "Collaborator sharing was off on this host; turned it on.";

/** Runs `run` against the running server as a short-lived owner session. */
const withRunningServer = Effect.fn("cli.collaborator.withRunningServer")(function* <A, E, R>(
  flags: CliAuthLocationFlags & { readonly json: boolean },
  run: (client: RunningServer.ServerClient) => Effect.Effect<A, E, R>,
  extraScopes: ReadonlyArray<AuthEnvironmentScope> = [],
) {
  const logLevel = yield* GlobalFlag.LogLevel;
  const config = yield* resolveCliAuthConfig(flags, logLevel, { quietLogs: flags.json });
  // Loads the database code, which the help of these and every other thread command never needs.
  const EnvironmentAuth = yield* Effect.promise(() => import("../auth/EnvironmentAuth.ts"));
  return yield* Effect.gen(function* () {
    const running = yield* readLiveServerRuntimeState(config.serverRuntimeStatePath);
    if (Option.isNone(running)) {
      return yield* new CollaboratorServerNotRunningError({ baseDir: config.baseDir });
    }
    const client = yield* RunningServer.serverClient(
      running.value.origin,
      [AuthAccessReadScope, AuthAccessWriteScope, ...extraScopes],
      ...(running.value.tlsAlgorithms !== undefined
        ? [{ tlsAlgorithms: running.value.tlsAlgorithms }]
        : []),
    );
    return yield* run(client).pipe(
      // The server's reason, such as sharing being managed, on stderr without a stack trace.
      Effect.catchIf(
        (error) => isBadRequest(error) || isInternalError(error),
        (error) =>
          Effect.fail(
            new CliError.UserError({
              cause: error,
              userMessage: isInternalError(error) ? (error.detail ?? error.message) : error.message,
            }),
          ),
      ),
    );
  }).pipe(
    Effect.scoped,
    Effect.provide(
      EnvironmentAuth.layerRuntime.pipe(
        Layer.provideMerge(ServerConfig.layer(config)),
        Layer.provide(
          Layer.succeed(References.MinimumLogLevel, flags.json ? "Error" : config.logLevel),
        ),
      ),
    ),
  );
});

export const formatCollaborator = (collaborator: Collaborator) =>
  [
    collaborator.id,
    `${collaborator.name} (${collaborator.initials})`,
    `default ${collaborator.defaultAccess}`,
    ...(collaborator.runtimeModeCeiling === undefined
      ? []
      : [`ceiling ${collaborator.runtimeModeCeiling}`]),
    ...(collaborator.revokedAt === undefined ? [] : [`revoked ${collaborator.revokedAt}`]),
    ...(collaborator.activeSessionCount === undefined
      ? []
      : [`${collaborator.activeSessionCount} session(s)`]),
  ].join("  ");

export const formatThreadShares = (result: ThreadSharesResult) => {
  const shares = result.collaboration?.shares ?? [];
  if (shares.length === 0) return `${result.threadId} is not shared.`;
  return [
    `${result.threadId} (${result.collaboration?.kind ?? "collaboration"})`,
    ...shares.map((share) => `  ${share.collaboratorId}  ${share.access}`),
  ].join("\n");
};

const jsonFlag = Flag.Boolean("json").pipe(
  Flag.withDescription("Emit JSON instead of human-readable output."),
  Flag.withDefault(false),
);
const accessFlag = (description: string) =>
  Flag.Literals("access", CollaboratorAccessLevel.literals).pipe(
    Flag.withDescription(`${description} ${COLLABORATOR_TRUST_NOTE}`),
  );
const ceilingFlag = Flag.Literals("runtime-mode-ceiling", RuntimeMode.literals).pipe(
  Flag.withDescription("The broadest mode this collaborator's agents may run in."),
  Flag.optional,
);
const collaboratorArgument = Argument.String("collaborator").pipe(
  Argument.withSchema(CollaboratorId),
  Argument.withDescription("Collaborator id (`collab:<id>`)."),
);
const threadArgument = Argument.String("thread").pipe(
  Argument.withSchema(ThreadId),
  Argument.withDescription("Thread id."),
);

const listCommand = Command.make("list", {
  ...authLocationFlags,
  includeRevoked: Flag.Boolean("include-revoked").pipe(
    Flag.withDescription("Also list revoked collaborators."),
    Flag.withDefault(false),
  ),
  json: jsonFlag,
}).pipe(
  Command.withDescription("List the people this host shares threads with."),
  Command.withHandler((flags) =>
    withRunningServer(flags, (client) =>
      client.collaborators
        .list({ headers: {}, query: flags.includeRevoked ? { includeRevoked: "1" } : {} })
        .pipe(
          Effect.flatMap(({ collaborators }) =>
            Console.log(
              flags.json
                ? encodeJson(collaborators)
                : collaborators.length === 0
                  ? "No collaborators."
                  : collaborators.map(formatCollaborator).join("\n"),
            ),
          ),
        ),
    ),
  ),
);

const createCommand = Command.make("create", {
  ...authLocationFlags,
  name: Argument.String("name").pipe(
    Argument.withSchema(CollaboratorName),
    Argument.withDescription("Display name, one line."),
  ),
  initials: Flag.String("initials").pipe(
    Flag.withSchema(CollaboratorInitials),
    Flag.withDescription("One to three letters or digits; derived from the name when omitted."),
    Flag.optional,
  ),
  access: accessFlag("Access new shares default to."),
  runtimeModeCeiling: ceilingFlag,
  json: jsonFlag,
}).pipe(
  Command.withDescription(
    `Add a collaborator, turning collaborator sharing on if it is off. Pair their device with \`yhcode pair --collaborator <id>\`. ${COLLABORATOR_TRUST_NOTE}`,
  ),
  Command.withHandler((flags) =>
    withRunningServer(
      flags,
      (client) =>
        client.collaborators
          .create({
            headers: {},
            payload: {
              enableSharing: true,
              name: flags.name,
              defaultAccess: flags.access,
              ...(Option.isSome(flags.initials) ? { initials: flags.initials.value } : {}),
              ...(Option.isSome(flags.runtimeModeCeiling)
                ? { runtimeModeCeiling: flags.runtimeModeCeiling.value }
                : {}),
            },
          })
          .pipe(
            Effect.flatMap(({ collaborator, sharingTurnedOn }) =>
              Effect.gen(function* () {
                yield* Console.log(
                  flags.json ? encodeJson(collaborator) : formatCollaborator(collaborator),
                );
                // On stderr, so stdout stays one collaborator per line.
                if (sharingTurnedOn) yield* Console.error(SHARING_TURNED_ON_NOTE);
              }),
            ),
          ),
      [AuthSettingsWriteScope],
    ),
  ),
);

const updateCommand = Command.make("update", {
  ...authLocationFlags,
  collaborator: collaboratorArgument,
  name: Flag.String("name").pipe(Flag.withSchema(CollaboratorName), Flag.optional),
  initials: Flag.String("initials").pipe(Flag.withSchema(CollaboratorInitials), Flag.optional),
  access: accessFlag("Access new shares default to.").pipe(Flag.optional),
  runtimeModeCeiling: ceilingFlag,
  clearRuntimeModeCeiling: Flag.Boolean("clear-runtime-mode-ceiling").pipe(
    Flag.withDescription("Remove the collaborator's runtime mode ceiling."),
    Flag.withDefault(false),
  ),
  json: jsonFlag,
}).pipe(
  Command.withDescription("Rename a collaborator or change their defaults."),
  Command.withHandler((flags) =>
    withRunningServer(flags, (client) =>
      client.collaborators
        .update({
          headers: {},
          payload: {
            collaboratorId: flags.collaborator,
            ...(Option.isSome(flags.name) ? { name: flags.name.value } : {}),
            ...(Option.isSome(flags.initials) ? { initials: flags.initials.value } : {}),
            ...(Option.isSome(flags.access) ? { defaultAccess: flags.access.value } : {}),
            ...(flags.clearRuntimeModeCeiling
              ? { runtimeModeCeiling: null }
              : Option.isSome(flags.runtimeModeCeiling)
                ? { runtimeModeCeiling: flags.runtimeModeCeiling.value }
                : {}),
          },
        })
        .pipe(
          Effect.flatMap(({ collaborator }) =>
            Console.log(flags.json ? encodeJson(collaborator) : formatCollaborator(collaborator)),
          ),
        ),
    ),
  ),
);

const revokeCommand = Command.make("revoke", {
  ...authLocationFlags,
  collaborator: collaboratorArgument,
  json: jsonFlag,
}).pipe(
  Command.withDescription(
    "Revoke a collaborator: end their sessions and open streams, and stop their pairing links.",
  ),
  Command.withHandler((flags) =>
    withRunningServer(flags, (client) =>
      client.collaborators
        .revoke({ headers: {}, payload: { collaboratorId: flags.collaborator } })
        .pipe(
          Effect.flatMap(({ collaborator }) =>
            Console.log(
              flags.json ? encodeJson(collaborator) : `Revoked ${formatCollaborator(collaborator)}`,
            ),
          ),
        ),
    ),
  ),
);

export const collaboratorCommand = Command.make("collaborator").pipe(
  Command.withDescription(
    `Manage the people this host shares individual threads with. ${COLLABORATOR_TRUST_NOTE}`,
  ),
  Command.withSubcommands([listCommand, createCommand, updateCommand, revokeCommand]),
);

const shareCommand = Command.make("share", {
  ...authLocationFlags,
  thread: threadArgument,
  collaborator: collaboratorArgument,
  access: accessFlag("Access to give on this thread."),
  json: jsonFlag,
}).pipe(
  Command.withDescription(`Share a thread with a collaborator. ${COLLABORATOR_TRUST_NOTE}`),
  Command.withHandler((flags) =>
    withRunningServer(flags, (client) =>
      client.collaborators
        .setThreadShare({
          headers: {},
          payload: {
            threadId: flags.thread,
            collaboratorId: flags.collaborator,
            access: flags.access,
          },
        })
        .pipe(
          Effect.flatMap((result) =>
            Console.log(flags.json ? encodeJson(result) : formatThreadShares(result)),
          ),
        ),
    ),
  ),
);

const unshareCommand = Command.make("unshare", {
  ...authLocationFlags,
  thread: threadArgument,
  collaborator: collaboratorArgument,
  json: jsonFlag,
}).pipe(
  Command.withDescription(
    "Stop sharing a thread with a collaborator. Their open views of it end at once.",
  ),
  Command.withHandler((flags) =>
    withRunningServer(flags, (client) =>
      client.collaborators
        .removeThreadShare({
          headers: {},
          payload: { threadId: flags.thread, collaboratorId: flags.collaborator },
        })
        .pipe(
          Effect.flatMap((result) =>
            Console.log(flags.json ? encodeJson(result) : formatThreadShares(result)),
          ),
        ),
    ),
  ),
);

const sharesCommand = Command.make("shares", {
  ...authLocationFlags,
  thread: threadArgument,
  json: jsonFlag,
}).pipe(
  Command.withDescription("List who a thread is shared with, and at what access."),
  Command.withHandler((flags) =>
    withRunningServer(flags, (client) =>
      client.collaborators
        .threadShares({ headers: {}, params: { threadId: flags.thread } })
        .pipe(
          Effect.flatMap((result) =>
            Console.log(flags.json ? encodeJson(result) : formatThreadShares(result)),
          ),
        ),
    ),
  ),
);

export const threadShareCommands = [shareCommand, unshareCommand, sharesCommand] as const;
