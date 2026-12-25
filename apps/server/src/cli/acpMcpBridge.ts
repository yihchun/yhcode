import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as References from "effect/References";
import * as Argument from "effect/cli/Argument";
import * as CliError from "effect/cli/CliError";
import * as Command from "effect/cli/Command";
import * as GlobalFlag from "effect/cli/GlobalFlag";
import * as HostProcess from "@t3tools/shared/HostProcess";

import * as EnvironmentAuth from "../auth/EnvironmentAuth.ts";
import * as ServerSecretStore from "../auth/ServerSecretStore.ts";
import * as SessionStore from "../auth/SessionStore.ts";
import * as ServerConfig from "../config.ts";
import { runAcpMcpCliFastPath, runAcpMcpStdioBridge } from "../mcp/AcpMcpStdioBridge.ts";
import { readLiveServerRuntimeState } from "../serverRuntimeState.ts";
import { baseDirFlag, resolveCliAuthConfig } from "./config.ts";
import * as RunningServer from "./runningServer.ts";

/** The credential stays in the environment, never on the command line. */
export const acpMcpBridgeCommand = Command.make("acp-mcp-bridge").pipe(
  Command.withDescription("Bridge YHcode's MCP endpoint to stdio for ACP agents."),
  Command.unlisted,
  Command.withHandler(() => Effect.promise(() => runAcpMcpCliFastPath("acp-mcp-bridge", []))),
);

export const acpMcpCallCommand = Command.make("acp-mcp-call", {
  tool: Argument.String("tool"),
  argumentsJson: Argument.String("arguments-json"),
}).pipe(
  Command.withDescription("Call one YHcode MCP tool from an ACP agent terminal."),
  Command.unlisted,
  Command.withHandler(({ tool, argumentsJson }) =>
    Effect.promise(() => runAcpMcpCliFastPath("acp-mcp-call", [tool, argumentsJson])),
  ),
);

/**
 * Stdio MCP proxy for local external MCP clients (Claude Desktop, Cursor, etc.).
 * Connects to the running local YHcode server over pinned PQ TLS 1.3 so credentials never cross
 * unencrypted loopback HTTP and port squatters fail closed.
 */
export const mcpStdioCommand = Command.make("mcp-stdio", {
  baseDir: baseDirFlag,
}).pipe(
  Command.withDescription(
    "Bridge stdio MCP for local external MCP clients (Claude Desktop, Cursor) over pinned TLS.",
  ),
  Command.withHandler(
    Effect.fn("cli.mcpStdio")(function* (flags) {
      const config = yield* resolveCliAuthConfig(flags, yield* GlobalFlag.LogLevel, {
        quietLogs: true,
        prepareDirectories: false,
      });
      const runtimeState = yield* readLiveServerRuntimeState(config.serverRuntimeStatePath).pipe(
        Effect.provideService(References.MinimumLogLevel, "Error"),
      );
      if (Option.isNone(runtimeState)) {
        return yield* new CliError.UserError({
          cause: "server-not-running",
          userMessage: `No running YHcode server uses ${config.baseDir}. Start YHcode, then retry.`,
        });
      }
      const { origin, tlsAlgorithms } = runtimeState.value;
      const env = yield* HostProcess.Environment;
      const configuredToken = env.YHCODE_MCP_TOKEN?.trim();
      yield* Effect.gen(function* () {
        const pinnedFetch = yield* RunningServer.resolveLocalPinnedFetch(
          origin,
          tlsAlgorithms !== undefined ? { tlsAlgorithms } : undefined,
        ).pipe(
          Effect.mapError(
            (cause) =>
              new CliError.UserError({
                cause,
                userMessage: cause.message,
              }),
          ),
        );
        let authorization: string;
        if (configuredToken && configuredToken.length > 0) {
          authorization = configuredToken.startsWith("Bearer ")
            ? configuredToken
            : `Bearer ${configuredToken}`;
        } else {
          const environmentAuth = yield* EnvironmentAuth.EnvironmentAuth;
          const issued = yield* Effect.acquireRelease(
            environmentAuth.issueMcpClientSession({
              principal: SessionStore.OWNER_PRINCIPAL,
              label: "yhcode mcp-stdio",
              access: "full-access",
              peerLink: false,
              client: { deviceType: "bot" },
            }),
            (session) =>
              environmentAuth.revokeSession(session.sessionId).pipe(Effect.ignore({ log: true })),
          );
          authorization = `Bearer ${issued.token}`;
        }
        yield* runAcpMcpStdioBridge({
          endpoint: new URL("/mcp", origin).href,
          authorization,
          ...(Option.isSome(pinnedFetch) ? { fetchImplementation: pinnedFetch.value } : {}),
          input: process.stdin,
          output: process.stdout,
        });
      }).pipe(
        Effect.scoped,
        Effect.provideService(References.MinimumLogLevel, "Error"),
        Effect.provide(
          Layer.mergeAll(EnvironmentAuth.layerRuntime, ServerSecretStore.layer).pipe(
            Layer.provide(ServerConfig.layer(config)),
            Layer.provide(Layer.succeed(References.MinimumLogLevel, "Error")),
          ),
        ),
      );
    }),
  ),
);
