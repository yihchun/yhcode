import {
  AuthAccessReadScope,
  AuthAccessWriteScope,
  CommandId,
  EnvironmentHttpApi,
  EnvironmentHttpBadRequestError,
  requiredScopesForServerSettingsPatch,
} from "@t3tools/contracts";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Effect from "effect/Effect";
import * as HttpApiBuilder from "effect/http-api/HttpApiBuilder";

import {
  annotateEnvironmentRequest,
  failEnvironmentInternal,
  issueDelegatedPairingCredential,
  requireEnvironmentScope,
} from "../auth/http.ts";
import * as ThreadManagementService from "../orchestration-v2/ThreadManagementService.ts";
import * as ServerRuntimeStartup from "../serverRuntimeStartup.ts";
import { CollaboratorService } from "./CollaboratorService.ts";
import { dispatchShareCommand, readThreadShares } from "./threadShares.ts";

/** A refusal the person can act on, such as a duplicate name or a revoked collaborator. */
const badRequest = (error: { readonly message: string }) =>
  Effect.fail(new EnvironmentHttpBadRequestError({ message: error.message }));

const OWNER = { kind: "owner" } as const;

export const layer = HttpApiBuilder.group(
  EnvironmentHttpApi,
  "collaborators",
  Effect.fnUntraced(function* (handlers) {
    const collaborators = yield* CollaboratorService;
    const threads = yield* ThreadManagementService.ThreadManagementService;
    const startup = yield* ServerRuntimeStartup.ServerRuntimeStartup;
    const random = yield* SecureRandom.SecureRandom;

    const share = Effect.fnUntraced(function* (
      build: (commandId: CommandId) => Parameters<typeof threads.dispatch>[0],
    ) {
      const commandId = CommandId.make(`server:cli-share:${yield* random.uuidV4()}`);
      yield* dispatchShareCommand({
        threads,
        startup,
        actor: OWNER,
        commandId,
        build,
        accessDenied: "forbidden",
      });
    });

    return handlers
      .handle(
        "list",
        Effect.fn("environment.collaborators.list")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.name);
          yield* requireEnvironmentScope(AuthAccessReadScope);
          return yield* collaborators
            .list({ includeRevoked: args.query.includeRevoked === "1" })
            .pipe(
              Effect.map((list) => ({ collaborators: list })),
              Effect.catch(badRequest),
            );
        }),
      )
      .handle(
        "create",
        Effect.fn("environment.collaborators.create")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.name);
          yield* requireEnvironmentScope(AuthAccessWriteScope);
          const { enableSharing, ...input } = args.payload;
          if (enableSharing !== true) {
            return yield* collaborators.create(input).pipe(
              Effect.map((collaborator) => ({ collaborator })),
              Effect.catch(badRequest),
            );
          }
          for (const scope of requiredScopesForServerSettingsPatch({
            collaboratorSharingEnabled: true,
          })) {
            yield* requireEnvironmentScope(scope);
          }
          const { collaborator, sharingTurnedOn } = yield* collaborators
            .createTurningSharingOn(input)
            .pipe(
              Effect.catchTags({
                CollaboratorError: badRequest,
                CollaboratorRefusedAfterSharingOnError: (error) =>
                  badRequest({
                    message: `${error.cause.message} Collaborator sharing was turned on.`,
                  }),
                // The owner's settings file is managed, unreadable or unwritable: theirs to fix.
                CollaboratorSharingTurnOnError: (error) =>
                  error.cause._tag === "ServerSettingsError"
                    ? badRequest({ message: `${error.message} ${error.cause.message}` })
                    : failEnvironmentInternal("internal_error", error, error.message),
              }),
            );
          return sharingTurnedOn
            ? { collaborator, sharingTurnedOn: true as const }
            : { collaborator };
        }),
      )
      .handle(
        "update",
        Effect.fn("environment.collaborators.update")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.name);
          yield* requireEnvironmentScope(AuthAccessWriteScope);
          return yield* collaborators.update(args.payload).pipe(
            Effect.map((collaborator) => ({ collaborator })),
            Effect.catch(badRequest),
          );
        }),
      )
      .handle(
        "pairingCredential",
        Effect.fn("environment.collaborators.pairingCredential")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.name);
          return yield* issueDelegatedPairingCredential(args.payload);
        }),
      )
      .handle(
        "revoke",
        Effect.fn("environment.collaborators.revoke")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.name);
          yield* requireEnvironmentScope(AuthAccessWriteScope);
          return yield* collaborators.revoke(args.payload).pipe(
            Effect.map((collaborator) => ({ collaborator })),
            Effect.catch(badRequest),
          );
        }),
      )
      .handle(
        "threadShares",
        Effect.fn("environment.collaborators.threadShares")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.name);
          yield* requireEnvironmentScope(AuthAccessReadScope);
          return yield* readThreadShares(threads, args.params.threadId).pipe(
            Effect.catch(badRequest),
          );
        }),
      )
      .handle(
        "setThreadShare",
        Effect.fn("environment.collaborators.setThreadShare")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.name);
          yield* requireEnvironmentScope(AuthAccessWriteScope);
          return yield* share((commandId) => ({
            type: "thread.share.set",
            commandId,
            ...args.payload,
          })).pipe(
            Effect.andThen(readThreadShares(threads, args.payload.threadId)),
            Effect.catchTags({ ThreadShareError: badRequest }),
            Effect.catchDefect((cause) => failEnvironmentInternal("internal_error", cause)),
          );
        }),
      )
      .handle(
        "removeThreadShare",
        Effect.fn("environment.collaborators.removeThreadShare")(function* (args) {
          yield* annotateEnvironmentRequest(args.endpoint.name);
          yield* requireEnvironmentScope(AuthAccessWriteScope);
          return yield* share((commandId) => ({
            type: "thread.share.remove",
            commandId,
            ...args.payload,
          })).pipe(
            Effect.andThen(readThreadShares(threads, args.payload.threadId)),
            Effect.catchTags({ ThreadShareError: badRequest }),
            Effect.catchDefect((cause) => failEnvironmentInternal("internal_error", cause)),
          );
        }),
      );
  }),
);
