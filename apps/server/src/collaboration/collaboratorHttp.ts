// oxlint-disable effecttsgo/node-builtin-import -- Node file responses carry a Readable body.
import * as NodeStream from "node:stream";

import {
  type CollaboratorAccessLevel,
  type CollaboratorId,
  threadAccessAtLeast,
} from "@t3tools/contracts/collaborator";
import type { ThreadId } from "@t3tools/contracts/baseSchemas";
import * as EffectNodeStream from "@effect/platform-node/NodeStream";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Stream from "effect/Stream";
import * as HttpBody from "effect/http/HttpBody";
import * as HttpServerResponse from "effect/http/HttpServerResponse";

import { affectsCollaborator, CollaboratorService } from "./CollaboratorService.ts";
import { ThreadAccessService } from "./ThreadAccessService.ts";

/**
 * Stops a response's body once `signal` completes, so a collaborator's download or media stream
 * ends the moment their access does. Bodies already in memory are left as they are.
 */
export const interruptResponseWhen = (
  response: HttpServerResponse.HttpServerResponse,
  signal: Effect.Effect<unknown>,
): HttpServerResponse.HttpServerResponse => {
  const body = response.body;
  if (body._tag === "Stream") {
    return HttpServerResponse.setBody(
      response,
      HttpBody.stream(
        body.stream.pipe(Stream.interruptWhen(signal)),
        body.contentType,
        body.contentLength,
      ),
    );
  }
  if (body._tag === "Raw" && body.body instanceof NodeStream.Readable) {
    const readable = body.body;
    const stream = EffectNodeStream.fromReadable<Uint8Array, unknown>({
      evaluate: () => readable,
      onError: (cause) => cause,
    }).pipe(Stream.interruptWhen(signal), Stream.ensuring(Effect.sync(() => readable.destroy())));
    return HttpServerResponse.setBody(
      response,
      HttpBody.stream(stream, body.contentType ?? "application/octet-stream", body.contentLength),
    );
  }
  return response;
};

/**
 * Completes once `stillAllowed` turns false after a change that could affect this collaborator.
 * Subscribes before its first check, so a change in between cannot slip past.
 */
export const collaboratorAccessLost = <E>(
  collaboratorId: CollaboratorId,
  stillAllowed: Effect.Effect<boolean, E, ThreadAccessService>,
) =>
  Effect.scoped(
    Effect.gen(function* () {
      const collaborators = yield* CollaboratorService;
      const changes = yield* collaborators.subscribeChanges;
      const allowed = stillAllowed.pipe(Effect.orElseSucceed(() => false));
      if (!(yield* allowed)) return;
      yield* changes.pipe(
        Stream.filter(affectsCollaborator(collaboratorId)),
        Stream.mapEffect(() => allowed),
        Stream.filter((ok) => !ok),
        Stream.runHead,
      );
    }),
  );

/** A collaborator's level on one thread, as a live check for `collaboratorAccessLost`. */
export const threadAccessHolds = (
  collaboratorId: CollaboratorId,
  threadId: ThreadId,
  minimum: CollaboratorAccessLevel,
) =>
  ThreadAccessService.pipe(
    Effect.flatMap((access) =>
      access.allows({ kind: "collaborator", collaboratorId, via: "client" }, threadId, minimum),
    ),
  );

/** The collaboration services, when this host runs them. */
export const collaborationServices = Effect.all([
  Effect.serviceOption(ThreadAccessService),
  Effect.serviceOption(CollaboratorService),
]).pipe(Effect.map((services) => Option.all(services)));

/** Provides the collaboration services to `effect`, or answers `orElse` when this host has none. */
export const withCollaborationServices = <A, E, R, A2>(
  effect: Effect.Effect<A, E, R>,
  orElse: () => A2,
): Effect.Effect<A | A2, E, Exclude<R, ThreadAccessService | CollaboratorService>> =>
  Effect.flatMap(
    collaborationServices,
    (services): Effect.Effect<A | A2, E, Exclude<R, ThreadAccessService | CollaboratorService>> =>
      Option.isNone(services)
        ? Effect.succeed(orElse())
        : Effect.provide(
            effect,
            Context.make(ThreadAccessService, services.value[0]).pipe(
              Context.add(CollaboratorService, services.value[1]),
            ),
          ),
  );

/** `effect` with the collaboration services built in, to run later; `orElse` on a host without them. */
export const bindCollaborationServices = <A, E>(
  effect: Effect.Effect<A, E, ThreadAccessService | CollaboratorService>,
  orElse: Effect.Effect<A, E>,
) =>
  collaborationServices.pipe(
    Effect.map(
      Option.match({
        onNone: () => orElse,
        onSome: ([access, collaborators]) =>
          effect.pipe(
            Effect.provideService(ThreadAccessService, access),
            Effect.provideService(CollaboratorService, collaborators),
          ),
      }),
    ),
  );

/**
 * For a raw route: none when a collaborator lacks `minimum` on the thread; otherwise the signal
 * that completes when they lose it, which for the owner never comes.
 */
export const rawRouteThreadAccess = Effect.fnUntraced(function* (
  collaboratorId: CollaboratorId | undefined,
  threadId: string,
  minimum: CollaboratorAccessLevel,
) {
  if (collaboratorId === undefined) return Option.some<Effect.Effect<void>>(Effect.never);
  const holds = threadAccessHolds(collaboratorId, threadId as ThreadId, minimum).pipe(
    Effect.orElseSucceed(() => false),
  );
  if (!(yield* withCollaborationServices(holds, () => false))) return Option.none();
  return Option.some(
    yield* bindCollaborationServices(
      collaboratorAccessLost(collaboratorId, holds).pipe(Effect.asVoid),
      Effect.void,
    ),
  );
});

/** Whether a collaborator can write in at least one thread, which speech on the host needs. */
const writesSomewhere = (collaboratorId: CollaboratorId) =>
  ThreadAccessService.pipe(
    Effect.flatMap((access) => access.visibleThreads(collaboratorId)),
    Effect.map((visible) =>
      [...visible.values()].some((thread) => threadAccessAtLeast(thread.access, "write_content")),
    ),
    Effect.orElseSucceed(() => false),
  );

/** Like `rawRouteThreadAccess`, for routes that need write access to any shared thread. */
export const rawRouteWriterAccess = Effect.fnUntraced(function* (
  collaboratorId: CollaboratorId | undefined,
) {
  if (collaboratorId === undefined) return Option.some<Effect.Effect<void>>(Effect.never);
  if (!(yield* withCollaborationServices(writesSomewhere(collaboratorId), () => false))) {
    return Option.none();
  }
  return Option.some(
    yield* bindCollaborationServices(
      collaboratorAccessLost(collaboratorId, writesSomewhere(collaboratorId)).pipe(Effect.asVoid),
      Effect.void,
    ),
  );
});
