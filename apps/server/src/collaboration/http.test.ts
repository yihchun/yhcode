import { CollaboratorError } from "@t3tools/contracts/collaborator";
import { expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";

import { collaboratorRefusal } from "./http.ts";

it.effect("answers storage failing as the server's error, and other refusals as bad requests", () =>
  Effect.gen(function* () {
    const failed = yield* Effect.flip(
      collaboratorRefusal(new CollaboratorError({ reason: "persistence_failed" })),
    );
    expect(failed._tag).toBe("EnvironmentInternalError");
    const refused = yield* Effect.flip(
      collaboratorRefusal(new CollaboratorError({ reason: "duplicate_name" })),
    );
    expect(refused._tag).toBe("EnvironmentHttpBadRequestError");
  }),
);
