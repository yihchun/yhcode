import type { AuthAccessSnapshot, AuthAccessStreamSnapshotEvent } from "@t3tools/contracts/auth";
import { AuthSessionId } from "@t3tools/contracts/baseSchemas";
import { describe, expect, it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Queue from "effect/Queue";
import * as Effect from "effect/Effect";
import * as Stream from "effect/Stream";
import * as Atom from "effect/reactivity/Atom";
import * as AtomRegistry from "effect/reactivity/AtomRegistry";

import { createdPairingLinkEnded } from "../environmentAccess.ts";
import {
  applyAuthAccessStreamEvent,
  EMPTY_AUTH_ACCESS_SNAPSHOT,
  rereadAuthAccess,
  requireCollaboratorBinding,
} from "./auth.ts";
import { CollaboratorId } from "@t3tools/contracts/collaborator";

describe("applyAuthAccessStreamEvent", () => {
  it("accumulates rapid pairing-link and client updates into one snapshot", () => {
    const pairingLink = {
      id: "pairing-link",
      scopes: ["orchestration:read"],
      subject: "subject",
      label: "Phone",
      createdAt: DateTime.makeUnsafe("2036-04-07T00:00:00.000Z"),
      expiresAt: DateTime.makeUnsafe("2036-04-07T00:05:00.000Z"),
    } as const;
    const clientSession = {
      sessionId: AuthSessionId.make("session-client"),
      subject: "subject",
      scopes: ["orchestration:read"],
      method: "browser-session-cookie",
      client: {
        label: "Phone",
        deviceType: "mobile",
      },
      issuedAt: DateTime.makeUnsafe("2036-04-07T00:00:00.000Z"),
      expiresAt: DateTime.makeUnsafe("2036-05-07T00:00:00.000Z"),
      lastConnectedAt: null,
      connected: true,
      current: false,
    } as const;

    const withPairingLink = applyAuthAccessStreamEvent(EMPTY_AUTH_ACCESS_SNAPSHOT, {
      version: 1,
      revision: 1,
      type: "pairingLinkUpserted",
      payload: pairingLink,
    });
    const withClient = applyAuthAccessStreamEvent(withPairingLink, {
      version: 1,
      revision: 2,
      type: "clientUpserted",
      payload: clientSession,
    });

    expect(withClient).toEqual({
      pairingLinks: [pairingLink],
      clientSessions: [clientSession],
    });
  });
});

describe("requireCollaboratorBinding", () => {
  const ada = CollaboratorId.make("collab:ada");
  const minted = {
    id: "link",
    credential: "CODE",
    expiresAt: DateTime.makeUnsafe("2036-04-07T00:05:00.000Z"),
  };

  it.effect("refuses a collaborator link that names nobody or someone else", () =>
    Effect.gen(function* () {
      const asked = { collaboratorId: ada, purpose: "peer-link", access: "read-only" } as const;
      for (const answer of [
        minted,
        { ...minted, collaboratorId: CollaboratorId.make("collab:bob") },
      ]) {
        const error = yield* requireCollaboratorBinding(asked, answer).pipe(Effect.flip);
        expect(error._tag).toBe("CollaboratorPairingUnboundError");
      }
      const bound = { ...minted, collaboratorId: ada };
      expect(yield* requireCollaboratorBinding(asked, bound)).toBe(bound);
    }),
  );

  it.effect("passes an owner's link through", () =>
    Effect.gen(function* () {
      expect(yield* requireCollaboratorBinding({ label: "Phone" }, minted)).toBe(minted);
    }),
  );
});

describe("rereadAuthAccess", () => {
  it.effect("ends a link that was gone before any snapshot listed it, and not before", () =>
    Effect.gen(function* () {
      const answers = yield* Queue.unbounded<AuthAccessStreamSnapshotEvent>();
      const empty = (): AuthAccessStreamSnapshotEvent => ({
        version: 1,
        revision: 1,
        type: "snapshot",
        payload: { ...EMPTY_AUTH_ACCESS_SNAPSHOT },
      });
      const registry = AtomRegistry.make();
      yield* Effect.addFinalizer(() => Effect.sync(() => registry.dispose()));
      const atom = Atom.make(Stream.fromEffectRepeat(Queue.take(answers)));
      const seen = yield* Queue.unbounded<AuthAccessSnapshot>();
      registry.subscribe(atom, (result) => {
        if (result._tag === "Success") Queue.offerUnsafe(seen, result.value.payload);
      });
      yield* Queue.offer(answers, empty());
      yield* Queue.take(seen);

      const staleSnapshot = rereadAuthAccess(registry, atom);
      const created = { id: "link", expiresAt: "2999-01-01T00:00:00.000Z", staleSnapshot };
      expect(staleSnapshot).not.toBeNull();
      expect(createdPairingLinkEnded(created, staleSnapshot, 0)).toBe(false);

      // The answer looks the same as the snapshot from before the link.
      yield* Queue.offer(answers, empty());
      let latest = yield* Queue.take(seen);
      if (latest === staleSnapshot) latest = yield* Queue.take(seen);
      expect(createdPairingLinkEnded(created, latest, 0)).toBe(true);
    }),
  );
});
