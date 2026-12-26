import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { CollaboratorId } from "@t3tools/contracts/collaborator";
import * as Option from "effect/Option";
import * as AsyncResult from "effect/reactivity/AsyncResult";
import * as Atom from "effect/reactivity/Atom";
import * as AtomRegistry from "effect/reactivity/AtomRegistry";
import { describe, expect, it } from "vite-plus/test";

import type { ConnectionCatalogEntry } from "../connection/catalog.ts";
import { PrimaryConnectionTarget } from "../connection/model.ts";
import type { EnvironmentPresentation } from "../connection/presentation.ts";
import type { EnvironmentCatalogState } from "./connections.ts";
import type { EnvironmentThreadShell } from "./models.ts";
import { createWrappedViewAtom, type WrappedAtomOptions } from "./wrapped.ts";
import { createHasWrappedYearAtom, createOffersWrappedAtom } from "./wrappedNotice.ts";

const OWN = EnvironmentId.make("own");
const SHARED = EnvironmentId.make("shared");

const entry = (environmentId: EnvironmentId): ConnectionCatalogEntry => ({
  target: new PrimaryConnectionTarget({
    environmentId,
    label: environmentId,
    httpBaseUrl: "https://example.test",
    wsBaseUrl: "wss://example.test",
    ...(environmentId === SHARED ? { collaboratorId: CollaboratorId.make("collab:friend") } : {}),
  }),
  enabled: true,
  profile: Option.none(),
});

const catalogOf = (...ids: ReadonlyArray<EnvironmentId>) =>
  Atom.make<EnvironmentCatalogState>({
    isReady: true,
    entries: new Map(ids.map((id) => [id, entry(id)])),
  });

describe("Wrapped and machines shared by someone else", () => {
  it("never asks a shared machine for its owner's year", () => {
    const asked: string[] = [];
    const ask = (kind: string) => (target: { readonly environmentId: EnvironmentId }) => {
      asked.push(`${kind}:${target.environmentId}`);
      return Atom.make(AsyncResult.initial());
    };
    const presentation = (id: EnvironmentId): EnvironmentPresentation => ({
      entry: entry(id),
      connection: { phase: "offline", error: null, traceId: null },
      serverConfig: null,
      refusedRouteIds: [],
    });
    const view = createWrappedViewAtom({
      presentationsAtom: Atom.make(
        new Map([OWN, SHARED].map((id) => [id, presentation(id)] as const)),
      ),
      sessionStateAtom: (id: EnvironmentId) => ask("session")({ environmentId: id }),
      server: {
        configValueAtom: () => Atom.make(null),
        usageSummary: ask("usage"),
        wrappedHistory: ask("history"),
      },
    } as unknown as WrappedAtomOptions)("UTC");

    const { environments } = AtomRegistry.make().get(view);

    expect(environments.map(({ environmentId }) => environmentId)).toEqual([OWN]);
    expect(asked).toEqual(["history:own"]);
  });

  it("is offered unless every saved machine is shared", () => {
    const offered = (...ids: ReadonlyArray<EnvironmentId>) =>
      AtomRegistry.make().get(createOffersWrappedAtom({ catalogValueAtom: catalogOf(...ids) }));

    expect(offered()).toBe(true);
    expect(offered(OWN, SHARED)).toBe(true);
    expect(offered(SHARED)).toBe(false);
  });

  it("does not announce a year made of a shared machine's threads", () => {
    const hasYear = (threadIn: EnvironmentId, settledIn: EnvironmentId | null) =>
      AtomRegistry.make().get(
        createHasWrappedYearAtom({
          catalogValueAtom: catalogOf(OWN, SHARED),
          threadShellsAtom: Atom.make([
            { environmentId: threadIn, createdAt: "2026-06-01T00:00:00.000Z" },
          ] as unknown as ReadonlyArray<EnvironmentThreadShell>),
          olderSettledAtom: (id) =>
            Atom.make(id === settledIn ? { counts: new Map([["project", 3]]) } : null),
        }),
      );

    expect(hasYear(SHARED, SHARED)).toBe(false);
    expect(hasYear(SHARED, OWN)).toBe(true);
    expect(hasYear(OWN, null)).toBe(true);
  });
});
