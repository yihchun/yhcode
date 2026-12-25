import { EnvironmentId, ProjectId } from "@t3tools/contracts/baseSchemas";
import {
  IssueTrackerKind,
  type IssueComment,
  type IssueCommentsPage,
  type IssueListEntry,
  type IssueListResult,
} from "@t3tools/contracts/issue";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as AsyncResult from "effect/reactivity/AsyncResult";
import * as Atom from "effect/reactivity/Atom";
import * as AtomRegistry from "effect/reactivity/AtomRegistry";
import { describe, expect, it } from "@effect/vitest";
import {
  createIssueCommentPager,
  createMergedIssueListAtoms,
  issueListPersistence,
  mergeIssueListPage,
  type IssueListTarget,
  createIssueEnvironmentAtoms,
} from "./issues.ts";
import { EnvironmentQueryStore } from "./queryPersistence.ts";
import { AuthOrchestrationReadScope, EnvironmentAuthorizationError } from "@t3tools/contracts/auth";
import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { WS_METHODS } from "@t3tools/contracts/rpc";
import * as Latch from "effect/Latch";
import * as Layer from "effect/Layer";
import * as Stream from "effect/Stream";
import * as SubscriptionRef from "effect/SubscriptionRef";
import {
  AVAILABLE_CONNECTION_STATE,
  type PreparedConnection,
  PrimaryConnectionTarget,
  type SupervisorConnectionState,
} from "../connection/model.ts";
import * as EnvironmentRegistry from "../connection/registry.ts";
import * as EnvironmentSupervisor from "../connection/supervisor.ts";
import type * as RpcSession from "../rpc/session.ts";
import { PullRequestRefreshes } from "./pullRequestRefreshes.ts";

function entry(overrides: Partial<IssueListEntry> & { key: string }): IssueListEntry {
  return {
    tracker: "github" as IssueTrackerKind,
    host: "github.com",
    scope: "acme/app",
    displayKey: `#${overrides.key}`,
    title: `Issue ${overrides.key}`,
    url: `https://github.com/acme/app/issues/${overrides.key}`,
    author: null,
    state: { category: "open", name: "open" },
    createdAt: "2026-10-01T00:00:00.000Z",
    updatedAt: "2026-10-01T00:00:00.000Z",
    closedAt: null,
    assignees: [],
    labels: [],
    commentCount: 0,
    projectId: "project-1" as ProjectId,
    projectTitle: "App",
    ...overrides,
  };
}

describe("mergeIssueListPage", () => {
  it("keeps rows from scopes the page did not continue and orders by update", () => {
    const held = [
      entry({ key: "1", updatedAt: "2026-10-03T00:00:00.000Z" }),
      entry({ key: "9", scope: "acme/other", updatedAt: "2026-10-02T00:00:00.000Z" }),
    ];
    const page = [entry({ key: "2", updatedAt: "2026-10-04T00:00:00.000Z" })];
    expect(mergeIssueListPage(held, page).map((row) => row.key)).toEqual(["2", "1", "9"]);
  });

  it("replaces a repeated row with the page's newer words", () => {
    const held = [entry({ key: "1", title: "Old title" })];
    const page = [
      entry({ key: "1", title: "New title", state: { category: "closed", name: "closed" } }),
    ];
    const merged = mergeIssueListPage(held, page);
    expect(merged).toHaveLength(1);
    expect(merged[0]?.title).toBe("New title");
    expect(merged[0]?.state.category).toBe("closed");
  });
});

const comment = (id: string): IssueComment => ({
  id,
  author: null,
  body: id,
  createdAt: "2026-10-01T00:00:00.000Z",
  url: null,
});

describe("createIssueCommentPager", () => {
  it("drops older pages once a refresh lands, including one still loading, and pauses paging until it ends", async () => {
    // The refreshed detail hands back the same cursor, so only the refresh itself can tell pages apart.
    const detail = Atom.make(
      AsyncResult.success({ comments: [comment("newest")], commentsCursor: "first-page" }),
    );
    const pager = createIssueCommentPager(detail);
    const registry = AtomRegistry.make();
    const unmount = registry.mount(pager.view);
    const ids = () => registry.get(pager.view).comments.map(({ id }) => id);
    const cursors: string[] = [];
    const page = AsyncResult.success<IssueCommentsPage>({
      comments: [comment("older"), comment("newest")],
      nextCursor: "second-page",
    });
    const read = async (cursor: string) => {
      cursors.push(cursor);
      return page;
    };
    try {
      await pager.loadOlder(registry, read);
      expect(ids()).toEqual(["older", "newest"]);

      const pending = Promise.withResolvers<typeof page>();
      const inFlight = pager.loadOlder(registry, () => pending.promise);
      const refreshed = Promise.withResolvers<void>();
      const refresh = pager.refresh(registry, async () => {
        await refreshed.promise;
        registry.set(
          detail,
          AsyncResult.success({ comments: [comment("newest")], commentsCursor: "first-page" }),
        );
      });
      pending.resolve(page);
      await inFlight;

      await pager.loadOlder(registry, read);
      expect(registry.get(pager.view).canLoadOlder).toBe(false);
      refreshed.resolve();
      await refresh;
      expect(ids()).toEqual(["newest"]);
      await pager.loadOlder(registry, read);
      expect(cursors).toEqual(["first-page", "first-page"]);
      expect(ids()).toEqual(["older", "newest"]);
    } finally {
      unmount();
      registry.dispose();
    }
  });
});

describe("createMergedIssueListAtoms", () => {
  const answer: IssueListResult = {
    viewers: {},
    trackers: [],
    entries: [],
    errors: [],
    nextCursors: {},
  };

  it("refreshes the open listings of the environment written to", () => {
    const reads = new Map<string, number>();
    const lists = new Map<string, Atom.Atom<AsyncResult.AsyncResult<IssueListResult>>>();
    const list = (target: IssueListTarget) => {
      const key = `${target.environmentId}:${target.input.query}`;
      const existing = lists.get(key);
      if (existing !== undefined) return existing;
      const atom = Atom.make(() => {
        reads.set(key, (reads.get(key) ?? 0) + 1);
        return AsyncResult.success(answer);
      });
      lists.set(key, atom);
      return atom;
    };
    const listings = createMergedIssueListAtoms({
      list,
      refreshList: (registry, target) => registry.refresh(list(target)),
    });
    const registry = AtomRegistry.make();
    const written = EnvironmentId.make("written");
    const other = EnvironmentId.make("other");
    try {
      const listing = listings.atom([
        { environmentId: written, input: { state: "open", query: "bug" } },
        { environmentId: other, input: { state: "open", query: "bug" } },
      ]);
      registry.mount(listing);

      listings.refreshEnvironment(registry, written);
      registry.get(listing);
      expect(Object.fromEntries(reads)).toEqual({ "written:bug": 2, "other:bug": 1 });
    } finally {
      registry.dispose();
    }
  });

  it("does not count a retry after a failure as a first load, unless another list is on its first", () => {
    const initial = (): AsyncResult.AsyncResult<IssueListResult, string> =>
      AsyncResult.initial(true);
    const results = { retried: Atom.make(initial()), other: Atom.make(initial()) };
    const listings = createMergedIssueListAtoms({
      list: (target) => (target.environmentId === "retried" ? results.retried : results.other),
      refreshList: () => {},
    });
    const registry = AtomRegistry.make();
    try {
      const listing = listings.atom(
        ["retried", "other"].map((id) => ({
          environmentId: EnvironmentId.make(id),
          input: { state: "open" },
        })),
      );
      registry.mount(listing);
      const retrying = AsyncResult.failure<IssueListResult, string>(Cause.fail("offline"), {
        waiting: true,
      });
      registry.set(results.retried, retrying);
      expect(registry.get(listing)).toMatchObject({ isPending: true, awaitingFirstAnswer: true });

      registry.set(results.other, retrying);
      expect(registry.get(listing)).toMatchObject({ isPending: true, awaitingFirstAnswer: false });
    } finally {
      registry.dispose();
    }
  });
});

describe("issueListPersistence", () => {
  it.effect("keeps the rows, marked as saved, but no cursor to continue from", () => {
    const records = new Map<string, string>();
    const environmentId = EnvironmentId.make("one");
    const list: IssueListResult = {
      viewers: {},
      trackers: [],
      entries: [entry({ key: "1" })],
      errors: [{ projectId: ProjectId.make("p"), projectTitle: "App", message: "Rate limited" }],
      nextCursors: { "github.com acme/app": "cursor" },
    };
    return Effect.gen(function* () {
      yield* issueListPersistence.save(environmentId, "list", list);
      expect(yield* issueListPersistence.load(environmentId, "list")).toEqual(
        Option.some({ ...list, errors: [], nextCursors: {}, saved: true }),
      );
    }).pipe(
      Effect.provideService(EnvironmentQueryStore, {
        load: (_, key) => Effect.sync(() => Option.fromUndefinedOr(records.get(key))),
        save: (_, key, payload) => Effect.sync(() => void records.set(key, payload)),
      }),
    );
  });
});

describe("saved issue lists across principals", () => {
  const environmentId = EnvironmentId.make("shared-host");
  const ada = CollaboratorId.make("collab:ada");
  const owned: IssueListResult = {
    viewers: {},
    trackers: [],
    entries: [entry({ key: "1", title: "Owner's private issue" })],
    errors: [],
    nextCursors: {},
  };
  const refusal = new EnvironmentAuthorizationError({
    message: "Only the owner can read issues.",
    requiredScope: AuthOrchestrationReadScope,
  });

  /** A supervisor for one principal, whose host answers `issues.list` with `answer`. */
  const supervisorFor = Effect.fnUntraced(function* (
    collaboratorId: CollaboratorId | undefined,
    answer: Effect.Effect<IssueListResult, EnvironmentAuthorizationError>,
    phase: "connected" | "offline" = "connected",
  ) {
    return EnvironmentSupervisor.EnvironmentSupervisor.of({
      target: new PrimaryConnectionTarget({
        environmentId,
        label: "Shared host",
        httpBaseUrl: "https://shared.example.test",
        wsBaseUrl: "wss://shared.example.test",
        ...(collaboratorId === undefined ? {} : { collaboratorId }),
      }),
      state: yield* SubscriptionRef.make<SupervisorConnectionState>({
        ...AVAILABLE_CONNECTION_STATE,
        desired: true,
        phase,
        generation: 1,
      }),
      session: yield* SubscriptionRef.make(
        phase === "connected"
          ? Option.some({
              client: { [WS_METHODS.issuesList]: () => answer },
            } as unknown as RpcSession.RpcSession)
          : Option.none<RpcSession.RpcSession>(),
      ),
      prepared: yield* SubscriptionRef.make(Option.none<PreparedConnection>()),
      connect: Effect.void,
      disconnect: Effect.void,
      retryNow: Effect.void,
    });
  });
  type Supervisor = Effect.Success<ReturnType<typeof supervisorFor>>;

  /** One page load: its own atoms and registry over the browser's `records`. */
  const openPage = Effect.fnUntraced(function* (
    records: Map<string, string>,
    initial: Supervisor,
    saved: Latch.Latch = Latch.makeUnsafe(),
  ) {
    const current = yield* SubscriptionRef.make(initial);
    const provide = Effect.provideServiceEffect(
      EnvironmentSupervisor.EnvironmentSupervisor,
      SubscriptionRef.get(current),
    );
    const runtime = Atom.runtime(
      Layer.mergeAll(
        Layer.succeed(EnvironmentRegistry.EnvironmentRegistry, {
          run: (_id: EnvironmentId, effect: Effect.Effect<unknown>) => provide(effect),
          followStream: (_id: EnvironmentId, stream: Stream.Stream<unknown>) =>
            SubscriptionRef.changes(current).pipe(
              Stream.switchMap((supervisor) =>
                Stream.provideService(
                  stream,
                  EnvironmentSupervisor.EnvironmentSupervisor,
                  supervisor,
                ),
              ),
            ),
        } as unknown as EnvironmentRegistry.EnvironmentRegistry["Service"]),
        Layer.succeed(PullRequestRefreshes, {
          logs: () => Stream.never,
          changes: () => Stream.never,
          linkedThreadChanges: () => Stream.never,
        }),
        Layer.succeed(EnvironmentQueryStore, {
          load: (id, key) =>
            Effect.sync(() => Option.fromUndefinedOr(records.get(`${id}\n${key}`))),
          save: (id, key, payload) =>
            Effect.sync(() => {
              records.set(`${id}\n${key}`, payload);
              saved.openUnsafe();
            }),
        }),
      ),
    );
    const registry = AtomRegistry.make();
    yield* Effect.addFinalizer(() => Effect.sync(() => registry.dispose()));
    const list = createIssueEnvironmentAtoms(runtime).list({
      environmentId,
      input: { state: "open" },
    });
    const shown: Array<string> = [];
    registry.subscribe(
      list,
      (result) => {
        const value = Option.getOrUndefined(AsyncResult.value(result));
        shown.push(value === undefined ? result._tag : `rows:${value.entries.length}`);
      },
      { immediate: true },
    );
    const settled = (tag: "Success" | "Failure") =>
      AtomRegistry.toStream(registry, list).pipe(
        Stream.filter((result) => result._tag === tag && !result.waiting),
        Stream.runHead,
        Effect.map(Option.getOrThrow),
      );
    return {
      registry,
      list,
      shown,
      settled,
      switchTo: (next: Supervisor) => SubscriptionRef.set(current, next),
    };
  });

  const ownerRecords = Effect.gen(function* () {
    const records = new Map<string, string>();
    const saved = Latch.makeUnsafe();
    const page = yield* openPage(
      records,
      yield* supervisorFor(undefined, Effect.succeed(owned)),
      saved,
    );
    yield* page.settled("Success");
    yield* saved.await;
    return { records, page };
  });

  it.effect("never shows a collaborator the list the owner saved in the same browser", () =>
    Effect.gen(function* () {
      const { records } = yield* ownerRecords;

      const refused = yield* openPage(records, yield* supervisorFor(ada, Effect.fail(refusal)));
      const result = yield* refused.settled("Failure");
      expect(AsyncResult.value(result)).toEqual(Option.none());
      expect(refused.shown).not.toContain("rows:1");

      const offline = yield* openPage(
        records,
        yield* supervisorFor(ada, Effect.fail(refusal), "offline"),
      );
      expect(AsyncResult.value(yield* offline.settled("Failure"))).toEqual(Option.none());
      expect(offline.shown).not.toContain("rows:1");

      // The owner's own rows are still there for the owner.
      const owner = yield* openPage(
        records,
        yield* supervisorFor(undefined, Effect.succeed(owned), "offline"),
      );
      expect(Option.getOrThrow(AsyncResult.value(yield* owner.settled("Success")))).toMatchObject({
        saved: true,
        entries: [{ title: "Owner's private issue" }],
      });
    }),
  );

  it.effect("drops the owner's list from an open page once it acts as a collaborator", () =>
    Effect.gen(function* () {
      const { page } = yield* ownerRecords;
      page.shown.length = 0;
      yield* page.switchTo(yield* supervisorFor(ada, Effect.fail(refusal)));
      expect(AsyncResult.value(yield* page.settled("Failure"))).toEqual(Option.none());
      expect(page.shown).not.toContain("rows:1");
    }),
  );
});
