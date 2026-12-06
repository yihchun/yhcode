// @effect-diagnostics nodeBuiltinImport:off
import * as NodeFSP from "node:fs/promises";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { FileFinder } from "@ff-labs/fff-node";
import { it, afterEach, describe, expect } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as PlatformError from "effect/PlatformError";
import * as RcMap from "effect/RcMap";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";
import {
  FilesystemBrowseResult,
  ProjectListEntriesInput,
  ProjectListEntriesResult,
} from "@t3tools/contracts";
import { vi } from "vite-plus/test";

import * as ServerConfig from "../config.ts";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as VcsProcess from "../vcs/VcsProcess.ts";
import * as WorkspaceEntries from "./WorkspaceEntries.ts";
import * as WorkspacePaths from "./WorkspacePaths.ts";
import * as WorkspaceSearchIndex from "./WorkspaceSearchIndex.ts";

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return { ...actual, readdir: vi.fn(actual.readdir), lstat: vi.fn(actual.lstat) };
});

const layerTest = Layer.empty.pipe(
  Layer.provideMerge(WorkspaceEntries.layer.pipe(Layer.provide(WorkspacePaths.layer))),
  Layer.provideMerge(WorkspacePaths.layer),
  Layer.provideMerge(VcsProcess.layer),
  Layer.provide(
    ServerConfig.ServerConfig.layerTest(process.cwd(), {
      prefix: "t3-workspace-entries-test-",
    }),
  ),
  Layer.provideMerge(NodeServices.layer),
);

const encodeFilesystemBrowseResult = Schema.encodeEffect(FilesystemBrowseResult);
const decodeProjectListEntriesInput = Schema.decodeUnknownEffect(ProjectListEntriesInput);
const encodeProjectListEntriesResult = Schema.encodeEffect(ProjectListEntriesResult);

const makeTempDir = Effect.fn(function* (opts?: { prefix?: string; git?: boolean }) {
  const fileSystem = yield* FileSystem.FileSystem;
  const dir = yield* fileSystem.makeTempDirectoryScoped({
    prefix: opts?.prefix ?? "t3code-workspace-entries-",
  });
  if (opts?.git) {
    yield* git(dir, ["init"]);
  }
  return dir;
});

function writeTextFile(
  cwd: string,
  relativePath: string,
  contents = "",
): Effect.Effect<void, PlatformError.PlatformError, FileSystem.FileSystem | Path.Path> {
  return Effect.gen(function* () {
    const fileSystem = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    const absolutePath = path.join(cwd, relativePath);
    yield* fileSystem.makeDirectory(path.dirname(absolutePath), { recursive: true });
    yield* fileSystem.writeFileString(absolutePath, contents);
  });
}

const git = (cwd: string, args: ReadonlyArray<string>, env?: NodeJS.ProcessEnv) =>
  Effect.gen(function* () {
    const process = yield* VcsProcess.VcsProcess;
    const result = yield* process.run({
      operation: "WorkspaceEntries.test.git",
      command: "git",
      cwd,
      args,
      ...(env ? { env } : {}),
      timeoutMs: 10_000,
    });
    return result.stdout.trim();
  });

const searchWorkspaceEntries = (input: {
  cwd: string;
  query: string;
  limit: number;
  kind?: "file" | "directory";
}) =>
  Effect.gen(function* () {
    const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
    return yield* workspaceEntries.search(input);
  });

const appendSeparator = (input: string) =>
  Effect.map(HostProcess.Platform, (platform) =>
    input.endsWith("/") || input.endsWith("\\")
      ? input
      : `${input}${platform === "win32" ? "\\" : "/"}`,
  );

it.layer(layerTest, { excludeTestServices: true })("WorkspaceEntries", (it) => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe("list", () => {
    it.effect("lists immediate children including ignored and empty directories", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ git: true });
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const platform = yield* HostProcess.Platform;
        yield* writeTextFile(cwd, "tracked.txt");
        yield* git(cwd, ["add", "tracked.txt"]);
        yield* writeTextFile(cwd, ".gitignore", "node_modules/\n.env\ntracked.txt\n");
        yield* writeTextFile(cwd, ".env", "secret=value");
        if (platform !== "win32") yield* writeTextFile(cwd, ":(draft).md");
        yield* writeTextFile(cwd, "node_modules/pkg/index.js");
        yield* writeTextFile(cwd, "src/index.ts");
        yield* fileSystem.makeDirectory(path.join(cwd, "empty"));
        yield* git(cwd, ["init", "sub"]);
        yield* writeTextFile(cwd, "sub/.gitignore", "dist/\n");
        yield* writeTextFile(cwd, "sub/dist/out.js");
        const gitlink = yield* git(cwd, ["hash-object", "tracked.txt"]);
        yield* git(cwd, ["update-index", "--add", "--cacheinfo", `160000,${gitlink},sub`]);
        // A nested clone that isn't a submodule keeps the outer repository's ignore rules.
        yield* git(cwd, ["init", "node_modules/pkg"]);
        yield* git(cwd, ["init", "sub/dist"]);

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const root = yield* workspaceEntries.list({ cwd, directoryPath: "" });
        expect(root.entries).toEqual(
          expect.arrayContaining([
            { path: ".env", kind: "file", ignored: true },
            { path: "node_modules", kind: "directory", ignored: true },
            { path: "src", kind: "directory" },
            { path: "empty", kind: "directory" },
            { path: "tracked.txt", kind: "file" },
            ...(platform === "win32" ? [] : [{ path: ":(draft).md", kind: "file" }]),
          ]),
        );
        expect(root.entries.some((entry) => entry.path.includes("/"))).toBe(false);
        expect(root.entries.some((entry) => entry.path === ".git")).toBe(false);
        expect(root.truncated).toBe(false);
        expect(yield* workspaceEntries.list({ cwd, directoryPath: "node_modules/pkg" })).toEqual({
          entries: [{ path: "node_modules/pkg/index.js", kind: "file", ignored: true }],
          truncated: false,
        });
        // Git refuses pathspecs inside a submodule from the outer repository.
        expect((yield* workspaceEntries.list({ cwd, directoryPath: "sub" })).entries).toEqual(
          expect.arrayContaining([
            { path: "sub/.gitignore", kind: "file" },
            { path: "sub/dist", kind: "directory", ignored: true },
          ]),
        );
        expect(yield* workspaceEntries.list({ cwd, directoryPath: "sub/dist" })).toEqual({
          entries: [{ path: "sub/dist/out.js", kind: "file", ignored: true }],
          truncated: false,
        });
        expect(yield* workspaceEntries.list({ cwd, directoryPath: "empty" })).toEqual({
          entries: [],
          truncated: false,
        });
      }),
    );

    it.effect("lists symlinks as what they point to, hiding ones that cannot be opened", () =>
      Effect.gen(function* () {
        const platform = yield* HostProcess.Platform;
        if (platform === "win32") return;
        const cwd = yield* makeTempDir({ git: true });
        const outside = yield* makeTempDir();
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        yield* writeTextFile(cwd, "real.txt");
        yield* writeTextFile(cwd, "realdir/nested.txt");
        yield* writeTextFile(outside, "outside.txt");
        yield* fileSystem.symlink("real.txt", path.join(cwd, "link.txt"));
        yield* fileSystem.symlink("realdir", path.join(cwd, "linkdir"));
        yield* fileSystem.symlink(outside, path.join(cwd, "outside-link"));
        yield* fileSystem.symlink(".git", path.join(cwd, "git-link"));
        yield* fileSystem.symlink("missing", path.join(cwd, "dangling"));

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const root = yield* workspaceEntries.list({ cwd, directoryPath: "" });
        expect(root.entries.toSorted((a, b) => a.path.localeCompare(b.path))).toEqual([
          { path: "link.txt", kind: "file" },
          { path: "linkdir", kind: "directory" },
          { path: "outside-link", kind: "directory" },
          { path: "real.txt", kind: "file" },
          { path: "realdir", kind: "directory" },
        ]);
        expect(yield* workspaceEntries.list({ cwd, directoryPath: "linkdir" })).toEqual({
          entries: [{ path: "linkdir/nested.txt", kind: "file" }],
          truncated: false,
        });
        expect(yield* workspaceEntries.list({ cwd, directoryPath: "outside-link" })).toEqual({
          entries: [{ path: "outside-link/outside.txt", kind: "file" }],
          truncated: false,
        });

        // A collaborator's listing stays inside the shared root it was checked against.
        const sharedRoot = yield* fileSystem.realPath(cwd);
        const confined = yield* workspaceEntries.list({ cwd, directoryPath: "" }, sharedRoot);
        expect(confined.entries.map((entry) => entry.path).toSorted()).toEqual([
          "link.txt",
          "linkdir",
          "real.txt",
          "realdir",
        ]);
        expect(
          (yield* workspaceEntries
            .list({ cwd, directoryPath: "outside-link" }, sharedRoot)
            .pipe(Effect.flip))._tag,
        ).toBe("WorkspaceEntriesReadDirectoryError");
      }),
    );

    it.effect("keeps a confined listing inside the shared folder when its root is a link", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir());
        const outside = yield* makeTempDir();
        yield* writeTextFile(sharedRoot, "sub/inside.txt");
        yield* writeTextFile(outside, "secret.txt");
        yield* fileSystem.symlink("sub", path.join(sharedRoot, "inner"));
        yield* fileSystem.symlink(outside, path.join(sharedRoot, "out"));

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const inner = yield* workspaceEntries.list(
          { cwd: path.join(sharedRoot, "inner") },
          sharedRoot,
        );
        expect(inner.entries.map((entry) => entry.path)).toEqual(["inside.txt"]);
        const out = yield* workspaceEntries
          .list({ cwd: path.join(sharedRoot, "out") }, sharedRoot)
          .pipe(Effect.flip);
        expect(out._tag).toBe("WorkspaceEntriesReadDirectoryError");
      }),
    );

    it.effect("refuses a confined listing whose folder was swapped for a link while read", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const native = yield* Effect.promise(() =>
          vi.importActual<typeof import("node:fs/promises")>("node:fs/promises"),
        );
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir());
        const outside = yield* makeTempDir();
        yield* writeTextFile(sharedRoot, "sub/inside.txt");
        yield* writeTextFile(outside, "secret.txt");
        const sub = path.join(sharedRoot, "sub");
        vi.mocked(NodeFSP.readdir).mockImplementation((async (
          listed: string,
          options: { withFileTypes: true },
        ) => {
          if (listed === sub) {
            await native.rename(sub, `${sub}-moved`);
            await native.symlink(outside, sub);
          }
          return native.readdir(listed, options);
        }) as typeof NodeFSP.readdir);
        yield* Effect.addFinalizer(() =>
          Effect.sync(() => vi.mocked(NodeFSP.readdir).mockImplementation(native.readdir)),
        );

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const swapped = yield* workspaceEntries
          .list({ cwd: sharedRoot, directoryPath: "sub" }, sharedRoot)
          .pipe(Effect.flip);
        expect(swapped._tag).toBe("WorkspaceEntriesReadDirectoryError");
      }),
    );

    it.effect("never runs a confined listing's git in a repository a link leads outside to", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir({ git: true }));
        const outside = yield* fileSystem.realPath(yield* makeTempDir());
        const outsideRepo = path.join(outside, "repo");
        yield* fileSystem.makeDirectory(outsideRepo);
        yield* git(outsideRepo, ["init"]);
        yield* writeTextFile(sharedRoot, "realchild/inside.txt");
        // `sublink/back` leads out to a repository and back into the shared folder.
        yield* fileSystem.symlink(outsideRepo, path.join(sharedRoot, "sublink"));
        yield* fileSystem.symlink(
          path.join(sharedRoot, "realchild"),
          path.join(outsideRepo, "back"),
        );
        const vcs = yield* VcsProcess.VcsProcess;
        const gitFolders: Array<string> = [];
        const recording = VcsProcess.VcsProcess.of({
          ...vcs,
          run: (input) =>
            Effect.suspend(() => {
              if (input.operation === "WorkspaceEntries.list" && input.cwd !== undefined) {
                gitFolders.push(input.cwd);
              }
              return vcs.run(input);
            }),
        });
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries.pipe(
          Effect.provide(
            Layer.effect(WorkspaceEntries.WorkspaceEntries, WorkspaceEntries.make).pipe(
              Layer.provide(WorkspaceSearchIndex.WorkspaceSearchIndexMap.layer),
              Layer.provide(Layer.succeed(VcsProcess.VcsProcess, recording)),
            ),
          ),
        );

        const listed = yield* workspaceEntries.list(
          { cwd: sharedRoot, directoryPath: "sublink/back" },
          sharedRoot,
        );
        expect(listed.entries.map((entry) => entry.path)).toEqual(["sublink/back/inside.txt"]);
        expect(gitFolders.length).toBeGreaterThan(0);
        for (const folder of gitFolders) {
          expect(yield* fileSystem.realPath(folder)).toBe(sharedRoot);
        }
      }),
    );

    it.effect("refuses a confined listing whose nested repository was swapped while labelled", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir({ git: true }));
        const outside = yield* fileSystem.realPath(yield* makeTempDir({ git: true }));
        const repo = path.join(sharedRoot, "repo");
        yield* fileSystem.makeDirectory(repo);
        yield* git(repo, ["init"]);
        yield* writeTextFile(sharedRoot, "elsewhere/inside.txt");
        // The listed folder is reached through the repository but lives outside it, so only the
        // repository changes when it is swapped for one outside with the same link.
        yield* fileSystem.symlink(path.join(sharedRoot, "elsewhere"), path.join(repo, "link"));
        yield* fileSystem.symlink(path.join(sharedRoot, "elsewhere"), path.join(outside, "link"));
        const vcs = yield* VcsProcess.VcsProcess;
        let swapOnNextGit = true;
        const swapping = VcsProcess.VcsProcess.of({
          ...vcs,
          run: (input) =>
            Effect.suspend(() => {
              if (!swapOnNextGit || input.operation !== "WorkspaceEntries.list") {
                return vcs.run(input);
              }
              swapOnNextGit = false;
              return Effect.promise(async () => {
                await NodeFSP.rename(repo, `${repo}-moved`);
                await NodeFSP.symlink(outside, repo);
              }).pipe(Effect.andThen(vcs.run(input)));
            }),
        });
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries.pipe(
          Effect.provide(
            Layer.effect(WorkspaceEntries.WorkspaceEntries, WorkspaceEntries.make).pipe(
              Layer.provide(WorkspaceSearchIndex.WorkspaceSearchIndexMap.layer),
              Layer.provide(Layer.succeed(VcsProcess.VcsProcess, swapping)),
            ),
          ),
        );

        const swapped = yield* workspaceEntries
          .list({ cwd: sharedRoot, directoryPath: "repo/link" }, sharedRoot)
          .pipe(Effect.flip);
        expect(swapOnNextGit).toBe(false);
        expect(swapped._tag).toBe("WorkspaceEntriesReadDirectoryError");
      }),
    );

    it.effect("never runs a confined listing's git in a root outside the shared folder", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir({ git: true }));
        const outside = yield* fileSystem.realPath(yield* makeTempDir({ git: true }));
        yield* writeTextFile(sharedRoot, "inside/inside.txt");
        yield* fileSystem.symlink(path.join(sharedRoot, "inside"), path.join(outside, "link"));
        const vcs = yield* VcsProcess.VcsProcess;
        const gitFolders: Array<string> = [];
        const recording = VcsProcess.VcsProcess.of({
          ...vcs,
          run: (input) =>
            Effect.suspend(() => {
              if (input.operation === "WorkspaceEntries.list" && input.cwd !== undefined) {
                gitFolders.push(input.cwd);
              }
              return vcs.run(input);
            }),
        });
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries.pipe(
          Effect.provide(
            Layer.effect(WorkspaceEntries.WorkspaceEntries, WorkspaceEntries.make).pipe(
              Layer.provide(WorkspaceSearchIndex.WorkspaceSearchIndexMap.layer),
              Layer.provide(Layer.succeed(VcsProcess.VcsProcess, recording)),
            ),
          ),
        );

        const refused = yield* workspaceEntries
          .list({ cwd: outside, directoryPath: "link" }, sharedRoot)
          .pipe(Effect.flip);
        expect(refused._tag).toBe("WorkspaceEntriesReadDirectoryError");
        expect(gitFolders).toEqual([]);
      }),
    );

    it.effect("refuses a confined listing whose outer nested repository was swapped for git", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir({ git: true }));
        const outside = yield* fileSystem.realPath(yield* makeTempDir({ git: true }));
        const repo = path.join(sharedRoot, "repo");
        const inner = path.join(repo, "inner");
        // Submodules within submodules, so git adopts each as the repository for what is below.
        const commit = (cwd: string, added: string) =>
          git(cwd, ["add", added]).pipe(
            Effect.andThen(
              git(cwd, ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-m", "init"]),
            ),
          );
        yield* writeTextFile(inner, "a.ts", "export {};");
        yield* git(inner, ["init"]);
        yield* commit(inner, "a.ts");
        yield* git(repo, ["init"]);
        yield* commit(repo, "inner");
        yield* git(sharedRoot, ["add", "repo"]);
        yield* writeTextFile(sharedRoot, "elsewhere/inside.txt");
        yield* fileSystem.symlink(path.join(sharedRoot, "elsewhere"), path.join(inner, "link"));
        const vcs = yield* VcsProcess.VcsProcess;
        let swapped = false;
        // When git is about to run in the outer repository, it is swapped for one outside that
        // links back to the real inner one, so every later path still resolves where it did.
        const swapping = VcsProcess.VcsProcess.of({
          ...vcs,
          run: (input) =>
            Effect.suspend(() => {
              if (swapped || input.operation !== "WorkspaceEntries.list" || input.cwd !== repo) {
                return vcs.run(input);
              }
              swapped = true;
              return Effect.promise(async () => {
                await NodeFSP.rename(repo, `${repo}-moved`);
                await NodeFSP.symlink(outside, repo);
                await NodeFSP.symlink(`${repo}-moved/inner`, path.join(outside, "inner"));
              }).pipe(Effect.andThen(vcs.run(input)));
            }),
        });
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries.pipe(
          Effect.provide(
            Layer.effect(WorkspaceEntries.WorkspaceEntries, WorkspaceEntries.make).pipe(
              Layer.provide(WorkspaceSearchIndex.WorkspaceSearchIndexMap.layer),
              Layer.provide(Layer.succeed(VcsProcess.VcsProcess, swapping)),
            ),
          ),
        );

        const refused = yield* workspaceEntries
          .list({ cwd: sharedRoot, directoryPath: "repo/inner/link" }, sharedRoot)
          .pipe(Effect.flip);
        expect(swapped).toBe(true);
        expect(refused._tag).toBe("WorkspaceEntriesReadDirectoryError");
      }),
    );

    it.effect("refuses a confined listing whose root was swapped while git labelled it", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir());
        const outside = yield* fileSystem.realPath(yield* makeTempDir({ git: true }));
        const repo = path.join(sharedRoot, "repo");
        yield* fileSystem.makeDirectory(repo);
        yield* git(repo, ["init"]);
        yield* writeTextFile(repo, "sub/inside.txt");
        yield* writeTextFile(outside, "sub/inside.txt");
        const vcs = yield* VcsProcess.VcsProcess;
        let swapOnNextGit = true;
        const swapping = VcsProcess.VcsProcess.of({
          ...vcs,
          run: (input) =>
            Effect.suspend(() => {
              if (!swapOnNextGit || input.operation !== "WorkspaceEntries.list") {
                return vcs.run(input);
              }
              swapOnNextGit = false;
              return Effect.promise(async () => {
                await NodeFSP.rename(repo, `${repo}-moved`);
                await NodeFSP.symlink(outside, repo);
              }).pipe(Effect.andThen(vcs.run(input)));
            }),
        });
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries.pipe(
          Effect.provide(
            Layer.effect(WorkspaceEntries.WorkspaceEntries, WorkspaceEntries.make).pipe(
              Layer.provide(WorkspaceSearchIndex.WorkspaceSearchIndexMap.layer),
              Layer.provide(Layer.succeed(VcsProcess.VcsProcess, swapping)),
            ),
          ),
        );

        const swapped = yield* workspaceEntries
          .list({ cwd: repo, directoryPath: "sub" }, sharedRoot)
          .pipe(Effect.flip);
        expect(swapOnNextGit).toBe(false);
        expect(swapped._tag).toBe("WorkspaceEntriesReadDirectoryError");
      }),
    );

    it.effect("refuses a confined index read whose root was swapped for a link while read", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const native = yield* Effect.promise(() =>
          vi.importActual<typeof import("node:fs/promises")>("node:fs/promises"),
        );
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir());
        const outside = yield* fileSystem.realPath(yield* makeTempDir({ git: true }));
        yield* writeTextFile(outside, ".gitignore", "secret.txt\n");
        yield* writeTextFile(outside, "secret.txt", "needle");
        yield* writeTextFile(outside, "tracked.txt", "needle");
        yield* git(outside, ["add", "tracked.txt", ".gitignore"]);
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        yield* Effect.addFinalizer(() =>
          Effect.sync(() => vi.mocked(NodeFSP.lstat).mockImplementation(native.lstat)),
        );

        const reads = {
          list: (cwd: string) => workspaceEntries.list({ cwd }, sharedRoot).pipe(Effect.asVoid),
          search: (cwd: string) =>
            workspaceEntries.search({ cwd, query: "", limit: 100 }, sharedRoot).pipe(Effect.asVoid),
          searchContents: (cwd: string) =>
            workspaceEntries
              .searchContents(
                {
                  cwd,
                  query: "needle",
                  limit: 100,
                  caseSensitive: false,
                  wholeWord: false,
                  useRegex: false,
                },
                sharedRoot,
              )
              .pipe(Effect.asVoid),
          listIgnoredFiles: (cwd: string) =>
            workspaceEntries.listIgnoredFiles({ cwd }, sharedRoot).pipe(Effect.asVoid),
        };
        for (const [name, read] of Object.entries(reads)) {
          const sub = path.join(sharedRoot, name);
          yield* fileSystem.makeDirectory(sub);
          // Swapped after the root was checked, before the index reads it.
          vi.mocked(NodeFSP.lstat).mockImplementation((async (target: string) => {
            const stat = await native.lstat(target);
            if (target === sub) {
              vi.mocked(NodeFSP.lstat).mockImplementation(native.lstat);
              await native.rename(sub, `${sub}-moved`);
              await native.symlink(outside, sub);
            }
            return stat;
          }) as typeof NodeFSP.lstat);
          expect((yield* Effect.flip(read(sub)))._tag, name).toBe(
            "WorkspaceEntriesReadDirectoryError",
          );
          // A root that already leads outside is refused before it is read.
          expect((yield* Effect.flip(read(sub)))._tag, name).toBe(
            "WorkspaceEntriesReadDirectoryError",
          );
        }
      }),
    );

    it.effect("refuses a confined listing whose link's real root was swapped while git ran", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir());
        const outside = yield* fileSystem.realPath(yield* makeTempDir({ git: true }));
        const repo = path.join(sharedRoot, "repo");
        const alias = path.join(sharedRoot, "alias");
        yield* fileSystem.makeDirectory(repo);
        yield* git(repo, ["init"]);
        yield* writeTextFile(repo, "sub/inside.txt");
        yield* writeTextFile(outside, "sub/inside.txt");
        yield* fileSystem.symlink(repo, alias);
        const vcs = yield* VcsProcess.VcsProcess;
        let swapOnNextGit = true;
        // The link follows its folder, so the path asked for still leads to the same folder,
        // while git runs at the folder's old real path, now a link outside.
        const swapping = VcsProcess.VcsProcess.of({
          ...vcs,
          run: (input) =>
            Effect.suspend(() => {
              if (!swapOnNextGit || input.operation !== "WorkspaceEntries.list") {
                return vcs.run(input);
              }
              swapOnNextGit = false;
              return Effect.promise(async () => {
                await NodeFSP.rename(repo, `${repo}-moved`);
                await NodeFSP.unlink(alias);
                await NodeFSP.symlink(`${repo}-moved`, alias);
                await NodeFSP.symlink(outside, repo);
              }).pipe(Effect.andThen(vcs.run(input)));
            }),
        });
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries.pipe(
          Effect.provide(
            Layer.effect(WorkspaceEntries.WorkspaceEntries, WorkspaceEntries.make).pipe(
              Layer.provide(WorkspaceSearchIndex.WorkspaceSearchIndexMap.layer),
              Layer.provide(Layer.succeed(VcsProcess.VcsProcess, swapping)),
            ),
          ),
        );

        const swapped = yield* workspaceEntries
          .list({ cwd: alias, directoryPath: "sub" }, sharedRoot)
          .pipe(Effect.flip);
        expect(swapOnNextGit).toBe(false);
        expect(swapped._tag).toBe("WorkspaceEntriesReadDirectoryError");
      }),
    );

    it.effect("refuses a confined listing whose link's real folder was swapped while read", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const native = yield* Effect.promise(() =>
          vi.importActual<typeof import("node:fs/promises")>("node:fs/promises"),
        );
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir({ git: true }));
        const outside = yield* fileSystem.realPath(yield* makeTempDir());
        yield* writeTextFile(outside, "secret.txt");
        // The folder moves, its link follows it, and its old real path, which the listing reads,
        // becomes a link outside.
        const swap = async (dir: string, alias: string) => {
          await native.rename(dir, `${dir}-moved`);
          await native.unlink(alias);
          await native.symlink(`${dir}-moved`, alias);
          await native.symlink(outside, dir);
        };
        const unswap = async (dir: string, alias: string) => {
          await native.unlink(dir);
          await native.rename(`${dir}-moved`, dir);
          await native.unlink(alias);
          await native.symlink(dir, alias);
        };
        yield* Effect.addFinalizer(() =>
          Effect.sync(() => vi.mocked(NodeFSP.readdir).mockImplementation(native.readdir)),
        );
        const vcs = yield* VcsProcess.VcsProcess;
        let swapOnNextGit: (() => Promise<void>) | undefined;
        const swapping = VcsProcess.VcsProcess.of({
          ...vcs,
          run: (input) =>
            Effect.suspend(() => {
              const pending = swapOnNextGit;
              if (pending === undefined || input.operation !== "WorkspaceEntries.list") {
                return vcs.run(input);
              }
              swapOnNextGit = undefined;
              return Effect.promise(pending).pipe(Effect.andThen(vcs.run(input)));
            }),
        });
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries.pipe(
          Effect.provide(
            Layer.effect(WorkspaceEntries.WorkspaceEntries, WorkspaceEntries.make).pipe(
              Layer.provide(WorkspaceSearchIndex.WorkspaceSearchIndexMap.layer),
              Layer.provide(Layer.succeed(VcsProcess.VcsProcess, swapping)),
            ),
          ),
        );

        for (const when of ["readdir", "git"] as const) {
          const dir = path.join(sharedRoot, `${when}-dir`);
          const alias = path.join(sharedRoot, `${when}-alias`);
          yield* writeTextFile(dir, "inside.txt");
          yield* fileSystem.symlink(dir, alias);
          if (when === "git") {
            swapOnNextGit = () => swap(dir, alias);
          } else {
            // Put back once read, so only a check made right after reading sees the swap.
            swapOnNextGit = () => unswap(dir, alias);
            vi.mocked(NodeFSP.readdir).mockImplementation((async (
              listed: string,
              options: { withFileTypes: true },
            ) => {
              if (listed === dir) {
                vi.mocked(NodeFSP.readdir).mockImplementation(native.readdir);
                await swap(dir, alias);
              }
              return native.readdir(listed, options);
            }) as typeof NodeFSP.readdir);
          }
          const swapped = yield* workspaceEntries
            .list({ cwd: sharedRoot, directoryPath: `${when}-alias` }, sharedRoot)
            .pipe(Effect.flip);
          expect(swapped._tag, when).toBe("WorkspaceEntriesReadDirectoryError");
          if (when === "git") expect(swapOnNextGit).toBeUndefined();
          swapOnNextGit = undefined;
        }
      }),
    );

    it.effect("refuses a confined index read whose link's real root was swapped while read", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const native = yield* Effect.promise(() =>
          vi.importActual<typeof import("node:fs/promises")>("node:fs/promises"),
        );
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir());
        const outside = yield* fileSystem.realPath(yield* makeTempDir({ git: true }));
        yield* writeTextFile(outside, ".gitignore", "secret.txt\n");
        yield* writeTextFile(outside, "secret.txt", "needle");
        yield* writeTextFile(outside, "tracked.txt", "needle");
        yield* git(outside, ["add", "tracked.txt", ".gitignore"]);
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        yield* Effect.addFinalizer(() =>
          Effect.sync(() => vi.mocked(NodeFSP.lstat).mockImplementation(native.lstat)),
        );

        const reads = {
          search: (cwd: string) =>
            workspaceEntries.search({ cwd, query: "", limit: 100 }, sharedRoot).pipe(Effect.asVoid),
          searchContents: (cwd: string) =>
            workspaceEntries
              .searchContents(
                {
                  cwd,
                  query: "needle",
                  limit: 100,
                  caseSensitive: false,
                  wholeWord: false,
                  useRegex: false,
                },
                sharedRoot,
              )
              .pipe(Effect.asVoid),
          listIgnoredFiles: (cwd: string) =>
            workspaceEntries.listIgnoredFiles({ cwd }, sharedRoot).pipe(Effect.asVoid),
        };
        for (const [name, read] of Object.entries(reads)) {
          const dirA = path.join(sharedRoot, `${name}-dirA`);
          const alias = path.join(sharedRoot, `${name}-alias`);
          yield* fileSystem.makeDirectory(dirA);
          yield* fileSystem.symlink(dirA, alias);
          // After the root was checked: the folder moves, its link follows it, and its old real
          // path, which the index reads, becomes a link outside.
          vi.mocked(NodeFSP.lstat).mockImplementation((async (target: string) => {
            const stat = await native.lstat(target);
            if (target === dirA) {
              vi.mocked(NodeFSP.lstat).mockImplementation(native.lstat);
              await native.rename(dirA, `${dirA}-moved`);
              await native.unlink(alias);
              await native.symlink(`${dirA}-moved`, alias);
              await native.symlink(outside, dirA);
            }
            return stat;
          }) as typeof NodeFSP.lstat);
          expect((yield* Effect.flip(read(alias)))._tag, name).toBe(
            "WorkspaceEntriesReadDirectoryError",
          );
        }
      }),
    );

    it.effect("builds a confined index anew for a folder replaced at the same path", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir());
        const outside = yield* fileSystem.realPath(yield* makeTempDir());
        const sub = path.join(sharedRoot, "sub");
        yield* writeTextFile(sub, "old-secret.txt");
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const listed = () =>
          workspaceEntries
            .search({ cwd: sub, query: "", limit: 100 }, sharedRoot)
            .pipe(Effect.map((result) => result.entries.map((entry) => entry.path)));
        expect(yield* listed()).toEqual(["old-secret.txt"]);

        yield* fileSystem.rename(sub, path.join(outside, "moved"));
        yield* writeTextFile(sub, "fresh.txt");
        expect(yield* listed()).toEqual(["fresh.txt"]);
      }),
    );

    it.effect("drops a confined index whose read was interrupted before its check", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const native = yield* Effect.promise(() =>
          vi.importActual<typeof import("node:fs/promises")>("node:fs/promises"),
        );
        const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir());
        const sub = path.join(sharedRoot, "sub");
        yield* writeTextFile(sub, "inside.txt");
        yield* Effect.addFinalizer(() =>
          Effect.sync(() => vi.mocked(NodeFSP.lstat).mockImplementation(native.lstat)),
        );

        yield* Effect.gen(function* () {
          const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
          const indexes = yield* WorkspaceSearchIndex.WorkspaceSearchIndexMap;
          const search = workspaceEntries.search({ cwd: sub, query: "", limit: 100 }, sharedRoot);
          expect((yield* search).entries.map((entry) => entry.path)).toEqual(["inside.txt"]);
          const used = yield* Effect.promise(() => native.lstat(sub));
          const indexKey = WorkspaceSearchIndex.workspaceSearchIndexKey(
            sub,
            "paths",
            `${used.dev}:${used.ino}`,
          );
          expect(yield* RcMap.has(indexes.rcMap, indexKey)).toBe(true);

          // The root's second stat in a search is its post-read check; it never answers.
          const checking = yield* Deferred.make<void>();
          let rootStats = 0;
          vi.mocked(NodeFSP.lstat).mockImplementation((async (target: string) => {
            if (target === sub && ++rootStats === 2) {
              Deferred.doneUnsafe(checking, Exit.void);
              return new Promise<never>(() => {});
            }
            return native.lstat(target);
          }) as typeof NodeFSP.lstat);
          const reading = yield* Effect.forkChild(search);
          yield* Deferred.await(checking);
          yield* Fiber.interrupt(reading);
          expect(yield* RcMap.has(indexes.rcMap, indexKey)).toBe(false);
        }).pipe(
          Effect.provide(
            Layer.effect(WorkspaceEntries.WorkspaceEntries, WorkspaceEntries.make).pipe(
              Layer.provideMerge(WorkspaceSearchIndex.WorkspaceSearchIndexMap.layer),
            ),
          ),
        );
      }),
    );

    it.effect("hides folder links that lead back to a folder on the listed path", () =>
      // "Expand all folders" loads every folder it expands, so a link that loops would
      // keep nesting the same entries without end.
      Effect.gen(function* () {
        const platform = yield* HostProcess.Platform;
        if (platform === "win32") return;
        const cwd = yield* makeTempDir();
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        yield* writeTextFile(cwd, "a/file.txt");
        yield* writeTextFile(cwd, "b/file.txt");
        yield* fileSystem.symlink(".", path.join(cwd, "self"));
        yield* fileSystem.symlink("..", path.join(cwd, "a/up"));
        yield* fileSystem.symlink("../b", path.join(cwd, "a/to-b"));
        yield* fileSystem.symlink("../a", path.join(cwd, "b/to-a"));

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const paths = (directoryPath: string) =>
          workspaceEntries
            .list({ cwd, directoryPath })
            .pipe(Effect.map(({ entries }) => entries.map((entry) => entry.path).toSorted()));
        expect(yield* paths("")).toEqual(["a", "b"]);
        // A link into a sibling folder is fine on its own...
        expect(yield* paths("a")).toEqual(["a/file.txt", "a/to-b"]);
        // ...but once followed, the sibling's link back is hidden.
        expect(yield* paths("a/to-b")).toEqual(["a/to-b/file.txt"]);
      }),
    );

    it.effect("resolves a folder of many symlinks in bounded batches", () =>
      Effect.gen(function* () {
        const platform = yield* HostProcess.Platform;
        if (platform === "win32") return;
        const cwd = yield* makeTempDir();
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        // Shaped like a pnpm `node_modules`: one link per package into `.pnpm`.
        const directoryPath = [...Array.from({ length: 80 }, () => "nested"), "node_modules"].join(
          "/",
        );
        const packages = Array.from({ length: 200 }, (_, index) => `pkg-${index}`);
        yield* Effect.forEach(
          packages,
          (name) =>
            Effect.gen(function* () {
              yield* writeTextFile(cwd, `${directoryPath}/.pnpm/${name}/index.js`);
              yield* fileSystem.symlink(`.pnpm/${name}`, path.join(cwd, directoryPath, name));
            }),
          { concurrency: 32, discard: true },
        );
        const realpath = NodeFSP.realpath;
        let inFlight = 0;
        let maxInFlight = 0;
        vi.spyOn(NodeFSP, "realpath").mockImplementation((async (target: string) => {
          maxInFlight = Math.max(maxInFlight, ++inFlight);
          try {
            return await realpath(target);
          } finally {
            inFlight--;
          }
        }) as typeof NodeFSP.realpath);

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const { entries } = yield* workspaceEntries.list({ cwd, directoryPath });
        expect(entries.map((entry) => entry.path).toSorted()).toEqual(
          [
            `${directoryPath}/.pnpm`,
            ...packages.map((name) => `${directoryPath}/${name}`),
          ].toSorted(),
        );
        expect(entries.every((entry) => entry.kind === "directory")).toBe(true);
        expect(maxInFlight).toBeLessThanOrEqual(64);
      }),
    );

    it.effect("labels the children of wide folders exactly as git does for each child", () =>
      Effect.gen(function* () {
        // Above 1,000 children, listing first asks whether the whole folder is ignored.
        const cwd = yield* makeTempDir({ git: true });
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const platform = yield* HostProcess.Platform;
        yield* writeTextFile(cwd, ".gitignore", "node_modules/\ndist/\n\\[id\\]/\n*.map\n:foo/\n");
        yield* Effect.forEach(
          [
            "node_modules",
            "dist",
            "[id]",
            "src",
            ...(platform !== "win32" ? [":foo"] : []),
          ].flatMap((directory) =>
            Array.from({ length: 1001 }, (_, index) => `${directory}/pkg-${index}.js`),
          ),
          (relativePath) => writeTextFile(cwd, relativePath),
          { concurrency: 32, discard: true },
        );
        for (const relativePath of [
          "dist/kept.js",
          "dist/vendored/index.js",
          "i/page.tsx",
          "[id]/page.tsx",
          "[id]/kept.tsx",
          "[id]/vendored/index.js",
          "src/bundle.map",
        ]) {
          yield* writeTextFile(cwd, relativePath);
        }
        yield* git(cwd, [
          "--literal-pathspecs",
          "add",
          "-f",
          "dist/kept.js",
          "dist/vendored/index.js",
          "i/page.tsx",
          "[id]/kept.tsx",
          "[id]/vendored/index.js",
        ]);
        // Labels must not depend on how the user's git config shows untracked files.
        yield* git(cwd, ["config", "status.showUntrackedFiles", "no"]);
        if (platform !== "win32") {
          yield* fileSystem.symlink(path.join(cwd, "src"), path.join(cwd, "node_modules/link"));
        }

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        for (const { directoryPath, ignored, except } of [
          { directoryPath: "node_modules", ignored: true, except: [] },
          { directoryPath: "dist", ignored: true, except: ["dist/kept.js", "dist/vendored"] },
          // `[id]/page.tsx` stays ignored though, as a glob, it would match the tracked `i/page.tsx`.
          { directoryPath: "[id]", ignored: true, except: ["[id]/kept.tsx", "[id]/vendored"] },
          { directoryPath: "src", ignored: false, except: ["src/bundle.map"] },
          ...(platform !== "win32"
            ? [
                // git refuses to classify paths beyond a symlink, so nothing there is labelled.
                { directoryPath: "node_modules/link", ignored: false, except: [] },
                // Git reads ./:foo literally, so :foo/ in .gitignore labels the whole folder.
                { directoryPath: ":foo", ignored: true, except: [] },
              ]
            : []),
        ]) {
          const { entries } = yield* workspaceEntries.list({ cwd, directoryPath });
          expect(entries.length, directoryPath).toBeGreaterThan(1000);
          expect(
            entries
              .filter((entry) => (entry.ignored === true) !== ignored)
              .map((entry) => entry.path)
              .toSorted(),
            directoryPath,
          ).toEqual(except);
        }
      }),
    );

    it.effect("labels bracketed paths in a workspace opened below the repository root", () =>
      Effect.gen(function* () {
        const repo = yield* makeTempDir({ git: true });
        yield* writeTextFile(repo, "app/.gitignore", "\\[id\\]/\n\\[slug\\].log\n");
        yield* writeTextFile(repo, "app/[id]/page.tsx");
        yield* writeTextFile(repo, "app/[slug].log");
        yield* writeTextFile(repo, "app/[keep].ts");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const { entries } = yield* workspaceEntries.list({ cwd: `${repo}/app`, directoryPath: "" });
        expect(entries.toSorted((a, b) => a.path.localeCompare(b.path))).toEqual([
          { path: ".gitignore", kind: "file" },
          { path: "[id]", kind: "directory", ignored: true },
          { path: "[keep].ts", kind: "file" },
          { path: "[slug].log", kind: "file", ignored: true },
        ]);
      }),
    );

    it.effect("lists a host folder and its parent, each from its own root", () =>
      Effect.gen(function* () {
        const parent = yield* makeTempDir();
        const path = yield* Path.Path;
        yield* writeTextFile(parent, "linked/notes.md");
        yield* writeTextFile(parent, "sibling/readme.md");
        const linked = path.join(parent, "linked");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        expect(yield* workspaceEntries.list({ cwd: linked, directoryPath: "" })).toEqual({
          entries: [{ path: "notes.md", kind: "file" }],
          truncated: false,
        });
        const up = yield* workspaceEntries.list({ cwd: parent, directoryPath: "" });
        expect(up.entries.map((entry) => entry.path).toSorted()).toEqual(["linked", "sibling"]);
        const escape = yield* workspaceEntries
          .list({ cwd: linked, directoryPath: "../sibling" })
          .pipe(Effect.flip);
        expect(escape._tag).toBe("WorkspaceEntriesReadDirectoryError");
      }),
    );

    it.effect("rejects directory traversal and git internals", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir();
        const outside = yield* makeTempDir();
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        yield* writeTextFile(cwd, ".git/HEAD");
        yield* writeTextFile(outside, "repo/.git/HEAD");
        const platform = yield* HostProcess.Platform;
        if (platform !== "win32") {
          yield* fileSystem.symlink(path.join(outside, "repo/.git"), path.join(cwd, "external"));
        }
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        for (const directoryPath of [
          "../",
          outside,
          ".git",
          "missing",
          ...(platform !== "win32" ? ["external"] : []),
        ]) {
          const error = yield* workspaceEntries.list({ cwd, directoryPath }).pipe(Effect.flip);
          expect(error._tag).toBe("WorkspaceEntriesReadDirectoryError");
        }
      }),
    );

    it.effect("includes images and other binary files in non-git workspace indexes", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir();
        const imagePaths = ["photo.png", "photo.jpg", "photo.jpeg"];
        const binaryPaths = [...imagePaths, "document.pdf", "archive.zip", "data.bin"];
        for (const filePath of binaryPaths) {
          yield* writeTextFile(cwd, filePath, "\0binary contents\n");
        }
        yield* writeTextFile(cwd, "notes.txt", "plain text\n");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const expectedPaths = [...binaryPaths, "notes.txt"].toSorted();
        const listed = yield* workspaceEntries.list({ cwd });
        expect(listed.entries.map((entry) => entry.path).toSorted()).toEqual(expectedPaths);
        expect(listed.truncated).toBe(false);

        const searched = yield* workspaceEntries.search({
          cwd,
          query: "",
          limit: 100,
          kind: "file",
        });
        expect(searched.entries.map((entry) => entry.path).toSorted()).toEqual(expectedPaths);
        expect(searched.truncated).toBe(false);

        const images = yield* workspaceEntries.search({
          cwd,
          query: "",
          limit: 100,
          imageOnly: true,
        });
        expect(images.entries.map((entry) => entry.path).toSorted()).toEqual(imagePaths.toSorted());
        expect(images.truncated).toBe(false);
      }),
    );
  });

  describe("listIgnoredFiles", () => {
    it.effect("lists ignored files with sizes and skips wholly ignored folders", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ git: true });
        yield* writeTextFile(cwd, ".gitignore", "node_modules/\n.env*\n");
        yield* writeTextFile(cwd, ".env", "A=1");
        yield* writeTextFile(cwd, "apps/web/index.ts", "y");
        yield* git(cwd, ["add", "apps/web/index.ts"]);
        yield* writeTextFile(cwd, "apps/web/.env.local", "B=22");
        yield* writeTextFile(cwd, "node_modules/pkg/index.js", "x");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        expect(yield* workspaceEntries.listIgnoredFiles({ cwd })).toEqual({
          files: [
            { path: ".env", byteLength: 3 },
            { path: "apps/web/.env.local", byteLength: 4 },
          ],
          truncated: false,
        });
      }),
    );

    it.effect("finds ignored files that sort past the listing limit", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ git: true });
        yield* writeTextFile(cwd, ".gitignore", "*.secret\n");
        for (let index = 1; index <= 801; index += 1) {
          yield* writeTextFile(cwd, `file-${String(index).padStart(3, "0")}.secret`, "s");
        }

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const listed = yield* workspaceEntries.listIgnoredFiles({ cwd, query: "file-205" });
        expect(listed.files).toContainEqual({ path: "file-205.secret", byteLength: 1 });

        const all = yield* workspaceEntries.listIgnoredFiles({ cwd });
        expect(all.files).toHaveLength(200);
        expect(all.files[0]).toEqual({ path: "file-001.secret", byteLength: 1 });
        expect(all.files.at(-1)).toEqual({ path: "file-200.secret", byteLength: 1 });
        expect(all.truncated).toBe(true);
      }),
    );

    it.effect("finds an ignored file listed after more than 4 MiB of ignored paths", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ git: true });
        const deepFolder = Array.from(
          { length: 4 },
          (_, index) => `cache-${index}-${"x".repeat(120)}`,
        ).join("/");
        yield* writeTextFile(cwd, ".gitignore", "*.secret\n");
        // A tracked file keeps Git from collapsing the folder into one entry.
        yield* writeTextFile(cwd, `${deepFolder}/keep.txt`, "tracked");
        yield* git(cwd, ["add", "-A"]);
        yield* Effect.forEach(
          Array.from({ length: 8500 }, (_, index) => `${deepFolder}/${index}.secret`),
          (relativePath) => writeTextFile(cwd, relativePath),
          { concurrency: 32, discard: true },
        );
        yield* writeTextFile(cwd, "z-local.secret", "LOCAL=1");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        expect(yield* workspaceEntries.listIgnoredFiles({ cwd, query: "z-local.secret" })).toEqual({
          files: [{ path: "z-local.secret", byteLength: 7 }],
          truncated: false,
        });
      }),
    );
  });

  describe("search", () => {
    it.effect("keeps the leading dot of a dotfile query", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-dotfile-", git: true });
        yield* writeTextFile(cwd, "gitattributes-help.md");
        yield* writeTextFile(cwd, ".gitattributes");
        yield* writeTextFile(cwd, "src/githubClient.ts");
        yield* writeTextFile(cwd, ".github/workflows/ci.yml");
        yield* git(cwd, ["add", "-A"]);

        const first = (query: string) =>
          searchWorkspaceEntries({ cwd, query, limit: 5, kind: "file" }).pipe(
            Effect.map((result) => result.entries[0]?.path),
          );

        expect(yield* first(".gitattributes")).toBe(".gitattributes");
        expect(yield* first(".github")).toBe(".github/workflows/ci.yml");
        expect(yield* first("@.gitattributes")).toBe(".gitattributes");
        expect(yield* first("./.gitattributes")).toBe(".gitattributes");
      }),
    );

    it.effect("applies the file filter before limiting search results", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-file-limit-" });
        yield* writeTextFile(cwd, "src/index.ts");
        yield* writeTextFile(cwd, "src/internal.ts");

        const result = yield* searchWorkspaceEntries({
          cwd,
          query: "src",
          limit: 1,
          kind: "file",
        });

        // Native ranking can put either matching file first.
        expect(result.entries).toHaveLength(1);
        expect(result.entries[0]?.kind).toBe("file");
        expect(["src/index.ts", "src/internal.ts"]).toContain(result.entries[0]?.path);
        expect(result.truncated).toBe(true);
      }),
    );

    it.effect("matches glob metacharacters in the query literally", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-brackets-" });
        yield* writeTextFile(cwd, "src/app/game/[id]/index.tsx");
        yield* writeTextFile(cwd, "src/foo{bar}.ts");
        yield* writeTextFile(cwd, "src/main.ts");
        yield* writeTextFile(cwd, "src/notes.md");

        const search = (query: string) =>
          searchWorkspaceEntries({ cwd, query, limit: 10 }).pipe(
            Effect.map((result) => result.entries.map((entry) => entry.path)),
          );

        for (const query of ["game/[i", "game/[id]"]) {
          expect(yield* search(query)).toContain("src/app/game/[id]/index.tsx");
        }
        expect(yield* search("foo{bar}.ts")).toContain("src/foo{bar}.ts");
        expect((yield* search("*.{ts,tsx}")).toSorted()).toEqual([
          "src/app/game/[id]/index.tsx",
          "src/foo{bar}.ts",
          "src/main.ts",
        ]);
        expect((yield* search("*.{ts}")).toSorted()).toEqual(["src/foo{bar}.ts", "src/main.ts"]);
        expect(yield* search("src/{main}.ts")).toEqual(["src/main.ts"]);
        expect(yield* search("src/{foo{bar},notes}.md")).toEqual(["src/notes.md"]);
      }),
    );

    it.effect("excludes gitignored paths for git repositories", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-gitignore-", git: true });
        yield* writeTextFile(cwd, ".gitignore", ".convex/\nconvex/\nignored.txt\n");
        yield* writeTextFile(cwd, "src/keep.ts", "export {};");
        yield* writeTextFile(cwd, "ignored.txt", "ignore me");
        yield* writeTextFile(cwd, ".convex/local-storage/data.json", "{}");
        yield* writeTextFile(cwd, "convex/UOoS-l/convex_local_storage/modules/data.json", "{}");
        yield* writeTextFile(cwd, ".git/info/exclude", "info-excluded.txt\n");
        yield* writeTextFile(cwd, "info-excluded.txt", "ignore me");
        yield* writeTextFile(cwd, ".git/configured-excludes", "configured-excluded.txt\n");
        yield* git(cwd, ["config", "core.excludesFile", ".git/configured-excludes"]);
        yield* writeTextFile(cwd, "configured-excluded.txt", "ignore me");

        const result = yield* searchWorkspaceEntries({ cwd, query: "", limit: 100 });
        const paths = result.entries.map((entry) => entry.path);

        expect(paths).toContain("src");
        expect(paths).toContain("src/keep.ts");
        expect(paths).not.toContain("ignored.txt");
        expect(paths).not.toContain("info-excluded.txt");
        expect(paths).not.toContain("configured-excluded.txt");
        expect(paths.some((entryPath) => entryPath.startsWith(".convex/"))).toBe(false);
        expect(paths.some((entryPath) => entryPath.startsWith("convex/"))).toBe(false);
      }),
    );

    it.effect("excludes tracked paths that match ignore rules", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({
          prefix: "t3code-workspace-tracked-gitignore-",
          git: true,
        });
        yield* writeTextFile(cwd, ".convex/local-storage/data.json", "{}");
        yield* writeTextFile(cwd, "src/keep.ts", "export {};");
        yield* git(cwd, ["add", ".convex/local-storage/data.json", "src/keep.ts"]);
        yield* writeTextFile(cwd, ".gitignore", ".convex/\n");

        const result = yield* searchWorkspaceEntries({ cwd, query: "", limit: 100 });
        const paths = result.entries.map((entry) => entry.path);

        expect(paths).toContain("src");
        expect(paths).toContain("src/keep.ts");
        expect(paths.some((entryPath) => entryPath.startsWith(".convex/"))).toBe(false);
      }),
    );

    it.effect("indexes symlinked files and directories inside the workspace", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-symlinks-" });
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        yield* writeTextFile(cwd, "src/index.ts", "export {};");
        yield* fileSystem.symlink("src", path.join(cwd, "src-link"));
        yield* fileSystem.symlink("src/index.ts", path.join(cwd, "index-link.ts"));
        const symlinkEntries = [
          { kind: "directory", path: "src-link" },
          { kind: "file", path: "index-link.ts" },
        ];

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const searched = yield* searchWorkspaceEntries({ cwd, query: "link", limit: 100 });
        const listed = yield* workspaceEntries.list({ cwd });

        for (const entry of symlinkEntries) {
          expect(searched.entries).toContainEqual(expect.objectContaining(entry));
          expect(listed.entries).toContainEqual(expect.objectContaining(entry));
        }
      }),
    );
    it.effect("skips symlinks that ignore rules hide or that leave the workspace", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-symlinks-", git: true });
        const outside = yield* makeTempDir({ prefix: "t3code-workspace-symlinks-outside-" });
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        yield* writeTextFile(cwd, "src/index.ts", "export {};");
        yield* writeTextFile(cwd, ".ignore", "custom-link\n");
        yield* fileSystem.symlink("src", path.join(cwd, "custom-link"));
        yield* fileSystem.symlink("src/index.ts", path.join(cwd, "tracked-link.ts"));
        yield* fileSystem.symlink("src", path.join(cwd, "ignored-link"));
        yield* fileSystem.symlink("src", path.join(cwd, "kept-link"));
        yield* fileSystem.symlink(outside, path.join(cwd, "outside-link"));
        yield* git(cwd, ["add", "tracked-link.ts"]);
        yield* writeTextFile(cwd, ".gitignore", "tracked-link.ts\nignored-link\n");
        // A submodule path makes `git check-ignore` refuse the whole batch without --no-index.
        const submodule = path.join(cwd, "vendor/sub");
        yield* writeTextFile(submodule, "a.ts", "export {};");
        yield* git(submodule, ["init"]);
        yield* git(submodule, ["add", "a.ts"]);
        yield* git(submodule, [
          "-c",
          "user.name=t",
          "-c",
          "user.email=t@t",
          "commit",
          "-m",
          "init",
        ]);
        yield* git(cwd, ["add", "vendor/sub"]);
        yield* fileSystem.symlink("a.ts", path.join(submodule, "sublink.ts"));

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const searched = yield* searchWorkspaceEntries({ cwd, query: "link", limit: 100 });
        const listed = yield* workspaceEntries.list({ cwd });

        for (const entries of [searched.entries, listed.entries]) {
          const paths = entries.map((entry) => entry.path);
          expect(paths).toContain("kept-link");
          expect(paths).toContain("vendor/sub/sublink.ts");
          expect(paths).not.toContain("custom-link");
          expect(paths).not.toContain("tracked-link.ts");
          expect(paths).not.toContain("ignored-link");
          expect(paths).not.toContain("outside-link");
        }
      }),
    );
    it.effect("lets the nearest .ignore rule decide a symlink, ahead of git's rules", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-symlinks-", git: true });
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        yield* writeTextFile(cwd, ".gitignore", "*keep*\n");
        yield* writeTextFile(cwd, ".ignore", "!*keep*\n*hide*\n");
        yield* writeTextFile(cwd, "sub/.ignore", "!*hide*\n");
        yield* writeTextFile(cwd, "keep-real.ts", "export {};");
        yield* writeTextFile(cwd, "sub/hide-real.ts", "export {};");
        yield* fileSystem.symlink("keep-real.ts", path.join(cwd, "keep-link.ts"));
        yield* fileSystem.symlink("hide-real.ts", path.join(cwd, "sub/hide-link.ts"));

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const searched = yield* searchWorkspaceEntries({ cwd, query: "link", limit: 100 });
        const listed = yield* workspaceEntries.list({ cwd });

        for (const entries of [searched.entries, listed.entries]) {
          const paths = entries.map((entry) => entry.path);
          expect(paths).toContain("sub/hide-link.ts");
          expect(paths).toContain("keep-link.ts");
        }
        // The real files are shown or hidden by the same rules.
        const listedPaths = listed.entries.map((entry) => entry.path);
        expect(listedPaths).toContain("sub/hide-real.ts");
        expect(listedPaths).toContain("keep-real.ts");
      }),
    );
    it.effect("matches .ignore rules against whole names and treats folder links as links", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-symlinks-", git: true });
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        yield* writeTextFile(cwd, "src/index.ts", "export {};");
        yield* writeTextFile(cwd, ".gitignore", "blink\n");
        // `!link` must not re-include `blink`, and `folder-link/` does not apply to a link.
        yield* writeTextFile(cwd, ".ignore", "!link\nfolder-link/\n");
        yield* fileSystem.symlink("src", path.join(cwd, "blink"));
        yield* fileSystem.symlink("src", path.join(cwd, "folder-link"));
        yield* writeTextFile(cwd, "sub/blink", "regular");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const searched = yield* searchWorkspaceEntries({ cwd, query: "link", limit: 100 });
        const listed = yield* workspaceEntries.list({ cwd });

        for (const entries of [searched.entries, listed.entries]) {
          const paths = entries.map((entry) => entry.path);
          expect(paths).not.toContain("blink");
          expect(paths).not.toContain("sub/blink");
          expect(paths).toContain("folder-link");
        }
      }),
    );
    it.effect("finds a path inside a gitignored nested git worktree only by its exact path", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-worktree-", git: true });
        const env = {
          ...process.env,
          GIT_AUTHOR_NAME: "Test",
          GIT_AUTHOR_EMAIL: "test@example.com",
          GIT_COMMITTER_NAME: "Test",
          GIT_COMMITTER_EMAIL: "test@example.com",
        };
        yield* writeTextFile(cwd, ".gitignore", ".worktrees/\n");
        yield* git(cwd, ["add", ".gitignore"]);
        yield* git(cwd, ["commit", "-m", "init"], env);
        yield* git(cwd, ["worktree", "add", "-b", "x", ".worktrees/x"]);
        yield* writeTextFile(cwd, ".worktrees/x/src/foo.py", "print(1)");
        const expected = [".worktrees/x/src/foo.py"];
        // Windows file names cannot contain a newline.
        if ((yield* HostProcess.Platform) !== "win32") {
          yield* git(cwd, ["worktree", "add", "--detach", ".worktrees/line\nname"]);
          yield* writeTextFile(cwd, ".worktrees/line\nname/src/foo.py", "print(2)");
          expected.unshift(".worktrees/line\nname/src/foo.py");
        }

        const exact = yield* searchWorkspaceEntries({
          cwd,
          query: "src/foo.py",
          limit: 25,
          kind: "file",
        });
        expect(exact.entries.toSorted((a, b) => (a.path < b.path ? -1 : 1))).toEqual(
          expected.map((path) => ({ path, kind: "file" })),
        );

        const partial = yield* searchWorkspaceEntries({ cwd, query: "src/fo", limit: 25 });
        for (const path of expected) {
          expect(partial.entries.map((entry) => entry.path)).not.toContain(path);
        }

        // The composer sends `@./src/foo.py` as written; the index already drops the `./`.
        const dotted = yield* searchWorkspaceEntries({
          cwd,
          query: "./src/foo.py",
          limit: 25,
          kind: "file",
        });
        expect(dotted.entries.toSorted((a, b) => (a.path < b.path ? -1 : 1))).toEqual(
          expected.map((path) => ({ path, kind: "file" })),
        );
      }),
    );

    it.effect(
      "drops a collaborator's index on refresh, so the next search rebuilds it checked",
      () =>
        Effect.gen(function* () {
          if ((yield* HostProcess.Platform) === "win32") return;
          const fileSystem = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const sharedRoot = yield* fileSystem.realPath(yield* makeTempDir());
          const outside = yield* fileSystem.realPath(yield* makeTempDir());
          const sub = path.join(sharedRoot, "sub");
          yield* writeTextFile(sub, "src/index.ts");
          let rescans = 0;
          let destroyed = 0;
          const createFinder = FileFinder.create.bind(FileFinder);
          vi.spyOn(FileFinder, "create").mockImplementation((options) => {
            const created = createFinder(options);
            if (created.ok) {
              const finder = created.value;
              const scanFilesAsync = finder.scanFilesAsync.bind(finder);
              finder.scanFilesAsync = () => {
                rescans += 1;
                return scanFilesAsync();
              };
              const destroy = finder.destroy.bind(finder);
              finder.destroy = () => {
                destroyed += 1;
                destroy();
              };
            }
            return created;
          });
          const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
          const found = Effect.map(
            workspaceEntries.search({ cwd: sub, query: "index", limit: 10 }, sharedRoot),
            (result) => result.entries.map((entry) => entry.path).toSorted(),
          );
          expect(yield* found).toEqual(["src/index.ts"]);

          yield* writeTextFile(sub, "lib/index.ts");
          yield* workspaceEntries.refresh(sub, "passive");
          expect({ rescans, destroyed }).toEqual({ rescans: 0, destroyed: 1 });
          expect(yield* found).toEqual(["lib/index.ts", "src/index.ts"]);

          yield* fileSystem.rename(sub, path.join(outside, "moved"));
          yield* writeTextFile(sub, "src/index.ts");
          yield* workspaceEntries.refresh(sub, "passive");
          expect({ rescans, destroyed }).toEqual({ rescans: 0, destroyed: 2 });
        }),
    );

    it.effect("releases an index nobody searched within the idle timeout on refresh", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-idle-refresh-" });
        yield* writeTextFile(cwd, "src/index.ts");
        let rescans = 0;
        let destroyed = 0;
        const createFinder = FileFinder.create.bind(FileFinder);
        vi.spyOn(FileFinder, "create").mockImplementation((options) => {
          const created = createFinder(options);
          if (created.ok) {
            const finder = created.value;
            const scanFilesAsync = finder.scanFilesAsync.bind(finder);
            finder.scanFilesAsync = () => {
              rescans += 1;
              return scanFilesAsync();
            };
            const destroy = finder.destroy.bind(finder);
            finder.destroy = () => {
              destroyed += 1;
              destroy();
            };
          }
          return created;
        });
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        yield* TestClock.adjust("1 hour");
        yield* searchWorkspaceEntries({ cwd, query: "index", limit: 10 });

        for (let run = 0; run < 3; run++) {
          yield* TestClock.adjust("6 minutes");
          yield* workspaceEntries.refresh(cwd, "passive");
          yield* workspaceEntries.refresh(cwd, "passive");
        }

        expect({ rescans, destroyed }).toEqual({ rescans: 2, destroyed: 1 });
      }).pipe(Effect.provide(TestClock.layer())),
    );
  });

  describe("searchContents", () => {
    it.effect("returns content matches with file paths, line numbers, and ranges", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-content-search-" });
        yield* writeTextFile(
          cwd,
          "src/shapes.ts",
          "export const square = 4;\nexport const Square = 16;\nexport const squareSize = 8;\n",
        );
        yield* writeTextFile(cwd, "src/other.ts", "const circle = true;\n");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const result = yield* workspaceEntries.searchContents({
          cwd,
          query: "Square",
          limit: 100,
          caseSensitive: false,
          wholeWord: true,
          useRegex: false,
        });

        expect(result.matches.map((match) => [match.path, match.lineNumber])).toEqual([
          ["src/shapes.ts", 1],
          ["src/shapes.ts", 2],
        ]);
        expect(result.matches[0]?.matchRanges).toEqual([{ start: 13, end: 19 }]);
        expect(result.truncated).toBe(false);
      }),
    );

    it.effect("honors case sensitivity and gitignore rules", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-content-ignore-", git: true });
        yield* writeTextFile(cwd, ".gitignore", "ignored.txt\n");
        yield* writeTextFile(cwd, "src/keep.ts", "square\nSquare\n");
        yield* writeTextFile(cwd, "ignored.txt", "Square\n");
        yield* writeTextFile(cwd, ".git/info/exclude", "info-excluded.txt\n");
        yield* writeTextFile(cwd, "info-excluded.txt", "Square\n");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const result = yield* workspaceEntries.searchContents({
          cwd,
          query: "Square",
          limit: 100,
          caseSensitive: true,
          wholeWord: false,
          useRegex: false,
        });

        expect(result.matches).toHaveLength(1);
        expect(result.matches[0]).toMatchObject({ path: "src/keep.ts", lineNumber: 2 });
      }),
    );

    it.effect("finds later whole-word matches in a file after rejected raw matches", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-content-late-whole-word-" });
        yield* writeTextFile(cwd, "src/words.ts", `${"afoo\n".repeat(10)}foo\n`);

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const result = yield* workspaceEntries.searchContents({
          cwd,
          query: "foo",
          limit: 1,
          caseSensitive: true,
          wholeWord: true,
          useRegex: false,
        });

        expect(result.matches).toEqual([
          expect.objectContaining({
            path: "src/words.ts",
            lineNumber: 11,
            matchRanges: [{ start: 0, end: 3 }],
          }),
        ]);
      }),
    );

    it.effect("treats astral-plane letters as whole word characters", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-content-astral-word-" });
        yield* writeTextFile(cwd, "src/words.ts", "𐐀foo foo foo𐐀\n");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const result = yield* workspaceEntries.searchContents({
          cwd,
          query: "foo",
          limit: 100,
          caseSensitive: true,
          wholeWord: true,
          useRegex: false,
        });

        expect(result.matches).toEqual([
          expect.objectContaining({
            path: "src/words.ts",
            lineNumber: 1,
            matchRanges: [{ start: 6, end: 9 }],
          }),
        ]);
      }),
    );

    it.effect("matches punctuation-edged whole-word queries including adjacent occurrences", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-content-punctuation-" });
        yield* writeTextFile(cwd, "src/words.ts", "-foo- -foo- -foo-\n");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const result = yield* workspaceEntries.searchContents({
          cwd,
          query: "-foo-",
          limit: 100,
          caseSensitive: true,
          wholeWord: true,
          useRegex: false,
        });

        expect(result.matches).toHaveLength(1);
        expect(result.matches[0]).toMatchObject({
          path: "src/words.ts",
          lineNumber: 1,
          matchRanges: [
            { start: 0, end: 5 },
            { start: 6, end: 11 },
            { start: 12, end: 17 },
          ],
        });
      }),
    );

    it.effect("caps matches per file so one dense file cannot fill the page", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-content-per-file-cap-" });
        yield* writeTextFile(cwd, "src/dense.ts", "needle\n".repeat(300));
        yield* writeTextFile(cwd, "src/other.ts", "needle\n");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const result = yield* workspaceEntries.searchContents({
          cwd,
          query: "needle",
          limit: 500,
          caseSensitive: true,
          wholeWord: false,
          useRegex: false,
        });

        const byPath = new Map<string, number>();
        for (const match of result.matches) {
          byPath.set(match.path, (byPath.get(match.path) ?? 0) + 1);
        }
        expect(byPath.get("src/dense.ts")).toBe(100);
        expect(byPath.get("src/other.ts")).toBe(1);
      }),
    );

    it.effect("preserves regex escapes during case-insensitive searches", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-content-regex-" });
        yield* writeTextFile(cwd, "src/shapes.ts", "Square\nsquare\n");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const result = yield* workspaceEntries.searchContents({
          cwd,
          query: "\\SQUARE",
          limit: 100,
          caseSensitive: false,
          wholeWord: false,
          useRegex: true,
        });

        expect(result.matches.map((match) => match.lineNumber)).toEqual([1, 2]);
      }),
    );

    it.effect("searches an invalid regex literally without matching case", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-content-invalid-regex-" });
        yield* writeTextFile(cwd, "src/calls.ts", "call(Foo(bar));\n");

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const result = yield* workspaceEntries.searchContents({
          cwd,
          query: "foo(",
          limit: 100,
          caseSensitive: false,
          wholeWord: false,
          useRegex: true,
        });

        expect(result.regexFallbackError).toBeDefined();
        expect(result.matches).toEqual([
          expect.objectContaining({
            path: "src/calls.ts",
            lineNumber: 1,
            matchRanges: [{ start: 5, end: 9 }],
          }),
        ]);
      }),
    );

    it.effect("maps multi-byte lines to string-indexed ranges", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-content-multibyte-" });
        yield* writeTextFile(cwd, "src/notes.ts", 'const label = "héllo wörld";\n');

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const result = yield* workspaceEntries.searchContents({
          cwd,
          query: "wörld",
          limit: 100,
          caseSensitive: true,
          wholeWord: false,
          useRegex: false,
        });

        expect(result.matches).toHaveLength(1);
        const match = result.matches[0]!;
        const range = match.matchRanges[0]!;
        expect(match.lineContent.slice(range.start, range.end)).toBe("wörld");
      }),
    );

    it.effect("keeps matches past the truncated part of a long line", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-content-long-line-" });
        yield* writeTextFile(cwd, "dist/app.min.js", `${"x".repeat(600)} needleSuffix\n`);

        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const search = (wholeWord: boolean) =>
          workspaceEntries.searchContents({
            cwd,
            query: "needle",
            limit: 100,
            caseSensitive: true,
            wholeWord,
            useRegex: false,
          });

        expect((yield* search(false)).matches).toEqual([
          expect.objectContaining({ path: "dist/app.min.js", lineNumber: 1 }),
        ]);
        expect((yield* search(true)).matches).toEqual([]);
      }),
    );

    it.effect("keeps answering from the live index when a refresh outlasts the scan wait", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-content-refresh-" });
        yield* writeTextFile(cwd, "src/notes.ts", "const needle = 1;\n");
        let scansOutlastWait = false;
        const waiting = Promise.withResolvers<void>();
        const finishWait = Promise.withResolvers<void>();
        let finders = 0;
        let rescans = 0;
        const createFinder = FileFinder.create.bind(FileFinder);
        vi.spyOn(FileFinder, "create").mockImplementation((options) => {
          const created = createFinder(options);
          if (created.ok) {
            const finder = created.value;
            finders += 1;
            // The synchronous rescan and grep wait on fff's picker lock on the event loop.
            finder.scanFiles = () => {
              throw new Error("refresh must not rescan on the JS thread");
            };
            finder.grep = () => {
              throw new Error("search must not grep on the JS thread");
            };
            const scanFilesAsync = finder.scanFilesAsync.bind(finder);
            finder.scanFilesAsync = () => {
              rescans += 1;
              return scanFilesAsync();
            };
            const waitForIndexReady = finder.waitForIndexReady.bind(finder);
            finder.waitForIndexReady = async (timeoutMs) => {
              if (!scansOutlastWait) return waitForIndexReady(timeoutMs);
              waiting.resolve();
              await finishWait.promise;
              return { ok: true, value: false };
            };
            const getScanProgressAsync = finder.getScanProgressAsync.bind(finder);
            finder.getScanProgressAsync = () =>
              scansOutlastWait
                ? Promise.resolve({
                    ok: true,
                    value: {
                      isScanning: true,
                      scannedFilesCount: 0,
                      isWatcherReady: false,
                      isWarmupComplete: false,
                    },
                  })
                : getScanProgressAsync();
          }
          return created;
        });
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const searchNeedle = workspaceEntries.searchContents({
          cwd,
          query: "needle",
          limit: 100,
          caseSensitive: true,
          wholeWord: false,
          useRegex: false,
        });
        yield* searchNeedle;

        scansOutlastWait = true;
        const refresh = yield* workspaceEntries.refresh(cwd).pipe(Effect.forkChild);
        yield* Effect.promise(() => waiting.promise);
        yield* workspaceEntries.refresh(cwd, "passive");
        finishWait.resolve();
        yield* Fiber.join(refresh);
        yield* TestClock.adjust("2 minutes");
        yield* workspaceEntries.refresh(cwd, "passive");
        scansOutlastWait = false;
        const result = yield* searchNeedle;

        expect(result.matches.map((match) => match.path)).toEqual(["src/notes.ts"]);
        // The second search ran on the rescanned live finder, not a rebuild.
        expect({ finders, rescans }).toEqual({ finders: 1, rescans: 1 });
      }).pipe(Effect.provide(TestClock.layer())),
    );

    it.effect("serves content search once a first scan that outlasted the wait finishes", () =>
      Effect.gen(function* () {
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-content-slow-scan-" });
        yield* writeTextFile(cwd, "src/notes.ts", "const needle = 1;\n");
        // Real finders; only the initial wait and the progress it reads report a scan still running.
        let scanning = true;
        let finders = 0;
        let settle = (): Promise<unknown> => Promise.resolve();
        const createFinder = FileFinder.create.bind(FileFinder);
        vi.spyOn(FileFinder, "create").mockImplementation((options) => {
          const created = createFinder(options);
          if (!created.ok) return created;
          const finder = created.value;
          finders += 1;
          const waitForIndexReady = finder.waitForIndexReady.bind(finder);
          settle = () => waitForIndexReady(15_000);
          finder.waitForIndexReady = (timeoutMs) =>
            scanning ? Promise.resolve({ ok: true, value: false }) : waitForIndexReady(timeoutMs);
          const getScanProgress = finder.getScanProgressAsync.bind(finder);
          finder.getScanProgressAsync = async () => {
            const progress = await getScanProgress();
            return scanning && progress.ok
              ? {
                  ok: true,
                  value: { ...progress.value, isScanning: true, isWarmupComplete: false },
                }
              : progress;
          };
          return created;
        });
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const searchNeedle = workspaceEntries
          .searchContents({
            cwd,
            query: "needle",
            limit: 100,
            caseSensitive: true,
            wholeWord: false,
            useRegex: false,
          })
          .pipe(
            Effect.map((result): unknown => result.matches.map((match) => match.path)),
            Effect.catchTags({
              WorkspaceSearchIndexScanTimedOut: (error) => Effect.succeed<unknown>(error._tag),
            }),
          );

        const whileScanning = yield* Effect.all([searchNeedle, searchNeedle], {
          concurrency: "unbounded",
        });
        scanning = false;
        yield* Effect.promise(() => settle());
        const afterScan = yield* searchNeedle;

        expect({ whileScanning, afterScan, finders }).toEqual({
          whileScanning: ["WorkspaceSearchIndexScanTimedOut", "WorkspaceSearchIndexScanTimedOut"],
          afterScan: ["src/notes.ts"],
          finders: 1,
        });
      }),
    );
  });

  describe("browse", () => {
    it.effect("shows dot directories in directory mode and hidden-prefix mode", () =>
      Effect.gen(function* () {
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const path = yield* Path.Path;
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-browse-hidden-" });
        yield* writeTextFile(cwd, ".config/settings.json", "{}");
        yield* writeTextFile(cwd, "config/settings.json", "{}");
        const cwdWithSeparator = yield* appendSeparator(cwd);

        const directoryResult = yield* workspaceEntries.browse({
          partialPath: cwdWithSeparator,
        });
        const hiddenPrefixResult = yield* workspaceEntries.browse({
          partialPath: `${cwdWithSeparator}.c`,
        });

        expect(directoryResult.entries.map((entry) => entry.name)).toEqual([".config", "config"]);
        expect(hiddenPrefixResult).toEqual({
          parentPath: cwd,
          entries: [{ name: ".config", fullPath: path.join(cwd, ".config") }],
        });
      }),
    );

    it.effect("lists numbered folders in natural order", () =>
      Effect.gen(function* () {
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-browse-natural-" });
        for (const name of ["app10", "app2", "app1"]) {
          yield* writeTextFile(cwd, `${name}/README.md`, "");
        }

        const result = yield* workspaceEntries.browse({
          partialPath: yield* appendSeparator(cwd),
        });

        expect(result.entries.map((entry) => entry.name)).toEqual(["app1", "app2", "app10"]);
      }),
    );

    it.effect("marks only a missing directory as missing when browsing fails", () =>
      Effect.gen(function* () {
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const path = yield* Path.Path;
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-browse-missing-" });
        yield* writeTextFile(cwd, "file.txt", "");

        const missing = yield* workspaceEntries
          .browse({ partialPath: `${path.join(cwd, "absent", "nested")}${path.sep}` })
          .pipe(Effect.flip);
        const underFile = yield* workspaceEntries
          .browse({ partialPath: `${path.join(cwd, "file.txt")}${path.sep}` })
          .pipe(Effect.flip);

        expect(missing).toMatchObject({
          _tag: "WorkspaceEntriesReadDirectoryError",
          pathMissing: true,
        });
        expect(underFile).toMatchObject({
          _tag: "WorkspaceEntriesReadDirectoryError",
          pathMissing: false,
        });
      }),
    );

    it.effect("lists siblings of whitespace-only folders with exact names", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const path = yield* Path.Path;
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-browse-blank-" });
        for (const name of [" ", "padded ", " lead", "normal"]) {
          yield* writeTextFile(cwd, `${name}/README.md`, "");
        }

        const encoded = yield* encodeFilesystemBrowseResult(
          yield* workspaceEntries.browse({ partialPath: yield* appendSeparator(cwd) }),
        );

        expect(encoded.entries).toEqual([
          { name: " lead", fullPath: path.join(cwd, " lead") },
          { name: "normal", fullPath: path.join(cwd, "normal") },
        ]);
      }),
    );

    it.effect("keeps trailing spaces in listed paths on the wire", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-list-padded-" });
        yield* writeTextFile(cwd, "dir /notes ", "x");

        const input = yield* decodeProjectListEntriesInput({ cwd, directoryPath: "dir " });
        const listed = yield* workspaceEntries.list(input);
        const encoded = yield* encodeProjectListEntriesResult(listed);

        expect(encoded.entries.map((entry) => entry.path)).toEqual(["dir /notes "]);
      }),
    );

    it.effect("lists symlinks to directories under their link path", () =>
      Effect.gen(function* () {
        if ((yield* HostProcess.Platform) === "win32") return;
        const workspaceEntries = yield* WorkspaceEntries.WorkspaceEntries;
        const fileSystem = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const cwd = yield* makeTempDir({ prefix: "t3code-workspace-browse-symlink-" });
        const externalTarget = yield* makeTempDir({
          prefix: "t3code-workspace-browse-symlink-target-",
        });
        yield* writeTextFile(cwd, "real-dir/readme.md", "hi");
        yield* writeTextFile(cwd, "plain.txt", "hi");

        yield* fileSystem.symlink(externalTarget, path.join(cwd, "personal"));
        yield* fileSystem.symlink(path.join(cwd, "plain.txt"), path.join(cwd, "file-link"));
        yield* fileSystem.symlink(path.join(cwd, "does-not-exist"), path.join(cwd, "broken-link"));

        const result = yield* workspaceEntries.browse({
          partialPath: yield* appendSeparator(cwd),
        });

        expect(result.entries).toEqual([
          { name: "personal", fullPath: path.join(cwd, "personal") },
          { name: "real-dir", fullPath: path.join(cwd, "real-dir") },
        ]);
      }),
    );
  });
});
