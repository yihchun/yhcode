import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, it } from "@effect/vitest";
import { ConnectionCatalogDocument } from "@t3tools/client-runtime/platform";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { PersistedSavedEnvironmentRecord } from "@t3tools/contracts/ipc";
import * as Effect from "effect/Effect";
import * as Base64 from "effect/encoding/Base64";
import * as FileSystem from "effect/FileSystem";
import * as Path from "effect/Path";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";

import * as ElectronSafeStorage from "../electron/ElectronSafeStorage.ts";
import * as DesktopSavedEnvironments from "../settings/DesktopSavedEnvironments.ts";
import * as DesktopConfig from "./DesktopConfig.ts";
import * as DesktopConnectionCatalogStore from "./DesktopConnectionCatalogStore.ts";
import * as DesktopEnvironment from "./DesktopEnvironment.ts";

const textDecoder = new TextDecoder();
const textEncoder = new TextEncoder();
const decodeConnectionCatalog = Schema.decodeEffect(
  Schema.fromJsonString(ConnectionCatalogDocument),
);
const encodeLegacySavedEnvironments = Schema.encodeEffect(
  Schema.fromJsonString(
    Schema.Struct({ version: Schema.Literal(1), records: Schema.Array(Schema.Unknown) }),
  ),
);
// `key` models Electron's os_crypt key: replacing it orphans everything encrypted before.
function layerSafeStorageFor(available: boolean, key: Ref.Ref<string> | null = null) {
  const prefix = Effect.gen(function* () {
    return key === null ? "encrypted:" : `encrypted:${yield* Ref.get(key)}:`;
  });
  return Layer.succeed(ElectronSafeStorage.ElectronSafeStorage, {
    isEncryptionAvailable: Effect.succeed(available),
    encryptString: (value) =>
      prefix.pipe(Effect.map((current) => textEncoder.encode(`${current}${value}`))),
    decryptString: (value) => {
      return Effect.gen(function* () {
        const decoded = textDecoder.decode(value);
        const current = yield* prefix;
        if (!decoded.startsWith(current)) {
          return yield* new ElectronSafeStorage.ElectronSafeStorageDecryptError({
            cause: new Error("invalid encrypted catalog"),
          });
        }
        return decoded.slice(current.length);
      });
    },
    selectedStorageBackend: Effect.succeedNone,
  } satisfies ElectronSafeStorage.ElectronSafeStorage["Service"]);
}

function layerFor(
  baseDir: string,
  encryptionAvailable = true,
  key: Ref.Ref<string> | null = null,
  fileSystemLayer: Layer.Layer<FileSystem.FileSystem> = NodeServices.layer,
) {
  const layerEnvironment = DesktopEnvironment.layer({
    dirname: "/repo/apps/desktop/src",
    homeDirectory: baseDir,
    platform: "darwin",
    processArch: "arm64",
    appVersion: "1.2.3",
    appPath: "/repo",
    isPackaged: true,
    resourcesPath: "/missing/resources",
    runningUnderArm64Translation: false,
  }).pipe(
    Layer.provide(
      Layer.mergeAll(NodeServices.layer, DesktopConfig.layerTest({ T3CODE_HOME: baseDir })),
    ),
  );
  const layerSafeStorage = layerSafeStorageFor(encryptionAvailable, key);
  const layerDependencies = Layer.mergeAll(
    layerEnvironment,
    layerSafeStorage,
    NodeServices.layer,
    NodeCrypto.layer,
    fileSystemLayer,
  );
  const layerSavedEnvironments = DesktopSavedEnvironments.layer.pipe(
    Layer.provideMerge(layerDependencies),
  );

  return DesktopConnectionCatalogStore.layer.pipe(
    Layer.provideMerge(layerSavedEnvironments),
    Layer.provideMerge(layerDependencies),
  );
}

const withStore = <A, E, R>(
  effect: Effect.Effect<A, E, R | DesktopConnectionCatalogStore.DesktopConnectionCatalogStore>,
  encryptionAvailable = true,
) =>
  Effect.gen(function* () {
    const fileSystem = yield* FileSystem.FileSystem;
    const baseDir = yield* fileSystem.makeTempDirectoryScoped({
      prefix: "t3-desktop-connection-catalog-test-",
    });
    return yield* effect.pipe(Effect.provide(layerFor(baseDir, encryptionAvailable)));
  }).pipe(Effect.provide(NodeServices.layer));

describe("DesktopConnectionCatalogStore", () => {
  const emptyCatalog =
    '{"schemaVersion":1,"targets":[],"profiles":[],"credentials":[],"remoteDpopTokens":[],"disabledEnvironmentIds":[]}';

  it.effect("persists and reads an encrypted connection catalog", () =>
    withStore(
      Effect.gen(function* () {
        const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
        const catalog = '{"schemaVersion":1,"targets":[]}';

        assert.isTrue(yield* store.set(catalog));
        assert.deepStrictEqual(yield* store.get, Option.some(catalog));
      }),
    ),
  );

  it.effect("does not persist when secure storage is unavailable", () =>
    withStore(
      Effect.gen(function* () {
        const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
        assert.isFalse(yield* store.set("{}"));
        assert.deepStrictEqual(yield* store.get, Option.none());
      }),
      false,
    ),
  );

  it.effect("migrates legacy relay, SSH, bearer profile, and credential data", () =>
    withStore(
      Effect.gen(function* () {
        const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
        const environment = yield* DesktopEnvironment.DesktopEnvironment;
        const fileSystem = yield* FileSystem.FileSystem;
        const records: readonly PersistedSavedEnvironmentRecord[] = [
          {
            environmentId: EnvironmentId.make("relay-environment"),
            label: "Relay",
            httpBaseUrl: "https://relay.example.com/",
            wsBaseUrl: "wss://relay.example.com/",
            createdAt: "2026-06-01T00:00:00.000Z",
            lastConnectedAt: null,
            relayManaged: { relayUrl: "https://relay-control.example.com/" },
          },
          {
            environmentId: EnvironmentId.make("ssh-environment"),
            label: "SSH",
            httpBaseUrl: "http://127.0.0.1:41773/",
            wsBaseUrl: "ws://127.0.0.1:41773/",
            createdAt: "2026-06-02T00:00:00.000Z",
            lastConnectedAt: null,
            desktopSsh: {
              alias: "devbox",
              hostname: "devbox.example.com",
              username: "julius",
              port: 22,
            },
          },
          {
            environmentId: EnvironmentId.make("bearer-environment"),
            label: "Bearer",
            httpBaseUrl: "https://bearer.example.com/",
            wsBaseUrl: "wss://bearer.example.com/",
            createdAt: "2026-06-03T00:00:00.000Z",
            lastConnectedAt: null,
          },
        ];
        yield* fileSystem.makeDirectory(environment.stateDir, { recursive: true });
        yield* fileSystem.writeFileString(
          environment.savedEnvironmentRegistryPath,
          yield* encodeLegacySavedEnvironments({
            version: 1,
            records: records.map((record) =>
              record.environmentId === "bearer-environment"
                ? {
                    ...record,
                    encryptedBearerToken: Base64.encode(
                      textEncoder.encode("encrypted:legacy-token"),
                    ),
                  }
                : record,
            ),
          }),
        );

        const migrated = yield* store.get;
        assert.isTrue(Option.isSome(migrated));
        if (Option.isNone(migrated)) {
          return;
        }
        const catalog = yield* decodeConnectionCatalog(migrated.value);

        assert.deepInclude(catalog.targets[0], {
          _tag: "RelayConnectionTarget",
          environmentId: EnvironmentId.make("relay-environment"),
          label: "Relay",
        });
        assert.deepInclude(catalog.targets[1], {
          _tag: "SshConnectionTarget",
          environmentId: EnvironmentId.make("ssh-environment"),
          label: "SSH",
          connectionId: "ssh:ssh-environment",
        });
        assert.deepInclude(catalog.targets[2], {
          _tag: "BearerConnectionTarget",
          environmentId: EnvironmentId.make("bearer-environment"),
          label: "Bearer",
          connectionId: "bearer:bearer-environment",
        });
        assert.deepInclude(catalog.profiles[0], {
          _tag: "SshConnectionProfile",
          connectionId: "ssh:ssh-environment",
          environmentId: EnvironmentId.make("ssh-environment"),
          label: "SSH",
          target: {
            alias: "devbox",
            hostname: "devbox.example.com",
            username: "julius",
            port: 22,
          },
        });
        assert.deepInclude(catalog.profiles[1], {
          _tag: "BearerConnectionProfile",
          connectionId: "bearer:bearer-environment",
          environmentId: EnvironmentId.make("bearer-environment"),
          label: "Bearer",
          httpBaseUrl: "https://bearer.example.com/",
          wsBaseUrl: "wss://bearer.example.com/",
        });
        assert.equal(catalog.credentials.length, 1);
        assert.equal(catalog.credentials[0]?.connectionId, "bearer:bearer-environment");
        assert.equal(catalog.credentials[0]?.credential._tag, "BearerConnectionCredential");
        if (catalog.credentials[0]?.credential._tag === "BearerConnectionCredential") {
          assert.equal(catalog.credentials[0].credential.token, "legacy-token");
        }

        yield* fileSystem.writeFileString(
          environment.savedEnvironmentRegistryPath,
          '{"version":1,"records":[]}',
        );
        assert.deepEqual(yield* store.get, migrated);
      }),
    ),
  );

  it.effect("preserves a catalog encrypted with a lost key and starts a fresh one", () =>
    Effect.gen(function* () {
      const path = yield* Path.Path;
      const fileSystem = yield* FileSystem.FileSystem;
      const baseDir = yield* fileSystem.makeTempDirectoryScoped({
        prefix: "t3-desktop-connection-catalog-test-",
      });
      const key = yield* Ref.make("original-key");
      const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore.pipe(
        Effect.provide(layerFor(baseDir, true, key)),
      );
      const stateDir = path.join(baseDir, "userdata");
      const catalogPath = path.join(stateDir, "connection-catalog.json");
      assert.isTrue(yield* store.set('{"schemaVersion":1,"targets":[]}'));
      const original = yield* fileSystem.readFileString(catalogPath);
      yield* Ref.set(key, "regenerated-key");

      const results = yield* Effect.all([store.get, store.get], { concurrency: "unbounded" });
      assert.deepStrictEqual(results, [Option.none(), Option.none()]);
      const findBackups = Effect.gen(function* () {
        const backups: Array<string> = [];
        for (const name of yield* fileSystem.readDirectory(stateDir)) {
          const entryPath = path.join(stateDir, name);
          if (
            entryPath !== catalogPath &&
            (yield* fileSystem.readFileString(entryPath)) === original
          ) {
            backups.push(entryPath);
          }
        }
        return backups;
      });
      assert.equal((yield* findBackups).length, 1);

      const fresh = '{"schemaVersion":1,"targets":[],"profiles":[]}';
      assert.isTrue(yield* store.set(fresh));
      assert.deepStrictEqual(yield* store.get, Option.some(fresh));
      assert.equal((yield* findBackups).length, 1);
    }).pipe(Effect.provide(NodeServices.layer)),
  );

  const savedFilesHolding = Effect.fn(function* (stateDir: string, contents: string) {
    const fileSystem = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    const kept: string[] = [];
    for (const name of yield* fileSystem.readDirectory(stateDir)) {
      const file = path.join(stateDir, name);
      if ((yield* fileSystem.stat(file)).type !== "File") continue;
      if ((yield* fileSystem.readFileString(file)) === contents) kept.push(name);
    }
    return kept;
  });

  it.effect("keeps a catalog this build cannot decode when the next save replaces it", () =>
    withStore(
      Effect.gen(function* () {
        const path = yield* Path.Path;
        const environment = yield* DesktopEnvironment.DesktopEnvironment;
        const fileSystem = yield* FileSystem.FileSystem;
        const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
        const catalogPath = path.join(environment.stateDir, "connection-catalog.json");
        assert.isTrue(
          yield* store.set(
            '{"schemaVersion":1,"targets":[{"_tag":"FutureConnectionTarget","environmentId":"remote"}],"profiles":[],"credentials":[],"remoteDpopTokens":[],"disabledEnvironmentIds":[]}',
          ),
        );
        const original = yield* fileSystem.readFileString(catalogPath);

        yield* store.get;
        assert.isTrue(yield* store.set(emptyCatalog));

        assert.isNotEmpty(yield* savedFilesHolding(environment.stateDir, original));
      }),
    ),
  );

  it.effect(
    "readStatus reports missing, ok, unavailable, and undecryptable states without mutating backups",
    () =>
      Effect.gen(function* () {
        const path = yield* Path.Path;
        const fileSystem = yield* FileSystem.FileSystem;
        const baseDir = yield* fileSystem.makeTempDirectoryScoped({
          prefix: "t3-desktop-connection-catalog-readstatus-",
        });
        const stateDir = path.join(baseDir, "userdata");
        const key = yield* Ref.make("key-v1");

        // 1. Missing catalog & empty legacy registry -> missing.
        yield* Effect.gen(function* () {
          const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
          assert.deepStrictEqual(yield* store.readStatus, { _tag: "missing" });
        }).pipe(Effect.provide(layerFor(baseDir, true, key)));

        // 2. Populated encrypted catalog -> ok when key matches.
        const savedCatalog = '{"schemaVersion":1,"targets":[]}';
        yield* Effect.gen(function* () {
          const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
          assert.isTrue(yield* store.set(savedCatalog));
          assert.deepStrictEqual(yield* store.readStatus, { _tag: "ok", raw: savedCatalog });
        }).pipe(Effect.provide(layerFor(baseDir, true, key)));

        // 3. Existing catalog with safeStorage unavailable -> unreadable (storage_unavailable),
        // even though `get` returns Option.none().
        yield* Effect.gen(function* () {
          const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
          assert.deepStrictEqual(yield* store.get, Option.none());
          const status = yield* store.readStatus;
          assert.strictEqual(status._tag, "unreadable");
          if (status._tag === "unreadable") {
            assert.strictEqual(status.reason, "storage_unavailable");
          }
        }).pipe(Effect.provide(layerFor(baseDir, false, key)));

        // 4. Undecryptable ciphertext -> unreadable (store_corrupt) with ZERO backup files written.
        yield* Ref.set(key, "key-v2");
        yield* Effect.gen(function* () {
          const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
          const status = yield* store.readStatus;
          assert.strictEqual(status._tag, "unreadable");
          if (status._tag === "unreadable") {
            assert.strictEqual(status.reason, "store_corrupt");
          }
          const entries = yield* fileSystem.readDirectory(stateDir);
          assert.isFalse(entries.some((name) => name.includes(".undecryptable")));
        }).pipe(Effect.provide(layerFor(baseDir, true, key)));

        // 5. Missing catalog with non-empty legacy savedEnvironments and !encryptionAvailable ->
        // unreadable (storage_unavailable).
        const legacyDir = yield* fileSystem.makeTempDirectoryScoped({
          prefix: "t3-desktop-connection-catalog-legacy-",
        });
        yield* Effect.gen(function* () {
          const environment = yield* DesktopEnvironment.DesktopEnvironment;
          const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
          yield* fileSystem.makeDirectory(environment.stateDir, { recursive: true });
          yield* fileSystem.writeFileString(
            environment.savedEnvironmentRegistryPath,
            yield* encodeLegacySavedEnvironments({
              version: 1,
              records: [
                {
                  environmentId: EnvironmentId.make("legacy-env-1"),
                  label: "Legacy",
                  httpBaseUrl: "http://127.0.0.1:4321/",
                  wsBaseUrl: "ws://127.0.0.1:4321/",
                  createdAt: "2026-06-01T00:00:00.000Z",
                  lastConnectedAt: null,
                },
              ],
            }),
          );
          const status = yield* store.readStatus;
          assert.strictEqual(status._tag, "unreadable");
          if (status._tag === "unreadable") {
            assert.strictEqual(status.reason, "storage_unavailable");
          }
        }).pipe(Effect.provide(layerFor(legacyDir, false)));

        // 6. R12-B2: Missing catalog with non-empty legacy savedEnvironments and encryptionAvailable ->
        // readStatus returns ok WITHOUT writing connection-catalog.json to disk.
        yield* Effect.gen(function* () {
          const environment = yield* DesktopEnvironment.DesktopEnvironment;
          const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
          const catalogPath = path.join(environment.stateDir, "connection-catalog.json");
          assert.isFalse(yield* fileSystem.exists(catalogPath));
          const status = yield* store.readStatus;
          assert.strictEqual(status._tag, "ok");
          if (status._tag === "ok") {
            const decoded = yield* decodeConnectionCatalog(status.raw);
            assert.equal(decoded.profiles.length, 1);
            assert.equal(decoded.profiles[0]?.environmentId, EnvironmentId.make("legacy-env-1"));
          }
          assert.isFalse(yield* fileSystem.exists(catalogPath));
        }).pipe(Effect.provide(layerFor(legacyDir, true)));
      }).pipe(Effect.provide(NodeServices.layer)),
  );

  it.effect(
    "R15-B1: compareAndSet stores on matching previous value, rejects stale writers with conflict, and returns unavailable when safeStorage is unavailable",
    () =>
      Effect.gen(function* () {
        const fileSystem = yield* FileSystem.FileSystem;
        const baseDir = yield* fileSystem.makeTempDirectoryScoped({
          prefix: "t3-desktop-connection-catalog-cas-",
        });
        const firstCatalog = JSON.stringify({
          schemaVersion: 1,
          targets: [],
          profiles: [],
          credentials: [],
          remoteDpopTokens: [],
          disabledEnvironmentIds: [],
          pinnedEnvironmentIds: [EnvironmentId.make("env-a")],
        });
        const secondCatalog = JSON.stringify({
          schemaVersion: 1,
          targets: [],
          profiles: [],
          credentials: [],
          remoteDpopTokens: [],
          disabledEnvironmentIds: [],
          pinnedEnvironmentIds: [EnvironmentId.make("env-a")],
          removingEnvironmentIds: [EnvironmentId.make("env-b")],
        });
        const staleCatalog = JSON.stringify({
          schemaVersion: 1,
          targets: [],
          profiles: [],
          credentials: [],
          remoteDpopTokens: [],
          disabledEnvironmentIds: [],
          pinnedEnvironmentIds: [EnvironmentId.make("env-a"), EnvironmentId.make("env-c")],
        });

        yield* Effect.gen(function* () {
          const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
          assert.strictEqual(yield* store.compareAndSet(firstCatalog, "wrong-initial"), "conflict");
          assert.strictEqual(yield* store.compareAndSet(firstCatalog, null), "stored");
          assert.strictEqual(yield* store.compareAndSet(secondCatalog, firstCatalog), "stored");
          // Overlapping stale write expecting firstCatalog fails with conflict without erasing removingEnvironmentIds.
          assert.strictEqual(yield* store.compareAndSet(staleCatalog, firstCatalog), "conflict");
          assert.deepStrictEqual(yield* store.get, Option.some(secondCatalog));
        }).pipe(Effect.provide(layerFor(baseDir, true)));

        yield* Effect.gen(function* () {
          const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
          assert.strictEqual(
            yield* store.compareAndSet(staleCatalog, secondCatalog),
            "unavailable",
          );
        }).pipe(Effect.provide(layerFor(baseDir, false)));
      }).pipe(Effect.provide(NodeServices.layer)),
  );

  it.effect("starts empty and saves again after power loss zero-fills the catalog", () =>
    withStore(
      Effect.gen(function* () {
        const path = yield* Path.Path;
        const environment = yield* DesktopEnvironment.DesktopEnvironment;
        const fileSystem = yield* FileSystem.FileSystem;
        const store = yield* DesktopConnectionCatalogStore.DesktopConnectionCatalogStore;
        const catalogPath = path.join(environment.stateDir, "connection-catalog.json");
        yield* fileSystem.makeDirectory(environment.stateDir, { recursive: true });
        // A legacy record the user removed after migrating must not come back.
        yield* fileSystem.writeFileString(
          environment.savedEnvironmentRegistryPath,
          yield* encodeLegacySavedEnvironments({
            version: 1,
            records: [
              {
                environmentId: "removed-environment",
                label: "Removed",
                httpBaseUrl: "https://relay.example.com/",
                wsBaseUrl: "wss://relay.example.com/",
                createdAt: "2026-06-01T00:00:00.000Z",
                lastConnectedAt: null,
                relayManaged: { relayUrl: "https://relay-control.example.com/" },
              },
            ],
          }),
        );
        const damaged = "\0".repeat(512);
        yield* fileSystem.writeFileString(catalogPath, damaged);

        assert.deepStrictEqual(yield* store.get, Option.none());
        assert.deepStrictEqual(yield* store.get, Option.none());

        assert.isTrue(yield* store.set(emptyCatalog));
        assert.deepStrictEqual(yield* store.get, Option.some(emptyCatalog));
        assert.isNotEmpty(yield* savedFilesHolding(environment.stateDir, damaged));
      }),
    ),
  );
});
