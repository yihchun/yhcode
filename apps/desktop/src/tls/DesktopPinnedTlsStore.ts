// @effect-diagnostics nodeBuiltinImport:off - `node:crypto` hashes pairing codes for deadline keys.
import * as NodeCrypto from "node:crypto";

import {
  AuthSessionId,
  EnvironmentId,
  TlsIdentityAlgorithm,
  TrimmedNonEmptyString,
} from "@t3tools/contracts";
import type { StoredTlsPin } from "@t3tools/shared/keyPin";
import { PinnedTlsError } from "@t3tools/shared/pinnedTlsClient";
import { fromLenientJson } from "@t3tools/shared/schemaJson";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Effect from "effect/Effect";
import * as Base64 from "effect/encoding/Base64";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";

import * as DesktopEnvironment from "../app/DesktopEnvironment.ts";
import * as ElectronSafeStorage from "../electron/ElectronSafeStorage.ts";

/** Clients stop using a pairing code 15 minutes after first sending a key-pin request with it. */
const PAIRING_CODE_DEADLINE_MS = 15 * 60 * 1000;

const StoredPinSchema = Schema.Struct({
  certDerBase64: TrimmedNonEmptyString,
  alg: TlsIdentityAlgorithm,
  pin: TrimmedNonEmptyString,
  pqKem: Schema.Boolean,
});

const StoredDesktopTlsPinEntrySchema = Schema.Struct({
  pin: StoredPinSchema,
  sessionId: Schema.optionalKey(AuthSessionId),
  pinKey: Schema.optionalKey(TrimmedNonEmptyString),
});

export interface StoredDesktopTlsPinEntry {
  readonly pin: StoredTlsPin;
  readonly sessionId?: AuthSessionId;
  readonly pinKey?: string;
}

const PinnedTlsStorePayloadSchema = Schema.Struct({
  version: Schema.Literal(1),
  pins: Schema.Record(Schema.String, StoredDesktopTlsPinEntrySchema),
  codeDeadlines: Schema.Record(Schema.String, Schema.Number),
});

type PinnedTlsStorePayload = typeof PinnedTlsStorePayloadSchema.Type;

const EncryptedPinnedTlsStoreDocument = Schema.Struct({
  version: Schema.Literal(1),
  encryptedPayload: Schema.String,
});

const decodeEncryptedDocument = Schema.decodeEffect(
  fromLenientJson(EncryptedPinnedTlsStoreDocument),
);
const encodeEncryptedDocument = Schema.encodeEffect(
  fromLenientJson(EncryptedPinnedTlsStoreDocument),
);
const decodeStorePayload = Schema.decodeEffect(Schema.fromJsonString(PinnedTlsStorePayloadSchema));
const encodeStorePayload = Schema.encodeEffect(Schema.fromJsonString(PinnedTlsStorePayloadSchema));

const EMPTY_PAYLOAD: PinnedTlsStorePayload = {
  version: 1,
  pins: {},
  codeDeadlines: {},
};

export function hashPairingCodeForDeadline(normalizedCode: string): string {
  return NodeCrypto.createHash("sha256").update(normalizedCode, "utf8").digest("hex");
}

export class DesktopPinnedTlsStore extends Context.Service<
  DesktopPinnedTlsStore,
  {
    readonly getPin: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<Option.Option<StoredDesktopTlsPinEntry>>;
    readonly savePin: (input: {
      readonly environmentId: EnvironmentId;
      readonly entry: StoredDesktopTlsPinEntry;
      /** Atomic guard: apply only if the currently stored pin matches this hash. */
      readonly expectedCurrentPin?: string;
    }) => Effect.Effect<boolean>;
    readonly retirePinKeyAndReplacePin: (input: {
      readonly environmentId: EnvironmentId;
      readonly pin: StoredTlsPin;
    }) => Effect.Effect<void>;
    readonly markPqKemRatcheted: (input: {
      readonly environmentId: EnvironmentId;
      readonly expectedPin: string;
    }) => Effect.Effect<void>;
    readonly deletePin: (environmentId: EnvironmentId) => Effect.Effect<void>;
    readonly checkAndStartCodeDeadline: (codeHash: string) => Effect.Effect<void, PinnedTlsError>;
    readonly assertWithinCodeDeadline: (codeHash: string) => Effect.Effect<void, PinnedTlsError>;
  }
>()("@t3tools/desktop/tls/DesktopPinnedTlsStore") {}

const make = Effect.gen(function* () {
  const environment = yield* DesktopEnvironment.DesktopEnvironment;
  const fileSystem = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const safeStorage = yield* ElectronSafeStorage.ElectronSafeStorage;
  const random = yield* SecureRandom.SecureRandom;
  const storePath = path.join(environment.stateDir, "pinned-tls-pins.json");
  const lock = yield* Semaphore.make(1);

  let loaded = false;
  let state: PinnedTlsStorePayload = EMPTY_PAYLOAD;

  const isEncryptionAvailable = safeStorage.isEncryptionAvailable.pipe(
    Effect.orElseSucceed(() => false),
  );

  const loadUnlocked = Effect.gen(function* () {
    if (loaded) return state;
    loaded = true;
    if (!(yield* isEncryptionAvailable)) {
      return state;
    }
    const raw = yield* fileSystem.readFileString(storePath).pipe(Effect.orElseSucceed(() => null));
    if (raw === null || raw.trim() === "") {
      return state;
    }
    const decoded = yield* Effect.gen(function* () {
      const envelope = yield* decodeEncryptedDocument(raw);
      const encryptedBytes = yield* Effect.fromResult(Base64.decode(envelope.encryptedPayload));
      const plaintext = yield* safeStorage.decryptString(encryptedBytes);
      return yield* decodeStorePayload(plaintext);
    }).pipe(
      Effect.tapError((error) =>
        Effect.logWarning("Could not load desktop pinned TLS store; starting empty.", {
          storePath,
          error,
        }),
      ),
      Effect.orElseSucceed(() => EMPTY_PAYLOAD),
    );
    state = decoded;
    return state;
  });

  const persistUnlocked = Effect.fn("desktop.pinnedTlsStore.persist")(function* (
    next: PinnedTlsStorePayload,
  ) {
    state = next;
    // Never write pinKey secrets to disk unencrypted when OS safeStorage is unavailable.
    if (!(yield* isEncryptionAvailable)) {
      return;
    }
    yield* Effect.gen(function* () {
      const encodedPayload = yield* encodeStorePayload(next);
      const encryptedBytes = yield* safeStorage.encryptString(encodedPayload);
      const encodedDoc = yield* encodeEncryptedDocument({
        version: 1,
        encryptedPayload: Base64.encode(encryptedBytes),
      });
      const directory = path.dirname(storePath);
      const suffix = (yield* random.uuidV4()).replace(/-/g, "");
      const tempPath = `${storePath}.${process.pid}.${suffix}.tmp`;
      yield* fileSystem.makeDirectory(directory, { recursive: true });
      yield* Effect.gen(function* () {
        yield* fileSystem.writeFileString(tempPath, `${encodedDoc}\n`);
        yield* fileSystem.rename(tempPath, storePath);
      }).pipe(Effect.ensuring(fileSystem.remove(tempPath, { force: true }).pipe(Effect.ignore)));
    }).pipe(
      Effect.tapError((error) =>
        Effect.logWarning("Could not persist desktop pinned TLS store.", { storePath, error }),
      ),
      Effect.ignore,
    );
  });

  const pruneDeadlines = (deadlines: Record<string, number>, nowMs: number) => {
    const kept: Record<string, number> = {};
    for (const [hash, startedAt] of Object.entries(deadlines)) {
      if (nowMs - startedAt <= PAIRING_CODE_DEADLINE_MS * 2) {
        kept[hash] = startedAt;
      }
    }
    return kept;
  };

  const getPin: DesktopPinnedTlsStore["Service"]["getPin"] = (environmentId) =>
    lock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* loadUnlocked;
        return Option.fromUndefinedOr(current.pins[environmentId]);
      }),
    );

  const savePin: DesktopPinnedTlsStore["Service"]["savePin"] = (input) =>
    lock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* loadUnlocked;
        const existing = current.pins[input.environmentId];
        if (
          input.expectedCurrentPin !== undefined &&
          existing?.pin.pin !== input.expectedCurrentPin
        ) {
          return false;
        }
        const nowMs = yield* Clock.currentTimeMillis;
        yield* persistUnlocked({
          version: 1,
          pins: { ...current.pins, [input.environmentId]: input.entry },
          codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
        });
        return true;
      }),
    );

  const retirePinKeyAndReplacePin: DesktopPinnedTlsStore["Service"]["retirePinKeyAndReplacePin"] = (
    input,
  ) =>
    lock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* loadUnlocked;
        const nowMs = yield* Clock.currentTimeMillis;
        yield* persistUnlocked({
          version: 1,
          pins: { ...current.pins, [input.environmentId]: { pin: input.pin } },
          codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
        });
      }),
    );

  const markPqKemRatcheted: DesktopPinnedTlsStore["Service"]["markPqKemRatcheted"] = (input) =>
    lock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* loadUnlocked;
        const existing = current.pins[input.environmentId];
        if (
          existing === undefined ||
          existing.pin.pin !== input.expectedPin ||
          existing.pin.pqKem
        ) {
          return;
        }
        const nowMs = yield* Clock.currentTimeMillis;
        yield* persistUnlocked({
          version: 1,
          pins: {
            ...current.pins,
            [input.environmentId]: {
              ...existing,
              pin: { ...existing.pin, pqKem: true },
            },
          },
          codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
        });
      }),
    );

  const deletePin: DesktopPinnedTlsStore["Service"]["deletePin"] = (environmentId) =>
    lock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* loadUnlocked;
        if (!(environmentId in current.pins)) return;
        const nextPins = { ...current.pins };
        delete nextPins[environmentId];
        const nowMs = yield* Clock.currentTimeMillis;
        yield* persistUnlocked({
          version: 1,
          pins: nextPins,
          codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
        });
      }),
    );

  const checkAndStartCodeDeadline: DesktopPinnedTlsStore["Service"]["checkAndStartCodeDeadline"] = (
    codeHash,
  ) =>
    lock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* loadUnlocked;
        const nowMs = yield* Clock.currentTimeMillis;
        const existing = current.codeDeadlines[codeHash];
        if (existing !== undefined) {
          if (nowMs - existing > PAIRING_CODE_DEADLINE_MS) {
            return yield* new PinnedTlsError({
              reason: "code_deadline_expired",
              message:
                "This pairing code is more than 15 minutes past its first use. Get a new code.",
            });
          }
          return;
        }
        yield* persistUnlocked({
          ...current,
          codeDeadlines: {
            ...pruneDeadlines(current.codeDeadlines, nowMs),
            [codeHash]: nowMs,
          },
        });
      }),
    );

  const assertWithinCodeDeadline: DesktopPinnedTlsStore["Service"]["assertWithinCodeDeadline"] = (
    codeHash,
  ) =>
    lock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* loadUnlocked;
        const nowMs = yield* Clock.currentTimeMillis;
        const existing = current.codeDeadlines[codeHash];
        if (existing !== undefined && nowMs - existing > PAIRING_CODE_DEADLINE_MS) {
          return yield* new PinnedTlsError({
            reason: "code_deadline_expired",
            message:
              "This pairing code is more than 15 minutes past its first use. Get a new code.",
          });
        }
      }),
    );

  return DesktopPinnedTlsStore.of({
    getPin,
    savePin,
    retirePinKeyAndReplacePin,
    markPqKemRatcheted,
    deletePin,
    checkAndStartCodeDeadline,
    assertWithinCodeDeadline,
  });
});

export const layer = Layer.effect(DesktopPinnedTlsStore, make);
