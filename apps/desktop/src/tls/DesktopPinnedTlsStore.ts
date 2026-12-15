// oxlint-disable effecttsgo/node-builtin-import -- `node:crypto` hashes pairing codes for deadline keys.
import * as NodeCrypto from "node:crypto";

import {
  AuthSessionId,
  EnvironmentId,
  TlsIdentityAlgorithm,
  TrimmedNonEmptyString,
} from "@t3tools/contracts";
import { isAlgorithmDowngrade, type StoredTlsPin } from "@t3tools/shared/keyPin";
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

// Unknown legacy fields (such as `pendingRollback` from older builds) are stripped on decode.
const StoredDesktopTlsPinEntrySchema = Schema.Struct({
  pin: StoredPinSchema,
  sessionId: Schema.optionalKey(AuthSessionId),
  pinKey: Schema.optionalKey(TrimmedNonEmptyString),
  knownOrigins: Schema.optionalKey(Schema.Array(TrimmedNonEmptyString)),
});

export interface StoredDesktopTlsPinEntry {
  readonly pin: StoredTlsPin;
  readonly sessionId?: AuthSessionId;
  readonly pinKey?: string;
  readonly knownOrigins?: ReadonlyArray<string>;
}

const mergeKnownOrigins = (
  existing: ReadonlyArray<string> | undefined,
  incoming: ReadonlyArray<string> | undefined,
): ReadonlyArray<string> | undefined => {
  const merged = new Set<string>();
  for (const list of [existing, incoming]) {
    if (list === undefined) continue;
    for (const origin of list) {
      const trimmed = origin.trim();
      if (trimmed.length > 0) merged.add(trimmed);
    }
  }
  return merged.size > 0 ? [...merged] : undefined;
};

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
const EMPTY_PAYLOAD: PinnedTlsStorePayload = { version: 1, pins: {}, codeDeadlines: {} };

export class DesktopPinnedTlsStoreError extends Schema.TaggedError<DesktopPinnedTlsStoreError>()(
  "DesktopPinnedTlsStoreError",
  {
    reason: Schema.Literals(["storage_unavailable", "load_failed", "persist_failed"]),
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

const storeError = (
  reason: DesktopPinnedTlsStoreError["reason"],
  message: string,
  cause?: unknown,
) => new DesktopPinnedTlsStoreError({ reason, message, ...(cause !== undefined ? { cause } : {}) });

export function hashPairingCodeForDeadline(normalizedCode: string): string {
  return NodeCrypto.createHash("sha256").update(normalizedCode, "utf8").digest("hex");
}

export class DesktopPinnedTlsStore extends Context.Service<
  DesktopPinnedTlsStore,
  {
    readonly getPin: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<Option.Option<StoredDesktopTlsPinEntry>, DesktopPinnedTlsStoreError>;
    readonly savePin: (input: {
      readonly environmentId: EnvironmentId;
      readonly entry: StoredDesktopTlsPinEntry;
      /** Atomic guard: apply only if the currently stored pin matches this hash. */
      readonly expectedCurrentPin?: string;
      /** Atomic guard: apply only if the currently stored `pinKey` still matches. */
      readonly expectedPinKey?: string;
      /** Atomic guard: apply only if the currently stored `sessionId` still matches. */
      readonly expectedSessionId?: AuthSessionId;
      /** Invoked synchronously under the store lock with the exact persisted entry on success. */
      readonly onPersisted?: (entry: StoredDesktopTlsPinEntry) => void;
    }) => Effect.Effect<boolean, DesktopPinnedTlsStoreError>;
    readonly retirePinKeyAndReplacePin: (input: {
      readonly environmentId: EnvironmentId;
      readonly pin: StoredTlsPin;
      readonly origin?: string;
    }) => Effect.Effect<
      { readonly replaced: boolean; readonly pin: StoredTlsPin },
      DesktopPinnedTlsStoreError
    >;
    readonly markPqKemRatcheted: (input: {
      readonly environmentId: EnvironmentId;
      readonly expectedPin?: string;
      readonly origins?: ReadonlyArray<string>;
    }) => Effect.Effect<boolean, DesktopPinnedTlsStoreError>;
    readonly recordKnownOrigin: (input: {
      readonly environmentId: EnvironmentId;
      readonly origin: string;
    }) => Effect.Effect<void, DesktopPinnedTlsStoreError>;
    readonly listEnvironmentIdsForOrigin: (
      origin: string,
    ) => Effect.Effect<ReadonlyArray<EnvironmentId>, DesktopPinnedTlsStoreError>;
    readonly hasOriginlessPqPin: (
      isLivePq?: (environmentId: EnvironmentId) => boolean,
    ) => Effect.Effect<boolean, DesktopPinnedTlsStoreError>;
    readonly deletePin: (
      environmentId: EnvironmentId,
    ) => Effect.Effect<void, DesktopPinnedTlsStoreError>;
    readonly checkAndStartCodeDeadline: (
      codeHash: string,
    ) => Effect.Effect<void, PinnedTlsError | DesktopPinnedTlsStoreError>;
    readonly assertWithinCodeDeadline: (
      codeHash: string,
    ) => Effect.Effect<void, PinnedTlsError | DesktopPinnedTlsStoreError>;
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
  const withLock = lock.withPermits(1);

  let loaded = false;
  let state: PinnedTlsStorePayload = EMPTY_PAYLOAD;

  const requireEncryptionAvailable = safeStorage.isEncryptionAvailable.pipe(
    Effect.mapError((cause) =>
      storeError(
        "storage_unavailable",
        "Could not check OS secure storage availability for pinned TLS keys.",
        cause,
      ),
    ),
    Effect.flatMap((available) =>
      available
        ? Effect.void
        : Effect.fail(
            storeError(
              "storage_unavailable",
              "OS secure storage is unavailable; cannot read or persist pinned TLS credentials.",
            ),
          ),
    ),
  );

  const loadUnlocked: Effect.Effect<PinnedTlsStorePayload, DesktopPinnedTlsStoreError> = Effect.gen(
    function* () {
      if (loaded) return state;
      const raw = yield* fileSystem
        .readFileString(storePath)
        .pipe(
          Effect.catch((error) =>
            error.reason._tag === "NotFound"
              ? Effect.succeed<string | null>(null)
              : Effect.fail(
                  storeError(
                    "storage_unavailable",
                    "Could not read the desktop pinned TLS store.",
                    error,
                  ),
                ),
          ),
        );
      if (raw === null) {
        state = EMPTY_PAYLOAD;
        loaded = true;
        return state;
      }
      if (raw.trim() === "") {
        return yield* storeError(
          "load_failed",
          "The desktop pinned TLS store file is empty or truncated.",
        );
      }
      // Do not mark loaded or fall back to empty on transient keychain errors or decode failures,
      // or a later save would overwrite every stored environment on disk.
      const encryptedBytes = yield* decodeEncryptedDocument(raw).pipe(
        Effect.flatMap((env) => Effect.fromResult(Base64.decode(env.encryptedPayload))),
        Effect.mapError((cause) =>
          storeError(
            "load_failed",
            "Could not decode the desktop pinned TLS store envelope.",
            cause,
          ),
        ),
      );
      yield* requireEncryptionAvailable;
      const plaintext = yield* safeStorage
        .decryptString(encryptedBytes)
        .pipe(
          Effect.mapError((cause) =>
            storeError(
              "storage_unavailable",
              "OS secure storage could not decrypt the desktop pinned TLS store.",
              cause,
            ),
          ),
        );
      state = yield* decodeStorePayload(plaintext).pipe(
        Effect.mapError((cause) =>
          storeError(
            "load_failed",
            "Could not decode the desktop pinned TLS store payload.",
            cause,
          ),
        ),
      );
      loaded = true;
      return state;
    },
  );

  const persistUnlocked = Effect.fn("desktop.pinnedTlsStore.persist")(function* (
    next: PinnedTlsStorePayload,
  ): Effect.fn.Return<void, DesktopPinnedTlsStoreError> {
    // Never write pinKey secrets to disk unencrypted when OS safeStorage is unavailable.
    yield* requireEncryptionAvailable;
    yield* Effect.gen(function* () {
      const encryptedBytes = yield* safeStorage.encryptString(yield* encodeStorePayload(next));
      const encodedDoc = yield* encodeEncryptedDocument({
        version: 1,
        encryptedPayload: Base64.encode(encryptedBytes),
      });
      const tempPath = `${storePath}.${process.pid}.${(yield* random.uuidV4()).replace(/-/g, "")}.tmp`;
      yield* fileSystem.makeDirectory(path.dirname(storePath), { recursive: true });
      yield* fileSystem
        .writeFileString(tempPath, `${encodedDoc}\n`)
        .pipe(
          Effect.andThen(fileSystem.rename(tempPath, storePath)),
          Effect.ensuring(fileSystem.remove(tempPath, { force: true }).pipe(Effect.ignore)),
        );
    }).pipe(
      Effect.mapError((cause) =>
        storeError("persist_failed", "Could not persist the desktop pinned TLS store.", cause),
      ),
    );
    state = next;
    loaded = true;
  });

  const pruneDeadlines = (deadlines: Record<string, number>, nowMs: number) =>
    Object.fromEntries(
      Object.entries(deadlines).filter(
        ([, startedAt]) => nowMs - startedAt <= PAIRING_CODE_DEADLINE_MS * 2,
      ),
    );

  const persistPinsUnlocked = (
    current: PinnedTlsStorePayload,
    pins: Record<string, StoredDesktopTlsPinEntry>,
  ) =>
    Effect.flatMap(Clock.currentTimeMillis, (nowMs) =>
      persistUnlocked({
        version: 1,
        pins,
        codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
      }),
    );

  const checkDeadline = (codeHash: string, startIfMissing: boolean) =>
    withLock(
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
        if (startIfMissing) {
          yield* persistUnlocked({
            ...current,
            codeDeadlines: { ...pruneDeadlines(current.codeDeadlines, nowMs), [codeHash]: nowMs },
          });
        }
      }),
    );

  return DesktopPinnedTlsStore.of({
    getPin: Effect.fn("DesktopPinnedTlsStore.getPin")(function* (environmentId) {
      return yield* withLock(
        Effect.map(loadUnlocked, (current) => Option.fromUndefinedOr(current.pins[environmentId])),
      );
    }),

    savePin: Effect.fn("DesktopPinnedTlsStore.savePin")(function* (input) {
      return yield* withLock(
        Effect.gen(function* () {
          const current = yield* loadUnlocked;
          const existing = current.pins[input.environmentId];
          if (
            (input.expectedCurrentPin !== undefined &&
              existing?.pin.pin !== input.expectedCurrentPin) ||
            (input.expectedPinKey !== undefined && existing?.pinKey !== input.expectedPinKey) ||
            (input.expectedSessionId !== undefined &&
              existing?.sessionId !== input.expectedSessionId) ||
            (existing !== undefined &&
              isAlgorithmDowngrade(existing.pin.alg, input.entry.pin.alg)) ||
            (existing?.pin.pqKem === true && !input.entry.pin.pqKem)
          ) {
            return false;
          }
          const mergedOrigins = mergeKnownOrigins(existing?.knownOrigins, input.entry.knownOrigins);
          const entry: StoredDesktopTlsPinEntry = {
            pin: input.entry.pin,
            ...(input.entry.sessionId !== undefined ? { sessionId: input.entry.sessionId } : {}),
            ...(input.entry.pinKey !== undefined ? { pinKey: input.entry.pinKey } : {}),
            ...(mergedOrigins !== undefined ? { knownOrigins: mergedOrigins } : {}),
          };
          yield* persistPinsUnlocked(current, { ...current.pins, [input.environmentId]: entry });
          input.onPersisted?.(entry);
          return true;
        }),
      );
    }),

    retirePinKeyAndReplacePin: Effect.fn("DesktopPinnedTlsStore.retirePinKeyAndReplacePin")(
      function* (input) {
        return yield* withLock(
          Effect.gen(function* () {
            const current = yield* loadUnlocked;
            const existing = current.pins[input.environmentId];
            if (
              existing !== undefined &&
              (isAlgorithmDowngrade(existing.pin.alg, input.pin.alg) ||
                (existing.pin.pqKem &&
                  !input.pin.pqKem &&
                  (existing.pin.pin !== input.pin.pin || existing.pin.alg !== input.pin.alg)))
            ) {
              return { replaced: false, pin: existing.pin };
            }
            const nextPin: StoredTlsPin =
              existing?.pin.pqKem === true ? { ...input.pin, pqKem: true } : input.pin;
            const retainedOrigins = mergeKnownOrigins(
              existing?.knownOrigins,
              input.origin !== undefined ? [input.origin] : undefined,
            );
            yield* persistPinsUnlocked(current, {
              ...current.pins,
              [input.environmentId]: {
                pin: nextPin,
                ...(retainedOrigins !== undefined ? { knownOrigins: retainedOrigins } : {}),
              },
            });
            return { replaced: true, pin: nextPin };
          }),
        );
      },
    ),

    markPqKemRatcheted: Effect.fn("DesktopPinnedTlsStore.markPqKemRatcheted")(function* (input) {
      return yield* withLock(
        Effect.gen(function* () {
          const current = yield* loadUnlocked;
          const existing = current.pins[input.environmentId];
          if (
            existing === undefined ||
            (input.expectedPin !== undefined && existing.pin.pin !== input.expectedPin)
          ) {
            return false;
          }
          const mergedOrigins = mergeKnownOrigins(existing.knownOrigins, input.origins);
          const originsChanged =
            mergedOrigins !== undefined &&
            mergedOrigins.some((origin) => existing.knownOrigins?.includes(origin) !== true);
          if (existing.pin.pqKem && !originsChanged) return true;
          yield* persistPinsUnlocked(current, {
            ...current.pins,
            [input.environmentId]: {
              ...existing,
              pin: existing.pin.pqKem ? existing.pin : { ...existing.pin, pqKem: true },
              ...(mergedOrigins !== undefined ? { knownOrigins: mergedOrigins } : {}),
            },
          });
          return true;
        }),
      );
    }),

    recordKnownOrigin: Effect.fn("DesktopPinnedTlsStore.recordKnownOrigin")(function* (input) {
      yield* withLock(
        Effect.gen(function* () {
          const origin = input.origin.trim();
          if (origin.length === 0) return;
          const current = yield* loadUnlocked;
          const existing = current.pins[input.environmentId];
          if (existing === undefined || existing.knownOrigins?.includes(origin) === true) return;
          const knownOrigins = mergeKnownOrigins(existing.knownOrigins, [origin]);
          yield* persistPinsUnlocked(current, {
            ...current.pins,
            [input.environmentId]: {
              ...existing,
              ...(knownOrigins !== undefined ? { knownOrigins } : {}),
            },
          });
        }),
      );
    }),

    listEnvironmentIdsForOrigin: Effect.fn("DesktopPinnedTlsStore.listEnvironmentIdsForOrigin")(
      function* (origin) {
        return yield* withLock(
          Effect.gen(function* () {
            const trimmed = origin.trim();
            if (trimmed.length === 0) return [];
            const current = yield* loadUnlocked;
            return Object.entries(current.pins)
              .filter(([, entry]) => entry.knownOrigins?.includes(trimmed) === true)
              .map(([envId]) => envId as EnvironmentId);
          }),
        );
      },
    ),

    hasOriginlessPqPin: Effect.fn("DesktopPinnedTlsStore.hasOriginlessPqPin")(function* (isLivePq) {
      return yield* withLock(
        Effect.map(loadUnlocked, (current) =>
          Object.entries(current.pins).some(
            ([envId, entry]) =>
              (entry.pin.pqKem || isLivePq?.(envId as EnvironmentId) === true) &&
              (entry.knownOrigins === undefined || entry.knownOrigins.length === 0),
          ),
        ),
      );
    }),

    deletePin: Effect.fn("DesktopPinnedTlsStore.deletePin")(function* (environmentId) {
      yield* withLock(
        Effect.gen(function* () {
          const current = yield* loadUnlocked;
          if (!(environmentId in current.pins)) return;
          const nextPins = { ...current.pins };
          delete nextPins[environmentId];
          yield* persistPinsUnlocked(current, nextPins);
        }),
      );
    }),

    checkAndStartCodeDeadline: Effect.fn("DesktopPinnedTlsStore.checkAndStartCodeDeadline")(
      function* (codeHash) {
        yield* checkDeadline(codeHash, true);
      },
    ),
    assertWithinCodeDeadline: Effect.fn("DesktopPinnedTlsStore.assertWithinCodeDeadline")(
      function* (codeHash) {
        yield* checkDeadline(codeHash, false);
      },
    ),
  });
});

export const layer = Layer.effect(DesktopPinnedTlsStore, make);
