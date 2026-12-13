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

const StoredDesktopTlsRollbackBaselineSchema = Schema.Struct({
  pin: StoredPinSchema,
  sessionId: Schema.optionalKey(AuthSessionId),
  pinKey: Schema.optionalKey(TrimmedNonEmptyString),
  knownOrigins: Schema.optionalKey(Schema.Array(TrimmedNonEmptyString)),
});

export interface StoredDesktopTlsRollbackBaseline {
  readonly pin: StoredTlsPin;
  readonly sessionId?: AuthSessionId;
  readonly pinKey?: string;
  readonly knownOrigins?: ReadonlyArray<string>;
}

const StoredDesktopTlsPendingRollbackSchema = Schema.Struct({
  claimId: Schema.optionalKey(TrimmedNonEmptyString),
  baseline: Schema.NullOr(StoredDesktopTlsRollbackBaselineSchema),
  stagedBaselines: Schema.optionalKey(Schema.Array(StoredDesktopTlsRollbackBaselineSchema)),
});

export interface StoredDesktopTlsPendingRollback {
  readonly claimId?: string;
  readonly baseline: StoredDesktopTlsRollbackBaseline | null;
  readonly stagedBaselines?: ReadonlyArray<StoredDesktopTlsRollbackBaseline>;
}

const StoredDesktopTlsPinEntrySchema = Schema.Struct({
  pin: StoredPinSchema,
  sessionId: Schema.optionalKey(AuthSessionId),
  pinKey: Schema.optionalKey(TrimmedNonEmptyString),
  knownOrigins: Schema.optionalKey(Schema.Array(TrimmedNonEmptyString)),
  pendingRollback: Schema.optionalKey(StoredDesktopTlsPendingRollbackSchema),
});

export interface StoredDesktopTlsPinEntry {
  readonly pin: StoredTlsPin;
  readonly sessionId?: AuthSessionId;
  readonly pinKey?: string;
  readonly knownOrigins?: ReadonlyArray<string>;
  readonly pendingRollback?: StoredDesktopTlsPendingRollback;
}

export function toRollbackBaseline(
  entry: StoredDesktopTlsPinEntry,
): StoredDesktopTlsRollbackBaseline {
  return {
    pin: entry.pin,
    ...(entry.sessionId !== undefined ? { sessionId: entry.sessionId } : {}),
    ...(entry.pinKey !== undefined ? { pinKey: entry.pinKey } : {}),
    ...(entry.knownOrigins !== undefined && entry.knownOrigins.length > 0
      ? { knownOrigins: entry.knownOrigins }
      : {}),
  };
}

const mergeKnownOrigins = (
  existing: ReadonlyArray<string> | undefined,
  incoming: ReadonlyArray<string> | undefined,
): ReadonlyArray<string> | undefined => {
  const merged = new Set<string>();
  if (existing !== undefined) {
    for (const origin of existing) {
      const trimmed = origin.trim();
      if (trimmed.length > 0) merged.add(trimmed);
    }
  }
  if (incoming !== undefined) {
    for (const origin of incoming) {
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

const EMPTY_PAYLOAD: PinnedTlsStorePayload = {
  version: 1,
  pins: {},
  codeDeadlines: {},
};

export class DesktopPinnedTlsStoreError extends Schema.TaggedError<DesktopPinnedTlsStoreError>()(
  "DesktopPinnedTlsStoreError",
  {
    reason: Schema.Literals(["storage_unavailable", "load_failed", "persist_failed"]),
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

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
      /** Set `false` only when explicitly rolling back a cancelled pairing claim. */
      readonly preservePqKemRatchet?: boolean;
      /** Set `false` when rolling back so cancelled claim origins do not stick onto the baseline. */
      readonly preserveKnownOrigins?: boolean;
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
    readonly ensurePqPin: (input: {
      readonly environmentId: EnvironmentId;
      readonly fallbackEntry: StoredDesktopTlsPinEntry;
      readonly origins?: ReadonlyArray<string>;
    }) => Effect.Effect<void, DesktopPinnedTlsStoreError>;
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
    readonly hasPendingRollbacks: Effect.Effect<boolean, DesktopPinnedTlsStoreError>;
    readonly clearPendingRollback: (input: {
      readonly environmentId: EnvironmentId;
      readonly expectedClaimId?: string;
      readonly expectedPin?: string;
      readonly ratchetPq?: boolean;
      readonly origins?: ReadonlyArray<string>;
    }) => Effect.Effect<
      { readonly cleared: boolean; readonly pqKemDurable: boolean },
      DesktopPinnedTlsStoreError
    >;
    readonly stagePendingRollbackBaseline: (input: {
      readonly environmentId: EnvironmentId;
      readonly expectedClaimId: string;
      readonly baseline: StoredDesktopTlsRollbackBaseline;
    }) => Effect.Effect<void, DesktopPinnedTlsStoreError>;
    readonly updatePendingRollbackBaseline: (input: {
      readonly environmentId: EnvironmentId;
      readonly expectedClaimId?: string;
      readonly baseline: StoredDesktopTlsRollbackBaseline;
    }) => Effect.Effect<void, DesktopPinnedTlsStoreError>;
    readonly recoverPendingRollbacks: (input?: {
      readonly isSessionCommitted?: (
        environmentId: EnvironmentId,
        sessionId: AuthSessionId,
      ) => boolean;
    }) => Effect.Effect<void, DesktopPinnedTlsStoreError>;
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

  let loaded = false;
  let state: PinnedTlsStorePayload = EMPTY_PAYLOAD;

  const requireEncryptionAvailable = safeStorage.isEncryptionAvailable.pipe(
    Effect.mapError(
      (cause) =>
        new DesktopPinnedTlsStoreError({
          reason: "storage_unavailable",
          message: "Could not check OS secure storage availability for pinned TLS keys.",
          cause,
        }),
    ),
    Effect.flatMap((available) =>
      available
        ? Effect.void
        : Effect.fail(
            new DesktopPinnedTlsStoreError({
              reason: "storage_unavailable",
              message:
                "OS secure storage is unavailable; cannot read or persist pinned TLS credentials.",
            }),
          ),
    ),
  );

  const loadUnlocked: Effect.Effect<PinnedTlsStorePayload, DesktopPinnedTlsStoreError> = Effect.gen(
    function* () {
      if (loaded) return state;
      const raw = yield* fileSystem.readFileString(storePath).pipe(
        Effect.catch((error) =>
          error.reason._tag === "NotFound"
            ? Effect.succeed<string | null>(null)
            : Effect.fail(
                new DesktopPinnedTlsStoreError({
                  reason: "storage_unavailable",
                  message: "Could not read the desktop pinned TLS store.",
                  cause: error,
                }),
              ),
        ),
      );
      if (raw === null) {
        state = EMPTY_PAYLOAD;
        loaded = true;
        return state;
      }
      if (raw.trim() === "") {
        return yield* new DesktopPinnedTlsStoreError({
          reason: "load_failed",
          message: "The desktop pinned TLS store file is empty or truncated.",
        });
      }
      // Do not mark loaded or fall back to empty when secure storage is transiently unavailable or
      // decryption/decoding fails, or a later save would overwrite every stored environment on disk.
      const encryptedBytes = yield* Effect.gen(function* () {
        const envelope = yield* decodeEncryptedDocument(raw);
        return yield* Effect.fromResult(Base64.decode(envelope.encryptedPayload));
      }).pipe(
        Effect.mapError(
          (cause) =>
            new DesktopPinnedTlsStoreError({
              reason: "load_failed",
              message: "Could not decode the desktop pinned TLS store envelope.",
              cause,
            }),
        ),
      );
      yield* requireEncryptionAvailable;
      const plaintext = yield* safeStorage.decryptString(encryptedBytes).pipe(
        Effect.mapError(
          (cause) =>
            new DesktopPinnedTlsStoreError({
              reason: "storage_unavailable",
              message: "OS secure storage could not decrypt the desktop pinned TLS store.",
              cause,
            }),
        ),
      );
      const decoded = yield* decodeStorePayload(plaintext).pipe(
        Effect.mapError(
          (cause) =>
            new DesktopPinnedTlsStoreError({
              reason: "load_failed",
              message: "Could not decode the desktop pinned TLS store payload.",
              cause,
            }),
        ),
      );
      state = decoded;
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
      Effect.mapError(
        (cause) =>
          new DesktopPinnedTlsStoreError({
            reason: "persist_failed",
            message: "Could not persist the desktop pinned TLS store.",
            cause,
          }),
      ),
    );
    state = next;
    loaded = true;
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
        if (input.expectedPinKey !== undefined && existing?.pinKey !== input.expectedPinKey) {
          return false;
        }
        if (
          input.expectedSessionId !== undefined &&
          existing?.sessionId !== input.expectedSessionId
        ) {
          return false;
        }
        if (
          input.expectedCurrentPin !== undefined &&
          existing?.pin.pqKem === true &&
          !input.entry.pin.pqKem
        ) {
          // A concurrent PQ KEM ratchet engaged mid re-pin; never downgrade back to classical.
          return false;
        }
        const preserveOrigins = input.preserveKnownOrigins ?? input.preservePqKemRatchet !== false;
        const mergedOrigins = preserveOrigins
          ? mergeKnownOrigins(existing?.knownOrigins, input.entry.knownOrigins)
          : mergeKnownOrigins(undefined, input.entry.knownOrigins);
        const entry: StoredDesktopTlsPinEntry = {
          pin:
            input.preservePqKemRatchet !== false && existing?.pin.pqKem === true
              ? { ...input.entry.pin, pqKem: true }
              : input.entry.pin,
          ...(input.entry.sessionId !== undefined ? { sessionId: input.entry.sessionId } : {}),
          ...(input.entry.pinKey !== undefined ? { pinKey: input.entry.pinKey } : {}),
          ...(mergedOrigins !== undefined ? { knownOrigins: mergedOrigins } : {}),
          ...(input.entry.pendingRollback !== undefined
            ? { pendingRollback: input.entry.pendingRollback }
            : {}),
        };
        const nowMs = yield* Clock.currentTimeMillis;
        yield* persistUnlocked({
          version: 1,
          pins: { ...current.pins, [input.environmentId]: entry },
          codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
        });
        input.onPersisted?.(entry);
        return true;
      }),
    );

  const retirePinKeyAndReplacePin: DesktopPinnedTlsStore["Service"]["retirePinKeyAndReplacePin"] = (
    input,
  ) =>
    lock.withPermits(1)(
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
        const nowMs = yield* Clock.currentTimeMillis;
        yield* persistUnlocked({
          version: 1,
          pins: {
            ...current.pins,
            [input.environmentId]: {
              pin: nextPin,
              ...(retainedOrigins !== undefined ? { knownOrigins: retainedOrigins } : {}),
            },
          },
          codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
        });
        return { replaced: true, pin: nextPin };
      }),
    );

  const mergeOriginsIntoBaseline = (
    baseline: StoredDesktopTlsRollbackBaseline,
    origins: ReadonlyArray<string>,
  ): StoredDesktopTlsRollbackBaseline => {
    const merged = mergeKnownOrigins(baseline.knownOrigins, origins);
    const changed =
      merged !== undefined &&
      merged.some((origin) => baseline.knownOrigins?.includes(origin) !== true);
    return changed ? { ...baseline, knownOrigins: merged } : baseline;
  };

  const mergeOriginsIntoPendingRollback = (
    pending: StoredDesktopTlsPendingRollback,
    origins: ReadonlyArray<string>,
  ): StoredDesktopTlsPendingRollback => {
    const nextBaseline =
      pending.baseline === null ? null : mergeOriginsIntoBaseline(pending.baseline, origins);
    let stagedChanged = false;
    const nextStaged = pending.stagedBaselines?.map((item) => {
      const updated = mergeOriginsIntoBaseline(item, origins);
      if (updated !== item) stagedChanged = true;
      return updated;
    });
    if (nextBaseline === pending.baseline && !stagedChanged) {
      return pending;
    }
    return {
      ...(pending.claimId !== undefined ? { claimId: pending.claimId } : {}),
      baseline: nextBaseline,
      ...(nextStaged !== undefined ? { stagedBaselines: nextStaged } : {}),
    };
  };

  const markPqKemRatcheted: DesktopPinnedTlsStore["Service"]["markPqKemRatcheted"] = (input) =>
    lock.withPermits(1)(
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
        const nextPendingRollback =
          existing.pendingRollback !== undefined && input.origins !== undefined
            ? mergeOriginsIntoPendingRollback(existing.pendingRollback, input.origins)
            : existing.pendingRollback;
        const pendingChanged = nextPendingRollback !== existing.pendingRollback;
        if (existing.pin.pqKem && !originsChanged && !pendingChanged) {
          return true;
        }
        const nowMs = yield* Clock.currentTimeMillis;
        yield* persistUnlocked({
          version: 1,
          pins: {
            ...current.pins,
            [input.environmentId]: {
              ...existing,
              pin: existing.pin.pqKem ? existing.pin : { ...existing.pin, pqKem: true },
              ...(mergedOrigins !== undefined ? { knownOrigins: mergedOrigins } : {}),
              ...(nextPendingRollback !== undefined
                ? { pendingRollback: nextPendingRollback }
                : {}),
            },
          },
          codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
        });
        return true;
      }),
    );

  const ensurePqPin: DesktopPinnedTlsStore["Service"]["ensurePqPin"] = (input) =>
    lock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* loadUnlocked;
        const existing = current.pins[input.environmentId];
        const extraOrigins = mergeKnownOrigins(input.fallbackEntry.knownOrigins, input.origins);
        if (existing !== undefined) {
          const mergedOrigins = mergeKnownOrigins(existing.knownOrigins, extraOrigins);
          const originsChanged =
            mergedOrigins !== undefined &&
            mergedOrigins.some((origin) => existing.knownOrigins?.includes(origin) !== true);
          const nextPendingRollback =
            existing.pendingRollback !== undefined && extraOrigins !== undefined
              ? mergeOriginsIntoPendingRollback(existing.pendingRollback, extraOrigins)
              : existing.pendingRollback;
          const pendingChanged = nextPendingRollback !== existing.pendingRollback;
          if (existing.pin.pqKem && !originsChanged && !pendingChanged) {
            return;
          }
          const nowMs = yield* Clock.currentTimeMillis;
          yield* persistUnlocked({
            version: 1,
            pins: {
              ...current.pins,
              [input.environmentId]: {
                ...existing,
                pin: existing.pin.pqKem ? existing.pin : { ...existing.pin, pqKem: true },
                ...(mergedOrigins !== undefined ? { knownOrigins: mergedOrigins } : {}),
                ...(nextPendingRollback !== undefined
                  ? { pendingRollback: nextPendingRollback }
                  : {}),
              },
            },
            codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
          });
          return;
        }
        const { pendingRollback: _dropped, ...fallbackBase } = input.fallbackEntry;
        const fallbackOrigins = mergeKnownOrigins(undefined, extraOrigins);
        const nextEntry: StoredDesktopTlsPinEntry = {
          ...fallbackBase,
          pin: fallbackBase.pin.pqKem ? fallbackBase.pin : { ...fallbackBase.pin, pqKem: true },
          ...(fallbackOrigins !== undefined ? { knownOrigins: fallbackOrigins } : {}),
        };
        const nowMs = yield* Clock.currentTimeMillis;
        yield* persistUnlocked({
          version: 1,
          pins: {
            ...current.pins,
            [input.environmentId]: nextEntry,
          },
          codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
        });
      }),
    );

  const recordKnownOrigin: DesktopPinnedTlsStore["Service"]["recordKnownOrigin"] = (input) =>
    lock.withPermits(1)(
      Effect.gen(function* () {
        const origin = input.origin.trim();
        if (origin.length === 0) return;
        const current = yield* loadUnlocked;
        const existing = current.pins[input.environmentId];
        if (existing === undefined || existing.knownOrigins?.includes(origin) === true) return;
        const knownOrigins = mergeKnownOrigins(existing.knownOrigins, [origin]);
        const nowMs = yield* Clock.currentTimeMillis;
        yield* persistUnlocked({
          version: 1,
          pins: {
            ...current.pins,
            [input.environmentId]: {
              ...existing,
              ...(knownOrigins !== undefined ? { knownOrigins } : {}),
            },
          },
          codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
        });
      }),
    );

  const listEnvironmentIdsForOrigin: DesktopPinnedTlsStore["Service"]["listEnvironmentIdsForOrigin"] =
    (origin) =>
      lock.withPermits(1)(
        Effect.gen(function* () {
          const trimmed = origin.trim();
          if (trimmed.length === 0) return [];
          const current = yield* loadUnlocked;
          const ids: Array<EnvironmentId> = [];
          for (const [envId, entry] of Object.entries(current.pins)) {
            if (entry.knownOrigins?.includes(trimmed) === true) {
              ids.push(envId as EnvironmentId);
            }
          }
          return ids;
        }),
      );

  const hasOriginlessPqPin: DesktopPinnedTlsStore["Service"]["hasOriginlessPqPin"] = (isLivePq) =>
    lock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* loadUnlocked;
        for (const [envId, entry] of Object.entries(current.pins)) {
          if (
            (entry.pin.pqKem || isLivePq?.(envId as EnvironmentId) === true) &&
            (entry.knownOrigins === undefined || entry.knownOrigins.length === 0)
          ) {
            return true;
          }
        }
        return false;
      }),
    );

  const hasPendingRollbacks: DesktopPinnedTlsStore["Service"]["hasPendingRollbacks"] =
    lock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* loadUnlocked;
        for (const entry of Object.values(current.pins)) {
          if (entry.pendingRollback !== undefined) {
            return true;
          }
        }
        return false;
      }),
    );

  const matchesPendingRollbackClaim = (
    pending: StoredDesktopTlsPendingRollback,
    expectedClaimId: string | undefined,
  ): boolean =>
    expectedClaimId === undefined ||
    pending.claimId === undefined ||
    pending.claimId === expectedClaimId;

  const clearPendingRollback: DesktopPinnedTlsStore["Service"]["clearPendingRollback"] = (input) =>
    lock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* loadUnlocked;
        const existing = current.pins[input.environmentId];
        if (existing === undefined) {
          return { cleared: false, pqKemDurable: false };
        }
        if (existing.pendingRollback === undefined) {
          const allOriginsPresent =
            input.origins === undefined ||
            input.origins.every((origin) => {
              const trimmed = origin.trim();
              return trimmed.length === 0 || existing.knownOrigins?.includes(trimmed) === true;
            });
          return { cleared: false, pqKemDurable: existing.pin.pqKem && allOriginsPresent };
        }
        if (!matchesPendingRollbackClaim(existing.pendingRollback, input.expectedClaimId)) {
          return { cleared: false, pqKemDurable: false };
        }
        if (input.expectedPin !== undefined && existing.pin.pin !== input.expectedPin) {
          return { cleared: false, pqKemDurable: false };
        }
        const { pendingRollback: _dropped, ...retained } = existing;
        const mergedOrigins =
          input.ratchetPq === true
            ? mergeKnownOrigins(retained.knownOrigins, input.origins)
            : retained.knownOrigins;
        const nextEntry: StoredDesktopTlsPinEntry = {
          ...retained,
          pin:
            input.ratchetPq === true && !retained.pin.pqKem
              ? { ...retained.pin, pqKem: true }
              : retained.pin,
          ...(mergedOrigins !== undefined ? { knownOrigins: mergedOrigins } : {}),
        };
        const nowMs = yield* Clock.currentTimeMillis;
        yield* persistUnlocked({
          version: 1,
          pins: {
            ...current.pins,
            [input.environmentId]: nextEntry,
          },
          codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
        });
        return { cleared: true, pqKemDurable: nextEntry.pin.pqKem };
      }),
    );

  const stagePendingRollbackBaseline: DesktopPinnedTlsStore["Service"]["stagePendingRollbackBaseline"] =
    (input) =>
      lock.withPermits(1)(
        Effect.gen(function* () {
          const current = yield* loadUnlocked;
          const existing = current.pins[input.environmentId];
          if (existing === undefined || existing.pendingRollback === undefined) return;
          if (!matchesPendingRollbackClaim(existing.pendingRollback, input.expectedClaimId)) {
            return;
          }
          const priorBaseline = existing.pendingRollback.baseline;
          const existingStaged = existing.pendingRollback.stagedBaselines ?? [];
          const preservePq =
            input.baseline.pin.pqKem ||
            priorBaseline?.pin.pqKem === true ||
            existing.pin.pqKem ||
            existingStaged.some((item) => item.pin.pqKem);
          const stagedEntry: StoredDesktopTlsRollbackBaseline = {
            ...input.baseline,
            pin:
              preservePq && !input.baseline.pin.pqKem
                ? { ...input.baseline.pin, pqKem: true }
                : input.baseline.pin,
          };
          const filtered =
            stagedEntry.sessionId !== undefined
              ? existingStaged.filter((item) => item.sessionId !== stagedEntry.sessionId)
              : existingStaged;
          const nowMs = yield* Clock.currentTimeMillis;
          yield* persistUnlocked({
            version: 1,
            pins: {
              ...current.pins,
              [input.environmentId]: {
                ...existing,
                pendingRollback: {
                  ...existing.pendingRollback,
                  stagedBaselines: [...filtered, stagedEntry],
                },
              },
            },
            codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
          });
        }),
      );

  const updatePendingRollbackBaseline: DesktopPinnedTlsStore["Service"]["updatePendingRollbackBaseline"] =
    (input) =>
      lock.withPermits(1)(
        Effect.gen(function* () {
          const current = yield* loadUnlocked;
          const existing = current.pins[input.environmentId];
          if (existing === undefined || existing.pendingRollback === undefined) return;
          if (!matchesPendingRollbackClaim(existing.pendingRollback, input.expectedClaimId)) return;
          const priorBaseline = existing.pendingRollback.baseline;
          const existingStaged = existing.pendingRollback.stagedBaselines ?? [];
          const preservePq =
            input.baseline.pin.pqKem ||
            priorBaseline?.pin.pqKem === true ||
            existing.pin.pqKem ||
            existingStaged.some((item) => item.pin.pqKem);
          const nextBaseline: StoredDesktopTlsRollbackBaseline = {
            ...input.baseline,
            pin:
              preservePq && !input.baseline.pin.pqKem
                ? { ...input.baseline.pin, pqKem: true }
                : input.baseline.pin,
          };
          const nextPendingRollback: StoredDesktopTlsPendingRollback = {
            ...(existing.pendingRollback.claimId !== undefined
              ? { claimId: existing.pendingRollback.claimId }
              : {}),
            baseline: nextBaseline,
          };
          const nowMs = yield* Clock.currentTimeMillis;
          yield* persistUnlocked({
            version: 1,
            pins: {
              ...current.pins,
              [input.environmentId]: {
                ...existing,
                pendingRollback: nextPendingRollback,
              },
            },
            codeDeadlines: pruneDeadlines(current.codeDeadlines, nowMs),
          });
        }),
      );

  const recoverPendingRollbacks: DesktopPinnedTlsStore["Service"]["recoverPendingRollbacks"] = (
    input,
  ) =>
    lock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* loadUnlocked;
        let changed = false;
        const nextPins: Record<string, StoredDesktopTlsPinEntry> = { ...current.pins };
        const isCommitted = input?.isSessionCommitted;
        for (const [envIdKey, entry] of Object.entries(current.pins)) {
          if (entry.pendingRollback === undefined) continue;
          changed = true;
          const envId = envIdKey as EnvironmentId;
          const pending = entry.pendingRollback;
          const anyPendingPq =
            entry.pin.pqKem ||
            pending.baseline?.pin.pqKem === true ||
            (pending.stagedBaselines?.some((item) => item.pin.pqKem) ?? false);
          const allPendingOrigins = anyPendingPq
            ? mergeKnownOrigins(
                mergeKnownOrigins(entry.knownOrigins, pending.baseline?.knownOrigins),
                pending.stagedBaselines?.flatMap((item) => item.knownOrigins ?? []),
              )
            : undefined;

          // Case 1: Top entry was already committed to the connection catalog before crash -> retain it.
          if (entry.sessionId !== undefined && isCommitted?.(envId, entry.sessionId) === true) {
            const { pendingRollback: _dropped, ...retained } = entry;
            nextPins[envIdKey] = {
              ...retained,
              pin:
                anyPendingPq && !retained.pin.pqKem
                  ? { ...retained.pin, pqKem: true }
                  : retained.pin,
              ...(anyPendingPq && allPendingOrigins !== undefined
                ? { knownOrigins: allPendingOrigins }
                : {}),
            };
            continue;
          }

          // Case 2: A staged sibling baseline was committed to the catalog before crash -> restore newest match.
          let matchedStaged: StoredDesktopTlsRollbackBaseline | undefined;
          if (pending.stagedBaselines !== undefined && isCommitted !== undefined) {
            for (let i = pending.stagedBaselines.length - 1; i >= 0; i -= 1) {
              const candidate = pending.stagedBaselines[i];
              if (
                candidate !== undefined &&
                candidate.sessionId !== undefined &&
                isCommitted(envId, candidate.sessionId)
              ) {
                matchedStaged = candidate;
                break;
              }
            }
          }
          if (matchedStaged !== undefined) {
            const restoredPin: StoredTlsPin =
              anyPendingPq && !matchedStaged.pin.pqKem
                ? { ...matchedStaged.pin, pqKem: true }
                : matchedStaged.pin;
            const restoredOrigins = anyPendingPq
              ? allPendingOrigins
              : mergeKnownOrigins(undefined, matchedStaged.knownOrigins);
            nextPins[envIdKey] = {
              pin: restoredPin,
              ...(matchedStaged.sessionId !== undefined
                ? { sessionId: matchedStaged.sessionId }
                : {}),
              ...(matchedStaged.pinKey !== undefined ? { pinKey: matchedStaged.pinKey } : {}),
              ...(restoredOrigins !== undefined ? { knownOrigins: restoredOrigins } : {}),
            };
            continue;
          }

          // Case 3: Neither top entry nor any staged sibling was committed -> roll back to baseline or delete.
          const baseline = pending.baseline;
          if (baseline === null) {
            delete nextPins[envIdKey];
          } else {
            const restoredPin: StoredTlsPin =
              anyPendingPq && !baseline.pin.pqKem ? { ...baseline.pin, pqKem: true } : baseline.pin;
            const restoredOrigins = anyPendingPq
              ? allPendingOrigins
              : mergeKnownOrigins(undefined, baseline.knownOrigins);
            nextPins[envIdKey] = {
              pin: restoredPin,
              ...(baseline.sessionId !== undefined ? { sessionId: baseline.sessionId } : {}),
              ...(baseline.pinKey !== undefined ? { pinKey: baseline.pinKey } : {}),
              ...(restoredOrigins !== undefined ? { knownOrigins: restoredOrigins } : {}),
            };
          }
        }
        if (!changed) return;
        const nowMs = yield* Clock.currentTimeMillis;
        yield* persistUnlocked({
          version: 1,
          pins: nextPins,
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
    ensurePqPin,
    recordKnownOrigin,
    listEnvironmentIdsForOrigin,
    hasOriginlessPqPin,
    hasPendingRollbacks,
    clearPendingRollback,
    stagePendingRollbackBaseline,
    updatePendingRollbackBaseline,
    recoverPendingRollbacks,
    deletePin,
    checkAndStartCodeDeadline,
    assertWithinCodeDeadline,
  });
});

export const layer = Layer.effect(DesktopPinnedTlsStore, make);
