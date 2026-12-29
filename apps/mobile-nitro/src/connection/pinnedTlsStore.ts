import {
  AuthSessionId,
  EnvironmentId,
  TrimmedNonEmptyString,
} from "@t3tools/contracts/baseSchemas";
import { TlsIdentityAlgorithm } from "@t3tools/contracts/auth";
import {
  hashPairingCodeForDeadline,
  isAlgorithmDowngrade,
  KEY_PIN_CODE_DEADLINE_MS,
  type StoredTlsPin,
} from "@t3tools/shared/keyPin";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";

const STORE_KEY = "yhcode.pinned-tls-pins.v1";

const StoredPinSchema = Schema.Struct({
  certDerBase64: TrimmedNonEmptyString,
  alg: TlsIdentityAlgorithm,
  pin: TrimmedNonEmptyString,
});

const StoredMobileTlsPinEntrySchema = Schema.Struct({
  pin: StoredPinSchema,
  sessionId: Schema.optionalKey(AuthSessionId),
  pinKey: Schema.optionalKey(TrimmedNonEmptyString),
});

export interface StoredMobileTlsPinEntry {
  readonly pin: StoredTlsPin;
  readonly sessionId?: AuthSessionId;
  readonly pinKey?: string;
}

const PinnedTlsStorePayloadSchema = Schema.Struct({
  version: Schema.Literal(1),
  pins: Schema.Record(Schema.String, StoredMobileTlsPinEntrySchema),
  codeDeadlines: Schema.Record(Schema.String, Schema.Number),
});
type PinnedTlsStorePayload = typeof PinnedTlsStorePayloadSchema.Type;

const decodeStorePayload = Schema.decodeEffect(Schema.fromJsonString(PinnedTlsStorePayloadSchema));
const encodeStorePayload = Schema.encodeEffect(Schema.fromJsonString(PinnedTlsStorePayloadSchema));
const EMPTY_PAYLOAD: PinnedTlsStorePayload = { version: 1, pins: {}, codeDeadlines: {} };

export class MobilePinnedTlsStoreError extends Schema.TaggedError<MobilePinnedTlsStoreError>()(
  "MobilePinnedTlsStoreError",
  {
    reason: Schema.Literals([
      "storage_unavailable",
      "load_failed",
      "persist_failed",
      "code_deadline_expired",
    ]),
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

const storeError = (
  reason: MobilePinnedTlsStoreError["reason"],
  message: string,
  cause?: unknown,
) => new MobilePinnedTlsStoreError({ reason, message, ...(cause !== undefined ? { cause } : {}) });

const isMobilePinnedTlsStoreError = Schema.is(MobilePinnedTlsStoreError);

export interface SecureKeyValueStorage {
  readonly getItem: (key: string) => string | undefined;
  readonly setItem: (key: string, value: string) => void;
  readonly removeItem: (key: string) => void;
}

export { hashPairingCodeForDeadline };

export interface MobilePinnedTlsStore {
  readonly getPin: (
    environmentId: EnvironmentId,
  ) => Effect.Effect<Option.Option<StoredMobileTlsPinEntry>, MobilePinnedTlsStoreError>;
  readonly savePin: (input: {
    readonly environmentId: EnvironmentId;
    readonly entry: StoredMobileTlsPinEntry;
    readonly expectedCurrentPin?: string;
    readonly expectedPinKey?: string;
    readonly expectedSessionId?: AuthSessionId;
  }) => Effect.Effect<boolean, MobilePinnedTlsStoreError>;
  readonly retirePinKeyAndReplacePin: (input: {
    readonly environmentId: EnvironmentId;
    readonly pin: StoredTlsPin;
  }) => Effect.Effect<
    { readonly replaced: boolean; readonly pin: StoredTlsPin },
    MobilePinnedTlsStoreError
  >;
  readonly deletePin: (
    environmentId: EnvironmentId,
  ) => Effect.Effect<void, MobilePinnedTlsStoreError>;
  readonly checkAndStartCodeDeadline: (
    codeHash: string,
  ) => Effect.Effect<void, MobilePinnedTlsStoreError>;
  readonly assertWithinCodeDeadline: (
    codeHash: string,
  ) => Effect.Effect<void, MobilePinnedTlsStoreError>;
}

export function createMobilePinnedTlsStore(storage: SecureKeyValueStorage): MobilePinnedTlsStore {
  const lock = Semaphore.makeUnsafe(1);
  const withLock = lock.withPermits(1);
  let loaded = false;
  let state: PinnedTlsStorePayload = EMPTY_PAYLOAD;

  const loadUnlocked: Effect.Effect<PinnedTlsStorePayload, MobilePinnedTlsStoreError> = Effect.gen(
    function* () {
      if (loaded) return state;
      const raw = yield* Effect.try({
        try: () => storage.getItem(STORE_KEY),
        catch: (cause) =>
          storeError(
            "storage_unavailable",
            "Could not read the mobile pinned TLS store from Keychain.",
            cause,
          ),
      });
      if (raw === undefined) {
        state = EMPTY_PAYLOAD;
        loaded = true;
        return state;
      }
      if (raw.trim() === "") {
        return yield* storeError(
          "load_failed",
          "The mobile pinned TLS store entry is empty or truncated.",
        );
      }
      state = yield* decodeStorePayload(raw).pipe(
        Effect.mapError((cause) =>
          storeError("load_failed", "Could not decode the mobile pinned TLS store payload.", cause),
        ),
      );
      loaded = true;
      return state;
    },
  );

  const persistUnlocked = (
    next: PinnedTlsStorePayload,
  ): Effect.Effect<void, MobilePinnedTlsStoreError> =>
    encodeStorePayload(next).pipe(
      Effect.flatMap((encoded) =>
        Effect.try({
          try: () => {
            storage.setItem(STORE_KEY, encoded);
          },
          catch: (cause) =>
            storeError(
              "persist_failed",
              "Could not persist the mobile pinned TLS store to Keychain.",
              cause,
            ),
        }),
      ),
      Effect.mapError((cause) =>
        isMobilePinnedTlsStoreError(cause)
          ? cause
          : storeError(
              "persist_failed",
              "Could not encode the mobile pinned TLS store payload.",
              cause,
            ),
      ),
      Effect.tap(() =>
        Effect.sync(() => {
          state = next;
          loaded = true;
        }),
      ),
    );

  const pruneDeadlines = (deadlines: Record<string, number>, nowMs: number) =>
    Object.fromEntries(
      Object.entries(deadlines).filter(
        ([, startedAt]) => nowMs - startedAt <= KEY_PIN_CODE_DEADLINE_MS * 2,
      ),
    );

  return {
    getPin: (environmentId) =>
      withLock(
        Effect.gen(function* () {
          const current = yield* loadUnlocked;
          return Option.fromNullishOr(current.pins[environmentId]);
        }),
      ),

    savePin: (input) =>
      withLock(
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
            existing !== undefined &&
            isAlgorithmDowngrade(existing.pin.alg, input.entry.pin.alg)
          ) {
            return false;
          }
          const next: PinnedTlsStorePayload = {
            ...current,
            pins: {
              ...current.pins,
              [input.environmentId]: input.entry,
            },
          };
          yield* persistUnlocked(next);
          return true;
        }),
      ),

    retirePinKeyAndReplacePin: (input) =>
      withLock(
        Effect.gen(function* () {
          const current = yield* loadUnlocked;
          const existing = current.pins[input.environmentId];
          if (existing !== undefined && isAlgorithmDowngrade(existing.pin.alg, input.pin.alg)) {
            return { replaced: false, pin: existing.pin };
          }
          const changed = existing?.pin.pin !== input.pin.pin || existing?.pinKey !== undefined;
          const next: PinnedTlsStorePayload = {
            ...current,
            pins: {
              ...current.pins,
              // Drop `pinKey` and `sessionId` when replacing a pin over trusted HTTPS so a
              // previously leaked `pinKey` cannot move this device back to an attacker key.
              [input.environmentId]: { pin: input.pin },
            },
          };
          if (changed) {
            yield* persistUnlocked(next);
          }
          return { replaced: existing?.pin.pin !== input.pin.pin, pin: input.pin };
        }),
      ),

    deletePin: (environmentId) =>
      withLock(
        Effect.gen(function* () {
          const loadedRes = yield* Effect.result(loadUnlocked);
          if (Result.isFailure(loadedRes)) {
            if (loadedRes.failure.reason !== "load_failed") {
              return yield* loadedRes.failure;
            }
            // Recover from a corrupt/truncated Keychain entry so forgetEnvironment can unwedge it.
            yield* Effect.try({
              try: () => storage.removeItem(STORE_KEY),
              catch: (cause) =>
                storeError(
                  "persist_failed",
                  "Could not clear corrupt mobile pinned TLS store from Keychain.",
                  cause,
                ),
            });
            state = EMPTY_PAYLOAD;
            loaded = true;
            return;
          }
          const current = loadedRes.success;
          if (!(environmentId in current.pins)) return;
          const nextPins = { ...current.pins };
          delete nextPins[environmentId];
          yield* persistUnlocked({ ...current, pins: nextPins });
        }),
      ),

    checkAndStartCodeDeadline: (codeHash) =>
      withLock(
        Effect.gen(function* () {
          const current = yield* loadUnlocked;
          const nowMs = yield* Clock.currentTimeMillis;
          const existingStart = current.codeDeadlines[codeHash];
          if (existingStart !== undefined) {
            if (nowMs - existingStart > KEY_PIN_CODE_DEADLINE_MS) {
              return yield* storeError(
                "code_deadline_expired",
                "This pairing code's 15-minute verification window has expired. Generate a new pairing link.",
              );
            }
            return;
          }
          const next: PinnedTlsStorePayload = {
            ...current,
            codeDeadlines: {
              ...pruneDeadlines(current.codeDeadlines, nowMs),
              [codeHash]: nowMs,
            },
          };
          yield* persistUnlocked(next);
        }),
      ),

    assertWithinCodeDeadline: (codeHash) =>
      withLock(
        Effect.gen(function* () {
          const current = yield* loadUnlocked;
          const nowMs = yield* Clock.currentTimeMillis;
          const startedAt = current.codeDeadlines[codeHash];
          if (startedAt === undefined || nowMs - startedAt > KEY_PIN_CODE_DEADLINE_MS) {
            return yield* storeError(
              "code_deadline_expired",
              "This pairing code's 15-minute verification window has expired. Generate a new pairing link.",
            );
          }
        }),
      ),
  };
}
