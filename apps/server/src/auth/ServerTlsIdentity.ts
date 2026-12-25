// oxlint-disable effecttsgo/node-builtin-import -- TLS session ticket keys use node:crypto.
import type { ServerTlsPinInfo, TlsIdentityAlgorithm } from "@t3tools/contracts/auth";
import { computeCertPin, encodeCertPem, extractCertSpkiAlgorithm } from "@t3tools/shared/keyPin";
import {
  detectNodeTlsCapabilities,
  PREFERRED_TLS13_CIPHERS,
} from "@t3tools/shared/pinnedTlsClient";
import {
  encodePkcs8PrivateKeyPem,
  generateSelfSignedTlsIdentity,
} from "@t3tools/shared/selfSignedCert";
import * as Base64 from "effect/encoding/Base64";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as NodeCrypto from "node:crypto";
import type * as NodeTls from "node:tls";

import * as ServerSecretStore from "./ServerSecretStore.ts";

const TLS_IDENTITY_MLDSA65_SECRET_NAME = "tls-identity-mldsa65";
const TLS_IDENTITY_P256_SECRET_NAME = "tls-identity-p256";

const StoredTlsIdentityMaterial = Schema.Struct({
  v: Schema.Literal(1),
  alg: Schema.Literals(["ml-dsa-65", "p256"]),
  privateKeyDerBase64: Schema.String,
  certDerBase64: Schema.String,
});
type StoredTlsIdentityMaterial = typeof StoredTlsIdentityMaterial.Type;

const decodeStoredMaterial = Schema.decodeUnknownOption(
  Schema.fromJsonString(StoredTlsIdentityMaterial),
);

export interface PublicTlsIdentity {
  readonly alg: TlsIdentityAlgorithm;
  readonly certDer: Uint8Array;
  readonly certPem: string;
  readonly pin: string;
}

export interface LoadedTlsIdentity extends PublicTlsIdentity {
  readonly privateKeyDer: Uint8Array;
  readonly privateKeyPem: string;
}

export class ServerTlsIdentityLoadError extends Schema.TaggedError<ServerTlsIdentityLoadError>()(
  "ServerTlsIdentityLoadError",
  {
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

export class ServerTlsIdentity extends Context.Service<
  ServerTlsIdentity,
  {
    /** Canonical sorted list of TLS identity algorithms active on this server's tls.Server. */
    readonly algorithms: ReadonlyArray<TlsIdentityAlgorithm>;
    /** Active certificate pins matching `algorithms`, reported alongside directEndpoints. */
    readonly pins: ReadonlyArray<ServerTlsPinInfo>;
    /** Active public TLS identities matching `algorithms` (highest priority first, no private keys). */
    readonly identities: ReadonlyArray<PublicTlsIdentity>;
    /** Ready-to-use TLS 1.3 options (including ephemeral STEKs) for the connection sniffer. */
    readonly tlsOptions: NodeTls.TlsOptions;
  }
>()("t3/auth/ServerTlsIdentity") {}

function secretNameForAlgorithm(alg: TlsIdentityAlgorithm): string {
  return alg === "ml-dsa-65" ? TLS_IDENTITY_MLDSA65_SECRET_NAME : TLS_IDENTITY_P256_SECRET_NAME;
}

function encodeIdentityMaterial(identity: LoadedTlsIdentity): Uint8Array {
  const payload: StoredTlsIdentityMaterial = {
    v: 1,
    alg: identity.alg,
    privateKeyDerBase64: Base64.encode(identity.privateKeyDer),
    certDerBase64: Base64.encode(identity.certDer),
  };
  return new TextEncoder().encode(JSON.stringify(payload));
}

function parseIdentityMaterial(
  alg: TlsIdentityAlgorithm,
  bytes: Uint8Array,
): LoadedTlsIdentity | undefined {
  const text = new TextDecoder().decode(bytes);
  const decoded = decodeStoredMaterial(text);
  if (Option.isNone(decoded) || decoded.value.alg !== alg) return undefined;
  const privateKeyDerResult = Base64.decode(decoded.value.privateKeyDerBase64);
  const certDerResult = Base64.decode(decoded.value.certDerBase64);
  if (Result.isFailure(privateKeyDerResult) || Result.isFailure(certDerResult)) return undefined;
  const certDer = certDerResult.success;
  const privateKeyDer = privateKeyDerResult.success;
  if (extractCertSpkiAlgorithm(certDer) !== alg) return undefined;
  return {
    alg,
    privateKeyDer,
    privateKeyPem: encodePkcs8PrivateKeyPem(privateKeyDer),
    certDer,
    certPem: encodeCertPem(certDer),
    pin: computeCertPin(certDer),
  };
}

function createIdentityMaterial(alg: TlsIdentityAlgorithm): LoadedTlsIdentity {
  const generated = generateSelfSignedTlsIdentity(alg);
  return {
    alg,
    privateKeyDer: generated.privateKeyDer,
    privateKeyPem: generated.privateKeyPem,
    certDer: generated.certDer,
    certPem: generated.certPem,
    pin: computeCertPin(generated.certDer),
  };
}

/**
 * Reads an existing persisted TLS identity from the secret store without generating or modifying it.
 */
export const readStoredTlsIdentity = Effect.fn("ServerTlsIdentity.readStoredTlsIdentity")(
  function* (alg: TlsIdentityAlgorithm) {
    const secretStore = yield* ServerSecretStore.ServerSecretStore;
    const existing = yield* secretStore.get(secretNameForAlgorithm(alg)).pipe(
      Effect.mapError(
        (cause) =>
          new ServerTlsIdentityLoadError({
            message: `Failed to read ${alg} TLS identity from secret store.`,
            cause,
          }),
      ),
    );
    if (Option.isNone(existing)) return Option.none<LoadedTlsIdentity>();
    return Option.fromNullishOr(parseIdentityMaterial(alg, existing.value));
  },
);

const loadOrCreateIdentity = Effect.fn("ServerTlsIdentity.loadOrCreateIdentity")(function* (
  alg: TlsIdentityAlgorithm,
) {
  const secretStore = yield* ServerSecretStore.ServerSecretStore;
  const secretName = secretNameForAlgorithm(alg);
  const existing = yield* secretStore.get(secretName).pipe(
    Effect.mapError(
      (cause) =>
        new ServerTlsIdentityLoadError({
          message: `Failed to read ${alg} TLS identity from secret store.`,
          cause,
        }),
    ),
  );
  if (Option.isSome(existing)) {
    const parsed = parseIdentityMaterial(alg, existing.value);
    if (parsed !== undefined) {
      return parsed;
    }
  }

  const created = yield* Effect.try({
    try: () => createIdentityMaterial(alg),
    catch: (cause) =>
      new ServerTlsIdentityLoadError({
        message: `Failed to generate ${alg} TLS identity.`,
        cause,
      }),
  });
  const encoded = encodeIdentityMaterial(created);

  const createdAtomically = yield* secretStore.create(secretName, encoded).pipe(
    Effect.as(true),
    Effect.catchIf(ServerSecretStore.isSecretAlreadyExistsError, () => Effect.succeed(false)),
    Effect.mapError(
      (cause) =>
        new ServerTlsIdentityLoadError({
          message: `Failed to store ${alg} TLS identity.`,
          cause,
        }),
    ),
  );
  if (createdAtomically) return created;

  // Another process won creation; reload its copy, or overwrite if corrupted.
  const raced = yield* secretStore.get(secretName).pipe(
    Effect.mapError(
      (cause) =>
        new ServerTlsIdentityLoadError({
          message: `Failed to reload ${alg} TLS identity.`,
          cause,
        }),
    ),
  );
  if (Option.isSome(raced)) {
    const parsed = parseIdentityMaterial(alg, raced.value);
    if (parsed !== undefined) return parsed;
  }

  yield* secretStore.set(secretName, encoded).pipe(
    Effect.mapError(
      (cause) =>
        new ServerTlsIdentityLoadError({
          message: `Failed to repair ${alg} TLS identity.`,
          cause,
        }),
    ),
  );
  return created;
});

/**
 * Replaces both ML-DSA-65 and P-256 TLS identity key pairs and certificates in the secret store.
 * Called during offline recovery (`t3 auth recover`).
 */
export const rotateServerTlsIdentities = Effect.fn("ServerTlsIdentity.rotate")(
  function* (options?: { readonly allowMlDsa?: boolean }) {
    const secretStore = yield* ServerSecretStore.ServerSecretStore;
    const p256 = yield* Effect.try({
      try: () => createIdentityMaterial("p256"),
      catch: (cause) =>
        new ServerTlsIdentityLoadError({
          message: "Failed to generate replacement P-256 TLS identity.",
          cause,
        }),
    });
    yield* secretStore.set(TLS_IDENTITY_P256_SECRET_NAME, encodeIdentityMaterial(p256)).pipe(
      Effect.mapError(
        (cause) =>
          new ServerTlsIdentityLoadError({
            message: "Failed to persist replacement P-256 TLS identity.",
            cause,
          }),
      ),
    );

    // Keep seed-only ML-DSA-65 rotated even on BoringSSL where keygen works before TLS cert loading.
    const mldsa =
      options?.allowMlDsa === false
        ? Option.none<LoadedTlsIdentity>()
        : yield* Effect.try({
            try: () => createIdentityMaterial("ml-dsa-65"),
            catch: () => "mldsa-unavailable" as const,
          }).pipe(Effect.option);
    if (Option.isSome(mldsa)) {
      yield* secretStore
        .set(TLS_IDENTITY_MLDSA65_SECRET_NAME, encodeIdentityMaterial(mldsa.value))
        .pipe(
          Effect.mapError(
            (cause) =>
              new ServerTlsIdentityLoadError({
                message: "Failed to persist replacement ML-DSA-65 TLS identity.",
                cause,
              }),
          ),
        );
    } else {
      yield* secretStore.remove(TLS_IDENTITY_MLDSA65_SECRET_NAME).pipe(
        Effect.mapError(
          (cause) =>
            new ServerTlsIdentityLoadError({
              message: "Failed to remove previous ML-DSA-65 TLS identity.",
              cause,
            }),
        ),
      );
    }

    return {
      p256Pin: p256.pin,
      ...(Option.isSome(mldsa) ? { mlDsa65Pin: mldsa.value.pin } : {}),
    };
  },
);

const SERVER_TLS_HANDSHAKE_TIMEOUT_MS = 10_000;

function buildServerTlsOptions(
  identities: ReadonlyArray<LoadedTlsIdentity>,
  ecdhCurve: string,
): NodeTls.TlsOptions {
  return {
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
    handshakeTimeout: SERVER_TLS_HANDSHAKE_TIMEOUT_MS,
    ecdhCurve,
    ciphers: PREFERRED_TLS13_CIPHERS,
    cert: identities.map((identity) => identity.certPem),
    key: identities.map((identity) => identity.privateKeyPem),
    // Ephemeral in-memory session ticket encryption keys; never persisted to disk.
    ticketKeys: NodeCrypto.randomBytes(48),
  };
}

/** @public */
export const make = Effect.gen(function* () {
  const capabilities = detectNodeTlsCapabilities();
  if (capabilities.ecdhCurve === undefined) {
    return yield* new ServerTlsIdentityLoadError({
      message: "This runtime does not support hybrid post-quantum TLS key exchange.",
    });
  }
  const p256 = yield* loadOrCreateIdentity("p256");

  // Always prepare/persist the seed-only ML-DSA-65 identity if keygen succeeds so BoringSSL hosts
  // retain a stable identity ready for future Electron upgrades, but load it on tls.Server only
  // when the runtime supports dual-certificate `[ml-dsa-65, p256]` TLS servers (OpenSSL 3.5+).
  const mldsa = yield* loadOrCreateIdentity("ml-dsa-65").pipe(
    Effect.asSome,
    Effect.catch((error) =>
      capabilities.supportsDualCertMlDsaServer
        ? Effect.fail(error)
        : Effect.logDebug("ML-DSA-65 keypair unavailable on this runtime; using P-256 only", {
            cause: error,
          }).pipe(Effect.as(Option.none<LoadedTlsIdentity>())),
    ),
  );

  const activeIdentities: ReadonlyArray<LoadedTlsIdentity> =
    capabilities.supportsDualCertMlDsaServer && Option.isSome(mldsa) ? [mldsa.value, p256] : [p256];

  const algorithms = activeIdentities.map((identity) => identity.alg);
  const pins: ReadonlyArray<ServerTlsPinInfo> = activeIdentities.map((identity) => ({
    alg: identity.alg,
    pin: identity.pin,
  }));
  const identities: ReadonlyArray<PublicTlsIdentity> = activeIdentities.map(
    ({ alg, certDer, certPem, pin }) => ({ alg, certDer, certPem, pin }),
  );
  const tlsOptions = buildServerTlsOptions(activeIdentities, capabilities.ecdhCurve);

  return ServerTlsIdentity.of({
    algorithms,
    pins,
    identities,
    tlsOptions,
  });
});

export const layer = Layer.effect(ServerTlsIdentity, make);
