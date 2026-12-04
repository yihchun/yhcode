import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";

import * as ServerConfig from "../config.ts";
import * as ProcessRunner from "../processRunner.ts";
import * as ServerOwnership from "../serverOwnership.ts";
import { clearPersistedServerRuntimeState } from "../serverRuntimeState.ts";
import * as PairingGrantStore from "./PairingGrantStore.ts";
import * as ServerSecretStore from "./ServerSecretStore.ts";
import * as ServerTlsIdentity from "./ServerTlsIdentity.ts";
import * as SessionStore from "./SessionStore.ts";

export interface OfflineRecoveryResult {
  readonly revokedPairingLinks: number;
  readonly rotatedSigningSecret: true;
  readonly p256Pin: string;
  readonly mlDsa65Pin?: string;
}

export class ServerOfflineRecoveryError extends Schema.TaggedError<ServerOfflineRecoveryError>()(
  "ServerOfflineRecoveryError",
  {
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

/**
 * Offline key compromise recovery: requires the server to be stopped (enforced by the server
 * ownership lock), revokes every outstanding pairing code, replaces the session signing secret
 * (invalidating all tokens and derived pin keys), and rotates both ML-DSA-65 and P-256 TLS
 * identities while leaving the T3 Connect link and peer-link secrets intact.
 */
export const recoverOffline = Effect.fn("ServerRecovery.recoverOffline")(function* () {
  const config = yield* ServerConfig.ServerConfig;
  const random = yield* SecureRandom.SecureRandom;
  const secretStore = yield* ServerSecretStore.ServerSecretStore;
  const pairingGrants = yield* PairingGrantStore.PairingGrantStore;

  return yield* ServerOwnership.acquireServerOwnership(config.serverRuntimeStatePath).pipe(
    Effect.provide(ProcessRunner.layer),
    Effect.andThen(
      Effect.gen(function* () {
        const revokedPairingLinks = yield* pairingGrants.revokeAllActive().pipe(
          Effect.mapError(
            (cause) =>
              new ServerOfflineRecoveryError({
                message: "Failed to revoke outstanding pairing links during recovery.",
                cause,
              }),
          ),
        );

        const freshSigningSecret = yield* random.randomBytes(32).pipe(
          Effect.mapError(
            (cause) =>
              new ServerOfflineRecoveryError({
                message: "Failed to generate a replacement signing secret.",
                cause,
              }),
          ),
        );
        yield* secretStore.set(SessionStore.SIGNING_SECRET_NAME, freshSigningSecret).pipe(
          Effect.mapError(
            (cause) =>
              new ServerOfflineRecoveryError({
                message: "Failed to persist the replacement signing secret.",
                cause,
              }),
          ),
        );

        const rotatedTls = yield* ServerTlsIdentity.rotateServerTlsIdentities().pipe(
          Effect.mapError(
            (cause) =>
              new ServerOfflineRecoveryError({
                message: cause.message,
                cause,
              }),
          ),
        );

        yield* clearPersistedServerRuntimeState(config.serverRuntimeStatePath);

        return {
          revokedPairingLinks,
          rotatedSigningSecret: true as const,
          ...rotatedTls,
        } satisfies OfflineRecoveryResult;
      }),
    ),
    Effect.scoped,
  );
});
