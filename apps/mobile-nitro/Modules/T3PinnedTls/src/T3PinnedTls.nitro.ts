import { Android, iOS, type HybridObject } from "nitro-core";

export * from "#nitro/T3PinnedTls";

export interface PinnedTlsCapabilities {
  /** True when bundled OpenSSL 3.5+ with hybrid PQ KEM support is linked into this build. */
  readonly available: boolean;
  /** Supported TLS identity algorithms in preference order (e.g. `["ml-dsa-65", "p256"]`). */
  readonly supportedAlgorithms: string[];
  readonly opensslVersion: string;
}

export interface KeyPinProbeResponse {
  /** HTTP status code, or 0 when TLS/network failed before an HTTP response arrived. */
  readonly status: number;
  readonly body: string;
  /** Exact negotiated peer leaf certificate DER (base64), empty if TLS handshake failed. */
  readonly certDerBase64: string;
  /** Negotiated TLS 1.3 key exchange group name (e.g. `X25519MLKEM768`), or empty. */
  readonly kemGroup: string;
  /** Structured failure reason when `status === 0`, or empty string on HTTP response. */
  readonly errorReason: string;
  readonly errorMessage: string;
}

export interface StartForwarderResult {
  /** Bound `127.0.0.1` ephemeral port (> 0 on success, 0 on error). */
  readonly port: number;
  readonly errorReason: string;
  readonly errorMessage: string;
}

/**
 * Bundled OpenSSL 3.5+ pinned post-quantum TLS 1.3 client and in-process loopback forwarder.
 * Supports ML-DSA-65 + P-256 identity verification and mandatory hybrid PQ KEM on iOS 17+.
 */
@iOS({
  language: "c++",
  implementation: { include: '"HybridT3PinnedTls.hpp"', className: "HybridT3PinnedTls" },
})
@Android({
  language: "c++",
  implementation: { include: '"HybridT3PinnedTls.hpp"', className: "HybridT3PinnedTls" },
})
export declare class T3PinnedTls extends HybridObject {
  public constructor();

  getCapabilities(): PinnedTlsCapabilities;

  /**
   * Opens a fresh, unresumed hybrid-PQ TLS 1.3 connection to `host:port` and posts
   * `requestJson` to `/api/auth/key-pin`. When `expectedCertDerBase64` is non-empty,
   * requires an exact leaf certificate DER match before sending any HTTP bytes.
   */
  probeKeyPin(
    host: string,
    port: number,
    requestJson: string,
    expectedCertDerBase64: string,
    timeoutMs: number,
  ): Promise<KeyPinProbeResponse>;

  /**
   * Starts a per-pin isolated `127.0.0.1` loopback TCP forwarder to `host:port` over
   * hybrid-PQ TLS 1.3 pinned to `certDerBase64`. Replaces any prior forwarder with `forwardId`.
   */
  startForwarder(
    forwardId: string,
    host: string,
    port: number,
    certDerBase64: string,
    timeoutMs: number,
  ): Promise<StartForwarderResult>;

  /** Returns true if `forwardId`'s loopback listener socket is still bound and accepting. */
  isForwarderAlive(forwardId: string): boolean;

  /**
   * Returns true (and atomically clears the flag) if `forwardId` rejected a peer certificate
   * mismatch since the previous check, signaling a possible server certificate rotation.
   */
  consumeCertRejected(forwardId: string): boolean;

  /** Closes `forwardId`'s listener, tears down active sockets, and discards its TLS session cache. */
  stopForwarder(forwardId: string): void;

  /** Stops all active forwarders and clears every per-pin TLS session cache. */
  stopAllForwarders(): void;
}
