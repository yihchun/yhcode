# YHcode Security

This file documents the security boundaries, trust assumptions, and enforcement
points specific to **YHcode** (this fork). Upstream T3 Code’s threat model,
principals, and audit rules remain in [SECURITY.md](./SECURITY.md).

Fork-specific internal security docs live under `docs/internals/_-NN_*.md`
(negative numbers prefixed with `_`) so they stay isolated from upstream’s
numbered docs (`00_`–`17_`+).

## Fork security deltas

- **Pinned post-quantum TLS for direct `http://` connections.** Upgraded
  desktop, CLI, and server-to-server peer-link clients automatically wrap direct
  `http://` routes in TLS 1.3 with hybrid post-quantum key exchange
  (`X25519MLKEM768` preferred), self-signed server identity certificates
  (`ML-DSA-65` + `P-256` on OpenSSL 3.5+, `P-256` on Electron/BoringSSL), and
  `POST /api/auth/key-pin` MAC authentication. See
  [Pinned TLS for direct connections](./docs/internals/_-01_pinned-tls.md) and
  its Tamarin proofs in
  [`docs/internals/_-01_pinned-tls/`](./docs/internals/_-01_pinned-tls/).
- **Plain HTTP boundary (replaces the plain-HTTP bullet in `SECURITY.md`).**
  Plain HTTP on a LAN or tailnet is accepted only when a client cannot pin TLS
  (browsers, and mobile until native pinning lands), for pre-upgrade unpinned
  pairings until they upgrade, or when a user explicitly opts into a legacy
  12-character peer (`--allow-plaintext`). Once a client pairs with a 20- or
  28-character code or pins an environment, credentials never travel over plain
  HTTP to direct routes.
- **T3 Connect disabled.** T3 Connect, Clerk cloud authentication, hosted relay
  tunnels, and Connect-backed guest links are disabled across the server, CLI,
  web, desktop, and mobile apps
  ([`managedLimits.ts`](./apps/server/src/policy/managedLimits.ts),
  [`publicConfig.ts`](./apps/server/src/cloud/publicConfig.ts)).
- **Telemetry disabled by default.** Upstream analytics endpoints and keys are
  removed and telemetry defaults to off
  ([`AnalyticsService.ts`](./apps/server/src/telemetry/AnalyticsService.ts)).

## Additional boundaries (fork-specific)

In addition to the boundaries in [SECURITY.md](./SECURITY.md#a-real-finding-crosses-one-of-these),
a real finding in YHcode crosses one of these:

1. **Pin or downgrade escape.** Sending credentials or a 20-/28-character
   pairing code in clear over a direct route; silently downgrading an
   `ml-dsa-65` pin back to `p256`; accepting classical-only ECDHE after the
   per-environment hybrid PQ KEM ratchet has engaged; or answering
   `POST /api/auth/key-pin` on a non-direct or resumed TLS socket.
2. **Pin-key or TLS ticket isolation failure.** Returning `pinKey` outside a
   direct TLS pairing response; keeping `pinKey` across a trusted `https://`
   pin replacement or re-pairing; resuming a TLS session ticket across pins or
   across a classical-to-PQ ratchet; or resuming with PSK-only `psk_ke` without
   fresh ephemeral key exchange (`psk_dhe_ke`).
3. **Incomplete offline compromise recovery.** Any pre-recovery session token,
   pairing code, or `pinKey` remaining accepted after `yhcode auth recover` (other
   than the dev-only `T3CODE_DEV_AUTH_TOKEN`).

## Intended, not vulnerabilities (fork-specific)

- **Clients and routes that cannot pin.** Browsers on plain `http://` (including
  opening a startup pairing URL or QR code in a browser), mobile clients until
  native TLS pinning lands, 12-character legacy codes with explicit user opt-in
  (`--allow-plaintext`), pre-upgrade unpinned pairings until their first
  upgrade, and any code that crossed plain HTTP before reaching the client.
- **Runtime algorithm tiers and monotonicity.** Standalone Node servers
  (`OpenSSL 3.5+`) serve `ML-DSA-65` + `P-256`; Electron’s BoringSSL runtime
  currently negotiates `P-256` identity certificates (with `X25519MLKEM768`
  hybrid PQ key exchange and BoringSSL’s fixed `TLS_AES_128_GCM_SHA256` cipher
  preference). Pointing both runtimes at the same state directory intentionally
  causes `ml-dsa-65`-pinned clients to reject the BoringSSL runtime as an
  algorithm downgrade until the host returns to an ML-DSA runtime or the client
  re-pairs.
- **Cross-tier code reuse under a CRQC.** Reusing the same pairing code on both
  a `P-256`-only device and an `ML-DSA-65`-capable device while a CRQC breaks
  `P-256` leaks the code through the `P-256` redemption (proven boundary in
  [`pairing.spthy`](./docs/internals/_-01_pinned-tls/pairing.spthy)).
- **Unmitigated HNDL paths outside direct pinned TLS.** Plain HTTP inside
  WireGuard/Tailscale, pre-9.0 OpenSSH forwards, classical-only mobile OS
  stacks, and reverse proxies or relays that negotiate classical TLS.
- **CNSA 2.0 and PQ DPoP.** Category 5 parameters (`ML-KEM-1024`, `ML-DSA-87`,
  mandatory `AES-256` on BoringSSL, `SHA-384` in `key-pin`) and post-quantum
  DPoP (`ES256` in [`dpop.ts`](./packages/shared/src/dpop.ts)) are not targeted
  in `key-pin` `v: 1`.

## Where fork enforcement lives

- Key-pin primitives, MAC, SPKI OID parsing, and algorithm priority:
  [`packages/shared/src/keyPin.ts`](./packages/shared/src/keyPin.ts),
  [`packages/shared/src/selfSignedCert.ts`](./packages/shared/src/selfSignedCert.ts)
- Pinned TLS 1.3 client, KEM ratchet, `psk_dhe_ke` check, and per-pin contexts:
  [`packages/shared/src/pinnedTlsClient.ts`](./packages/shared/src/pinnedTlsClient.ts)
- Server TLS listener sniffer, dual-cert identity, and `/api/auth/key-pin`:
  [`apps/server/src/tlsSniffer.ts`](./apps/server/src/tlsSniffer.ts),
  [`apps/server/src/auth/ServerTlsIdentity.ts`](./apps/server/src/auth/ServerTlsIdentity.ts),
  [`apps/server/src/auth/KeyPinService.ts`](./apps/server/src/auth/KeyPinService.ts),
  [`apps/server/src/auth/keyPinHttp.ts`](./apps/server/src/auth/keyPinHttp.ts),
  [`apps/server/src/requestUrl.ts`](./apps/server/src/requestUrl.ts)
- Pairing code sizing/TTL, `pinKey` derivation, and offline recovery:
  [`packages/contracts/src/auth.ts`](./packages/contracts/src/auth.ts),
  [`apps/server/src/auth/PairingGrantStore.ts`](./apps/server/src/auth/PairingGrantStore.ts),
  [`apps/server/src/auth/SessionStore.ts`](./apps/server/src/auth/SessionStore.ts),
  [`apps/server/src/auth/ServerRecovery.ts`](./apps/server/src/auth/ServerRecovery.ts)
- Peer-link pinning and downgrade-safe storage:
  [`apps/server/src/peer/PeerLinks.ts`](./apps/server/src/peer/PeerLinks.ts),
  [`apps/server/src/persistence/ForkMigrations.ts`](./apps/server/src/persistence/ForkMigrations.ts)
- Desktop pinned TLS forwarder and encrypted pin store:
  [`apps/desktop/src/tls/DesktopPinnedTlsForward.ts`](./apps/desktop/src/tls/DesktopPinnedTlsForward.ts),
  [`apps/desktop/src/tls/DesktopPinnedTlsStore.ts`](./apps/desktop/src/tls/DesktopPinnedTlsStore.ts)
- Client route policy and learned-pin sync:
  [`packages/client-runtime/src/connection/onboarding.ts`](./packages/client-runtime/src/connection/onboarding.ts),
  [`packages/client-runtime/src/connection/routes.ts`](./packages/client-runtime/src/connection/routes.ts),
  [`packages/client-runtime/src/connection/resolver.ts`](./packages/client-runtime/src/connection/resolver.ts)

## Fork internal security docs

- [_-01 · Pinned post-quantum TLS](./docs/internals/_-01_pinned-tls.md)
  ([Tamarin models](./docs/internals/_-01_pinned-tls/))
