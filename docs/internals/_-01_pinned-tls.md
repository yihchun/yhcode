# Pinned post-quantum TLS for direct connections

YHcode servers multiplex TLS 1.3 and plain HTTP on the same listening port so
desktop, CLI, and peer-link clients authenticate and encrypt direct `http://`
connections without a public CA, hostname trust, or extra pairing URL fields.
See [YHSECURITY.md](../../YHSECURITY.md) for the fork-wide threat boundary and
enforcement map.

## Transport & identity invariants

- **Single-port TLS 1.3 sniffer.**
  [`tlsSniffer.ts`](../../apps/server/src/tlsSniffer.ts) peeks only the first
  byte (`0x16`) and unshifts it without assuming a single-segment `ClientHello`
  (hybrid `X25519MLKEM768` hellos regularly span two TCP segments). Direct-TLS
  socket metadata (`certDer`, `certPin`, `alg`, `sessionReused`) is stored in a
  `WeakMap` on the server’s own TLS socket—no HTTP header can claim it.
- **Pinned TLS sits below HTTP, and proxy headers require loopback.** The
  server never derives an `https://` request URL from a direct TLS socket
  ([`requestUrl.ts`](../../apps/server/src/requestUrl.ts)); routes keep their
  `http://` URLs so DPoP proofs, OAuth metadata, and redirects remain unchanged.
  `X-Forwarded-Proto: https` is trusted only from loopback reverse proxies
  (never non-loopback peers). The server enforces encrypted transport
  (`isDirectTlsRequest`, native HTTPS, or loopback `X-Forwarded-Proto: https`)
  for all `Authorization: Bearer` requests, `/oauth/token`, `/oauth/mcp/token`,
  `/oauth/mcp/revoke`, `/mcp`, `/mcp/up/*`, `/api/peer-link/*`, and peer thread
  relay on every interface including loopback, and for all `DPoP`, `wsTicket`,
  browser cookie, `/api/auth/browser-session`, `McpOAuth.approve`,
  `/api/assets/*`, `/api/attachments/*`, and `/api/speech/audio` requests that
  are not from a direct loopback client (`isDirectLoopbackClientRequest`:
  loopback TCP peer with no `X-Forwarded-For`, `Forwarded`, or `CF-Ray` headers,
  denying remote clients arriving through a local plain-HTTP proxy or tunnel).
- **Dual-certificate server identity.**
  [`ServerTlsIdentity.ts`](../../apps/server/src/auth/ServerTlsIdentity.ts)
  persists non-expiring (`notAfter = 99991231235959Z`) self-signed **ML-DSA-65**
  (seed-only RFC 9881 PKCS#8) and **ECDSA P-256** identities in the server
  secret store. Standalone Node (`OpenSSL 3.5+`) loads both and negotiates
  `ML-DSA-65` with ML-DSA-capable clients (Node peer links and CLI). Electron’s
  BoringSSL runtime loads `P-256` only while retaining the seed-only `ML-DSA-65`
  identity ready for a future BoringSSL upgrade.
- **Tagged DER certificate pins.** A pin is
  `"sha256:" + base64url(SHA-256(certDer))`
  ([`keyPin.ts`](../../packages/shared/src/keyPin.ts)). Tagging the hash
  explicitly keeps pin verification uniform across `ML-DSA-65` and `P-256` and
  leaves room for `"sha384:"` in a future protocol version.
- **Direct full-handshake TLS only on `/api/auth/key-pin`.**
  [`keyPinHttp.ts`](../../apps/server/src/auth/keyPinHttp.ts) returns `421` for
  non-direct or resumed TLS sockets (OpenSSL exposes the negotiated server
  certificate reliably only on full handshakes) and enforces body, concurrency,
  and per-address rate limits (using a separate higher-ceiling shared loopback
  bucket so `ssh -L` clients are not throttled at the per-LAN-IP cap while local
  co-tenant abuse stays bounded;
  [`KeyPinService.ts`](../../apps/server/src/auth/KeyPinService.ts)).
- **`algorithms` and `environmentId` are MAC-bound.** `POST /api/auth/key-pin`
  (`v: 1`) derives `K = HKDF-SHA256(ikm = C, salt = nonce, info = "t3-key-pin-v1", len = 32)`
  and returns `HMAC-SHA256(K, "pin\0" || environmentId || "\0" || pin || "\0" || canonicalAlgorithms)`
  for the exact certificate presented on that socket. Authenticating
  `algorithms` under the symmetric secret stops a CRQC holding a broken `P-256`
  private key from downgrading a lone ML-DSA-capable client on a dual-cert
  server.
- **Pairing code length is an unforgeable version signal.**
  [`PairingGrantStore.ts`](../../apps/server/src/auth/PairingGrantStore.ts)
  issues 20-character (100-bit) codes for TTL ≤ 15 minutes and 28-character
  (140-bit) codes for TTL > 15 minutes (capped at 30 days) only when the server
  serves TLS, and excludes 12-character (60-bit) codes from `key-pin`. Direct
  `http://` pairing requires a 20- or 28-character code and fails closed with no
  plaintext opt-in or pre-TLS fallback.

## Sticky pins, ratchets & key lifecycle

Once an environment is pinned, no direct `http://` route carries credentials in
clear again. Clearing a pin or ratchet requires removing and re-adding the
environment.

- **Identity-algorithm ratchet (`ml-dsa-65` → `p256` forbidden).** Once pinned
  to `ml-dsa-65`, a `pinKey` re-pin never replaces it with `p256`. Because
  standalone Node (`ml-dsa-65` + `p256`) and Electron’s BoringSSL backend
  (`p256` only) have different active algorithm sets, pointing both runtimes at
  the same state directory causes `ml-dsa-65`-pinned clients to reject the
  BoringSSL runtime as an algorithm downgrade until returning to an ML-DSA
  runtime or re-pairing. Conversely, `p256`-pinned clients silently upgrade to
  `ml-dsa-65` via `pinKey` once both ends support it.
- **Mandatory hybrid PQ key exchange (no classical ECDHE fallback).** Every
  direct pinned TLS 1.3 server and client requires a hybrid post-quantum KEM
  group (`X25519MLKEM768`, `SecP384r1MLKEM1024`, or `SecP256r1MLKEM768`) and
  fails closed on classical-only ECDHE
  ([`pinnedTlsClient.ts`](../../packages/shared/src/pinnedTlsClient.ts),
  [`ServerTlsIdentity.ts`](../../apps/server/src/auth/ServerTlsIdentity.ts)).
  Because Node `>=22.20` / `>=24.10` (`OpenSSL 3.5+`) and Electron 44 (`BoringSSL`)
  both support `X25519MLKEM768`, there is no classical-to-PQ KEM upgrade state or
  fallback path.
- **Ephemeral resumption & per-pin isolation.** TLS 1.3 early data (0-RTT) is
  disabled, server session ticket keys are ephemeral in memory, resumption
  requires `psk_dhe_ke` (never PSK-only `psk_ke`), session tickets are cached
  only after full hybrid-PQ validation, and each pin owns an isolated TLS
  context, connection pool, and session cache that is closed and discarded on
  pin replacement.
- **Shared-host loopback protection.** Desktop direct routes, Desktop-managed
  local and WSL2 backends, Desktop SSH tunnels, and peer links pin loopback
  `http://` targets just like non-loopback routes (`ssh -L`, local backends, and
  local TCP forwards cannot be silently port-squatted by a co-tenant OS user).
  Desktop-managed local and WSL2 backends learn active TLS pins through each
  launch's authenticated startup channel (`serverReady` on `fd5` for native
  backends via
  [`DesktopTelemetryReceiver.ts`](../../apps/server/src/resourceTelemetry/DesktopTelemetryReceiver.ts);
  HMAC-authenticated `/.well-known/t3/desktop-readiness?tls=1` for WSL2 via
  [`desktopReadinessProof.ts`](../../packages/shared/src/desktopReadinessProof.ts))
  and own a store-free, per-instance pinned TLS forwarder
  ([`DesktopLocalBackendTlsForwarder.ts`](../../apps/desktop/src/backend/DesktopLocalBackendTlsForwarder.ts),
  [`DesktopBackendManager.ts`](../../apps/desktop/src/backend/DesktopBackendManager.ts))
  that verifies the backend's certificate credential-free before arming, routes
  both [`DesktopLocalEnvironmentAuth.ts`](../../apps/desktop/src/backend/DesktopLocalEnvironmentAuth.ts)
  and renderer `getLocalEnvironmentBootstraps` traffic over TLS 1.3 (while
  keeping [`DesktopServerExposure.ts`](../../apps/desktop/src/backend/DesktopServerExposure.ts)
  pointed at the real backend port and preserving plain-HTTP Vite dev proxy
  compatibility), disarms immediately on backend exit/stop, and never writes to
  `DesktopPinnedTlsStore`. Desktop SSH reads the remote server's `environmentId`
  and TLS pins over the host-key-authenticated SSH exec channel
  ([`sshHelper.ts`](../../apps/server/src/cli/sshHelper.ts),
  [`tunnel.ts`](../../packages/ssh/src/tunnel.ts)) and owns an ephemeral,
  store-free per-tunnel pinned TLS forwarder
  ([`SshPinnedTlsForwarder.ts`](../../apps/desktop/src/ssh/SshPinnedTlsForwarder.ts),
  [`PinnedLoopbackForward.ts`](../../apps/desktop/src/tls/PinnedLoopbackForward.ts))
  inside `SshTunnelEntry.scope` _before_ sending any credentialed HTTP request
  (descriptor, session-state, or bearer bootstrap) over the loopback tunnel; it
  never writes to `DesktopPinnedTlsStore`, fails closed when SSH reports TLS or
  when a stored pin already exists for that environment, and heals same-port
  certificate rotation on reuse via a single SSH `tls-pins` refresh on mismatch.
  Local CLI clients
  ([`runningServer.ts`](../../apps/server/src/cli/runningServer.ts), including
  `yhcode thread`, `feedback`, `workflow`, `usage`, `browser open`, and
  `mcp-stdio`) pin the running server's certificate directly from
  `ServerSecretStore`, failing closed on `http://` origins whenever a matching
  identity is unavailable. Spawned provider `/mcp` and `/mcp/up/*` sessions
  (ACP, Claude, Codex, Copilot, Cursor, OpenCode, Muse via the pinned-TLS stdio bridge in
  [`AcpMcpStdioBridge.ts`](../../apps/server/src/mcp/AcpMcpStdioBridge.ts); Pi
  via its pinned-TLS extension) receive the server's certificate pin via env
  vars and dial over pinned PQ TLS 1.3; spawned agents also bind their lifetime
  to the server via `PR_SET_PDEATHSIG(SIGTERM)` on Linux
  ([`agentScope.ts`](../../apps/server/src/process/agentScope.ts)) and
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` on Windows
  ([`windowsJob.ts`](../../apps/server/src/process/windowsJob.ts)). Local and
  SSH `expo-device-hub` instances wrap their loopback HTTP server in ephemeral
  pinned PQ TLS 1.3 via
  [`deviceHubTlsPreload.raw.mjs`](../../apps/server/src/device/deviceHubTlsPreload.raw.mjs)
  and announce their pin over the child's stdout / SSH channel before any probe
  or bearer token crosses the socket, eliminating the port-reservation TOCTOU.
  Desktop's loopback forwarders
  ([`PinnedLoopbackForward.ts`](../../apps/desktop/src/tls/PinnedLoopbackForward.ts),
  [`LoopbackTunnel.ts`](../../apps/desktop/src/preview/LoopbackTunnel.ts))
  enforce local OS-user socket ownership on Linux, macOS, and Windows
  ([`LocalSocketOwner.ts`](../../apps/desktop/src/net/LocalSocketOwner.ts),
  using a handle-pinned double-checked `GetExtendedTcpTable` + SID check on
  Windows) before forwarding traffic. Out of scope on loopback today:
  same-machine loopback browser cookie sessions and plain-HTTP Vite dev proxy
  traffic in dev mode.
- **`pinKey` lifecycle.** A session’s 256-bit `pinKey` is derived on demand as
  `HKDF-SHA256(ikm = signingSecret, salt = "t3-pin-key-v1", info = sessionId, len = 32)`
  ([`SessionStore.ts`](../../apps/server/src/auth/SessionStore.ts)) and returned
  once inside the direct-TLS pairing response (`/oauth/token` or
  `/oauth/mcp/token`). Tokens never re-pin. Any pin replacement learned over a
  trusted `https://` route or via re-pairing discards the old `pinKey` and
  aborts any in-flight re-pin so a previously leaked `pinKey` cannot move the
  client back to an attacker key after recovery.
- **Learned pins over `https://` vs. pinned routes.** Over a CA-validated
  `https://` route, reported `pins` may install or replace the direct-route pin
  (discarding any old `pinKey`). Over a pinned connection, a differing pin for
  the current algorithm is ignored, and a stronger advertised algorithm acts
  only as a hint to run a `pinKey`-authenticated `key-pin` upgrade.
- **Downgrade-safe peer-link storage.** Pinned peer links keep their `http://`
  addresses in `pinned_urls_json` and store `[]` in `urls_json`
  ([`ForkMigrations.ts`](../../apps/server/src/persistence/ForkMigrations.ts),
  [`PeerLinks.ts`](../../apps/server/src/peer/PeerLinks.ts)) so a downgraded
  server that ignores `key_pin_json` has no URL to send tokens to in clear.

## Offline code guessing & Grover bounds

Intercepting the first bootstrap connection gives an active network attacker
`(nonce, codeId)` where `codeId = HMAC-SHA256(HKDF-SHA256(code, nonce, "t3-key-pin-v1"), "id")`.
That enables an offline dictionary check against the pairing code (redeeming it
before server expiry, or impersonating the server before the client’s durable
15-minute per-code deadline in [`keyPin.ts`](../../packages/shared/src/keyPin.ts),
[`DesktopPinnedTlsStore.ts`](../../apps/desktop/src/tls/DesktopPinnedTlsStore.ts),
and [`PeerLinks.ts`](../../apps/server/src/peer/PeerLinks.ts)).

Each guess costs three HMAC-SHA256 calls (~12 SHA-256 compressions). A uniformly
random `b`-bit code resists:

- **Classical search:** success probability `≈ G·T / 2^b` at `G` guesses/s over
  window `T`.
- **Grover search:** `≈ (π/4)·2^(b/2)` sequential oracle evaluations; because
  Grover parallelizes only as `sqrt(P)`, `q` sequential queries on one machine
  succeed with probability `≈ 4·q² / 2^b`.
- **Multi-target work reuse:** the 16-byte per-request nonce prevents both
  classical precomputation and quantum multi-target oracle sharing across
  intercepted codes.

| Code (32-symbol alphabet)                           | Window  | Classical (`G = 2·10^15`/s) | Full Grover (`π/4·2^(b/2)`) |
| --------------------------------------------------- | ------- | --------------------------- | --------------------------- |
| 12 chars, 60 bits (legacy, excluded from `key-pin`) | 5 min   | `~0.5`                      | `~8.4·10^8`                 |
| 16 chars, 80 bits (rejected in design)              | 15 min  | `~1.5·10^-6`                | `~8.6·10^11`                |
| 20 chars, 100 bits (default, TTL ≤ 15 min)          | 15 min  | `~1.4·10^-12`               | `~8.8·10^14`                |
| 28 chars, 140 bits (TTL > 15 min, max 30 days)      | 30 days | `~3.7·10^-21`               | `~9.3·10^20`                |

Inside the 15-minute client deadline (`900 s`), an optimistic fault-tolerant
quantum computer running `10^7` logical T-gate layers/s (~200 HKDF+HMAC oracle
queries/s, `q ≈ 1.8·10^5`) has single-machine success probability `~10^-19`
against a 100-bit code; 140-bit long-lived codes clear NIST’s ≥128-bit
symmetric threshold outright and keep 30-day depth-limited Grover probability
below `10^-24`. Longer codes avoid the server-DoS and mobile-CPU latency of a
memory-hard KDF like scrypt on an unauthenticated endpoint. Because `pinKey`
and token signatures are 256-bit (128-bit post-quantum security), re-pinning
and reconnections never add offline guessing surface.

## Post-quantum posture & compromise recovery

- **Passive HNDL:** Defended on stacks negotiating a hybrid PQ KEM with
  `psk_dhe_ke` and 0-RTT off (Node `>=22.20` / `>=24.10`, Electron 44). Not
  defended on plain-HTTP routes (browsers, mobile pending native pinning,
  unpinned WireGuard/Tailscale), pre-9.0 OpenSSH forwards, or classical-only
  proxies/relays.
- **Active CRQC authentication:** Defended on Node peer links and CLI talking
  to standalone Node servers (`ML-DSA-65` + MAC over `algorithms`). Not
  defended while either endpoint authenticates with `P-256` (Electron/BoringSSL
  today), or if a pairing code is reused across a `P-256`-only device and an
  `ML-DSA-65`-capable device while a CRQC breaks `P-256`.
- **Grover symmetric security:** 256-bit `signingSecret`, 256-bit `pinKey`,
  `HKDF-SHA256`, `HMAC-SHA256`, and `"sha256:…"` pins provide 128-bit
  post-quantum security (NIST IR 8547). CNSA 2.0 (Category 5) and PQ DPoP are
  out of scope for `v: 1`.
- **Offline compromise recovery (`yhcode auth recover`):** Run with the server
  stopped (enforced by server ownership lock in
  [`ServerRecovery.ts`](../../apps/server/src/auth/ServerRecovery.ts)). Revokes
  all active pairing codes, replaces the signing secret (invalidating all
  session tokens and derived `pinKey`s), and rotates both `ML-DSA-65` and
  `P-256` TLS identities while leaving unrelated secret-store entries intact.
  For a desktop-managed server, quit the desktop app too so its in-memory
  bootstrap secret is discarded. Because Desktop SSH uses an ephemeral
  per-tunnel pin (never modifying `DesktopPinnedTlsStore`), the SSH route heals
  automatically on reconnect via SSH-authenticated refresh while any direct LAN
  route on the same environment still needs re-pair; other clients pinned to a
  stolen key that the attacker isolates from trusted `https://` routes must be
  notified out of band to re-pair.

## Formal verification (Tamarin proofs)

Four symbolic Tamarin theories verify the protocol and its shipped transport
surfaces in [`docs/internals/_-01_pinned-tls/`](./_-01_pinned-tls/):

- [`pairing.spthy`](./_-01_pinned-tls/pairing.spthy) (`T3PairingPQC`): dual-cert
  and P-256-only servers, ML-DSA-capable and P-256-only clients, `algorithms`
  in the `key-pin` MAC, mandatory hybrid PQ redemption, `pinKey` issuance,
  CRQC breaking `P-256`, and a classical-KEX HNDL negative control.
- [`repin.spthy`](./_-01_pinned-tls/repin.spthy) (`T3RepinPQC`): `pinKey`
  re-pinning and silent `p256 → ml-dsa-65` upgrades, server upgrade from
  P-256-only to dual-cert, the `ml-dsa-65 → p256` ratchet, recovery, trusted
  `https://` replacement retiring `pinKey`, and stolen tokens/TLS keys/pin keys.
- [`tickets.spthy`](./_-01_pinned-tls/tickets.spthy) (`T3TicketsPQC`): full TLS
  1.3 hybrid-PQ handshakes and `psk_dhe_ke` resumption across pin changes,
  per-pin ticket isolation, forward secrecy against later TLS key or STEK
  leaks, and classical-KEX HNDL / `psk_ke` negative controls.
- [`as_implemented.spthy`](./_-01_pinned-tls/as_implemented.spthy)
  (`T3AsImplemented`): code-extracted state-machine model across
  credential-emitting transport paths—direct-client per-request PQ forward
  secrecy split cleanly between full and `psk_dhe_ke` resumed handshakes, linear
  SSH tunnel key replacement, `p256` retirement on upgrade, and coupled `mldsa`
  ratchet forward secrecy under CRQC breaking `p256`, per-generation Desktop
  local disarm and WSL2 HMAC-v2 readiness pin authentication with launch-scoped
  `rsec` binding, spawned provider `/mcp` & `/mcp/up/*` pinned-TLS bridge & Pi
  extension with independent server-registry revocation and client-bridge exit
  lifecycles, local `expo-device-hub` (1:1 process & scope) and SSH
  `expo-device-hub` (persistent remote hub reused across local connection
  scopes), structural server-side transport-gate policy (`isEncryptedTransport`
  and `isDirectLoopbackClientRequest`), store-free key provenance, and
  protocol-sensitivity plus structural-gate negative controls.
- [`as_implemented_nitro.spthy`](./_-01_pinned-tls/as_implemented_nitro.spthy)
  (`T3MobileNitroAsImplemented`): code-extracted state-machine model for
  `apps/mobile-nitro` (`HybridT3PinnedTls.cpp`, `pinnedTls.ts`,
  `pinnedTlsStore.ts`, `storage.ts`, `T3StartupPrefetch.swift`)—2-step
  `bootstrapPairing` HMAC authenticity and server-bound dual-cert
  `highestMutualTlsAlgorithm` policy (assuming an ML-DSA-capable client),
  catalog-before-pin persistence ordering (including catalog-success /
  `savePin`-failure and catalog-failure paths), derived Keychain/forwarder key
  provenance modulo `LeakCode`/`LeakPinKey`, in-process OpenSSL 3.5 loopback
  forwarder full & `psk_dhe_ke` resumed PQ forward secrecy, separate cert
  mismatch vs. completed teardown, session-bound `pinKey` auto-repin
  authenticity & coupled `mldsa` ratchet secrecy, `syncReportedPins`
  (distinct-pin replacement retiring `pinKey`, initial creation with no prior
  pin, and in-flight forget-epoch protection), cold-start bearer preconnect
  scheme gate, and 7 negative controls.

### Running the proofs

Each theory proved in full with Tamarin 1.12.0 and Maude 3.5.1 with zero
well-formedness warnings (`pairing` ~9 s, `repin` ~84 s, `tickets` ~2 s,
`as_implemented` ~14 s, `as_implemented_nitro` ~25–155 s depending on host CPU
load; pass `--derivcheck-timeout=240` under heavy load):

```bash
tamarin-prover --prove +RTS -N2 -RTS docs/internals/_-01_pinned-tls/pairing.spthy
tamarin-prover --prove +RTS -N2 -RTS docs/internals/_-01_pinned-tls/repin.spthy
tamarin-prover --prove +RTS -N2 -RTS docs/internals/_-01_pinned-tls/tickets.spthy
tamarin-prover --prove +RTS -N2 -RTS docs/internals/_-01_pinned-tls/as_implemented.spthy
tamarin-prover --prove --derivcheck-timeout=240 +RTS -N8 -RTS docs/internals/_-01_pinned-tls/as_implemented_nitro.spthy
```

If using Maude from a release zip rather than a system package, set `MAUDE_LIB`
to the directory containing `prelude.maude`.

### Verified properties & negative controls

Twenty-five lemmas are **intentionally falsified** to confirm the model catches
attacks the design blocks (or explicitly documents as a boundary):

- `pairing.spthy`: `pair_pin_auth_ignoring_guesses`,
  `pin_key_secrecy_classical_hndl`,
  `no_pqc_downgrade_if_p256_device_reuses_code`, `no_pqc_downgrade_without_algs`
- `repin.spthy`: `repin_auth_ignoring_leaks`,
  `no_downgrade_without_algs_and_ratchet`, `kept_pin_key_after_recovery`
- `tickets.spthy`: `requests_secret_with_stale_tickets`,
  `requests_secret_with_classical_fallback`,
  `requests_secret_with_psk_only_resume`
- `as_implemented.spthy`: `desktop_wsl_secrecy_without_pin_in_mac`,
  `desktop_wsl_pin_auth_ignoring_rsec_leak`,
  `ssh_mldsa_tunnel_without_refresh_ratchet`,
  `direct_secrecy_without_pq_kem_requirement`,
  `mcp_bridge_secrecy_without_pin_check`,
  `local_hub_secrecy_without_pin_check`,
  `server_gate_strict_without_loopback_peer_check`,
  `server_gate_loopback_without_forwarded_check`
- `as_implemented_nitro.spthy`: `nc0_bootstrap_without_cap_policy`,
  `nc1_no_orphan_pin_on_unsafe_redeem`, `nc2_sync_without_epoch_check`,
  `nc3_repin_without_ratchet`, `nc4_forward_without_pq_kem`,
  `nc5_forward_without_der_pin_check`, `nc6_prefetch_without_wss_guard`

| Property                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | Theory                 | Result                    |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------- | ------------------------- |
| Client pins server’s own cert and active `algorithms` endorsed for its nonce, unless the code leaked first (guess, ML-DSA leak, or broken P-256 redemption)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | `pairing`              | Verified                  |
| Same without the code-leak condition (`pair_pin_auth_ignoring_guesses`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | `pairing`              | Falsified (expected)      |
| ML-DSA-capable client on a dual-cert server never pins `p256`, even under CRQC breaking P-256, unless the code leaked first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | `pairing`              | Verified                  |
| Same omitting `algorithms` from the MAC (`no_pqc_downgrade_without_algs`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | `pairing`              | Falsified (expected)      |
| Same when a second P-256-only device reuses the code under CRQC breaking P-256 (`no_pqc_downgrade_if_p256_device_reuses_code`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | `pairing`              | Falsified (expected)      |
| `pinKey` received over `ML-DSA-65` + PQ-KEM pairing is the server’s and stays secret under CRQC breaking P-256 unless the code leaked first or the pinned ML-DSA key leaks                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | `pairing`              | Verified                  |
| Disjoint unsafe classical-ECDHE redemption under HNDL (`pin_key_secrecy_classical_hndl`), zero leaks/guesses                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | `pairing`              | Falsified (expected)      |
| Every re-pin or `p256 → ml-dsa-65` upgrade installs a cert and `algorithms` endorsed for that session and nonce unless `pinKey` leaked first (stolen tokens, TLS keys, and CRQC-broken P-256 do not help)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | `repin`                | Verified                  |
| Same without the `pinKey`-leak condition (`repin_auth_ignoring_leaks`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | `repin`                | Falsified (expected)      |
| Once pinned to `ml-dsa-65`, client never silently re-pins to `p256` via `pinKey` (even if `pinKey` leaked or P-256 broke)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | `repin`                | Verified                  |
| On a dual-cert server (or after upgrade to dual-cert), client never re-pins to `p256` under CRQC breaking P-256 unless `pinKey` leaked first or server endorsed `p256` before upgrading                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | `repin`                | Verified                  |
| Same without `algorithms` in the MAC and the `ml-dsa-65 → p256` ratchet (`no_downgrade_without_algs_and_ratchet`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | `repin`                | Falsified (expected)      |
| After a pin learned over trusted `https://`, client never re-pins with its old `pinKey` (even mid-re-pin or mid-upgrade)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | `repin`                | Verified                  |
| Keeping `pinKey` after recovery (`kept_pin_key_after_recovery`): leaked `pinKey` moves client to attacker key                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | `repin`                | Falsified (expected)      |
| Every request (full or `psk_dhe_ke` resumed) keeps PQ forward secrecy against later TLS/STEK leaks, CRQC P-256 breaks, and HNDL                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | `tickets`              | Verified                  |
| Resuming under an `ml-dsa-65` pin with an earlier pin’s ticket (`requests_secret_with_stale_tickets`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | `tickets`              | Falsified (expected)      |
| Allowing classical ECDHE fallback under HNDL (`requests_secret_with_classical_fallback`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | `tickets`              | Falsified (expected)      |
| Resuming with PSK-only `psk_ke` against a later STEK leak (`requests_secret_with_psk_only_resume`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | `tickets`              | Falsified (expected)      |
| Direct full/resumed per-request PQ forward secrecy, linear SSH key replacement + `p256` retirement + coupled `mldsa` ratchet secrecy, per-generation Desktop local disarm, WSL2 HMAC-v2 pin auth & launch-scoped secrecy, independent MCP server revocation vs. bridge process exit + bridge per-request forward secrecy & pre-exit bearer secrecy, local device-hub close & bearer secrecy, SSH device-hub connection-scope close vs. persistent remote hub stop & bearer secrecy, structural server transport-gate policy (`isEncryptedTransport` / `isDirectLoopbackClientRequest`), and store-free key provenance (see abstractions below)                                                                                                                                          | `as_implemented`       | Verified                  |
| Protocol-sensitivity & structural-gate controls: WSL2 readiness HMAC omitting `($alg, pkS)` (`desktop_wsl_secrecy_without_pin_in_mac`), WSL2 pin auth ignoring `rsec` leak (`desktop_wsl_pin_auth_ignoring_rsec_leak`), SSH refresh omitting `isAlgorithmDowngrade` on an `mldsa` tunnel (`ssh_mldsa_tunnel_without_refresh_ratchet`), direct client omitting hybrid PQ KEM (`direct_secrecy_without_pq_kem_requirement`), MCP bridge omitting pinned-key matching (`mcp_bridge_secrecy_without_pin_check`), device hub omitting pinned-key matching (`local_hub_secrecy_without_pin_check`), server gate omitting loopback peer check (`server_gate_strict_without_loopback_peer_check`), and server gate omitting proxy-header check (`server_gate_loopback_without_forwarded_check`) | `as_implemented`       | Falsified (expected)      |
| `apps/mobile-nitro` derived bootstrap & session-bound `pinKey` repin authenticity, dual-cert no-`p256`-downgrade on bootstrap, derived Keychain/forwarder key provenance (modulo `LeakCode`/`LeakPinKey`), catalog-before-pin ordering, completed-teardown send termination & full/resumed per-request PQ forward secrecy, coupled `mldsa` ratchet secrecy, in-flight `syncReportedPins` vs. `forgetEnvironment` protection & distinct-pin `pinKey` retirement, and cold-start bearer preconnect scheme gate (see derived vs. structural boundaries below)                                                                                                                                                                                                                              | `as_implemented_nitro` | Verified                  |
| `apps/mobile-nitro` protocol-sensitivity & abstract policy controls: bootstrap omitting capability policy (`nc0_bootstrap_without_cap_policy`), early Keychain write before catalog commit (`nc1_no_orphan_pin_on_unsafe_redeem`), `syncReportedPins` omitting forget-epoch check (`nc2_sync_without_epoch_check`), `repinWithPinKey` omitting ratchet (`nc3_repin_without_ratchet`), classical KEX fallback (`nc4_forward_without_pq_kem`), omitted leaf DER pin check (`nc5_forward_without_der_pin_check`), and omitted `wss://` prefetch guard (`nc6_prefetch_without_wss_guard`)                                                                                                                                                                                                   | `as_implemented_nitro` | Falsified (expected)      |
| Honest reachability: pairing across capability pairs, silent `p256 → ml-dsa-65` upgrade, two successive re-pins, PQ full + `psk_dhe_ke` resumed sends, CLI, ordered SSH send → refresh → send on new key + parallel hostile SSH, Desktop `fd5`/WSL2 send → disarm, MCP accept → server revoke → unexited bridge send → bridge exit, local hub send → close, SSH hub reuse across two connection scopes → remote stop, server transport gate, and `mobile-nitro` onboarding/resumption, cert-rotation repin (ordered mismatch → teardown → repin challenge → endorsement → repin → send), catalog & `savePin` failure paths, distinct-pin trusted-HTTPS sync → forget, and initial trusted-HTTPS sync + prefetch                                                                         | all                    | Verified (`exists-trace`) |

### Model abstractions & design consequences

- **TLS abstraction:** `pairing.spthy` and `repin.spthy` model TLS as
  `aenc(k, pk)` (no forward secrecy in those two theories, so any ML-DSA key
  leak counts against `pinKey` secrecy there); `tickets.spthy` models ephemeral
  hybrid-PQ KEM secrets (`~eph`) directly to prove PQ forward secrecy,
  `psk_dhe_ke` resumption, and per-pin ticket isolation.
- **`as_implemented.spthy` derived vs. assumption-level boundaries:**
  - _Derived properties:_ direct-client per-request PQ forward secrecy split
    between full (`direct_full_pq_forward_secrecy`, no ticket-leak excuse) and
    `psk_dhe_ke` resumed (`direct_resumed_pq_forward_secrecy`) handshakes;
    linear SSH key replacement, old `p256` retirement after `p256 → mldsa`
    upgrade (`ssh_refresh_retires_old_p256_key`), and coupled `mldsa` ratchet
    forward secrecy under CRQC breaking `p256` (`ssh_mldsa_tunnel_stays_mldsa`,
    `ssh_mldsa_tunnel_forward_secrecy`); per-generation Desktop local disarm
    (`desktop_local_disarm_stops_sends`) and WSL2 HMAC-v2 readiness pin
    authentication & launch-scoped secrecy (`desktop_wsl_pin_auth`,
    `desktop_local_per_request_forward_secrecy`); separate MCP server
    revocation (`mcp_server_revoke_stops_acceptance`) vs. client bridge exit
    (`mcp_bridge_exit_stops_sends`), plus bridge per-request forward secrecy
    and pre-exit bearer secrecy (`mcp_bridge_request_forward_secrecy`,
    `mcp_bridge_token_secrecy`); local device-hub close & bearer secrecy
    (`local_hub_close_stops_sends`, `local_hub_request_forward_secrecy`,
    `local_hub_token_secrecy`) and SSH device-hub connection-scope close vs.
    persistent remote hub stop (`ssh_hub_conn_close_stops_conn_sends`,
    `ssh_hub_remote_no_open_after_stop`, `ssh_hub_request_forward_secrecy`,
    `ssh_hub_token_secrecy`).
  - _Assumption-level / structural abstractions:_ pinned TLS 1.3 transport on
    CLI, SSH, Desktop local (`fd5`), MCP bridge, and device hubs is abstracted
    as `senc(..., kdf(..., ~eph))` paired with matching pinned-key MITM rules
    (`In(ltk)` / `In(hubSk)`) rather than wire-level handshake/signature
    derivation (which live in `pairing.spthy`, `repin.spthy`, and
    `tickets.spthy`). Each send models a fresh per-request payload (`Fr(~m)` /
    `Fr(~req)`), so forward-secrecy lemmas establish per-request
    confidentiality; reused bearer tokens (`mcpTok`, `hubTok`) have separate
    bearer-secrecy lemmas, and Desktop's `desktopBootstrapSecret` is not
    modeled as a separate reused secret. `!PqTicket` is persistent (allowing
    reuse across multiple resumed sends, over-approximating the single mutable
    ticket slot cleared on context destroy). `cli_pinned_forward_secrecy` takes
    successful identity resolution from `0700` `ServerSecretStore` as a premise
    (fail-closed rejection when absent is enforced in `runningServer.ts`).
    `desktop_local_disarm_stops_sends` models one armed generation `lid` and
    assumes `DesktopBackendManager.ts` triggers disarm on backend exit;
    `mcp_bridge_exit_stops_sends` assumes bridge process exit (normal stop,
    `PR_SET_PDEATHSIG`, or Windows Job object) independently of server registry
    revocation. `direct_pin_store_key_provenance` encodes the structural
    store-free boundary (SSH, Desktop local, MCP bridge, and device hubs have
    no rule writing `!DirectPinStore`), `ssh_refresh_no_mldsa_downgrade`
    encodes the monotonic refresh transition rules (`isAlgorithmDowngrade`;
    same-algorithm rotation retires old keys in code via context destruction),
    and `server_transport_gate_policy` encodes the server route decision table
    (`isEncryptedTransport` / `isDirectLoopbackClientRequest`).
  - _Explicitly omitted behaviors:_ the plaintext renderer → loopback forwarder
    hop (guarded in code by loopback port ownership and `isOwnLocalSocket` on
    Linux, macOS, and Windows), single `(alg, pk)` endorsement in the WSL2
    model (the server MACs the full canonical pin list), and the optional
    third-party `agent-device` loopback daemon (not wrapped by
    `deviceHubTlsPreload.raw.mjs`).
- **`as_implemented_nitro.spthy` derived vs. structural / assumption-level boundaries:**
  - _Derived properties:_ 2-step bootstrap HMAC authenticity
    (`nitro_bootstrap_authenticity`) and dual-cert no-`p256`-downgrade
    (`bootstrap_dual_env_never_pins_p256`, assuming an ML-DSA-capable client
    and fixed server capability); session-bound `pinKey` repin authenticity
    (`nitro_repin_authenticity`); Keychain, registration, and forwarder
    genuine-key provenance modulo `LeakCode` and `LeakPinKey`
    (`keychain_pin_provenance`, `reg_pin_provenance`,
    `forwarder_pin_provenance`); full and `psk_dhe_ke` resumed per-request PQ
    forward secrecy explicitly accounting for `LeakKey`, `LeakCode`,
    `LeakPinKey`, and resumed `LeakTicket`
    (`nitro_full_handshake_forward_secrecy`,
    `nitro_resumed_handshake_forward_secrecy`); and coupled `mldsa`
    registration monotonicity & PQ forward secrecy under CRQC breaking `p256`
    (`nitro_mldsa_reg_stays_mldsa`, `forwarder_alg_matches_reg`,
    `nitro_mldsa_reg_forward_secrecy`).
  - _Structural / linear-lifecycle properties:_ catalog-before-pin persistence
    ordering (`onboarding_pin_requires_catalog_commit`,
    `failed_catalog_never_commits_same_claim`; catalog success followed by
    `savePin` failure discards the claim and stops the forwarder without
    rolling back the catalog entry); completed-teardown send termination
    (`forwarder_no_live_after_stop`, `forwarder_stop_prevents_sends`—where
    `ForwarderStopped` corresponds to completed `joinAndDestroy` / eviction /
    suspend teardown, not the intermediate window after `certRejected` before
    `ensureForward` evicts the forwarder); single-step ratchet restriction
    (`nitro_mldsa_ratchet_no_downgrade`); in-flight `syncReportedPins`
    replacement rejection after `forgetEnvironment` for an existing
    registration (`env_reg_no_live_after_forget`,
    `sync_https_cannot_resurrect_forgotten_env`; initial trusted-HTTPS pin
    creation on an empty slot via `Nitro_SyncHttps_InitialCreate` is atomic in
    the model and does not participate in that race—empty-slot `envForgetSeq`
    at `pinnedTls.ts:1186-1191` and in-flight claim `envForgetSeq` at `:840-841`
    are code-enforced—and unchanged reported pins return early without retiring
    `pinKey`); distinct-pin trusted-HTTPS `pinKey` retirement
    (`pinkey_no_active_after_retire`, `sync_https_retires_pinkey`); and the
    bearer-bearing WebSocket preconnect scheme gate
    (`startup_prefetch_https_wss_only`; descriptor `GET` carries no bearer).
  - _Assumption-level abstractions & negative-control scope:_ shares the same
    per-request `senc(..., kdf(..., ~eph))` / pinned-key MITM abstraction and
    persistent `!NitroPqTicket` over-approximation as `as_implemented.spthy`,
    trusts CA-validated HTTPS in `syncReportedPins`, and models `pinKey`
    compromise via the explicit `Leak_PinKey` oracle (no separate redeem-MITM
    rule). Public-key identity (`pk(sk)`) represents the pinned leaf
    certificate directly (`HybridT3PinnedTls.cpp:617-633` compares full leaf
    DER, so same-key certificate reissuance is outside this theory).
    `Nitro_Repin_Complete` omits `algorithms` / `highestMutualTlsAlgorithm`
    from the repin MAC (a sound over-approximation for positive lemmas; in
    code `executeRepinProbe` runs `verifyKeyPinProbe`, and
    `pinnedTlsStore.ts:219-224` independently rejects downgrades), and
    `LeakCode` / `LeakPinKey` exemptions in provenance and secrecy lemmas are
    environment-wide. `Nitro_Repin_Begin` is decoupled from
    `Nitro_Forward_CertMismatch`, `!RepinChallenge` and `!SyncHttpsFlight` are
    persistent (over-approximating concurrent races), `RegPin` is modeled per
    registration rather than one Keychain slot per environment (per-env re-pair
    ratchet, `envPinChangeSeq`, and full `(pin, sessionId, pinKey)` store CAS
    live in `pinnedTls.ts` / `pinnedTlsStore.ts`), old forwarders surviving
    repin/sync/forget is a sound over-approximation (`stopEnvironmentForwards`
    stops them in code), and `Nitro_EnsureForward_Start` is the single rule
    spawning `ForwarderOpen` (onboarding in code promotes the bootstrap
    forwarder rather than respawning it, so onboarding ticket-cache continuity
    is omitted). Legacy 12-char code rejection (`classifyPairingCodePolicy`)
    and single-flight `repinInFlight` deduplication are enforced in
    `pinnedTls.ts`. Among the 7 negative controls, `nc4` is a
    protocol-sensitivity control (bypassing both `SSL_CTX_set1_groups_list`
    and `isHybridPqKemGroupName`), `nc0` and `nc3` are policy / combined-policy
    controls (`nc3` omits `RatchetAllowed` alongside the repin rule's omitted
    capability check and store downgrade guard), and `nc1`, `nc2`, `nc5`, and
    `nc6` are abstract policy-violation controls (`nc6` abstracts away both
    `wss://` checks in `T3StartupPrefetch.swift`).
- **CRQC & certs:** `Leak_TLS_Key` on `alg = 'p256'` models either a leak or a
  CRQC recovering P-256 keys while `ML-DSA-65` and symmetric secrets hold;
  certificate DER hashes are `h(cert(alg, pk))`; `algorithms` is `'dual'` or
  `'p256'`.
- **Time, codes & recovery:** Time is unmodeled—the 15-minute deadline rests on
  the classical/Grover bounds above. `key-pin` does not consume codes (more
  permissive than the server, so proofs remain sound), recovery ends all prior
  sessions, and the pre-upgrade token path shares `repin.spthy`’s shape with a
  token in place of `pinKey` (treated as leaked since tokens cross every request).

Three concrete design rules came directly out of these models:

1. A stolen TLS key exposes every pairing code sent to it, which can mislead
   another device still pairing with that code—hence `yhcode auth recover` revokes
   every outstanding code in addition to rotating keys.
2. Binding `algorithms` into the `key-pin` MAC protects a lone ML-DSA client
   against a CRQC breaking P-256, but reusing the same code on a P-256-only
   device still leaks it—never share one pairing code across P-256-only and
   ML-DSA-capable devices when a CRQC is in scope.
3. Requiring hybrid PQ key exchange unconditionally (with no classical ECDHE
   fallback) and `psk_dhe_ke` on every resumption eliminates classical HNDL and
   cross-KEM ticket resumption attacks by construction.
