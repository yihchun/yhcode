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
  `/api/assets/*`, `/api/attachments/*`, `/api/speech/audio`, and every
  `/api/guest/*` share route
  ([`guest/http.ts`](../../apps/server/src/guest/http.ts)) requests that are not
  from a direct loopback client (`isDirectLoopbackClientRequest`:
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
  pin replacement. Pi's extension dials with its own agent and never resumes.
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
  The Desktop main process sends a credentialed SSH request only to the loopback
  URL of a tunnel that is open now, and runs it in that tunnel's scope
  (`withPinnedHttpBaseUrl`): closing the tunnel stops the request before the port
  is free for another process. The renderer's own traffic to that URL, once
  connected, does not go through this check, so a request it sends before it
  notices a closed tunnel can still reach whoever took the port. The pin is only as
  trustworthy as the SSH channel that reported it, and OpenSSH host keys are
  classical: whoever steals or breaks the host key can report their own pin. The
  `mldsa` ratchet of a tunnel ends with that tunnel, since nothing is stored.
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
  The device proxy answers `503` for a hub that has no pinned TLS context
  ([`DeviceHubProxy.ts`](../../apps/server/src/device/DeviceHubProxy.ts)).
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
  `https://` route whose URL the user chose, reported `pins` may install or
  replace the direct-route pin (discarding any old `pinKey`). A T3 Connect relay,
  a route paired over T3 Connect, and a route learned from any other route are not
  trusted to report pins
  (`reportsTrustedTlsPins` in
  [`routes.ts`](../../packages/client-runtime/src/connection/routes.ts)),
  because a relay could otherwise swap the pin for its own key. An environment
  reached only through a relay therefore gets a pinned direct route by pairing.
  Over a pinned connection, a differing pin for the current algorithm is
  ignored, and a stronger advertised algorithm acts only as a hint to run a
  `pinKey`-authenticated `key-pin` upgrade.
- **Mobile forwarder.** `apps/mobile-nitro` terminates pinned TLS in an
  in-process OpenSSL 3.5 loopback forwarder
  ([`HybridT3PinnedTls.cpp`](../../apps/mobile-nitro/Modules/T3PinnedTls/cpp/HybridT3PinnedTls.cpp)).
  Once it has a pin it offers only that certificate's signature algorithm, so a
  client pinned to `p256` stays connected to a dual-cert server until its
  `pinKey` upgrade runs. Nothing stops forwarders when iOS suspends the app: they
  live until iOS reclaims their sockets, and the next `ensureForward` respawns a
  dead one.
- **Mobile loopback boundary.** Neither Android nor iOS lets an app find out
  which app is at the other end of a loopback TCP connection: `SO_PEERCRED` and
  `LOCAL_PEERPID` cover UNIX sockets only, `/proc/net/tcp` and `sock_diag` are
  closed to Android apps, and `getConnectionOwnerUid` is for VPN apps. Another
  app on the device can therefore connect to a live forwarder. It gets a pipe to
  the server without any credentials, and the server still requires a token. The
  residual risk is the reverse: once a forwarder has died, another app could
  bind its old port and receive a request sent before `ensureForward` respawns
  it.
- **A code is redeemed over a resumable connection.** On Desktop and mobile the
  temporary bootstrap forwarder reads the environment descriptor before it
  redeems the code, and caches a TLS ticket from that read. The redeem therefore
  usually resumes, and a resumption shows no certificate. Whoever steals that
  ticket (or the server's ticket key) in between can answer the redeem and read
  the code, the tokens, and the `pinKey` without the pinned private key, even for
  an `ml-dsa-65` pin. Caching stays on: a stolen ticket means one end's memory was
  already read, and the exposure lasts from the descriptor read to the redeem.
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
- **Active CRQC authentication:** Defended on Node peer links and CLI talking to
  standalone Node servers (`ML-DSA-65` + MAC over `algorithms`). Not defended
  while either endpoint authenticates with `P-256` (Electron/BoringSSL today),
  on Desktop SSH routes once the SSH host key is broken, while redeeming a code
  on a `P-256`-only server (the attacker reads the session's `pinKey` and can
  move that client to its own key later), or if a pairing code is reused across
  a `P-256`-only device and an `ML-DSA-65`-capable device while a CRQC breaks
  `P-256`.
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
  (`T3AsImplemented`): code-extracted state machines for the
  credential-emitting transport paths: direct client, local CLI, Desktop SSH
  tunnels, Desktop local (`fd5`) and WSL2 backends, provider `/mcp` and
  `/mcp/up/*` bridges and Pi's extension, and local and SSH `expo-device-hub`.
  Every surface on `createPinnedTlsContext` models full and `psk_dhe_ke` resumed
  handshakes and ticket theft; Pi is ticketless. It also covers SSH host-key
  compromise, several processes holding one MCP bearer, and the server-side
  transport gate.
- [`as_implemented_nitro.spthy`](./_-01_pinned-tls/as_implemented_nitro.spthy)
  (`T3MobileNitroAsImplemented`): code-extracted state machines for
  `apps/mobile-nitro`: bootstrap, redeem (full or resumed, including a man in the
  middle holding the pinned key or the bootstrap ticket), catalog-before-pin
  commit, the loopback forwarder, `pinKey` re-pin and server upgrade from
  P-256-only to dual-cert, `syncReportedPins` with a compromised trusted route,
  the per-environment forget epoch, and the cold-start preconnect gate.

### Running the proofs

Each theory proved in full with Tamarin 1.12.0 and Maude 3.5.1 with zero
well-formedness warnings: `pairing` ~9 s, `repin` ~84 s, `tickets` ~2 s,
`as_implemented` ~920 s (5 GB peak) and `as_implemented_nitro` ~700 s (14 GB
peak). The last two were timed with `-N8` on a 32-core host that was also running
other heavy jobs. When the CPU is oversubscribed, adding `-A128m -qn4` to the `+RTS`
flags speeds up garbage collection (one lemma went from 78 s to 31 s). Keep
`--derivcheck-timeout=240`, since the default times out under load and is reported
as a well-formedness warning:

```bash
tamarin-prover --prove +RTS -N2 -RTS docs/internals/_-01_pinned-tls/pairing.spthy
tamarin-prover --prove +RTS -N2 -RTS docs/internals/_-01_pinned-tls/repin.spthy
tamarin-prover --prove +RTS -N2 -RTS docs/internals/_-01_pinned-tls/tickets.spthy
tamarin-prover --prove --derivcheck-timeout=240 +RTS -N8 -RTS docs/internals/_-01_pinned-tls/as_implemented.spthy
tamarin-prover --prove --derivcheck-timeout=240 +RTS -N8 -RTS docs/internals/_-01_pinned-tls/as_implemented_nitro.spthy
```

If using Maude from a release zip rather than a system package, set `MAUDE_LIB`
to the directory containing `prelude.maude`.

### Verified properties & negative controls

| Theory                 | Security lemmas verified | Honest witnesses | Attack witnesses | Controls falsified |
| ---------------------- | ------------------------ | ---------------- | ---------------- | ------------------ |
| `as_implemented`       | 42                       | 8                | 18               | 9                  |
| `as_implemented_nitro` | 31                       | 7                | 7                | 8                  |

Attack witnesses (`attack_*`) show that each exemption in a secrecy lemma can
fire on its own, so no lemma holds merely because its exemption is unreachable.

Twenty-seven lemmas are **intentionally falsified** to confirm the model catches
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
  `server_gate_loopback_without_forwarded_check`,
  `ssh_request_secrecy_without_live_tunnel_check`
- `as_implemented_nitro.spthy`: `nc0_bootstrap_without_cap_policy`,
  `nc1_no_orphan_pin_on_unsafe_redeem`, `nc2_sync_without_epoch_check`,
  `nc3_repin_without_ratchet`, `nc4_forward_without_pq_kem`,
  `nc5_forward_without_der_pin_check`, `nc6_prefetch_without_wss_guard`,
  `nc7_sync_trusting_any_route`

| Property                                                                                                                                                                                                                                                                                                    | Theory                                   | Result                    |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- | ------------------------- |
| Client pins server’s own cert and active `algorithms` endorsed for its nonce, unless the code leaked first (guess, ML-DSA leak, or broken P-256 redemption)                                                                                                                                                 | `pairing`                                | Verified                  |
| Same without the code-leak condition (`pair_pin_auth_ignoring_guesses`)                                                                                                                                                                                                                                     | `pairing`                                | Falsified (expected)      |
| ML-DSA-capable client on a dual-cert server never pins `p256`, even under CRQC breaking P-256, unless the code leaked first                                                                                                                                                                                 | `pairing`                                | Verified                  |
| Same omitting `algorithms` from the MAC (`no_pqc_downgrade_without_algs`)                                                                                                                                                                                                                                   | `pairing`                                | Falsified (expected)      |
| Same when a second P-256-only device reuses the code under CRQC breaking P-256 (`no_pqc_downgrade_if_p256_device_reuses_code`)                                                                                                                                                                              | `pairing`                                | Falsified (expected)      |
| `pinKey` received over `ML-DSA-65` + PQ-KEM pairing is the server’s and stays secret under CRQC breaking P-256 unless the code leaked first or the pinned ML-DSA key leaks                                                                                                                                  | `pairing`                                | Verified                  |
| Disjoint unsafe classical-ECDHE redemption under HNDL (`pin_key_secrecy_classical_hndl`), zero leaks/guesses                                                                                                                                                                                                | `pairing`                                | Falsified (expected)      |
| Every re-pin or `p256 → ml-dsa-65` upgrade installs a cert and `algorithms` endorsed for that session and nonce unless `pinKey` leaked first (stolen tokens, TLS keys, and CRQC-broken P-256 do not help)                                                                                                   | `repin`                                  | Verified                  |
| Same without the `pinKey`-leak condition (`repin_auth_ignoring_leaks`)                                                                                                                                                                                                                                      | `repin`                                  | Falsified (expected)      |
| Once pinned to `ml-dsa-65`, client never silently re-pins to `p256` via `pinKey` (even if `pinKey` leaked or P-256 broke)                                                                                                                                                                                   | `repin`                                  | Verified                  |
| On a dual-cert server (or after upgrade to dual-cert), client never re-pins to `p256` under CRQC breaking P-256 unless `pinKey` leaked first or server endorsed `p256` before upgrading                                                                                                                     | `repin`                                  | Verified                  |
| Same without `algorithms` in the MAC and the `ml-dsa-65 → p256` ratchet (`no_downgrade_without_algs_and_ratchet`)                                                                                                                                                                                           | `repin`                                  | Falsified (expected)      |
| After a pin learned over trusted `https://`, client never re-pins with its old `pinKey` (even mid-re-pin or mid-upgrade)                                                                                                                                                                                    | `repin`                                  | Verified                  |
| Keeping `pinKey` after recovery (`kept_pin_key_after_recovery`): leaked `pinKey` moves client to attacker key                                                                                                                                                                                               | `repin`                                  | Falsified (expected)      |
| Every request (full or `psk_dhe_ke` resumed) keeps PQ forward secrecy against later TLS/STEK leaks, CRQC P-256 breaks, and HNDL                                                                                                                                                                             | `tickets`                                | Verified                  |
| Resuming under an `ml-dsa-65` pin with an earlier pin’s ticket (`requests_secret_with_stale_tickets`)                                                                                                                                                                                                       | `tickets`                                | Falsified (expected)      |
| Allowing classical ECDHE fallback under HNDL (`requests_secret_with_classical_fallback`)                                                                                                                                                                                                                    | `tickets`                                | Falsified (expected)      |
| Resuming with PSK-only `psk_ke` against a later STEK leak (`requests_secret_with_psk_only_resume`)                                                                                                                                                                                                          | `tickets`                                | Falsified (expected)      |
| On every pinned surface a full-handshake request stays secret unless the pinned key leaked before it, and a resumed one unless that key or the exact ticket it resumed leaked before it (`*_full_pq_forward_secrecy`, `*_resumed_pq_forward_secrecy`); SSH and WSL2 add the exemptions in the next two rows | `as_implemented`                         | Verified                  |
| SSH tunnels: refresh never moves `mldsa` to `p256`, an upgrade retires the `p256` key, closing stops sends, and a tunnel created on `mldsa` stays secret under a CRQC breaking every `p256` TLS key unless the SSH host key leaked and forged its pin                                                       | `as_implemented`                         | Verified                  |
| Desktop local: disarm stops sends; a WSL2 readiness secret counts only if it leaked before that launch verified its pin                                                                                                                                                                                     | `as_implemented`                         | Verified                  |
| MCP bearer stays secret unless a process holding it sends after a leak, so it survives once every holder has exited and none starts later; server revocation stops acceptance at once (`mcp_token_secrecy`, `mcp_token_secret_after_all_holders_exit`)                                                      | `as_implemented`                         | Verified                  |
| Device hubs: closing a local hub or an SSH connection scope stops its sends, and the bearer stays secret unless a send follows a leak; the SSH hub lemmas assume an authentic SSH channel                                                                                                                   | `as_implemented`                         | Verified                  |
| Server transport-gate decision table, and structural key provenance of the direct pin store                                                                                                                                                                                                                 | `as_implemented`                         | Verified                  |
| Controls that each remove one guard: pins missing from the WSL2 MAC, WSL2 pin auth ignoring a secret leak, SSH refresh without the ratchet, no PQ KEM, no pin match on the MCP bridge or device hub, no live-tunnel check on an SSH loopback URL, and the two transport-gate conditions                     | `as_implemented`                         | Falsified (expected)      |
| Mobile bootstrap and re-pin agree with the server on code or session, nonce, algorithm, key and `algorithms`; a server created dual-cert is never pinned on `p256` unless the code was exposed first                                                                                                        | `as_implemented_nitro`                   | Verified                  |
| Every stored pin and forwarder key is the server’s own, unless that registration’s code leaked before its bootstrap, a redeem of that code was read by a man in the middle, its `pinKey` leaked before a re-pin, or a compromised trusted `https://` route reported the key                                 | `as_implemented_nitro`                   | Verified                  |
| The Keychain is written strictly after the catalog, and a claim whose catalog write or `savePin` failed never stores a pin                                                                                                                                                                                  | `as_implemented_nitro`                   | Verified                  |
| Mobile full/resumed per-request PQ forward secrecy, and `mldsa` ratchet secrecy under a CRQC breaking `p256`, with the same scoped exemptions                                                                                                                                                               | `as_implemented_nitro`                   | Verified                  |
| A sync that started before `forgetEnvironment` commits nothing afterward, for an existing or an empty slot and even if `deletePin` failed; trusted replacement retires `pinKey`; the cold-start bearer preconnect is `wss://` only                                                                          | `as_implemented_nitro`                   | Verified                  |
| Mobile controls: bootstrap without the capability policy, Keychain before catalog, sync without the forget epoch, re-pin without the ratchet, classical KEX, no DER pin match, prefetch without the `wss://` guard, and trusting a pin report from any route                                                | `as_implemented_nitro`                   | Falsified (expected)      |
| Honest reachability, including an SSH tunnel created on `mldsa`, resumed sends, an SSH hub reopened after its first scope closed, a clean mobile `p256 → ml-dsa-65` upgrade, and an in-flight sync turned away after a forget                                                                               | all                                      | Verified (`exists-trace`) |
| Attack reachability: key and ticket theft on each surface, SSH host-key forgery, a new SSH tunnel restarting the ratchet, a readiness secret leaked before launch, an MCP bearer stolen after one holder exited, and mobile code, `pinKey`, trusted-route, redeem and bootstrap-ticket compromise           | `as_implemented`, `as_implemented_nitro` | Verified (`exists-trace`) |

### Model abstractions & design consequences

- **TLS abstraction:** `pairing.spthy` and `repin.spthy` model TLS as
  `aenc(k, pk)` (no forward secrecy in those two theories, so any ML-DSA key
  leak counts against `pinKey` secrecy there); `tickets.spthy` models ephemeral
  hybrid-PQ KEM secrets (`~eph`) directly to prove PQ forward secrecy,
  `psk_dhe_ke` resumption, and per-pin ticket isolation.
- **`as_implemented.spthy` boundaries:**
  - Pinned TLS 1.3 is abstracted as `senc(..., kdf(..., ~eph))` with matching
    pinned-key and ticket man-in-the-middle rules. Handshake and MAC derivation
    live in `pairing.spthy`, `repin.spthy`, and `tickets.spthy`.
  - Each send carries a fresh payload, so the forward-secrecy lemmas are per
    request. Reused bearers (`mcpTok`, `hubTok`) have their own lemmas; Desktop's
    `desktopBootstrapSecret` has none. `!PqTicket` is persistent, which
    over-approximates the single ticket slot each context keeps.
  - `direct_pin_store_key_provenance` is structural: no SSH, Desktop local, MCP or
    device-hub rule writes a pin. It does not extract how
    [`DesktopPinnedTlsForward.ts`](../../apps/desktop/src/tls/DesktopPinnedTlsForward.ts)
    pairs, re-pins, syncs, or forgets. Those steps are modeled for the mobile port
    and at the wire level; Desktop's own code for them is covered by its tests.
  - The CLI lemmas, including
    [`connect.ts`](../../apps/server/src/cli/connect.ts), assume the stored
    identity was resolved (`runningServer.ts` fails closed otherwise).
    Exit-triggered disarm and bridge death (`PR_SET_PDEATHSIG`, Windows Job
    object) are also assumptions.
  - SSH host-key compromise is modeled for tunnels only. The `ssh_hub_*` lemmas
    assume an authentic SSH channel: whoever holds the host key can announce a
    device hub of their own.
  - `Ssh_Tunnel_Create` accepts any reported pin, while the code picks the
    strongest algorithm both ends support (`selectTargetPin`), so the model covers
    more tunnels than the code creates.
  - The SSH sends are those made through an open tunnel. The renderer's direct
    traffic to the loopback URL after that tunnel closes is not covered;
    `ssh_request_secrecy_without_live_tunnel_check` shows what it risks.
  - Omitted: the plaintext renderer → loopback forwarder hop (guarded in code by
    port ownership and `isOwnLocalSocket`), the full pin list in the WSL2 MAC (the
    model endorses one `(alg, pk)`), and the optional third-party `agent-device`
    daemon.
- **`as_implemented_nitro.spthy` boundaries:**
  - Exemptions are scoped to one registration. A code counts only if it leaked
    before that registration's own bootstrap verified, and a `pinKey` only if
    exposed before a re-pin of it. A redeem read by a man in the middle exposes
    that code and `pinKey`. `redeem_mitm_root_cause` traces every such redeem to
    a leak of the code, of the pinned key (for a P-256-only server, any CRQC:
    `attack_redeem_mitm_p256`), or of the ticket the redeem resumed
    (`attack_redeem_stolen_ticket`).
  - Modeled forwarders outlive a forget, re-pin, or sync. The code stops them
    (`stopEnvironmentForwards`), so the model allows more sends than the code, but
    no lemma proves that they stop.
  - `bootstrap_dual_env_never_pins_p256` covers servers created dual-cert. An
    upgraded server may still answer P-256-only in the model.
  - `RegPin` is per registration rather than one Keychain slot per environment.
    The per-environment re-pair ratchet, `envPinChangeSeq`, the forget check on
    in-flight pairing claims, and the store's compare-and-swap are enforced in
    `pinnedTls.ts` and `pinnedTlsStore.ts`, not proved.
  - If `deletePin` fails, the epoch still advances, the error surfaces, and the old
    validated pin stays in the Keychain.
  - `pk(sk)` stands for the pinned leaf certificate, so same-key reissuance is
    outside the theory. Onboarding promotes the bootstrap forwarder; its ticket is
    modeled up to the redeem, not its carry-over into the registered forwarder.
    The loopback boundary above is not modeled either.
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
