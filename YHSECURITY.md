# YHcode Security

This file documents the security boundaries, trust assumptions, and enforcement
points specific to **YHcode** (this fork). Upstream T3 Code’s threat model,
principals, and audit rules remain in [SECURITY.md](./SECURITY.md).

Fork-specific internal security docs live under `docs/internals/_-NN_*.md`
(negative numbers prefixed with `_`) so they stay isolated from upstream’s
numbered docs (`00_`–`17_`+).

## Fork security deltas

- **Pinned post-quantum TLS for direct `http://` connections.** Upgraded
  desktop (including its managed local/WSL2 backends and SSH forwards), local
  CLI (including `yhcode thread`, `feedback`, `workflow`, `usage`, `browser open`,
  and `mcp-stdio`), spawned provider `/mcp` and `/mcp/up/*` sessions (via the
  pinned-TLS stdio bridge and Pi's pinned-TLS extension), local/SSH
  `expo-device-hub` proxies, and server-to-server peer-link clients
  automatically wrap direct `http://` routes—including loopback—in TLS 1.3 with
  hybrid post-quantum key exchange (`X25519MLKEM768` preferred), self-signed
  server identity certificates (`ML-DSA-65` + `P-256` on OpenSSL 3.5+, `P-256` on
  Electron/BoringSSL), and `POST /api/auth/key-pin` MAC authentication.
  Desktop's managed local and WSL2 backends learn active TLS pins through their
  authenticated startup channels (`serverReady` on `fd5` for native backends;
  HMAC-authenticated `/.well-known/t3/desktop-readiness?tls=1` for WSL2) and
  own an ephemeral, store-free pinned TLS forwarder per backend instance before
  any bootstrap secret or bearer token crosses the socket (never writing into
  `DesktopPinnedTlsStore`). Desktop SSH similarly learns the remote server's
  TLS pins over the host-key-authenticated SSH exec channel and owns an
  ephemeral, store-free pinned TLS forwarder per SSH tunnel before any
  credentialed HTTP request crosses the loopback tunnel, failing closed if the
  remote server does not establish pinned TLS. Local CLI pinning fails closed
  on `http://` origins whenever `ServerSecretStore` lacks a matching stored
  identity. Desktop's loopback forwarders enforce local OS-user socket
  ownership on Linux, macOS, and Windows (handle-pinned double-checked
  `GetExtendedTcpTable` + SID check). See
  [Pinned TLS for direct connections](./docs/internals/_-01_pinned-tls.md) and
  its Tamarin proofs in
  [`docs/internals/_-01_pinned-tls/`](./docs/internals/_-01_pinned-tls/).
- **Encrypted-transport boundary (replaces the plain-HTTP bullet in
  `SECURITY.md`).** The server trusts `X-Forwarded-Proto: https` only from
  loopback reverse proxies (never non-loopback peers), rejects **all**
  cleartext `Authorization: Bearer` traffic and token exchanges
  (`/oauth/token`, `/oauth/mcp/token`, `/oauth/mcp/revoke`, `/mcp`, `/mcp/up/*`,
  `/api/peer-link/*`, peer thread relay) on every interface including loopback,
  and rejects all cleartext credentials (`DPoP`, `wsTicket`, browser cookies,
  `/api/auth/browser-session`, `McpOAuth.approve`, signed `/api/assets/*`,
  `/api/attachments/*`, `/api/speech/audio`) that do not arrive directly from a
  same-machine loopback client (denying both non-loopback peers and remote
  clients arriving through a local plain-HTTP proxy or tunnel carrying
  `X-Forwarded-For`, `Forwarded`, or `CF-Ray` without
  `X-Forwarded-Proto: https`). Legacy 12-character plaintext opt-ins
  (`--allow-plaintext`), pre-TLS fallbacks, and cross-origin plain-HTTP bearer
  pairing are removed. Plain HTTP is limited to direct same-machine loopback
  browser cookie sessions (including dev-mode Vite proxy). Mobile clients
  connect over HTTPS (e.g. Tailscale Serve) until native mobile TLS pinning
  lands.
- **T3 Connect disabled.** T3 Connect, Clerk cloud authentication, hosted relay
  tunnels, and Connect-backed guest links are disabled across the server, CLI,
  web, desktop, and mobile apps
  ([`managedLimits.ts`](./apps/server/src/policy/managedLimits.ts),
  [`publicConfig.ts`](./apps/server/src/cloud/publicConfig.ts)).
- **Telemetry disabled by default.** Upstream analytics endpoints and keys are
  removed and telemetry defaults to off
  ([`AnalyticsService.ts`](./apps/server/src/telemetry/AnalyticsService.ts)).
- **Collaborators (beta).** A new principal: a named person the owner shares
  single threads with, who pairs with a pairing link or Peer Link code bound to
  them. They reach only threads shared with them, and what each share's level
  allows. `read` runs nothing on the host; every higher level drives the host's
  agents. See [Collaborators](#collaborators) and
  [Thread collaborators](./docs/internals/_-02_collaborators.md).
- **Signed asset URLs (amends finding 5 in `SECURITY.md`).** Signed asset URLs
  last until they expire, except those minted for a collaborator, which are
  checked again on every use.
- **`filesystem:read` (amends finding 9 in `SECURITY.md`).** `filesystem:read`
  covers the whole OS account, except for a collaborator, whose reads stay inside
  the roots of threads shared with them.

## Collaborators

Collaborators are named people the owner shares single threads with, each share
at one of four levels. Only `read` is a security boundary:

- **`read`** is real isolation. The collaborator sees the shared thread, its
  subagents and the files under that thread's project or worktree, and nothing
  else. Nothing they can do starts a turn, a terminal, a file write, a Git or
  pull request change, a device or preview action, or speech on the host's
  keys.
- **`read_fork`, `write_content` and `write_full`** are not. Each lets the
  collaborator make an agent run on the host as the host's OS user, with the
  host's provider credentials and filesystem, and a prompt is enough to steer
  that agent anywhere its runtime mode allows. Above `read`, YHcode keeps a
  trusted teammate to their threads and out of host administration (settings,
  providers, access, relay), stops `write_content` from settling, archiving or
  deleting the owner's thread, holds their agents to the runtime-mode ceiling
  the owner sets for them (below Full access they can answer an agent's
  questions but not approve its tools), and records who sent each prompt. None
  of that holds against a malicious collaborator. Isolation from one needs a
  separate OS user, container or VM.

The MCP fence on a shared or collaborator-made thread's agent is cosmetic. It
keeps T3's own tools for pull requests, issues, other threads, projects and
linked environments out of the agent's reach, so a teammate doesn't wander into
them by accident. It is not a boundary: the agent keeps the device tools, and its
shell runs as the host's OS user with the host's credentials (`gh`, `curl`, the
filesystem). A way around the fence is not a finding. A collaborator's own MCP
client, connected over a Peer Link, is different: it acts as the collaborator, so
its tool list is enforced like the rest of their access.

Unsharing, revoking and turning collaborator sharing off end the collaborator's
open streams, sockets, downloads and MCP calls at once. Signed asset URLs minted
for a collaborator are checked again on every use, unlike the owner's.

## Additional boundaries (fork-specific)

In addition to the boundaries in [SECURITY.md](./SECURITY.md#a-real-finding-crosses-one-of-these),
a real finding in YHcode crosses one of these:

1. **Pin, encrypted-transport, or downgrade escape.** Sending credentials or a
   pairing code in clear over a direct route; accepting `Authorization: Bearer`,
   `/oauth/token`, `/oauth/mcp/token`, `/oauth/mcp/revoke`, `/mcp`, or
   `/mcp/up/*` over unencrypted HTTP on any interface; accepting non-loopback
   or proxy-forwarded plain-HTTP credentials (without `X-Forwarded-Proto: https`
   from a loopback proxy) or trusting `X-Forwarded-Proto: https` from a
   non-loopback peer; silently downgrading an `ml-dsa-65` pin back to `p256`;
   accepting classical-only ECDHE instead of mandatory hybrid post-quantum key
   exchange; or answering `POST /api/auth/key-pin` on a non-direct or resumed
   TLS socket.
2. **Pin-key or TLS ticket isolation failure.** Returning `pinKey` outside a
   direct TLS pairing response; keeping `pinKey` across a trusted `https://`
   pin replacement or re-pairing; resuming a TLS session ticket across pins; or
   resuming with PSK-only `psk_ke` without fresh ephemeral key exchange
   (`psk_dhe_ke`).
3. **Incomplete offline compromise recovery.** Any pre-recovery session token,
   pairing code, or `pinKey` remaining accepted after `yhcode auth recover` (other
   than the dev-only `T3CODE_DEV_AUTH_TOKEN`).
4. **Collaborator escape.** A collaborator's session or link reading a thread,
   project or file that was not shared with them, acting above a share's level
   through YHcode's own routes, or keeping access after an unshare, a revoke, or
   collaborator sharing being turned off. For a `read` collaborator, also
   anything that makes something run on the host.

## Intended, not vulnerabilities (fork-specific)

- **Remaining local-host paths outside pinned TLS.** Same-machine loopback
  browser cookie sessions on `http://127.0.0.1` / `localhost` (browsers cannot
  pin self-signed TLS certificates without CA warnings), plain-HTTP Vite dev
  proxy traffic in development mode, and the ephemeral single-connection
  loopback Playwright CDP relay in
  [`DesktopBrowserChannel.ts`](./apps/server/src/preview/DesktopBrowserChannel.ts)
  (guarded by a 192-bit per-tab path secret, loopback peer check, and Origin
  rejection). Mobile clients require HTTPS (e.g. Tailscale Serve) until native
  mobile TLS pinning lands.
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
- **Collaborators above `read` run the host's agents.** A collaborator above
  `read` can make the host's agents run as the host's OS user, with the host's
  provider credentials and filesystem. A prompt they send to an agent with enough
  access can therefore reach anything that agent can, including YHcode's own data
  directory and `yhcode auth session issue`. `read_fork`, `write_content` and
  `write_full` are guardrails for trusted teammates, not isolation from a
  malicious one; see [Collaborators](#collaborators).

## Where fork enforcement lives

- Key-pin primitives, MAC, SPKI OID parsing, and algorithm priority:
  [`packages/shared/src/keyPin.ts`](./packages/shared/src/keyPin.ts),
  [`packages/shared/src/selfSignedCert.ts`](./packages/shared/src/selfSignedCert.ts)
- Pinned TLS 1.3 client, mandatory hybrid PQ KEM, `psk_dhe_ke` check, and per-pin contexts:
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
- Desktop pinned TLS forwarder, ephemeral local-backend and SSH pinned TLS
  forwarders, local socket-owner check, and encrypted pin store:
  [`apps/desktop/src/tls/DesktopPinnedTlsForward.ts`](./apps/desktop/src/tls/DesktopPinnedTlsForward.ts),
  [`apps/desktop/src/tls/PinnedLoopbackForward.ts`](./apps/desktop/src/tls/PinnedLoopbackForward.ts),
  [`apps/desktop/src/backend/DesktopLocalBackendTlsForwarder.ts`](./apps/desktop/src/backend/DesktopLocalBackendTlsForwarder.ts),
  [`apps/desktop/src/backend/DesktopBackendManager.ts`](./apps/desktop/src/backend/DesktopBackendManager.ts),
  [`apps/desktop/src/backend/DesktopLocalEnvironmentAuth.ts`](./apps/desktop/src/backend/DesktopLocalEnvironmentAuth.ts),
  [`apps/desktop/src/ssh/SshPinnedTlsForwarder.ts`](./apps/desktop/src/ssh/SshPinnedTlsForwarder.ts),
  [`apps/desktop/src/ipc/methods/sshEnvironment.ts`](./apps/desktop/src/ipc/methods/sshEnvironment.ts),
  [`packages/ssh/src/tunnel.ts`](./packages/ssh/src/tunnel.ts),
  [`apps/server/src/cli/sshHelper.ts`](./apps/server/src/cli/sshHelper.ts),
  [`apps/desktop/src/net/LocalSocketOwner.ts`](./apps/desktop/src/net/LocalSocketOwner.ts),
  [`apps/desktop/src/tls/DesktopPinnedTlsStore.ts`](./apps/desktop/src/tls/DesktopPinnedTlsStore.ts)
- Local CLI pinned transport (HTTP API, WebSocket, and MCP commands) and
  pinned-TLS stdio MCP bridge:
  [`apps/server/src/cli/runningServer.ts`](./apps/server/src/cli/runningServer.ts),
  [`apps/server/src/cli/thread.ts`](./apps/server/src/cli/thread.ts),
  [`apps/server/src/cli/usage.ts`](./apps/server/src/cli/usage.ts),
  [`apps/server/src/cli/browser.ts`](./apps/server/src/cli/browser.ts),
  [`apps/server/src/cli/acpMcpBridge.ts`](./apps/server/src/cli/acpMcpBridge.ts),
  [`apps/server/src/mcp/AcpMcpStdioBridge.ts`](./apps/server/src/mcp/AcpMcpStdioBridge.ts),
  [`apps/server/src/mcp/McpSessionRegistry.ts`](./apps/server/src/mcp/McpSessionRegistry.ts),
  [`apps/server/src/mcp/McpHttpServer.ts`](./apps/server/src/mcp/McpHttpServer.ts),
  [`apps/server/src/mcp/McpGatewayHttp.ts`](./apps/server/src/mcp/McpGatewayHttp.ts)
- Pinned ephemeral TLS for local and SSH device hubs:
  [`apps/server/src/device/deviceHubTlsPreload.raw.mjs`](./apps/server/src/device/deviceHubTlsPreload.raw.mjs),
  [`apps/server/src/device/LocalDeviceHost.ts`](./apps/server/src/device/LocalDeviceHost.ts),
  [`apps/server/src/device/SshDeviceHost.ts`](./apps/server/src/device/SshDeviceHost.ts),
  [`apps/server/src/device/DeviceHubProxy.ts`](./apps/server/src/device/DeviceHubProxy.ts)
- Server-side encrypted-transport and proxy-trust enforcement:
  [`apps/server/src/requestUrl.ts`](./apps/server/src/requestUrl.ts),
  [`apps/server/src/auth/EnvironmentAuth.ts`](./apps/server/src/auth/EnvironmentAuth.ts),
  [`apps/server/src/auth/http.ts`](./apps/server/src/auth/http.ts),
  [`apps/server/src/auth/McpOAuth.ts`](./apps/server/src/auth/McpOAuth.ts),
  [`apps/server/src/http.ts`](./apps/server/src/http.ts)
- Spawned agent parent-death cleanup:
  [`apps/server/src/process/agentScope.ts`](./apps/server/src/process/agentScope.ts),
  [`apps/server/src/process/windowsJob.ts`](./apps/server/src/process/windowsJob.ts)
- Client route policy and learned-pin sync:
  [`packages/client-runtime/src/connection/onboarding.ts`](./packages/client-runtime/src/connection/onboarding.ts),
  [`packages/client-runtime/src/connection/routes.ts`](./packages/client-runtime/src/connection/routes.ts),
  [`packages/client-runtime/src/connection/resolver.ts`](./packages/client-runtime/src/connection/resolver.ts)
- Collaborators:
  [`apps/server/src/collaboration/ThreadAccessService.ts`](./apps/server/src/collaboration/ThreadAccessService.ts),
  [`apps/server/src/auth/CollaboratorRpcPolicy.ts`](./apps/server/src/auth/CollaboratorRpcPolicy.ts),
  the HTTP allowlist in [`apps/server/src/auth/http.ts`](./apps/server/src/auth/http.ts),
  [`apps/server/src/mcp/McpCollaboratorAccess.ts`](./apps/server/src/mcp/McpCollaboratorAccess.ts)

## Fork internal security docs

- [_-01 · Pinned post-quantum TLS](./docs/internals/_-01_pinned-tls.md)
  ([Tamarin models](./docs/internals/_-01_pinned-tls/))
- [_-02 · Thread collaborators](./docs/internals/_-02_collaborators.md)
