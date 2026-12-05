# Remote architecture

Each connection joins a client to one environment over HTTP and WebSocket. Direct access, Tailscale,
SSH, and T3 Connect change how the client reaches the server; they do not introduce a different
execution model.

## Identity is independent of the route

- An environment keeps its ID across restarts and endpoint changes. Repository identity can
  correlate clones across environments (preferring `upstream` for PR features, grouping forks by
  `origin`), but work never silently crosses environments.
- [Environment ID initialization](../../apps/server/src/environment/ServerEnvironment.ts) publishes
  atomically and retains repair state so concurrent initializers choose the same winner; do not
  sweep that recovery state as temp cleanup.
- **Routes are untrusted hints.** Only the connecting client can prove reachability. Never fall back
  to loopback when a shareable endpoint is unavailable (loopback names the client's own machine).
  Verify a direct or learned route answers as the expected environment before sending credentials,
  and never let a token paired over HTTPS downgrade to plain HTTP.
- Pull request routing trust covers the saved route set: adding or changing a route revokes trust;
  reordering does not.

## Peer links

A [peer link](../../apps/server/src/peer/PeerLinks.ts) lets one environment's agents work in another
by signing in to the target's `/mcp` as an ordinary OAuth client (`t3code-peer-link`). The receiving
side lists and revokes it in Sharing & access like any other session, and owns its expiry/renewal.

- **Mode ceilings always narrow.** Forwarded calls carry the calling agent's modes in
  `T3-Mode-Limit`, which the receiving `/mcp` can only intersect downward with the link's approved
  access.
- **Non-full-access links are fenced by `linkOrigin`.** Threads launched by a peer link (and their
  derived forks, subagents, and spawned threads) carry an immutable `linkOrigin` stamp enforced in
  shared access rules ([`mcp/linkOrigin.ts`](../../apps/server/src/mcp/linkOrigin.ts)). Below full
  access, linked work can mutate only threads with the same origin, cannot touch projects, settings,
  scheduled tasks, or further links, and skips project setup scripts and worktree layout commands
  (in a project that declares a layout, a worktree launch or handoff for such a thread fails;
  restoring a missing folder brings back plain checkouts). Full-access links are not fenced because
  their agents already run as the receiving OS user. Being unfenced only answers who asked: a
  layout command still runs only with a person's approval of its text, and for an agent only from
  a thread in Full access, both checked in
  [`TaskFolders`](../../apps/server/src/workspace/TaskFolders.ts) at every run.
- **A collaborator's link acts as that collaborator.** A Peer Link code minted for a
  [collaborator](../../YHSECURITY.md#collaborators) links their environment as them. Every `/mcp` call
  on it resolves through their shares and the tool allowlist in
  [`McpCollaboratorAccess`](../../apps/server/src/mcp/McpCollaboratorAccess.ts), whatever access the
  link was approved at: unlike `linkOrigin`, full access does not unfence it. It never forwards to
  this environment's own linked environments and gets no milestone events. Unless
  `collaboratorRelayedPeerLinksEnabled` is on, it is refused over T3 Connect at the approval page
  (leaving the code unspent) and on every `/mcp` and linked-thread request. A request counts as
  relayed when it carries `cf-ray`, which Cloudflare's edge sets on all tunnel traffic; a spoofed
  one only gets a direct caller refused ([`isRelayedRequest`](../../apps/server/src/auth/utils.ts)).
- **Shared threads keep a sticky MCP fence.** Sharing a thread fences what its agents reach over
  T3 Code's MCP tools: a thread one collaborator borrowed sees what that collaborator sees, and any
  other share limits the thread to itself and its subagents. The fence lives in the thread's
  collaboration state, passes to subagents and to the owner's forks, and survives unsharing and
  revoking, because the agent's context still holds what collaborators wrote. Only an owner's
  fresh-context start with nobody shared clears it
  ([`ThreadCollaboration.ts`](../../apps/server/src/orchestration-v2/ThreadCollaboration.ts)).
- **Namespace idempotency keys.** All callers on the linking side share one session on the receiving
  side, so idempotency keys must be hashed with the caller's namespace before forwarding.
- **Clients read linked threads as standard thread streams.**
  [`PeerThreadRelay`](../../apps/server/src/peer/PeerThreadRelay.ts) proxies the same stream format
  read-only so there is no second transcript schema to maintain.

## Collaborators and guest links

Both share one thread with another person, and they stay separate. A
[guest link](../../apps/server/src/guest/GuestShareService.ts) is an HMAC token served only through
T3 Connect: never a session, it reads one thread and proposes messages the owner approves.
Collaborators are named principals with their own sessions. They pair over direct routes (LAN,
tailnet, VPN or an HTTPS proxy) and need no T3 Connect; what they reach is decided per thread
([environment auth](./04_environment-auth.md#non-standard-principals)). Guest links did not change
for collaborators.

## Hosted web is a client

The hosted web app stores its connection catalog in the browser and connects directly to each
environment without proxying traffic. A [hosted pairing URL](../../apps/web/src/hostedPairing.ts)
puts the backend target in the query and the pairing secret in the URL fragment so the secret never
reaches the hosted origin, then strips it from history.

## Desktop previews tunnel loopback

A desktop webview for a remote environment keeps `localhost` URLs and tunnels loopback connections
through `/api/preview/tunnel` on the environment's own origin:

- **Fixed SOCKS5 proxy, not PAC.** Chromium ignores PAC scripts for loopback hosts. Use a fixed
  proxy that routes only loopback through the tunnel (excluding link-local addresses) and never
  falls back directly—a failed or disabled tunnel must error rather than silently load the
  reviewer's own localhost.
- **Media tickets and local-owner check.** Desktop main holds no environment credentials, so the
  renderer supplies a media ticket per connection (also tracking route switches). Because Chromium
  cannot authenticate to SOCKS5 and a forwarded port is a plain local port, on Linux and macOS both
  listeners serve only connections the system attributes to the current OS user (`/proc/net/tcp`
  on Linux, `lsof` on macOS), and a connection whose owner cannot be read is refused. On Windows
  the listeners do not check the owner.

## Access and process ownership are separate

- Tailscale supplies an endpoint for normal pairing; auth remains the environment's responsibility.
- [SSH cleanup](../../packages/ssh/src/tunnel.ts) stops a remote server only if the launcher started
  it; a server discovered already running must survive client disconnect.
- Remote servers outlive client releases. Clients negotiate features via advertised capabilities
  rather than assuming version parity. Process replacement uses the
  [update protocol](./07_server-updates.md).
