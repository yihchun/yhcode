# Thread collaborators

Collaborators are named people the owner shares single threads with. Each pairs as their own
principal over a direct route and reaches only what their shares allow. Only `read` is a security
boundary; see [YHSECURITY.md](../../YHSECURITY.md#collaborators) for the threat boundary and the
enforcement map, and [environment auth](./04_environment-auth.md) for the session model this
builds on.

## Principal and enforcement

- **Collaborators are a principal, not a set of scopes.** A collaborator's session holds scopes
  capped by its pairing profile, but what it reaches is decided per thread: `COLLABORATOR_RPC_POLICY`
  for every socket method ([`CollaboratorRpcPolicy.ts`](../../apps/server/src/auth/CollaboratorRpcPolicy.ts)),
  an endpoint allowlist in the authenticated HTTP middleware ([`auth/http.ts`](../../apps/server/src/auth/http.ts)),
  checks on raw routes, and [`McpCollaboratorAccess`](../../apps/server/src/mcp/McpCollaboratorAccess.ts)
  on `/mcp`. Each refuses by default, so a new method, endpoint or tool stays owner-only until
  someone scopes it. The HTTP allowlist keys on the group's and endpoint's `identifier`: an
  `HttpApiEndpoint`'s `name` is its constructor's, the same for every endpoint.
- **The principal is bound end to end, never inferred.** Every `SessionStore` issuance names the
  owner or a collaborator. The collaborator id is signed into session claims and WebSocket tickets
  and stored on the session row; verify, renew, ticket checks and `awaitInvalidation` compare it,
  so a renewal never moves a client to another principal. Session reads join `collaborators`, so a
  revoke takes effect before its cascade finishes. Pairing links and MCP OAuth codes carry the
  principal beside their subject, not in it: a direct collaborator link keeps `one-time-token`
  (so DPoP renewal and managed policy still apply) and a Peer Link code keeps
  `mcp-approval:peer-link:<access>`, without `settings:write`. The MCP token exchange checks the
  collaborator is still live and was not signed out since approval, and `authenticateMcpClient`
  applies their current runtime-mode ceiling on every call.
- **Refuse a collaborator's code before spending it.** Redemption fails without consuming the code
  when the client lacks `collaborator-access-v1` (it would show a collaborator the owner's
  controls), when the collaborator is revoked, or when a direct link is redeemed at the MCP
  approval page. The WebSocket upgrade checks the capability again.
- **A server without collaborators must not spend their codes.** Collaborator codes store
  `COLLABORATOR_LINK_PROOF_KEY` as their proof key, which no JWK thumbprint matches, so a rolled-back
  server that ignores `collaborator_id` refuses them instead of signing in an owner. Read it back as
  unbound, never as a real key.
- **Turning collaborator sharing off signs collaborators out.** It runs every active collaborator's
  revoke cascade (sessions, unspent links, pending MCP codes) but keeps the collaborators and their
  shares, so turning it back on revives no credential: devices pair again. A server that starts
  with sharing off runs the same cascade, in case the setting changed while it was down.
- **A sign-out is a generation, not only a cascade.** The sharing switch lives in settings, outside
  SQLite, so a check of it cannot be atomic with a write. Each sign-out advances the collaborator's
  `sign_out_generation` in its cascade's transaction; a code records the generation read before the
  sharing check, and redemption and session issuance compare it inside their transactions. A code
  or sign-in that raced a sharing off-and-on is refused. Until a failed sign-out succeeds, no
  collaborator gets in whatever the setting says. That pending state is stored before the cascade
  (before `false`, when the owner turns sharing off) and cleared in its transaction, so it
  survives a restart, which retries it before admitting anyone.
- **Every turn-off the settings see is owed a sign-out, counted in memory.** A hand edit off and
  back on can land before `CollaboratorService` acts on either, so the settings service counts each
  load or write that sees `false` (`collaboratorSharingDisables`), and a sign-out settles the count
  it read before starting. Collaborators are admitted only while every counted turn-off is settled.
  The count never touches SQLite: settings load inside callers' transactions (issuing a session
  reads the switch in its write transaction), so a write there deadlocks or rolls back. Reloads
  under the settings write lock (the watcher's, startup's and each write's) store the pending row
  after reloading, for a restart, and admission does not depend on that write. A reload's check
  and store of that row and a sign-out's clear and settle share one lock, taken after the settings
  write lock and before the SQLite writer, so a stale store never lands after a clear; a sign-out
  clears the row only if no turn-off was seen since it started. Turning sharing on decides whether
  to sign everyone out from the file it reloads under the settings write lock, not the cached
  settings. Every one of these decisions reads the switch with managed policy locks applied: a
  stored `false` under a lock on is not a turn-off. Sessions, socket calls and signed asset and upload URLs all ask the same gate
  (`EnvironmentAuth.collaboratorsAdmitted`), never the setting alone.
- **Only a revoked collaborator's own credential learns why.** A token whose signature verifies,
  for a collaborator who was revoked or signed out by turning sharing off, is answered with
  `collaborator_access_ended` (and `collaboratorAccessEnded` on `/api/auth/session`) so their
  client says their access ended instead of "offline". Any other refused credential, including a
  forged one, gets the generic `invalid_credential`.
- **The linking side never reuses a collaborator's link.** A link that acts as a peer's
  collaborator records `peer_collaborator_id` and is replaced by each new code, which may act as
  someone else. Peer-link client pairing refuses any collaborator caller.

## Files and assets

`filesystem:read` normally covers the whole OS account
([filesystem boundary](./04_environment-auth.md#the-environment-is-the-filesystem-boundary)). A
collaborator's reads stay inside the roots of the threads shared with them. Confined reads check
the root's identity before and after pathname-based `git` and `FileFinder` reads (Node's spawn and
FileFinder take pathnames, with no `fchdir` or `openat`), so another host process swapping the
root A→B→A during a read goes undetected; a `read` collaborator cannot modify the host filesystem
to make that swap. Terminal history files in `logsDir` are private server state, read and deleted
under the server's per-thread lock; another host process replacing files directly inside the live
`logsDir` is outside the collaborator boundary, the same OS-user ceiling. Signed asset URLs are
normally checked only at mint time; a URL minted for a collaborator carries their grant and is
checked again on every use. A known gap: a thread's checkpoint `files` lists (paths and line
counts) still reach a collaborator whose share is a subfolder of a larger repository, although its
diffs do not.

An attachment is signed for a collaborator only with the thread that shows it, matched against
everything that thread displays, a fork's inherited history included. Clients build every
attachment resource with `attachmentAssetResource` so the thread is never left out. A
collaborator's own pending upload, and images they inline before sending, are theirs alone until
a message to the thread (or new thread's project) they named claims them.

## Peer links

- **A collaborator's link acts as that collaborator.** A Peer Link code minted for a collaborator
  links their environment as them. Every `/mcp` call on it resolves through their shares and the
  tool allowlist in [`McpCollaboratorAccess`](../../apps/server/src/mcp/McpCollaboratorAccess.ts),
  whatever access the link was approved at: unlike `linkOrigin`, full access does not unfence it.
  It never forwards to this environment's own linked environments and gets no milestone events.
- **Shared threads keep a sticky MCP fence.** Sharing a thread fences what its agents reach over
  T3 Code's MCP tools: a thread one collaborator borrowed sees what that collaborator sees, and any
  other share limits the thread to itself and its subagents. The fence lives in the thread's
  collaboration state, passes to subagents and to the owner's forks, and survives unsharing and
  revoking, because the agent's context still holds what collaborators wrote. Only an owner's
  fresh-context start with nobody shared clears it
  ([`ThreadCollaboration.ts`](../../apps/server/src/orchestration-v2/ThreadCollaboration.ts)).
- **Captains and sharing exclude each other.** A captain's transcript quotes the private threads it
  drives, and stopping it stops them. `holdsCaptainHistory` therefore covers former captains and
  forks of captains too: they are never shared, and a share stored on one by an older version
  grants nothing. In the other direction, a shared or still fenced thread cannot become a captain.
  The same holds for every thread a captain runs, here or over a link (`isRunByCaptain`).

## Collaborators and guest links

Both share one thread with another person, and they stay separate. A
[guest link](../../apps/server/src/guest/GuestShareService.ts) is an HMAC token served only through
T3 Connect: never a session, it reads one thread and proposes messages the owner approves.
Collaborators are named principals with their own sessions. They pair over direct routes (LAN,
tailnet, VPN or an HTTPS proxy) and need no T3 Connect; what they reach is decided per thread
([non-standard principals](./04_environment-auth.md#non-standard-principals)). Guest links did not
change for collaborators.

## Client connection runtime

A connection acts as the host's owner or as one of its collaborators, and its target records which
(`collaboratorId`) so the answer is known before the first hydration. The registry gives every
environment-scoped reader (`run`, `runStream`, `followStream`) a
[cache view](../../packages/client-runtime/src/connection/actor.ts) partitioned by that principal;
the owner's view is the bare store. Read `EnvironmentCacheStore` inside that scope: a reader outside
it sees only the owner's rows. Pairing as another principal replaces the old routes rather than
adding a route beside them. When the host ends a collaborator's access, the connection blocks with
`failureCause: "access_ended"` and the shell state drops its rows and clears that principal's
cache, so a revoked collaborator does not keep browsing stale threads.
