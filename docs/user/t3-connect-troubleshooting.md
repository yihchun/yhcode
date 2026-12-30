# T3 Connect troubleshooting

> **T3 Connect is disabled in YHcode.** It is a cloud service of the upstream T3 Code project, and `yhcode connect` only reports that it is off. To reach a YHcode machine from another device, use a LAN, Tailscale, or SSH route ([Remote access](./remote-access.md)). This page is kept for diagnosing T3 Connect links shown by upstream T3 Code clients.

A T3 Connect connection passes through four stages:

1. **This device** reaches T3 Connect over the internet.
2. **T3 Connect** verifies your sign-in and host link.
3. **The host's tunnel** (`cloudflared`) forwards the request to the host.
4. **YHcode on the host** answers.

When a connection fails, open **Settings → Environments**, select the environment, and choose **Details** (**What went wrong** on mobile)—the first failed stage identifies the cause below. On the host itself, run `yhcode connect status` or check **Settings → Sharing & access**.

## The host's tunnel is offline

T3 Connect could not reach the host's tunnel (host is asleep/offline, YHcode isn't running, or outbound port 7844 is blocked).

1. Confirm the host is awake and running YHcode.
2. Run `yhcode connect status` on the host.
3. If the host was offline for 7+ days on an older version, start and update YHcode on the host to recreate its tunnel.

## Port 7844 is blocked on the host

`cloudflared` connects outbound to Cloudflare on **TCP and UDP port 7844** (normal web traffic still works when 7844 is blocked).

- **Tailscale exit node**: Run `tailscale set --exit-node=` on the host or allow outbound 7844 on the exit node.
- **Work VPN / firewall**: Allow outbound TCP/UDP 7844, or bypass T3 Connect by adding a direct Tailscale route ([Reach one machine several ways](./remote-access.md#reach-one-machine-several-ways)).

## The tunnel works, but YHcode does not answer

The tunnel is up, but YHcode didn't respond on `127.0.0.1` (crashed, starting up, port changed, or `T3CODE_HOST` bound only a non-loopback IP).

Restart YHcode on the host (`yhcode service restart` for a background service) and run `yhcode connect status`.

## YHcode on the host returned an error

The host answered but couldn't complete the request. A full disk on the host is one cause.

1. Check that the host has free disk space.
2. Restart YHcode on the host (`yhcode service restart` for a background service).
3. If it keeps failing, copy the diagnostics from **Details** and look for the trace ID in YHcode's log on the host.

## The T3 Connect address does not resolve or answer

The host's T3 Connect address failed DNS, TLS, connection, or timed out.

1. Confirm the host is online and run `yhcode connect status`.
2. If only the host fails, check DNS/VPN/proxy (stale DNS caches clear in ~30 minutes).
3. If the address is missing from public DNS, wait: the host asks T3 Connect to publish it again after 5 minutes, and it can take 30 more to appear everywhere.
4. If the address no longer points to this host, re-link it: toggle **T3 Connect** off and on in **Settings → Sharing & access**, or run `yhcode connect link` and restart the server.

## This device can't reach T3 Connect

If the app says **T3 Connect did not answer in time**, T3 Connect itself may be slow. Wait a few minutes while YHcode retries.

If it keeps failing, or the app says **This device can't reach T3 Connect**, check the client device's network:

1. Check for captive portals or dead Wi-Fi.
2. Temporarily disable VPNs, firewalls, ad blockers, or DNS filters (on iPhone, test turning off Wi-Fi **Connectivity Assist**).
3. Try another network or add a direct Tailscale route ([Reach one machine several ways](./remote-access.md#reach-one-machine-several-ways)).

## Sign-in, account, or link problems

- **Different account**: Sign in to the same T3 Connect account on both sides (on host: `yhcode connect logout && yhcode connect`).
- **T3 Connect disabled on host**: Turn on **Settings → Sharing & access → T3 Connect** or run `yhcode connect`.
- **Link not yet applied**: Restart YHcode on the host (`yhcode service restart` or restart desktop app).
- **Expired session**: Sign out of T3 Connect and sign back in.
- **Waiting for device approval**: Approve the displayed code from an existing device or run `yhcode auth connect-device approve <code>` on the host ([Approve new devices](./remote-access.md#approve-new-devices)).
- **Machine limit reached**: Deregister an unused host or [link a paid T3 Chat account](./remote-access.md#more-machines-with-t3-chat), then restart the host.

## The clock is off

T3 Connect uses short-lived signed proofs. Enable automatic date and time on both the host and client device, then retry.

## The host runs an older YHcode

Update YHcode on the host machine ([Updating YHcode](./updating.md)).

## T3 Connect returned an error

| Error                                            | Fix                                                                                                                           |
| ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| `environment_link_limit_exceeded` / tunnel limit | Deregister an unused host or link a paid T3 Chat account, then restart the host.                                              |
| `auth_invalid` / `invalid_bearer`                | Run `yhcode connect login` (or `yhcode connect logout && yhcode connect`), then restart the server.                           |
| Expired or invalid link proof                    | Sync system clock, update YHcode, and restart.                                                                                |
| HTTP 403 (unrecognized)                          | If device approval is on, update the client and approve it; otherwise check proxies/firewalls and save any Cloudflare Ray ID. |
| HTTP 408, 429, or 5xx                            | Temporary—wait a few minutes for automatic retry.                                                                             |

After fixing a permanent error, restart the host (`yhcode service restart` or restart `yhcode serve`). If YHcode stops when SSH disconnects, see [background-service troubleshooting](./background-service.md#troubleshooting).

## Report a problem

Open an issue on [GitHub](https://github.com/yihchun/yhcode/issues) with:

- **Copy diagnostics** from the environment's **Details**
- Output of `yhcode connect status` on the host
- Trace ID (if shown)
- `~/.yhcode/userdata/logs/relay-client.ndjson` (tunnel tokens are already stripped)
