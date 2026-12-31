# FAQ

## What do I pay for?

YHcode is free. Use your existing Claude Code subscription or another [provider account](./install.md#providers). You host it yourself and pay only your own model and agent providers.

## Is YHcode the same as T3 Code?

No. YHcode is an independent, unofficial fork of the open-source [T3 Code](https://github.com/pingdotgg/t3code). It is not affiliated with, endorsed by, or supported by T3 Tools, Inc. It installs as `yhcode`, keeps its data in `~/.yhcode`, and turns off T3 Connect and upstream telemetry. Both can be installed on one machine, and you can [bring your T3 Code data over](./updating.md#bring-over-t3-code-data).

## Can I use T3 Connect with YHcode?

No. T3 Connect is a cloud service for T3 Code and is disabled in YHcode builds. Use a [LAN](./remote-access.md#pair-over-a-lan-or-private-network), [Tailscale](./remote-access.md#tailscale-https), or [SSH](./remote-access.md#desktop-managed-ssh) route instead.

## Can I add a bunch of accounts for one provider?

Add separate work and personal accounts for [Codex](./providers-codex.md#use-multiple-accounts) or [Claude](./providers-claude.md#multiple-accounts-and-presets). YHcode can [show pooled limits](./usage.md#connect-a-cliproxyapi-hub) but won't rotate accounts for you. Check your provider's terms.

## Can I use local models or an API key?

See [Claude routers](./providers-claude.md#openrouter-and-local-routers) and [text generation](./text-generation.md) for titles and summaries. Chat requires a configured agent.

## Where does my code go?

Your host runs the agent, which sends context to its provider. YHcode has no servers of its own, and T3 Connect is disabled. [Telemetry](./telemetry.md) is **Off** by default, and YHcode builds have no telemetry endpoint configured.

## Why is my provider missing?

Check the CLI and sign-in on the host. Set its [Command](./install.md#providers) if the server uses a different `PATH`. For connection failures open **Settings → Environments**, select the machine and choose **Details**. The first failed check identifies the cause.

## Open source licenses

Open **Settings → About → Open source licenses → View licenses** or **Settings → About YHcode → Open source licenses** on mobile. The [MIT license](https://github.com/yihchun/yhcode/blob/yihchun/LICENSE) covers source code only, not T3 Code's trademarks, name or logos. Public forks need [their own branding](https://github.com/yihchun/yhcode/blob/yihchun/TRADEMARK.md) and must state that they are unofficial.
