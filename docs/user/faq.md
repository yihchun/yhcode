# FAQ

## What do I pay for?

YHcode is free. Use your existing Claude Code subscription or another [provider account](./install.md#providers). You host it yourself and pay only your own model and agent providers.

## Is YHcode the same as T3 Code?

No. YHcode is an independent, unofficial fork of the open-source [T3 Code](https://github.com/pingdotgg/t3code). It is not affiliated with, endorsed by, or supported by T3 Tools, Inc. It installs as `yhcode`, keeps its data in `~/.yhcode`, and turns off T3 Connect and upstream telemetry. Both can be installed on one machine, and you can [bring your T3 Code data over](./updating.md#bring-over-t3-code-data).

## Can I use T3 Connect with YHcode?

No. T3 Connect is a cloud service for T3 Code and is disabled in YHcode builds. Use a [LAN](./remote-access.md#pair-over-a-lan-or-private-network), [Tailscale](./remote-access.md#tailscale-https), or [SSH](./remote-access.md#desktop-managed-ssh) route instead.

## Can I add a bunch of accounts for one provider?

YHcode isn't the place to manage a pile of accounts. An auto-switcher would risk getting users banned, so there isn't one.

A separate work account is fine. Setup for two: [Codex](./providers-codex.md#use-multiple-accounts) · [Claude](./providers-claude.md#multiple-accounts-and-presets). For a bigger pool, manage them outside YHcode with a self-hosted proxy like [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI). The upstream maintainer shows one way to do it in [this video](https://www.youtube.com/watch?v=D8PikZ1KhUo) and [this guide](https://gist.github.com/t3dotgg/59a521d2ee8d70aaf90e280c175072af), which you can hand to your agent. Check your provider's terms first, since pooling accounts can get them banned. After you set up a hub, YHcode can show its pooled limits under Usage. [Connect a hub](./usage.md#connect-a-cliproxyapi-hub)

## Can I use local models or an API key?

See [Claude routers](./providers-claude.md#openrouter-and-local-routers) and [text generation](./text-generation.md) for titles and summaries. Chat requires a configured agent.

## Where does my code go?

Your host runs the agent, which sends context to its provider. YHcode has no servers of its own, and T3 Connect is disabled. [Telemetry](./telemetry.md) is **Off** by default, and YHcode builds have no telemetry endpoint configured.

## Why is my provider missing?

Check the CLI and sign-in on the host. Set its [Command](./install.md#providers) if the server uses a different `PATH`. For connection failures open **Settings → Environments**, select the machine and choose **Details**. The first failed check identifies the cause.

## Open source licenses

Open **Settings → About → Open source licenses → View licenses** or **Settings → About YHcode → Open source licenses** on mobile. The [MIT license](https://github.com/yihchun/yhcode/blob/yihchun/LICENSE) covers source code only, not T3 Code's trademarks, name or logos. Public forks need [their own branding](https://github.com/yihchun/yhcode/blob/yihchun/TRADEMARK.md) and must state that they are unofficial.
