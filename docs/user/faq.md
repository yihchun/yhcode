# FAQ

## Is YHcode a harness?

No. A harness turns an LLM into an agent (tools, execution loop, and results)—like Claude Code's Agent SDK or Codex App Server. YHcode drives those harnesses through one fast interface; it does not work without at least one installed agent.

Bring your own: Claude Code, Codex, Grok Build, OpenCode, Google Antigravity, Kiro, Pi, Muse Code, fx, GitHub Copilot, or any [ACP agent](./providers-acp.md). See [Provider setup](./install.md#providers). (Longer read: [What is a harness?](https://t3.gg/blog/post/what-is-a-harness))

## Why use YHcode instead of Claude Code or the Codex app?

- **Bring your own subscription**: Use Claude, Codex, and every other agent you already have installed in one place.
- **Remote-first**: Run `yhcode up` on any box and drive it from anywhere.
- **Native mobile app**: Approve steps, review PRs, and steer threads from iOS and Android.
- **Open source (MIT)**: Fork the source code under your own branding if you ever want something different.

## Can I use YHcode with my Claude Code subscription?

Yes.

## How much does YHcode cost?

Nothing. You pay your own model/agent providers and host YHcode yourself.

## Is YHcode the same as T3 Code?

No. YHcode is an independent, unofficial fork of the open-source [T3 Code](https://github.com/pingdotgg/t3code). It is not affiliated with, endorsed by, or supported by T3 Tools, Inc. It installs as `yhcode`, keeps its data in `~/.yhcode`, and turns off T3 Connect and upstream telemetry. Both can be installed on one machine, and you can [bring your T3 Code data over](./thread-migration.md).

## Can I fork or redistribute YHcode?

Yes, for the source code. The [MIT License](https://github.com/yihchun/yhcode/blob/yihchun/LICENSE) covers source code only—not T3 Code's trademarks, name, wordmark, logos, or icons. Any public fork or build must use its own branding and clearly state that it is unofficial and not affiliated with T3 Tools, Inc. See [TRADEMARK.md](https://github.com/yihchun/yhcode/blob/yihchun/TRADEMARK.md).

## Can I use T3 Connect with YHcode?

No. T3 Connect is a cloud service for T3 Code and is disabled in YHcode builds. Use a LAN, [Tailscale](./remote-access.md#tailscale-https), or SSH route instead.

## Why is my Claude 5-hour limit draining so fast?

Claude in YHcode drains your 5-hour limit at the same rate as Claude Code directly (an earlier Anthropic Agent SDK discrepancy has been resolved). If you still see it, [update YHcode](./updating.md) on the machine running your agents.

## How do I use YHcode remotely?

Your agents run wherever the YHcode server runs (desktop, server, or VPS). Run `yhcode up` on that machine and connect over your LAN, Tailscale, or SSH. See [Remote access](./remote-access.md).

## How do I use YHcode on my phone?

Build and install the YHcode mobile app, then connect it to your computer with a pairing link. The phone is a remote control—your host computer runs the agents and must stay on. See [Mobile app](./install.md#mobile-app) and [Remote access](./remote-access.md).

## Why does a machine keep disconnecting?

Open **Settings → Environments**, select the machine, and choose **Details**—the first failed check identifies the cause. Adding a second route, such as Tailscale, gives YHcode something to fall back to ([Reach one machine several ways](./remote-access.md#reach-one-machine-several-ways)).

## Will I get banned for using my subscription?

No. YHcode stays within the TOS of Claude Code, Codex, Google Antigravity, Grok Build, and official ACP bindings.

## Can I add a bunch of accounts for one provider?

YHcode intentionally does not include an automatic multi-account switcher to avoid risking provider TOS bans. Adding a separate work/personal account is supported ([Codex](./providers-codex.md#use-multiple-accounts), [Claude](./providers-claude.md#multiple-accounts-and-presets)). For larger pools managed externally (e.g. via [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI)), YHcode can display pooled limits under Usage ([Connect a hub](./usage.md#connect-a-cliproxyapi-hub)).

## Can I use an API key or OpenRouter instead of a subscription?

Yes. Add another provider instance in **Settings → Providers** with its own environment variables and endpoint (your subscription setup stays untouched). See [OpenRouter for Claude](./providers-claude.md#openrouter-and-local-routers) and [Providers](./install.md#providers).

## Does YHcode support local models?

No. YHcode focuses on frontier coding agents.

## Does my code go to YHcode or T3 servers?

No. Code and prompts go directly from your machine to your chosen provider. YHcode has no servers of its own, and T3 Connect is disabled.

Telemetry is **Off** by default, and YHcode builds have no telemetry endpoint configured. See [Product usage data](./telemetry.md).

## Worktrees are eating my disk. How do I clean them up?

Enable automatic cleanup in **Settings → Worktrees → Cleanup**, or run **Delete now** in **Settings → Maintenance → Cleanup**. See [Storage cleanup](./project-settings.md#storage-cleanup).

## Is there voice input?

Yes—on-device speech on iOS, Android, and macOS 26+ desktop, or via a paired environment on web/desktop/mobile. See [Voice input](./voice-input.md).

## Does it work on Windows, Mac, and Linux?

Yes, all three (desktop app and CLI). Note: there is no standalone `yhcode` binary for Intel Macs (build a server from source there), and Windows users can also run agents inside WSL. See [Install](./install.md).

## Why is my provider not showing up?

Usually the provider CLI is not installed, not signed in, or not on the `PATH` of the **server machine** (especially with version managers). Authenticate on the server machine first (e.g. `codex login` or `claude auth login`) and set **Command** in **Settings → Providers** if needed.
