# Install YHcode

YHcode runs coding agents on your computer (or server) and lets you control them from the desktop app, web app, or mobile app. Install YHcode on the machine where your agents will run first.

## Requirements

You need at least one installed, authenticated coding agent (provider) before starting a thread. You can launch YHcode first and set up providers from the [Welcome page](./welcome-page.md) or **Settings → Providers**.

## Command line

Install the `yhcode` command to `~/.local/bin`. Releases cover Linux x64, Apple Silicon Macs, and Windows x64.

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/yihchun/yhcode/yihchun/scripts/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/yihchun/yhcode/yihchun/scripts/install.ps1 | iex
```

Set `YHCODE_CHANNEL=nightly` for nightly builds or `YHCODE_VERSION=<ver>` to pin a version. On macOS and Linux, if the desktop app already set up a newer `yhcode`, the script keeps it unless you set one of these. YHcode keeps its data in `~/.yhcode` (change it with `YHCODE_HOME`), so it runs alongside an upstream T3 Code install without sharing data.

| Task                          | Command                                                                     |
| ----------------------------- | --------------------------------------------------------------------------- |
| Start server and open web app | `yhcode` (or `yhcode ./my-project`)                                         |
| Start server without browser  | `yhcode serve`                                                              |
| Set up remote access          | `yhcode up` ([Remote access](./remote-access.md))                           |
| Run in the background         | `yhcode service install` ([Background service](./background-service.md))    |
| Update                        | `yhcode update`                                                             |
| Reclaim database space        | `yhcode doctor` ([Details](./background-service.md#reclaim-database-space)) |
| Uninstall                     | `yhcode uninstall`                                                          |

If `yhcode` reports a server is already running, connect with `yhcode pair` or pass a separate `--base-dir`. Run `yhcode --help` for all commands.

### Intel Macs and other platforms

There are no release builds for Intel Macs or Linux on ARM. Build a server from source with `vp` ([development runbook](https://github.com/yihchun/yhcode/blob/yihchun/docs/operations/00_development.md#first-checkout)):

```bash
git clone https://github.com/yihchun/yhcode
cd yhcode && vp i && vp run build:desktop
node apps/server/dist/bin.mjs
```

## Desktop app

Download an installer from [GitHub Releases](https://github.com/yihchun/yhcode/releases):

| Platform              | File                                      |
| --------------------- | ----------------------------------------- |
| macOS (Apple Silicon) | `YHcode-<version>-arm64.dmg`              |
| Windows (x64)         | The `.exe` installer                      |
| Linux                 | None yet. Use the `yhcode` command above. |

macOS builds are not notarized by Apple. Clear the quarantine flag once after you install (stable releases use `/Applications/YHcode.app`):

```bash
/usr/bin/xattr -dr com.apple.quarantine "/Applications/YHcode (Nightly).app"
```

### The `yhcode` command

The desktop app bundles `yhcode` and sets it up on first launch (manage anytime under **Settings → About → yhcode command**). Use **Add to PATH** if needed, then open a new terminal.

- **Open a folder in the running desktop app**: Run `yhcode app` (or `yhcode app ../my-project`) from a terminal, or drag folders from your file manager onto the desktop sidebar.

### Windows Subsystem for Linux

Select a WSL distro in **Settings → Sharing & access** to run agents and projects inside WSL (install provider CLIs inside that distro). YHcode manages its own server runtime inside WSL automatically. With **WSL only** on, the `yhcode` command installs inside that distro, where it uses the same server and data as the app.

## Mobile app

YHcode has no App Store or Google Play listing. Build the app from source and install it on your own device ([mobile build guide](https://github.com/yihchun/yhcode/blob/yihchun/apps/mobile/README.md)). It connects to a server on another machine via [remote access](./remote-access.md).

- If the mobile app crashes on launch, open **Settings → Diagnostics** on the next launch to copy recent startup crash reports.

## Providers

Open **Settings → Providers**, select the environment, and enable the providers you use. Installation and sign-in always happen on the **environment's machine**. The mobile app lists each account once for all your environments: tap one, then an environment, to turn it on, sign in, or change its settings and environment variables. **Add provider** adds another account or provider to the environments you choose. If Codex, Claude or Antigravity is missing on an environment, you can install it there as you sign in. The same page updates a provider that is behind, or shows the command to run when YHcode can't update that installation.

| Provider           | Install and authenticate                                                                                                                | Guide                                     |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------- |
| **Codex**          | **Set up** on the Welcome page installs [Codex CLI](https://developers.openai.com/codex/cli) and signs in, or run `codex login`.        | [Codex](./providers-codex.md)             |
| **Claude**         | **Set up** on the Welcome page installs [Claude Code](https://claude.com/product/claude-code) and signs in, or run `claude auth login`. | [Claude](./providers-claude.md)           |
| **Grok Build**     | Enable Grok Build and sign in in Settings, or set `CURSOR_API_KEY`.                                                                     | [Grok Build](./providers-grok.md)         |
| **Antigravity**    | **Set up** on the Welcome page installs Google's CLI (or the managed runtime) and signs in with Google.                                 | [Antigravity](./providers-antigravity.md) |
| **OpenCode**       | Install [OpenCode](https://opencode.ai) and run `opencode auth login`.                                                                  | [OpenCode](./providers-opencode.md)       |
| **Kiro**           | Install [Kiro CLI](https://kiro.dev/docs/cli/) and run `kiro-cli login`.                                                                | [Kiro](./providers-kiro.md)               |
| **Pi**             | Install [Pi](./providers-pi.md) (Node.js 22.19+) and run `pi` → `/login`.                                                               | [Pi](./providers-pi.md)                   |
| **Muse Code**      | Install [Muse Code](https://dev.meta.ai/docs/muse-code) and run `muse login`.                                                           | [Muse Code](./providers-muse.md)          |
| **fx**             | Install [fx](https://fx.sh) and run `fx login`.                                                                                         | [fx](./providers-fx.md)                   |
| **GitHub Copilot** | Install the [Copilot CLI](./providers-copilot.md) (`npm install -g @github/copilot`), then sign in from the Welcome page or Settings.   | [GitHub Copilot](./providers-copilot.md)  |
| **ACP Registry**   | Add other agents in **Settings → Providers → Add provider → More agents**.                                                              | [ACP](./providers-acp.md)                 |

- **Command**: If a CLI isn't on the server's `PATH` (common with version managers), set **Command** in the provider's settings.
- **Updates**: Select an outdated provider and click **Update** (supports Homebrew, mise `latest`, npm/pnpm/Yarn/Bun/Volta/Vite+, or the CLI's own updater; update Nix, Chocolatey, or pinned mise installs manually).
- **Multiple instances**: Add extra provider instances for separate accounts, API keys, or custom endpoints (mark secret env vars as sensitive).

### Provider check timeouts

If a working CLI times out during YHcode's readiness check, increase its probe deadline (in milliseconds) in the server's environment (or systemd override / `service.env`) and restart:

```bash
T3CODE_CODEX_PROBE_TIMEOUT_MS=60000 T3CODE_CLAUDE_PROBE_TIMEOUT_MS=60000 yhcode serve
```

| Provider       | Environment variable                   |
| -------------- | -------------------------------------- |
| Codex          | `T3CODE_CODEX_PROBE_TIMEOUT_MS`        |
| Claude         | `T3CODE_CLAUDE_PROBE_TIMEOUT_MS`       |
| Grok Build     | `T3CODE_CURSOR_PROBE_TIMEOUT_MS`       |
| Antigravity    | `T3CODE_ANTIGRAVITY_PROBE_TIMEOUT_MS`  |
| Kiro           | `T3CODE_KIRO_PROBE_TIMEOUT_MS`         |
| fx             | `T3CODE_FX_PROBE_TIMEOUT_MS`           |
| Pi             | `T3CODE_PI_PROBE_TIMEOUT_MS`           |
| Muse Code      | `T3CODE_MUSE_PROBE_TIMEOUT_MS`         |
| OpenCode       | `T3CODE_OPENCODE_PROBE_TIMEOUT_MS`     |
| GitHub Copilot | `T3CODE_COPILOT_PROBE_TIMEOUT_MS`      |
| ACP Registry   | `T3CODE_ACP_REGISTRY_PROBE_TIMEOUT_MS` |

## Next steps

- [User guide index](./README.md): overview of how YHcode works.
- [Working with threads](./thread-sidebar.md): start tasks and organize parallel work.
- [Permission modes](./permission-modes.md): control when agents ask before acting.
- [Remote access](./remote-access.md): connect from another device.
- [Updating YHcode](./updating.md): keep apps, servers, and providers up to date.
