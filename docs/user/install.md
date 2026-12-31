# Install YHcode

[Download the desktop app](#desktop-app) or install the CLI below on the computer with your code. On the Welcome page choose **Set up** for one [provider](#providers), install it if needed and sign in. Choose **Start**, open a folder and select [New thread](./thread-sidebar.md#start-a-thread).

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

Run `yhcode` to open the web app, `yhcode serve` for a headless server or [`yhcode up`](./remote-access.md) for remote access. If a server already owns this data directory, use `yhcode pair` to connect. See the [CLI reference](./cli.md).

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

In **Settings → Providers**, select the machine running your agents. Choose **Add provider** for another account. If the service can't find a working CLI, set **Command** to its absolute path on that machine.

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

### Provider check timeouts

If a working CLI times out, set `T3CODE_CODEX_PROBE_TIMEOUT_MS=60000` on the server or in [`service.env`](./background-service.md#configure-the-service-environment) and restart. Replace `CODEX` with `CLAUDE`, `CURSOR` (Grok Build), `ANTIGRAVITY`, `KIRO`, `FX`, `PI`, `MUSE`, `OPENCODE`, `COPILOT` or `ACP_REGISTRY`.

## Import projects and conversations

Open **Settings → Projects → Import projects and their threads** on the right environment, or **Settings → About → Welcome page → Open**. Choose **Review all** for Claude Code, Codex and Pi sessions active in the last 30 days. Enable Pi under **Add more agents** first. For your home, Downloads or temp directory, add the folder as a project first.

Repeat for more than 100 conversations or 4 GiB per project. Import skips duplicates and inactive sessions older than 30 days. It also skips sessions over 4 GiB, 100,000 records or 32 MiB of retained history. Imported threads keep the first prompt and recent messages (200 total), omitting attachments and tool activity. For an old database, see [V1 recovery](./updating.md#recover-v1-threads).
