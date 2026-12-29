# CLI reference (`yhcode`)

The `yhcode` command runs and manages YHcode servers, background services, remote access, threads, workflows, and diagnostics. Run `yhcode --help` or `yhcode <command> --help` for full flags.

See [Install YHcode](./install.md#command-line) for installation on macOS, Linux, and Windows.

## Running and connecting

| Command                          | Description                                                                                                           |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `yhcode [path]` / `yhcode start` | Start a foreground server and open the web app (optionally in a project directory).                                   |
| `yhcode serve`                   | Start the server without opening a browser (`--lan`, `--tailscale-serve`, `--host`, `--port`, `--base-dir`).          |
| `yhcode app [path]`              | Open a directory as a project/thread in the running desktop app.                                                      |
| `yhcode up`                      | Interactive setup for remote access over your LAN or tailnet, plus background service (`--lan`, `--no-lan`, `--yes`). |
| `yhcode connect`                 | Reports that T3 Connect is disabled in YHcode.                                                                        |
| `yhcode status`                  | Show how other devices can reach this host (`--json`).                                                                |
| `yhcode pair`                    | Generate a one-time pairing URL / QR code (`--tailscale`, `--scope <scope>`, `--collaborator <id> [--read-only]`).    |

## Background service and updates

| Command                   | Description                                                                                                                                         |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `yhcode service`          | Manage the background service (`install`, `status`, `restart`, `uninstall`, `protect [--undo]`). See [Background service](./background-service.md). |
| `yhcode update [version]` | Update `yhcode` and the service (`--channel nightly`, `--allow-downgrade`, `--yes`).                                                                |
| `yhcode install`          | Install this version as the `yhcode` command. To install the background service, run `yhcode service install`.                                      |
| `yhcode uninstall`        | Remove the launcher, background service, and downloaded versions (keeps `~/.yhcode/userdata` and `service.env`).                                    |

## Threads, projects, and workflows

| Command           | Description                                                                                                                                                                                                                                                                                                           |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `yhcode thread`   | Script threads on the host (`start`, `send`, `show`, `configure`, `settle`, `unsettle`, `list`, and [`share`/`unshare`/`shares`](./collaborators.md); supports `--wait`, `--json`, `--worktree`, `--local`, `--provider`, `--model`, `--option`). See [Host scripts](./outside-agents.md#host-scripts-yhcode-thread). |
| `yhcode project`  | Manage projects on the host (e.g. `yhcode project add <path> --track <folder>`).                                                                                                                                                                                                                                      |
| `yhcode workflow` | Start and steer durable workflows (`start`, `list`, `show`, `resume`, `cancel`, `questions`, `signal`, `withdraw`, `hooks`, `store`). See [Workflows](./workflows.md).                                                                                                                                                |

## Environments, auth, themes, and policy

| Command              | Description                                                                                                                                                                                                                                      |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `yhcode environment` | Name this environment on every device (`yhcode environment name "Big Box"`, `--reset`), or link peer environments (`link <addr> --pairing-code <code> --access <mode>`, `--from <file>`).                                                        |
| `yhcode mcp-stdio`   | Stdio MCP bridge for local external MCP clients (Claude Desktop, Cursor, etc.), connecting to the running local server over pinned PQ TLS 1.3.                                                                                                   |
| `yhcode auth`        | Manage pairing codes, sessions, device approvals, and offline key recovery (`pairing create`, `session list/revoke/issue`, `connect-device list/approve/revoke`, `recover`, and [`collaborator list/create/update/revoke`](./collaborators.md)). |
| `yhcode theme`       | Manage server-published themes (`set <id>`, `clear`, `show`). See [Appearance](./appearance.md#environment-themes).                                                                                                                              |
| `yhcode policy`      | Validate, inspect, sign, and generate MDM/GPO templates for [managed policies](./managed-policy.md) (`check`, `show`, `settings`, `templates`, `sign`).                                                                                          |

## Diagnostics and maintenance

| Command                | Description                                                                                                |
| ---------------------- | ---------------------------------------------------------------------------------------------------------- |
| `yhcode doctor`        | Inspect database size and reclaim disk space (`--dry-run`, `--fix`); names a settings file it cannot read. |
| `yhcode browser setup` | One-time Linux host setup (AppArmor sandbox profile, libraries, fonts) for the headless preview browser.   |
| `yhcode browser open`  | Open a URL in the thread's built-in browser or the default browser; Linux terminals use it as `BROWSER`.   |
| `yhcode trace summary` | Summarize local server trace latency and errors (`--since 30m`, `--limit 50`).                             |
| `yhcode triage`        | Launch Claude Code, Codex, or Antigravity in your terminal with the YHcode triage playbook.                |
| `yhcode feedback`      | Send or inspect agent feedback reports (`list [--json]`, `--kind`, `--subject`, `--expected`, `--actual`). |
