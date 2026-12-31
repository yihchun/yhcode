# Running YHcode in the background

## Manage the service

Install the `yhcode` CLI first ([Command line](./install.md#command-line)), then run these commands on the host machine:

| Task                                    | Command                                                           |
| --------------------------------------- | ----------------------------------------------------------------- |
| Set up access from other devices        | `yhcode up`                                                       |
| Check how other devices reach it        | `yhcode status`                                                   |
| Install and start (or repair)           | `yhcode service install`                                          |
| Check status and log path               | `yhcode service status`                                           |
| Update to a newer release               | `yhcode update`                                                   |
| Restart                                 | `yhcode service restart`                                          |
| Stop and remove from startup            | `yhcode service uninstall`                                        |
| Remove service, launcher, and downloads | `yhcode uninstall` (keeps `~/.yhcode/userdata` and `service.env`) |

- Pairing codes are never written to logs; run `yhcode pair` or `yhcode up` on the host to connect a device.
- `yhcode update` asks before restarting (pass `--yes` in scripts). Pin a version with `yhcode update 0.0.42`, switch tracks with `--channel nightly`, or downgrade with `--allow-downgrade`.

## Use the desktop app on the same computer

Only one server can use a YHcode home at a time. If the service is already running when you open the desktop app, choose **Turn off and open**. This turns off **Settings → Environments → Local environment** and leaves the service running.

If your projects don't appear, run `yhcode pair` and add the link in **Settings → Environments**. To go back to the app's own server, run `yhcode service uninstall`, then turn **Local environment** back on.

## Local network access

See [remote pairing](./remote-access.md#pair-over-a-lan-or-private-network). Use `yhcode up --lan` to enable LAN and tailnet pairing or `yhcode up --no-lan` to stop. Set `T3CODE_HOST=127.0.0.1` in `service.env` to accept connections from this machine only. It overrides `T3CODE_LAN`.

## Configure the service environment

Add `KEY=VALUE` entries to `service.env` in your YHcode home directory (`~/.yhcode/service.env` by default). Values are literal (quote spaces or `#`; no shell expansion) and survive installs and updates.

```dotenv
T3CODE_PORT=3773
T3CODE_HOST=127.0.0.1
```

- `PATH`, `T3CODE_HOME`, `T3_BOOT_SERVICE_UNIT`, and `T3_SERVICE_LAUNCHER_CONTEXT` cannot be overridden here.
- Run `yhcode service restart` after editing (and `chmod 600 ~/.yhcode/service.env` if it holds secrets).

If an agent is missing, set **Settings → Providers → Command** to its absolute path on the host. After restarting, check `yhcode service status` and refresh the provider.

## Keep running after logout

- Linux needs systemd user services and lingering. For memory pressure run `yhcode service protect` as your user, review the changes before granting sudo, then restart the service. Reverse with `yhcode service protect --undo`.
- On macOS and Windows stay logged in and lock the screen. On macOS, if protected folders fail, grant Full Disk Access to the `yhcode` path in `~/Library/LaunchAgents/com.yihchun.yhcode.service.plist`.

## Troubleshooting

Run `yhcode service status` on the host to see the log path and health checks:

| Status                                 | Fix                                                                                                                                            |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `linger-disabled`                      | Run `sudo loginctl enable-linger "$(id -un)"` (or `ssh -t your-server '...'`), then retry setup as your normal user. Never run YHcode as root. |
| `linger-unavailable`                   | Check `loginctl show-user "$(id -un)" --property=Linger` and verify `systemd-logind`.                                                          |
| `user-manager-unavailable`             | Run `systemctl --user status` in a login session to verify systemd user support.                                                               |
| `service-disabled` / `service-stopped` | Check the log and `systemctl --user status yhcode.service`, then run `yhcode service install`.                                                 |
| `restart-pending`                      | Run `yhcode service restart` to switch to the newly installed version.                                                                         |

For connection issues, see [Remote access](./remote-access.md).

## Reclaim database space

**Settings → Labs → Delete old tool calls** permanently removes older tool details and reasoning above 1 GiB, including inactive subagent output after two days and ordinary thread output after 30. Compaction can shorten older calls after two days. Messages remain. Turn this off on each host to stop deletion. Lost details stay lost and long outputs can still be truncated.

Space returns gradually. **Settings → Maintenance → Reclaim** forces compaction and **stops running agents**. Older databases need this once before they shrink automatically.

For manually started servers (or CLI use), stop any hand-started server or desktop app and run:

```sh
yhcode doctor          # Interactive repair (auto-stops/restarts a background service)
yhcode doctor --dry-run
yhcode doctor --fix    # Non-interactive recommended repairs
```

- Needs free disk space of ~2× active data size (in `TMPDIR`/`/var/tmp` and beside the database). Large databases can take over an hour.
- `yhcode doctor` optionally offers to remove the legacy pre-0.1.0 `state.sqlite` backup only when all active projects and threads exist in the current database (`--fix` never deletes it automatically).
