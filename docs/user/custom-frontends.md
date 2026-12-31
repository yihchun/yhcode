# Custom frontends on desktop

> **Only use code you trust.** A custom frontend runs with your desktop permissions. It can read conversations, access connected environments and run commands. That includes changes made later by agents and other contributors. Use custom frontends at your own risk.

Save drafts before switching. The window reloads while your agents keep running.

1. Use a compatible checkout, ideally the `yihchun` commit your installed version (see **About YHcode**) was built from. Follow the [development guide](https://github.com/yihchun/yhcode/blob/yihchun/docs/operations/00_development.md#first-checkout) and run `vp i`.
2. For live edits, run `vp run dev:web` from that checkout and copy the **Local** URL. For built files, run `vp build --watch` in `apps/web` and use the absolute path to `apps/web/dist`.
3. Choose **View → Use Custom Frontend…** (Alt shows the menu on Windows and Linux). Paste the URL or folder, then choose **Trust and Use**. This choice persists.

Keep `index.html` at the build root, desktop hash routing and the desktop bridge. Leave `VITE_HTTP_URL` and `VITE_WS_URL` unset. After desktop updates, rebuild against the matching commit from `https://github.com/yihchun/yhcode.git`.

T3 Connect is disabled in YHcode, so a custom frontend doesn’t need Clerk or relay settings.

## Connect over Tailscale or a LAN

On the other machine, run `vp run dev:web --share` for Tailscale and use the HTTPS address of the shared web server. For a trusted LAN, run `vp dev --host <LAN-IP>` from `apps/web` and use the **Network** address. Only expose a development server to people you trust. Prefer HTTPS or Tailscale. Plain HTTP leaves source code and hot reload traffic visible to the network.

Paste the server’s root URL, without a path, pairing code or query string. Compare the fingerprint shown by YHcode with the one printed in the development server’s terminal. Cancel if they differ. A new identity at a saved address needs your approval again.

## Switch back or recover

At startup, YHcode silently opens the bundled frontend if the saved server is offline. Starting the server later won't switch the app back. YHcode also falls back if a saved folder is missing or resolves to a different path.

Check **View** for the saved URL or path and **Saved frontend unavailable**. Start the server or verify the folder, then reselect it under **View → Use Custom Frontend…** and choose **Trust and Use**. For the same server, you can also restart YHcode once it's online.

**View → Restore Bundled Frontend** clears your saved choice even if the custom page is blank or stuck.
