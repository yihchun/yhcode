<p align="center">
  <img src="./assets/prod/t3-black-web-icon-192x192.png" width="80" height="80" alt="YHcode logo" />
</p>

<h1 align="center">YHcode</h1>

<p align="center">An unofficial fork of the open-source <a href="https://github.com/pingdotgg/t3code">T3 Code</a> control plane for coding agents.</p>

> [!IMPORTANT]
> **Unofficial fork notice:** YHcode is an independent, unofficial fork maintained by [@yihchun](https://github.com/yihchun) based on the MIT-licensed source code of [T3 Code](https://github.com/pingdotgg/t3code). It is **not affiliated with, endorsed by, or supported by T3 Tools, Inc.** All T3 Code trademarks, wordmarks, logos, and icons remain the property of T3 Tools, Inc. See [TRADEMARK.md](./TRADEMARK.md) and [LICENSE](./LICENSE).

## Why this fork exists

YHcode forks T3 Code to focus on two features that diverge from upstream:

1. **Proper, verified encryption:** Direct `http://` connections from desktop, CLI, and server-to-server peer links use TLS 1.3 with hybrid post-quantum key exchange (`X25519MLKEM768` preferred), self-signed `ML-DSA-65` + `P-256` server identities, and `POST /api/auth/key-pin` MAC authentication—without depending on a third-party relay or public CA. See [YHSECURITY.md](./YHSECURITY.md) and [Pinned post-quantum TLS](./docs/internals/_-01_pinned-tls.md) (including [Tamarin proofs](./docs/internals/_-01_pinned-tls/)).
2. **Trusted-user sharing:** Direct multi-user sharing between trusted peers rather than hosted guest relays.

## What was removed or changed

- **T3 Connect is disabled:** Because this is not T3 Code, T3 Connect, Clerk cloud authentication, and hosted cloud relay tunnels are completely disabled across the server, CLI, web, desktop, and mobile apps.
- **T3 analytics are removed:** Upstream analytics endpoints and keys are stripped and telemetry is off by default.
- **Isolated CLI, state, and services:** Installs as the `yhcode` command (`~/.local/bin/yhcode`), defaults to `~/.yhcode` (overridable via `YHCODE_HOME`), uses separate Electron `userData` (`yhcode-v2`), creates worktree branches under `yhcode/`, and registers its own background service (`yhcode.service` / `com.yihchun.yhcode.service`) so it never collides with an upstream T3 Code install.
- **Fork release pipeline:** `.github/workflows/fork-release.yml` builds `linux-x64` and `darwin-arm64` self-contained `yhcode` CLI archives and unsigned `mac-arm64` `.dmg` / `.zip` bundles on `yihchun/yhcode` GitHub Releases.

## Install

### Linux / macOS CLI (`yhcode`)

Install the latest nightly release from `yihchun/yhcode` (no Node, npm, or compiler required on the target machine):

```bash
curl -fsSL https://raw.githubusercontent.com/yihchun/yhcode/yihchun/scripts/install.sh | YHCODE_CHANNEL=nightly sh
```

For a stable release tag, omit `YHCODE_CHANNEL=nightly`. Once installed, run `yhcode service install` to register `yhcode.service` (`~/.yhcode`), and upgrade in place later with `yhcode update`.

### macOS desktop (Apple Silicon)

Download `YHcode-<version>-arm64.dmg` from [GitHub Releases](https://github.com/yihchun/yhcode/releases). Because fork builds are ad-hoc signed without Apple notarization, clear quarantine on first install (use `/Applications/YHcode.app` for stable releases):

```bash
/usr/bin/xattr -dr com.apple.quarantine "/Applications/YHcode (Nightly).app"
```

## Cutting a release

Trigger the **Fork Release** workflow (`.github/workflows/fork-release.yml`) from GitHub Actions (`workflow_dispatch`) or via CLI:

```bash
gh workflow run fork-release.yml --repo yihchun/yhcode --ref yihchun -f channel=nightly
```

## Branching model

- `main`: clean mirror of `upstream/main` (`pingdotgg/t3code`)
- `yihchun`: integration branch with fork features (`feat/pinned-pqc-tls`, YHcode branding, `yhcode` CLI / `~/.yhcode`, T3 Connect & telemetry disabled, fork release workflow)

## Security

- Fork security model, boundaries & enforcement: [YHSECURITY.md](./YHSECURITY.md)
- Pinned PQC TLS invariants & Tamarin proofs: [`docs/internals/_-01_pinned-tls.md`](./docs/internals/_-01_pinned-tls.md) ([models](./docs/internals/_-01_pinned-tls/))
- Upstream T3 Code security model: [SECURITY.md](./SECURITY.md)

## License & Trademarks

- Source code: [MIT License](./LICENSE)
- Upstream trademark policy: [TRADEMARK.md](./TRADEMARK.md)
