<p align="center">
  <img src="./assets/prod/t3-black-web-icon-192x192.png" width="80" height="80" alt="YHcode logo" />
</p>

<h1 align="center">YHcode</h1>

<p align="center">An unofficial personal fork of the open-source <a href="https://github.com/pingdotgg/t3code">T3 Code</a> control plane for coding agents.</p>

> [!IMPORTANT]
> **Unofficial fork notice:** YHcode is an independent, unofficial fork maintained by [@yihchun](https://github.com/yihchun) based on the MIT-licensed source code of T3 Code. It is **not affiliated with, endorsed by, or supported by T3 Tools, Inc.** All T3 Code trademarks, wordmarks, logos, and icons remain the property of T3 Tools, Inc. See [TRADEMARK.md](./TRADEMARK.md) and [LICENSE](./LICENSE).

## What differs from upstream

- **Pinned PQC TLS peer links:** Direct remote environment connections support self-signed TLS certificates with SHA-256 SPKI certificate pinning (`pinnedSpkiSha256`) and hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`) over custom hosts and forwarded ports.
- **Isolated local state:** Defaults to `~/.yhcode` (overridable via `T3CODE_HOME`), separate Electron `userData` (`yhcode-v2`), and its own background service name (`yhcode.service` / `com.yihchun.yhcode.service`) so it does not collide with an upstream T3 Code install.
- **Telemetry disabled by default:** Upstream analytics endpoints and keys are removed and telemetry defaults to off unless explicitly configured.
- **Fork release pipeline:** `.github/workflows/fork-release.yml` builds `linux-x64` / `darwin-arm64` self-contained CLI archives and unsigned `mac-arm64` `.dmg` / `.zip` bundles on `yihchun/yhcode` GitHub Releases.

## Install

### Linux / macOS CLI (`t3`)

Install the latest nightly release from `yihchun/yhcode` (no Node, npm, or compiler required on the target machine):

```bash
curl -fsSL https://raw.githubusercontent.com/yihchun/yhcode/yihchun/scripts/install.sh | T3CODE_CHANNEL=nightly sh
```

For a stable release tag, omit `T3CODE_CHANNEL=nightly`. Once installed, run `t3 service install` to register `yhcode.service` (`~/.yhcode`), and upgrade in place later with `t3 update`.

### macOS desktop (Apple Silicon)

Download `YHcode-<version>-arm64.dmg` from [GitHub Releases](https://github.com/yihchun/yhcode/releases). Because fork builds are ad-hoc signed without Apple notarization, clear quarantine on first install:

```bash
xattr -dr com.apple.quarantine "/Applications/YHcode.app"
```

## Cutting a release

Trigger the **Fork Release** workflow (`.github/workflows/fork-release.yml`) from GitHub Actions (`workflow_dispatch`) or via CLI:

```bash
gh workflow run fork-release.yml --repo yihchun/yhcode --ref yihchun -f channel=nightly
```

## Branching model

- `main`: clean mirror of `upstream/main` (`pingdotgg/t3code`)
- `yihchun`: integration branch with fork features (`feat/pinned-pqc-tls`, YHcode branding, `~/.yhcode`, telemetry off, fork release workflow)

## License & Trademarks

- Source code: [MIT License](./LICENSE)
- Upstream trademark policy: [TRADEMARK.md](./TRADEMARK.md)
