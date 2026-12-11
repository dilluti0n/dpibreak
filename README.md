# <img src="res/icon_origin.png" alt="DPIBreak icon" width="40"> DPIBreak + Panel

[![DPIBreak release](https://img.shields.io/github/v/release/dilluti0n/dpibreak?label=DPIBreak)](https://github.com/dilluti0n/dpibreak/releases) [![Panel release](https://img.shields.io/github/v/release/siimsek/dpibreak?label=Panel)](https://github.com/siimsek/dpibreak/releases) [![CI](https://github.com/siimsek/dpibreak/actions/workflows/ci.yml/badge.svg)](https://github.com/siimsek/dpibreak/actions/workflows/ci.yml)

DPIBreak changes a small part of outgoing HTTPS traffic to work around deep packet inspection. This fork adds a desktop panel for **Linux and Windows** with service controls, connection tests, and a search for working settings.

> [DPIBreak's core](https://github.com/dilluti0n/dpibreak) is maintained by Dilluti0n. This fork keeps the core in sync and develops the panel in [`gui/`](gui/README.md).

## Open the panel

### Linux: build and open on your desktop

From a checkout of this repository, run:

```sh
sh gui/build-bundle.sh && ./dist/DPIBreak-Panel-linux-x86_64
```

This builds the current DPIBreak core and panel, then opens it as your desktop user. It needs Rust, `musl-gcc`, the `x86_64-unknown-linux-musl` Rust target, and desktop development libraries. See [Linux build prerequisites](gui/README.md#build-on-arch-linux-or-debian-based-systems). Run the panel without `sudo`; it requests administrator access when needed.

The Linux release installer is also a one-liner when a release contains the panel binary and its `.sha256` file:

```sh
curl -fsSL https://raw.githubusercontent.com/siimsek/dpibreak/master/gui/install-linux.sh | sh
```

The [latest published panel release](https://github.com/siimsek/dpibreak/releases/latest) currently contains only a Windows executable. Use the checkout command on Linux until a Linux panel release is published.

### Windows: install and open in PowerShell

Resource usage is minimal too. It uses [less
memory](./Documentation/benchmark.md) than the `sudo` you run it with.

```powershell
irm https://raw.githubusercontent.com/siimsek/dpibreak/master/gui/install-windows.ps1 | iex
```

This downloads and verifies the latest published panel, stores it for the current user, and opens it. Windows may request administrator access. The published build can be older than the current source.

### What is in the panel?

| Area | What it does |
| --- | --- |
| **Protection** | Shows whether the DPIBreak service is running and starts or stops it. |
| **Settings** | Applies DPIBreak arguments and controls startup with the system. |
| **Connection test** | Checks HTTPS sites and explains connection failures. |
| **Find working settings** | Compares configurations and restores the service afterward. |
| **Activity and logs** | Shows panel actions and service output. |

Linux uses systemd, polkit, and NFQUEUE. DPIBreak normally manages nftables or iptables rules; `--no-rules` lets you manage them yourself. Windows uses the Windows service and WinDivert. See the [panel guide](gui/README.md) for requirements and bundle details.

## Use DPIBreak without the panel

Install the core from the [upstream project](https://github.com/dilluti0n/dpibreak):

```powershell
winget install dpibreak
```

```sh
curl -fsSL https://raw.githubusercontent.com/dilluti0n/dpibreak/master/install.sh | sh
```

Start `dpibreak` on Windows or `sudo dpibreak` on Linux. The default configuration splits the TLS ClientHello. If a site still fails, try:

```text
dpibreak -o 0,5       # different split point
dpibreak -a           # automatic TTL for a decoy ClientHello
dpibreak -o 0,5 -a    # combine both
dpibreak --help       # all options
```

Linux also supports `--queue-num`, `--no-rules`, and `--mark` for custom NFQUEUE rules. Read the [manual](https://git.dilluti0n.com/dpibreak.git/about/dpibreak.1) before changing firewall integration.

## Build and verify

```sh
cargo test --locked
cargo test --manifest-path gui/Cargo.toml --locked
sh gui/build-bundle.sh
```

The last command writes `dist/DPIBreak-Panel-linux-x86_64` and its checksum. On Windows, run `gui\build-bundle.ps1` in PowerShell to build `dist\DPIBreak-Panel.exe`. CI builds and tests the core and panel on both platforms.

For detailed instructions, see [HACKING.md](HACKING.md) and the [panel guide](gui/README.md).

## Project links

- [Upstream releases](https://github.com/dilluti0n/dpibreak/releases) · [Panel releases](https://github.com/siimsek/dpibreak/releases)
- [Upstream issue tracker](https://github.com/dilluti0n/dpibreak/issues) · [Fork issue tracker](https://github.com/siimsek/dpibreak/issues)
- [Why DPIBreak?](https://dilluti0n.com/dpibreak/why.html)

---

Core copyright 2025–2026 Dilluti0n. Licensed under GPL-3.0-or-later. See [COPYING](COPYING).
