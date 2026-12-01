[![release](https://img.shields.io/github/v/release/redkanoon/netio-legacy.svg?style=for-the-badge)](https://github.com/redkanoon/netio-legacy/releases)
[![last-commit](https://img.shields.io/github/last-commit/redkanoon/netio-legacy.svg?style=for-the-badge)](https://github.com/redkanoon/netio-legacy/commits/main)
[![validate](https://img.shields.io/github/actions/workflow/status/redkanoon/netio-legacy/validate.yml?branch=main&label=Validate&style=for-the-badge)](https://github.com/redkanoon/netio-legacy/actions/workflows/validate.yml)
[![Ko-fi](https://img.shields.io/badge/Support_me_on-Ko--fi-FF5E5B?logo=ko-fi&logoColor=white&style=for-the-badge)](https://ko-fi.com/redkanoon)

<img src="custom_components/netio_legacy/brand/icon.png" alt="NETIO Legacy (KSHELL) Icon" width="80" />

# 🔌 NETIO Legacy (KSHELL) for Home Assistant

Custom Home Assistant integration for legacy **Koukaam NETIO-230x** power strips (**NETIO-230A / 230B / 230C / 230CS**) and other NETIO devices using the **KSHELL (Telnet / TCP port 1234)** protocol. It replaces the deprecated Home Assistant YAML `netio` platform with full UI configuration and zero external dependencies.

## Features

- **UI Configuration**: Full setup, reconfigure, re-authentication, and options flow — no YAML required.
- **Zero External Dependencies**: Built-in `asyncio` KSHELL client (`requirements: []`), independent of `pynetio` and Python's removed `telnetlib`.
- **External State Polling**: Polls outlets in a short-lived session and immediately releases the KSHELL slot so the device web UI remains accessible.
- **Verified Switching**: Spaces relay commands, verifies outlet state readback, and handles rapid clicks cleanly.
- **Localized & Branded**: Includes English (`en`) and German (`de`) translations plus local `brand/` icons.

## Installation

### Home Assistant Marketplace / HACS

1. Open **Settings → Marketplace** (or **HACS**).
2. Search for **NETIO Legacy (KSHELL)** and install it *(or add `https://github.com/redkanoon/netio-legacy` as a Custom Repository with category **Integration**)*.
3. Restart Home Assistant.

### Manual

1. Copy `custom_components/netio_legacy` into `<config>/custom_components/netio_legacy`.
2. Restart Home Assistant.

## Configuration

Make sure **Telnet / KSHELL** is enabled in your NETIO device's web interface (and remove any legacy `platform: netio` YAML entry before adding). Then go to **Settings → Devices & Services → Add Integration → NETIO Legacy (KSHELL)**:

| Field | Description | Default |
|---|---|---|
| `Host` | IP address or hostname of the NETIO device | — |
| `Port` | KSHELL TCP port | `1234` |
| `Username` | KSHELL username | `admin` |
| `Password` | KSHELL password | — |
| `Use hashed login (clogin / MD5)` | Optional challenge-response login (enable only if supported by your firmware) | `false` |
| `Device name (optional)` | Custom name in Home Assistant (defaults to device alias or host) | — |

## Options

Via **Settings → Devices & Services → NETIO Legacy (KSHELL) → Configure**:

| Option | Description | Default | Range |
|---|---|---|---|
| `Polling interval (seconds)` | Polling interval for external changes | `5` | `2`–`300` |
| `Connection timeout (seconds)` | TCP connect and read timeout | `10` | `2`–`30` |

## Security

- KSHELL on legacy NETIO-230x hardware does not support TLS/SSL. Keep the device on your local network only (never expose port `1234` or `80` to the internet) and use a dedicated password.
- When **Use hashed login (`clogin` / MD5)** is enabled, plaintext `login` is never used as a silent fallback.

## License

MIT License. See [LICENSE](./LICENSE).

## Support

If this integration is helpful to you:

<a href="https://ko-fi.com/redkanoon" target="_blank">
  <img src="https://www.buymeacoffee.com/assets/img/custom_images/white_img.png" alt="Buy Me a Coffee" style="height: auto !important;width: auto !important;">
</a>
