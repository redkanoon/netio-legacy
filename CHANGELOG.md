# Changelog

## [0.1.0] - 2026-12-01

### Added
- UI configuration (`ConfigFlow`) with setup, reconfigure, re-authentication, and options (`scan_interval`, `timeout`).
- Dependency-free `asyncio` KSHELL client (`requirements: []`) replacing `pynetio` / `telnetlib`.
- Reliable outlet switching with state readback verification, retry, and rapid-click handling.
- Short-lived polling sessions to detect external switches while keeping the KSHELL slot free.
- Optional `clogin` (MD5) authentication, local `brand/` icons, and English/German translations.
