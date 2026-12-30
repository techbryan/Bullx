# BULLX

<p align="center">
  <img src="bullX_preview.png" width="650" alt="BULLX Preview">
</p>

<h3 align="center">BULLX — Windows Builder Toolchain</h3>

<p align="center">
  <img src="https://img.shields.io/badge/Language-C++-00599C?style=flat-square&logo=cplusplus&logoColor=white">
  <img src="https://img.shields.io/badge/Language-Python-3776AB?style=flat-square&logo=python&logoColor=white">
  <img src="https://img.shields.io/badge/UI-Electron-47848F?style=flat-square&logo=electron&logoColor=white">
  <img src="https://img.shields.io/badge/Platform-Windows-0078D6?style=flat-square&logo=windows&logoColor=white">
  <img src="https://img.shields.io/badge/Status-Development-orange?style=flat-square">
  <img src="https://img.shields.io/badge/Open%20Source-Yes-green?style=flat-square">
</p>

---

## Overview

**BULLX** is a Windows builder toolchain: a native collection payload, a five-page Win32 builder GUI, a PE binder, and the Luminos script-executor application — with the Python/C++ tooling around them.

One command builds the whole chain: `build.bat` compiles the payload (`staler.exe`) and the builder (`builder.exe`). The builder stamps a `BULLXCF2` config trailer onto the payload and writes the final output executable — no payload rebuild per configuration.

## Screenshots

<p align="center">
  <img src="docs/builder-setting.png" width="780" alt="Builder — Setting">
  <br><sub>Setting — webhook, icon, backdoor name, bundle key, assembly info</sub>
</p>

<p align="center">
  <img src="docs/builder-steal.png" width="780" alt="Builder — Option Of Steale">
  <br><sub>Option Of Steale — browser targets, collect toggles, trailer actions</sub>
</p>

## Components

### Payload — `src/main.cpp` → `staler.exe`

Reads its configuration from the appended trailer at startup, collects, then delivers.

- **Collectors** — browser cookies, logins, saved passwords, autofills, history, Discord tokens, Wi-Fi profiles, full virtual-desktop screenshot, geolocation, system info, Minecraft launcher data
- **Smart keylogger** — `WH_KEYBOARD_LL` hook on its own message-pump thread: foreground-window sessions with `process.exe - title` headers, `[HH:MM:SS]` stamps, chord capture (`[CTRL+C]`), per-thread layout via `ToUnicodeEx` with locally tracked toggle state, dead-key flush, 512 KB bounded buffer, 15-second capture window
- **Delivery** — POST to the configured webhook; on failure the bundle is written beside the process as `bundle.zip`
- **Output** — flat bundle tree (`Autofills/`, `Browser/`, `Cookies/`, `Discord tokens/`, `Login/`, `Minecraft/` + `Passwords.txt`, `wifipasswords.txt`, `geolocation.txt`, `INFO.txt`, `screenshot.jpg`, `keylog.txt`), every `.txt` carries the banner header

### Builder — `src/builder.cpp`, `src/theme.h` → `builder.exe`

Five pages: **Setting**, **Wallet Swapper**, **Option Of Steale**, **Build**, **About**.

- GDI+ design system in `theme.h` — anti-aliased rounded/gradient shapes, Bahnschrift display face over ClearType text, animated nav pill, page fades, hover ramps, focus rings, 16 ms self-stopping tick
- Webhook field with **Send Test**, icon picker, backdoor name, bundle key, assembly info fields
- Six browser targets (Chrome, Edge, Brave, Vivaldi, Chromium, Opera), five collect toggles (cookies, logins, cards, Discord, keylog), eight action checkboxes (kill Discord client, anti-debug/VM, disable defender, fake error, startup entry, hide console, inject browsers, inject Discord) — written to the trailer's flag and `act` bits
- Wallet slots: BTC, ETH, USDT TRC-20, USDT ERC-20
- CLI mode for automation:

```text
builder.exe --build <64-hex-key> <endpoint> <out.exe> [flags]
builder.exe --bind   <host.exe>   <payload.exe> <out.exe>
