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
```

### Binder — `src/binder.cpp`, `src/stub.c`

Position-independent stub appended as a `.bind` PE section with the entry point retargeted. The bound staler runs as **payload** — the host executable is the dropper. Fail-closed on malformed input. Test harnesses: `build_stub_test.bat`, `build_bind_test.bat`.

### Luminos — `Bullx Executer/Electron-UI/Zuki`

Script execution environment for Windows, built with Electron + React (electron-vite).

- Custom UI with Acrylic/Glassmorphism effects, custom title bar, floating action buttons
- Theming engine — Dracula, Monokai, Solarized, plus a custom Acrylic mode
- Script workspace — save, open, rename scripts in a local treeview
- Integrated script hub (ScriptBlox) and live draggable logging terminal
- Code editor with ace/codemirror

The current tree is the UI/frontend implementation — DLL injection logic is simulated, per the app's own README. `npm install && npm run dev`, packaged via `npm run build:win`.

### Tools — `tools/`

Python helpers (`bin_header.py`, `decrypt_bundle.py`, `gen_stub_header.py`) and C/C++ harnesses (`marker.c`, `host_test.c`, `stub_test.cpp`).

## Usage

1. **Build the chain** — `build.bat` → `staler.exe` + `builder.exe`
2. **Configure** — run `builder.exe`, fill Setting (webhook, icon, assembly info), pick targets and toggles on Option Of Steale, wallets on Wallet Swapper
3. **Output** — Build page writes the configured executable; the trailer is stamped, nothing in the payload is rebuilt
4. **Bind (optional)** — `builder.exe --bind <host.exe> <payload.exe> <out.exe>` wraps the payload behind a normal-looking host
5. **Deliver** — the output collects per its flags, POSTs to the webhook, falls back to `bundle.zip` locally

## Config trailer — `BULLXCF2`

```text
[key:32][flags:u16][act:u32][icon:u8][wallet_on:u8][wallets:4×64]
[backdoor:64][meta:8×64][endpoint][ep_len:u16][magic:"BULLXCF2"]
```

| Field | Meaning |
|---|---|
| `flags` | collect bits 0–4 (cookies, logins, cards, Discord, keylog), browser target bits 8–13 |
| `act` | eight action bits mapped from the builder's action checkboxes |
| `wallets` | four 64-byte wallet addresses + `wallet_on` switch |
| `meta` | eight 64-byte assembly-info slots (name, description, company, …) |
| `endpoint` | webhook URL, length-prefixed |
| `backdoor` | 64-byte startup / fake-error filename slot |

`load_config` reads v2 with a v1 (`BULLXCFG`) fallback. Rebuilds are idempotent — the old trailer is stripped before the new one is appended.

## Build

Requirements: [MSYS2](https://www.msys2.org/) with `gcc`/`g++`, Windows 10/11.

```bash
pacman -S mingw-w64-x86_64-gcc
build.bat          # -> staler.exe + builder.exe
```

`build.bat` compiles the bundled SQLite amalgamation (`third_party/sqlite`), then links both targets with `-std=c++17 -O2 -Wall -Wextra -static -municode -mwindows`.

## Project Structure

```text
Bullx/
├── src/
│   ├── main.cpp          # payload: collectors, keylogger, config
│   ├── builder.cpp       # builder GUI + CLI
│   ├── theme.h           # design system (GDI+)
│   ├── binder.cpp/.h     # PE binder
│   ├── stub.c            # PIC bind stub
│   └── blob_marker.h, stub_blob.h
├── Bullx Executer/       # Luminos executor app (Electron/React)
├── docs/                 # README screenshots
├── tools/                # Python helpers + C/C++ harnesses
├── tests/                # Python tests
├── third_party/sqlite/   # SQLite amalgamation
├── build.bat             # builds staler.exe + builder.exe
├── build_stub*.bat       # stub / binder test builds
├── binder.ld             # stub linker script
└── README.md
```

Prebuilt artifacts at the root are outputs, not sources: `rrspoof-autoaim.exe` + `.zip` is a packaged payload drop (the zip holds the same bytes), `staler_out.exe` / `builder.exe` / `stub_test.exe` / `diag.exe` are local builds — everything rebuilds from `build.bat` and the test scripts.

## Technology Stack

| Technology | Purpose |
|---|---|
| C++17 / Win32 | Payload, builder GUI, binder |
| GDI+ | Builder rendering |
| Python | Bundle tooling and header scripts |
| Electron / React | Luminos executor application |
| SQLite | Local data handling (bundled amalgamation) |
| Windows API | Hooks, collection, PE internals |

## Research Areas

- Windows security internals
- Executable analysis
- Malware behavior research
- Detection engineering
- Defensive security testing

## Disclaimer

BULLX is provided for educational purposes and authorized security research only.

Do not use this project to access, collect, or compromise data belonging to others. Any testing must take place in an isolated environment with explicit authorization.

The maintainers are not responsible for misuse.

## Contributing

Contributions, suggestions, and improvements are welcome.

1. Fork the repository.
2. Create a feature branch.
3. Submit a pull request.

## License

See the repository's license information.

---

<p align="center">
  <b>BULLX</b><br>
  Security Research • C++ • Python • Electron
</p>
