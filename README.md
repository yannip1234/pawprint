# PawPrint / Pharos Popup Client — Native macOS 27 (`arm64`) Port

This directory contains a clean-room, native Apple Silicon (`arm64`) port of the **Pharos Popup Client + Columbia University PawPrint** print driver originally distributed in `PawPrint_MacOS.dmg` (Pharos Popup Client 9.0.11, x86_64-only).

## Why the Original Driver Fails on macOS 27

1. **x86_64-only binaries**: Every executable in the original `Popup.pkg` (`popup` CUPS backend, `Popup.app`, `Notify.app`, `psnotifyd`, `PopupConfiguration.app`, `Uninstaller.app`, `AutoLaunchHelper`, `Growl.framework`) is Intel `x86_64` only, failing with `Bad CPU type in executable` on macOS 27 (`arm64`).
2. **Removed macOS APIs**: The original binaries relied on removed/deprecated frameworks including `NSConnection` (Distributed Objects), `Carbon.framework`, `Growl.framework`, `AuthorizationExecuteWithPrivileges`, and statically linked legacy OpenSSL.
3. **Broken `postinstall` version check**: The original `postinstall` checked `[ $(sw_vers -productVersion | cut -d. -f2) -ge 11 ]`, which evaluates `0 >= 11` as false on macOS 27.0 and falls back to deprecated macOS 10.6 `launchctl load -S Aqua`.

## What Was Ported

| Component | Installed Path | Notes |
| --- | --- | --- |
| `popup` CUPS backend | `/usr/libexec/cups/backend/popup` | Native `arm64`; CUPS discovery, LPD `GetPublicKey`, `PUNotRsa` + streaming `PUAESCBC128Queue` (ANSI X9.23 + Pharos XOR mask), `lpd://` handoff |
| `Popup.app` | `/Library/Application Support/Pharos/Popup.app` | Native `arm64` AppKit UI; full `PSPOPUP` v1003–1005 TCP protocol, `GETPUBLICKEY`/`SETSESSIONKEY`, `INITNEWJOB`, `GETNEXTDESCRIPTOR`, RC4 `PUBlockBuilder`, validation, Last Answers cache |
| `psnotifyd` | `/Library/Application Support/Pharos/Notify.app/Contents/MacOS/psnotifyd` | Native `arm64`; TCP port `28201` PSCom binary protocol, 1024-bit RSA (`Security.framework`), per-packet AES-128-CBC + RC4 field obfuscation |
| `Notify.app` | `/Library/Application Support/Pharos/Notify.app` | Native `arm64` AppKit alert/question dialogs replacing legacy NIBs & DO |
| `PopupConfiguration.app` | `/Library/Application Support/Pharos/PopupConfiguration.app` | Native `arm64` preferences utility for `com.pharos.popup` |
| `Uninstaller.app` | `/Library/Application Support/Pharos/Utilities/Uninstaller.app` | Native `arm64` uninstaller using modern `launchctl bootout` |
| High-DPI & Duplex PPDs | `/Library/Printers/PPDs/Contents/Resources/PawPrint*.ppd` | PostScript Level 3 PPDs with **1200 dpi (Best)** default (`300`/`600`/`1200 dpi`), **Duplex Printing Unit enabled by default** (`APOptionalDuplexer=True`, `Duplex=DuplexNoTumble`), and CMYK/Gray color modes (`cupstestppd`-verified) |
| Installer & Scripts | `dist/PawPrint_MacOS_arm64.dmg` (`Popup.pkg` + `Custom/PostInstall.sh`) | Fixed `preinstall`/`postinstall`/`Remove.sh` using `launchctl bootstrap`/`bootout`; automatically installs Columbia `PawPrint-Printing` & `PawPrint-Color-Printing` queues at 1200 dpi with 2-sided printing enabled |

## Installation

1. Open `dist/PawPrint_MacOS_arm64.dmg`.
2. Keep `Popup.pkg` and the `Custom/` folder together inside the mounted disk image so `Custom/PostInstall.sh` automatically configures `PawPrint-Printing` and `PawPrint-Color-Printing`.
3. Because the package is ad-hoc signed (no Apple Developer ID certificate), install via Terminal or Control-click → Open:
   ```sh
   sudo installer -pkg "/Volumes/PawPrint_MacOS_arm64/Popup.pkg" -target /
   ```
   *(Or right-click `Popup.pkg` → **Open** and approve in **System Settings → Privacy & Security**.)*

## Rebuilding & Testing

```sh
./build.sh
python3 Tests/test_e2e.py
```
