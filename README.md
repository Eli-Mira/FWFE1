# FreeWifiForEveryone (FWFE1)

Cross-platform Wi-Fi intelligence dashboard — scan networks, inspect saved credentials, and decode Wi-Fi QR codes from screenshots, from one Python/Kivy codebase.

![License](https://img.shields.io/badge/license-MIT-green.svg)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Android-lightgrey.svg)
![Framework](https://img.shields.io/badge/framework-Kivy-orange.svg)

## Overview

FreeWifiForEveryone (FWFE1) is a cross-platform Wi-Fi intelligence tool with a shared Kivy UI and platform-specific backends:

- **Windows 10/11** — native WLAN API scanning and saved-profile credential extraction.
- **Linux / macOS** — scan via platform tools (`nmcli`, `airport`).
- **Android APK** — native scan via `pyjnius` / `WifiManager.getScanResults()`, bundled offline ZXing + MediaStore QR screenshot decoder, plus optional `ROOT DEVICE` access trigger (`su`/`Magisk`) for saved credentials.
- **Android (Termux script mode)** — scan via `termux-wifi-scaninfo`, `cmd wifi` (Shizuku), or `iwlist` fallbacks.

## One-line downloads

### Windows (prebuilt portable executable `.zip`)

```powershell
gh release download v1.8.0 --repo Eli-Mira/FWFE1 -p "FWFE1-v1.8.0-Windows-x64.zip" -D . --clobber
```

Or via direct URL (PowerShell):

```powershell
Invoke-WebRequest -Uri "https://github.com/Eli-Mira/FWFE1/releases/download/v1.8.0/FWFE1-v1.8.0-Windows-x64.zip" -OutFile "FWFE1-v1.8.0-Windows-x64.zip"
```

After downloading, extract and launch the compiled executable (no Python installation required):

```powershell
Expand-Archive -Path .\FWFE1-v1.8.0-Windows-x64.zip -DestinationPath . -Force
.\FWFE1\FWFE1.exe
```

### Android (APK)

```powershell
gh release download v1.8.0 --repo Eli-Mira/FWFE1 -p "fwfe1-1.8.0-arm64-v8a_armeabi-v7a-debug.apk" -D . --clobber
```

Or via direct URL (PowerShell):

```powershell
Invoke-WebRequest -Uri "https://github.com/Eli-Mira/FWFE1/releases/download/v1.8.0/fwfe1-1.8.0-arm64-v8a_armeabi-v7a-debug.apk" -OutFile "fwfe1-1.8.0-arm64-v8a_armeabi-v7a-debug.apk"
```

Install on a connected device with ADB:

```powershell
adb install -r .\fwfe1-1.8.0-arm64-v8a_armeabi-v7a-debug.apk
```

## Features

- **In-app auto-updater** — checks GitHub Releases automatically on launch (and via the header version button). On Android, downloads and invokes Android's `PackageInstaller` update prompt; on Windows, downloads the new portable package, swaps files, and restarts automatically.

- **Network scanning** — discover nearby Wi-Fi networks with SSID, BSSID, signal, channel/frequency, and security details.
- **One-tap connect** — connect to any scanned network: open networks join instantly, secured ones prompt for (or reuse a saved) password, and after connecting the key is revealed and stored automatically.
- **Smart connect** — for secured networks whose password you don't know, FWFE1 guesses from router-brand defaults (TP-Link, Netgear, Linksys, ASUS, Huawei, …) plus the most common Wi-Fi passwords, auto-connects to the first that works, and saves the winner to your vault.
- **Saved credentials** — retrieve stored Wi-Fi passwords where the platform allows it (Windows WLAN profile API with a `netsh` fallback; Linux NetworkManager/nmcli; Android via root store, `WifiManager` list, or the no-root Accessibility capture).
- **QR code decoding** — decode Wi-Fi QR codes from screenshots (`opencv-python` optional on desktop).
- **Cross-platform** — single codebase with platform-specific backends for Windows, Linux, macOS, Android APK, and Termux script mode.
- **Clean separation** — engine imports no Kivy symbols; blocking work runs on worker threads and returns through `Clock.schedule_once`.

## Platform support

| Platform | Scan backend | Saved credentials | Notes |
|---|---|---|---|
| Windows 10/11 | `WlanScan` + `WlanGetNetworkBssList` (WLAN API) | `WlanGetProfile` (plaintext key, admin/UAC) | Locale-independent native API. |
| Linux | `nmcli dev wifi list` | `nmcli` / NetworkManager saved connections | Requires Wi-Fi scan permissions. |
| macOS | `airport -s` | — | Airport utility path varies by macOS version. |
| Android (APK) | `WifiManager.getScanResults()` via `pyjnius` | Root store, `WifiManager.getConfiguredNetworks()`, or no-root Accessibility capture ("FWFE1 Password Reader") | Requires location permission; `READ_MEDIA_IMAGES` for screenshot QR decode on Android 13+. |
| Android (Termux) | `termux-wifi-scaninfo` → `cmd wifi` (Shizuku) → `iwlist` | `termux-wifi-connectioninfo` / `nmcli` where available | Run as script inside Termux, not inside APK. |

## Quick start

### Windows (recommended)

**Option A — prebuilt portable executable:**

```powershell
gh release download v1.8.0 --repo Eli-Mira/FWFE1 -p "FWFE1-v1.8.0-Windows-x64.zip" -D . --clobber
Expand-Archive -Path .\FWFE1-v1.8.0-Windows-x64.zip -DestinationPath . -Force
.\FWFE1\FWFE1.exe
```

**Option B — from source:**

```powershell
git clone https://github.com/Eli-Mira/FWFE1.git
cd FWFE1
.\run_windows.bat
```

**Option C — manual setup:**

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install kivy
# optional: QR decoding from screenshots
pip install opencv-python
python xpt_wifi_suite.py
```

> Use Python 3.9–3.13. Kivy wheels are not available for Python 3.14 yet. `run_windows.bat` auto-detects a compatible version via the `py` launcher.

### Linux

```bash
git clone https://github.com/Eli-Mira/FWFE1.git
cd FWFE1
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install kivy
# optional
pip install opencv-python
python xpt_wifi_suite.py
```

### Android

- **APK:** download the prebuilt APK from [Releases](https://github.com/Eli-Mira/FWFE1/releases/tag/v1.8.0) or use the one-liner above. Grant location/Wi-Fi permissions on first launch; grant Photos/Media on Android 13+ (or Storage on Android 7–12) for built-in offline ZXing QR screenshot decoding. Future updates notify automatically inside the app.
- **Termux script mode:** install Termux + Termux:API, then run `python main.py` from the repo. See [INSTALL.md](INSTALL.md#option-c-run-as-termux-script).

## Building

### Windows executable (PyInstaller)

Run the included build script:

```powershell
.\build_windows.ps1
```

Or invoke PyInstaller manually:

```powershell
pip install pyinstaller kivy opencv-python-headless
pyinstaller --noconfirm --clean xpt_windows.spec
```

Use `--onedir`, not `--onefile`: onefile unpacks Kivy data files to temp on every launch and adds startup cost/failure modes. Ship the whole `dist/FWFE1/` folder.

### Android APK (Buildozer / WSL)

Buildozer requires Linux or WSL (not native Windows). The included `buildozer.spec` is configured for this project.

```bash
pip install buildozer cython
buildozer -v android debug
```

Or use the helper script:

```bash
bash build_apk.sh
```

The APK lands in `bin/`. The `READ_MEDIA_IMAGES` permission is required on Android 13+ for screenshot QR decoding.

## Project structure

```text
FWFE1/
├── .github/workflows/
│   └── release.yml         # CI build & GitHub Release workflow (Windows + Android)
├── .gitignore
├── INSTALL.md              # Detailed installation guide
├── LICENSE                 # MIT license
├── README.md               # This file
├── build_apk.sh            # Buildozer APK helper (WSL/Linux)
├── build_windows.ps1       # PyInstaller Windows build & zip helper
├── buildozer.spec          # Android build configuration
├── main.py                 # Android/launcher entry point
├── packaging-notes.txt     # Packaging notes
├── run_windows.bat         # Windows source launcher (venv + deps + run)
├── tests/
│   └── test_engine.py      # Headless unit tests for WiFiEngine
├── xpt_wifi_suite.py       # Main app: engine + Kivy UI + platform backends
└── xpt_windows.spec        # PyInstaller spec for Windows --onedir + UAC build
```

## Notes for maintainers

- `WLAN_*` struct layouts are ABI-sensitive. If a scan returns garbage SSIDs on a future Windows build, check `_WLAN_BSS_ENTRY` field order against `wlanapi.h` first.
- `WlanGetNetworkBssList` can return cached data if `WlanScan` has not completed; the 2.5s settle delay is intentional — do not remove it.

## License

MIT — see [LICENSE](LICENSE).

## Credits

Built with [Kivy](https://kivy.org). Windows scanning uses the native WLAN API; Android APK scanning uses `pyjnius`; Termux script mode uses `termux-wifi-scaninfo` / Shizuku / `iwlist` fallbacks.
