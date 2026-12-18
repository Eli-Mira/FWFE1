# FreeWifiForEveryone (FWFE1) — Installation Guide

This guide covers installation on **Windows 10/11**, **Linux**, **macOS**, and **Android** (prebuilt APK, Buildozer build, and Termux script mode).

---

## Table of Contents

- [One-line downloads](#one-line-downloads)
- [Requirements](#requirements)
- [Windows 10/11](#windows-1011)
- [Linux](#linux)
- [macOS](#macos)
- [Android](#android)
- [Permissions](#permissions)
- [Troubleshooting](#troubleshooting)
- [Project structure](#project-structure)

---

## One-line downloads

### Windows (prebuilt portable executable `.zip`)

```powershell
gh release download v1.7.0 --repo Eli-Mira/FWFE1 -p "FWFE1-v1.7.0-Windows-x64.zip" -D . --clobber
```

Extract and run the compiled executable (no Python required):

```powershell
Expand-Archive -Path .\FWFE1-v1.7.0-Windows-x64.zip -DestinationPath . -Force
.\FWFE1\FWFE1.exe
```

### Android (APK)

```powershell
gh release download v1.7.0 --repo Eli-Mira/FWFE1 -p "fwfe1-1.7.0-arm64-v8a_armeabi-v7a-debug.apk" -D . --clobber
```

Install to a connected device:

```powershell
adb install -r .\fwfe1-1.7.0-arm64-v8a_armeabi-v7a-debug.apk
```

Reveal saved Wi-Fi passwords without root: tap **A11Y KEYS**, enable
**FWFE1 Password Reader** in the Accessibility settings, open **Settings >
Wi-Fi** and tap a network (the service records its password field), then tap
**RETRIEVE KEYS** in the app. With root, keys are read straight from the
device's Wi-Fi config store instead.

### Direct download URLs (`curl` / browser)

```powershell
# Windows portable executable zip
curl -L "https://github.com/Eli-Mira/FWFE1/releases/download/v1.7.0/FWFE1-v1.7.0-Windows-x64.zip" -o FWFE1-v1.7.0-Windows-x64.zip

# Android APK
curl -L "https://github.com/Eli-Mira/FWFE1/releases/download/v1.7.0/fwfe1-1.7.0-arm64-v8a_armeabi-v7a-debug.apk" -o fwfe1-1.7.0-arm64-v8a_armeabi-v7a-debug.apk
```

---

## Requirements

### Desktop (Windows / Linux / macOS)

| Dependency | Required | Notes |
|---|---|---|
| Python 3.9–3.13 | Yes | Kivy wheels are not available for Python 3.14 yet. The Windows launcher auto-detects a compatible version. |
| `kivy` | Yes | UI framework. Installed automatically by `run_windows.bat`. |
| `opencv-python` | No | Optional, for QR code decoding from screenshots. |

Manual install:

```bash
pip install kivy
# optional
pip install opencv-python
```

### Android APK

| Dependency | Required | Notes |
|---|---|---|
| `python3`, `kivy`, `pyjnius` | Yes | Declared in `buildozer.spec`; Buildozer handles them. |
| `opencv` | No | Omit from APK builds — the wheel is large. Decode by eye or use desktop for QR decoding. |

### Android (Termux script mode)

- [Termux](https://termux.dev/) app
- `termux-api` package and the Termux:API companion app
- Python and Kivy installed in Termux

---

## Windows 10/11

### Option A: Prebuilt Portable Executable ZIP (recommended for end users)

1. Download `FWFE1-v1.7.0-Windows-x64.zip` from the [Releases page](https://github.com/Eli-Mira/FWFE1/releases/tag/v1.7.0), or use the one-line `gh` / `curl` command above.
2. Right-click the ZIP → **Extract All...** → choose a destination folder.
3. Open the extracted `FWFE1` folder and double-click **`FWFE1.exe`**.
   - The executable bundles Python, Kivy, SDL2/GLEW, and OpenCV QR decoding, and embeds a UAC manifest so saved-key extraction works out of the box.

### Option B: From source with Git

```powershell
git clone https://github.com/Eli-Mira/FWFE1.git
cd FWFE1
.\run_windows.bat
```

### Option C: Manual setup

```powershell
git clone https://github.com/Eli-Mira/FWFE1.git
cd FWFE1

# Use a compatible Python version (3.9-3.13)
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
pip install kivy
# optional: QR decoding
pip install opencv-python

python xpt_wifi_suite.py
```

To run later:

```powershell
.\.venv\Scripts\Activate.ps1
python xpt_wifi_suite.py
```

### Building a Windows EXE (PyInstaller)

Use the included PowerShell script:

```powershell
.\build_windows.ps1
```

Or run PyInstaller directly:

```powershell
pip install pyinstaller kivy opencv-python-headless
pyinstaller --noconfirm --clean xpt_windows.spec
```

- `--uac-admin` embeds a manifest that always requests elevation, so `is_admin()` is true and key extraction works.
- Use `--onedir`, not `--onefile`; onefile unpacks Kivy data files to temp on every launch and adds startup cost and failure modes on locked-down machines.
- Ship the whole `dist/FWFE1/` folder.

---

## Linux

1. Install Python 3.9–3.13 and `venv` support.

   **Debian/Ubuntu:**
   ```bash
   sudo apt update
   sudo apt install python3 python3-venv python3-pip
   ```

2. Clone and run:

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

> **Linux scan backends:** The app uses platform tools such as `nmcli` / `iwlist` where available. Ensure your user has permission to scan Wi-Fi networks (some systems require `sudo` or membership in the `netdev` group).

---

## macOS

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

> macOS scanning uses `airport -s` where available. Apple has moved/changed the `airport` utility across macOS versions; if it is missing, use the appropriate system Wi-Fi tools for your version.

---

## Android

### Option A: Install prebuilt APK

1. Download the latest `fwfe1-*.apk` from the [Releases page](https://github.com/Eli-Mira/FWFE1/releases/tag/v1.7.0), or use the one-line `gh` command above.
2. Transfer it to your Android device and install it.
   - You may need to allow installs from unknown sources for your browser/file manager.
3. Launch **FreeWifiForEveryone (FWFE1)**.
4. Grant requested permissions when prompted (location/Wi-Fi scanning; media/images for QR screenshot decoding on Android 13+).

### Option B: Build APK from source (Buildozer/WSL)

The Android APK is built with [Buildozer](https://buildozer.readthedocs.io/). A Linux environment is required; WSL (Ubuntu/Debian) on Windows works well.

#### 1. Prerequisites

- WSL2 with Ubuntu/Debian (or a native Linux machine)
- Python 3.9–3.13 in the build environment
- Buildozer dependencies (Java JDK, Android SDK/NDK managed by Buildozer, build tools)

Install Buildozer and common dependencies:

```bash
sudo apt update
sudo apt install -y git zip unzip openjdk-17-jdk python3-pip autoconf libtool \
  pkg-config zlib1g-dev libncurses5-dev libncursesw5-dev libtinfo5 cmake \
  libffi-dev libssl-dev

pip install --upgrade pip
pip install buildozer cython
```

> Refer to the [Buildozer installation docs](https://buildozer.readthedocs.io/en/latest/installation.html) for your distro, as Android SDK/NDK requirements can change.

#### 2. Clone the repo

```bash
git clone https://github.com/Eli-Mira/FWFE1.git
cd FWFE1
```

#### 3. Build

```bash
buildozer -v android debug
```

Or use the included helper script:

```bash
bash build_apk.sh
```

The debug APK is produced at:

```text
bin/fwfe1-<version>-arm64-v8a_armeabi-v7a-debug.apk
```

#### 4. Install on device

```bash
adb install -r bin/fwfe1-*-debug.apk
```

#### Buildozer configuration

The key settings in `buildozer.spec`:

```ini
[app]
title = FreeWifiForEveryone (FWFE1)
package.name = fwfe1
package.domain = org.xpt
source.dir = .
source.include_exts = py,png,jpg,kv,atlas
version = 1.7.0
requirements = python3,kivy,pyjnius,charset_normalizer==3.3.2
orientation = portrait
fullscreen = 0
android.permissions = INTERNET,REQUEST_INSTALL_PACKAGES,ACCESS_FINE_LOCATION,ACCESS_COARSE_LOCATION,ACCESS_WIFI_STATE,CHANGE_WIFI_STATE,ACCESS_NETWORK_STATE,NEARBY_WIFI_DEVICES,READ_MEDIA_IMAGES,READ_EXTERNAL_STORAGE
android.api = 33
android.minapi = 24
android.archs = arm64-v8a,armeabi-v7a
android.allow_backup = True
android.gradle_dependencies = com.google.zxing:core:3.5.3
android.add_src = android_src

[buildozer]
log_level = 2
```

> **Important:** A Buildozer APK **cannot call `termux-api`**. The APK uses the native `pyjnius` backend (`WifiManager.getScanResults()`) for scanning. The Termux-API code path is for running the script inside Termux, not inside the APK.

### Option C: Run as Termux script

You can run the Python script directly in [Termux](https://termux.dev/) on Android.

1. Install **Termux** and **Termux:API** from F-Droid.
2. In Termux:

   ```bash
   pkg update
   pkg install python termux-api
   pip install kivy
   ```

3. Clone or copy the project into Termux storage:

   ```bash
   termux-setup-storage
   git clone https://github.com/Eli-Mira/FWFE1.git
   cd FWFE1
   python main.py
   ```

4. Grant Termux location and nearby Wi-Fi permissions when prompted by Android.

> In Termux script mode, scanning can use `termux-wifi-scaninfo` and related commands when available. This is different from the APK build, which uses `pyjnius`.

---

## Permissions

| Platform | Permission / Capability | Why |
|---|---|---|
| Windows | WLAN access (normal user) | Scan networks and read WLAN profiles. Some profile operations may require admin/UAC depending on system policy. |
| Linux | Wi-Fi scan capability | `iwlist`/`nmcli` may need appropriate group membership or elevated privileges. |
| macOS | Wi-Fi access / Location (depending on OS version) | Required for Wi-Fi scanning on modern macOS versions. |
| Android APK | `ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION` | Required by Android for Wi-Fi scan results. |
| Android APK | `ACCESS_WIFI_STATE`, `CHANGE_WIFI_STATE`, `ACCESS_NETWORK_STATE` | Read Wi-Fi state and request scans. |
| Android APK | `READ_MEDIA_IMAGES` | Pick screenshots for QR decoding on Android 13+. |
| Termux | Location permission + Termux:API | Required for `termux-wifi-scaninfo` and related commands. |

---

## Troubleshooting

### Windows

- **`Kivy install failed` / no wheel for Python 3.14**  
  Use Python 3.9–3.13. The launcher (`run_windows.bat`) already tries compatible versions via the `py` launcher. Install a supported Python version from [python.org](https://www.python.org/downloads/).

- **No networks found / stale results**  
  `WlanGetNetworkBssList` can return cached data if `WlanScan` has not completed. The app includes a 2.5s settle delay — do not remove it to speed things up. Also ensure Wi-Fi is enabled and airplane mode is off.

- **Credentials not shown**  
  `WlanGetProfile` may require appropriate privileges for some profiles. Try running from an elevated terminal if needed.

- **QR decode fails**  
  Install `opencv-python`: `pip install opencv-python`. Ensure the screenshot clearly shows the Wi-Fi QR code.

### Linux

- **Scan returns empty / permission denied**  
  Ensure Wi-Fi is enabled. Some backends require root or network capabilities. Try running with `sudo` for diagnosis, or configure your user/group permissions.

- **Kivy window issues**  
  Install system dependencies required by Kivy for your distro (SDL2, GStreamer where applicable). See [Kivy Linux install docs](https://kivy.org/doc/stable/gettingstarted/installation.html#install-pip).

### Android APK

- **No networks found**  
  Grant location permission and ensure device location is turned on. Android requires location to return Wi-Fi scan results. Also confirm Wi-Fi is enabled.

- **"No screenshot" / QR decode unavailable**  
  Grant Photos/Media permission (`READ_MEDIA_IMAGES` on Android 13+). APK builds intentionally omit OpenCV due to size; QR decoding may be limited depending on build configuration.

- **Buildozer build fails**  
  Check `build.log`. Common issues: missing JDK/SDK dependencies, incompatible Cython version, or stale `.buildozer` cache. Try `buildozer android clean` and rebuild.

### Termux

- **`termux-wifi-scaninfo` not found**  
  Install both the `termux-api` package (`pkg install termux-api`) and the Termux:API Android app.

- **Command returns empty/permission error**  
  Grant Termux location permission in Android settings and enable device location.

---

## Project structure

```text
FWFE1/
├── .github/workflows/
│   └── release.yml         # CI build & GitHub Release workflow (Windows + Android)
├── .gitignore
├── INSTALL.md              # This installation guide
├── LICENSE                 # MIT license
├── README.md               # Project overview
├── build_apk.sh            # Helper script for Buildozer APK builds (WSL/Linux)
├── build_windows.ps1       # PyInstaller Windows build & zip helper
├── buildozer.spec          # Buildozer/Android build configuration
├── dist/                   # Release artifacts (zip/apk) if present
├── main.py                 # Entry point (launches XPTApp)
├── packaging-notes.txt     # Packaging/build notes
├── run_windows.bat         # Windows launcher (creates venv, installs deps, runs)
├── tests/
│   └── test_engine.py      # Headless unit tests for WiFiEngine
├── xpt_wifi_suite.py       # Main application: UI, engine, platform backends
└── xpt_windows.spec        # PyInstaller spec for Windows --onedir + UAC build
```

---

## Support

- Repository: [Eli-Mira/FWFE1](https://github.com/Eli-Mira/FWFE1)
- Issues: [GitHub Issues](https://github.com/Eli-Mira/FWFE1/issues)
- Releases: [GitHub Releases](https://github.com/Eli-Mira/FWFE1/releases)
