# LukeCam 2.0 — ESP32-S3 security camera firmware + web portal

Licensed under the [MIT License](LICENSE).

Firmware (ESP-IDF 5.5) and a built-in HTTPS web portal for an ESP32-S3 camera board with
microSD (tested on an ESP32-S3 N16R8 "CAM" board: OV2640, 16 MB flash, 8 MB octal PSRAM, CH343 USB).

## Features

| Area | What you get |
|---|---|
| Live view | MJPEG over HTTPS (~10 fps VGA over TLS), snapshot download, save-to-card, manual recording, fullscreen, privacy mode |
| Image settings | Settings › Video: brightness, contrast, saturation, exposure compensation, white balance, colour mode (B&W, sepia…), night mode, max gain, mirror/flip, resolution, JPEG quality — **previewed live** next to the controls, applied only on Save (Revert / Reset to defaults) |
| Recording | Motion-triggered (with 0–10 s pre-record), continuous 24/7, or manual · weekly hour schedule · 1–30 min segments · loop overwrite when the card fills up · power-loss recovery of interrupted files · MJPEG AVI (plays in VLC) |
| Detection | 8×6 zone grid editor with live activity heat-map, sensitivity, cool-down, noise-adaptive threshold (no night-time false alarms), lighting-change rejection |
| Events | Timeline with snapshots per day, jump from event to the matching recording |
| Playback | 24 h timeline, 1×/2×/4×/8× playback in the browser, download, delete |
| Notifications | Webhook (HTTPS POST) per event, HMAC-SHA256 signed (`X-LukeCam-Signature`) |
| Network | Setup hotspot (WPA2/WPA3, random per-device password), Wi-Fi scan/connect, automatic fallback hotspot if Wi-Fi is lost, mDNS (`https://<hostname>.local`), NTP |
| Users | Administrator / viewer roles, up to 6 accounts, forced password change for temporary passwords |
| System | Signed OTA updates with anti-downgrade + automatic rollback, on-board status LED switch (off by default), settings export/import, reboot, factory reset (portal or 10 s BOOT button), certificate regeneration, device diagnostics (RAM, temperature, uptime), audit log |

## Security design

* **HTTPS only.** On first boot the camera generates its own ECDSA P-256 key and certificate (stored in NVS).
  TLS 1.2+ with ECDHE + AES-GCM only; RSA key exchange, renegotiation and old protocol versions are disabled.
  Port 80 only answers with a redirect. The certificate SHA-256 fingerprint is printed on the serial console so you can verify the browser warning.
* **No default password.** The device ships unconfigured; the first person who joins the WPA2-protected
  setup hotspot (unique random password, printed on the serial console / device label) creates the administrator.
  `/api/setup` permanently refuses once an administrator exists.
* **Passwords:** PBKDF2-HMAC-SHA256, 16-byte salt, 12 000 iterations, constant-time compare, dummy hashing for unknown users
  (no user enumeration), policy: ≥10 chars, 3 character classes, no common words or username.
* **Brute force:** per-IP lockout after 5 failures (1 → 16 min, exponential), per-account lockout after 10 failures (5 min).
* **Sessions:** 256-bit random tokens, only SHA-256(token) kept in RAM, cookie `__Host-lcsid; Secure; HttpOnly; SameSite=Strict`,
  idle timeout (configurable) + 12 h absolute timeout, all sessions of a user revoked on password change, max 10 sessions.
* **CSRF:** per-session token required in `X-CSRF-Token` for every state change, plus Origin check.
* **DNS-rebinding protection:** requests whose `Host` is not an IP literal or the camera's own name are rejected (421).
* **Browser hardening:** strict CSP (no inline script/style), `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, COOP/CORP,
  the portal never uses `innerHTML` (Wi-Fi SSIDs and file names are attacker-controlled data).
* **Re-authentication** (current password) for: firmware update, user management, card format, factory reset, certificate reset.
* **Input validation:** strict whitelists for every config field (all-or-nothing apply), file names / dates validated before any file access
  (no path traversal), body size limits, JSON-only API.
* **Firmware updates:** image must carry an ECDSA-P256 signature made with *your* private key (`keys/fw_sign_priv.pem`),
  project name must match, version must not be older than the running one, and a new image is only confirmed after
  30 s of healthy operation — otherwise the bootloader rolls back automatically.
* **Audit log** of logins, failures, lockouts, CSRF/cross-origin blocks, setting changes, updates — in RAM and on the card (`/system/audit.log`).
* Hardware/OS: stack-smashing protection, memory protection, task watchdog, brown-out detection, core dumps to flash.

### Remote access

Do **not** port-forward the camera to the internet. Put it behind a VPN (WireGuard/Tailscale on your router or an
always-on computer) and open the portal through the VPN. This keeps the attack surface at zero from the internet.

### Production hardening (irreversible — not enabled by default)

The ESP32-S3 supports eFuse-based protections. They permanently change the chip, so they are left to you:

1. **Secure Boot V2** – only bootloader/apps signed with your RSA-3072 key run.
2. **Flash encryption (release mode)** – protects NVS (passwords hashes, TLS key, Wi-Fi password) and firmware against readout.
3. **NVS encryption**, **disable JTAG** and **disable UART download mode**.

Enable via `idf.py menuconfig` → *Security features*, read Espressif's "Secure Boot V2" and "Flash Encryption" guides first,
keep the keys safe — a lost key bricks the update path.

## Quick start with a release (no toolchain needed)

Download `lukecam-<version>-factory.bin` from the [Releases](../../releases) page and flash it to the board
(erases the chip):

```bash
pip install esptool
esptool.py --chip esp32s3 --port /dev/cu.usbmodem* erase_flash
esptool.py --chip esp32s3 --port /dev/cu.usbmodem* write_flash 0x0 lukecam-<version>-factory.bin
```

Then open a serial monitor (115200 baud) to read the setup-hotspot password and continue with *First setup* below.

**About signed updates:** release builds only accept OTA updates signed with the LukeCam maintainer's key
(`lukecam-<version>-ota-signed.bin` assets). If you modify the firmware, generate your own key pair with
`python tools/gen_signing_key.py --force`, rebuild, and flash over USB once — from then on your devices accept
only firmware you sign.

## Build, flash, first setup

```bash
# ESP-IDF v5.5 environment (this machine: Python 3.14 shim, see tools/idfenv.sh)
source tools/idfenv.sh
idf.py build
idf.py -p /dev/cu.usbmodem* flash monitor
```

First boot prints:

```
 1. Join Wi-Fi  "LukeCam-XXXX"  password: <random>
 2. Open        https://192.168.4.1
 3. Verify cert fingerprint ...
```

Open the portal, accept the certificate warning (compare the fingerprint), create the administrator, choose your Wi-Fi.
Afterwards the camera is at `https://lukecam-xxxx.local` (or its IP); the hotspot switches off.

Serial console commands (USB cable = physical access): `status`, `wifi "<ssid>" "<password>"` (only before setup).

## Firmware updates

```bash
# bump set(PROJECT_VER ...) in CMakeLists.txt, then
idf.py build
python tools/sign_firmware.py          # -> build/lukecam-signed.bin
```

Upload `build/lukecam-signed.bin` in **Settings → System → Firmware**.
`keys/fw_sign_priv.pem` is the only key that can produce accepted firmware: back it up offline and never commit it.
(`tools/gen_signing_key.py` creates a new pair — devices running old firmware will then reject images signed with the new key.)

## Test tool (run from any Mac/PC on the camera's network)

`tools/lukecam_test.py` — standard-library Python 3 only, nothing to install. ~90 checks:
TLS & certificate pinning, security headers, authentication/session/CSRF, input validation and path traversal,
DNS rebinding, all features (snapshot, live fps, recording download + AVI validation, playback, events),
viewer-role restrictions, unsigned/tampered firmware rejection, brute-force lockout, performance.

```bash
python3 lukecam_test.py --host lukecam-xxxx.local --user admin                # standard (non-destructive)
python3 lukecam_test.py --host 192.168.1.50 --full --firmware lukecam-signed.bin \
        --fingerprint AA:BB:...  --report report.html                       # extended + HTML report
python3 lukecam_test.py --host ... --lockout                                  # also brute-force test (locks you out ~1 min)
```

On a second Mac: copy the `tools` folder and double-click **`LukeCam Test.command`**
(first time: right-click → Open). It asks for the address and password and saves an HTML report to the Desktop.
`--full` creates and deletes a temporary viewer account; nothing else is changed permanently.

## Hardware / pin map

`main/lc_board.h` — camera on the ESP32-S3-EYE pinout (XCLK 15, SIOD 4, SIOC 5, D0–D7 = 11,9,8,10,12,18,17,16,
VSYNC 6, HREF 7, PCLK 13), microSD on SDMMC 1-bit (CLK 39, CMD 38, D0 40), BOOT button GPIO 0, WS2812 status LED GPIO 48 (`-1` if none).
Use a FAT32 microSD (≤32 GB SDHC recommended).

## Source layout

```
main/main.c          boot, self-test/rollback confirm, factory-reset button, serial console, health
main/lc_auth.c       users, PBKDF2, sessions, lockout
main/lc_tls.c        on-device certificate generation
main/lc_http.c       HTTPS server, security headers, auth/CSRF/Host middleware, async stream workers
main/lc_api.c        REST API
main/lc_camera.c     camera driver + ref-counted frame hub
main/lc_motion.c     motion detection
main/lc_recorder.c   recording state machine, pre-record, segmenting, loop overwrite, recovery
main/lc_avi.c        MJPEG AVI writer / reader / repair
main/lc_events.c     events journal, snapshots, webhooks
main/lc_storage.c    microSD mount, hot-plug, space management, format
main/lc_wifi.c       hotspot / station / fallback, scan, mDNS, SNTP
main/lc_ota.c        signed OTA with anti-downgrade
main/lc_config.c     validated configuration in NVS
web/                 portal (index.html, app.js, app.css) — gzipped into the firmware at build time
tools/               signing, key generation, test tool
```
