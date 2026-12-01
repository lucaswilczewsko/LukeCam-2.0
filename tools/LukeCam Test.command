#!/bin/bash
# Double-click in Finder to run the LukeCam test suite (macOS).
cd "$(dirname "$0")"
echo "LukeCam test tool"
echo "-----------------"
read -r -p "Camera address [192.168.4.1]: " HOST; HOST=${HOST:-192.168.4.1}
read -r -p "Username [admin]: " USER_; USER_=${USER_:-admin}
read -r -p "Certificate fingerprint (optional, Enter to skip): " FP
read -r -p "Run extended tests (roles + firmware rejection)? [y/N]: " FULL
ARGS=(--host "$HOST" --user "$USER_" --report "$HOME/Desktop/lukecam-report-$(date +%Y%m%d-%H%M%S).html")
[ -n "$FP" ] && ARGS+=(--fingerprint "$FP")
[[ "$FULL" =~ ^[yY] ]] && ARGS+=(--full)
[ -f ../build/lukecam-signed.bin ] && [[ "$FULL" =~ ^[yY] ]] && ARGS+=(--firmware ../build/lukecam-signed.bin)
/usr/bin/env python3 lukecam_test.py "${ARGS[@]}"
echo; read -r -p "Press Enter to close..."
