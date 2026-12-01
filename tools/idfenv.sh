# Source this to get an ESP-IDF 5.5 shell on this Mac (works around Homebrew Python 3.15 vs IDF venv 3.14).
_SHIM="${TMPDIR:-/tmp}/lukecam-pyshim"; mkdir -p "$_SHIM"
ln -sf /opt/homebrew/bin/python3.14 "$_SHIM/python3"; ln -sf /opt/homebrew/bin/python3.14 "$_SHIM/python"
export PATH="$_SHIM:$PATH"
export IDF_PATH="$HOME/espressif/v5.5.4/esp-idf"
. "$IDF_PATH/export.sh" >/dev/null 2>&1 && echo "ESP-IDF ready: $(idf.py --version)"
