#!/usr/bin/env bash
# Download the repository zip, install the review environment, and show the readme.
# Run from the directory that should contain the clone:
#   bash lightspeed/install.sh
# A fresh tree lands in ./EncryDecry unless ENCRYDECRY_DEST is set.
set -euo pipefail

REPO="${ENCRYDECRY_REPO:-dtelcore/EncryDecry}"
BRANCH="${ENCRYDECRY_BRANCH:-main}"
DEST="${ENCRYDECRY_DEST:-$PWD/EncryDecry}"

if [[ -e "$DEST" ]]; then
  echo "Destination already exists: $DEST" >&2
  echo "Set ENCRYDECRY_DEST to a new path, or remove that directory." >&2
  exit 1
fi

if ! command -v python3.11 >/dev/null 2>&1; then
  echo "Python 3.11 or newer is required. python3.11 was not found." >&2
  exit 1
fi

if ! command -v unzip >/dev/null 2>&1; then
  echo "unzip is required to extract the repository archive." >&2
  exit 1
fi

tmpdir="$(mktemp -d)"
cleanup() {
  rm -rf "$tmpdir"
}
trap cleanup EXIT

zip="$tmpdir/repo.zip"
url="https://github.com/${REPO}/archive/refs/heads/${BRANCH}.zip"

echo "Downloading $url"
if command -v curl >/dev/null 2>&1; then
  curl -fL --retry 3 -o "$zip" "$url"
elif command -v wget >/dev/null 2>&1; then
  wget -O "$zip" "$url"
else
  echo "Need curl or wget to download the archive." >&2
  exit 1
fi

echo "Extracting"
unzip -q "$zip" -d "$tmpdir/src"

shopt -s nullglob
extracted=("$tmpdir/src"/*)
shopt -u nullglob
if [[ ${#extracted[@]} -ne 1 || ! -d "${extracted[0]}" ]]; then
  echo "Archive did not contain a single top-level directory." >&2
  exit 1
fi

mkdir -p "$(dirname "$DEST")"
mv "${extracted[0]}" "$DEST"

echo "Installing into $DEST/venv"
(
  cd "$DEST"
  python3.11 -m venv venv
  venv/bin/python -m pip install -U pip
  venv/bin/python -m pip install -e ".[web,dev]"
)

echo
echo "Clone is ready: $DEST"
echo
cat "$DEST/lightspeed/README.md"
