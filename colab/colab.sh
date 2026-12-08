#!/usr/bin/env bash
# Prove the netcon v4 Tamarin model on Google Colab, unattended.
#
# In a Colab notebook:
#
#   from google.colab import drive; drive.mount('/content/drive')
#   !curl -sL https://raw.githubusercontent.com/dtelcore/EncryDecry/main/colab/colab.sh | bash
#
# or, after uploading this repo's colab/ and formal/ folders to Drive:
#
#   !bash /content/drive/MyDrive/EncryDecry/colab/colab.sh
#
# It installs Tamarin and Maude from their GitHub releases, copies the model to
# WORK on Drive, and starts formal/run-proofs.sh in the background with memory
# limits sized to this machine. Running it again resumes: finished lemmas are
# skipped. Check progress with:
#
#   !cat /content/drive/MyDrive/netcon-proofs/formal/out/summary.txt

set -euo pipefail

REPO=${REPO:-https://github.com/dtelcore/EncryDecry.git}
BRANCH=${BRANCH:-main}
DRIVE=/content/drive/MyDrive
if [[ -d $DRIVE ]]; then
  WORK=${WORK:-$DRIVE/netcon-proofs}
else
  echo "Google Drive is not mounted; results will be lost when the session ends." >&2
  echo "Run drive.mount('/content/drive') first to keep them." >&2
  WORK=${WORK:-/content/netcon-proofs}
fi

if pgrep -x tamarin-prover >/dev/null || pgrep -f run-proofs.sh >/dev/null; then
  echo "The proofs are already running. Progress: cat $WORK/formal/out/summary.txt"
  exit 0
fi

latest_asset() {
  curl -fsSL "https://api.github.com/repos/$1/releases/latest" | grep -io "https://[^\"]*$2" | head -1 || true
}

if ! command -v tamarin-prover >/dev/null; then
  echo "Installing Tamarin..."
  url=$(latest_asset tamarin-prover/tamarin-prover 'linux64[^"]*\.tar\.gz')
  [[ -n $url ]] || { echo "No Linux Tamarin release found." >&2; exit 1; }
  mkdir -p /tmp/tamarin && curl -fsSL "$url" | tar xz -C /tmp/tamarin
  install -m755 "$(find /tmp/tamarin -name tamarin-prover -type f | head -1)" /usr/local/bin/tamarin-prover
fi

if ! maude --version >/dev/null 2>&1; then
  echo "Installing Maude..."
  url=$(latest_asset maude-lang/Maude 'linux-x86_64\.zip')
  [[ -n $url ]] || { echo "No Linux x86_64 Maude release found." >&2; exit 1; }
  rm -rf /tmp/maude && mkdir -p /tmp/maude
  curl -fsSL -o /tmp/maude.zip "$url" && unzip -o -q /tmp/maude.zip -d /tmp/maude
  bin=$(find /tmp/maude -type f -name maude | head -1)
  [[ -n $bin ]] || { echo "The Maude download has no maude program." >&2; exit 1; }
  cp "$(dirname "$bin")"/*.maude /usr/local/bin/
  install -m755 "$bin" /usr/local/bin/maude
  maude --version >/dev/null 2>&1 || { echo "The installed maude does not run on this machine." >&2; exit 1; }
fi

check=$(tamarin-prover test 2>&1 || true)
if [[ $check != *"checking installation: OK"* ]]; then
  echo "$check" >&2
  echo "Tamarin's installation check failed; see above." >&2
  exit 1
fi

here=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo /nonexistent)
if [[ -f $here/../formal/netcon-v4.spthy ]]; then
  src=$here/../formal
else
  echo "Fetching the model from $REPO ($BRANCH)..."
  rm -rf /tmp/encrydecry
  git clone -q --depth 1 --branch "$BRANCH" "$REPO" /tmp/encrydecry
  src=/tmp/encrydecry/formal
  [[ -f $src/netcon-v4.spthy ]] || { echo "formal/netcon-v4.spthy is not on $BRANCH yet." >&2; exit 1; }
fi

mkdir -p "$WORK/formal/out"
if [[ "$(cd "$src" && pwd)" != "$(cd "$WORK/formal" && pwd)" ]]; then
  if [[ -f $WORK/formal/netcon-v4.spthy ]] && ! cmp -s "$src/netcon-v4.spthy" "$WORK/formal/netcon-v4.spthy"; then
    stamp=$(date +%Y%m%d-%H%M%S)
    mv "$WORK/formal/out" "$WORK/formal/out-$stamp"
    mkdir -p "$WORK/formal/out"
    echo "The model changed; earlier results moved to formal/out-$stamp."
  fi
  cp "$src/netcon-v4.spthy" "$src/run-proofs.sh" "$WORK/formal/"
fi

ram_mb=$(free -m | awk '/^Mem:/ {print $2}')
heap_mb=$(( ram_mb * 65 / 100 ))
limit_mb=$(( ram_mb * 85 / 100 ))
echo "Machine RAM ${ram_mb} MB: heap cap ${heap_mb} MB, kill limit ${limit_mb} MB."

cd "$WORK"
HEAP="${heap_mb}m" MEM_LIMIT_MB="$limit_mb" nohup bash formal/run-proofs.sh > formal/out/nohup.txt 2>&1 &
sleep 2
echo "Started. Keep this tab open. Live progress (Ctrl+C stops watching, not the proofs):"
echo "  tail -f $WORK/formal/out/progress.txt"
