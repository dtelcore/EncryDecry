#!/usr/bin/env bash
# Upload changed files to root@10.0.0.71.
# Pick a release directory, compare checksums, and send only what differs.
set -euo pipefail

HOST="${DEPLOY_HOST:-root@10.0.0.71}"
LOCAL_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RELEASES="$LOCAL_ROOT/build/releases"

if [[ ! -t 0 ]]; then
  echo "Run this from a terminal so the directory menu can be used." >&2
  exit 1
fi

labels=()
paths=()
if [[ -d "$RELEASES" ]]; then
  while IFS= read -r dir; do
    labels+=("${dir#$LOCAL_ROOT/}")
    paths+=("$dir")
  done < <(find "$RELEASES" -mindepth 1 -maxdepth 1 -type d | sort)
fi

if [[ ${#labels[@]} -eq 0 ]]; then
  echo "No directories under build/releases." >&2
  exit 1
fi

echo "Deploy changed files to $HOST"
echo
PS3="Directory number: "
src=""
select choice in "${labels[@]}" "Other path"; do
  if [[ -z "${choice:-}" ]]; then
    echo "Pick a number from the list."
    continue
  fi
  if [[ "$choice" == "Other path" ]]; then
    read -r -p "Local directory: " custom
    if [[ "$custom" != /* ]]; then
      custom="$LOCAL_ROOT/$custom"
    fi
    if [[ ! -d "$custom" ]]; then
      echo "Not a directory: $custom" >&2
      exit 1
    fi
    src="$(cd "$custom" && pwd)"
  else
    src="${paths[$((REPLY - 1))]}"
  fi
  break
done

base="$(basename "$src")"
default_dest="/root/$base"
if [[ "$base" == "netcon-encrydecry" ]]; then
  default_dest="/root/encrydecry"
fi

read -r -p "Remote directory [$default_dest]: " dest
dest="${dest:-$default_dest}"
dest="${dest%/}"
if [[ ! "$dest" =~ ^/[A-Za-z0-9._/-]+$ ]]; then
  echo "Remote directory must be an absolute path of letters, numbers, dot, underscore, hyphen, and slash." >&2
  exit 1
fi

collect_local() {
  local out="$1"
  : >"$out"
  (
    cd "$src"
    find . -type f \
      ! -path './.git/*' \
      ! -path './venv/*' \
      ! -path './.venv/*' \
      ! -path './__pycache__/*' \
      ! -path '*/__pycache__/*' \
      ! -name '*.pyc' \
      ! -name '*.pyo' \
      ! -name '*.key' \
      ! -name '*.pem' \
      ! -name '.DS_Store' \
      -print0 |
      while IFS= read -r -d '' file; do
        rel="${file#./}"
        sum="$(shasum -a 256 "$file" | awk '{print $1}')"
        printf '%s\t%s\n' "$sum" "$rel"
      done
  ) | sort -t $'\t' -k2 >"$out"
}

CONTROL="$(mktemp -u "${TMPDIR:-/tmp}/encrydecry-deploy.XXXXXX")"
cleanup() {
  ssh -o ControlPath="$CONTROL" -O exit "$HOST" >/dev/null 2>&1 || true
  rm -f "$CONTROL"
  if [[ -n "$local_manifest" ]]; then rm -f "$local_manifest"; fi
  if [[ -n "$remote_manifest" ]]; then rm -f "$remote_manifest"; fi
  if [[ -n "$changed" ]]; then rm -f "$changed"; fi
  if [[ -n "$batch" ]]; then rm -f "$batch"; fi
}
local_manifest=""
remote_manifest=""
changed=""
batch=""
trap cleanup EXIT

SSH_OPTS=(
  -o ControlMaster=auto
  -o "ControlPath=$CONTROL"
  -o ControlPersist=120
)

echo
echo "Connecting to $HOST"
ssh "${SSH_OPTS[@]}" -MNf "$HOST"
ssh "${SSH_OPTS[@]}" "$HOST" "mkdir -p '$dest'"

local_manifest="$(mktemp)"
remote_manifest="$(mktemp)"
changed="$(mktemp)"
collect_local "$local_manifest"

ssh "${SSH_OPTS[@]}" "$HOST" "bash -s -- '$dest'" <<'EOF' | sort -t $'\t' -k2 >"$remote_manifest"
set -euo pipefail
cd "$1"
find . -type f \
  ! -path './.git/*' \
  ! -path './venv/*' \
  ! -path './.venv/*' \
  ! -path './__pycache__/*' \
  ! -path '*/__pycache__/*' \
  ! -name '*.pyc' \
  ! -name '*.pyo' \
  ! -name '*.key' \
  ! -name '*.pem' \
  ! -name '.DS_Store' \
  -print0 |
while IFS= read -r -d '' file; do
  rel="${file#./}"
  sum="$(sha256sum "$file" | awk '{print $1}')"
  printf '%s\t%s\n' "$sum" "$rel"
done
EOF

awk -F '\t' '
  NR == FNR { remote[$2] = $1; next }
  { if (!($2 in remote) || remote[$2] != $1) print $2 }
' "$remote_manifest" "$local_manifest" >"$changed"

count="$(grep -c . "$changed" || true)"
echo
echo "Source:  ${src#$LOCAL_ROOT/}"
echo "Remote:  $HOST:$dest"
if [[ "$count" -eq 0 ]]; then
  echo "No changed files."
  exit 0
fi

echo "Changed files ($count):"
sed 's/^/  /' "$changed"
echo
read -r -p "Upload these files? [y/N] " answer
case "$answer" in
  y|Y|yes|YES) ;;
  *)
    echo "Cancelled."
    exit 0
    ;;
esac

dirs_needed="$(awk -F/ 'NF > 1 { dir = $1; for (i = 2; i < NF; i++) dir = dir "/" $i; print dir }' "$changed" | sort -u)"
if [[ -n "$dirs_needed" ]]; then
  remote_mkdirs=""
  while IFS= read -r sub; do
    [[ -z "$sub" ]] && continue
    remote_mkdirs="$remote_mkdirs '$dest/$sub'"
  done <<<"$dirs_needed"
  # shellcheck disable=SC2086
  ssh "${SSH_OPTS[@]}" "$HOST" "mkdir -p $remote_mkdirs"
fi

batch="$(mktemp)"
while IFS= read -r rel; do
  [[ -z "$rel" ]] && continue
  printf 'put "%s" "%s"\n' "$src/$rel" "$dest/$rel" >>"$batch"
done <"$changed"

sftp "${SSH_OPTS[@]}" -b "$batch" "$HOST"

echo
echo "Uploaded $count file(s) to $HOST:$dest"
if grep -qx 'requirements.txt' "$changed"; then
  echo "requirements.txt changed. On the host:"
  echo "  cd $dest && venv/bin/python3 -m pip install -r requirements.txt"
fi
