#!/usr/bin/env bash
# Reviewer entry point. Run from anywhere inside a clone.
# Runs the file-seal claims, then opens the public fixture.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ ! -x venv/bin/python ]]; then
  echo "No venv yet. From the repository root, run: make start" >&2
  exit 1
fi

PY="$ROOT/venv/bin/python"

echo "File-seal claims (tests/test_review.py)"
"$PY" -m pytest -q tests/test_review.py

echo "Public fixture"
"$PY" - <<'PY'
from pathlib import Path

from encrydecry.hybrid import open_file

root = Path(".")
key_path = root / "examples/fixtures/encrydecry-keys to test.txt"
sealed_path = root / "examples/fixtures/Untitled Design (7) (1).png.ed"
expected_path = root / "examples/fixtures/decryptedpng.png"

found: dict[str, str] = {}
current: str | None = None
lines: list[str] = []
for line in key_path.read_text(encoding="utf-8").splitlines():
    if line in ("public_key", "private_key", "shared_key"):
        if current is not None:
            found[current] = "\n".join(lines).strip()
        current = line
        lines = []
    else:
        lines.append(line)
if current is not None:
    found[current] = "\n".join(lines).strip()

missing = [name for name in ("private_key", "shared_key") if not found.get(name)]
if missing:
    raise SystemExit(f"Key file is missing: {', '.join(missing)}")

plain, name = open_file(sealed_path.read_bytes(), found["private_key"], found["shared_key"])
expected = expected_path.read_bytes()
if plain != expected:
    raise SystemExit("Opened fixture does not match examples/fixtures/decryptedpng.png")
print(f"Opened {name}: {len(plain)} bytes match examples/fixtures/decryptedpng.png")
PY

echo "Review path finished. The full suite is: make test"
