"""Seal a file, open it, and compare with the lab when that tree is present."""

from __future__ import annotations

import importlib.util
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]


def load_release():
    spec = importlib.util.spec_from_file_location("encrydecry_release", HERE / "core.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def main() -> int:
    release = load_release()
    public, private = release.generate_keypair()
    shared = "release-check"
    plain = b"\x89PNG\r\n\x1a\nrelease"
    blob = release.seal_file(plain, "sample.png", public, shared)
    opened, name = release.open_file(blob, private, shared)
    if opened != plain or name != "sample.png":
        print("release round-trip failed", file=sys.stderr)
        return 1
    if shared.encode() in blob or private.encode() in blob:
        print("a secret was written into the container", file=sys.stderr)
        return 1
    try:
        release.open_file(blob, private, "other phrase")
    except release.HybridError:
        pass
    else:
        print("a wrong shared key opened the file", file=sys.stderr)
        return 1

    lab_hybrid = REPO / "src" / "encrydecry" / "hybrid.py"
    if lab_hybrid.is_file():
        sys.path.insert(0, str(REPO / "src"))
        from encrydecry.hybrid import open_file as lab_open
        from encrydecry.hybrid import seal_file as lab_seal

        if lab_open(blob, private, shared) != (plain, "sample.png"):
            print("the lab could not open a release container", file=sys.stderr)
            return 1
        lab_blob = lab_seal(plain, "from-lab.png", public, shared)
        if release.open_file(lab_blob, private, shared) != (plain, "from-lab.png"):
            print("the release could not open a lab container", file=sys.stderr)
            return 1
        print("lab containers match this release")
    if not _decrypt_output_is_private(release, public, private):
        return 1
    print("file check passed")
    return 0


def _decrypt_output_is_private(release, public: str, private: str) -> bool:
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        (work / "private.key").write_text(private)
        (work / "shared.txt").write_text("release-check")
        (work / "a.ed").write_bytes(release.seal_file(b"secret", "plain.txt", public, "release-check"))
        (work / "b.ed").write_bytes(release.seal_file(b"secret", "evil\x00name\n.txt", public, "release-check"))
        for sealed, expected in (("a.ed", "plain.txt"), ("b.ed", "evilname.txt")):
            done = subprocess.run(
                [sys.executable, str(HERE / "encrydecry.py"), "decrypt", sealed, "--private", "private.key", "--shared-file", "shared.txt"],
                cwd=work,
                capture_output=True,
                text=True,
            )
            restored = work / expected
            if done.returncode != 0 or not restored.is_file():
                print(f"decrypt of {sealed} failed: {done.stderr.strip()}", file=sys.stderr)
                return False
            if stat.S_IMODE(restored.stat().st_mode) != 0o600:
                print(f"{expected} is readable by other users", file=sys.stderr)
                return False
    return True


if __name__ == "__main__":
    raise SystemExit(main())
