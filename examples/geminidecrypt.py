"""Open an EncryDecry version 2 file with the lab's open_file.

Version 1 containers, which used the seed mixer, do not open.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from encrydecry.hybrid import HybridError, open_file


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Open an EncryDecry version 2 .ed file.")
    parser.add_argument("path", type=Path)
    parser.add_argument("--private", required=True, type=Path)
    parser.add_argument("--shared", required=True)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    try:
        plain, name = open_file(args.path.read_bytes(), args.private.read_text(encoding="utf-8"), args.shared)
    except HybridError as exc:
        print(exc, file=sys.stderr)
        return 1
    output = args.output or Path(name)
    output.write_bytes(plain)
    print(f"Opened {args.path} as {output}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
