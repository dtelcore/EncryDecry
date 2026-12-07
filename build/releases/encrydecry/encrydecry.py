"""Encrypt and decrypt files with the hybrid public key and a shared key.

Run this file with the project virtualenv so cryptography and pqcrypto are
available:

    venv/bin/python encrydecry.py keygen --public public.key --private private.key
    venv/bin/python encrydecry.py encrypt notes.png --public public.key --shared-file shared.txt
    venv/bin/python encrydecry.py decrypt notes.png.ed --private private.key --shared-file shared.txt -o notes-out.png
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from core import HybridError, generate_keypair, open_file, seal_file

_SHARED_HELP = "Shared key text. Visible in the process list; prefer --shared-file or the prompt."


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="encrydecry",
        description="Seal a file with a public key and a shared key. Open it with the private key and that shared key.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="Write a public key and a private key.")
    keygen.add_argument("--public", required=True, type=Path)
    keygen.add_argument("--private", required=True, type=Path)
    keygen.add_argument("--force", action="store_true")

    encrypt = commands.add_parser("encrypt", help="Seal a file. The shared key is not written into it.")
    encrypt.add_argument("path", type=Path)
    encrypt.add_argument("-o", "--output", type=Path)
    encrypt.add_argument("--public", type=Path)
    encrypt.add_argument("--keys", type=Path, help="Saved key file from the System page.")
    encrypt.add_argument("--shared", help=_SHARED_HELP)
    encrypt.add_argument("--shared-file", type=Path)
    encrypt.add_argument("--force", action="store_true")

    decrypt = commands.add_parser("decrypt", help="Open a sealed file.")
    decrypt.add_argument("path", type=Path)
    decrypt.add_argument("-o", "--output", type=Path)
    decrypt.add_argument("--private", type=Path)
    decrypt.add_argument("--keys", type=Path, help="Saved key file from the System page.")
    decrypt.add_argument("--shared", help=_SHARED_HELP)
    decrypt.add_argument("--shared-file", type=Path)
    decrypt.add_argument("--force", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            return _keygen(args)
        if args.command == "encrypt":
            return _encrypt(args)
        return _decrypt(args)
    except HybridError as exc:
        print(exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print(exc, file=sys.stderr)
        return 1


def _keygen(args: argparse.Namespace) -> int:
    public, private = generate_keypair()
    _write_secret(args.public, (public + "\n").encode("utf-8"), args.force)
    try:
        _write_secret(args.private, (private + "\n").encode("utf-8"), args.force)
    except HybridError:
        if not args.force:
            args.public.unlink(missing_ok=True)
        raise
    print(f"Wrote {args.public} and {args.private}.")
    print("Keep the shared key yourself. It was not written.")
    return 0


def _encrypt(args: argparse.Namespace) -> int:
    if not args.path.is_file():
        print(f"No such file: {args.path}", file=sys.stderr)
        return 1
    public, _private, shared = _material(args, need="public")
    output = args.output or args.path.with_name(args.path.name + ".ed")
    _refuse(output, args.force)
    output.write_bytes(seal_file(args.path.read_bytes(), args.path.name, public, shared))
    print(f"Sealed {args.path} as {output}.")
    return 0


def _decrypt(args: argparse.Namespace) -> int:
    if not args.path.is_file():
        print(f"No such file: {args.path}", file=sys.stderr)
        return 1
    _public, private, shared = _material(args, need="private")
    plain, name = open_file(args.path.read_bytes(), private, shared)
    output = args.output or Path(_safe_name(name))
    _refuse(output, args.force)
    _write_secret(output, plain, args.force)
    print(f"Opened {args.path} as {output}.")
    return 0


def _material(args: argparse.Namespace, need: str) -> tuple[str, str, str]:
    saved = _read_keys(args.keys) if args.keys else {}
    public = saved.get("public_key", "")
    private = saved.get("private_key", "")
    if getattr(args, "public", None):
        public = _read_text(args.public)
    if getattr(args, "private", None):
        private = _read_text(args.private)
    shared = _shared(args, saved.get("shared_key"))
    if need == "public" and public.strip() == "":
        raise HybridError("A public key is required. Pass --public or --keys.")
    if need == "private" and private.strip() == "":
        raise HybridError("A private key is required. Pass --private or --keys.")
    return public, private, shared


def _shared(args: argparse.Namespace, saved: str | None) -> str:
    if args.shared is not None and args.shared_file is not None:
        raise HybridError("Pass the shared key as text or as a file, not both.")
    if args.shared_file is not None:
        return _read_text(args.shared_file)
    if args.shared is not None:
        return args.shared
    if saved:
        return saved
    typed = getpass.getpass("Shared key: ")
    if typed == "":
        raise HybridError("Shared key is required.")
    return typed


def _read_keys(path: Path) -> dict[str, str]:
    text = _read_text(path)
    found: dict[str, str] = {}
    current = None
    lines: list[str] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line in ("public_key", "private_key", "shared_key"):
            if current is not None:
                found[current] = "\n".join(lines).strip()
            current = line
            lines = []
        else:
            lines.append(line)
    if current is not None:
        found[current] = "\n".join(lines).strip()
    if not found and text:
        raise HybridError("The key file needs public_key, private_key, and shared_key labels.")
    return found


def _read_text(path: Path) -> str:
    if not path.is_file():
        raise HybridError(f"No such file: {path}")
    return path.read_text(encoding="utf-8").strip()


def _write_secret(path: Path, data: bytes, force: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if not force:
        flags |= os.O_EXCL
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise HybridError(f"{path} already exists. Pass --force to replace it.") from None
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
    finally:
        os.close(fd)


def _refuse(path: Path, force: bool) -> None:
    if path.exists() and not force:
        raise HybridError(f"{path} already exists. Pass --force to replace it.")


def _safe_name(name: str) -> str:
    base = Path("".join(char for char in name if char.isprintable())).name
    if base in ("", ".", ".."):
        return "decrypted.bin"
    return base


if __name__ == "__main__":
    raise SystemExit(main())
