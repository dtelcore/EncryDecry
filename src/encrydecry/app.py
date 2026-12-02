"""Encrypt and decrypt files with the hybrid keys.

The message path in the lab is unchanged. A file is sealed with the public
key and the shared key, and opened with the private key and the same shared
key. The container carries the public key and the mixer settings. It does
not carry the private key or the shared key.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from encrydecry.hybrid import EXAMPLE, HybridError, generate_keypair, open_file, seal_file

_CURVE = ("prime", "a", "b", "c", "d", "x1", "x2", "k")


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            return _keygen(args)
        if args.command == "encrypt":
            return _encrypt(args)
        if args.command == "decrypt":
            return _decrypt(args)
    except HybridError as exc:
        print(exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print(exc, file=sys.stderr)
        return 1
    parser.error(f"Unknown command {args.command}")
    return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="encrydecry.app",
        description="Encrypt and decrypt files with a hybrid public key and your shared key.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="Write a public key and a private key.")
    keygen.add_argument("--public", required=True, type=Path, help="Where to write the public key.")
    keygen.add_argument("--private", required=True, type=Path, help="Where to write the private key.")
    keygen.add_argument("--force", action="store_true", help="Replace key files that already exist.")

    encrypt = commands.add_parser("encrypt", help="Seal a file. The shared key is not written into it.")
    encrypt.add_argument("path", type=Path, help="File to encrypt.")
    encrypt.add_argument("-o", "--output", type=Path, help="Output path. Defaults to the file name plus .ed.")
    encrypt.add_argument("--public", required=True, type=Path, help="Public key file.")
    _shared_arguments(encrypt)
    _curve_arguments(encrypt)
    encrypt.add_argument("--force", action="store_true", help="Replace an output file that already exists.")

    decrypt = commands.add_parser("decrypt", help="Open a file sealed by encrypt.")
    decrypt.add_argument("path", type=Path, help="Sealed file to open.")
    decrypt.add_argument("-o", "--output", type=Path, help="Output path. Defaults to the original file name.")
    decrypt.add_argument("--private", required=True, type=Path, help="Private key file.")
    _shared_arguments(decrypt)
    decrypt.add_argument("--force", action="store_true", help="Replace an output file that already exists.")
    return parser


def _shared_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--shared", help="Shared key text. A 64-character hex string is the raw key.")
    parser.add_argument("--shared-file", type=Path, help="File whose contents are the shared key.")


def _curve_arguments(parser: argparse.ArgumentParser) -> None:
    for name in _CURVE:
        parser.add_argument(f"--{name}", type=int, default=EXAMPLE[name], help=argparse.SUPPRESS)


def _keygen(args: argparse.Namespace) -> int:
    public, private = generate_keypair()
    _write_secret(args.public, public + "\n", args.force)
    try:
        _write_secret(args.private, private + "\n", args.force)
    except HybridError:
        if not args.force:
            args.public.unlink(missing_ok=True)
        raise
    print(f"Wrote {args.public} and {args.private}.")
    print("Type the same shared key when you encrypt and when you decrypt. It was not saved.")
    return 0


def _encrypt(args: argparse.Namespace) -> int:
    source = args.path
    if not source.is_file():
        print(f"No such file: {source}", file=sys.stderr)
        return 1
    output = args.output or source.with_name(source.name + ".ed")
    _refuse_overwrite(output, args.force)
    public = _read_text(args.public)
    shared = _shared_key(args)
    sealed = seal_file(source.read_bytes(), source.name, public, shared, **_curve(args))
    output.write_bytes(sealed)
    print(f"Sealed {source} as {output}.")
    return 0


def _decrypt(args: argparse.Namespace) -> int:
    source = args.path
    if not source.is_file():
        print(f"No such file: {source}", file=sys.stderr)
        return 1
    private = _read_text(args.private)
    shared = _shared_key(args)
    plain, name = open_file(source.read_bytes(), private, shared)
    output = args.output or Path(_safe_name(name))
    _refuse_overwrite(output, args.force)
    output.write_bytes(plain)
    print(f"Opened {source} as {output}.")
    return 0


def _curve(args: argparse.Namespace) -> dict[str, int]:
    return {name: getattr(args, name) for name in _CURVE}


def _shared_key(args: argparse.Namespace) -> str:
    if args.shared is not None and args.shared_file is not None:
        raise HybridError("Pass the shared key as text or as a file, not both.")
    if args.shared_file is not None:
        return _read_text(args.shared_file)
    if args.shared is not None:
        return args.shared
    typed = getpass.getpass("Shared key: ")
    if typed == "":
        raise HybridError("Shared key is required.")
    return typed


def _read_text(path: Path) -> str:
    if not path.is_file():
        raise HybridError(f"No such file: {path}")
    return path.read_text(encoding="utf-8").strip()


def _write_secret(path: Path, text: str, force: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if not force:
        flags |= os.O_EXCL
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise HybridError(f"{path} already exists. Pass --force to replace it.") from None
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def _refuse_overwrite(path: Path, force: bool) -> None:
    if path.exists() and not force:
        raise HybridError(f"{path} already exists. Pass --force to replace it.")


def _safe_name(name: str) -> str:
    base = Path(name).name
    if base in ("", ".", ".."):
        return "decrypted.bin"
    return base


if __name__ == "__main__":
    raise SystemExit(main())
