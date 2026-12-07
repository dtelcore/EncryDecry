import argparse
import base64
import json
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Import your existing hybrid/kem helpers
from encrydecry.hybrid import unmix_seed
from encrydecry.kem import decapsulate_seed


MAGIC = b"EDHY"


def b64u_decode(data: str) -> bytes:
    """Decode unpadded Base64url strings from the JSON header."""
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def parse_edhy_container(blob: bytes) -> tuple[dict, bytes, bytes]:
    """
    Parse an EDHY binary container:
      [4B MAGIC 'EDHY'][4B uint32 header_len][JSON header][raw ciphertext bytes]
    Returns (header_dict, raw_header_bytes, raw_ciphertext_bytes).
    """
    if len(blob) < 8 or blob[:4] != MAGIC:
        raise ValueError("Invalid file: missing EDHY magic bytes.")

    # Try big-endian uint32 first, fallback to little-endian if needed
    header_len = struct.unpack(">I", blob[4:8])[0]
    if 8 + header_len > len(blob):
        header_len = struct.unpack("<I", blob[4:8])[0]
    if 8 + header_len > len(blob):
        raise ValueError("Corrupted EDHY header length.")

    raw_header = blob[8 : 8 + header_len]
    ciphertext = blob[8 + header_len :]
    header = json.loads(raw_header.decode("utf-8"))
    return header, raw_header, ciphertext


def build_transcript(header: dict) -> bytes:
    """
    Reconstruct the canonical AAD transcript used during sealing.
    Adjust keys if your seal_file() builds transcript from raw_header directly.
    """
    transcript_fields = {
        "v": header.get("v", 1),
        "name": header.get("name", ""),
        "public_key": header["public_key"],
        "prime": header["prime"],
        "a": header["a"],
        "b": header["b"],
        "c": header["c"],
        "d": header["d"],
        "x1": header["x1"],
        "x2": header["x2"],
        "k": header["k"],
        "salt": header["salt"],
        "mlkem_ct": header["mlkem_ct"],
        "eph_x25519": header["eph_x25519"],
        "wrapped_seed": header["wrapped_seed"],
    }
    return json.dumps(transcript_fields, sort_keys=True, separators=(",", ":")).encode("utf-8")


def decrypt_edhy_file(
    edhy_path: Path,
    private_key: str,
    shared_key_hex: str,
    output_dir: Path | None = None,
) -> Path:
    blob = edhy_path.read_bytes()
    header, raw_header, ciphertext = parse_edhy_container(blob)

    salt = b64u_decode(header["salt"])
    nonce = b64u_decode(header["nonce"])
    tag = b64u_decode(header["tag"])
    psk_bytes = bytes.fromhex(shared_key_hex.strip())

    # 1. Constant-time C decapsulation (ML-KEM-768 + X25519) & AES-GCM seed unwrap
    kem_bundle = {
        "mlkem_ct": header["mlkem_ct"],
        "eph_x25519": header["eph_x25519"],
        "wrapped_seed": header["wrapped_seed"],
    }
    ss_pq, ss_ecdh, mixed_seed = decapsulate_seed(private_key.strip(), kem_bundle, salt)

    # 2. Inverse 32-byte geometric mixer (Calabi-Yau unfold -> Graph -> Unbraid -> Curve)
    curve_params = {
        "prime": header["prime"],
        "a": header["a"],
        "b": header["b"],
        "c": header["c"],
        "d": header["d"],
        "x1": header["x1"],
        "x2": header["x2"],
        "k": header["k"],
    }
    seed = unmix_seed(bytearray(mixed_seed), psk_bytes, salt, **curve_params)

    # 3. Derive session key via OpenSSL HKDF-SHA256
    # Note: If your file sealer bound `raw_header` instead of `build_transcript(header)`,
    # swap `transcript` for `raw_header` below.
    transcript = build_transcript(header)
    ikm = ss_pq + ss_ecdh + bytes(mixed_seed) + bytes(seed) + psk_bytes
    session_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"encrydecry-hybrid-aead-v2|" + transcript,
    ).derive(ikm)

    # 4. Decrypt and verify AES-256-GCM tag (cryptography expects ciphertext || tag)
    plaintext_bytes = AESGCM(session_key).decrypt(nonce, ciphertext + tag, transcript)

    # 5. Write restored file using the original filename from the header
    safe_name = Path(header.get("name") or "decrypted_output.bin").name
    out_dir = output_dir or edhy_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / safe_name
    out_path.write_bytes(plaintext_bytes)
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Decrypt an EDHY Hybrid KEM-AEAD container.")
    parser.add_argument("file", type=Path, help="Path to the .edhy file")
    parser.add_argument("--sk", required=True, help="Hybrid private key (sk1....)")
    parser.add_argument("--psk", required=True, help="64-char hex shared_key")
    parser.add_argument("-o", "--out-dir", type=Path, default=None, help="Output directory")
    args = parser.parse_args()

    restored = decrypt_edhy_file(args.file, args.sk, args.psk, args.out_dir)
    print(f"Verified & decrypted -> {restored} ({restored.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
