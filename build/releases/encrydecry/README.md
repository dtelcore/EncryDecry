# EncryDecry files

Standalone file seal. A file is encrypted with the public key and the shared key, and opened with the private key and that same shared key. Containers are the `.ed` files written by the lab System page.

The message is AES-256-GCM. The session key is HKDF-SHA256 over ML-KEM-768, X25519, the shared key, and a 32-byte seed. The seed is wrapped directly. There is no mixer. The shared key is not stored in the keypair or in the sealed file. The original file name, the public key, and the file size are visible in a sealed file. Version 1 files do not open.

## Run

From this directory, using a Python 3.11 environment that has the packages in `requirements.txt`:

```bash
python encrydecry.py keygen --public public.key --private private.key
python encrydecry.py encrypt notes.png --public public.key --shared-file shared.txt
python encrydecry.py decrypt notes.png.ed --private private.key --shared-file shared.txt -o notes-out.png
```

Leave out `--shared-file` to type the shared key at a prompt. `--shared` also works, but the text is visible in the process list and the shell history.

A key file saved from the System page works in place of the separate key arguments:

```bash
python encrydecry.py decrypt notes.png.ed --keys encrydecry-keys.txt -o notes-out.png
```

A 64-character hex string is the raw shared key. Any other text is SHA-256 of that text. Decrypt will not replace an existing file unless you pass `--force`. Key files and decrypted files are written readable by your user only. A stored file name loses its directory part and any control characters before it is used as the output name.

## Check

```bash
python check.py
```

The check seals a file, opens it, and, when this directory sits inside the lab tree, also opens a container sealed by the lab and seals one the lab can open. It then decrypts through the command line and confirms the output is private to your user and that a control character in the stored name cannot break the write.
