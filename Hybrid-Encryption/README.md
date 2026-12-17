# Hybrid-Encryption (Ransomware Simulation)

A **hybrid file‑encryption tool** that combines symmetric and asymmetric
cryptography the same way real ransomware (and secure messaging) does, plus the
matching decryptor that reverses it.

> **Educational simulation only.** This demonstrates how hybrid encryption
> works. It encrypts copies of files in a local `to_encrypt/` directory and
> deliberately **does not delete the originals**. Never point it at data you
> care about or at systems you do not own.

## How it works

**Encryption (`ransom.py`):**

1. Generates an RSA‑2048 key pair (`public.pem` / `private.pem`).
2. Walks `to_encrypt/`, and for each file generates a fresh **AES‑256 key**
   and encrypts the file with AES in EAX mode (nonce + tag + ciphertext).
3. Writes every per‑file AES key into `symmetric_keys.txt.enc`, each line
   encrypted with the **RSA public key** (PKCS1\_OAEP). Only the private key
   can recover them.

**Decryption (`decrypt.py`):**

1. Loads the RSA private key.
2. Decrypts `symmetric_keys.txt.enc` to recover each AES key.
3. Uses each AES key to decrypt the matching file into `decrypted/`.

This is the standard hybrid pattern: slow public‑key crypto protects the fast
symmetric keys, which do the bulk encryption.

## Run

```bash
pip install pycryptodome

# Encrypt everything under to_encrypt/ (also creates the RSA key pair)
python3 ransom.py

# Reverse it
python3 decrypt.py
```

## Files

| File | Description |
|------|-------------|
| `ransom.py` | Key generation + hybrid encryption of `to_encrypt/`. |
| `decrypt.py` | Recovers the AES keys with the RSA private key and decrypts. |
| `to_encrypt/` | Sample plaintext files to encrypt. |

The RSA key files (`*.pem`), encrypted blobs (`*.enc`), recovered keys and the
`decrypted/` output are **git‑ignored** — they are generated when you run the
scripts and must never be committed.
