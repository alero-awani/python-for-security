# decrypt.py
# Reverses ransom.py, which used hybrid encryption:
#   - each file was encrypted with its own AES-256 key (EAX mode)
#   - each AES key was then encrypted with the RSA public key (PKCS1_OAEP)
# To undo it we work backwards:
#   1. load the RSA private key
#   2. use it to decrypt symmetric_keys.txt.enc -> recover the AES keys
#   3. use each AES key to decrypt its file in to_decrypt/ -> write to decrypted/
# Run this script from the folder that contains private.pem.

import os

from Crypto.Cipher import AES
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
import base64

# ---------------------------------------------------------------------------
# Step 1: Load the RSA private key.
# ransom.py encrypted the AES keys with public.pem; only the matching
# private key can decrypt them. We read the PEM file as bytes, parse it
# into a key object, and wrap it in a PKCS1_OAEP cipher (the same RSA
# scheme ransom.py used, so the two must match).
# ---------------------------------------------------------------------------
with open("private.pem", "rb") as priv_file:
    data = priv_file.read()
    private_key = RSA.import_key(data)
    cipher_rsa = PKCS1_OAEP.new (private_key)

# ---------------------------------------------------------------------------
# Step 2 + 3: Decrypt the AES keys and store them in a dictionary.
# Each line of symmetric_keys.txt.enc is one "path:hex_key" string that
# ransom.py encoded to bytes -> RSA-encrypted -> base64-encoded.
# We undo those steps in reverse order, write each recovered line to
# symmetric_keys.txt.dec, and keep the keys in `keys` for the next step.
# ---------------------------------------------------------------------------
with open("symmetric_keys.txt.enc", "r") as enc_file, open("symmetric_keys.txt.dec", "w") as dec_file:
    keys = {}  # maps original file path -> 32-byte AES key
    for line in enc_file:
        print(repr(line))
        # Skip empty lines; base64 decoding would fail on them.
        if not line.strip():
            continue
        # Remove the trailing "\n" that ransom.py added after each entry.
        b64_text = line.strip()
        # base64 text -> raw RSA ciphertext bytes (base64 is encoding, not encryption).
        ciphertext = base64.b64decode(b64_text)
        # RSA-decrypt with the private key -> original "path:hex_key" as bytes.
        plaintext_bytes = cipher_rsa.decrypt(ciphertext)
        # bytes -> str, undoing .encode('utf-8') in ransom.py.
        plaintext = plaintext_bytes.decode("utf-8")
        print(plaintext)
        # Save the decrypted line (this is the required symmetric_keys.txt.dec output).
        dec_file.write(plaintext + "\n")
        # Split on the LAST ":" only, so a path containing ":" can't break it.
        path, hex_key = plaintext.rsplit(":", 1)
        # hex string -> raw bytes, undoing symmetric_key.hex() in ransom.py.
        key_bytes = bytes.fromhex(hex_key)
        print(len(key_bytes))  # should be 32 (AES-256)
        keys[path] = key_bytes
print(keys)

# ---------------------------------------------------------------------------
# Step 4: Decrypt every file in to_decrypt/ with its AES key.
# ransom.py stored each encrypted file as: nonce (16) + tag (16) + ciphertext.
# For each file we find its key, split those three parts, decrypt and
# verify, then write the result to the same relative path under decrypted/.
# ---------------------------------------------------------------------------
for root, dirs, files in os.walk("./to_decrypt"):  # walks subfolders too
    for name in files:
        enc_path = os.path.join(root, name)
        # Rebuild the original path used as the dictionary key:
        # drop ".enc" and swap to_decrypt/ back to to_encrypt/ (reverse of ransom.py).
        original_path = enc_path [:-4].replace("to_decrypt/", "to_encrypt/")
        key = keys[original_path]
        print(original_path, len(key))
        # Encrypted files are binary, so read them in "rb" mode.
        with open(enc_path, "rb") as f:
            blob = f.read()
        nonce = blob[:16]       # random value AES-EAX needs; must match encryption
        tag = blob[16:32]       # authentication tag; proves the data was not altered
        ciphertext = blob[32:]  # the encrypted file contents
        print(len(nonce), len(tag), len(ciphertext))
        # Recreate the AES cipher with the same key and nonce used to encrypt.
        cipher_aes = AES.new(key, AES.MODE_EAX, nonce=nonce)
        # Decrypt AND check the tag; raises ValueError if the key is wrong or data was tampered with.
        file_plaintext = cipher_aes.decrypt_and_verify(ciphertext, tag)
        print(file_plaintext)
        # Output path: drop ".enc" and put the file under decrypted/ instead of to_decrypt/.
        out_path = enc_path[:-4].replace("to_decrypt/", "decrypted/", 1)
        # Create decrypted/ (and any subfolders like decrypted/subdir/) if missing.
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        # Write the recovered bytes in "wb" mode (files may not be text).
        with open(out_path, "wb") as f:
            f.write(file_plaintext)
        print(f"Decrypted {enc_path} to {out_path}")
