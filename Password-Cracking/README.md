# Password-Cracking

A **dictionary attack against Unix `crypt()` password hashes** — the format
found in `/etc/shadow`‑style files.

For each hashed password it extracts the 2‑character salt, then re‑hashes every
word in a dictionary with that salt (`crypt.crypt(word, salt)`) and compares the
result to the target.

## Run

The script reads a `passwd` file (`username:hash` per line) and a dictionary:

```bash
python3 password_cracking.py
```

You must supply your own `passwd` file in this folder — it is **git‑ignored** so
no real hashes are committed. Each line looks like:

```
alice:ab1234567890abc
bob:cd0987654321xyz
```

A small `dict.txt` of common passwords is included as a starting wordlist.

> **Note:** Python's `crypt` module is deprecated and was removed in Python 3.13.
> Run this on Python 3.12 or earlier, or adapt it to the
> [`passlib`](https://passlib.readthedocs.io/) library.

## Files

| File | Description |
|------|-------------|
| `password_cracking.py` | `crack_passwd` and `dict_attack` plus the CLI entry point. |
| `dict.txt` | Sample dictionary of common passwords. |
