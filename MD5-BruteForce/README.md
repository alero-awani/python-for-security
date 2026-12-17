# MD5-BruteForce

A **salted‑MD5 dictionary attack**. MD5 is one‑way but fast, so weak passwords
can be recovered by hashing every word in a dictionary and looking for a match.

Because each hash is computed as `md5(clear_text + salt)`, the same salt must be
appended to every candidate before hashing.

## Run

```bash
# Run the built-in demo and tests
python3 md5_bruteforce.py

# Crack a single hash with its salt
python3 md5_bruteforce.py <hash> <salt>
```

## Files

| File | Description |
|------|-------------|
| `md5_bruteforce.py` | The cracker (`md5_hash`, `crack_md5`) + demo. |
| `test_md5_bruteforce.py` | Unit tests. |
| `dict.txt` | Dictionary of candidate passwords (one per line). |
| `documentation.md` | Detailed write‑up. |
| `demo_output.txt` / `test_output.txt` | Captured sample runs. |

See [`documentation.md`](./documentation.md) for the full explanation.
