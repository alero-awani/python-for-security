# MD5 Brute Force with Salt – Documentation

## Approach

An MD5 hash is a one-way function: there is no mathematical way to turn a hash
back into the password. However, MD5 is very fast to compute and the algorithm
is public, so if a password is weak we can simply hash a large list of candidate
passwords and compare each result to the target hash. When two hashes are equal,
we have found the password. This is a **dictionary attack**.

The passwords in this exercise are salted. A salt is a short string added to the
password before hashing, so that two users who pick the same password still get
different hashes. Here the stored hash is `md5(clear_text + salt)`. To test a
candidate word I therefore glue the **same** salt onto it before hashing, in the
exact same order, otherwise the hashes would never match even for the right word.

The script is split into three parts:

- `md5_hash(clear_text, salt)` encodes `clear_text + salt` to bytes (hashlib works
  on bytes, not text) and returns the MD5 hex digest.
- `crack_md5(target_hash, salt, dict_path)` reads the dictionary one line at a
  time, strips the newline and spaces from each word, hashes it with the salt and
  compares it to the target. It returns the word on the first match, or `None`.
- The `__main__` block either cracks a hash and salt given on the command line, or,
  with no arguments, runs a small demo that builds a few hashes from known
  passwords and cracks them back.

The dictionary file `dict.txt` holds about 60 common passwords (one per line),
taken from well-known weak-password lists, so the demo passwords can be found
while a strong password like `Tr0ub4dor&3` is correctly reported as not found.

## Testing

I tested the script in three ways:

1. **The built-in demo** (`python3 md5_bruteforce.py`). It builds target hashes
   from `password`, `letmein`, `dragon` (all in the dictionary) and `Tr0ub4dor&3`
   (not in it). The first three are found and the last is reported as not found,
   which shows both the success and failure paths work.
2. **Single-hash mode** (`python3 md5_bruteforce.py <hash> <salt>`), to confirm the
   command-line interface works on a hash I generated separately.
3. **An automated test suite** (`test_md5_bruteforce.py`, 9 tests with `unittest`).
   It checks that `md5_hash` matches Python's own `hashlib`, that the salt actually
   changes the hash, that the right word is found, that a wrong salt fails, that an
   unknown word returns `None`, that the whole file is read (first and last words),
   and the formatting edge cases below. All 9 tests pass.

## Challenges and what I learned

- **Salt order matters.** `md5(password + salt)` and `md5(salt + password)` are
  completely different hashes. The attacker has to know (or guess) how the salt was
  applied; I matched the order the hashes were created with.
- **Whitespace breaks matches.** A trailing newline or a stray space changes the
  hash, so the word would silently never match. Calling `.strip()` on every line
  fixed this, and I added a test with spaces and blank lines to prove it. This is
  the exact problem the assignment warns about in its tips.
- **bytes vs str.** `hashlib.md5()` refuses a normal string; it needs `.encode()`
  first. Forgetting this raises a `TypeError`.
- **Effectiveness.** The attack only works on passwords that are in the dictionary.
  It found every weak password instantly but could not touch the strong one. In
  real systems this is exactly why MD5 is a poor choice for storing passwords: it
  is far too fast, which makes dictionary and brute-force attacks cheap. Slow,
  salted algorithms such as bcrypt, scrypt or Argon2 are used instead. A unique,
  long and random password also defeats a dictionary attack because it will never
  appear in any word list.

## Files

- `md5_bruteforce.py` – the cracking script
- `dict.txt` – the dictionary of candidate passwords
- `test_md5_bruteforce.py` – the automated tests
- `demo_output.txt`, `test_output.txt` – saved runs (proof the script works)
