"""
MD5 Brute Force (dictionary attack) with salt

An MD5 hash is one-way: you cannot turn a hash back into the original text.
But MD5 is fast and not secret, so if the password is weak we can simply hash
every word in a dictionary and look for a hash that matches the target.

Salt: a short string added to the password before hashing, so that two users
with the same password get different hashes. Here the hash is built as:

        md5(clear_text + salt)

so to test a word we must glue the SAME salt on before hashing.

Usage:
    python3 md5_bruteforce.py                 # run the built-in demo / tests
    python3 md5_bruteforce.py <hash> <salt>   # crack one hash with its salt
"""

import hashlib  # gives us the MD5 algorithm
import sys       # to read the optional hash/salt from the command line

# Default dictionary file: one candidate password per line.
DICT_PATH = "dict.txt"


def md5_hash(clear_text, salt):
    """Return the MD5 hash (hex string) of clear_text + salt."""
    # Passwords are text, but hashlib works on bytes, so we .encode() first.
    data = (clear_text + salt).encode()
    return hashlib.md5(data).hexdigest()


def crack_md5(target_hash, salt, dict_path=DICT_PATH):
    """Try every word in the dictionary against target_hash using salt.

    Returns the clear text if found, or None if the dictionary is exhausted.
    """
    # Open the dictionary and read it one line at a time, so a huge file
    # does not have to be loaded into memory all at once.
    with open(dict_path, "r") as f:
        for line in f:
            # .strip() removes the trailing newline and any stray spaces,
            # which would otherwise change the hash and hide a real match.
            candidate = line.strip()
            if not candidate:
                continue  # skip empty lines

            # Hash the candidate with the salt and compare to the target.
            if md5_hash(candidate, salt) == target_hash:
                print(f"[FOUND] hash {target_hash} (salt '{salt}') = '{candidate}'")
                return candidate

    # We tried every word and none matched.
    print(f"[NOT FOUND] hash {target_hash} (salt '{salt}') is not in the dictionary")
    return None


if __name__ == "__main__":
    # ----- Mode 1: crack a specific hash given on the command line -----
    if len(sys.argv) == 3:
        target_hash = sys.argv[1]
        salt = sys.argv[2]
        crack_md5(target_hash, salt)

    # ----- Mode 2: no arguments -> run a small demo so you can see it work -----
    else:
        print("No hash/salt given, running the demo.\n")

        # We build a few target hashes ourselves from known passwords, exactly
        # the way a server would store them, then try to crack them back.
        tests = [
            ("password", "Xy"),   # a weak password that IS in the dictionary
            ("letmein", "9z"),    # another one, with a different salt
            ("dragon", "Ab"),     # same
            ("Tr0ub4dor&3", "Qw"),  # NOT in the dictionary -> should fail
        ]

        for clear, salt in tests:
            target = md5_hash(clear, salt)
            print(f"Target built from '{clear}' + salt '{salt}' -> {target}")
            result = crack_md5(target, salt)
            # Sanity check: when we DO find something it must be the original.
            if result is not None and result != clear:
                print(f"  !! mismatch: expected '{clear}', got '{result}'")
            print()
