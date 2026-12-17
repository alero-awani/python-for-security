"""
Tests for md5_bruteforce.py

Run:
    python3 -m unittest test_md5_bruteforce -v
"""

import hashlib
import os
import tempfile
import unittest

from md5_bruteforce import md5_hash, crack_md5

DICT_PATH = "dict.txt"


class TestMd5Hash(unittest.TestCase):
    """md5_hash must match Python's own hashlib result."""

    def test_matches_hashlib(self):
        expected = hashlib.md5("passwordXy".encode()).hexdigest()
        self.assertEqual(md5_hash("password", "Xy"), expected)

    def test_salt_changes_the_hash(self):
        # Same password, different salt -> different hash (that's the point).
        self.assertNotEqual(md5_hash("password", "Xy"), md5_hash("password", "Zz"))

    def test_empty_salt(self):
        expected = hashlib.md5("password".encode()).hexdigest()
        self.assertEqual(md5_hash("password", ""), expected)


class TestCrack(unittest.TestCase):
    """crack_md5 against the real dictionary file."""

    def test_finds_word_in_dictionary(self):
        target = md5_hash("letmein", "9z")
        self.assertEqual(crack_md5(target, "9z", DICT_PATH), "letmein")

    def test_wrong_salt_fails(self):
        # Right word, but we search with the wrong salt -> no match.
        target = md5_hash("letmein", "9z")
        self.assertIsNone(crack_md5(target, "XX", DICT_PATH))

    def test_word_not_in_dictionary_returns_none(self):
        target = md5_hash("Tr0ub4dor&3", "Qw")
        self.assertIsNone(crack_md5(target, "Qw", DICT_PATH))

    def test_first_and_last_words_of_dictionary(self):
        # Make sure we really read the whole file, start to end.
        with open(DICT_PATH) as f:
            words = [w.strip() for w in f if w.strip()]
        for word in (words[0], words[-1]):
            target = md5_hash(word, "s1")
            self.assertEqual(crack_md5(target, "s1", DICT_PATH), word)


class TestEdgeCases(unittest.TestCase):
    """Formatting problems the assignment warns about."""

    def _temp_dict(self, text):
        # Helper: write a throwaway dictionary file and return its path.
        fd, path = tempfile.mkstemp(suffix=".txt", text=True)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        self.addCleanup(os.remove, path)
        return path

    def test_trailing_spaces_and_blank_lines_are_handled(self):
        # The word has trailing spaces and there are blank lines around it.
        path = self._temp_dict("\n  \nhello  \n\n")
        target = md5_hash("hello", "k9")
        self.assertEqual(crack_md5(target, "k9", path), "hello")

    def test_empty_dictionary_returns_none(self):
        path = self._temp_dict("")
        target = md5_hash("hello", "k9")
        self.assertIsNone(crack_md5(target, "k9", path))


if __name__ == "__main__":
    unittest.main(verbosity=2)
