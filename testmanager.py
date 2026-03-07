"""
Unit Tests for Password Manager
Module: ST5062CEM - Programming and Algorithm 2
Tests cover: LinkedList, HashTable, PasswordGenerator, Encryptor,
             DatabaseManager, FileManager, PasswordManager

Run with:  python testmanager.py
"""

import unittest
import os
import sys
import tempfile

# ── Import the main module ────────────────────────────────────────────────────
# Adjust the path below if password.py is in a different folder
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from password import (
    Node, LinkedList, HashTable,
    PasswordGenerator, Encryptor,
    DatabaseManager, FileManager, PasswordManager
)


# ─────────────────────────────────────────────
# LINKED LIST TESTS
# ─────────────────────────────────────────────

class TestNode(unittest.TestCase):
    """Tests for the Node class."""

    def test_node_creation(self):
        """Node stores data correctly and next is None by default."""
        node = Node({"site": "google.com"})
        self.assertEqual(node.data["site"], "google.com")
        self.assertIsNone(node.next)

    def test_node_linking(self):
        """Nodes can be linked together."""
        n1 = Node({"site": "a.com"})
        n2 = Node({"site": "b.com"})
        n1.next = n2
        self.assertEqual(n1.next.data["site"], "b.com")


class TestLinkedList(unittest.TestCase):
    """Tests for the LinkedList class."""

    def setUp(self):
        self.ll = LinkedList()

    def test_initial_state(self):
        """New list is empty."""
        self.assertIsNone(self.ll.head)
        self.assertEqual(self.ll.size, 0)

    def test_append_single(self):
        """Appending one item increments size and sets head."""
        self.ll.append({"site": "github.com"})
        self.assertEqual(self.ll.size, 1)
        self.assertIsNotNone(self.ll.head)

    def test_append_multiple(self):
        """Appending multiple items maintains correct size."""
        for i in range(5):
            self.ll.append({"site": f"site{i}.com"})
        self.assertEqual(self.ll.size, 5)

    def test_to_list_order(self):
        """to_list preserves insertion order."""
        sites = ["a.com", "b.com", "c.com"]
        for s in sites:
            self.ll.append({"site": s})
        result = [e["site"] for e in self.ll.to_list()]
        self.assertEqual(result, sites)

    def test_search_found(self):
        """Search returns correct entry when present."""
        self.ll.append({"site": "amazon.com", "username": "user1"})
        result = self.ll.search("amazon.com")
        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "user1")

    def test_search_not_found(self):
        """Search returns None for missing site."""
        self.ll.append({"site": "x.com"})
        self.assertIsNone(self.ll.search("y.com"))

    def test_delete_head(self):
        """Deleting the head node updates head correctly."""
        self.ll.append({"site": "first.com"})
        self.ll.append({"site": "second.com"})
        self.ll.delete("first.com")
        self.assertEqual(self.ll.head.data["site"], "second.com")
        self.assertEqual(self.ll.size, 1)

    def test_delete_middle(self):
        """Deleting a middle node maintains list integrity."""
        for s in ["a.com", "b.com", "c.com"]:
            self.ll.append({"site": s})
        self.ll.delete("b.com")
        sites = [e["site"] for e in self.ll.to_list()]
        self.assertNotIn("b.com", sites)
        self.assertEqual(self.ll.size, 2)

    def test_delete_not_found(self):
        """Deleting a non-existent site returns False."""
        self.ll.append({"site": "a.com"})
        result = self.ll.delete("z.com")
        self.assertFalse(result)

    def test_empty_list_search(self):
        """Searching empty list returns None."""
        self.assertIsNone(self.ll.search("any.com"))


# ─────────────────────────────────────────────
# HASH TABLE TESTS
# ─────────────────────────────────────────────

class TestHashTable(unittest.TestCase):
    """Tests for the custom HashTable class."""

    def setUp(self):
        self.ht = HashTable(capacity=16)

    def test_insert_and_get(self):
        """Inserted value is retrievable by key."""
        self.ht.insert("gmail.com", {"user": "alice"})
        result = self.ht.get("gmail.com")
        self.assertIsNotNone(result)
        self.assertEqual(result["user"], "alice")

    def test_get_missing_key(self):
        """Getting a missing key returns None."""
        self.assertIsNone(self.ht.get("nothere.com"))

    def test_update_existing_key(self):
        """Re-inserting an existing key updates its value."""
        self.ht.insert("site.com", {"user": "old"})
        self.ht.insert("site.com", {"user": "new"})
        self.assertEqual(self.ht.get("site.com")["user"], "new")

    def test_delete_existing(self):
        """Deleting an existing key removes it."""
        self.ht.insert("del.com", {"user": "x"})
        result = self.ht.delete("del.com")
        self.assertTrue(result)
        self.assertIsNone(self.ht.get("del.com"))

    def test_delete_missing(self):
        """Deleting a missing key returns False."""
        self.assertFalse(self.ht.delete("ghost.com"))

    def test_keys_returns_all(self):
        """keys() returns all inserted keys."""
        sites = ["a.com", "b.com", "c.com"]
        for s in sites:
            self.ht.insert(s, {})
        keys = self.ht.keys()
        for s in sites:
            self.assertIn(s, keys)

    def test_count_tracking(self):
        """Count increments on insert and decrements on delete."""
        self.ht.insert("x.com", {})
        self.ht.insert("y.com", {})
        self.assertEqual(self.ht.count, 2)
        self.ht.delete("x.com")
        self.assertEqual(self.ht.count, 1)

    def test_collision_handling(self):
        """Multiple keys that collide are all stored and retrievable."""
        ht = HashTable(capacity=2)
        for i in range(10):
            ht.insert(f"site{i}.com", {"i": i})
        for i in range(10):
            self.assertIsNotNone(ht.get(f"site{i}.com"))


# ─────────────────────────────────────────────
# PASSWORD GENERATOR TESTS
# ─────────────────────────────────────────────

class TestPasswordGenerator(unittest.TestCase):
    """Tests for the PasswordGenerator class."""

    def setUp(self):
        self.gen = PasswordGenerator()

    def test_default_length(self):
        """Generated password has the requested default length."""
        pw = self.gen.generate(length=16)
        self.assertEqual(len(pw), 16)

    def test_custom_length(self):
        """Generated password matches custom length."""
        for length in [8, 20, 32, 64]:
            pw = self.gen.generate(length=length)
            self.assertEqual(len(pw), length)

    def test_uppercase_included(self):
        """Password contains uppercase when requested."""
        pw = self.gen.generate(length=20, use_upper=True,
                               use_lower=False, use_digits=False, use_symbols=False)
        self.assertTrue(any(c.isupper() for c in pw))

    def test_no_symbols_when_disabled(self):
        """Password excludes symbols when not requested."""
        symbols = set("!@#$%^&*()-_=+[]{}|;:,.<>?")
        pw = self.gen.generate(length=20, use_upper=True, use_lower=True,
                               use_digits=True, use_symbols=False)
        self.assertTrue(all(c not in symbols for c in pw))

    def test_no_charset_raises(self):
        """ValueError raised when no character set selected."""
        with self.assertRaises(ValueError):
            self.gen.generate(use_upper=False, use_lower=False,
                              use_digits=False, use_symbols=False)

    def test_length_too_short_raises(self):
        """ValueError raised when length is less than required chars."""
        with self.assertRaises(ValueError):
            self.gen.generate(length=1, use_upper=True, use_lower=True,
                              use_digits=True, use_symbols=True)

    def test_uniqueness(self):
        """Two consecutive generated passwords are different."""
        p1 = self.gen.generate(length=20)
        p2 = self.gen.generate(length=20)
        self.assertNotEqual(p1, p2)

    def test_strength_very_weak(self):
        """Short simple password scores as very weak."""
        label, score = self.gen.strength("abc")
        self.assertLessEqual(score, 2)

    def test_strength_very_strong(self):
        """Long complex password scores as Strong or Very Strong."""
        label, score = self.gen.strength("A1@bcdefghijk!")
        self.assertGreaterEqual(score, 4)

    def test_strength_medium(self):
        """Medium password scored correctly."""
        label, score = self.gen.strength("Abcdefgh1")
        self.assertGreaterEqual(score, 3)

    def test_uniqueness(self):
        """Two passwords generated back-to-back are not identical."""
        p1 = self.gen.generate(length=24)
        p2 = self.gen.generate(length=24)
        self.assertNotEqual(p1, p2)


# ─────────────────────────────────────────────
# ENCRYPTOR TESTS
# ─────────────────────────────────────────────

class TestEncryptor(unittest.TestCase):
    """Tests for the XOR+Base64 Encryptor class."""

    def setUp(self):
        self.enc = Encryptor("masterpassword123")

    def test_encrypt_returns_string(self):
        """Encryption returns a string."""
        result = self.enc.encrypt("hello")
        self.assertIsInstance(result, str)

    def test_decrypt_roundtrip(self):
        """Encrypting then decrypting returns original plaintext."""
        original = "MySecurePassword!99"
        ciphertext = self.enc.encrypt(original)
        decrypted = self.enc.decrypt(ciphertext)
        self.assertEqual(decrypted, original)

    def test_different_keys_give_different_ciphertext(self):
        """Same plaintext with different keys gives different ciphertexts."""
        enc2 = Encryptor("differentkey")
        ct1 = self.enc.encrypt("hello")
        ct2 = enc2.encrypt("hello")
        self.assertNotEqual(ct1, ct2)

    def test_empty_string(self):
        """Empty string encrypts and decrypts correctly."""
        ct = self.enc.encrypt("")
        self.assertEqual(self.enc.decrypt(ct), "")

    def test_special_characters(self):
        """Passwords with special characters survive encrypt/decrypt."""
        pw = "P@$$w0rd!#%^&*()"
        self.assertEqual(self.enc.decrypt(self.enc.encrypt(pw)), pw)

    def test_unicode_password(self):
        """Unicode passwords survive encrypt/decrypt."""
        pw = "pässwørd123"
        self.assertEqual(self.enc.decrypt(self.enc.encrypt(pw)), pw)


# ─────────────────────────────────────────────
# DATABASE MANAGER TESTS
# ─────────────────────────────────────────────

class TestDatabaseManager(unittest.TestCase):
    """Tests for the SQLite DatabaseManager class."""

    def setUp(self):
        """
        Create a temporary database file for each test.
        Using tempfile ensures Windows file-locking issues are avoided
        by giving each test its own unique file.
        """
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()                        # close so SQLite can open it
        self.db_path = self.tmp.name
        self.db = DatabaseManager(self.db_path)

    def tearDown(self):
        """
        Explicitly close all SQLite connections then delete the temp file.
        This is necessary on Windows where open file handles block deletion.
        """
        # Force Python's sqlite3 to release the file
        import gc
        gc.collect()
        try:
            os.unlink(self.db_path)
        except PermissionError:
            pass  # Will be cleaned up by the OS on next reboot if still locked

    def test_insert_and_fetch(self):
        """Inserted entry appears in fetch_all."""
        self.db.insert("github.com", "alice", "enc_pw")
        rows = self.db.fetch_all()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1], "github.com")

    def test_duplicate_insert_returns_false(self):
        """Inserting duplicate site returns False."""
        self.db.insert("github.com", "alice", "enc_pw")
        result = self.db.insert("github.com", "bob", "other_pw")
        self.assertFalse(result)

    def test_delete_existing(self):
        """Deleting an existing entry returns True and removes it."""
        self.db.insert("delete.com", "user", "pw")
        result = self.db.delete("delete.com")
        self.assertTrue(result)
        self.assertEqual(len(self.db.fetch_all()), 0)

    def test_delete_missing(self):
        """Deleting a non-existent entry returns False."""
        result = self.db.delete("ghost.com")
        self.assertFalse(result)

    def test_update(self):
        """Updating an entry changes username and password."""
        self.db.insert("update.com", "old_user", "old_pw")
        self.db.update("update.com", "new_user", "new_pw")
        rows = self.db.fetch_all()
        self.assertEqual(rows[0][2], "new_user")
        self.assertEqual(rows[0][3], "new_pw")

    def test_fetch_empty(self):
        """Empty database returns empty list."""
        self.assertEqual(self.db.fetch_all(), [])


# ─────────────────────────────────────────────
# PASSWORD MANAGER INTEGRATION TESTS
# ─────────────────────────────────────────────

class TestPasswordManager(unittest.TestCase):
    """Integration tests for the PasswordManager controller class."""

    def setUp(self):
        """
        Create isolated temp files for each test so tests never share state
        and Windows file-locking does not cause PermissionError.
        """
        # Temp DB file
        self.tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp_db.close()
        self.db_path = self.tmp_db.name

        # Temp JSON file
        self.tmp_json = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        self.tmp_json.close()
        self.json_path = self.tmp_json.name

        # Patch DatabaseManager and FileManager to use temp paths
        self.pm = PasswordManager.__new__(PasswordManager)
        self.pm.encryptor = Encryptor("test_master_key")
        self.pm.db = DatabaseManager(self.db_path)
        self.pm.file_mgr = FileManager(self.json_path)
        self.pm.cache = HashTable()
        self.pm.history = __import__('password').LinkedList()
        self.pm._load_from_db()

    def tearDown(self):
        """Remove temp files after each test."""
        import gc
        gc.collect()
        for path in [self.db_path, self.json_path]:
            try:
                os.unlink(path)
            except (PermissionError, FileNotFoundError):
                pass

    def test_add_and_retrieve(self):
        """Added password is retrievable and decrypts correctly."""
        self.pm.add_password("netflix.com", "user@email.com", "MyNetflixPW!")
        entry = self.pm.get_password("netflix.com")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["password"], "MyNetflixPW!")
        self.assertEqual(entry["username"], "user@email.com")

    def test_add_duplicate_returns_false(self):
        """Adding a duplicate site returns False."""
        self.pm.add_password("site.com", "user", "pw1")
        result = self.pm.add_password("site.com", "user", "pw2")
        self.assertFalse(result)

    def test_delete_existing(self):
        """Deleted password cannot be retrieved."""
        self.pm.add_password("todelete.com", "user", "pw")
        self.pm.delete_password("todelete.com")
        self.assertIsNone(self.pm.get_password("todelete.com"))

    def test_delete_missing_returns_false(self):
        """Deleting a non-existent password returns False."""
        result = self.pm.delete_password("nothere.com")
        self.assertFalse(result)

    def test_update_password(self):
        """Updated password is retrievable with new value."""
        self.pm.add_password("update.com", "user", "old_pw")
        self.pm.update_password("update.com", "user", "new_pw")
        entry = self.pm.get_password("update.com")
        self.assertEqual(entry["password"], "new_pw")

    def test_list_all(self):
        """list_all returns all added entries."""
        sites = ["a.com", "b.com", "c.com"]
        for s in sites:
            self.pm.add_password(s, "user", "pw")
        entries = self.pm.list_all()
        found_sites = [e["site"] for e in entries]
        for s in sites:
            self.assertIn(s, found_sites)

    def test_file_backup_created(self):
        """JSON backup file is written after adding a password."""
        self.pm.add_password("backup.com", "user", "pw")
        self.assertTrue(os.path.exists(self.json_path))
        self.assertGreater(os.path.getsize(self.json_path), 0)

    def test_get_missing_returns_none(self):
        """Getting a non-existent password returns None."""
        self.assertIsNone(self.pm.get_password("doesnotexist.com"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
