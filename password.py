"""
Password Manager Application
Module: ST5062CEM - Programming and Algorithm 2
Description: A secure password manager with generation, storage, and deletion capabilities.
             Uses OOP, custom data structures, file and database persistence, and Tkinter GUI.
"""

# ─────────────────────────────────────────────
# IMPORTS
# ─────────────────────────────────────────────

import tkinter as tk
from tkinter import ttk, messagebox
import sqlite3
import json
import os
import hashlib
import base64
import time
import re
from datetime import datetime


# ─────────────────────────────────────────────
# CUSTOM DATA STRUCTURES
# ─────────────────────────────────────────────

class Node:
    """Node for a singly linked list used to store password history."""

    def __init__(self, data: dict):
        """
        Initialise a node with data.
        :param data: dict containing password entry data
        """
        self.data = data
        self.next = None


class LinkedList:
    """
    Custom singly linked list to store password entries in memory.
    Avoids reliance on Python built-in list for educational demonstration.
    """

    def __init__(self):
        """Initialise an empty linked list."""
        self.head: Node | None = None
        self.size: int = 0

    def append(self, data: dict) -> None:
        """
        Append a new node to the end of the list.
        Time Complexity: O(n)
        :param data: data to store in the new node
        """
        new_node = Node(data)
        if self.head is None:
            self.head = new_node
        else:
            current = self.head
            while current.next:
                current = current.next
            current.next = new_node
        self.size += 1

    def delete(self, site_name: str) -> bool:
        """
        Delete the first node matching the given site name.
        Time Complexity: O(n)
        :param site_name: name of the site to remove
        :return: True if deleted, False if not found
        """
        if self.head is None:
            return False
        if self.head.data.get("site") == site_name:
            self.head = self.head.next
            self.size -= 1
            return True
        current = self.head
        while current.next:
            if current.next.data.get("site") == site_name:
                current.next = current.next.next
                self.size -= 1
                return True
            current = current.next
        return False

    def search(self, site_name: str) -> dict | None:
        """
        Search for a node by site name.
        Time Complexity: O(n)
        :param site_name: site name to search for
        :return: data dict if found, else None
        """
        current = self.head
        while current:
            if current.data.get("site") == site_name:
                return current.data
            current = current.next
        return None

    def to_list(self) -> list:
        """
        Convert linked list to a Python list for iteration.
        Time Complexity: O(n)
        :return: list of all data items
        """
        result = []
        current = self.head
        while current:
            result.append(current.data)
            current = current.next
        return result


class HashTable:
    """
    Custom hash table using separate chaining for O(1) average-case password lookup.
    Demonstrates custom algorithm implementation over built-in dict.
    """

    def __init__(self, capacity: int = 64):
        """
        Initialise hash table with a given capacity.
        :param capacity: number of buckets
        """
        self.capacity = capacity
        self.buckets: list = [[] for _ in range(capacity)]
        self.count: int = 0

    def _hash(self, key: str) -> int:
        """
        Custom hash function using polynomial rolling hash.
        Time Complexity: O(k) where k = len(key)
        :param key: string key
        :return: bucket index
        """
        hash_val = 0
        prime = 31
        for i, ch in enumerate(key):
            hash_val = (hash_val + ord(ch) * (prime ** i)) % self.capacity
        return hash_val

    def insert(self, key: str, value: dict) -> None:
        """
        Insert or update a key-value pair.
        Time Complexity: O(1) average
        :param key: string key
        :param value: value to store
        """
        index = self._hash(key)
        bucket = self.buckets[index]
        for i, (k, v) in enumerate(bucket):
            if k == key:
                bucket[i] = (key, value)
                return
        bucket.append((key, value))
        self.count += 1

    def get(self, key: str) -> dict | None:
        """
        Retrieve a value by key.
        Time Complexity: O(1) average
        :param key: string key
        :return: value if found, else None
        """
        index = self._hash(key)
        for k, v in self.buckets[index]:
            if k == key:
                return v
        return None

    def delete(self, key: str) -> bool:
        """
        Delete a key-value pair.
        Time Complexity: O(1) average
        :param key: string key
        :return: True if deleted, False if not found
        """
        index = self._hash(key)
        bucket = self.buckets[index]
        for i, (k, v) in enumerate(bucket):
            if k == key:
                bucket.pop(i)
                self.count -= 1
                return True
        return False

    def keys(self) -> list:
        """
        Return all keys stored in the hash table.
        Time Complexity: O(n)
        :return: list of all keys
        """
        result = []
        for bucket in self.buckets:
            for k, v in bucket:
                result.append(k)
        return result


# ─────────────────────────────────────────────
# CORE LOGIC CLASSES
# ─────────────────────────────────────────────

class PasswordGenerator:
    """
    Generates strong passwords using a custom Linear Congruential Generator (LCG).
    Does NOT rely on Python's secrets or random modules.
    """

    UPPERCASE: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    LOWERCASE: str = "abcdefghijklmnopqrstuvwxyz"
    DIGITS: str = "0123456789"
    SYMBOLS: str = "!@#$%^&*()-_=+[]{}|;:,.<>?"

    def __init__(self):
        """Initialise the LCG with a time-based seed."""
        self._seed: int = int(time.time() * 1000) ^ 0xDEADBEEF

    def _lcg_next(self) -> int:
        """
        Linear Congruential Generator step.
        Time Complexity: O(1)
        :return: next pseudo-random integer
        """
        self._seed = (1664525 * self._seed + 1013904223) & 0xFFFFFFFF
        return self._seed

    def _random_index(self, max_val: int) -> int:
        """
        Generate a random index in [0, max_val).
        Time Complexity: O(1)
        :param max_val: upper bound (exclusive)
        :return: random integer index
        """
        return self._lcg_next() % max_val

    def generate(
        self,
        length: int = 16,
        use_upper: bool = True,
        use_lower: bool = True,
        use_digits: bool = True,
        use_symbols: bool = True,
    ) -> str:
        """
        Generate a password of a given length with selected character sets.
        Guarantees at least one character from each selected set.
        Uses Fisher-Yates shuffle to randomise final order.
        Time Complexity: O(n) where n = length
        :param length: desired password length
        :param use_upper: include uppercase letters
        :param use_lower: include lowercase letters
        :param use_digits: include digits
        :param use_symbols: include special characters
        :return: generated password string
        :raises ValueError: if no character set selected or length too short
        """
        charset = ""
        required: list = []

        if use_upper:
            charset += self.UPPERCASE
            required.append(self.UPPERCASE[self._random_index(len(self.UPPERCASE))])
        if use_lower:
            charset += self.LOWERCASE
            required.append(self.LOWERCASE[self._random_index(len(self.LOWERCASE))])
        if use_digits:
            charset += self.DIGITS
            required.append(self.DIGITS[self._random_index(len(self.DIGITS))])
        if use_symbols:
            charset += self.SYMBOLS
            required.append(self.SYMBOLS[self._random_index(len(self.SYMBOLS))])

        if not charset:
            raise ValueError("At least one character set must be selected.")
        if length < len(required):
            raise ValueError(f"Password length must be at least {len(required)}.")

        # Fill remaining characters randomly
        password_chars: list = required[:]
        for _ in range(length - len(required)):
            password_chars.append(charset[self._random_index(len(charset))])

        # Fisher-Yates shuffle for uniform distribution
        for i in range(len(password_chars) - 1, 0, -1):
            j = self._random_index(i + 1)
            password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

        return "".join(password_chars)

    def strength(self, password: str) -> tuple:
        """
        Evaluate password strength: Very Weak / Weak / Medium / Strong / Very Strong.
        Time Complexity: O(n)
        :param password: password string to evaluate
        :return: tuple (label: str, score: int 1-5)
        """
        score = 0
        if len(password) >= 8:
            score += 1
        if len(password) >= 14:
            score += 1
        if re.search(r"[A-Z]", password):
            score += 1
        if re.search(r"[0-9]", password):
            score += 1
        if re.search(r"[^A-Za-z0-9]", password):
            score += 1
        labels = {1: "Very Weak", 2: "Weak", 3: "Medium", 4: "Strong", 5: "Very Strong"}
        return labels.get(score, "Very Weak"), score


class Encryptor:
    """
    XOR + Base64 encryption for stored passwords.
    Uses SHA-256 of the master key as the XOR key for consistent length.
    """

    def __init__(self, master_key: str):
        """
        Initialise with a master key.
        :param master_key: plaintext master password
        """
        self.key: bytes = hashlib.sha256(master_key.encode()).digest()

    def encrypt(self, plaintext: str) -> str:
        """
        Encrypt plaintext using XOR cipher then Base64-encode.
        Time Complexity: O(n)
        :param plaintext: string to encrypt
        :return: Base64-encoded encrypted string
        """
        data = plaintext.encode("utf-8")
        key_len = len(self.key)
        encrypted = bytes([data[i] ^ self.key[i % key_len] for i in range(len(data))])
        return base64.b64encode(encrypted).decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        """
        Decode Base64 then XOR-decrypt back to plaintext.
        Time Complexity: O(n)
        :param ciphertext: Base64-encoded encrypted string
        :return: original plaintext string
        """
        data = base64.b64decode(ciphertext.encode("utf-8"))
        key_len = len(self.key)
        decrypted = bytes([data[i] ^ self.key[i % key_len] for i in range(len(data))])
        return decrypted.decode("utf-8")


# ─────────────────────────────────────────────
# PERSISTENCE CLASSES
# ─────────────────────────────────────────────

class DatabaseManager:
    """Handles all SQLite3 database operations for primary password persistence."""

    def __init__(self, db_path: str = "passwords.db"):
        """
        Initialise the database connection and create tables if needed.
        :param db_path: path to the SQLite database file
        """
        self.db_path = db_path
        self._init_db()

    def _init_db(self) -> None:
        """Create the passwords table if it does not already exist."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS passwords (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                site        TEXT    NOT NULL UNIQUE,
                username    TEXT    NOT NULL,
                password    TEXT    NOT NULL,
                created_at  TEXT    NOT NULL
            )
            """
        )
        conn.commit()
        conn.close()

    def insert(self, site: str, username: str, encrypted_password: str) -> bool:
        """
        Insert a new password entry into the database.
        :param site: site/service name (unique key)
        :param username: associated username or email
        :param encrypted_password: XOR+Base64 encrypted password
        :return: True on success, False if site already exists
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO passwords (site, username, password, created_at) VALUES (?, ?, ?, ?)",
                (site, username, encrypted_password, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            )
            conn.commit()
            conn.close()
            return True
        except sqlite3.IntegrityError:
            return False

    def fetch_all(self) -> list:
        """
        Fetch all stored password entries from the database.
        :return: list of tuples (id, site, username, password, created_at)
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT id, site, username, password, created_at FROM passwords")
        rows = cursor.fetchall()
        conn.close()
        return rows

    def delete(self, site: str) -> bool:
        """
        Delete a password entry by site name.
        :param site: site name to delete
        :return: True if a row was deleted, False otherwise
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM passwords WHERE site = ?", (site,))
        affected = cursor.rowcount
        conn.commit()
        conn.close()
        return affected > 0

    def update(self, site: str, username: str, encrypted_password: str) -> bool:
        """
        Update an existing password entry.
        :param site: site name to update
        :param username: new username
        :param encrypted_password: new encrypted password
        :return: True if a row was updated, False otherwise
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE passwords SET username=?, password=?, created_at=? WHERE site=?",
            (username, encrypted_password, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), site),
        )
        affected = cursor.rowcount
        conn.commit()
        conn.close()
        return affected > 0


class FileManager:
    """Handles JSON file-based backup — second persistence layer."""

    def __init__(self, file_path: str = "passwords_backup.json"):
        """
        Initialise the file manager.
        :param file_path: path to the JSON backup file
        """
        self.file_path = file_path

    def save(self, entries: list) -> None:
        """
        Save all password entries to a JSON file.
        Time Complexity: O(n)
        :param entries: list of dicts (site, username, password, created_at)
        """
        with open(self.file_path, "w") as f:
            json.dump(entries, f, indent=4)

    def load(self) -> list:
        """
        Load password entries from the JSON file.
        Time Complexity: O(n)
        :return: list of entry dicts, empty list if file missing
        """
        if not os.path.exists(self.file_path):
            return []
        with open(self.file_path, "r") as f:
            return json.load(f)


# ─────────────────────────────────────────────
# CONTROLLER CLASS
# ─────────────────────────────────────────────

class PasswordManager:
    """
    Core controller that orchestrates all password management operations.
    Uses HashTable for fast in-memory lookup and LinkedList for ordered history.
    Persists data to both SQLite (DatabaseManager) and JSON (FileManager).
    """

    def __init__(self, master_key: str):
        """
        Initialise the manager with a master key for encryption.
        :param master_key: plaintext master password
        """
        self.encryptor = Encryptor(master_key)
        self.db = DatabaseManager()
        self.file_mgr = FileManager()
        self.cache = HashTable()
        self.history = LinkedList()
        self._load_from_db()

    def _load_from_db(self) -> None:
        """Load all database entries into in-memory cache and linked list."""
        for row in self.db.fetch_all():
            _, site, username, enc_pw, created_at = row
            entry = {
                "site": site,
                "username": username,
                "password": enc_pw,
                "created_at": created_at,
            }
            self.cache.insert(site, entry)
            self.history.append(entry)

    def add_password(self, site: str, username: str, password: str) -> bool:
        """
        Add a new password entry — encrypts, stores in DB, file, and cache.
        :param site: site/service name
        :param username: username for the site
        :param password: plaintext password
        :return: True on success, False if site already exists
        """
        if self.cache.get(site):
            return False
        encrypted = self.encryptor.encrypt(password)
        success = self.db.insert(site, username, encrypted)
        if success:
            entry = {
                "site": site,
                "username": username,
                "password": encrypted,
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            self.cache.insert(site, entry)
            self.history.append(entry)
            self._sync_file()
        return success

    def get_password(self, site: str) -> dict | None:
        """
        Retrieve and decrypt a password for a given site.
        :param site: site name
        :return: dict with site, username, plaintext password, created_at — or None
        """
        entry = self.cache.get(site)
        if not entry:
            return None
        return {
            "site": entry["site"],
            "username": entry["username"],
            "password": self.encryptor.decrypt(entry["password"]),
            "created_at": entry["created_at"],
        }

    def delete_password(self, site: str) -> bool:
        """
        Delete a password entry from all storage layers.
        :param site: site name to delete
        :return: True if deleted, False if not found
        """
        if not self.cache.get(site):
            return False
        self.db.delete(site)
        self.cache.delete(site)
        self.history.delete(site)
        self._sync_file()
        return True

    def update_password(self, site: str, username: str, password: str) -> bool:
        """
        Update an existing password entry across all storage layers.
        :param site: site name to update
        :param username: new username
        :param password: new plaintext password
        :return: True on success, False if site not found
        """
        if not self.cache.get(site):
            return False
        encrypted = self.encryptor.encrypt(password)
        self.db.update(site, username, encrypted)
        entry = {
            "site": site,
            "username": username,
            "password": encrypted,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        self.cache.insert(site, entry)
        self._sync_file()
        return True

    def list_all(self) -> list:
        """
        Return all stored password entries with decrypted passwords.
        :return: list of dicts with plaintext passwords
        """
        result = []
        for entry in self.history.to_list():
            result.append({
                "site": entry["site"],
                "username": entry["username"],
                "password": self.encryptor.decrypt(entry["password"]),
                "created_at": entry["created_at"],
            })
        return result

    def _sync_file(self) -> None:
        """Synchronise current in-memory data to the JSON backup file."""
        self.file_mgr.save(self.history.to_list())


# ─────────────────────────────────────────────
# GUI — LOGIN WINDOW
# ─────────────────────────────────────────────

class LoginWindow:
    """Splash/login window that obtains the master password before launching the main app."""

    def __init__(self, root: tk.Tk):
        """
        Initialise the login window.
        :param root: Tk root window
        """
        self.root = root
        self.root.title("Password Manager — Login")
        self.root.geometry("420x280")
        self.root.resizable(False, False)
        self.root.configure(bg="#1e1e2e")
        self.master_key: str | None = None
        self._build_ui()

    def _build_ui(self) -> None:
        """Build and layout all login window widgets."""
        tk.Label(
            self.root,
            text="🔐 Password Manager",
            font=("Helvetica", 20, "bold"),
            bg="#1e1e2e",
            fg="#cdd6f4",
        ).pack(pady=(30, 5))

        tk.Label(
            self.root,
            text="Enter your master password to continue",
            font=("Helvetica", 10),
            bg="#1e1e2e",
            fg="#a6adc8",
        ).pack(pady=(0, 20))

        frame = tk.Frame(self.root, bg="#1e1e2e")
        frame.pack()

        tk.Label(
            frame,
            text="Master Password:",
            bg="#1e1e2e",
            fg="#cdd6f4",
            font=("Helvetica", 11),
        ).grid(row=0, column=0, sticky="e", padx=5)

        self.pw_entry = tk.Entry(
            frame,
            show="●",
            width=25,
            font=("Helvetica", 11),
            bg="#313244",
            fg="#cdd6f4",
            insertbackground="white",
            relief="flat",
            bd=4,
        )
        self.pw_entry.grid(row=0, column=1, padx=5, pady=8)
        self.pw_entry.bind("<Return>", lambda e: self._submit())

        tk.Button(
            self.root,
            text="Unlock",
            command=self._submit,
            bg="#89b4fa",
            fg="#1e1e2e",
            font=("Helvetica", 11, "bold"),
            relief="flat",
            padx=20,
            pady=6,
            cursor="hand2",
        ).pack(pady=10)

        self.err_label = tk.Label(
            self.root, text="", fg="#f38ba8", bg="#1e1e2e", font=("Helvetica", 9)
        )
        self.err_label.pack()

    def _submit(self) -> None:
        """Validate master key input then close login window."""
        key = self.pw_entry.get().strip()
        if len(key) < 4:
            self.err_label.config(text="Master password must be at least 4 characters.")
            return
        self.master_key = key
        self.root.destroy()


# ─────────────────────────────────────────────
# GUI — MAIN APPLICATION
# ─────────────────────────────────────────────

class PasswordManagerApp:
    """Main Tkinter GUI application for the Password Manager."""

    def __init__(self, root: tk.Tk, master_key: str):
        """
        Initialise the main application window.
        :param root: Tk root window
        :param master_key: master password for encryption/decryption
        """
        self.root = root
        self.root.title("🔐 Password Manager")
        self.root.geometry("900x620")
        self.root.configure(bg="#1e1e2e")
        self.manager = PasswordManager(master_key)
        self.generator = PasswordGenerator()
        self._build_ui()
        self._refresh_table()

    # ── UI SETUP ──────────────────────────────

    def _build_ui(self) -> None:
        """Configure styles, build header, and create the three notebook tabs."""
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background="#1e1e2e", borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background="#313244",
            foreground="#cdd6f4",
            padding=[12, 6],
            font=("Helvetica", 10, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", "#89b4fa")],
            foreground=[("selected", "#1e1e2e")],
        )
        style.configure(
            "Treeview",
            background="#313244",
            foreground="#cdd6f4",
            fieldbackground="#313244",
            rowheight=28,
            font=("Helvetica", 10),
        )
        style.configure(
            "Treeview.Heading",
            background="#45475a",
            foreground="#cdd6f4",
            font=("Helvetica", 10, "bold"),
        )
        style.map(
            "Treeview",
            background=[("selected", "#89b4fa")],
            foreground=[("selected", "#1e1e2e")],
        )

        header = tk.Frame(self.root, bg="#181825", pady=10)
        header.pack(fill="x")
        tk.Label(
            header,
            text="🔐 Password Manager",
            font=("Helvetica", 18, "bold"),
            bg="#181825",
            fg="#cdd6f4",
        ).pack()

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=15, pady=10)

        self.tab_vault = tk.Frame(self.notebook, bg="#1e1e2e")
        self.tab_add = tk.Frame(self.notebook, bg="#1e1e2e")
        self.tab_gen = tk.Frame(self.notebook, bg="#1e1e2e")

        self.notebook.add(self.tab_vault, text="  🗄️  Vault  ")
        self.notebook.add(self.tab_add, text="  ➕  Add / Edit  ")
        self.notebook.add(self.tab_gen, text="  ⚙️  Generator  ")

        self._build_vault_tab()
        self._build_add_tab()
        self._build_generator_tab()

    # ── VAULT TAB ──────────────────────────────

    def _build_vault_tab(self) -> None:
        """Build the vault tab showing all stored passwords in a Treeview."""
        top = tk.Frame(self.tab_vault, bg="#1e1e2e")
        top.pack(fill="x", padx=10, pady=(10, 5))

        tk.Label(top, text="Search:", bg="#1e1e2e", fg="#cdd6f4",
                 font=("Helvetica", 10)).pack(side="left")

        self.search_var = tk.StringVar()
        self.search_var.trace("w", lambda *a: self._refresh_table())
        tk.Entry(
            top,
            textvariable=self.search_var,
            width=30,
            font=("Helvetica", 10),
            bg="#313244",
            fg="#cdd6f4",
            insertbackground="white",
            relief="flat",
            bd=4,
        ).pack(side="left", padx=8)

        tk.Button(top, text="🔄 Refresh", command=self._refresh_table,
                  bg="#45475a", fg="#cdd6f4", relief="flat",
                  padx=8, cursor="hand2").pack(side="left")

        tk.Button(top, text="🗑️ Delete Selected", command=self._delete_selected,
                  bg="#f38ba8", fg="#1e1e2e", font=("Helvetica", 10, "bold"),
                  relief="flat", padx=8, cursor="hand2").pack(side="right")

        tk.Button(top, text="👁️ View Password", command=self._view_password,
                  bg="#a6e3a1", fg="#1e1e2e", font=("Helvetica", 10, "bold"),
                  relief="flat", padx=8, cursor="hand2").pack(side="right", padx=5)

        cols = ("Site", "Username", "Password", "Created At")
        self.tree = ttk.Treeview(self.tab_vault, columns=cols,
                                  show="headings", selectmode="browse")
        for col in cols:
            self.tree.heading(col, text=col)
        self.tree.column("Site", width=180)
        self.tree.column("Username", width=180)
        self.tree.column("Password", width=200)
        self.tree.column("Created At", width=160)

        scroll = ttk.Scrollbar(self.tab_vault, orient="vertical",
                                command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True,
                       padx=(10, 0), pady=5)
        scroll.pack(side="right", fill="y", pady=5, padx=(0, 10))

        self.status_var = tk.StringVar(value="Ready")
        tk.Label(self.tab_vault, textvariable=self.status_var,
                 bg="#1e1e2e", fg="#a6adc8",
                 font=("Helvetica", 9)).pack(anchor="w", padx=12)

    def _refresh_table(self) -> None:
        """Reload all entries into the Treeview, applying any active search filter."""
        for row in self.tree.get_children():
            self.tree.delete(row)
        query = self.search_var.get().lower()
        entries = self.manager.list_all()
        count = 0
        for e in entries:
            if query and query not in e["site"].lower() and query not in e["username"].lower():
                continue
            masked = "●" * min(len(e["password"]), 12)
            self.tree.insert("", "end",
                              values=(e["site"], e["username"], masked, e["created_at"]))
            count += 1
        self.status_var.set(f"{count} entr{'y' if count == 1 else 'ies'} found.")

    def _delete_selected(self) -> None:
        """Confirm then delete the currently selected row from all storage layers."""
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select an entry to delete.")
            return
        site = self.tree.item(selected[0])["values"][0]
        if messagebox.askyesno("Confirm Delete",
                                f"Delete password for '{site}'?"):
            if self.manager.delete_password(site):
                self._refresh_table()
                messagebox.showinfo("Deleted", f"Password for '{site}' deleted.")
            else:
                messagebox.showerror("Error", "Failed to delete entry.")

    def _view_password(self) -> None:
        """Reveal the plaintext password for the selected entry in a popup dialog."""
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select an entry first.")
            return
        site = self.tree.item(selected[0])["values"][0]
        entry = self.manager.get_password(site)
        if not entry:
            return

        win = tk.Toplevel(self.root)
        win.title(f"Password — {site}")
        win.geometry("340x180")
        win.configure(bg="#1e1e2e")
        win.resizable(False, False)

        tk.Label(win, text=f"Site: {entry['site']}", bg="#1e1e2e",
                 fg="#cdd6f4", font=("Helvetica", 11, "bold")).pack(pady=(20, 4))
        tk.Label(win, text=f"Username: {entry['username']}", bg="#1e1e2e",
                 fg="#a6adc8", font=("Helvetica", 10)).pack()

        pw_frame = tk.Frame(win, bg="#313244", padx=10, pady=8)
        pw_frame.pack(pady=10, fill="x", padx=20)
        tk.Label(pw_frame, text=entry["password"], bg="#313244",
                 fg="#a6e3a1", font=("Courier", 12, "bold")).pack()

        tk.Button(
            win,
            text="Copy & Close",
            command=lambda: [
                self.root.clipboard_clear(),
                self.root.clipboard_append(entry["password"]),
                win.destroy(),
            ],
            bg="#89b4fa",
            fg="#1e1e2e",
            relief="flat",
            padx=10,
            cursor="hand2",
        ).pack()

    # ── ADD / EDIT TAB ─────────────────────────

    def _build_add_tab(self) -> None:
        """Build the add/edit password form tab."""
        tk.Label(self.tab_add, text="Add or Update a Password",
                 font=("Helvetica", 14, "bold"),
                 bg="#1e1e2e", fg="#cdd6f4").pack(pady=(20, 10))

        form = tk.Frame(self.tab_add, bg="#1e1e2e")
        form.pack()

        labels = ["Site / Service:", "Username / Email:", "Password:"]
        self.add_entries: dict = {}
        for i, lbl in enumerate(labels):
            tk.Label(form, text=lbl, bg="#1e1e2e", fg="#cdd6f4",
                     font=("Helvetica", 11), anchor="e",
                     width=18).grid(row=i, column=0, pady=8, padx=5)
            show = "●" if lbl == "Password:" else ""
            entry_widget = tk.Entry(
                form,
                width=32,
                font=("Helvetica", 11),
                bg="#313244",
                fg="#cdd6f4",
                insertbackground="white",
                relief="flat",
                bd=4,
                show=show,
            )
            entry_widget.grid(row=i, column=1, pady=8, padx=5)
            self.add_entries[lbl] = entry_widget

        # Live strength meter
        strength_frame = tk.Frame(self.tab_add, bg="#1e1e2e")
        strength_frame.pack(pady=4)
        tk.Label(strength_frame, text="Strength:", bg="#1e1e2e",
                 fg="#a6adc8", font=("Helvetica", 10)).pack(side="left")
        self.strength_label = tk.Label(strength_frame, text="—",
                                        bg="#1e1e2e", fg="#a6adc8",
                                        font=("Helvetica", 10, "bold"))
        self.strength_label.pack(side="left", padx=6)
        self.add_entries["Password:"].bind("<KeyRelease>", self._update_strength)

        # Action buttons
        btn_frame = tk.Frame(self.tab_add, bg="#1e1e2e")
        btn_frame.pack(pady=16)
        tk.Button(btn_frame, text="💾 Save Password",
                  command=self._save_password, bg="#89b4fa", fg="#1e1e2e",
                  font=("Helvetica", 11, "bold"), relief="flat",
                  padx=14, pady=6, cursor="hand2").pack(side="left", padx=6)
        tk.Button(btn_frame, text="✏️ Update Password",
                  command=self._update_password, bg="#fab387", fg="#1e1e2e",
                  font=("Helvetica", 11, "bold"), relief="flat",
                  padx=14, pady=6, cursor="hand2").pack(side="left", padx=6)
        tk.Button(btn_frame, text="🧹 Clear",
                  command=self._clear_add_form, bg="#45475a", fg="#cdd6f4",
                  relief="flat", padx=14, pady=6, cursor="hand2").pack(side="left", padx=6)

        self.add_status = tk.Label(self.tab_add, text="",
                                    bg="#1e1e2e", font=("Helvetica", 10))
        self.add_status.pack()

    def _update_strength(self, event=None) -> None:
        """Update the strength label dynamically as the user types a password."""
        pw = self.add_entries["Password:"].get()
        label, score = self.generator.strength(pw)
        colors = {1: "#f38ba8", 2: "#fab387", 3: "#f9e2af",
                  4: "#a6e3a1", 5: "#89dceb"}
        self.strength_label.config(text=label, fg=colors.get(score, "#cdd6f4"))

    def _save_password(self) -> None:
        """Read form fields and save a new password entry."""
        site = self.add_entries["Site / Service:"].get().strip()
        user = self.add_entries["Username / Email:"].get().strip()
        pw = self.add_entries["Password:"].get()
        if not site or not user or not pw:
            self.add_status.config(text="⚠ All fields are required.", fg="#f38ba8")
            return
        if self.manager.add_password(site, user, pw):
            self.add_status.config(text=f"✔ Password for '{site}' saved.", fg="#a6e3a1")
            self._clear_add_form()
            self._refresh_table()
        else:
            self.add_status.config(
                text=f"⚠ '{site}' already exists. Use Update.", fg="#fab387"
            )

    def _update_password(self) -> None:
        """Read form fields and update an existing password entry."""
        site = self.add_entries["Site / Service:"].get().strip()
        user = self.add_entries["Username / Email:"].get().strip()
        pw = self.add_entries["Password:"].get()
        if not site or not user or not pw:
            self.add_status.config(text="⚠ All fields are required.", fg="#f38ba8")
            return
        if self.manager.update_password(site, user, pw):
            self.add_status.config(
                text=f"✔ Password for '{site}' updated.", fg="#a6e3a1"
            )
            self._clear_add_form()
            self._refresh_table()
        else:
            self.add_status.config(
                text=f"⚠ '{site}' not found. Use Save.", fg="#fab387"
            )

    def _clear_add_form(self) -> None:
        """Clear all input fields and reset the status label."""
        for e in self.add_entries.values():
            e.delete(0, "end")
        self.add_status.config(text="")
        self.strength_label.config(text="—", fg="#a6adc8")

    # ── GENERATOR TAB ─────────────────────────

    def _build_generator_tab(self) -> None:
        """Build the password generator tab with options and output display."""
        tk.Label(self.tab_gen, text="Password Generator",
                 font=("Helvetica", 14, "bold"),
                 bg="#1e1e2e", fg="#cdd6f4").pack(pady=(20, 10))

        options_frame = tk.Frame(self.tab_gen, bg="#1e1e2e")
        options_frame.pack()

        # Length slider
        tk.Label(options_frame, text="Length:", bg="#1e1e2e",
                 fg="#cdd6f4", font=("Helvetica", 11)).grid(
            row=0, column=0, sticky="e", padx=10, pady=8
        )
        self.len_var = tk.IntVar(value=16)
        self.len_label = tk.Label(options_frame, text="16", bg="#1e1e2e",
                                   fg="#89b4fa", font=("Helvetica", 11, "bold"), width=3)
        self.len_label.grid(row=0, column=2, padx=5)
        tk.Scale(
            options_frame,
            from_=8,
            to=64,
            orient="horizontal",
            variable=self.len_var,
            bg="#1e1e2e",
            fg="#cdd6f4",
            highlightthickness=0,
            troughcolor="#45475a",
            activebackground="#89b4fa",
            command=lambda v: self.len_label.config(text=v),
        ).grid(row=0, column=1, padx=5)

        # Character-set checkboxes
        self.chk_upper = tk.BooleanVar(value=True)
        self.chk_lower = tk.BooleanVar(value=True)
        self.chk_digits = tk.BooleanVar(value=True)
        self.chk_symbols = tk.BooleanVar(value=True)

        checks = [
            ("Uppercase (A-Z)", self.chk_upper),
            ("Lowercase (a-z)", self.chk_lower),
            ("Digits (0-9)", self.chk_digits),
            ("Symbols (!@#...)", self.chk_symbols),
        ]
        for i, (text, var) in enumerate(checks):
            tk.Checkbutton(
                options_frame,
                text=text,
                variable=var,
                bg="#1e1e2e",
                fg="#cdd6f4",
                selectcolor="#313244",
                activebackground="#1e1e2e",
                activeforeground="#cdd6f4",
                font=("Helvetica", 10),
            ).grid(row=i + 1, column=0, columnspan=3, sticky="w", padx=30, pady=2)

        tk.Button(
            self.tab_gen,
            text="⚡ Generate Password",
            command=self._generate,
            bg="#89b4fa",
            fg="#1e1e2e",
            font=("Helvetica", 12, "bold"),
            relief="flat",
            padx=16,
            pady=8,
            cursor="hand2",
        ).pack(pady=16)

        # Output display
        out_frame = tk.Frame(self.tab_gen, bg="#313244", padx=16, pady=12)
        out_frame.pack(padx=40, fill="x")
        self.gen_output = tk.Label(
            out_frame,
            text="—",
            bg="#313244",
            fg="#a6e3a1",
            font=("Courier", 14, "bold"),
            wraplength=600,
        )
        self.gen_output.pack()

        self.gen_strength = tk.Label(self.tab_gen, text="", bg="#1e1e2e",
                                      font=("Helvetica", 10, "bold"))
        self.gen_strength.pack(pady=4)

        btn_row = tk.Frame(self.tab_gen, bg="#1e1e2e")
        btn_row.pack(pady=6)
        tk.Button(btn_row, text="📋 Copy", command=self._copy_generated,
                  bg="#45475a", fg="#cdd6f4", relief="flat",
                  padx=12, pady=6, cursor="hand2").pack(side="left", padx=6)
        tk.Button(btn_row, text="➕ Use in Add Tab", command=self._use_in_add,
                  bg="#a6e3a1", fg="#1e1e2e", font=("Helvetica", 10, "bold"),
                  relief="flat", padx=12, pady=6, cursor="hand2").pack(side="left", padx=6)

    def _generate(self) -> None:
        """Generate a new password and display it along with its strength rating."""
        try:
            pw = self.generator.generate(
                length=self.len_var.get(),
                use_upper=self.chk_upper.get(),
                use_lower=self.chk_lower.get(),
                use_digits=self.chk_digits.get(),
                use_symbols=self.chk_symbols.get(),
            )
            self.gen_output.config(text=pw)
            label, score = self.generator.strength(pw)
            colors = {1: "#f38ba8", 2: "#fab387", 3: "#f9e2af",
                      4: "#a6e3a1", 5: "#89dceb"}
            self.gen_strength.config(
                text=f"Strength: {label}", fg=colors.get(score, "#cdd6f4")
            )
        except ValueError as exc:
            messagebox.showwarning("Generator Error", str(exc))

    def _copy_generated(self) -> None:
        """Copy the generated password to the system clipboard."""
        pw = self.gen_output.cget("text")
        if pw and pw != "—":
            self.root.clipboard_clear()
            self.root.clipboard_append(pw)
            messagebox.showinfo("Copied", "Password copied to clipboard.")

    def _use_in_add(self) -> None:
        """Transfer the generated password directly into the Add tab's password field."""
        pw = self.gen_output.cget("text")
        if pw and pw != "—":
            self.add_entries["Password:"].delete(0, "end")
            self.add_entries["Password:"].insert(0, pw)
            self.notebook.select(self.tab_add)
            self._update_strength()


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────

def main() -> None:
    """Show the login window first, then launch the main application."""
    login_root = tk.Tk()
    login = LoginWindow(login_root)
    login_root.mainloop()

    if login.master_key:
        app_root = tk.Tk()
        PasswordManagerApp(app_root, login.master_key)
        app_root.mainloop()


if __name__ == "__main__":
    main()
