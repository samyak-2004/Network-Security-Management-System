import sqlite3
import secrets
from flask_bcrypt import Bcrypt
from datetime import datetime, timedelta

DB_PATH = "./database/security.db"
bcrypt = Bcrypt()


# ============================
# 🔹 SYSTEM PASSWORD FUNCTIONS
# ============================

def verify_system_password(entered_password):
    """Verifies the entered system password against the stored hashed password."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT password FROM system_settings LIMIT 1;")
    result = cursor.fetchone()
    conn.close()

    if result:
        stored_hash = result[0]
        return bcrypt.check_password_hash(stored_hash, entered_password)  # ✅ Compare hashed vs entered password
    return False  # No password set


def update_system_password(new_password):
    """Updates the system password after hashing it."""
    hashed_password = bcrypt.generate_password_hash(new_password).decode('utf-8')

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("UPDATE system_settings SET password = ?;", (hashed_password,))
    conn.commit()
    conn.close()

    log_command("SYSTEM", "Updated system password")


# =======================
# 🔹 DATABASE INITIALIZATION
# =======================

def init_db():
    """Creates necessary tables for blocked entries, users, API tokens, logs, and system settings."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()

        # Blocked Entries Table (IPs and Ports)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS blocked_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                number TEXT NOT NULL UNIQUE,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # Users Table (Authentication)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'user'))
            )
        ''')

        # API Tokens Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS api_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token TEXT NOT NULL UNIQUE,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        ''')

        # Logs Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                command TEXT NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # System Settings Table (For storing system password)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS system_settings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                password TEXT NOT NULL
            )
        ''')

        # Ensure a system password exists
        cursor.execute("SELECT COUNT(*) FROM system_settings")
        if cursor.fetchone()[0] == 0:
            default_password = bcrypt.generate_password_hash("admin123").decode('utf-8')
            cursor.execute("INSERT INTO system_settings (password) VALUES (?)", (default_password,))

        conn.commit()


# ====================
# 🔹 LOGGING FUNCTIONS
# ====================

def log_command(username, command):
    """Logs executed commands in the logs table."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("INSERT INTO logs (username, command) VALUES (?, ?)", (username, command))
        conn.commit()


def get_last_logs(limit=10):
    """Retrieves the last N logs."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT username, command, timestamp FROM logs ORDER BY timestamp DESC LIMIT ?", (limit,))
        logs = cursor.fetchall()

    return "\n".join(f"{log[2]} - {log[0]}: {log[1]}" for log in logs) if logs else "No logs found."


# ==========================
# 🔹 BLOCKED ENTRIES FUNCTIONS
# ==========================

def add_blocked_entry(target, number):
    """Adds an entry to the blocked list."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        try:
            cursor.execute("INSERT INTO blocked_entries (target, number) VALUES (?, ?)", (target, number))
            conn.commit()
            log_command("SYSTEM", f"Blocked {target}: {number}")
        except sqlite3.IntegrityError:
            pass  # Avoid duplicate entries


def remove_blocked_entry(target, number):
    """Removes an entry from the blocked list."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM blocked_entries WHERE target=? AND number=?", (target, number))
        conn.commit()
        log_command("SYSTEM", f"Unblocked {target}: {number}")


def list_blocked_entries():
    """Returns all blocked IPs and ports."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT target, number FROM blocked_entries")
        entries = cursor.fetchall()

    return "\n".join(f"{target} {number}" for target, number in entries) if entries else "No blocked entries found."

def clear_blocked_entries():
    """Clears all blocked entries from the database."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM blocked_entries")
        conn.commit()
        log_command("SYSTEM", "Cleared all blocked entries")

# ================================
# 🔹 USER MANAGEMENT FUNCTIONS
# ================================

def create_user(username, password, role="user"):
    """Creates a new user with a hashed password."""
    password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        try:
            cursor.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", 
                           (username, password_hash, role))
            conn.commit()
            log_command("SYSTEM", f"Created user: {username}")
            return f"User '{username}' created successfully as {role}."
        except sqlite3.IntegrityError:
            return f"Error: Username '{username}' already exists."


def validate_user(username, password):
    """Validates user credentials and returns role if correct."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT password_hash, role FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        if user and bcrypt.check_password_hash(user[0], password):
            return user[1]  # Return role
    return None  # Invalid credentials


# ================================
# 🔹 API TOKEN FUNCTIONS
# ================================

def generate_api_token(user_id):
    """Generates a new API token for a user."""
    token = secrets.token_hex(32)
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("INSERT INTO api_tokens (user_id, token, created_at) VALUES (?, ?, datetime('now'))", 
                       (user_id, token))
        conn.commit()
    return token


def validate_api_token(token):
    """Validates API token and returns user role if valid."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT users.role FROM api_tokens 
            JOIN users ON api_tokens.user_id = users.id 
            WHERE api_tokens.token = ? AND api_tokens.created_at > datetime('now', '-7 days')
        """, (token,))
        user = cursor.fetchone()
        return user[0] if user else None  # Return role if token is valid
def init_bcrypt(app):
    """Initializes Bcrypt with Flask app."""
    bcrypt.init_app(app)


# ✅ Initialize database on import
init_db()
