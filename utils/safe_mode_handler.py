import hashlib

SAFE_MODE_FILE = "safe_mode.flag"
ADMIN_OVERRIDE_FILE = "admin_override.flag"

# Store the hashed password for 'adityatest'
ADMIN_PASSWORD_HASH = "61a72c3b7a590fd44145ff67c3a5dfe16b168f16c28e15b508c9ff57b2fd70be"

def set_safe_mode(state):
    """Sets the state of Safe Mode in a flag file."""
    with open(SAFE_MODE_FILE, "w") as f:
        f.write("ON" if state else "OFF")

def is_safe_mode():
    """Checks if Safe Mode is enabled by reading the flag file."""
    try:
        with open(SAFE_MODE_FILE, "r") as f:
            return f.read().strip() == "ON"
    except FileNotFoundError:
        return False

def log_failsafe(action, target, number):
    """Log failsafe events."""
    with open("failsafe.log", "a") as f:
        f.write(f"Failsafe triggered: {action} {target} {number}\n")

def is_admin_override_active():
    """Check if admin override is active by reading from the flag file."""
    try:
        with open(ADMIN_OVERRIDE_FILE, "r") as f:
            return f.read().strip() == "ON"
    except FileNotFoundError:
        return False

def set_admin_override(state):
    """Enable or disable admin override by writing to the flag file."""
    with open(ADMIN_OVERRIDE_FILE, "w") as f:
        f.write("ON" if state else "OFF")

def validate_admin_password(input_password):
    """Validates admin password."""
    input_password_hash = hashlib.sha256(input_password.encode()).hexdigest()
    if input_password_hash == ADMIN_PASSWORD_HASH:
        return True
    return False
