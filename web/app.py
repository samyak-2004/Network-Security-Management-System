from flask import Flask, render_template, request, jsonify, redirect, url_for, session, abort
from datetime import timedelta
from config import ALLOWED_IPS, SAFE_MODE
from nlp_module.parser import parse_command
from execution_module.executor import execute_command
from execution_module.rollback_handler import perform_rollback
from database.db_handler import init_bcrypt, validate_user, verify_system_password
from logger.custom_logger import log_event, get_recent_logs
from utils.safe_mode_handler import is_safe_mode,set_safe_mode

app = Flask(__name__)
app.secret_key = "your_secret_key_here"
app.permanent_session_lifetime = timedelta(minutes=30)

# Initialize bcrypt
init_bcrypt(app)

def get_client_ip():
    """Extracts client IP address."""
    if request.headers.get("X-Forwarded-For"):
        return request.headers.get("X-Forwarded-For").split(",")[0]
    return request.remote_addr

@app.before_request
def restrict_access():
    """Restricts access to allowed IPs."""
    client_ip = get_client_ip()
    if client_ip not in ALLOWED_IPS and "username" not in session:
        log_event("warning", f"Unauthorized access attempt from {client_ip}")
        abort(403)

@app.route("/")
def index():
    """Homepage with login/logout options."""
    if "username" in session:
        return render_template("dashboard.html", username=session["username"], role=session["role"], safe_mode=SAFE_MODE)
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    """Handles user login."""
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        role = validate_user(username, password)

        if role:
            session["username"] = username
            session["role"] = role
            session.permanent = True
            log_event("info", f"User '{username}' logged in.")
            return redirect(url_for("index"))

        log_event("warning", f"Failed login attempt for username '{username}'")
        return "Invalid credentials", 401

    return render_template("login.html")

@app.route("/logout")
def logout():
    """Logs out a user."""
    log_event("info", f"User '{session.get('username', 'Unknown')}' logged out.")
    session.pop("username", None)
    session.pop("role", None)
    return redirect(url_for("login"))

@app.route("/execute", methods=["POST"])
def execute():
    """Handles command execution."""
    if "username" not in session:
        return jsonify({"error": "Unauthorized. Please log in."}), 403

    role = session["role"]
    data = request.get_json()
    user_command = data.get("command", "").strip()

    if not user_command:
        return jsonify({"error": "No command provided"}), 400

    # Permission check for block/unblock
    if role != "admin" and ("block" in user_command or "unblock" in user_command):
        log_event("warning", f"Unauthorized command attempt: {user_command}")
        return jsonify({"error": "Permission denied"}), 403

    parsed_command = parse_command(user_command)
    result = execute_command(parsed_command)

    return jsonify({
        "parsed_command": parsed_command,
        "execution_result": result
    })

@app.route("/logs")
def logs():
    """Displays the last 10 logs."""
    return jsonify({"recent_logs": get_recent_logs()})

# web/app.py

@app.route("/toggle_safe_mode", methods=["POST"])
def toggle_safe_mode():
    """Admin can override Safe Mode with password verification."""
    if "username" not in session or session["role"] != "admin":
        return "Unauthorized", 403

    try:
        data = request.get_json()
        entered_password = data.get("password")

        # Verify password correctly
        if not verify_system_password(entered_password):
            return jsonify({"error": "Incorrect password!"}), 401

        # Toggle Safe Mode
        current_state = is_safe_mode()
        set_safe_mode(not current_state)

        # Log the override action
        log_event("system", f"Safe Mode Override by Admin - New State: {'ON' if not current_state else 'OFF'}")

        return jsonify({
            "message": f"Safe Mode {'enabled' if not current_state else 'disabled'}",
            "current_safe_mode": not current_state
        }), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500



@app.route("/rollback_failsafe", methods=["POST"])
def rollback():
    if "username" not in session or session["role"] != "admin":
        abort(403)
    result = perform_rollback()
    return jsonify({"result": result})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
