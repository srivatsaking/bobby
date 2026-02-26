import os
import json
import socket
import hashlib
import sqlite3
import bcrypt
import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify

# ==============================
# CREATE FLASK APP
# ==============================

app = Flask(__name__)
app.secret_key = "super_secret_key_change_this"

DATABASE = "database/database.db"

# ==============================
# DATABASE CONNECTION
# ==============================

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password_hash BLOB,
        role TEXT,
        created_at TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        target TEXT,
        scan_type TEXT,
        result TEXT,
        timestamp TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_type TEXT,
        description TEXT,
        severity TEXT,
        timestamp TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS file_integrity (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_path TEXT,
        hash_value TEXT,
        status TEXT,
        timestamp TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS login_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        ip_address TEXT,
        timestamp TEXT
    )
    """)

    conn.commit()
    conn.close()

# ==============================
# AUTH DECORATORS
# ==============================

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

def role_required(role):
    def wrapper(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if session.get("role") != role:
                flash("Unauthorized access!")
                return redirect(url_for("login"))
            return f(*args, **kwargs)
        return decorated
    return wrapper

# ==============================
# HOME
# ==============================

@app.route("/")
def home():
    return redirect(url_for("login"))

# ==============================
# REGISTER
# ==============================

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        role = request.form["role"]

        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

        conn = get_db()
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (username, hashed, role, str(datetime.datetime.now()))
            )
            conn.commit()
            flash("Registration successful!")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username already exists!")
        finally:
            conn.close()

    return render_template("register.html")

# ==============================
# LOGIN
# ==============================

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        ).fetchone()
        conn.close()

        if user and bcrypt.checkpw(password.encode(), user["password_hash"]):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            conn = get_db()
            conn.execute(
                "INSERT INTO login_logs (username, ip_address, timestamp) VALUES (?, ?, ?)",
                (username, request.remote_addr, str(datetime.datetime.now()))
            )
            conn.commit()
            conn.close()

            if user["role"] == "admin":
                return redirect(url_for("admin_dashboard"))
            else:
                return redirect(url_for("user_dashboard"))
        else:
            flash("Invalid credentials!")

    return render_template("login.html")

# ==============================
# LOGOUT
# ==============================

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ==============================
# ADMIN DASHBOARD
# ==============================

@app.route("/admin/dashboard")
@login_required
@role_required("admin")
def admin_dashboard():
    conn = get_db()

    users = conn.execute("SELECT COUNT(*) as count FROM users").fetchone()["count"]
    scans = conn.execute("SELECT COUNT(*) as count FROM scans").fetchone()["count"]
    alerts = conn.execute("SELECT COUNT(*) as count FROM alerts").fetchone()["count"]

    conn.close()

    critical_alerts = conn.execute(
        "SELECT COUNT(*) as count FROM alerts WHERE severity='Critical'"
    ).fetchone()["count"]

    login_logs = conn.execute(
        "SELECT * FROM login_logs ORDER BY timestamp DESC LIMIT 10"
    ).fetchall()

    critical_alert_list = conn.execute(
        "SELECT * FROM alerts WHERE severity='Critical' ORDER BY timestamp DESC LIMIT 5"
    ).fetchall()

    return render_template("admin/dashboard.html",
                           total_users=users,
                           total_scans=scans,
                           critical_alerts=critical_alerts,
                           login_count=len(login_logs),
                           login_logs=login_logs,
                           critical_alert_list=critical_alert_list)

# ==============================
# USER DASHBOARD
# ==============================

@app.route("/user/dashboard")
@login_required
@role_required("user")
def user_dashboard():
    conn = get_db()
    scans = conn.execute(
        "SELECT * FROM scans WHERE user_id=? ORDER BY timestamp DESC",
        (session["user_id"],)
    ).fetchall()
    conn.close()

    return render_template("user/dashboard.html", scans=scans)

# ==============================
# PORT SCANNER
# ==============================

@app.route("/scan/port", methods=["POST"])
@login_required
def port_scan():
    target = request.form["target"]
    open_ports = []

    for port in range(1, 1025):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.3)
        try:
            if s.connect_ex((target, port)) == 0:
                open_ports.append(port)
        except:
            pass
        s.close()

    result = json.dumps({"open_ports": open_ports})

    conn = get_db()
    conn.execute(
        "INSERT INTO scans (user_id, target, scan_type, result, timestamp) VALUES (?, ?, ?, ?, ?)",
        (session["user_id"], target, "Port Scan", result, str(datetime.datetime.now()))
    )
    conn.commit()
    conn.close()

    if any(p in [21, 22, 23, 3389] for p in open_ports):
        create_alert("Port Risk", f"Risky port open on {target}", "High")

    return jsonify({"open_ports": open_ports})

# ==============================
# FILE INTEGRITY MONITOR
# ==============================

@app.route("/scan/file", methods=["POST"])
@login_required
def file_scan():
    file_path = request.form["file_path"]

    if not os.path.exists(file_path):
        return jsonify({"error": "File not found"})

    with open(file_path, "rb") as f:
        file_hash = hashlib.sha256(f.read()).hexdigest()

    conn = get_db()
    existing = conn.execute(
        "SELECT * FROM file_integrity WHERE file_path=?",
        (file_path,)
    ).fetchone()

    status = "New File"

    if existing:
        if existing["hash_value"] != file_hash:
            status = "Modified"
            create_alert("File Integrity", f"{file_path} modified", "Critical")
        else:
            status = "Unchanged"

    conn.execute(
        "INSERT INTO file_integrity (file_path, hash_value, status, timestamp) VALUES (?, ?, ?, ?)",
        (file_path, file_hash, status, str(datetime.datetime.now()))
    )
    conn.commit()
    conn.close()

    return jsonify({"status": status, "hash": file_hash})

# ==============================
# ALERT SYSTEM
# ==============================

def create_alert(alert_type, description, severity):
    conn = get_db()
    conn.execute(
        "INSERT INTO alerts (alert_type, description, severity, timestamp) VALUES (?, ?, ?, ?)",
        (alert_type, description, severity, str(datetime.datetime.now()))
    )
    conn.commit()
    conn.close()

@app.route("/alerts")
@login_required
def get_alerts():
    conn = get_db()
    alerts = conn.execute(
        "SELECT * FROM alerts ORDER BY timestamp DESC"
    ).fetchall()
    conn.close()

    return jsonify([dict(a) for a in alerts])

# ==============================
# ADD USER (ADMIN)
# ==============================

@app.route("/add_user", methods=["POST"])
@login_required
@role_required("admin")
def add_user():
    username = request.form["username"]
    password = request.form["password"]
    role = request.form["role"]

    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, hashed, role, str(datetime.datetime.now()))
        )
        conn.commit()
        flash("User added successfully!")
    except sqlite3.IntegrityError:
        flash("Username already exists!")
    finally:
        conn.close()

    return redirect(url_for("users"))

# ==============================
# DELETE USER (ADMIN)
# ==============================

@app.route("/delete_user/<int:user_id>")
@login_required
@role_required("admin")
def delete_user(user_id):
    conn = get_db()
    conn.execute("DELETE FROM users WHERE id=?", (user_id,))
    conn.commit()
    conn.close()

    flash("User deleted successfully!")
    return redirect(url_for("users"))

# ==============================
# USERS PAGE (ADMIN)
# ==============================

@app.route("/users")
@login_required
@role_required("admin")
def users():
    conn = get_db()
    users_list = conn.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
    conn.close()

    return render_template("admin/users.html", users=users_list)

# ==============================
# SCANS PAGE
# ==============================

@app.route("/scans")
@login_required
def scans():
    conn = get_db()
    scans_list = conn.execute(
        "SELECT * FROM scans WHERE user_id=? OR ?=1 ORDER BY timestamp DESC",
        (session["user_id"], 1 if session.get("role") == "admin" else 0)
    ).fetchall()
    conn.close()

    return render_template("admin/scans.html", scans=scans_list)

# ==============================
# SETTINGS PAGE
# ==============================

@app.route("/settings")
@login_required
def settings():
    return render_template("settings.html")

# ==============================
# START APPLICATION
# ==============================

if __name__ == "__main__":
    if not os.path.exists("database"):
        os.makedirs("database")

    init_db()
    app.run(debug=True)