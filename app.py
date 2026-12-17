import os
import sqlite3
import secrets
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "taskflow.db")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-development-secret-key")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=1800,
)

# Simple in-memory demo limiter. For production, use a shared persistent rate limiter.
login_attempts = {}

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with get_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'Member',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT,
            assigned_to INTEGER NOT NULL,
            created_by INTEGER NOT NULL,
            deadline TEXT,
            priority TEXT NOT NULL DEFAULT 'Medium',
            status TEXT NOT NULL DEFAULT 'To Do',
            created_at TEXT NOT NULL,
            FOREIGN KEY(assigned_to) REFERENCES users(id),
            FOREIGN KEY(created_by) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event TEXT NOT NULL,
            detail TEXT,
            created_at TEXT NOT NULL
        );
        """)

def log_event(event, detail=""):
    with get_db() as db:
        db.execute("INSERT INTO security_events(event, detail, created_at) VALUES (?, ?, ?)",
                   (event, detail[:180], now()))

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]

app.jinja_env.globals["csrf_token"] = csrf_token

@app.before_request
def protect_post_requests():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not sent or not expected or not secrets.compare_digest(sent, expected):
            abort(400, description="Security check failed. Refresh the page and try again.")

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Davam etmək üçün əvvəlcə daxil ol.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped

def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if session.get("role") != "Admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not name or len(name) > 60 or "@" not in email or len(email) > 120:
            flash("Məlumatları düzgün daxil et.", "danger")
            return render_template("register.html")
        if len(password) < 8:
            flash("Şifrə ən azı 8 simvol olmalıdır.", "danger")
            return render_template("register.html")
        with get_db() as db:
            count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            role = "Admin" if count == 0 else "Member"
            try:
                db.execute(
                    "INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                    (name, email, generate_password_hash(password), role, now())
                )
            except sqlite3.IntegrityError:
                flash("Bu email artıq qeydiyyatdan keçib.", "danger")
                return render_template("register.html")
            user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        session.clear()
        session["user_id"] = user["id"]
        session["name"] = user["name"]
        session["role"] = user["role"]
        session.permanent = True
        log_event("New account", f"{email} registered as {role}")
        flash(f"Xoş gəldin! Hesabın {role} rolundadır.", "success")
        return redirect(url_for("dashboard"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        key = request.remote_addr or "unknown"
        attempts = login_attempts.get(key, 0)
        if attempts >= 8:
            log_event("Login temporarily blocked", key)
            flash("Çox sayda uğursuz cəhd. Bir az sonra yenidən yoxla.", "danger")
            return render_template("login.html")
        with get_db() as db:
            user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            login_attempts[key] = 0
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]
            session.permanent = True
            log_event("Successful login", email)
            return redirect(url_for("dashboard"))
        login_attempts[key] = attempts + 1
        log_event("Failed login", email or "Empty email")
        flash("Email və ya şifrə yanlışdır.", "danger")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    log_event("Logout", session.get("name", ""))
    session.clear()
    flash("Hesabdan çıxış edildi.", "success")
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    with get_db() as db:
        if session["role"] == "Admin":
            tasks = db.execute("""
                SELECT t.*, u.name AS assignee FROM tasks t
                JOIN users u ON u.id=t.assigned_to ORDER BY t.id DESC
            """).fetchall()
        else:
            tasks = db.execute("""
                SELECT t.*, u.name AS assignee FROM tasks t
                JOIN users u ON u.id=t.assigned_to
                WHERE t.assigned_to=? OR t.created_by=? ORDER BY t.id DESC
            """, (session["user_id"], session["user_id"])).fetchall()
    visible = list(tasks)
    stats = {
        "total": len(visible),
        "completed": sum(t["status"] == "Completed" for t in visible),
        "progress": sum(t["status"] == "In Progress" for t in visible),
        "todo": sum(t["status"] == "To Do" for t in visible),
    }
    return render_template("dashboard.html", tasks=visible[:5], stats=stats)

@app.route("/tasks")
@login_required
def tasks():
    with get_db() as db:
        if session["role"] == "Admin":
            rows = db.execute("""
                SELECT t.*, u.name AS assignee FROM tasks t
                JOIN users u ON u.id=t.assigned_to ORDER BY t.id DESC
            """).fetchall()
        else:
            rows = db.execute("""
                SELECT t.*, u.name AS assignee FROM tasks t
                JOIN users u ON u.id=t.assigned_to
                WHERE t.assigned_to=? OR t.created_by=? ORDER BY t.id DESC
            """, (session["user_id"], session["user_id"])).fetchall()
    return render_template("tasks.html", tasks=rows)

@app.route("/tasks/create", methods=["GET", "POST"])
@login_required
def create_task():
    with get_db() as db:
        members = db.execute("SELECT id,name FROM users ORDER BY name").fetchall()
        if request.method == "POST":
            title = request.form.get("title", "").strip()
            description = request.form.get("description", "").strip()
            assigned_to = request.form.get("assigned_to", "")
            deadline = request.form.get("deadline", "")
            priority = request.form.get("priority", "Medium")
            if not title or len(title) > 100 or len(description) > 1000:
                flash("Başlıq tələb olunur (maksimum 100 simvol); təsvir 1000 simvoldan çox ola bilməz.", "danger")
            elif priority not in ("Low", "Medium", "High"):
                flash("Prioritet düzgün deyil.", "danger")
            else:
                try:
                    assigned_id = int(assigned_to)
                    valid_member = db.execute("SELECT id FROM users WHERE id=?", (assigned_id,)).fetchone()
                    if not valid_member:
                        raise ValueError()
                    db.execute("""
                        INSERT INTO tasks(title,description,assigned_to,created_by,deadline,priority,status,created_at)
                        VALUES(?,?,?,?,?,?,?,?)
                    """, (title, description, assigned_id, session["user_id"], deadline, priority, "To Do", now()))
                    db.execute(
    "INSERT INTO security_events(event, detail, created_at) VALUES (?, ?, ?)",
    ("Task created", title[:180], now())
)
                    flash("Tapşırıq uğurla yaradıldı.", "success")
                    return redirect(url_for("tasks"))
                except (ValueError, TypeError):
                    flash("Komanda üzvünü düzgün seç.", "danger")
    return render_template("create_task.html", members=members)

@app.route("/tasks/<int:task_id>/status", methods=["POST"])
@login_required
def update_status(task_id):
    status = request.form.get("status", "")
    if status not in ("To Do", "In Progress", "Completed"):
        abort(400)
    with get_db() as db:
        task = db.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if not task:
            abort(404)
        # Members can update only tasks assigned to them; admins can update all.
        if session["role"] != "Admin" and task["assigned_to"] != session["user_id"]:
            abort(403)
        db.execute("UPDATE tasks SET status=? WHERE id=?", (status, task_id))
    log_event("Task status changed", f"Task #{task_id}: {status}")
    flash("Tapşırığın statusu yeniləndi.", "success")
    return redirect(request.referrer or url_for("tasks"))

@app.route("/team")
@login_required
def team():
    with get_db() as db:
        members = db.execute("""
            SELECT u.id,u.name,u.email,u.role,u.created_at,
            (SELECT COUNT(*) FROM tasks t WHERE t.assigned_to=u.id) AS task_count
            FROM users u ORDER BY u.id
        """).fetchall()
    return render_template("team.html", members=members)
@app.route("/team/<int:user_id>/delete", methods=["POST"])
@login_required
def delete_member(user_id):
    if session.get("role") != "Admin":
        abort(403)

    admin_id = session["user_id"]

    if user_id == admin_id:
        flash("Öz hesabını silə bilməzsən.", "danger")
        return redirect(url_for("team"))

    with get_db() as db:
        member = db.execute(
            "SELECT id, name, role FROM users WHERE id=?",
            (user_id,)
        ).fetchone()

        if not member or member["role"] != "Member":
            flash("Üzv tapılmadı.", "danger")
            return redirect(url_for("team"))

        db.execute(
            "UPDATE tasks SET assigned_to=? WHERE assigned_to=?",
            (admin_id, user_id)
        )

        db.execute(
            "UPDATE tasks SET created_by=? WHERE created_by=?",
            (admin_id, user_id)
        )

        db.execute(
            "DELETE FROM users WHERE id=?",
            (user_id,)
        )

    log_event("Member deleted", member["name"])
    flash("Komanda üzvü silindi.", "success")
    return redirect(url_for("team"))

@app.route("/security")
@login_required
def security():
    with get_db() as db:
        events = db.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 12").fetchall()
        users = db.execute("SELECT id,name,email,role FROM users ORDER BY id").fetchall()
    return render_template("security.html", events=events, users=users)

@app.errorhandler(403)
def forbidden(error):
    return render_template("error.html", code=403, message="Bu əməliyyat üçün icazən yoxdur."), 403

@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", code=400, message=getattr(error, "description", "Sorğu düzgün deyil.")), 400

@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", code=404, message="Axtardığın səhifə tapılmadı."), 404

if __name__ == "__main__":
    init_db()
    app.run(debug=os.environ.get("FLASK_DEBUG", "0") == "1")
