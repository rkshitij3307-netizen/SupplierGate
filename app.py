"""
Intelligent Supplier Due Diligence & Risk Assessment System
Flask + SQLite. Run:  python app.py   then open http://127.0.0.1:5000
"""
import csv
import io
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime
from functools import wraps

from flask import (Flask, Response, abort, flash, g, jsonify, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import risk_engine as engine

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
os.makedirs(INSTANCE_DIR, exist_ok=True)
DB_PATH = os.path.join(INSTANCE_DIR, "suppliers.db")

STATUSES = ["Pending", "Documents Requested", "Approved", "Rejected"]
RISK_LEVELS = ["Low", "Medium", "High"]

app = Flask(__name__)


def _secret_key():
    path = os.path.join(INSTANCE_DIR, "secret.key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    return open(path).read().strip()


app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or _secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

# --------------------------------------------------------------------------- DB
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','manager')),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS suppliers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    contact_person TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    registration_number TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    location TEXT NOT NULL,
    reg_verified INTEGER NOT NULL DEFAULT 0,
    gst_submitted INTEGER NOT NULL DEFAULT 0,
    license_submitted INTEGER NOT NULL DEFAULT 0,
    iso9001 INTEGER NOT NULL DEFAULT 0,
    iatf16949 INTEGER NOT NULL DEFAULT 0,
    iso14001 INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'Pending',
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    supplier_id INTEGER NOT NULL REFERENCES suppliers(id) ON DELETE CASCADE,
    assessed_by INTEGER REFERENCES users(id),
    on_time_pct REAL NOT NULL,
    can_meet_schedule TEXT NOT NULL,
    quality_rating INTEGER NOT NULL,
    complaints INTEGER NOT NULL,
    financial TEXT NOT NULL,
    compliance TEXT NOT NULL,
    remarks TEXT,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    explanation TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    supplier_id INTEGER NOT NULL REFERENCES suppliers(id) ON DELETE CASCADE,
    decided_by INTEGER REFERENCES users(id),
    decision TEXT NOT NULL,
    comment TEXT,
    risk_level TEXT,
    created_at TEXT NOT NULL
);
"""

# Latest assessment joined to each supplier
SUPPLIER_SELECT = """
SELECT s.*, a.id AS assessment_id, a.risk_score, a.risk_level, a.created_at AS assessed_at
FROM suppliers s
LEFT JOIN assessments a ON a.id = (SELECT MAX(id) FROM assessments WHERE supplier_id = s.id)
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M")


# ----------------------------------------------------------------- auth helpers
@app.before_request
def load_user_and_check_csrf():
    g.user = None
    uid = session.get("uid")
    if uid:
        g.user = get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if g.user is None:
            session.clear()
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method == "POST":
        token = request.form.get("csrf") or request.headers.get("X-CSRF-Token")
        if not token or not secrets.compare_digest(token, session["csrf"]):
            abort(400, "Your session expired. Go back, reload the page and try again.")


@app.context_processor
def inject_globals():
    return dict(csrf=session.get("csrf", ""), user=g.get("user"), STATUSES=STATUSES,
                CATEGORIES=engine.CATEGORIES, RISK_LEVELS=RISK_LEVELS,
                now_year=datetime.now().year)


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if g.user is None:
            return redirect(url_for("login", next=request.path))
        return f(*a, **kw)
    return wrapper


def roles_required(*roles):
    def deco(f):
        @wraps(f)
        @login_required
        def wrapper(*a, **kw):
            if g.user["role"] not in roles:
                abort(403)
            return f(*a, **kw)
        return wrapper
    return deco


_failed = {}  # username -> (count, first_failure_time)


def _locked(username):
    count, first = _failed.get(username, (0, 0))
    if count >= 5 and time.time() - first < 300:
        return True
    if time.time() - first >= 300:
        _failed.pop(username, None)
    return False


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        if _locked(username):
            flash("Too many failed attempts. Try again in 5 minutes.", "error")
            return render_template("login.html"), 429
        row = get_db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            _failed.pop(username, None)
            session.clear()
            session["uid"] = row["id"]
            session["csrf"] = secrets.token_hex(16)
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
        c, first = _failed.get(username, (0, time.time()))
        _failed[username] = (c + 1, first)
        flash("Username or password is incorrect.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# -------------------------------------------------------------------- dashboard
@app.route("/")
@login_required
def dashboard():
    db = get_db()
    rows = db.execute(SUPPLIER_SELECT + " ORDER BY s.created_at DESC, s.id DESC").fetchall()
    total = len(rows)
    count = lambda pred: sum(1 for r in rows if pred(r))
    stats = {
        "total": total,
        "approved": count(lambda r: r["status"] == "Approved"),
        "pending": count(lambda r: r["status"] == "Pending"),
        "docs": count(lambda r: r["status"] == "Documents Requested"),
        "rejected": count(lambda r: r["status"] == "Rejected"),
        "high": count(lambda r: r["risk_level"] == "High"),
        "unassessed": count(lambda r: r["risk_level"] is None),
    }
    risk_dist = {lvl: count(lambda r, l=lvl: r["risk_level"] == l) for lvl in RISK_LEVELS}
    risk_dist["Not assessed"] = stats["unassessed"]
    cat_dist = {}
    for r in rows:
        cat_dist[r["category"]] = cat_dist.get(r["category"], 0) + 1
    queue = [r for r in rows if r["risk_level"] == "High" and r["status"] in ("Pending", "Documents Requested")]
    awaiting = [r for r in rows if r["risk_level"] is None and r["status"] == "Pending"]
    return render_template("dashboard.html", stats=stats, risk_dist=risk_dist,
                           cat_dist=sorted(cat_dist.items(), key=lambda x: -x[1]),
                           queue=queue, awaiting=awaiting, recent=rows[:6])


# -------------------------------------------------------------------- suppliers
def filtered_suppliers():
    q = request.args.get("q", "").strip()
    category = request.args.get("category", "")
    risk = request.args.get("risk", "")
    status = request.args.get("status", "")
    sql, args = SUPPLIER_SELECT + " WHERE 1=1", []
    if q:
        sql += " AND (s.name LIKE ? OR s.registration_number LIKE ? OR s.location LIKE ? OR s.contact_person LIKE ?)"
        args += [f"%{q}%"] * 4
    if category in engine.CATEGORIES:
        sql += " AND s.category = ?"
        args.append(category)
    if risk == "Not assessed":
        sql += " AND a.id IS NULL"
    elif risk in RISK_LEVELS:
        sql += " AND a.risk_level = ?"
        args.append(risk)
    if status in STATUSES:
        sql += " AND s.status = ?"
        args.append(status)
    sql += " ORDER BY s.created_at DESC, s.id DESC"
    return get_db().execute(sql, args).fetchall(), dict(q=q, category=category, risk=risk, status=status)


@app.route("/suppliers")
@login_required
def suppliers():
    rows, f = filtered_suppliers()
    return render_template("suppliers.html", rows=rows, f=f)


@app.route("/suppliers/export.csv")
@login_required
def export_csv():
    rows, _ = filtered_suppliers()
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Name", "Registration No.", "Category", "Location", "Contact", "Email", "Phone",
                "Status", "Risk level", "Risk score"])
    for r in rows:
        w.writerow([r["name"], r["registration_number"], r["category"], r["location"],
                    r["contact_person"], r["email"], r["phone"], r["status"],
                    r["risk_level"] or "Not assessed", r["risk_score"] if r["risk_score"] is not None else ""])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=suppliers.csv"})


def parse_supplier_form(existing_id=None):
    f = request.form
    data = {
        "name": f.get("name", "").strip(),
        "contact_person": f.get("contact_person", "").strip(),
        "email": f.get("email", "").strip(),
        "phone": f.get("phone", "").strip(),
        "registration_number": f.get("registration_number", "").strip().upper(),
        "category": f.get("category", ""),
        "location": f.get("location", "").strip(),
    }
    for k in ("reg_verified", "gst_submitted", "license_submitted", "iso9001", "iatf16949", "iso14001"):
        data[k] = 1 if f.get(k) else 0
    errors = []
    if len(data["name"]) < 2:
        errors.append("Enter the supplier name.")
    if len(data["contact_person"]) < 2:
        errors.append("Enter a contact person.")
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", data["email"]):
        errors.append("Enter a valid email address.")
    if not re.match(r"^[0-9+()\-\s]{7,18}$", data["phone"]):
        errors.append("Enter a valid phone number (7-18 digits, may include + - ( )).")
    if not re.match(r"^[A-Z0-9\-/]{5,25}$", data["registration_number"]):
        errors.append("Registration number must be 5-25 letters, digits, '-' or '/'.")
    if data["category"] not in engine.CATEGORIES:
        errors.append("Choose a business category.")
    if len(data["location"]) < 2:
        errors.append("Enter the supplier location.")
    dup = get_db().execute("SELECT id FROM suppliers WHERE registration_number=? AND id IS NOT ?",
                           (data["registration_number"], existing_id)).fetchone()
    if dup:
        errors.append("A supplier with this registration number already exists.")
    return data, errors


@app.route("/suppliers/new", methods=["GET", "POST"])
@roles_required("admin", "manager")
def supplier_new():
    data = {}
    if request.method == "POST":
        data, errors = parse_supplier_form()
        if errors:
            for e in errors:
                flash(e, "error")
        else:
            cols = list(data.keys()) + ["status", "created_by", "created_at"]
            vals = list(data.values()) + ["Pending", g.user["id"], now()]
            cur = get_db().execute(
                f"INSERT INTO suppliers ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", vals)
            get_db().commit()
            flash("Supplier registered. Next, complete the assessment to get a risk classification.", "ok")
            return redirect(url_for("assess", sid=cur.lastrowid))
    return render_template("supplier_form.html", s=data, editing=False)


def get_supplier_or_404(sid):
    row = get_db().execute(SUPPLIER_SELECT + " WHERE s.id=?", (sid,)).fetchone()
    if row is None:
        abort(404)
    return row


def recalc(sid, user_id, note):
    """Re-run the engine on the latest assessment inputs (used after document changes)."""
    db = get_db()
    s = get_supplier_or_404(sid)
    a = db.execute("SELECT * FROM assessments WHERE supplier_id=? ORDER BY id DESC LIMIT 1", (sid,)).fetchone()
    if a is None:
        return
    result = engine.assess_risk(s, a)
    db.execute("""INSERT INTO assessments (supplier_id, assessed_by, on_time_pct, can_meet_schedule,
                  quality_rating, complaints, financial, compliance, remarks, risk_score, risk_level,
                  explanation, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
               (sid, user_id, a["on_time_pct"], a["can_meet_schedule"], a["quality_rating"], a["complaints"],
                a["financial"], a["compliance"], note, result["score"], result["level"],
                json.dumps(result), now()))


@app.route("/suppliers/<int:sid>/edit", methods=["GET", "POST"])
@roles_required("admin", "manager")
def supplier_edit(sid):
    s = get_supplier_or_404(sid)
    if request.method == "POST":
        data, errors = parse_supplier_form(existing_id=sid)
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("supplier_form.html", s={**dict(s), **data}, editing=True, sid=sid)
        sets = ",".join(f"{k}=?" for k in data)
        db = get_db()
        status = s["status"]
        if status == "Documents Requested":
            status = "Pending"  # supplier has responded; back to the manager's queue
        db.execute(f"UPDATE suppliers SET {sets}, status=? WHERE id=?", list(data.values()) + [status, sid])
        recalc(sid, g.user["id"], "Risk recalculated automatically after supplier details or documents changed.")
        db.commit()
        flash("Supplier updated. Risk classification was recalculated.", "ok")
        return redirect(url_for("supplier_detail", sid=sid))
    return render_template("supplier_form.html", s=dict(s), editing=True, sid=sid)


@app.route("/suppliers/<int:sid>")
@login_required
def supplier_detail(sid):
    s = get_supplier_or_404(sid)
    db = get_db()
    latest = db.execute("SELECT * FROM assessments WHERE supplier_id=? ORDER BY id DESC LIMIT 1", (sid,)).fetchone()
    result = json.loads(latest["explanation"]) if latest else None
    history = db.execute("""SELECT a.*, u.full_name FROM assessments a LEFT JOIN users u ON u.id=a.assessed_by
                            WHERE supplier_id=? ORDER BY a.id DESC""", (sid,)).fetchall()
    decisions = db.execute("""SELECT d.*, u.full_name FROM decisions d LEFT JOIN users u ON u.id=d.decided_by
                              WHERE supplier_id=? ORDER BY d.id DESC""", (sid,)).fetchall()
    groups = {}
    if result:
        for f in result["factors"]:
            groups.setdefault(f["group"], []).append(f)
    return render_template("supplier_detail.html", s=s, latest=latest, result=result, groups=groups,
                           history=history, decisions=decisions,
                           req_certs=engine.required_certs(s["category"]),
                           missing=engine.missing_documents(s))


@app.route("/suppliers/<int:sid>/delete", methods=["POST"])
@roles_required("admin")
def supplier_delete(sid):
    get_supplier_or_404(sid)
    get_db().execute("DELETE FROM suppliers WHERE id=?", (sid,))
    get_db().commit()
    flash("Supplier deleted.", "ok")
    return redirect(url_for("suppliers"))


# ------------------------------------------------------------------- assessment
def parse_assessment_form():
    f = request.form
    errors, a = [], {}
    try:
        a["on_time_pct"] = float(f.get("on_time_pct", ""))
        if not 0 <= a["on_time_pct"] <= 100:
            raise ValueError
    except ValueError:
        errors.append("On-time delivery must be a number between 0 and 100.")
    try:
        a["complaints"] = int(f.get("complaints", ""))
        if not 0 <= a["complaints"] <= 999:
            raise ValueError
    except ValueError:
        errors.append("Quality complaints must be a whole number (0 or more).")
    try:
        a["quality_rating"] = int(f.get("quality_rating", ""))
        if a["quality_rating"] not in range(1, 6):
            raise ValueError
    except ValueError:
        errors.append("Choose a quality rating from 1 to 5.")
    a["can_meet_schedule"] = f.get("can_meet_schedule", "")
    a["financial"] = f.get("financial", "")
    a["compliance"] = f.get("compliance", "")
    if a["can_meet_schedule"] not in engine.SCHEDULE_OPTIONS:
        errors.append("Choose whether the supplier can meet the delivery schedule.")
    if a["financial"] not in engine.FINANCIAL_OPTIONS:
        errors.append("Choose a financial stability level.")
    if a["compliance"] not in engine.COMPLIANCE_OPTIONS:
        errors.append("Choose a compliance status.")
    a["remarks"] = f.get("remarks", "").strip()[:1000]
    return a, errors


@app.route("/suppliers/<int:sid>/assess", methods=["GET", "POST"])
@roles_required("admin", "manager")
def assess(sid):
    s = get_supplier_or_404(sid)
    db = get_db()
    prev = db.execute("SELECT * FROM assessments WHERE supplier_id=? ORDER BY id DESC LIMIT 1", (sid,)).fetchone()
    form = dict(prev) if prev else {}
    if request.method == "POST":
        a, errors = parse_assessment_form()
        form = {**form, **request.form.to_dict()}
        if errors:
            for e in errors:
                flash(e, "error")
        else:
            result = engine.assess_risk(s, a)
            db.execute("""INSERT INTO assessments (supplier_id, assessed_by, on_time_pct, can_meet_schedule,
                          quality_rating, complaints, financial, compliance, remarks, risk_score, risk_level,
                          explanation, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (sid, g.user["id"], a["on_time_pct"], a["can_meet_schedule"], a["quality_rating"],
                        a["complaints"], a["financial"], a["compliance"], a["remarks"], result["score"],
                        result["level"], json.dumps(result), now()))
            db.commit()
            flash(f"Assessment saved. Risk classification: {result['level']} Risk ({result['score']}/100).", "ok")
            return redirect(url_for("supplier_detail", sid=sid))
    return render_template("assess.html", s=s, form=form,
                           opts=dict(schedule=engine.SCHEDULE_OPTIONS, financial=engine.FINANCIAL_OPTIONS,
                                     compliance=engine.COMPLIANCE_OPTIONS))


@app.route("/suppliers/<int:sid>/preview", methods=["POST"])
@roles_required("admin", "manager")
def preview(sid):
    """Live risk preview while filling in the assessment form (nothing is saved)."""
    s = get_supplier_or_404(sid)
    a, errors = parse_assessment_form()
    if errors:
        return jsonify(ok=False)
    r = engine.assess_risk(s, a)
    return jsonify(ok=True, **r)


# --------------------------------------------------------------------- workflow
@app.route("/suppliers/<int:sid>/decision", methods=["POST"])
@roles_required("manager")
def decision(sid):
    s = get_supplier_or_404(sid)
    action = request.form.get("action", "")
    comment = request.form.get("comment", "").strip()[:1000]
    mapping = {"approve": ("Approved", "Approved"), "reject": ("Rejected", "Rejected"),
               "request_docs": ("Documents Requested", "Additional documents requested")}
    if action not in mapping:
        abort(400)
    if s["risk_level"] is None:
        flash("Assess this supplier before making a decision.", "error")
        return redirect(url_for("supplier_detail", sid=sid))
    if action in ("reject", "request_docs") and len(comment) < 5:
        flash("Add a comment explaining the decision (at least 5 characters).", "error")
        return redirect(url_for("supplier_detail", sid=sid))
    if action == "approve" and s["risk_level"] == "High" and len(comment) < 15:
        flash("This supplier is High Risk. Write a justification of at least 15 characters to approve.", "error")
        return redirect(url_for("supplier_detail", sid=sid))
    status, label = mapping[action]
    db = get_db()
    db.execute("UPDATE suppliers SET status=? WHERE id=?", (status, sid))
    db.execute("INSERT INTO decisions (supplier_id, decided_by, decision, comment, risk_level, created_at) "
               "VALUES (?,?,?,?,?,?)", (sid, g.user["id"], label, comment, s["risk_level"], now()))
    db.commit()
    flash(f"Decision recorded: {label}.", "ok")
    return redirect(url_for("supplier_detail", sid=sid))


# ------------------------------------------------------------------- admin area
@app.route("/admin/users", methods=["GET", "POST"])
@roles_required("admin")
def users():
    db = get_db()
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        if not re.match(r"^[a-z0-9_.]{3,30}$", username):
            flash("Username must be 3-30 characters: letters, digits, '_' or '.'.", "error")
        elif len(full_name) < 2:
            flash("Enter the person's full name.", "error")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
        elif role not in ("admin", "manager"):
            flash("Choose a role.", "error")
        elif db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            flash("That username is already taken.", "error")
        else:
            db.execute("INSERT INTO users (username, full_name, password_hash, role, created_at) VALUES (?,?,?,?,?)",
                       (username, full_name, generate_password_hash(password), role, now()))
            db.commit()
            flash(f"User {username} created.", "ok")
        return redirect(url_for("users"))
    return render_template("users.html", rows=db.execute("SELECT * FROM users ORDER BY role, username").fetchall())


@app.route("/admin/users/<int:uid>/delete", methods=["POST"])
@roles_required("admin")
def user_delete(uid):
    if uid == g.user["id"]:
        flash("You cannot delete your own account.", "error")
    else:
        get_db().execute("DELETE FROM users WHERE id=?", (uid,))
        get_db().commit()
        flash("User deleted.", "ok")
    return redirect(url_for("users"))


@app.route("/admin/users/<int:uid>/password", methods=["POST"])
@roles_required("admin")
def user_password(uid):
    pw = request.form.get("password", "")
    if len(pw) < 8:
        flash("Password must be at least 8 characters.", "error")
    else:
        get_db().execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(pw), uid))
        get_db().commit()
        flash("Password updated.", "ok")
    return redirect(url_for("users"))


@app.route("/rules")
@login_required
def rules():
    return render_template("rules.html", E=engine)


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, msg="Your role does not have access to this page."), 403


@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, msg="That page or record does not exist."), 404


@app.errorhandler(400)
def bad_request(e):
    return render_template("error.html", code=400, msg=getattr(e, "description", "Bad request.")), 400


# ------------------------------------------------------------------ init / seed
def init_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        import seed
        seed.run(db)
    db.commit()
    db.close()


init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", host="127.0.0.1", port=5000)
