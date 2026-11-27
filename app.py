"""Flask app for a small factory, using SQLite locally and PostgreSQL on Vercel."""
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from functools import wraps
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from threading import Lock

from flask import Flask, flash, redirect, render_template, request, send_from_directory, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # PostgreSQL driver is only required for a hosted deployment.
    psycopg = None
    dict_row = None

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("FACTORY_DB_PATH", ROOT / "factory.db"))
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]
IS_VERCEL = os.environ.get("VERCEL") == "1"
app = Flask(__name__)
SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "")
BOOTSTRAP_TOKEN = os.environ.get("BOOTSTRAP_TOKEN", "")
if IS_VERCEL and (len(SECRET_KEY) < 32 or not DATABASE_URL):
    raise RuntimeError("Vercel deployment requires FLASK_SECRET_KEY (32+ chars) and DATABASE_URL.")
if DATABASE_URL and psycopg is None:
    raise RuntimeError("Install psycopg to use DATABASE_URL.")
app.secret_key = SECRET_KEY or secrets.token_urlsafe(32)
_DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=IS_VERCEL or os.environ.get("COOKIE_SECURE") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    SESSION_REFRESH_EACH_REQUEST=False,
    MAX_CONTENT_LENGTH=16 * 1024,
)
_database_initialized = False
_initialization_lock = Lock()


@contextmanager
def db():
    if DATABASE_URL:
        options = {"row_factory": dict_row, "connect_timeout": 5}
        if IS_VERCEL:
            options["sslmode"] = "require"
        raw = psycopg.connect(DATABASE_URL, **options)
        con = PostgresAdapter(raw)
    else:
        raw = sqlite3.connect(DB_PATH, timeout=10)
        raw.row_factory = sqlite3.Row
        raw.execute("PRAGMA foreign_keys = ON")
        con = raw
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


class PostgresAdapter:
    """Keep the existing parameterized SQL calls usable with psycopg."""
    def __init__(self, connection):
        self.connection = connection

    def execute(self, statement, parameters=()):
        return self.connection.execute(statement.replace("?", "%s"), parameters)

    def commit(self):
        self.connection.commit()

    def rollback(self):
        self.connection.rollback()

    def close(self):
        self.connection.close()


def init_db():
    if not DATABASE_URL:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db() as con:
        schema = [
            "CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','salesman','production')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
            "CREATE TABLE IF NOT EXISTS app_sessions(sid TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS signup_requests(id INTEGER PRIMARY KEY, username TEXT NOT NULL, password_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')), requested_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, decided_at TEXT, decided_by INTEGER REFERENCES users(id), assigned_role TEXT)",
            "CREATE UNIQUE INDEX IF NOT EXISTS pending_signup_username_idx ON signup_requests(username) WHERE status='pending'",
            "CREATE TABLE IF NOT EXISTS auth_limits(bucket TEXT PRIMARY KEY, attempts INTEGER NOT NULL, reset_at INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('raw','packaging')), unit TEXT NOT NULL, rate_paise INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, pack_g INTEGER NOT NULL, sell_paise INTEGER NOT NULL, gst_percent INTEGER NOT NULL, expected_yield INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS bom(product_id INTEGER NOT NULL REFERENCES products(id), item_id INTEGER NOT NULL REFERENCES items(id), qty TEXT NOT NULL, unit TEXT NOT NULL, PRIMARY KEY(product_id,item_id))",
            "CREATE TABLE IF NOT EXISTS stock_ledger(id INTEGER PRIMARY KEY, item_id INTEGER REFERENCES items(id), product_id INTEGER REFERENCES products(id), qty TEXT NOT NULL, source_type TEXT NOT NULL, source_id TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
            "CREATE TABLE IF NOT EXISTS production_runs(id INTEGER PRIMARY KEY, product_id INTEGER NOT NULL REFERENCES products(id), batch_count INTEGER NOT NULL, actual_output INTEGER NOT NULL, damaged_units INTEGER NOT NULL, cartons_used INTEGER NOT NULL, labour_paise INTEGER NOT NULL, utilities_paise INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
            "CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, state TEXT NOT NULL, gstin TEXT NOT NULL DEFAULT '')",
            "CREATE TABLE IF NOT EXISTS app_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)",
            "CREATE INDEX IF NOT EXISTS ledger_item_idx ON stock_ledger(item_id)",
            "CREATE INDEX IF NOT EXISTS ledger_product_idx ON stock_ledger(product_id)",
        ]
        if DATABASE_URL:
            schema = [statement.replace("INTEGER PRIMARY KEY", "SERIAL PRIMARY KEY")
                      .replace("reset_at INTEGER NOT NULL", "reset_at BIGINT NOT NULL")
                      .replace("expires_at INTEGER NOT NULL", "expires_at BIGINT NOT NULL")
                      .replace("created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP", "created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP")
                      .replace("requested_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP", "requested_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP")
                      .replace("decided_at TEXT", "decided_at TIMESTAMPTZ") for statement in schema]
        for statement in schema:
            con.execute(statement)


def insert_id(con, statement, parameters):
    if DATABASE_URL:
        return con.execute(statement + " RETURNING id", parameters).fetchone()["id"]
    return con.execute(statement, parameters).lastrowid


def database_integrity_error():
    return psycopg.IntegrityError if DATABASE_URL else sqlite3.IntegrityError


def get_setting(con, key, default=""):
    """Read a persisted application setting, returning default if unset."""
    row = con.execute("SELECT value FROM app_settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(con, key, value):
    """Insert or update a persisted application setting."""
    con.execute(
        "INSERT INTO app_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


@app.before_request
def initialize_database():
    global _database_initialized
    if request.endpoint == "stylesheet":
        return None
    with _initialization_lock:
        if _database_initialized:
            return None
        try:
            init_db()
            _database_initialized = True
        except Exception as exc:
            app.logger.error("Database initialization failed (%s)", type(exc).__name__)
            return render_template("error.html", message="The application database is unavailable. Check the deployment's DATABASE_URL configuration."), 503
    return None


def csrf_token_value():
    token = session.get("_csrf_token")
    issued_at = session.get("_csrf_issued_at", 0)
    if not token or time.time() - issued_at > 7200:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
        session["_csrf_issued_at"] = int(time.time())
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": csrf_token_value}


@app.before_request
def validate_csrf_token():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected, supplied = session.get("_csrf_token", ""), request.form.get("csrf_token", "")
        issued_at = session.get("_csrf_issued_at", 0)
        if not expected or not supplied or time.time() - issued_at > 7200 or not hmac.compare_digest(expected, supplied):
            return render_template("error.html", message="This form expired or could not be verified. Reload the page and try again."), 400
    return None


@app.after_request
def set_security_headers(response):
    if IS_VERCEL:
        return response
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'")
    response.headers["Cache-Control"] = "no-store"
    if IS_VERCEL or request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.errorhandler(413)
def request_too_large(_error):
    return render_template("error.html", message="The submitted request is too large."), 413


@app.errorhandler(ValueError)
@app.errorhandler(InvalidOperation)
def invalid_input(_error):
    return render_template("error.html", message="Some submitted values are invalid. Go back, correct them, and try again."), 400


def client_ip_key():
    # Vercel documents that it overwrites X-Forwarded-For with the actual client IP.
    ip = request.headers.get("x-forwarded-for", "").split(",", 1)[0].strip() if IS_VERCEL else (request.remote_addr or "local")
    return hmac.new(app.secret_key.encode(), ip.encode(), hashlib.sha256).hexdigest()


def rate_limited(con, bucket, limit, window_seconds):
    now = int(datetime.now(timezone.utc).timestamp())
    con.execute("DELETE FROM auth_limits WHERE reset_at < ?", (now - 86400,))
    con.execute("DELETE FROM app_sessions WHERE expires_at < ?", (now,))
    con.execute("INSERT INTO auth_limits(bucket,attempts,reset_at) VALUES(?,1,?) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN auth_limits.reset_at<=? THEN 1 ELSE auth_limits.attempts+1 END, reset_at=CASE WHEN auth_limits.reset_at<=? THEN excluded.reset_at ELSE auth_limits.reset_at END", (bucket, now + window_seconds, now, now))
    row = con.execute("SELECT attempts,reset_at FROM auth_limits WHERE bucket=?", (bucket,)).fetchone()
    return row["attempts"] > limit


def clear_rate_limits(con, *buckets):
    for bucket in buckets:
        con.execute("DELETE FROM auth_limits WHERE bucket=?", (bucket,))


def valid_credentials(username, password):
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", username)) and 12 <= len(password) <= 128 and not password.isnumeric()


def decimal_value(value):
    parsed = Decimal(value)
    if not parsed.is_finite() or abs(parsed) > Decimal("1000000000"):
        raise ValueError("Numeric value is outside the accepted range")
    return parsed


def integer_value(value, minimum=0, maximum=1_000_000_000):
    parsed = int(value)
    if parsed < minimum or parsed > maximum:
        raise ValueError("Integer is outside the accepted range")
    return parsed


@app.get("/style.css")
def stylesheet():
    return send_from_directory(ROOT / "public", "style.css", max_age=3600)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        sid = session.get("sid")
        if not sid:
            return redirect(url_for("login"))
        with db() as con:
            active = con.execute("SELECT u.id,u.username,u.role,s.expires_at FROM app_sessions s JOIN users u ON u.id=s.user_id WHERE s.sid=?", (sid,)).fetchone()
            if not active or active["expires_at"] <= int(time.time()):
                con.execute("DELETE FROM app_sessions WHERE sid=?", (sid,))
                session.clear()
                return redirect(url_for("login"))
            session.update(user_id=active["id"], username=active["username"], role=active["role"])
        return view(*args, **kwargs)
    return wrapped


def roles_required(*roles):
    def decorate(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if session.get("role") not in roles:
                return render_template("error.html", message="Your account does not have permission to do that."), 403
            return view(*args, **kwargs)
        return wrapped
    return decorate


def ledger_balance(con, field, identifier):
    if field not in {"item_id", "product_id"}:
        raise ValueError("Unsupported ledger dimension")
    values = con.execute(f"SELECT qty FROM stock_ledger WHERE {field}=?", (identifier,)).fetchall()
    return sum((Decimal(row["qty"]) for row in values), Decimal("0"))


@app.route("/setup", methods=["GET", "POST"])
def setup():
    with db() as con:
        if get_setting(con, "setup_enabled", "1") != "1":
            return redirect(url_for("login"))
        if request.method == "POST":
            username, password = request.form.get("username", "").strip().lower(), request.form.get("password", "")
            supplied_token = request.form.get("bootstrap_token", "")
            if IS_VERCEL and rate_limited(con, f"setup-ip:{client_ip_key()}", 5, 3600):
                flash("Too many setup attempts. Please wait before trying again.", "error")
            elif IS_VERCEL and (len(BOOTSTRAP_TOKEN) < 32 or not supplied_token or not hmac.compare_digest(supplied_token, BOOTSTRAP_TOKEN)):
                flash("The owner setup key is incorrect.", "error")
            elif not valid_credentials(username, password):
                flash("Use a 3–64 character username (letters, digits, dot, dash or underscore) and a 12–128 character password.", "error")
            else:
                try:
                    con.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,'admin')", (username, generate_password_hash(password)))
                    flash("Admin account created. Sign in to continue.", "success")
                    return redirect(url_for("login"))
                except database_integrity_error():
                    flash("An account already uses that username.", "error")
    return render_template("auth.html", mode="setup", require_bootstrap_token=IS_VERCEL, bootstrap_configured=len(BOOTSTRAP_TOKEN) >= 32)


@app.route("/login", methods=["GET", "POST"])
def login():
    with db() as con:
        if not con.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return redirect(url_for("setup"))
        if request.method == "POST":
            username, password = request.form.get("username", "").strip().lower(), request.form.get("password", "")
            ip_bucket = f"login-ip:{client_ip_key()}"
            user_bucket = f"login-user:{hmac.new(app.secret_key.encode(), username.encode(), hashlib.sha256).hexdigest()}"
            blocked = rate_limited(con, ip_bucket, 30, 900) or rate_limited(con, user_bucket, 8, 900)
            user = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            # Reject overlong inputs instead of truncating: truncation would let
            # an attacker authenticate with a valid password plus any suffix.
            password_hash = user["password_hash"] if user else _DUMMY_PASSWORD_HASH
            password_ok = len(password) <= 128 and check_password_hash(password_hash, password)
            if not blocked and user and password_ok:
                clear_rate_limits(con, ip_bucket, user_bucket)
                sid = secrets.token_urlsafe(32)
                expires_at = int(time.time()) + int(app.permanent_session_lifetime.total_seconds())
                con.execute("INSERT INTO app_sessions(sid,user_id,expires_at) VALUES(?,?,?)", (sid, user["id"], expires_at))
                session.clear()
                session.update(sid=sid, user_id=user["id"], username=user["username"], role=user["role"])
                session.permanent = True
                return redirect(url_for("dashboard"))
            flash("Sign-in failed. Check your details or wait before trying again.", "error")
    return render_template("auth.html", mode="login")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username, password = request.form.get("username", "").strip().lower(), request.form.get("password", "")
        with db() as con:
            blocked = rate_limited(con, f"signup-ip:{client_ip_key()}", 5, 3600)
        if blocked:
            flash("Too many signup attempts. Please wait before trying again.", "error")
        elif not valid_credentials(username, password):
            flash("Use a 3–64 character username (letters, digits, dot, dash or underscore) and a 12–128 character password.", "error")
        else:
            password_hash = generate_password_hash(password)
            try:
                with db() as con:
                    existing = con.execute("SELECT 1 FROM users WHERE username=? UNION ALL SELECT 1 FROM signup_requests WHERE username=? AND status='pending' LIMIT 1", (username, username)).fetchone()
                    if not existing:
                        con.execute("INSERT INTO signup_requests(username,password_hash) VALUES(?,?)", (username, password_hash))
            except database_integrity_error():
                pass
            flash("If the details are eligible, an admin will review the signup request.", "success")
            return redirect(url_for("login"))
    return render_template("auth.html", mode="signup")


@app.post("/logout")
def logout():
    sid = session.get("sid")
    if sid:
        with db() as con:
            con.execute("DELETE FROM app_sessions WHERE sid=?", (sid,))
    session.clear()
    return redirect(url_for("login"))


@app.post("/signup-requests/<int:request_id>")
@roles_required("admin")
def decide_signup(request_id):
    decision, role = request.form.get("decision"), request.form.get("role")
    try:
        with db() as con:
            pending = con.execute("SELECT * FROM signup_requests WHERE id=? AND status='pending'", (request_id,)).fetchone()
            if not pending:
                flash("That signup request is no longer pending.", "error")
                return redirect(url_for("dashboard"))
            if decision == "approve" and role in ("admin", "salesman", "production"):
                con.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)", (pending["username"], pending["password_hash"], role))
                con.execute("UPDATE signup_requests SET status='approved',assigned_role=?,password_hash='',decided_at=CURRENT_TIMESTAMP,decided_by=? WHERE id=? AND status='pending'", (role, session["user_id"], request_id))
                flash(f"Approved {pending['username']} as {role}.", "success")
            elif decision == "reject":
                con.execute("UPDATE signup_requests SET status='rejected',password_hash='',decided_at=CURRENT_TIMESTAMP,decided_by=? WHERE id=? AND status='pending'", (session["user_id"], request_id))
                flash("Signup request rejected.", "success")
            else:
                flash("Choose a valid role to approve the request.", "error")
    except database_integrity_error():
        flash("An account already uses that username.", "error")
    return redirect(url_for("dashboard"))


@app.get("/")
@login_required
def dashboard():
    with db() as con:
        materials = []
        for item in con.execute("SELECT * FROM items ORDER BY name"):
            materials.append({**dict(item), "balance": ledger_balance(con, "item_id", item["id"])})
        products = []
        for product in con.execute("SELECT * FROM products ORDER BY name"):
            products.append({**dict(product), "id": product["id"], "balance": ledger_balance(con, "product_id", product["id"])})
        runs = con.execute("SELECT r.*,p.name product FROM production_runs r JOIN products p ON p.id=r.product_id ORDER BY r.id DESC LIMIT 5").fetchall()
        items = [dict(row) for row in con.execute("SELECT * FROM items ORDER BY name")]
        product_options = [dict(row) for row in con.execute("SELECT * FROM products ORDER BY name")]
        users = con.execute("SELECT username,role FROM users ORDER BY username").fetchall() if session["role"] == "admin" else []
        signup_requests = con.execute("SELECT id,username,requested_at FROM signup_requests WHERE status='pending' ORDER BY requested_at").fetchall() if session["role"] == "admin" else []
        setup_enabled = get_setting(con, "setup_enabled", "1") == "1" if session["role"] == "admin" else False
    return render_template("index.html", materials=materials, finished=products, runs=runs, items=items, products=product_options,
                           bom_items=items, bom_products=product_options, role=session["role"], username=session["username"], users=users, signup_requests=signup_requests, setup_enabled=setup_enabled)


@app.post("/settings/setup-key")
@roles_required("admin")
def toggle_setup_key():
    """Allow an admin to enable or disable the /setup owner key route."""
    enabled = "1" if request.form.get("enabled") == "1" else "0"
    with db() as con:
        set_setting(con, "setup_enabled", enabled)
    flash("Owner setup key is now active." if enabled == "1" else "Owner setup key has been turned off.", "success")
    return redirect(url_for("dashboard"))


@app.post("/item")
@roles_required("admin")
def add_item():
    name, kind, unit = request.form["name"].strip(), request.form["kind"], request.form["unit"].strip()
    opening = decimal_value(request.form.get("opening", "0"))
    rate = int((decimal_value(request.form.get("rate", "0")) * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    if not name or kind not in ("raw", "packaging") or not unit or opening < 0 or rate < 0:
        flash("Enter valid item details.", "error")
        return redirect(url_for("dashboard"))
    try:
        with db() as con:
            item_id = insert_id(con, "INSERT INTO items(name,kind,unit,rate_paise) VALUES(?,?,?,?)", (name, kind, unit, rate))
            if opening:
                con.execute("INSERT INTO stock_ledger(item_id,qty,source_type,source_id,note) VALUES(?,?,'opening',?,'Opening balance entered during setup')", (item_id, str(opening), f"opening-item-{item_id}"))
        flash("Item created; opening stock recorded.", "success")
    except database_integrity_error():
        flash("An item with that name already exists.", "error")
    return redirect(url_for("dashboard"))


@app.post("/product")
@roles_required("admin")
def add_product():
    name = request.form["name"].strip()
    pack_g, expected = integer_value(request.form["pack_g"], 1), integer_value(request.form["expected_yield"], 1)
    price = int((decimal_value(request.form["price"]) * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    gst, opening = integer_value(request.form["gst"]), integer_value(request.form.get("opening", "0"))
    if not name or min(pack_g, expected) <= 0 or min(price, gst, opening) < 0 or gst > 100:
        flash("Enter valid product details.", "error")
        return redirect(url_for("dashboard"))
    try:
        with db() as con:
            product_id = insert_id(con, "INSERT INTO products(name,pack_g,sell_paise,gst_percent,expected_yield) VALUES(?,?,?,?,?)", (name, pack_g, price, gst, expected))
            if opening:
                con.execute("INSERT INTO stock_ledger(product_id,qty,source_type,source_id,note) VALUES(?,?,'opening',?,'Opening finished goods entered during setup')", (product_id, str(opening), f"opening-product-{product_id}"))
        flash("Product created.", "success")
    except database_integrity_error():
        flash("A product with that name already exists.", "error")
    return redirect(url_for("dashboard"))


@app.post("/bom")
@roles_required("admin")
def add_bom_line():
    product_id, item_id = integer_value(request.form["product_id"], 1), integer_value(request.form["item_id"], 1)
    qty, unit = decimal_value(request.form["qty"]), request.form["unit"].strip()
    if qty <= 0 or not unit:
        flash("Enter a positive recipe quantity and unit.", "error")
        return redirect(url_for("dashboard"))
    try:
        with db() as con:
            con.execute("INSERT INTO bom(product_id,item_id,qty,unit) VALUES(?,?,?,?)", (product_id, item_id, str(qty), unit))
        flash("Recipe line added.", "success")
    except database_integrity_error():
        flash("Check the selected product/material; duplicate recipe lines are not allowed.", "error")
    return redirect(url_for("dashboard"))


@app.post("/purchase")
@roles_required("admin")
def purchase():
    item_id, qty = integer_value(request.form["item_id"], 1), decimal_value(request.form["qty"])
    rate = int((decimal_value(request.form["rate"]) * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    with db() as con:
        item = con.execute("SELECT name FROM items WHERE id=?", (item_id,)).fetchone()
        if not item or qty <= 0 or rate < 0:
            flash("Enter a valid purchase quantity and rate.", "error")
            return redirect(url_for("dashboard"))
        movement = insert_id(con, "INSERT INTO stock_ledger(item_id,qty,source_type,source_id,note) VALUES(?,?,'purchase',?,'Purchase receipt')", (item_id, str(qty), f"purchase-{secrets.token_hex(8)}"))
        con.execute("UPDATE items SET rate_paise=? WHERE id=?", (rate, item_id))
    flash(f"Purchase recorded (movement {movement}).", "success")
    return redirect(url_for("dashboard"))


@app.post("/production")
@roles_required("admin", "production")
def production():
    product_id, batches, output = integer_value(request.form["product_id"], 1), integer_value(request.form["batches"], 1), integer_value(request.form["output"], 1)
    damaged, cartons = integer_value(request.form["damaged"]), integer_value(request.form["cartons"])
    labour = int((decimal_value(request.form["labour"]) * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    utilities = int((decimal_value(request.form["utilities"]) * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    with db() as con:
        product = con.execute("SELECT * FROM products WHERE id=?", (product_id,)).fetchone()
        bom = con.execute("SELECT b.*,i.name FROM bom b JOIN items i ON i.id=b.item_id WHERE b.product_id=? ORDER BY b.item_id", (product_id,)).fetchall()
        if not product or not bom or min(batches, output) <= 0 or min(damaged, cartons, labour, utilities) < 0:
            flash("Choose a product with a recipe and enter valid run details.", "error")
            return redirect(url_for("dashboard"))
        if DATABASE_URL:
            for line in bom:
                con.execute("SELECT id FROM items WHERE id=? FOR UPDATE", (line["item_id"],)).fetchone()
        else:
            con.execute("BEGIN IMMEDIATE")
        actuals = []
        for line in bom:
            key = f"actual_{line['item_id']}"
            used = decimal_value(request.form[key]) if request.form.get(key, "").strip() else Decimal(line["qty"]) * batches
            if used < 0 or used > ledger_balance(con, "item_id", line["item_id"]):
                flash(f"Not enough {line['name']} in stock for this run.", "error")
                return redirect(url_for("dashboard"))
            actuals.append((line, used))
        run_id = insert_id(con, "INSERT INTO production_runs(product_id,batch_count,actual_output,damaged_units,cartons_used,labour_paise,utilities_paise) VALUES(?,?,?,?,?,?,?)", (product_id, batches, output, damaged, cartons, labour, utilities))
        for line, used in actuals:
            con.execute("INSERT INTO stock_ledger(item_id,qty,source_type,source_id,note) VALUES(?,?,'production_issue',?,?)", (line["item_id"], str(-used), str(run_id), f"Issued to production run {run_id}"))
        con.execute("INSERT INTO stock_ledger(product_id,qty,source_type,source_id,note) VALUES(?,?,'production_output',?,?)", (product_id, str(output), str(run_id), f"Good packets from run {run_id}"))
    flash(f"Production run {run_id} recorded; stock ledger updated.", "success")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
