import os
import re
import sqlite3
from functools import wraps
from pathlib import Path

import pyotp
from flask import (
    Flask, flash, redirect, render_template, request, session, url_for
)
from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

BASE_DIR = Path(__file__).resolve().parent
DATABASE = Path(os.environ.get("DATABASE_PATH", BASE_DIR / "users.db"))

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "dev-only-change-this-secret-key"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=1800,
)
bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://",
)


def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    with get_db() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                totp_secret TEXT,
                two_factor_enabled INTEGER NOT NULL DEFAULT 0
            )
        """)
        connection.commit()


def valid_username(username):
    return bool(re.fullmatch(r"[A-Za-z0-9_]{3,30}", username or ""))


def valid_password(password):
    # Minimum 8 characters; require letters and digits.
    return (
        isinstance(password, str)
        and len(password) >= 8
        and len(password) <= 128
        and re.search(r"[A-Za-z]", password)
        and re.search(r"\d", password)
    )


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to view that page.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped_view


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not valid_username(username):
            flash("Username must be 3–30 characters and use only letters, numbers or underscores.", "danger")
            return render_template("register.html")
        if not valid_password(password):
            flash("Password must be 8–128 characters and contain at least one letter and one number.", "danger")
            return render_template("register.html")

        password_hash = bcrypt.generate_password_hash(password).decode("utf-8")
        try:
            # Parameterized query prevents SQL injection.
            with get_db() as connection:
                connection.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, password_hash),
                )
                connection.commit()
        except sqlite3.IntegrityError:
            flash("That username is already registered.", "danger")
            return render_template("register.html")

        flash("Account created. You can now log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        code = request.form.get("code", "").strip()

        with get_db() as connection:
            # Parameterized query prevents SQL injection.
            user = connection.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,),
            ).fetchone()

        if user is None or not bcrypt.check_password_hash(user["password_hash"], password):
            flash("Invalid username or password.", "danger")
            return render_template("login.html")

        if user["two_factor_enabled"]:
            if not code or not pyotp.TOTP(user["totp_secret"]).verify(code, valid_window=1):
                flash("Enter a valid authenticator code to continue.", "danger")
                return render_template("login.html", two_factor_required=True)

        # Clear any old session data before establishing the authenticated session.
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session.permanent = True
        flash("You are now logged in.", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", username=session.get("username"))


@app.route("/enable-2fa", methods=["GET", "POST"])
@login_required
def enable_2fa():
    with get_db() as connection:
        user = connection.execute(
            "SELECT * FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()

    if user["two_factor_enabled"]:
        flash("Two-factor authentication is already enabled.", "info")
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        secret = session.get("pending_totp_secret")
        code = request.form.get("code", "").strip()
        if secret and pyotp.TOTP(secret).verify(code, valid_window=1):
            with get_db() as connection:
                connection.execute(
                    "UPDATE users SET totp_secret = ?, two_factor_enabled = 1 WHERE id = ?",
                    (secret, session["user_id"]),
                )
                connection.commit()
            session.pop("pending_totp_secret", None)
            flash("Two-factor authentication enabled.", "success")
            return redirect(url_for("dashboard"))
        flash("That code is not valid. Try again.", "danger")

    secret = session.get("pending_totp_secret")
    if not secret:
        secret = pyotp.random_base32()
        session["pending_totp_secret"] = secret

    provisioning_uri = pyotp.TOTP(secret).provisioning_uri(
        name=session.get("username"),
        issuer_name="Secure Login System",
    )
    return render_template(
        "enable_2fa.html",
        secret=secret,
        provisioning_uri=provisioning_uri,
    )


@app.route("/disable-2fa", methods=["POST"])
@login_required
def disable_2fa():
    code = request.form.get("code", "").strip()
    with get_db() as connection:
        user = connection.execute(
            "SELECT * FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()

        if not user["two_factor_enabled"] or not pyotp.TOTP(user["totp_secret"]).verify(code, valid_window=1):
            flash("Two-factor authentication code is incorrect.", "danger")
            return redirect(url_for("dashboard"))

        connection.execute(
            "UPDATE users SET totp_secret = NULL, two_factor_enabled = 0 WHERE id = ?",
            (session["user_id"],),
        )
        connection.commit()

    flash("Two-factor authentication disabled.", "success")
    return redirect(url_for("dashboard"))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


@app.errorhandler(429)
def too_many_requests(error):
    return render_template("error.html", message="Too many attempts. Please wait a minute and try again."), 429


@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", message="The request could not be processed. Refresh the page and try again."), 400


init_db()

if __name__ == "__main__":
    # Debug is off by default. Do not expose Flask's development server to the internet.
    app.run(host="127.0.0.1", port=5000, debug=False)
