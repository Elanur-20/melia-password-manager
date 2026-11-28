import re
from urllib.parse import urlsplit

from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from .extensions import db
from .models import User

bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,50}$")
MIN_MASTER_PASSWORD = 8


def _safe_next(target: str | None) -> str | None:
    """Only allow redirects to relative paths on this site (prevents open redirects)."""
    if not target:
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
        return None
    return target


@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("vault.index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        error = None
        if not USERNAME_RE.match(username):
            error = "Username must be 3–50 characters (letters, numbers, . _ -)."
        elif len(password) < MIN_MASTER_PASSWORD:
            error = f"Master password must be at least {MIN_MASTER_PASSWORD} characters."
        elif password != confirm:
            error = "Passwords do not match."
        elif db.session.execute(db.select(User).filter_by(username=username)).scalar():
            error = "This username is already taken."

        if error:
            flash(error, "error")
            return render_template("register.html", username=username), 400

        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        session.clear()
        login_user(user)
        flash("Welcome to Melia! Your vault is ready.", "success")
        return redirect(url_for("vault.index"))

    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("vault.index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.session.execute(db.select(User).filter_by(username=username)).scalar()

        if user is None or not user.check_password(password):
            # Same message for both cases so usernames cannot be enumerated.
            flash("Invalid username or password.", "error")
            return render_template("login.html", username=username), 401

        next_url = _safe_next(request.args.get("next"))
        session.clear()
        login_user(user, remember=bool(request.form.get("remember")))
        return redirect(next_url or url_for("vault.index"))

    return render_template("login.html")


@bp.post("/logout")
@login_required
def logout():
    logout_user()
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("main.index"))
