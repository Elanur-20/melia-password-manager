from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from .crypto import decrypt, encrypt
from .extensions import db
from .models import VaultEntry

bp = Blueprint("vault", __name__, url_prefix="/vault")

MAX_FIELD = 255


@bp.before_request
@login_required
def require_login():
    """Every vault route needs an authenticated user."""


def _own_entry_or_404(entry_id: int) -> VaultEntry:
    """Return the entry only if it belongs to the current user."""
    entry = db.session.get(VaultEntry, entry_id)
    if entry is None or entry.user_id != current_user.id:
        abort(404)
    return entry


def _read_form():
    site = request.form.get("site", "").strip()
    username = request.form.get("username", "").strip() or None
    password = request.form.get("password", "")
    error = None
    if not site:
        error = "Site is required."
    elif len(site) > MAX_FIELD or (username and len(username) > MAX_FIELD):
        error = f"Site and username must be at most {MAX_FIELD} characters."
    elif len(password) > 1024:
        error = "Password is too long."
    return site, username, password, error


@bp.get("/")
def index():
    entries = db.session.execute(
        db.select(VaultEntry)
        .filter_by(user_id=current_user.id)
        .order_by(VaultEntry.site, VaultEntry.id)
    ).scalars().all()
    return render_template("vault.html", entries=entries)


@bp.post("/add")
def add():
    site, username, password, error = _read_form()
    if not error and not password:
        error = "Password is required."
    if error:
        flash(error, "error")
        return redirect(url_for(".index"))

    entry = VaultEntry(
        user_id=current_user.id,
        site=site,
        username=username,
        encrypted_password=encrypt(password),
    )
    db.session.add(entry)
    db.session.commit()
    flash(f"Saved password for {site}.", "success")
    return redirect(url_for(".index"))


@bp.route("/<int:entry_id>/edit", methods=["GET", "POST"])
def edit(entry_id):
    entry = _own_entry_or_404(entry_id)

    if request.method == "POST":
        site, username, password, error = _read_form()
        if error:
            flash(error, "error")
            return render_template("edit.html", entry=entry), 400
        entry.site = site
        entry.username = username
        if password:  # empty field = keep the current password
            entry.encrypted_password = encrypt(password)
        db.session.commit()
        flash(f"Updated {site}.", "success")
        return redirect(url_for(".index"))

    return render_template("edit.html", entry=entry)


@bp.post("/<int:entry_id>/delete")
def delete(entry_id):
    entry = _own_entry_or_404(entry_id)
    site = entry.site
    db.session.delete(entry)
    db.session.commit()
    flash(f"Deleted {site}.", "info")
    return redirect(url_for(".index"))


@bp.post("/<int:entry_id>/reveal")
def reveal(entry_id):
    """Decrypt one password on demand (called by JS, protected by CSRF token)."""
    entry = _own_entry_or_404(entry_id)
    response = jsonify(password=decrypt(entry.encrypted_password))
    response.headers["Cache-Control"] = "no-store"
    return response
