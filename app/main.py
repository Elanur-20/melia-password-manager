from flask import Blueprint, render_template

bp = Blueprint("main", __name__)


@bp.get("/")
def index():
    """Public page: password generator, strength meter and breach check."""
    return render_template("index.html")
