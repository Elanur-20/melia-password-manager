"""Melia Password Manager — Flask application factory."""
import click
from cryptography.fernet import Fernet
from flask import Flask, render_template

from .config import Config
from .extensions import csrf, db, login_manager


def create_app(config_object=Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object)
    _check_secrets(app)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please log in to open your vault."
    login_manager.login_message_category = "info"

    from .models import User

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    from .auth import bp as auth_bp
    from .main import bp as main_bp
    from .vault import bp as vault_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(vault_bp)

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("404.html"), 404

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "connect-src 'self' https://api.pwnedpasswords.com; frame-ancestors 'none'",
        )
        return response

    @app.cli.command("init-db")
    def init_db():
        """Create the database tables."""
        db.create_all()
        click.echo("Database tables created.")

    @app.cli.command("gen-keys")
    def gen_keys():
        """Print fresh SECRET_KEY and ENCRYPTION_KEY values for your .env file."""
        import secrets

        click.echo(f"SECRET_KEY={secrets.token_hex(32)}")
        click.echo(f"ENCRYPTION_KEY={Fernet.generate_key().decode()}")

    return app


def _check_secrets(app: Flask) -> None:
    """Fail fast with a helpful message instead of running with missing keys."""
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError("SECRET_KEY is not set. Copy .env.example to .env and fill it in.")
    key = app.config.get("ENCRYPTION_KEY")
    if not key:
        raise RuntimeError(
            "ENCRYPTION_KEY is not set. Run `flask --app run gen-keys` and put the value in .env."
        )
    try:
        Fernet(key.encode() if isinstance(key, str) else key)
    except ValueError as exc:
        raise RuntimeError("ENCRYPTION_KEY is not a valid Fernet key.") from exc
