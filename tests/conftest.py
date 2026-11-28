import pytest
from cryptography.fernet import Fernet

from app import create_app
from app.config import Config
from app.extensions import db


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-secret"
    ENCRYPTION_KEY = Fernet.generate_key().decode()
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {}
    WTF_CSRF_ENABLED = False


@pytest.fixture
def app():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def register(client, username="ela", password="CorrectHorse!42", confirm=None):
    return client.post(
        "/register",
        data={"username": username, "password": password, "confirm": confirm or password},
        follow_redirects=True,
    )


def login(client, username="ela", password="CorrectHorse!42"):
    return client.post(
        "/login", data={"username": username, "password": password}, follow_redirects=True
    )


def logout(client):
    return client.post("/logout", follow_redirects=True)
