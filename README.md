# 🔐 Melia — Password Generator & Encrypted Vault

A full-stack web application built with **Flask** and **MySQL** that generates
cryptographically secure passwords, scores their strength, checks them against
known data breaches, and stores them in a personal **encrypted vault**.

![Generator](docs/screenshots/generator.png)

| Vault                                | Login                                |
| ------------------------------------ | ------------------------------------ |
| ![Vault](docs/screenshots/vault.png) | ![Login](docs/screenshots/login.png) |

## ✨ Features

- **Secure password generator** — uses the Web Crypto API (`crypto.getRandomValues`)
  with rejection sampling (no modulo bias) and a Fisher–Yates shuffle. Options for
  length (8–64), character sets and avoiding look-alike characters.
- **Strength meter** — entropy estimate in bits, estimated offline crack time,
  penalties for common passwords, repeats and sequences, plus improvement tips.
- **Data-breach check** — queries the [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords)
  range API using _k-anonymity_: only the first 5 characters of the SHA-1 hash leave the browser.
- **User accounts** — registration and login with **scrypt-hashed** master passwords (Flask-Login).
- **Encrypted vault** — saved passwords are encrypted with **Fernet (AES + HMAC)** before
  they reach the database; decrypted only on demand (Show / Copy) via a CSRF-protected endpoint.
- **Full CRUD** — add, view, search, edit and delete entries; each user can only access their own data.
- **Security hardening** — CSRF protection on every form, Content-Security-Policy and other
  security headers, open-redirect protection, secrets loaded from environment variables,
  clipboard auto-clear and auto re-masking of revealed passwords.
- **Optional voice feedback** — reads the strength result aloud (Web Speech API).
- **Responsive glassmorphism UI** — works on desktop and mobile.
- **Automated tests** — pytest suite (auth, encryption, access control) running on GitHub Actions.

## 🛠️ Tech Stack

| Layer           | Technology                                                                      |
| --------------- | ------------------------------------------------------------------------------- |
| Backend         | Python 3, Flask (application factory + blueprints)                              |
| Database        | MySQL (via SQLAlchemy ORM + PyMySQL)                                            |
| Auth & security | Flask-Login, Flask-WTF (CSRF), Werkzeug scrypt hashing, `cryptography` (Fernet) |
| Frontend        | HTML5, Jinja2, CSS3 (glassmorphism), vanilla JavaScript                         |
| Testing / CI    | pytest, GitHub Actions                                                          |

## 📁 Project Structure

```
melia-password-manager/
├── app/
│   ├── __init__.py        # create_app(), security headers, CLI commands
│   ├── config.py          # configuration from environment variables
│   ├── extensions.py      # db, login manager, CSRF
│   ├── models.py          # User, VaultEntry
│   ├── crypto.py          # Fernet encrypt / decrypt helpers
│   ├── auth.py            # register / login / logout
│   ├── vault.py           # vault CRUD + reveal endpoint
│   ├── main.py            # generator page
│   ├── templates/         # Jinja2 templates
│   └── static/            # css, js, images
├── tests/                 # pytest suite
├── schema.sql             # MySQL schema (optional, see below)
├── run.py                 # entry point
├── requirements.txt
└── .env.example
```

## 🚀 Getting Started

### 1. Clone and install

```bash
git clone https://github.com/Elanur-20/melia-password-manager.git
cd melia-password-manager
python -m venv .venv
# Windows:  .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Create the MySQL database

```sql
CREATE DATABASE melia CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

### 3. Configure environment variables

```bash
cp .env.example .env           # Windows: copy .env.example .env
python -c "import secrets; from cryptography.fernet import Fernet; print('SECRET_KEY=' + secrets.token_hex(32)); print('ENCRYPTION_KEY=' + Fernet.generate_key().decode())"    # prints SECRET_KEY and ENCRYPTION_KEY
```

Paste the two keys and your MySQL credentials into `.env`.

> ⚠️ Keep `ENCRYPTION_KEY` safe and never change it after saving passwords —
> entries encrypted with the old key cannot be decrypted with a new one.

### 4. Create the tables and run

```bash
flask --app run init-db
python run.py
```

Open <http://127.0.0.1:5000>.

> No MySQL? Set `DATABASE_URL=sqlite:///melia.db` in `.env` to try it with SQLite.

### Run the tests

```bash
pytest -v
```

## 🔒 Security Design

| Data                 | How it is protected                                                      |
| -------------------- | ------------------------------------------------------------------------ |
| Master password      | Never stored; only a salted **scrypt** hash                              |
| Saved site passwords | Encrypted with **Fernet** (AES-128-CBC + HMAC-SHA256) using a server key |
| Generated passwords  | Created in the browser; never sent to the server unless you save them    |
| Breach check         | k-anonymity — only a 5-character hash prefix is sent to HIBP             |
| Sessions & forms     | HttpOnly / SameSite cookies, CSRF tokens, CSP headers                    |

**Known limitation:** the vault key lives on the server, so whoever controls the server
and its `.env` could decrypt the vault. A production password manager would derive the key
from each user's master password on the client (zero-knowledge design) — see the roadmap.

## 🗺️ Roadmap

- [ ] Two-factor authentication (TOTP, e.g. Google Authenticator)
- [ ] Zero-knowledge encryption (key derived from master password in the browser)
- [ ] Login rate limiting / account lockout (Flask-Limiter)
- [ ] Encrypted export & import (CSV / JSON)
- [ ] Password age reminders and reuse detection across the vault
- [ ] Docker Compose setup (app + MySQL) and cloud deployment
- [ ] Turkish / English language switch

## 👥 Authors

- **Elanur Ayşe Büyükgöz** — [GitHub](https://github.com/Elanur-20) · [LinkedIn](https://www.linkedin.com/in/elanur-ayşe-b-1764b8251)
- **Melisa Aracı** — [GitHub](https://github.com/melisa-araci)
