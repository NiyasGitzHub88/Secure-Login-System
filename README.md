# Secure Login System

A beginner-friendly secure login web application built with Python and Flask.

## Features

- User registration and login
- Password hashing with **bcrypt** (passwords are never stored as plain text)
- Username and password input validation
- SQLite database with parameterized SQL queries to help prevent SQL injection
- Protected dashboard using Flask sessions
- Logout clears the session
- CSRF protection on forms using Flask-WTF
- Basic rate limits on registration and login
- Optional two-factor authentication (TOTP) using an authenticator app

## Requirements

- Python 3.9 or newer
- pip

## Project structure

```text
secure-login-system/
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── register.html
│   ├── login.html
│   ├── dashboard.html
│   ├── enable_2fa.html
│   └── error.html
├── static/
│   └── style.css
└── tests/
    └── test_app.py
```

## Install and run on Windows

Open Command Prompt or PowerShell in the project folder.

```bash
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r requirements.txt
py app.py
```

On macOS/Linux, use:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

## How to use

1. Select **Register** and create a username and password.
2. Password must be 8–128 characters and include at least one letter and one number.
3. Log in using the same credentials.
4. The dashboard is only available after login.
5. Use **Log out** to clear the login session.
6. Optional: open **Set up / view 2FA setup** from the dashboard. Add the displayed secret to an authenticator app, then enter the current six-digit code to enable 2FA. On later logins, enter the authenticator code in the login form.

## Run automated tests

Install dependencies, then run:

```bash
py -m pytest -v
```

The tests check successful registration/login, password hashing, weak-password rejection, dashboard access control, logout, and duplicate usernames.

## Security notes

- Passwords are hashed using bcrypt.
- SQL statements use placeholders (`?`) rather than joining user input into SQL strings.
- CSRF protection is enabled for form submissions.
- Login and registration endpoints have basic rate limits.
- Flask sessions are signed and configured with HttpOnly and SameSite cookie settings.
- For a real deployment, set a long random `SECRET_KEY` environment variable, set `COOKIE_SECURE=1` behind HTTPS, use a production WSGI server, and configure a persistent rate-limit backend.
- The built-in Flask development server is for local testing only.
- This is an educational project, not a security-audited production authentication service.

## Environment variables

- `SECRET_KEY`: random secret used to sign sessions. Change this before deployment.
- `DATABASE_PATH`: optional path for the SQLite database.
- `COOKIE_SECURE=1`: marks the session cookie Secure (use only with HTTPS).

Example in PowerShell:

```powershell
$env:SECRET_KEY = "replace-with-a-long-random-secret"
$env:COOKIE_SECURE = "1"
```

Do not commit real secrets, user databases, or authenticator secrets to GitHub.
