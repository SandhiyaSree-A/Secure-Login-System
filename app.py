from flask import Flask, render_template, request, redirect, session, flash, jsonify
from flask_bcrypt import Bcrypt
import sqlite3
import re
from datetime import datetime

app = Flask(__name__)
app.secret_key = "super_secret_key_change_in_production"

bcrypt = Bcrypt(app)

DATABASE = "database.db"


# ── Validation helpers ────────────────────────────────────────────────────────

def validate_email(email: str) -> tuple[bool, str]:
    """Return (ok, message)."""
    email = email.strip()
    if not email:
        return False, "Email is required."
    pattern = r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$'
    if not re.match(pattern, email):
        return False, "Please enter a valid email address (e.g. user@example.com)."
    if len(email) > 254:
        return False, "Email address is too long."
    return True, "Valid email."


def validate_password(password: str) -> tuple[bool, str]:
    """Return (ok, message) with a descriptive reason on failure."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one digit."
    if not re.search(r'[!@#$%^&*()\-_=+\[\]{};:\'",.<>?/\\|`~]', password):
        return False, "Password must contain at least one special character."
    return True, "Strong password."


def password_strength_score(password: str) -> int:
    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if re.search(r"[A-Z]", password):
        score += 1
    if re.search(r"[a-z]", password):
        score += 1
    if re.search(r"[0-9]", password):
        score += 1
    if re.search(r'[!@#$%^&*()\-_=+]', password):
        score += 1
    return score


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route('/')
def home():
    return redirect('/login')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip()
        password = request.form.get('password', '')

        # --- email validation ---
        email_ok, email_msg = validate_email(email)
        if not email_ok:
            flash(email_msg, 'error')
            return redirect('/register')

        # --- password validation ---
        pw_ok, pw_msg = validate_password(password)
        if not pw_ok:
            flash(pw_msg, 'error')
            return redirect('/register')

        hashed = bcrypt.generate_password_hash(password).decode('utf-8')

        conn   = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute(
                "INSERT INTO users(username, email, password) VALUES(?,?,?)",
                (username, email, hashed)
            )
            conn.commit()
            flash("Registration successful! You can now log in.", 'success')
            return redirect('/login')
        except Exception:
            flash("Username or email already exists.", 'error')
        finally:
            conn.close()

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        conn   = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username=?", (username,))
        user = cursor.fetchone()

        if not user:
            flash("Invalid username or password.", 'error')
            cursor.execute(
                "INSERT INTO login_logs(username,status) VALUES(?,?)",
                (username, "FAILED")
            )
            conn.commit()
            conn.close()
            return redirect('/login')

        if user['account_locked'] == 1:
            flash("Your account is locked after too many failed attempts. Contact support.", 'error')
            conn.close()
            return redirect('/login')

        if bcrypt.check_password_hash(user['password'], password):
            cursor.execute(
                "UPDATE users SET failed_attempts=0 WHERE id=?", (user['id'],)
            )
            cursor.execute(
                "INSERT INTO login_logs(username,status) VALUES(?,?)",
                (username, "SUCCESS")
            )
            conn.commit()
            session['user'] = username
            session['user_id'] = user['id']
            conn.close()
            return redirect('/dashboard')
        else:
            attempts = user['failed_attempts'] + 1
            if attempts >= 5:
                cursor.execute(
                    "UPDATE users SET account_locked=1 WHERE id=?", (user['id'],)
                )
                flash("Too many failed attempts. Your account has been locked.", 'error')
            else:
                remaining = 5 - attempts
                flash(f"Invalid username or password. {remaining} attempt(s) remaining.", 'error')
            cursor.execute(
                "UPDATE users SET failed_attempts=? WHERE id=?", (attempts, user['id'])
            )
            cursor.execute(
                "INSERT INTO login_logs(username,status) VALUES(?,?)",
                (username, "FAILED")
            )
            conn.commit()
            conn.close()

    return render_template('login.html')


@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect('/login')

    conn   = get_db()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT * FROM login_logs WHERE username=? ORDER BY id DESC LIMIT 10",
        (session['user'],)
    )
    logs = cursor.fetchall()

    # Stats for the summary cards
    cursor.execute(
        "SELECT COUNT(*) as total FROM login_logs WHERE username=?",
        (session['user'],)
    )
    total_logins = cursor.fetchone()['total']

    cursor.execute(
        "SELECT COUNT(*) as failed FROM login_logs WHERE username=? AND status='FAILED'",
        (session['user'],)
    )
    failed_logins = cursor.fetchone()['failed']

    cursor.execute(
        "SELECT email FROM users WHERE username=?",
        (session['user'],)
    )
    user_row = cursor.fetchone()
    user_email = user_row['email'] if user_row else 'N/A'

    conn.close()

    return render_template(
        'dashboard.html',
        user=session['user'],
        user_email=user_email,
        logs=logs,
        total_logins=total_logins,
        failed_logins=failed_logins,
        successful_logins=total_logins - failed_logins,
    )


@app.route('/logout')
def logout():
    session.pop('user', None)
    session.pop('user_id', None)
    flash("You have been logged out successfully.", 'success')
    return redirect('/login')


if __name__ == '__main__':
    app.run(debug=True)
