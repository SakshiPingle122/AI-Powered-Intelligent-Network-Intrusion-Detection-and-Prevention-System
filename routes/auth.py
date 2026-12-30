"""Authentication blueprint: secure login, session management, CSRF helper, and logout."""

from __future__ import annotations

import hmac
import secrets
from functools import wraps
from typing import Any, Callable

from flask import (
    Blueprint,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from database.database import execute_query, fetch_one, record_audit_log

auth_bp = Blueprint("auth", __name__)


def get_csrf_token() -> str:
    """Return or generate a per-session CSRF token."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def verify_csrf_token(submitted_token: str | None) -> bool:
    """Validate submitted CSRF token against session token using constant-time compare."""
    expected = session.get("csrf_token", "")
    if not expected or not submitted_token:
        return False
    return hmac.compare_digest(str(expected), str(submitted_token))


def login_required(view_func: Callable[..., Any]) -> Callable[..., Any]:
    """Protect routes so only authenticated users can access them."""

    @wraps(view_func)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            flash("Please log in to access the AI-IDS/IPS Security Console.", "warning")
            return redirect(url_for("auth.login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped


def admin_required(view_func: Callable[..., Any]) -> Callable[..., Any]:
    """Restrict sensitive actions to administrator accounts."""

    @wraps(view_func)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("auth.login"))
        if session.get("role") != "admin":
            if request.path.startswith("/api/"):
                return jsonify({"error": "Administrator privileges required"}), 403
            flash("Administrator privileges are required for this action.", "danger")
            return redirect(url_for("dashboard.index"))
        return view_func(*args, **kwargs)

    return wrapped


def validate_csrf_request() -> bool:
    """Check CSRF token from form body or X-CSRF-Token header (bypassed only in TESTING when explicitly disabled)."""
    if current_app.config.get("WTF_CSRF_ENABLED", True) is False:
        return True
    token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not token and request.is_json:
        payload = request.get_json(silent=True) or {}
        token = payload.get("csrf_token")
    return verify_csrf_token(token)


@auth_bp.route("/login", methods=["GET", "POST"])
def login() -> Any:
    """Render login page and authenticate administrator credentials."""
    if "user_id" in session:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        if not validate_csrf_request():
            flash("Session security token mismatch. Please try logging in again.", "danger")
            return render_template("login.html"), 400

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        client_ip = request.remote_addr or "127.0.0.1"

        if not username or not password or len(username) > 64:
            flash("Please provide a valid username and password.", "danger")
            return render_template("login.html"), 400

        db_path = current_app.config.get("DATABASE_PATH")
        user = fetch_one(
            "SELECT id, username, password_hash, role, is_active FROM users WHERE username = ?",
            (username,),
            db_path=db_path,
        )

        if not user or not user["is_active"] or not check_password_hash(user["password_hash"], password):
            record_audit_log(
                username=username or "unknown",
                action="LOGIN_FAILED",
                target_type="auth",
                target_id=username or "unknown",
                details="Invalid username or password attempt",
                ip_address=client_ip,
                db_path=db_path,
            )
            flash("Invalid credentials or disabled account.", "danger")
            return render_template("login.html"), 401

        # Regenerate session cleanly to prevent session fixation
        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        get_csrf_token()

        execute_query(
            "UPDATE users SET last_login_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?",
            (user["id"],),
            db_path=db_path,
        )
        record_audit_log(
            username=user["username"],
            user_id=user["id"],
            action="LOGIN_SUCCESS",
            target_type="auth",
            target_id=str(user["id"]),
            details="Administrator authenticated successfully",
            ip_address=client_ip,
            db_path=db_path,
        )

        next_url = request.args.get("next") or request.form.get("next") or ""
        # Prevent open redirect: only allow local relative paths
        if next_url.startswith("/") and not next_url.startswith("//"):
            return redirect(next_url)
        return redirect(url_for("dashboard.index"))

    return render_template("login.html")


@auth_bp.route("/logout", methods=["POST", "GET"])
def logout() -> Any:
    """Clear user session and record logout in audit logs."""
    username = session.get("username")
    user_id = session.get("user_id")
    db_path = current_app.config.get("DATABASE_PATH")
    if username:
        record_audit_log(
            username=username,
            user_id=user_id,
            action="LOGOUT",
            target_type="auth",
            target_id=str(user_id or ""),
            details="User logged out of security dashboard",
            ip_address=request.remote_addr or "127.0.0.1",
            db_path=db_path,
        )
    session.clear()
    flash("You have been securely logged out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/account/change-password", methods=["POST"])
@login_required
def change_password() -> Any:
    """Update authenticated user's password after verifying current password."""
    if not validate_csrf_request():
        flash("Invalid security token.", "danger")
        return redirect(url_for("dashboard.settings"))

    current_password = request.form.get("current_password") or ""
    new_password = request.form.get("new_password") or ""
    confirm_password = request.form.get("confirm_password") or ""

    if len(new_password) < 8:
        flash("New password must be at least 8 characters long.", "danger")
        return redirect(url_for("dashboard.settings"))
    if new_password != confirm_password:
        flash("New password and confirmation do not match.", "danger")
        return redirect(url_for("dashboard.settings"))

    db_path = current_app.config.get("DATABASE_PATH")
    user_id = session["user_id"]
    user = fetch_one(
        "SELECT id, username, password_hash FROM users WHERE id = ?",
        (user_id,),
        db_path=db_path,
    )
    if not user or not check_password_hash(user["password_hash"], current_password):
        flash("Current password is incorrect.", "danger")
        return redirect(url_for("dashboard.settings"))

    new_hash = generate_password_hash(new_password)
    execute_query(
        "UPDATE users SET password_hash = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?",
        (new_hash, user_id),
        db_path=db_path,
    )
    record_audit_log(
        username=user["username"],
        user_id=user_id,
        action="PASSWORD_CHANGED",
        target_type="user",
        target_id=str(user_id),
        details="Administrator updated account password",
        ip_address=request.remote_addr or "127.0.0.1",
        db_path=db_path,
    )
    flash("Password updated successfully.", "success")
    return redirect(url_for("dashboard.settings"))
