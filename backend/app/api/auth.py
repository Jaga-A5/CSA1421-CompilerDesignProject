"""Authentication REST API endpoints."""

from flask import Blueprint, request, jsonify, current_app
from ..extensions import db, limiter
from ..models.user import User
from ..utils.security import create_access_token, auth_required, get_current_user
from ..utils.validators import validate_username, validate_email

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@auth_bp.route("/register", methods=["POST"])
@limiter.limit("20 per hour")
def register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    ok, msg = validate_username(username)
    if not ok:
        return jsonify({"success": False, "error": msg}), 400
    ok, msg = validate_email(email)
    if not ok:
        return jsonify({"success": False, "error": msg}), 400

    if User.query.filter((User.username == username) | (User.email == email)).first():
        return jsonify({"success": False, "error": "Username or email already registered."}), 409

    user = User(username=username, email=email)
    try:
        user.set_password(password)
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400

    db.session.add(user)
    db.session.commit()

    token = create_access_token(user)
    resp = jsonify({"success": True, "user": user.to_dict(), "token": token})
    resp.set_cookie(
        "vulnx_token",
        token,
        httponly=True,
        samesite="Lax",
        secure=current_app.config.get("SESSION_COOKIE_SECURE", False),
        max_age=current_app.config.get("JWT_EXPIRATION_HOURS", 24) * 3600,
    )
    return resp, 201


@auth_bp.route("/login", methods=["POST"])
@limiter.limit("30 per hour")
def login():
    data = request.get_json(silent=True) or {}
    identifier = (data.get("username") or data.get("email") or "").strip()
    password = data.get("password") or ""

    if not identifier or not password:
        return jsonify({"success": False, "error": "Username/email and password are required."}), 400

    user = User.query.filter(
        (User.username == identifier) | (User.email == identifier.lower())
    ).first()

    if not user or not user.check_password(password):
        return jsonify({"success": False, "error": "Invalid credentials."}), 401

    token = create_access_token(user)
    resp = jsonify({"success": True, "user": user.to_dict(), "token": token})
    resp.set_cookie(
        "vulnx_token",
        token,
        httponly=True,
        samesite="Lax",
        secure=current_app.config.get("SESSION_COOKIE_SECURE", False),
        max_age=current_app.config.get("JWT_EXPIRATION_HOURS", 24) * 3600,
    )
    return resp, 200


@auth_bp.route("/logout", methods=["POST"])
def logout():
    resp = jsonify({"success": True, "message": "Logged out."})
    resp.delete_cookie("vulnx_token")
    return resp, 200


@auth_bp.route("/me", methods=["GET"])
@auth_required
def me():
    user = get_current_user()
    return jsonify({"success": True, "user": user.to_dict()}), 200
