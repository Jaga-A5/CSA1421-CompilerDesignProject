"""Security helpers: JWT authentication, decorators, and path/filename sanitization."""

import os
import re
from datetime import datetime, timedelta, timezone
from functools import wraps
import jwt
from flask import current_app, request, jsonify
from ..extensions import db
from ..models.user import User


SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    exp = now + timedelta(hours=current_app.config.get("JWT_EXPIRATION_HOURS", 24))
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "iat": now,
        "exp": exp,
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET_KEY"], algorithm="HS256")


def decode_access_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, current_app.config["JWT_SECRET_KEY"], algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


def _extract_token() -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    return request.cookies.get("vulnx_token")


def get_current_user() -> User | None:
    if hasattr(request, "_current_user"):
        return request._current_user
    token = _extract_token()
    if not token:
        request._current_user = None
        return None
    payload = decode_access_token(token)
    if not payload or "sub" not in payload:
        request._current_user = None
        return None
    user = db.session.get(User, int(payload["sub"]))
    request._current_user = user if (user and user.is_active) else None
    return request._current_user


def auth_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            return jsonify({"success": False, "error": "Authentication required."}), 401
        return fn(*args, **kwargs)
    return wrapper


def auth_optional(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        get_current_user()
        return fn(*args, **kwargs)
    return wrapper


def sanitize_filename(filename: str | None, default: str = "untitled.py") -> str:
    if not filename:
        return default
    base = os.path.basename(filename.strip())
    cleaned = SAFE_FILENAME_RE.sub("_", base)
    return cleaned or default


def is_safe_path(base_dir: str, target_path: str) -> bool:
    abs_base = os.path.abspath(base_dir)
    abs_target = os.path.abspath(target_path)
    return os.path.commonpath([abs_base, abs_target]) == abs_base
