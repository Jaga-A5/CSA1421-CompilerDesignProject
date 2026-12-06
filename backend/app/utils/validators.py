"""Input validation utilities for source code, file uploads, and auth."""

import re
from typing import Tuple

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,50}$")
ALLOWED_EXTENSIONS = {".py", ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".java"}


def validate_username(username: str | None) -> Tuple[bool, str]:
    if not username or not isinstance(username, str):
        return False, "Username is required."
    if not USERNAME_RE.match(username.strip()):
        return False, "Username must be 3-50 characters (letters, numbers, _, ., -)."
    return True, ""


def validate_email(email: str | None) -> Tuple[bool, str]:
    if not email or not isinstance(email, str):
        return False, "Email is required."
    if not EMAIL_RE.match(email.strip()):
        return False, "Invalid email address."
    return True, ""


def validate_source_code(code: str | None, max_bytes: int = 512 * 1024) -> Tuple[bool, str]:
    if code is None or not isinstance(code, str) or not code.strip():
        return False, "Source code must be a non-empty string."
    if "\x00" in code:
        return False, "Source code contains invalid null bytes."
    if len(code.encode("utf-8", errors="ignore")) > max_bytes:
        return False, f"Source code exceeds maximum allowed size ({max_bytes // 1024} KB)."
    return True, ""


def validate_uploaded_file(file_storage, max_bytes: int = 512 * 1024) -> Tuple[bool, str, str]:
    if not file_storage or not file_storage.filename:
        return False, "No file provided.", ""
    filename = file_storage.filename
    dot_idx = filename.rfind(".")
    ext = filename[dot_idx:].lower() if dot_idx != -1 else ""
    if ext not in ALLOWED_EXTENSIONS:
        return False, "Supported file types: .py, .c, .cpp, .cc, .h, .hpp, .java", ""
    raw_bytes = file_storage.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        return False, f"Uploaded file exceeds maximum size ({max_bytes // 1024} KB).", ""
    if b"\x00" in raw_bytes:
        return False, "Uploaded file appears to be binary, not valid Python source.", ""
    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return False, "Uploaded file must be UTF-8 encoded.", ""
    if not content.strip():
        return False, "Uploaded file is empty.", ""
    return True, "", content
