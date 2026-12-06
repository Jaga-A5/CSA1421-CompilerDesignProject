"""
Phase 13: Safe Public GitHub Repository Scanner.
- Validates https://github.com/<owner>/<repo> format.
- Downloads repository archive with strict timeout and byte-size cap.
- Enforces zip-slip path traversal protection and file count/size limits.
- Never executes repository code.
"""

import io
import os
import re
import zipfile
from typing import List, Dict, Tuple
import requests


GITHUB_REPO_RE = re.compile(
    r"^https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)


def parse_github_url(repo_url: str) -> Tuple[str, str]:
    match = GITHUB_REPO_RE.match((repo_url or "").strip())
    if not match:
        raise ValueError("Invalid GitHub URL. Expected format: https://github.com/<owner>/<repo>")
    return match.group(1), match.group(2)


def fetch_python_files_from_github(
    repo_url: str,
    max_files: int = 50,
    max_repo_bytes: int = 10 * 1024 * 1024,
    max_file_bytes: int = 512 * 1024,
    timeout_seconds: int = 20,
) -> List[Dict[str, str]]:
    owner, repo = parse_github_url(repo_url)
    zip_url = f"https://api.github.com/repos/{owner}/{repo}/zipball"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "VulnX-2.0-SAST"}

    resp = requests.get(zip_url, headers=headers, timeout=timeout_seconds, stream=True)
    if resp.status_code == 404:
        raise ValueError("GitHub repository not found or is private.")
    if resp.status_code == 403:
        raise ValueError("GitHub API rate limit reached. Please try again later.")
    resp.raise_for_status()

    buf = io.BytesIO()
    downloaded = 0
    for chunk in resp.iter_content(chunk_size=65536):
        downloaded += len(chunk)
        if downloaded > max_repo_bytes:
            raise ValueError(f"Repository archive exceeds maximum allowed size ({max_repo_bytes // (1024 * 1024)} MB).")
        buf.write(chunk)

    buf.seek(0)
    python_files: List[Dict[str, str]] = []

    with zipfile.ZipFile(buf, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            # Zip-slip / path traversal protection
            norm_path = os.path.normpath(info.filename).replace("\\", "/")
            if norm_path.startswith("/") or ".." in norm_path.split("/"):
                continue
            if not norm_path.endswith(".py"):
                continue
            if info.file_size > max_file_bytes or info.file_size == 0:
                continue

            # Strip leading archive root folder "<owner>-<repo>-<sha>/"
            parts = norm_path.split("/", 1)
            rel_path = parts[1] if len(parts) > 1 else norm_path

            with zf.open(info, "r") as member:
                raw = member.read(max_file_bytes + 1)
                if len(raw) > max_file_bytes or b"\x00" in raw:
                    continue
                try:
                    content = raw.decode("utf-8")
                except UnicodeDecodeError:
                    continue

            python_files.append({
                "file_name": os.path.basename(rel_path),
                "file_path": rel_path,
                "source_code": content,
            })
            if len(python_files) >= max_files:
                break

    if not python_files:
        raise ValueError("No scannable Python (.py) files found in the repository.")

    return python_files
