"""
IDE Safe Python Code Runner.
Executes user-submitted Python snippets in an isolated subprocess with:
- Strict timeout (default 5 seconds)
- Output size cap (32 KB)
- Isolated Python mode (-I) so user site-packages/env secrets are not exposed
"""

import os
import subprocess
import sys
import tempfile
import time
from typing import Dict, Any


MAX_OUTPUT_CHARS = 32 * 1024


def run_python_snippet(source_code: str, stdin_data: str = "", timeout_seconds: int = 5) -> Dict[str, Any]:
    start = time.perf_counter()
    tmp_path = None
    effective_stdin = stdin_data if stdin_data else ("1\n" * 20)
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", encoding="utf-8", delete=False
        ) as tmp:
            tmp.write(source_code)
            tmp_path = tmp.name

        env = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONIOENCODING": "utf-8",
            "PYTHONNOUSERSITE": "1",
        }
        if os.name == "nt":
            env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")

        proc = subprocess.run(
            [sys.executable, "-I", tmp_path],
            input=effective_stdin,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env=env,
        )
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "success": proc.returncode == 0,
            "stdout": proc.stdout[:MAX_OUTPUT_CHARS],
            "stderr": proc.stderr[:MAX_OUTPUT_CHARS],
            "exit_code": proc.returncode,
            "duration_ms": duration_ms,
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as exc:
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "success": False,
            "stdout": (exc.stdout or "")[:MAX_OUTPUT_CHARS] if isinstance(exc.stdout, str) else "",
            "stderr": f"Execution timed out after {timeout_seconds} seconds.",
            "exit_code": -1,
            "duration_ms": duration_ms,
            "timed_out": True,
        }
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
