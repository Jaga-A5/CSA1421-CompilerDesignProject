"""Labelled secure Python test cases (false-positive checks) for SAST evaluation."""

SECURE_SAMPLES = [
    ("sqli_parameterized", 'def f(cursor, uid):\n    cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'),
    ("cmdi_safe_list", 'import subprocess\ndef f(path):\n    subprocess.run(["ls", path], shell=False, check=True)\n'),
    ("deser_yaml_safe", 'import yaml\ndef f(raw):\n    return yaml.load(raw, Loader=yaml.SafeLoader)\n'),
    ("deser_json", 'import json\ndef f(raw):\n    return json.loads(raw)\n'),
    ("strong_crypto_sha256", 'import hashlib\ndef f(d):\n    return hashlib.sha256(d).hexdigest()\n'),
    ("secure_random_secrets", 'import secrets\ndef f():\n    return secrets.token_hex(16)\n'),
    ("safe_literal_eval", 'import ast\ndef f(s):\n    return ast.literal_eval(s)\n'),
    ("https_verified", 'import requests\ndef f():\n    return requests.get("https://example.com", verify=True, timeout=5)\n'),
    ("placeholder_env", 'import os\napi_key = os.getenv("API_KEY")\n'),
    ("sanitized_taint", 'import shlex, os\ndef f():\n    u = "test"\n    s = shlex.quote(u)\n    return s\n'),
]
