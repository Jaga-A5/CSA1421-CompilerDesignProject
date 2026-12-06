"""Labelled vulnerable Python test cases for SAST evaluation."""

VULNERABLE_SAMPLES = [
    ("sqli_concat", 'def f(cursor, u):\n    q = "SELECT * FROM t WHERE a=\'" + u + "\'"\n    cursor.execute(q)\n', "SQL Injection"),
    ("cmdi_os_system", 'import os\ndef f(cmd):\n    os.system("ls " + cmd)\n', "Command Injection"),
    ("cmdi_subprocess_shell", 'import subprocess\ndef f(c):\n    subprocess.run(c, shell=True)\n', "Command Injection"),
    ("xss_template_string", 'from flask import render_template_string\ndef f(name):\n    return render_template_string("<h1>" + name + "</h1>")\n', "Cross-Site Scripting (XSS)"),
    ("hardcoded_secret", 'api_key = "sk-live-9876543210abcdef"\n', "Hardcoded Credentials"),
    ("deser_pickle", 'import pickle\ndef f(raw):\n    return pickle.loads(raw)\n', "Insecure Deserialization"),
    ("deser_yaml", 'import yaml\ndef f(raw):\n    return yaml.load(raw)\n', "Insecure Deserialization"),
    ("path_traversal", 'def f(name):\n    return open("../../etc/" + name).read()\n', "Path Traversal"),
    ("unsafe_tempfile", 'import tempfile\ndef f():\n    return tempfile.mktemp()\n', "Unsafe File Handling"),
    ("weak_crypto_md5", 'import hashlib\ndef f(d):\n    return hashlib.md5(d).hexdigest()\n', "Weak Cryptographic Practices"),
    ("dynamic_eval", 'def f(expr):\n    return eval(expr)\n', "Unsafe Dynamic Code Execution"),
    ("insecure_random", 'import random\ndef f():\n    return random.random()\n', "Insecure Random Number Generation"),
    ("unsafe_input", 'def f():\n    return input("prompt")\n', "Unsafe Input Handling"),
    ("insecure_net_verify", 'import requests\ndef f():\n    return requests.get("https://example.com", verify=False)\n', "Insecure Network Communication"),
]
