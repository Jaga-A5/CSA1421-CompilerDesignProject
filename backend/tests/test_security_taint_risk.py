"""Phase 6-8 tests: 12 SAST rule categories, false-positive reduction, taint analysis, and risk scoring."""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.app.compiler.parser import PythonParser
from backend.app.compiler.taint_engine import TaintAnalyzer
from backend.app.security.engine import SecurityEngine


VULN_SAMPLE = '''
import os, pickle, yaml, hashlib, random, subprocess, tempfile, requests
from flask import request, render_template_string

def handle():
    user = request.args.get("q")
    q = "SELECT * FROM users WHERE name = '" + user + "'"
    cursor.execute(q)
    os.system("ls " + user)
    subprocess.run("echo " + user, shell=True)
    password = "SuperSecretPassword123"
    data = pickle.loads(user)
    cfg = yaml.load(user)
    open("../../etc/" + user).read()
    tmp = tempfile.mktemp()
    h = hashlib.md5(user.encode()).hexdigest()
    res = eval(user)
    tok = random.random()
    raw = input("Enter: ")
    r = requests.get("http://example.com/api", verify=False)
    return render_template_string("<h1>" + user + "</h1>")
'''


SAFE_SAMPLE = '''
import hashlib, secrets, subprocess, yaml, requests, shlex

def safe_handler(cursor, uid, raw_yaml, filename):
    cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))
    cfg = yaml.load(raw_yaml, Loader=yaml.SafeLoader)
    subprocess.run(["ls", "-l"], shell=False, check=True)
    digest = hashlib.sha256(b"data").hexdigest()
    token = secrets.token_hex(16)
    resp = requests.get("https://example.com/api", verify=True, timeout=5)
    safe_cmd = shlex.quote(filename)
    return digest, token, cfg, resp, safe_cmd
'''


def test_all_12_vulnerability_categories_detected():
    parsed = PythonParser().parse(VULN_SAMPLE)
    assert parsed["is_valid"] is True
    flows = TaintAnalyzer().analyze(parsed["tree"])
    result = SecurityEngine().scan(VULN_SAMPLE, parsed["tree"], flows, "vuln_sample.py")

    detected_types = {f["type"] for f in result["findings"]}
    expected = {
        "SQL Injection",
        "Command Injection",
        "Cross-Site Scripting (XSS)",
        "Hardcoded Credentials",
        "Insecure Deserialization",
        "Path Traversal",
        "Unsafe File Handling",
        "Weak Cryptographic Practices",
        "Unsafe Dynamic Code Execution",
        "Insecure Random Number Generation",
        "Unsafe Input Handling",
        "Insecure Network Communication",
    }
    assert expected.issubset(detected_types), f"Missing: {expected - detected_types}"
    assert result["security_score"] < 40
    assert result["risk_level"] == "Critical"


def test_taint_flow_source_to_sink_and_sanitizer():
    code = '''
def bad(cursor):
    u = input("name: ")
    q = "SELECT * FROM t WHERE x = '" + u + "'"
    cursor.execute(q)

def good(cursor):
    import shlex, os
    u = input("file: ")
    safe_u = shlex.quote(u)
    os.system("ls " + safe_u)
'''
    parsed = PythonParser().parse(code)
    flows = TaintAnalyzer().analyze(parsed["tree"])
    assert len(flows) == 1
    flow = flows[0]
    assert flow["vuln_type"] == "SQL Injection"
    stages = [h["stage"] for h in flow["trace"]]
    assert stages[0] == "SOURCE"
    assert "VARIABLE" in stages
    assert "TRANSFORMATION" in stages
    assert stages[-1] == "SINK"


def test_false_positive_reduction_on_safe_code():
    parsed = PythonParser().parse(SAFE_SAMPLE)
    flows = TaintAnalyzer().analyze(parsed["tree"])
    result = SecurityEngine().scan(SAFE_SAMPLE, parsed["tree"], flows, "safe.py")
    assert result["summary"]["total"] == 0
    assert result["security_score"] == 100.0
    assert result["risk_level"] == "Low"
