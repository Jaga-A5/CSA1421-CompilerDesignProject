"""Tests for C, C++, and Java multi-language compiler & SAST support + Base64 WAF bypass."""

import base64
import os
import sys
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.app import create_app
from backend.app.extensions import db
from backend.app.compiler.multilang import detect_language


@pytest.fixture
def client():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        yield app.test_client()
        db.session.remove()
        db.drop_all()


def test_language_detection():
    assert detect_language("#include <stdio.h>\nint main() { printf(\"hi\"); }", "test.c") == "c"
    assert detect_language("#include <iostream>\nusing namespace std;\nint main(){}", "") == "cpp"
    assert detect_language("public class App { public static void main(String[] args) {} }", "") == "java"
    assert detect_language("def hello():\n    return 1\n", "") == "python"


def test_c_and_java_scan_and_base64_payload(client):
    c_code = """
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char** argv) {
    char buf[64];
    char* input = getenv("USER_CMD");
    strcpy(buf, input);
    system(input);
    return 0;
}
"""
    b64_c = base64.b64encode(c_code.encode("utf-8")).decode("ascii")
    res_c = client.post("/api/scan", json={"code_b64": b64_c, "file_name": "demo.c", "language": "auto"})
    assert res_c.status_code == 201
    data_c = res_c.get_json()
    assert data_c["scan"]["language"] == "c"
    assert data_c["compiler"]["lexical"]["stats"]["total_tokens"] > 10
    assert len(data_c["vulnerabilities"]) >= 2
    assert len(data_c["taint_flows"]) >= 1

    java_code = """
import java.sql.*;
public class Login {
    public void run(String user) throws Exception {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM users WHERE name = '" + user + "'");
    }
}
"""
    res_j = client.post("/api/scan", json={"code": java_code, "file_name": "Login.java"})
    assert res_j.status_code == 201
    data_j = res_j.get_json()
    assert data_j["scan"]["language"] == "java"
    assert any(v["type"] == "SQL Injection" for v in data_j["vulnerabilities"])
