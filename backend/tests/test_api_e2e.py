"""Phase 9-13 End-to-End API Integration Tests."""

import io
import os
import sys
import zipfile
from unittest.mock import patch, MagicMock
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.app import create_app
from backend.app.extensions import db


@pytest.fixture
def client(tmp_path):
    app = create_app("testing")
    app.config["GENERATED_REPORTS_DIR"] = str(tmp_path / "reports")
    with app.app_context():
        db.create_all()
        yield app.test_client()
        db.session.remove()
        db.drop_all()


SAMPLE_VULN_CODE = '''import hashlib
def run(user):
    password = "HardcodedPassword123"
    h = hashlib.md5(user.encode()).hexdigest()
    return eval(user)
'''


def test_scan_ast_findings_ai_reports_and_dashboard(client):
    # 1. Scan snippet
    res = client.post("/api/scan", json={"code": SAMPLE_VULN_CODE, "file_name": "demo.py"})
    assert res.status_code == 201
    data = res.get_json()
    assert data["success"] is True
    scan_id = data["scan"]["id"]
    assert data["compiler"]["lexical"]["stats"]["total_tokens"] > 0
    assert data["compiler"]["syntax"]["is_valid"] is True
    assert len(data["vulnerabilities"]) >= 3
    assert "safe_code" in data and "hashlib.sha256" in data["safe_code"]

    # 2. Fetch AST
    ast_res = client.get(f"/api/scan/{scan_id}/ast")
    assert ast_res.status_code == 200
    assert ast_res.get_json()["ast_data"]["tree"]["node_type"] == "Module"

    # 3. Fetch finding & accept recommendation
    finding_id = data["vulnerabilities"][0]["id"]
    f_res = client.get(f"/api/findings/{finding_id}")
    assert f_res.status_code == 200
    rec_id = f_res.get_json()["finding"]["recommendations"][0]["id"]
    patch_res = client.patch(f"/api/recommendations/{rec_id}", json={"status": "accepted"})
    assert patch_res.status_code == 200
    assert patch_res.get_json()["recommendation"]["status"] == "accepted"

    # 4. AI explain & fix suggestion (graceful fallback)
    exp_res = client.post("/api/ai/explain", json={"finding_id": finding_id, "question": "How to fix?"})
    assert exp_res.status_code == 200
    assert exp_res.get_json()["explanation"]

    fix_res = client.post("/api/ai/fix-suggestion", json={"finding_id": finding_id, "code": SAMPLE_VULN_CODE})
    assert fix_res.status_code == 200
    assert fix_res.get_json()["suggestion"]["syntax_valid"] is True

    # 5. JSON & PDF Reports
    json_rep = client.get(f"/api/reports/{scan_id}?format=json")
    assert json_rep.status_code == 200
    assert json_rep.get_json()["report"]["scan_id"] == scan_id

    pdf_rep = client.get(f"/api/reports/{scan_id}?format=pdf")
    assert pdf_rep.status_code == 200
    assert pdf_rep.data.startswith(b"%PDF-")

    # 6. History & Dashboard
    hist = client.get("/api/history")
    assert hist.status_code == 200
    assert len(hist.get_json()["scans"]) == 1

    dash = client.get("/api/dashboard")
    assert dash.status_code == 200
    assert dash.get_json()["dashboard"]["total_scans"] == 1


def test_file_upload_and_ide_code_runner(client):
    # Upload .py file
    data = {"file": (io.BytesIO(b"x = 10\nprint(x * 2)\n"), "calc.py")}
    up_res = client.post("/api/scan", data=data, content_type="multipart/form-data")
    assert up_res.status_code == 201
    assert up_res.get_json()["scan"]["scan_type"] == "upload"

    # Run code in IDE runner
    run_res = client.post("/api/compiler/run", json={"code": "print('Hello VulnX IDE', 2 + 3)"})
    assert run_res.status_code == 200
    exe = run_res.get_json()["execution"]
    assert exe["success"] is True
    assert "Hello VulnX IDE 5" in exe["stdout"]


def test_github_scan_validation_and_mocked_archive(client):
    bad = client.post("/api/github/scan", json={"repo_url": "https://evil.com/not-github"})
    assert bad.status_code == 400

    # Build in-memory zipball
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("owner-repo-abc/app.py", "import os\nos.system('id')\n")
        zf.writestr("owner-repo-abc/../../etc/passwd.py", "print('bad')\n")  # zip-slip ignored
    zbuf.seek(0)

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.iter_content.return_value = [zbuf.getvalue()]

    with patch("backend.app.services.github_service.requests.get", return_value=mock_resp):
        res = client.post("/api/github/scan", json={"repo_url": "https://github.com/owner/repo"})
        assert res.status_code == 201
        payload = res.get_json()
        assert payload["scan"]["files_scanned"] == 1
        assert payload["scan"]["total_vulnerabilities"] >= 1
