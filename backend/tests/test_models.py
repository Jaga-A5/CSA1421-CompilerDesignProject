"""Phase 3 tests: SQLAlchemy models, relationships, constraints, and cascading deletes."""

import os
import sys
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.app import create_app
from backend.app.extensions import db
from backend.app.models import (
    User,
    Project,
    SourceFile,
    Scan,
    Vulnerability,
    Recommendation,
    Report,
)


@pytest.fixture
def app_ctx():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


def test_user_password_hashing(app_ctx):
    user = User(username="alice", email="alice@example.com")
    user.set_password("StrongPass123!")
    db.session.add(user)
    db.session.commit()

    assert user.id is not None
    assert user.password_hash != "StrongPass123!"
    assert user.check_password("StrongPass123!") is True
    assert user.check_password("wrong") is False


def test_user_weak_password_rejected(app_ctx):
    user = User(username="bob", email="bob@example.com")
    with pytest.raises(ValueError):
        user.set_password("123")


def test_full_model_relationships_and_cascade(app_ctx):
    user = User(username="dev1", email="dev1@example.com")
    user.set_password("SecurePass123")
    db.session.add(user)
    db.session.flush()

    project = Project(user_id=user.id, name="CompilerProject", description="Test", language="python")
    db.session.add(project)
    db.session.flush()

    scan = Scan(
        project_id=project.id,
        user_id=user.id,
        status="completed",
        scan_type="snippet",
        file_name="app.py",
        security_score=65.0,
        risk_level="High",
        total_vulnerabilities=1,
        high_count=1,
    )
    db.session.add(scan)
    db.session.flush()

    src = SourceFile(
        project_id=project.id,
        scan_id=scan.id,
        file_name="app.py",
        file_path="app.py",
        content_hash="abc123",
        line_count=10,
        size_bytes=200,
    )
    db.session.add(src)
    db.session.flush()

    vuln = Vulnerability(
        scan_id=scan.id,
        source_file_id=src.id,
        finding_id="VULN-001",
        rule_id="PY-SQLI-001",
        vuln_type="SQL Injection",
        cwe_id="CWE-89",
        owasp_category="A03:2021-Injection",
        severity="High",
        confidence="High",
        is_confirmed=True,
        risk_score=8.2,
        priority="P1",
        file_name="app.py",
        line_number=5,
        column_number=4,
        code_snippet="cursor.execute(query)",
        description="Unsanitized SQL query",
    )
    db.session.add(vuln)
    db.session.flush()

    rec = Recommendation(
        vulnerability_id=vuln.id,
        original_code="cursor.execute(query)",
        recommended_code="cursor.execute('SELECT * FROM users WHERE id = ?', (uid,))",
        explanation="Use parameterized queries.",
        modified_lines=[5],
        is_ai_generated=False,
        syntax_valid=True,
    )
    rec.set_status("accepted")
    db.session.add(rec)

    report = Report(
        scan_id=scan.id,
        user_id=user.id,
        title="Scan Report #1",
        report_format="json",
        summary={"total": 1},
    )
    db.session.add(report)
    db.session.commit()

    assert project.scans.count() == 1
    assert len(scan.vulnerabilities) == 1
    assert len(vuln.recommendations) == 1
    assert vuln.recommendations[0].status == "accepted"

    # Deleting project cascades to scans, source_files, vulnerabilities, recommendations, reports
    db.session.delete(project)
    db.session.commit()
    assert Scan.query.count() == 0
    assert Vulnerability.query.count() == 0
    assert Recommendation.query.count() == 0
    assert Report.query.count() == 0
