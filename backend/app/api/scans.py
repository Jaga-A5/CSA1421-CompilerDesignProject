"""
REST API endpoints for Scanning, Compiler Execution, Findings, AI Assistant,
Reports, Scan History, Dashboard, and GitHub Repository Scanning.
"""

import base64
from flask import Blueprint, request, jsonify, current_app, send_file
from sqlalchemy import func
from ..extensions import db, limiter
from ..models.scan import Scan
from ..models.vulnerability import Vulnerability
from ..models.recommendation import Recommendation
from ..models.source_file import SourceFile
from ..services.scan_service import ScanService
from ..services.code_runner import run_python_snippet
from ..services.report_service import create_or_get_report, build_json_report_payload
from ..services.github_service import fetch_python_files_from_github
from ..ai.assistant import AISecurityAssistant
from ..utils.security import auth_optional, get_current_user, sanitize_filename
from ..utils.validators import validate_source_code, validate_uploaded_file

scans_bp = Blueprint("scans", __name__, url_prefix="/api")
scan_service = ScanService()
ai_assistant = AISecurityAssistant()


def _decode_code_payload(data: dict) -> str | None:
    if data.get("code_b64"):
        try:
            return base64.b64decode(data["code_b64"]).decode("utf-8")
        except Exception:
            return None
    return data.get("code")


@scans_bp.route("/scan", methods=["POST"])
@scans_bp.route("/analyze", methods=["POST"])
@auth_optional
@limiter.limit("60 per hour")
def create_scan():
    user = get_current_user()
    max_bytes = current_app.config.get("MAX_SOURCE_SIZE_BYTES", 512 * 1024)

    if "file" in request.files:
        ok, err, content = validate_uploaded_file(request.files["file"], max_bytes=max_bytes)
        if not ok:
            return jsonify({"success": False, "error": err}), 400
        file_name = sanitize_filename(request.files["file"].filename)
        project_id = request.form.get("project_id", type=int)
        language = request.form.get("language", "auto")
        scan_type = "upload"
    else:
        data = request.get_json(silent=True) or {}
        content = _decode_code_payload(data)
        ok, err = validate_source_code(content, max_bytes=max_bytes)
        if not ok:
            return jsonify({"success": False, "error": err}), 400
        file_name = sanitize_filename(data.get("file_name"), default="untitled.py")
        project_id = data.get("project_id")
        language = data.get("language", "auto")
        scan_type = "snippet"

    result = scan_service.analyze_single(
        source_code=content,
        file_name=file_name,
        project_id=project_id,
        user_id=user.id if user else None,
        scan_type=scan_type,
        language=language,
    )
    return jsonify({"success": True, **result}), 201


@scans_bp.route("/compiler/run", methods=["POST"])
@limiter.limit("30 per hour")
def run_code_in_ide():
    data = request.get_json(silent=True) or {}
    code = _decode_code_payload(data)
    ok, err = validate_source_code(code, max_bytes=current_app.config.get("MAX_SOURCE_SIZE_BYTES", 512 * 1024))
    if not ok:
        return jsonify({"success": False, "error": err}), 400

    stdin_data = data.get("stdin", "")
    exec_result = run_python_snippet(code, stdin_data=stdin_data, timeout_seconds=5)
    return jsonify({"success": True, "execution": exec_result}), 200


@scans_bp.route("/scan/<int:scan_id>", methods=["GET"])
def get_scan(scan_id: int):
    scan = db.session.get(Scan, scan_id)
    if not scan:
        return jsonify({"success": False, "error": "Scan not found."}), 404
    return jsonify({"success": True, "scan": scan.to_dict(include_ast=False)}), 200


@scans_bp.route("/scan/<int:scan_id>/results", methods=["GET"])
def get_scan_results(scan_id: int):
    scan = db.session.get(Scan, scan_id)
    if not scan:
        return jsonify({"success": False, "error": "Scan not found."}), 404

    severity = request.args.get("severity")
    vuln_type = request.args.get("type")
    query = Vulnerability.query.filter_by(scan_id=scan.id)
    if severity:
        query = query.filter(func.lower(Vulnerability.severity) == severity.lower())
    if vuln_type:
        query = query.filter(Vulnerability.vuln_type == vuln_type)

    findings = [v.to_dict() for v in query.order_by(Vulnerability.line_number.asc()).all()]
    return jsonify({
        "success": True,
        "scan": scan.to_dict(include_ast=False),
        "vulnerabilities": findings,
    }), 200


@scans_bp.route("/scan/<int:scan_id>/ast", methods=["GET"])
def get_scan_ast(scan_id: int):
    scan = db.session.get(Scan, scan_id)
    if not scan:
        return jsonify({"success": False, "error": "Scan not found."}), 404
    return jsonify({
        "success": True,
        "scan_id": scan.id,
        "ast_data": scan.ast_data or {},
        "syntax_stats": scan.syntax_stats or {},
    }), 200


@scans_bp.route("/findings/<int:finding_id>", methods=["GET"])
def get_finding(finding_id: int):
    vuln = db.session.get(Vulnerability, finding_id)
    if not vuln:
        return jsonify({"success": False, "error": "Finding not found."}), 404
    return jsonify({"success": True, "finding": vuln.to_dict()}), 200


@scans_bp.route("/recommendations/<int:rec_id>", methods=["PATCH"])
def update_recommendation_status(rec_id: int):
    rec = db.session.get(Recommendation, rec_id)
    if not rec:
        return jsonify({"success": False, "error": "Recommendation not found."}), 404
    data = request.get_json(silent=True) or {}
    new_status = (data.get("status") or "").lower()
    try:
        rec.set_status(new_status)
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    if new_status == "accepted" and rec.vulnerability:
        rec.vulnerability.status = "resolved"
    db.session.commit()
    return jsonify({"success": True, "recommendation": rec.to_dict()}), 200


@scans_bp.route("/ai/explain", methods=["POST"])
@limiter.limit("40 per hour")
def ai_explain():
    data = request.get_json(silent=True) or {}
    finding_id = data.get("finding_id")
    finding_dict = data.get("finding")
    question = data.get("question")

    if finding_id:
        vuln = db.session.get(Vulnerability, int(finding_id))
        if not vuln:
            return jsonify({"success": False, "error": "Finding not found."}), 404
        finding_dict = vuln.to_dict()

    if not finding_dict or not isinstance(finding_dict, dict):
        return jsonify({"success": False, "error": "Either 'finding_id' or 'finding' object is required."}), 400

    res = ai_assistant.explain_finding(finding_dict, question=question)
    return jsonify({"success": True, **res}), 200


@scans_bp.route("/ai/fix-suggestion", methods=["POST"])
@limiter.limit("40 per hour")
def ai_fix_suggestion():
    data = request.get_json(silent=True) or {}
    finding_id = data.get("finding_id")
    source_code = data.get("code") or ""
    finding_dict = data.get("finding")

    if finding_id:
        vuln = db.session.get(Vulnerability, int(finding_id))
        if not vuln:
            return jsonify({"success": False, "error": "Finding not found."}), 404
        finding_dict = vuln.to_dict()
        if not source_code and vuln.source_file and vuln.source_file.source_code:
            source_code = vuln.source_file.source_code

    if not finding_dict:
        return jsonify({"success": False, "error": "Finding details are required."}), 400

    suggestion = ai_assistant.suggest_fix(finding_dict, source_code)
    if finding_id:
        rec = Recommendation(
            vulnerability_id=int(finding_id),
            original_code=suggestion["original_code"],
            recommended_code=suggestion["recommended_code"],
            explanation=suggestion["explanation"],
            modified_lines=suggestion["modified_lines"],
            is_ai_generated=suggestion["is_ai_generated"],
            syntax_valid=suggestion["syntax_valid"],
            status="pending",
        )
        db.session.add(rec)
        db.session.commit()
        suggestion["id"] = rec.id
        suggestion["status"] = rec.status

    return jsonify({"success": True, "suggestion": suggestion}), 200


@scans_bp.route("/reports/<int:scan_id>", methods=["GET"])
def download_or_get_report(scan_id: int):
    scan = db.session.get(Scan, scan_id)
    if not scan:
        return jsonify({"success": False, "error": "Scan not found."}), 404

    fmt = (request.args.get("format") or "json").lower()
    download = request.args.get("download", "false").lower() == "true"

    try:
        report = create_or_get_report(scan, fmt, current_app.config["GENERATED_REPORTS_DIR"])
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400

    if fmt == "pdf" or download:
        return send_file(
            report.file_path,
            as_attachment=True,
            download_name=f"vulnx_report_scan_{scan.id}.{fmt}",
        )

    return jsonify({"success": True, "report": build_json_report_payload(scan)}), 200


@scans_bp.route("/history", methods=["GET"])
@auth_optional
def scan_history():
    user = get_current_user()
    limit = min(int(request.args.get("limit", 30)), 100)
    project_id = request.args.get("project_id", type=int)

    query = Scan.query
    if user:
        query = query.filter((Scan.user_id == user.id) | (Scan.user_id.is_(None)))
    if project_id:
        query = query.filter(Scan.project_id == project_id)

    scans = query.order_by(Scan.created_at.desc()).limit(limit).all()
    return jsonify({"success": True, "scans": [s.to_dict() for s in scans]}), 200


@scans_bp.route("/dashboard", methods=["GET"])
@auth_optional
def get_dashboard():
    severity_filter = request.args.get("severity")
    type_filter = request.args.get("type")
    file_filter = request.args.get("file")

    scans = Scan.query.order_by(Scan.created_at.desc()).all()
    total_scans = len(scans)

    vuln_query = Vulnerability.query
    if severity_filter:
        vuln_query = vuln_query.filter(func.lower(Vulnerability.severity) == severity_filter.lower())
    if type_filter:
        vuln_query = vuln_query.filter(Vulnerability.vuln_type == type_filter)
    if file_filter:
        vuln_query = vuln_query.filter(Vulnerability.file_name.ilike(f"%{file_filter}%"))

    vulns = vuln_query.all()
    sev_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    type_dist = {}
    file_hotspots = {}

    for v in vulns:
        skey = (v.severity or "info").lower()
        sev_dist[skey] = sev_dist.get(skey, 0) + 1
        type_dist[v.vuln_type] = type_dist.get(v.vuln_type, 0) + 1
        file_hotspots[v.file_name] = file_hotspots.get(v.file_name, 0) + 1

    avg_score = round(sum(s.security_score for s in scans) / total_scans, 1) if total_scans else 100.0
    most_vulnerable_files = [
        {"file_name": fn, "count": cnt}
        for fn, cnt in sorted(file_hotspots.items(), key=lambda x: x[1], reverse=True)[:5]
    ]
    trends = [
        {
            "scan_id": s.id,
            "date": s.created_at.isoformat() if s.created_at else "",
            "security_score": s.security_score,
            "vulnerabilities": s.total_vulnerabilities,
        }
        for s in reversed(scans[:10])
    ]

    return jsonify({
        "success": True,
        "dashboard": {
            "total_scans": total_scans,
            "total_reports": total_scans,
            "avg_security_score": avg_score,
            "total_vulnerabilities": len(vulns),
            "severity_distribution": sev_dist,
            "vulnerability_type_distribution": type_dist,
            "most_vulnerable_files": most_vulnerable_files,
            "trends": trends,
            "recent_scans": [s.to_dict() for s in scans[:10]],
        },
    }), 200


@scans_bp.route("/github/scan", methods=["POST"])
@auth_optional
@limiter.limit("10 per hour")
def github_scan():
    data = request.get_json(silent=True) or {}
    repo_url = (data.get("repo_url") or "").strip()
    if not repo_url:
        return jsonify({"success": False, "error": "GitHub repository URL is required."}), 400

    try:
        files = fetch_python_files_from_github(
            repo_url=repo_url,
            max_files=current_app.config.get("MAX_GITHUB_FILES", 50),
            max_repo_bytes=current_app.config.get("MAX_GITHUB_REPO_BYTES", 10 * 1024 * 1024),
            max_file_bytes=current_app.config.get("MAX_SOURCE_SIZE_BYTES", 512 * 1024),
            timeout_seconds=current_app.config.get("GITHUB_TIMEOUT_SECONDS", 20),
        )
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"success": False, "error": f"Failed to fetch GitHub repository: {exc}"}), 502

    user = get_current_user()
    result = scan_service.analyze_files(
        files=files,
        project_id=data.get("project_id"),
        user_id=user.id if user else None,
        scan_type="github",
        repo_url=repo_url,
    )
    return jsonify({"success": True, **result}), 201
