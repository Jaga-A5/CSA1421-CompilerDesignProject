"""
Core Scan Orchestration Service for VulnX 2.0.
Pipeline:
Source Validation -> Lexical Analysis -> Syntax Analysis -> Semantic Analysis ->
AST Extraction -> Taint Analysis -> Vulnerability Rules -> Risk Assessment ->
Safe Code Preview -> Database Persistence.
"""

import hashlib
import time
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from ..extensions import db
from ..compiler.lexer import PythonLexer
from ..compiler.parser import PythonParser
from ..compiler.semantic import SemanticAnalyzer
from ..compiler.ast_analyzer import ASTAnalyzer
from ..compiler.taint_engine import TaintAnalyzer
from ..compiler.cfg_optimizer import CFGAndOptimizationAnalyzer
from ..compiler.multilang import MultiLangAnalyzer, detect_language
from ..security.engine import SecurityEngine
from ..security.risk_engine import RiskAssessmentEngine
from ..ai.assistant import AISecurityAssistant, validate_python_syntax, auto_repair_python_syntax
from ..models.project import Project
from ..models.source_file import SourceFile
from ..models.scan import Scan
from ..models.vulnerability import Vulnerability
from ..models.recommendation import Recommendation
from ..utils.security import sanitize_filename


class ScanService:
    """Runs the compiler & security pipeline and persists results to SQLAlchemy."""

    def __init__(self):
        self.lexer = PythonLexer()
        self.parser = PythonParser()
        self.semantic = SemanticAnalyzer()
        self.ast_analyzer = ASTAnalyzer()
        self.taint_analyzer = TaintAnalyzer()
        self.cfg_optimizer = CFGAndOptimizationAnalyzer()
        self.multilang = MultiLangAnalyzer()
        self.security_engine = SecurityEngine()
        self.risk_engine = RiskAssessmentEngine()
        self.ai_assistant = AISecurityAssistant()

    def analyze_single(
        self,
        source_code: str,
        file_name: str = "untitled.py",
        project_id: Optional[int] = None,
        user_id: Optional[int] = None,
        scan_type: str = "snippet",
        language: str = "auto",
    ) -> Dict[str, Any]:
        return self.analyze_files(
            files=[{"file_name": file_name, "file_path": file_name, "source_code": source_code}],
            project_id=project_id,
            user_id=user_id,
            scan_type=scan_type,
            language=language,
        )

    def analyze_files(
        self,
        files: List[Dict[str, str]],
        project_id: Optional[int] = None,
        user_id: Optional[int] = None,
        scan_type: str = "snippet",
        repo_url: Optional[str] = None,
        language: str = "auto",
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()

        # Ensure a project exists for SourceFile foreign key
        project = db.session.get(Project, project_id) if project_id else None
        if not project:
            default_name = (
                repo_url.rstrip("/").split("/")[-1]
                if repo_url
                else f"Workspace - {sanitize_filename(files[0]['file_name'])}"
            )
            project = Project(
                user_id=user_id,
                name=default_name[:150],
                description="Auto-created VulnX scan project",
                language="python",
                repo_url=repo_url,
            )
            db.session.add(project)
            db.session.flush()

        primary_name = sanitize_filename(files[0]["file_name"])
        scan = Scan(
            project_id=project.id,
            user_id=user_id,
            status="running",
            scan_type=scan_type,
            language="python",
            file_name=primary_name if len(files) == 1 else f"{project.name} ({len(files)} files)",
            files_scanned=len(files),
        )
        db.session.add(scan)
        db.session.flush()

        all_raw_findings: List[Dict[str, Any]] = []
        all_taint_flows: List[Dict[str, Any]] = []
        per_file_compiler: List[Dict[str, Any]] = []
        primary_compiler_payload: Dict[str, Any] = {}
        primary_safe_code = ""
        file_records: Dict[str, SourceFile] = {}

        for idx, f_item in enumerate(files):
            fname = sanitize_filename(f_item["file_name"])
            fpath = f_item.get("file_path", fname)
            code = f_item["source_code"]

            content_hash = hashlib.sha256(code.encode("utf-8", errors="ignore")).hexdigest()
            src_rec = SourceFile(
                project_id=project.id,
                scan_id=scan.id,
                file_name=fname,
                file_path=fpath,
                content_hash=content_hash,
                line_count=len(code.splitlines()),
                size_bytes=len(code.encode("utf-8", errors="ignore")),
                source_code=code if len(files) <= 5 else None,
            )
            db.session.add(src_rec)
            db.session.flush()
            file_records[fpath] = src_rec

            resolved_lang = (
                detect_language(code, fname)
                if (not language or language == "auto")
                else language.lower()
            )
            scan.language = resolved_lang

            if resolved_lang == "python":
                lex_res = self.lexer.analyze(code)
                parse_res = self.parser.parse(code, fname)
                sem_res = self.semantic.analyze(code, parse_res["tree"], fname)
                ast_res = self.ast_analyzer.analyze(parse_res["tree"])
                cfg_opt_res = self.cfg_optimizer.analyze(parse_res["tree"])
                taint_flows = self.taint_analyzer.analyze(parse_res["tree"])
                for tf in taint_flows:
                    tf["file_name"] = fpath
                all_taint_flows.extend(taint_flows)

                sec_res = self.security_engine.scan(code, parse_res["tree"], taint_flows, fpath)
                all_raw_findings.extend(sec_res["findings"])
                syntax_payload = {
                    "is_valid": parse_res["is_valid"],
                    "errors": parse_res["errors"],
                    "stats": parse_res["stats"],
                }
                if parse_res["is_valid"]:
                    safe_preview = self.ai_assistant.generate_safe_code_preview(code, sec_res["findings"])
                else:
                    repaired = auto_repair_python_syntax(code)
                    rep_parse = self.parser.parse(repaired, fname)
                    if rep_parse["is_valid"]:
                        rep_taint = self.taint_analyzer.analyze(rep_parse["tree"])
                        rep_sec = self.security_engine.scan(repaired, rep_parse["tree"], rep_taint, fpath)
                        safe_preview = "# [VulnX Auto-Repaired Syntax & Secured Code]\n" + self.ai_assistant.generate_safe_code_preview(
                            repaired, rep_sec["findings"]
                        )
                    else:
                        safe_preview = "# [VulnX Partial Syntax Repair]\n" + repaired
            else:
                ml_res = self.multilang.analyze(code, resolved_lang, fpath)
                lex_res = ml_res["lexical"]
                syntax_payload = ml_res["syntax"]
                sem_res = ml_res["semantic"]
                ast_res = ml_res["ast"]
                cfg_opt_res = ml_res["cfg_optimization"]
                taint_flows = ml_res["taint_flows"]
                for tf in taint_flows:
                    tf["file_name"] = fpath
                all_taint_flows.extend(taint_flows)
                sec_res = self.risk_engine.assess_scan(ml_res["findings"])
                all_raw_findings.extend(sec_res["findings"])
                safe_preview = ml_res["safe_code"]

            compiler_bundle = {
                "file_name": fpath,
                "language": resolved_lang,
                "lexical": lex_res,
                "syntax": syntax_payload,
                "semantic": sem_res,
                "ast": ast_res,
                "cfg_optimization": cfg_opt_res,
            }
            per_file_compiler.append({
                "file_name": fpath,
                "language": resolved_lang,
                "tokens": lex_res["stats"]["total_tokens"],
                "ast_nodes": syntax_payload["stats"]["total_nodes"],
                "syntax_valid": syntax_payload["is_valid"],
                "vulnerabilities": len(sec_res["findings"]),
            })

            if idx == 0:
                primary_compiler_payload = compiler_bundle
                primary_safe_code = safe_preview

        # Re-number findings globally across multi-file scan and compute overall risk
        all_raw_findings.sort(key=lambda x: (x["file_name"], x["line"], x["column"]))
        for i, f in enumerate(all_raw_findings, start=1):
            f["finding_id"] = f"VULN-{i:03d}"

        overall = self.risk_engine.assess_scan(all_raw_findings)
        duration_ms = round((time.perf_counter() - t0) * 1000, 2)

        sev_counts = overall["summary"]["by_severity"]
        scan.status = "completed"
        scan.duration_ms = duration_ms
        scan.security_score = overall["security_score"]
        scan.risk_level = overall["risk_level"]
        scan.total_vulnerabilities = overall["summary"]["total"]
        scan.critical_count = sev_counts.get("critical", 0)
        scan.high_count = sev_counts.get("high", 0)
        scan.medium_count = sev_counts.get("medium", 0)
        scan.low_count = sev_counts.get("low", 0)
        scan.info_count = sev_counts.get("info", 0)
        scan.lexer_stats = primary_compiler_payload.get("lexical", {}).get("stats", {})
        scan.syntax_stats = primary_compiler_payload.get("syntax", {}).get("stats", {})
        scan.semantic_stats = primary_compiler_payload.get("semantic", {}).get("stats", {})
        scan.ast_data = primary_compiler_payload.get("ast", {})
        scan.taint_flows = all_taint_flows
        scan.completed_at = datetime.now(timezone.utc)

        persisted_vulns: List[Dict[str, Any]] = []
        for f in overall["findings"]:
            sf = file_records.get(f["file_name"])
            vuln_rec = Vulnerability(
                scan_id=scan.id,
                source_file_id=sf.id if sf else None,
                finding_id=f["finding_id"],
                rule_id=f["rule_id"],
                vuln_type=f["type"],
                cwe_id=f.get("cwe_id"),
                owasp_category=f.get("owasp_category"),
                severity=f["severity"],
                confidence=f["confidence"],
                is_confirmed=f["is_confirmed"],
                risk_score=f["risk_score"],
                priority=f["priority"],
                classification_reason=f.get("classification_reason"),
                file_name=f["file_name"],
                line_number=f["line"],
                column_number=f["column"],
                code_snippet=f["code_snippet"],
                description=f["description"],
                explanation=f.get("explanation"),
                remediation=f.get("recommendation"),
                taint_trace=f.get("taint_trace"),
            )
            db.session.add(vuln_rec)
            db.session.flush()

            orig_line = f["code_snippet"]
            rec_code = self.ai_assistant._deterministic_line_fix(f, orig_line)
            rec = Recommendation(
                vulnerability_id=vuln_rec.id,
                original_code=orig_line,
                recommended_code=rec_code,
                explanation=f.get("recommendation", ""),
                modified_lines=[f["line"]],
                is_ai_generated=False,
                syntax_valid=validate_python_syntax(rec_code),
                status="pending",
            )
            db.session.add(rec)
            db.session.flush()
            persisted_vulns.append(vuln_rec.to_dict())

        db.session.commit()

        return {
            "scan": scan.to_dict(include_ast=False),
            "project": project.to_dict(),
            "compiler": primary_compiler_payload,
            "files_summary": per_file_compiler,
            "taint_flows": all_taint_flows,
            "vulnerabilities": persisted_vulns,
            "summary": overall["summary"],
            "security_score": overall["security_score"],
            "risk_level": overall["risk_level"],
            "risk_methodology": overall["methodology"],
            "safe_code": primary_safe_code,
        }
