"""
Security Analysis Engine combining AST-based Python SAST rules,
Taint Analysis flows, and the Risk Assessment Engine.
Works 100% independently of AI.
"""

import ast
from typing import List, Dict, Any, Optional
from .rules.python_rules import PythonSASTRuleVisitor
from .risk_engine import RiskAssessmentEngine


class SecurityEngine:
    """Runs modular AST rules + integrates taint flows + computes risk scores."""

    def __init__(self):
        self.risk_engine = RiskAssessmentEngine()

    def scan(
        self,
        source_code: str,
        tree: Optional[ast.Module],
        taint_flows: List[Dict[str, Any]],
        file_name: str = "untitled.py",
    ) -> Dict[str, Any]:
        if tree is None:
            return self.risk_engine.assess_scan([])

        visitor = PythonSASTRuleVisitor(source_code, file_name)
        visitor.visit(tree)
        findings = visitor.raw_findings

        # Correlate taint flows with AST findings or add taint-discovered findings
        for flow in taint_flows:
            sink_line = flow["sink_line"]
            matched = False
            for f in findings:
                if f["line"] == sink_line and f["type"] == flow["vuln_type"]:
                    f["taint_trace"] = flow["trace"]
                    f["confidence"] = "High"
                    f["is_confirmed"] = True
                    matched = True
                    break

            if not matched:
                lines = source_code.splitlines()
                snippet = lines[sink_line - 1].strip() if 1 <= sink_line <= len(lines) else ""
                findings.append({
                    "rule_id": f"PY-TAINT-{flow['cwe_id']}",
                    "type": flow["vuln_type"],
                    "cwe_id": flow["cwe_id"],
                    "owasp_category": "A03:2021-Injection",
                    "severity": "High",
                    "confidence": "High",
                    "is_confirmed": True,
                    "file_name": file_name,
                    "line": sink_line,
                    "column": flow["sink_column"],
                    "code_snippet": snippet,
                    "detection_rule": "Taint Flow Analysis (Source -> Variable -> Transformation -> Sink)",
                    "description": f"Tainted data from {flow['source_name']} reaches {flow['sink_name']}().",
                    "explanation": f"Data-flow analysis traced untrusted input in '{flow['function_name']}' from line {flow['source_line']} to sensitive sink '{flow['sink_name']}' at line {sink_line}.",
                    "recommendation": "Sanitize or parameterize untrusted input before passing it to sensitive operations.",
                    "safe_code_example": "# Sanitize/validate input before sink",
                    "taint_trace": flow["trace"],
                })

        # Assign unique Finding IDs
        findings.sort(key=lambda x: (x["line"], x["column"]))
        for idx, f in enumerate(findings, start=1):
            f["finding_id"] = f"VULN-{idx:03d}"

        return self.risk_engine.assess_scan(findings)
