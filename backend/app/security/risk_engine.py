"""
Phase 8: Explainable Risk Assessment Engine.
Documented scoring methodology based on:
- Base Impact by Vulnerability Category (0-10 scale)
- Exploitability Indicators (e.g., confirmed taint flow, shell=True, dynamic eval)
- Detection Confidence (High=1.0, Medium=0.8, Low=0.6)
- Security Context (confirmed defect vs potential issue)
"""

from typing import Dict, List, Any


BASE_IMPACT_SCORES = {
    "SQL Injection": 9.0,
    "Command Injection": 9.5,
    "Unsafe Dynamic Code Execution": 9.2,
    "Insecure Deserialization": 9.0,
    "Hardcoded Credentials": 8.0,
    "Cross-Site Scripting (XSS)": 7.5,
    "Path Traversal": 7.5,
    "Unsafe File Handling": 6.2,
    "Weak Cryptographic Practices": 5.8,
    "Insecure Network Communication": 5.5,
    "Unsafe Input Handling": 5.2,
    "Insecure Random Number Generation": 4.5,
}

CONFIDENCE_MULTIPLIER = {
    "High": 1.0,
    "Medium": 0.82,
    "Low": 0.65,
}

SEVERITY_PENALTY = {
    "Critical": 22.0,
    "High": 14.0,
    "Medium": 7.0,
    "Low": 3.0,
    "Info": 1.0,
}


class RiskAssessmentEngine:
    """Computes explainable per-finding risk scores, priorities, and overall security score."""

    METHODOLOGY = (
        "Risk Score (0.0-10.0) = min(10.0, (BaseImpact + ExploitabilityBoost) * ConfidenceMultiplier). "
        "Project Security Score (0-100) starts at 100 and deducts weighted penalties per finding "
        "(Critical: 22, High: 14, Medium: 7, Low: 3, Info: 1) scaled by confidence."
    )

    def assess_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        vuln_type = finding.get("type", "")
        confidence = finding.get("confidence", "Medium")
        is_confirmed = bool(finding.get("is_confirmed", False))
        has_taint = bool(finding.get("taint_trace"))

        base_impact = BASE_IMPACT_SCORES.get(vuln_type, 5.5)
        exploitability_boost = 0.0
        reasons: List[str] = [f"Base impact for {vuln_type}: {base_impact:.1f}/10"]

        if has_taint:
            exploitability_boost += 0.8
            reasons.append("Confirmed untrusted source-to-sink taint flow (+0.8 exploitability)")
        if is_confirmed:
            exploitability_boost += 0.3
            reasons.append("Confirmed AST/context match (+0.3)")
        else:
            reasons.append("Potential issue pending contextual verification")

        conf_mult = CONFIDENCE_MULTIPLIER.get(confidence, 0.8)
        raw_score = min(10.0, (base_impact + exploitability_boost) * conf_mult)
        risk_score = round(raw_score, 2)

        # Determine severity & priority from computed risk score
        if risk_score >= 8.5:
            severity = "Critical"
            priority = "P0 - Immediate"
        elif risk_score >= 6.8:
            severity = "High"
            priority = "P1 - High"
        elif risk_score >= 4.5:
            severity = "Medium"
            priority = "P2 - Medium"
        elif risk_score >= 2.0:
            severity = "Low"
            priority = "P3 - Low"
        else:
            severity = "Info"
            priority = "P4 - Informational"

        finding["risk_score"] = risk_score
        finding["severity"] = severity
        finding["priority"] = priority
        finding["classification_reason"] = "; ".join(reasons) + f" -> Risk {risk_score}/10 ({severity}, {priority})."
        return finding

    def assess_scan(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        assessed = [self.assess_finding(dict(f)) for f in findings]

        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        by_type: Dict[str, int] = {}
        total_penalty = 0.0

        for f in assessed:
            sev = f["severity"].lower()
            counts[sev] = counts.get(sev, 0) + 1
            vtype = f["type"]
            by_type[vtype] = by_type.get(vtype, 0) + 1

            conf_mult = CONFIDENCE_MULTIPLIER.get(f.get("confidence", "Medium"), 0.8)
            total_penalty += SEVERITY_PENALTY.get(f["severity"], 5.0) * conf_mult

        security_score = round(max(0.0, 100.0 - total_penalty), 1)
        if counts["critical"] > 0 or security_score < 40:
            overall_risk = "Critical"
        elif counts["high"] > 0 or security_score < 65:
            overall_risk = "High"
        elif counts["medium"] > 0 or security_score < 85:
            overall_risk = "Medium"
        else:
            overall_risk = "Low"

        return {
            "findings": assessed,
            "security_score": security_score,
            "risk_level": overall_risk,
            "summary": {
                "total": len(assessed),
                "by_severity": counts,
                "by_type": by_type,
            },
            "methodology": self.METHODOLOGY,
        }
