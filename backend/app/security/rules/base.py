"""Base structures for modular AST-based Python SAST rules."""

from dataclasses import dataclass, asdict
from typing import Optional, List, Dict, Any


@dataclass
class Finding:
    finding_id: str
    rule_id: str
    type: str
    cwe_id: str
    owasp_category: str
    severity: str
    confidence: str
    is_confirmed: bool
    file_name: str
    line: int
    column: int
    code_snippet: str
    detection_rule: str
    description: str
    explanation: str
    recommendation: str
    safe_code_example: str
    taint_trace: Optional[List[Dict[str, Any]]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
