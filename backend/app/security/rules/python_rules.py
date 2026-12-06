"""
Phase 6: Modular AST-Based Python Vulnerability Detection Rules.
Covers all 12 required categories with contextual false-positive reduction:
1. SQL Injection (CWE-89)
2. Command Injection (CWE-78)
3. Cross-Site Scripting (XSS) patterns (CWE-79)
4. Hardcoded Credentials (CWE-798)
5. Insecure Deserialization (CWE-502)
6. Path Traversal (CWE-22)
7. Unsafe File Handling (CWE-73 / CWE-377)
8. Weak Cryptographic Practices (CWE-327 / CWE-328)
9. Unsafe Dynamic Code Execution (CWE-95)
10. Insecure Random Number Generation (CWE-338)
11. Unsafe Input Handling (CWE-20)
12. Insecure Network Communication (CWE-319 / CWE-295)
"""

import ast
import re
from typing import List, Dict, Any, Optional
from ...compiler.ast_analyzer import get_qualified_name


SECRET_VAR_PATTERNS = re.compile(
    r"(password|passwd|pwd|secret|api_key|apikey|token|auth_token|private_key|access_key|credential)",
    re.IGNORECASE,
)

PLACEHOLDER_VALUES = {
    "", "changeme", "your-api-key", "your-secret-key-here",
    "your-openai-api-key-here", "paste_your_key_here", "none", "null", "xxx",
}


def _get_line_snippet(lines: List[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


def _is_dynamic_string(node: ast.AST) -> bool:
    """True if expression constructs a string dynamically (+, %, .format, f-string)."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _contains_sql_keyword(node: ast.AST) -> bool:
    text = ast.unparse(node) if hasattr(ast, "unparse") else ""
    return bool(re.search(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b", text, re.IGNORECASE))


class PythonSASTRuleVisitor(ast.NodeVisitor):
    """AST visitor implementing all 12 Python security rule categories."""

    def __init__(self, source_code: str, file_name: str):
        self.lines = source_code.splitlines()
        self.file_name = file_name
        self.raw_findings: List[Dict[str, Any]] = []
        self._sql_vars: Dict[str, ast.AST] = {}

    def _add(
        self,
        rule_id: str,
        vuln_type: str,
        cwe_id: str,
        owasp: str,
        severity: str,
        confidence: str,
        is_confirmed: bool,
        node: ast.AST,
        detection_rule: str,
        description: str,
        explanation: str,
        recommendation: str,
        safe_code: str,
    ) -> None:
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        self.raw_findings.append({
            "rule_id": rule_id,
            "type": vuln_type,
            "cwe_id": cwe_id,
            "owasp_category": owasp,
            "severity": severity,
            "confidence": confidence,
            "is_confirmed": is_confirmed,
            "file_name": self.file_name,
            "line": line,
            "column": col,
            "code_snippet": _get_line_snippet(self.lines, line),
            "detection_rule": detection_rule,
            "description": description,
            "explanation": explanation,
            "recommendation": recommendation,
            "safe_code_example": safe_code,
        })

    def visit_Assign(self, node: ast.Assign) -> None:
        # Track dynamic SQL string assignments for context
        if _is_dynamic_string(node.value) and _contains_sql_keyword(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self._sql_vars[t.id] = node.value

        # 4. Hardcoded Credentials
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value.strip()
            if len(val) >= 4 and val.lower() not in PLACEHOLDER_VALUES and not val.startswith("$"):
                for t in node.targets:
                    tname = get_qualified_name(t)
                    if SECRET_VAR_PATTERNS.search(tname):
                        self._add(
                            rule_id="PY-CRED-001",
                            vuln_type="Hardcoded Credentials",
                            cwe_id="CWE-798",
                            owasp="A07:2021-Identification and Authentication Failures",
                            severity="Critical",
                            confidence="High",
                            is_confirmed=True,
                            node=node,
                            detection_rule="AST Assign to credential-named identifier with string literal",
                            description=f"Hardcoded credential assigned to '{tname}'.",
                            explanation="Embedding passwords, API keys, or secrets in source code exposes them to anyone with repository or artifact access.",
                            recommendation="Load secrets from environment variables (os.getenv) or a dedicated secrets manager.",
                            safe_code=f'{tname} = os.getenv("{tname.split(".")[-1].upper()}")',
                        )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        callee = get_qualified_name(node.func)
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        # 1. SQL Injection
        if callee.endswith((".execute", ".executemany")) or callee in {"execute", "executemany"}:
            if node.args:
                q_arg = node.args[0]
                is_dyn = _is_dynamic_string(q_arg) or (
                    isinstance(q_arg, ast.Name) and q_arg.id in self._sql_vars
                )
                # Reduce FP: parameterized query has 2nd arg and static 1st arg
                if is_dyn:
                    self._add(
                        rule_id="PY-SQLI-001",
                        vuln_type="SQL Injection",
                        cwe_id="CWE-89",
                        owasp="A03:2021-Injection",
                        severity="High",
                        confidence="High",
                        is_confirmed=True,
                        node=node,
                        detection_rule="AST Call to SQL execute() with dynamically formatted/concatenated query",
                        description="Dynamically constructed SQL query passed to execute().",
                        explanation="Concatenating or interpolating variables directly into SQL strings allows attackers to alter query logic.",
                        recommendation="Use parameterized queries with placeholders (? or %s) and pass parameters separately.",
                        safe_code='cursor.execute("SELECT * FROM users WHERE name = ?", (user_data,))',
                    )

        # 2. Command Injection
        if callee in {"os.system", "os.popen"}:
            self._add(
                rule_id="PY-CMDI-001",
                vuln_type="Command Injection",
                cwe_id="CWE-78",
                owasp="A03:2021-Injection",
                severity="Critical",
                confidence="High",
                is_confirmed=True,
                node=node,
                detection_rule=f"AST Call to {callee}()",
                description=f"Unsafe shell command execution via {callee}().",
                explanation=f"{callee}() invokes a subshell; untrusted input can execute arbitrary OS commands.",
                recommendation="Replace with subprocess.run([...], shell=False, check=True) using an argument list.",
                safe_code='subprocess.run(["ls", safe_path], shell=False, check=True)',
            )
        elif callee in {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output"}:
            shell_val = kw_map.get("shell")
            if isinstance(shell_val, ast.Constant) and shell_val.value is True:
                self._add(
                    rule_id="PY-CMDI-002",
                    vuln_type="Command Injection",
                    cwe_id="CWE-78",
                    owasp="A03:2021-Injection",
                    severity="High",
                    confidence="High",
                    is_confirmed=True,
                    node=node,
                    detection_rule=f"AST Call to {callee}() with shell=True",
                    description=f"{callee}() invoked with shell=True.",
                    explanation="Enabling shell=True passes the command through the system shell, enabling command injection.",
                    recommendation="Pass command arguments as a list and set shell=False (the default).",
                    safe_code='subprocess.run(["cmd", arg1], shell=False, check=True)',
                )

        # 3. Cross-Site Scripting (XSS)
        if callee in {"render_template_string", "markupsafe.Markup", "Markup"}:
            if node.args and (_is_dynamic_string(node.args[0]) or isinstance(node.args[0], ast.Name)):
                self._add(
                    rule_id="PY-XSS-001",
                    vuln_type="Cross-Site Scripting (XSS)",
                    cwe_id="CWE-79",
                    owasp="A03:2021-Injection",
                    severity="High",
                    confidence="Medium",
                    is_confirmed=False,
                    node=node,
                    detection_rule=f"AST Call to {callee}() with dynamic/untrusted template content",
                    description=f"Potential XSS via {callee}() with non-constant HTML/template input.",
                    explanation="Rendering unescaped user data directly in HTML templates allows arbitrary JavaScript execution in victims' browsers.",
                    recommendation="Use render_template() with Jinja2 auto-escaping or html.escape() before rendering.",
                    safe_code='return render_template("page.html", content=user_input)',
                )

        # 5. Insecure Deserialization
        if callee in {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "marshal.load"}:
            self._add(
                rule_id="PY-DESER-001",
                vuln_type="Insecure Deserialization",
                cwe_id="CWE-502",
                owasp="A08:2021-Software and Data Integrity Failures",
                severity="Critical",
                confidence="High",
                is_confirmed=True,
                node=node,
                detection_rule=f"AST Call to unsafe deserializer {callee}()",
                description=f"Insecure deserialization using {callee}().",
                explanation="Python pickle/marshal can execute arbitrary code during deserialization of untrusted payloads.",
                recommendation="Use JSON (json.loads) or another data-only format instead of pickle.",
                safe_code="data = json.loads(raw_payload)",
            )
        elif callee == "yaml.load":
            loader = kw_map.get("Loader")
            loader_name = get_qualified_name(loader) if loader else ""
            if "SafeLoader" not in loader_name and "CSafeLoader" not in loader_name:
                self._add(
                    rule_id="PY-DESER-002",
                    vuln_type="Insecure Deserialization",
                    cwe_id="CWE-502",
                    owasp="A08:2021-Software and Data Integrity Failures",
                    severity="High",
                    confidence="High",
                    is_confirmed=True,
                    node=node,
                    detection_rule="AST Call to yaml.load() without SafeLoader",
                    description="yaml.load() called without SafeLoader.",
                    explanation="Default yaml.load() can instantiate arbitrary Python objects from crafted YAML.",
                    recommendation="Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                    safe_code="data = yaml.safe_load(raw_yaml)",
                )

        # 6. Path Traversal
        if callee in {"open", "os.remove", "os.unlink", "shutil.copy", "shutil.move"} and node.args:
            arg0 = node.args[0]
            arg_text = ast.unparse(arg0) if hasattr(ast, "unparse") else ""
            if ".." in arg_text or _is_dynamic_string(arg0):
                self._add(
                    rule_id="PY-PATH-001",
                    vuln_type="Path Traversal",
                    cwe_id="CWE-22",
                    owasp="A01:2021-Broken Access Control",
                    severity="High",
                    confidence="Medium",
                    is_confirmed=".." in arg_text,
                    node=node,
                    detection_rule=f"AST Call to {callee}() with dynamic or parent-traversal path",
                    description=f"Potential path traversal in {callee}().",
                    explanation="Constructing file paths dynamically or with '..' allows attackers to read/overwrite arbitrary files.",
                    recommendation="Normalize with os.path.realpath() and verify it stays within the intended base directory.",
                    safe_code='safe_path = os.path.realpath(os.path.join(BASE_DIR, os.path.basename(filename)))',
                )

        # 7. Unsafe File Handling (predictable temp files)
        if callee in {"tempfile.mktemp", "os.tempnam", "os.tmpnam"}:
            self._add(
                rule_id="PY-FILE-001",
                vuln_type="Unsafe File Handling",
                cwe_id="CWE-377",
                owasp="A04:2021-Insecure Design",
                severity="Medium",
                confidence="High",
                is_confirmed=True,
                node=node,
                detection_rule=f"AST Call to insecure temporary file function {callee}()",
                description=f"Insecure temporary file creation via {callee}().",
                explanation="mktemp() creates a race condition (TOCTOU) allowing symlink/file hijacking.",
                recommendation="Use tempfile.NamedTemporaryFile() or tempfile.mkstemp().",
                safe_code="with tempfile.NamedTemporaryFile(delete=True) as tmp:\n    ...",
            )

        # 8. Weak Cryptographic Practices
        if callee in {"hashlib.md5", "hashlib.sha1", "md5", "sha1"}:
            self._add(
                rule_id="PY-CRYPTO-001",
                vuln_type="Weak Cryptographic Practices",
                cwe_id="CWE-327",
                owasp="A02:2021-Cryptographic Failures",
                severity="Medium",
                confidence="High",
                is_confirmed=True,
                node=node,
                detection_rule=f"AST Call to weak hash algorithm {callee}()",
                description=f"Weak cryptographic hash function {callee}() used.",
                explanation="MD5 and SHA-1 are vulnerable to practical collision attacks and unsuitable for security.",
                recommendation="Use hashlib.sha256() for integrity or bcrypt/argon2/pbkdf2_hmac for passwords.",
                safe_code="digest = hashlib.sha256(data).hexdigest()",
            )

        # 9. Unsafe Dynamic Code Execution
        if callee in {"eval", "exec"}:
            self._add(
                rule_id="PY-EXEC-001",
                vuln_type="Unsafe Dynamic Code Execution",
                cwe_id="CWE-95",
                owasp="A03:2021-Injection",
                severity="Critical",
                confidence="High",
                is_confirmed=True,
                node=node,
                detection_rule=f"AST Call to {callee}()",
                description=f"Dangerous use of {callee}() for dynamic code execution.",
                explanation=f"{callee}() executes arbitrary Python code strings and can lead to full Remote Code Execution (RCE).",
                recommendation="Use ast.literal_eval() for safe literal parsing or json.loads() for structured data.",
                safe_code="result = ast.literal_eval(expr)",
            )

        # 10. Insecure Random Number Generation
        if callee in {"random.random", "random.randint", "random.choice", "random.randrange"}:
            self._add(
                rule_id="PY-RAND-001",
                vuln_type="Insecure Random Number Generation",
                cwe_id="CWE-338",
                owasp="A02:2021-Cryptographic Failures",
                severity="Medium",
                confidence="Medium",
                is_confirmed=False,
                node=node,
                detection_rule=f"AST Call to non-cryptographic PRNG {callee}()",
                description=f"Non-cryptographic random generator {callee}() used.",
                explanation="Python's random module uses Mersenne Twister, which is predictable and unsafe for tokens/keys/sessions.",
                recommendation="Use Python's `secrets` module (secrets.token_hex, secrets.randbelow) for security-sensitive values.",
                safe_code="token = secrets.token_hex(32)",
            )

        # 11. Unsafe Input Handling
        if callee == "input":
            self._add(
                rule_id="PY-INPUT-001",
                vuln_type="Unsafe Input Handling",
                cwe_id="CWE-20",
                owasp="A03:2021-Injection",
                severity="Low",
                confidence="Medium",
                is_confirmed=False,
                node=node,
                detection_rule="AST Call to unvalidated input()",
                description="External user input captured via input().",
                explanation="User-controlled input must be validated, length-bounded, and sanitized before downstream use.",
                recommendation="Validate type, format, and allowed bounds immediately after reading input.",
                safe_code="user_val = validate_input(input('Enter value: ').strip())",
            )

        # 12. Insecure Network Communication
        if callee.startswith(("requests.", "urllib.request.", "httpx.")):
            verify_kw = kw_map.get("verify")
            if isinstance(verify_kw, ast.Constant) and verify_kw.value is False:
                self._add(
                    rule_id="PY-NET-001",
                    vuln_type="Insecure Network Communication",
                    cwe_id="CWE-295",
                    owasp="A02:2021-Cryptographic Failures",
                    severity="High",
                    confidence="High",
                    is_confirmed=True,
                    node=node,
                    detection_rule=f"AST Call to {callee}() with verify=False",
                    description="TLS certificate verification disabled (verify=False).",
                    explanation="Disabling SSL/TLS certificate verification exposes communications to Man-in-the-Middle (MitM) attacks.",
                    recommendation="Remove verify=False or specify a valid CA bundle path.",
                    safe_code=f"{callee}(url, verify=True, timeout=10)",
                )
            elif node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                if node.args[0].value.lower().startswith("http://"):
                    self._add(
                        rule_id="PY-NET-002",
                        vuln_type="Insecure Network Communication",
                        cwe_id="CWE-319",
                        owasp="A02:2021-Cryptographic Failures",
                        severity="Medium",
                        confidence="High",
                        is_confirmed=True,
                        node=node,
                        detection_rule=f"AST Call to {callee}() over plaintext HTTP",
                        description="Cleartext HTTP URL used in network request.",
                        explanation="Plaintext HTTP transmits data and credentials without encryption.",
                        recommendation="Use HTTPS (https://) for all external network requests.",
                        safe_code=f'{callee}("{node.args[0].value.replace("http://", "https://", 1)}", timeout=10)',
                    )

        self.generic_visit(node)
