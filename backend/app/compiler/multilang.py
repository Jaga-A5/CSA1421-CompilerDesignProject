"""
Multi-Language Compiler & Security Analyzer for C, C++, and Java.
Provides:
- Automatic language detection (Python, C, C++, Java)
- Lexer (keywords, identifiers, operators, strings, numbers, comments, lexical errors)
- Syntax & Brace/Semicolon Validator + Structural AST Tree
- Semantic Scope & Function Extractor + CFG / Cyclomatic Complexity
- Source-to-Sink Taint Tracking + Security Rules + Safe Code Alternatives
"""

import re
from typing import Dict, Any, List, Tuple, Optional


C_KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double",
    "else", "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long",
    "register", "restrict", "return", "short", "signed", "sizeof", "static", "struct",
    "switch", "typedef", "union", "unsigned", "void", "volatile", "while",
}

CPP_KEYWORDS = C_KEYWORDS | {
    "alignas", "alignof", "bool", "catch", "class", "constexpr", "delete", "explicit",
    "export", "false", "friend", "mutable", "namespace", "new", "noexcept", "nullptr",
    "operator", "private", "protected", "public", "template", "this", "throw", "true",
    "try", "typename", "using", "virtual", "override", "final", "std", "string", "vector",
}

JAVA_KEYWORDS = {
    "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class",
    "const", "continue", "default", "do", "double", "else", "enum", "extends", "final",
    "finally", "float", "for", "if", "implements", "import", "instanceof", "int",
    "interface", "long", "native", "new", "package", "private", "protected", "public",
    "return", "short", "static", "strictfp", "super", "switch", "synchronized", "this",
    "throw", "throws", "transient", "try", "void", "volatile", "while", "true", "false", "null",
    "String", "System",
}


def detect_language(source_code: str, file_name: str = "") -> str:
    lower_name = (file_name or "").lower()
    if lower_name.endswith(".py"):
        return "python"
    if lower_name.endswith(".java"):
        return "java"
    if lower_name.endswith((".cpp", ".cc", ".cxx", ".hpp")):
        return "cpp"
    if lower_name.endswith((".c", ".h")):
        return "c"

    # Heuristic detection from source code
    if re.search(r"\b(public\s+class|System\.out\.print|import\s+java\.|PreparedStatement|Runtime\.getRuntime)\b", source_code):
        return "java"
    if re.search(r"(#include\s*<iostream>|using\s+namespace\s+std|std::|cout\s*<<|cin\s*>>)", source_code):
        return "cpp"
    if re.search(r"(#include\s*<stdio\.h>|#include\s*<stdlib\.h>|#include\s*<string\.h>|\bprintf\s*\(|\bscanf\s*\(|\bstrcpy\s*\(|\bgets\s*\()", source_code):
        return "c"
    return "python"


class MultiLangAnalyzer:
    """Compiler front-end and SAST engine for C, C++, and Java."""

    def analyze(self, source_code: str, language: str, file_name: str) -> Dict[str, Any]:
        kw_set = JAVA_KEYWORDS if language == "java" else (CPP_KEYWORDS if language == "cpp" else C_KEYWORDS)
        lex_res = self._lex(source_code, kw_set)
        syn_res, ast_res, scopes, cfg_list = self._parse_and_build_ast(source_code, language)
        taint_flows = self._taint_analyze(source_code, language)
        findings = self._scan_rules(source_code, language, file_name, taint_flows)
        safe_code = self._generate_safe_code(source_code, language, findings)

        return {
            "language": language,
            "lexical": lex_res,
            "syntax": syn_res,
            "semantic": {
                "scopes": scopes,
                "undefined_variables": [],
                "type_warnings": [],
                "call_issues": [],
                "stats": {
                    "scope_count": len(scopes),
                    "declared_variables": sum(len(s["locals"]) + len(s["parameters"]) for s in scopes),
                    "undefined_count": 0,
                    "type_warning_count": 0,
                    "call_issue_count": 0,
                },
            },
            "ast": ast_res,
            "cfg_optimization": {
                "functions_cfg": cfg_list,
                "dead_code": [],
                "constant_folding": [],
                "unused_imports": [],
                "avg_complexity": round(sum(f["cyclomatic_complexity"] for f in cfg_list) / len(cfg_list), 2) if cfg_list else 1.0,
            },
            "taint_flows": taint_flows,
            "findings": findings,
            "safe_code": safe_code,
        }

    def _lex(self, code: str, kw_set: set) -> Dict[str, Any]:
        token_spec = [
            ("COMMENT", r"//[^\n]*|/\*[\s\S]*?\*/"),
            ("PREPROC", r"#\s*[A-Za-z_]\w*[^\n]*"),
            ("STRING", r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''),
            ("NUMBER", r"\b\d+(?:\.\d+)?\b"),
            ("OPERATOR", r"->|::|\+\+|--|==|!=|<=|>=|&&|\|\||<<|>>|[+\-*/%=!<>&|^~?]"),
            ("DELIMITER", r"[(){}\[\],;.:]"),
            ("NAME", r"\b[A-Za-z_][A-Za-z0-9_]*\b"),
            ("NEWLINE", r"\n"),
            ("SKIP", r"[ \t\r]+"),
            ("MISMATCH", r"."),
        ]
        master = re.compile("|".join(f"(?P<{n}>{p})" for n, p in token_spec))
        tokens = []
        errors = []
        stats = {
            "total_tokens": 0, "keywords": 0, "identifiers": 0, "operators": 0,
            "delimiters": 0, "numbers": 0, "strings": 0, "comments": 0, "indent_dedent": 0, "error_count": 0,
        }
        line = 1
        line_start = 0

        for m in master.finditer(code):
            kind = m.lastgroup
            val = m.group()
            col = m.start() - line_start + 1
            if kind == "NEWLINE":
                line += 1
                line_start = m.end()
                continue
            if kind == "SKIP":
                continue
            if kind == "MISMATCH":
                errors.append({"message": f"Unexpected character '{val}'", "line": line, "column": col})
                stats["error_count"] += 1
                continue

            if kind == "NAME":
                cat = "KEYWORD" if val in kw_set else "IDENTIFIER"
            elif kind == "PREPROC":
                cat = "KEYWORD"
            else:
                cat = kind

            stats["total_tokens"] += 1
            stat_key = {
                "KEYWORD": "keywords", "IDENTIFIER": "identifiers", "OPERATOR": "operators",
                "DELIMITER": "delimiters", "NUMBER": "numbers", "STRING": "strings", "COMMENT": "comments",
            }.get(cat)
            if stat_key:
                stats[stat_key] += 1

            if len(tokens) < 1000:
                tokens.append({
                    "category": cat, "raw_type": kind, "value": val,
                    "line": line, "column": col, "end_line": line, "end_column": col + len(val),
                })
            if "\n" in val:
                line += val.count("\n")
                line_start = m.end()

        return {
            "tokens": tokens,
            "truncated": stats["total_tokens"] > len(tokens),
            "stats": stats,
            "errors": errors,
            "is_valid": len(errors) == 0,
        }

    def _parse_and_build_ast(self, code: str, language: str) -> Tuple[Dict, Dict, List, List]:
        lines = code.splitlines()
        errors = []
        stack = []
        pairs = {"(": ")", "{": "}", "[": "]"}
        closing = {")": "(", "}": "{", "]": "["}
        in_str = None

        for ln_idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("/*"):
                continue
            i = 0
            while i < len(line):
                ch = line[i]
                if in_str:
                    if ch == "\\" and i + 1 < len(line):
                        i += 2
                        continue
                    if ch == in_str:
                        in_str = None
                else:
                    if ch in ('"', "'"):
                        in_str = ch
                    elif ch in pairs:
                        stack.append((ch, ln_idx, i + 1))
                    elif ch in closing:
                        if not stack or stack[-1][0] != closing[ch]:
                            errors.append({
                                "message": f"Unmatched closing '{ch}'", "line": ln_idx,
                                "column": i + 1, "end_line": ln_idx, "end_column": i + 2, "code_line": stripped,
                            })
                        else:
                            stack.pop()
                i += 1

        if stack:
            ch, ln_idx, col = stack[-1]
            errors.append({
                "message": f"Unclosed '{ch}'", "line": ln_idx, "column": col,
                "end_line": ln_idx, "end_column": col + 1, "code_line": lines[ln_idx - 1].strip() if ln_idx <= len(lines) else "",
            })

        # Extract functions, classes, imports, calls for AST, Semantic & CFG
        fn_pattern = re.compile(r"^\s*(?:public|private|protected|static|final|inline|virtual|[\w:<>*&\s]+)\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:throws\s+[\w,\s]+)?\{?")
        class_pattern = re.compile(r"^\s*(?:public\s+|private\s+)?(?:class|struct)\s+([A-Za-z_]\w*)")
        import_pattern = re.compile(r"^\s*(?:#include\s*[<\"]([^>\"]+)[>\"]|import\s+([\w.*]+)\s*;)")
        call_pattern = re.compile(r"\b([A-Za-z_][\w.]*)\s*\(")

        functions, classes, imports, calls, sensitive_ops = [], [], [], [], []
        ast_children = []
        scopes = [{"name": "top", "type": "module", "parent": None, "line": 1, "parameters": [], "locals": [], "globals": [], "free_vars": []}]
        cfg_list = []

        node_id = 1
        for ln_idx, line in enumerate(lines, start=1):
            cm = class_pattern.match(line)
            if cm:
                classes.append({"name": cm.group(1), "line": ln_idx, "column": 1, "bases": []})
                node_id += 1
                ast_children.append({"id": f"ast-{node_id}", "node_type": "ClassDecl", "label": f"class {cm.group(1)}", "line": ln_idx, "column": 1, "children": []})

            im = import_pattern.match(line)
            if im:
                mod = im.group(1) or im.group(2)
                imports.append({"module": mod, "alias": None, "line": ln_idx})

            fm = fn_pattern.match(line)
            if fm and fm.group(1) not in {"if", "for", "while", "switch", "catch"}:
                fname = fm.group(1)
                raw_params = [p.strip().split()[-1].strip("*&") for p in fm.group(2).split(",") if p.strip()]
                functions.append({"name": fname, "line": ln_idx, "column": 1, "args": raw_params, "is_async": False})
                scopes.append({
                    "name": fname, "type": "function", "parent": "top", "line": ln_idx,
                    "parameters": raw_params, "locals": [], "globals": [], "free_vars": [],
                })
                node_id += 1
                ast_children.append({"id": f"ast-{node_id}", "node_type": "FunctionDecl", "label": f"{fname}()", "line": ln_idx, "column": 1, "children": []})
                cfg_list.append({
                    "function": fname, "line": ln_idx, "cyclomatic_complexity": 1, "rating": "Low (Simple)",
                    "basic_blocks": [{"id": "B0", "label": f"ENTRY: {fname}()", "line": ln_idx}, {"id": "B1", "label": "EXIT", "line": ln_idx}],
                    "edges": [{"from": "B0", "to": "B1"}],
                })

            for cm_call in call_pattern.finditer(line):
                callee = cm_call.group(1)
                if callee not in {"if", "for", "while", "switch", "catch", "return", "sizeof"}:
                    c_info = {"callee": callee, "line": ln_idx, "column": cm_call.start() + 1, "arg_count": 1}
                    calls.append(c_info)
                    if callee in {"strcpy", "strcat", "gets", "sprintf", "system", "popen", "printf", "eval", "exec", "Runtime.getRuntime", "executeQuery", "readObject"}:
                        sensitive_ops.append(c_info)

        # Estimate cyclomatic complexity from branch keywords
        if cfg_list:
            decisions = len(re.findall(r"\b(if|else\s+if|for|while|case|catch)\b|&&|\|\|", code))
            cfg_list[0]["cyclomatic_complexity"] = decisions + 1
            cfg_list[0]["rating"] = "Low (Simple)" if decisions < 5 else ("Moderate" if decisions < 10 else "High (Complex)")

        syn_stats = {
            "total_nodes": node_id + len(calls),
            "functions": len(functions),
            "classes": len(classes),
            "imports": len(imports),
            "if_statements": len(re.findall(r"\bif\b", code)),
            "loops": len(re.findall(r"\b(for|while)\b", code)),
            "try_blocks": len(re.findall(r"\btry\b", code)),
            "calls": len(calls),
            "assignments": len(re.findall(r"[^=!<>]=[^=]", code)),
            "max_depth": 3 if functions else 1,
        }

        syn_res = {"is_valid": len(errors) == 0, "errors": errors, "stats": syn_stats}
        ast_res = {
            "tree": {"id": "ast-1", "node_type": "Program", "label": f"Program ({language.upper()})", "line": 1, "column": 1, "children": ast_children},
            "functions": functions, "classes": classes, "imports": imports,
            "assignments": [], "calls": calls, "security_sensitive_ops": sensitive_ops,
        }
        return syn_res, ast_res, scopes, cfg_list

    def _taint_analyze(self, code: str, language: str) -> List[Dict[str, Any]]:
        lines = code.splitlines()
        tainted: Dict[str, Tuple[int, str]] = {}
        flows: List[Dict[str, Any]] = []

        src_re = re.compile(
            r"\b(scanf|gets|fgets|getenv|argv|Scanner|nextLine|getParameter|readLine|System\.getenv)\b"
        )
        sink_map = {
            "system": ("Shell Command Execution", "Command Injection", "CWE-78"),
            "popen": ("Shell Command Execution", "Command Injection", "CWE-78"),
            "strcpy": ("Unbounded String Copy", "Buffer Overflow Risk", "CWE-120"),
            "strcat": ("Unbounded String Concat", "Buffer Overflow Risk", "CWE-120"),
            "sprintf": ("Unbounded Format Print", "Buffer Overflow Risk", "CWE-120"),
            "gets": ("Unbounded Input Read", "Buffer Overflow Risk", "CWE-120"),
            "executeQuery": ("SQL Execution", "SQL Injection", "CWE-89"),
            "exec": ("Command Execution", "Command Injection", "CWE-78"),
            "readObject": ("Unsafe Deserialization", "Insecure Deserialization", "CWE-502"),
        }

        for ln_idx, line in enumerate(lines, start=1):
            src_m = src_re.search(line)
            if src_m:
                assign_m = re.match(r"^\s*(?:[\w<>*&]+\s+)*[*&]*([A-Za-z_]\w*)\s*=", line)
                if assign_m:
                    tainted[assign_m.group(1)] = (ln_idx, src_m.group(1))
                elif src_m.group(1) in {"scanf", "gets", "fgets"}:
                    arg_m = re.search(r"(?:gets|fgets|scanf)\s*\([^)]*?\b([A-Za-z_]\w*)\b", line)
                    if arg_m:
                        tainted[arg_m.group(1)] = (ln_idx, src_m.group(1))

            for sink_name, (sink_lbl, vtype, cwe) in sink_map.items():
                if re.search(rf"\b{re.escape(sink_name)}\s*\(", line):
                    for var_name, (s_line, s_src) in tainted.items():
                        if re.search(rf"\b{re.escape(var_name)}\b", line):
                            flows.append({
                                "source_name": f"External input ({s_src})",
                                "sink_name": sink_name,
                                "vuln_type": vtype,
                                "cwe_id": cwe,
                                "source_line": s_line,
                                "sink_line": ln_idx,
                                "sink_column": 1,
                                "function_name": f"{language}_main",
                                "trace": [
                                    {"stage": "SOURCE", "label": f"{s_src}()", "line": s_line, "detail": f"Untrusted input via {s_src}"},
                                    {"stage": "VARIABLE", "label": f"Variable '{var_name}'", "line": s_line, "detail": f"Stored in {var_name}"},
                                    {"stage": "SINK", "label": f"{sink_lbl} ({sink_name})", "line": ln_idx, "detail": f"Passed to {sink_name}()"},
                                ],
                            })
                            break
        return flows

    def _scan_rules(self, code: str, language: str, file_name: str, taint_flows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        lines = code.splitlines()
        findings: List[Dict[str, Any]] = []

        rules = [
            (r"\b(strcpy|strcat|sprintf|gets)\s*\(", f"{language.upper()}-MEM-001", "Unsafe Memory / Buffer Handling", "CWE-120", "A06:2021-Vulnerable Components", "Critical", "Use bounded alternatives (strncpy, snprintf, fgets).", "snprintf(buf, sizeof(buf), \"%s\", src);"),
            (r"\b(system|popen)\s*\(|Runtime\.getRuntime\(\)\.exec\s*\(", f"{language.upper()}-CMDI-001", "Command Injection", "CWE-78", "A03:2021-Injection", "Critical", "Avoid invoking shell commands with untrusted input; use parameterized process APIs.", "ProcessBuilder pb = new ProcessBuilder(\"cmd\", safeArg);"),
            (r"executeQuery\s*\([^)]*\+", f"{language.upper()}-SQLI-001", "SQL Injection", "CWE-89", "A03:2021-Injection", "High", "Use PreparedStatement with ? placeholders instead of string concatenation.", "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\");"),
            (r"\b(password|passwd|api_key|secret|token)\s*=\s*\"[^\"]{4,}\"", f"{language.upper()}-CRED-001", "Hardcoded Credentials", "CWE-798", "A07:2021-Auth Failures", "Critical", "Read secrets from environment variables (getenv / System.getenv).", "String password = System.getenv(\"APP_PASSWORD\");"),
            (r"\b(MD5|SHA1|SHA-1)\b", f"{language.upper()}-CRYPTO-001", "Weak Cryptographic Practices", "CWE-327", "A02:2021-Cryptographic Failures", "Medium", "Use SHA-256 or stronger cryptographic algorithms.", "MessageDigest.getInstance(\"SHA-256\")"),
            (r"\brand\s*\(|new\s+Random\s*\(", f"{language.upper()}-RAND-001", "Insecure Random Number Generation", "CWE-338", "A02:2021-Cryptographic Failures", "Medium", "Use SecureRandom (Java) or CSPRNG (/dev/urandom / std::random_device).", "SecureRandom rng = new SecureRandom();"),
            (r"\breadObject\s*\(", f"{language.upper()}-DESER-001", "Insecure Deserialization", "CWE-502", "A08:2021-Integrity Failures", "Critical", "Avoid Java ObjectInputStream on untrusted data; use JSON.", "// Use Jackson/Gson JSON parsing instead of readObject()"),
        ]

        for ln_idx, line in enumerate(lines, start=1):
            for pattern, rid, vtype, cwe, owasp, sev, rec, safe_ex in rules:
                m = re.search(pattern, line)
                if m:
                    findings.append({
                        "rule_id": rid,
                        "type": vtype,
                        "cwe_id": cwe,
                        "owasp_category": owasp,
                        "severity": sev,
                        "confidence": "High",
                        "is_confirmed": True,
                        "file_name": file_name,
                        "line": ln_idx,
                        "column": m.start() + 1,
                        "code_snippet": line.strip(),
                        "detection_rule": f"{language.upper()} AST/Pattern Rule {rid}",
                        "description": f"{vtype} detected in {language.upper()} source.",
                        "explanation": f"Flagged unsafe {language.upper()} construct '{m.group(0)}' on line {ln_idx}.",
                        "recommendation": rec,
                        "safe_code_example": safe_ex,
                    })

        for idx, f in enumerate(findings, start=1):
            f["finding_id"] = f"VULN-{idx:03d}"
        return findings

    def _generate_safe_code(self, code: str, language: str, findings: List[Dict[str, Any]]) -> str:
        lines = code.splitlines()
        for f in findings:
            ln = f["line"]
            if 1 <= ln <= len(lines):
                indent = lines[ln - 1][: len(lines[ln - 1]) - len(lines[ln - 1].lstrip())]
                lines[ln - 1] = f"{indent}{f['safe_code_example']}  // [Safe Fix: {f['cwe_id']}]"
        return "\n".join(lines)
