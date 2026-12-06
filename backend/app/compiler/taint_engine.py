"""
Phase 7: Taint & Data-Flow Analysis Engine.
Implements scoped source-to-sink taint tracking on Python AST:
- Taint sources: input(), HTTP request params, os.environ/os.getenv, sys.argv
- Assignment & transformation propagation: +, f-strings, .format(), %, variable aliasing
- Sanitizer recognition: shlex.quote, html.escape, int(), os.path.basename, secure_filename, etc.
- Sensitive sinks: SQL execution, shell commands, eval/exec, file access, deserialization, XSS
- Produces full SOURCE -> VARIABLE -> TRANSFORMATION -> SINK traces.
"""

import ast
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Any, Set
from .ast_analyzer import get_qualified_name


TAINT_SOURCE_CALLS = {
    "input": "User input (input())",
    "os.getenv": "Environment variable (os.getenv)",
    "os.environ.get": "Environment variable (os.environ.get)",
    "request.args.get": "HTTP query parameter (request.args.get)",
    "request.form.get": "HTTP form parameter (request.form.get)",
    "request.headers.get": "HTTP header (request.headers.get)",
    "request.cookies.get": "HTTP cookie (request.cookies.get)",
    "request.get_json": "HTTP JSON body (request.get_json)",
    "request.values.get": "HTTP request value (request.values.get)",
}

TAINT_SOURCE_ATTRS = {
    "request.args": "HTTP query parameters (request.args)",
    "request.form": "HTTP form data (request.form)",
    "request.json": "HTTP JSON payload (request.json)",
    "request.data": "HTTP raw body (request.data)",
    "request.values": "HTTP request values (request.values)",
    "request.cookies": "HTTP cookies (request.cookies)",
    "request.headers": "HTTP headers (request.headers)",
    "os.environ": "Environment variables (os.environ)",
    "sys.argv": "CLI arguments (sys.argv)",
}

SANITIZER_CALLS = {
    "shlex.quote",
    "html.escape",
    "markupsafe.escape",
    "escape",
    "bleach.clean",
    "int",
    "float",
    "bool",
    "os.path.basename",
    "secure_filename",
    "werkzeug.utils.secure_filename",
    "re.escape",
    "urllib.parse.quote",
}

SINK_DEFINITIONS = {
    "execute": ("SQL Execution", "SQL Injection", "CWE-89"),
    "executemany": ("SQL Execution", "SQL Injection", "CWE-89"),
    "os.system": ("Shell Command Execution", "Command Injection", "CWE-78"),
    "os.popen": ("Shell Command Execution", "Command Injection", "CWE-78"),
    "subprocess.run": ("Shell Command Execution", "Command Injection", "CWE-78"),
    "subprocess.call": ("Shell Command Execution", "Command Injection", "CWE-78"),
    "subprocess.Popen": ("Shell Command Execution", "Command Injection", "CWE-78"),
    "subprocess.check_output": ("Shell Command Execution", "Command Injection", "CWE-78"),
    "eval": ("Dynamic Code Execution", "Unsafe Dynamic Code Execution", "CWE-95"),
    "exec": ("Dynamic Code Execution", "Unsafe Dynamic Code Execution", "CWE-95"),
    "compile": ("Dynamic Code Execution", "Unsafe Dynamic Code Execution", "CWE-95"),
    "open": ("File Access", "Path Traversal", "CWE-22"),
    "os.remove": ("File Access", "Path Traversal", "CWE-22"),
    "os.unlink": ("File Access", "Path Traversal", "CWE-22"),
    "pickle.loads": ("Unsafe Deserialization", "Insecure Deserialization", "CWE-502"),
    "pickle.load": ("Unsafe Deserialization", "Insecure Deserialization", "CWE-502"),
    "yaml.load": ("Unsafe Deserialization", "Insecure Deserialization", "CWE-502"),
    "marshal.loads": ("Unsafe Deserialization", "Insecure Deserialization", "CWE-502"),
    "render_template_string": ("Template Rendering", "Cross-Site Scripting (XSS)", "CWE-79"),
}


@dataclass
class TaintHop:
    stage: str  # SOURCE | VARIABLE | TRANSFORMATION | SINK
    label: str
    line: int
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TaintFlow:
    source_name: str
    sink_name: str
    vuln_type: str
    cwe_id: str
    source_line: int
    sink_line: int
    sink_column: int
    function_name: str
    trace: List[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class TaintAnalyzer:
    """Performs intra-procedural and basic function-level taint analysis on Python AST."""

    def analyze(self, tree: Optional[ast.Module]) -> List[Dict[str, Any]]:
        if tree is None:
            return []

        flows: List[TaintFlow] = []

        # Analyze module-level statements
        module_stmts = [
            n for n in tree.body
            if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        ]
        flows.extend(self._analyze_block(module_stmts, "<module>", initial_taint={}))

        # Analyze each function (including methods in classes)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                initial_taint: Dict[str, List[TaintHop]] = {}
                if self._is_route_handler(node):
                    for arg in node.args.args:
                        if arg.arg not in {"self", "cls"}:
                            initial_taint[arg.arg] = [
                                TaintHop(
                                    stage="SOURCE",
                                    label=f"Route parameter '{arg.arg}'",
                                    line=node.lineno,
                                    detail="HTTP route handler parameter treated as untrusted external input",
                                )
                            ]
                flows.extend(self._analyze_block(node.body, node.name, initial_taint=initial_taint))

        return [f.to_dict() for f in flows]

    @staticmethod
    def _is_route_handler(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for dec in fn_node.decorator_list:
            qname = get_qualified_name(dec)
            if "route" in qname or any(m in qname for m in (".get", ".post", ".put", ".delete")):
                return True
        return False

    def _analyze_block(
        self,
        stmts: List[ast.stmt],
        function_name: str,
        initial_taint: Dict[str, List[TaintHop]],
    ) -> List[TaintFlow]:
        tainted_vars: Dict[str, List[TaintHop]] = {k: list(v) for k, v in initial_taint.items()}
        flows: List[TaintFlow] = []

        def visit_stmts(block: List[ast.stmt]) -> None:
            for stmt in block:
                if isinstance(stmt, ast.Assign):
                    rhs_trace = self._eval_expr_taint(stmt.value, tainted_vars, stmt.lineno)
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            if rhs_trace is not None:
                                var_hop = TaintHop(
                                    stage="VARIABLE",
                                    label=f"Variable '{target.id}'",
                                    line=stmt.lineno,
                                    detail=f"Assigned tainted value to '{target.id}'",
                                )
                                tainted_vars[target.id] = rhs_trace + [var_hop]
                            else:
                                tainted_vars.pop(target.id, None)
                    self._check_sinks_in_node(stmt.value, tainted_vars, function_name, flows)

                elif isinstance(stmt, ast.AnnAssign) and stmt.value:
                    rhs_trace = self._eval_expr_taint(stmt.value, tainted_vars, stmt.lineno)
                    if isinstance(stmt.target, ast.Name):
                        if rhs_trace is not None:
                            tainted_vars[stmt.target.id] = rhs_trace + [
                                TaintHop(
                                    stage="VARIABLE",
                                    label=f"Variable '{stmt.target.id}'",
                                    line=stmt.lineno,
                                    detail=f"Assigned tainted value to '{stmt.target.id}'",
                                )
                            ]
                        else:
                            tainted_vars.pop(stmt.target.id, None)
                    self._check_sinks_in_node(stmt.value, tainted_vars, function_name, flows)

                elif isinstance(stmt, ast.AugAssign):
                    rhs_trace = self._eval_expr_taint(stmt.value, tainted_vars, stmt.lineno)
                    if isinstance(stmt.target, ast.Name) and rhs_trace is not None:
                        tainted_vars[stmt.target.id] = rhs_trace + [
                            TaintHop(
                                stage="TRANSFORMATION",
                                label=f"Augmented assignment to '{stmt.target.id}'",
                                line=stmt.lineno,
                                detail="Tainted data appended/combined",
                            )
                        ]
                    self._check_sinks_in_node(stmt.value, tainted_vars, function_name, flows)

                elif isinstance(stmt, ast.Expr):
                    self._check_sinks_in_node(stmt.value, tainted_vars, function_name, flows)

                elif isinstance(stmt, ast.Return) and stmt.value:
                    self._check_sinks_in_node(stmt.value, tainted_vars, function_name, flows)

                elif isinstance(stmt, ast.If):
                    self._check_sinks_in_node(stmt.test, tainted_vars, function_name, flows)
                    visit_stmts(stmt.body)
                    visit_stmts(stmt.orelse)

                elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                    visit_stmts(stmt.body)
                    visit_stmts(stmt.orelse)

                elif isinstance(stmt, ast.With):
                    for item in stmt.items:
                        self._check_sinks_in_node(item.context_expr, tainted_vars, function_name, flows)
                    visit_stmts(stmt.body)

                elif isinstance(stmt, ast.Try):
                    visit_stmts(stmt.body)
                    for h in stmt.handlers:
                        visit_stmts(h.body)
                    visit_stmts(stmt.orelse)
                    visit_stmts(stmt.finalbody)

        visit_stmts(stmts)
        return flows

    def _eval_expr_taint(
        self,
        expr: ast.AST,
        tainted_vars: Dict[str, List[TaintHop]],
        line: int,
    ) -> Optional[List[TaintHop]]:
        # Check sanitizers first — sanitizers clear taint
        if isinstance(expr, ast.Call):
            callee = get_qualified_name(expr.func)
            if callee in SANITIZER_CALLS:
                return None
            if callee in TAINT_SOURCE_CALLS:
                return [
                    TaintHop(
                        stage="SOURCE",
                        label=TAINT_SOURCE_CALLS[callee],
                        line=getattr(expr, "lineno", line),
                        detail=f"Untrusted input introduced via {callee}()",
                    )
                ]
            # Method call on tainted receiver (e.g., user_data.strip())
            if isinstance(expr.func, ast.Attribute):
                recv_taint = self._eval_expr_taint(expr.func.value, tainted_vars, line)
                if recv_taint is not None:
                    if expr.func.attr == "format":
                        return recv_taint + [
                            TaintHop(
                                stage="TRANSFORMATION",
                                label="String .format()",
                                line=getattr(expr, "lineno", line),
                                detail="Tainted data formatted into string",
                            )
                        ]
                    return recv_taint + [
                        TaintHop(
                            stage="TRANSFORMATION",
                            label=f"Method .{expr.func.attr}()",
                            line=getattr(expr, "lineno", line),
                            detail=f"Tainted value transformed by .{expr.func.attr}()",
                        )
                    ]
                # Check if .format() receives tainted arguments
                if expr.func.attr == "format":
                    for arg in expr.args:
                        arg_taint = self._eval_expr_taint(arg, tainted_vars, line)
                        if arg_taint is not None:
                            return arg_taint + [
                                TaintHop(
                                    stage="TRANSFORMATION",
                                    label="String .format()",
                                    line=getattr(expr, "lineno", line),
                                    detail="Tainted argument interpolated via .format()",
                                )
                            ]

        # Direct attribute or subscript taint source (e.g., request.args['id'])
        if isinstance(expr, ast.Attribute):
            qname = get_qualified_name(expr)
            if qname in TAINT_SOURCE_ATTRS:
                return [
                    TaintHop(
                        stage="SOURCE",
                        label=TAINT_SOURCE_ATTRS[qname],
                        line=getattr(expr, "lineno", line),
                        detail=f"Untrusted input read from {qname}",
                    )
                ]
            return self._eval_expr_taint(expr.value, tainted_vars, line)

        if isinstance(expr, ast.Subscript):
            return self._eval_expr_taint(expr.value, tainted_vars, line)

        if isinstance(expr, ast.Name):
            if expr.id in tainted_vars:
                return list(tainted_vars[expr.id])
            return None

        if isinstance(expr, ast.BinOp):
            left_t = self._eval_expr_taint(expr.left, tainted_vars, line)
            right_t = self._eval_expr_taint(expr.right, tainted_vars, line)
            base = left_t or right_t
            if base is not None:
                op_name = "String concatenation (+)" if isinstance(expr.op, ast.Add) else "String formatting (%)"
                return base + [
                    TaintHop(
                        stage="TRANSFORMATION",
                        label=op_name,
                        line=getattr(expr, "lineno", line),
                        detail=f"Tainted data combined via {op_name}",
                    )
                ]
            return None

        if isinstance(expr, ast.JoinedStr):
            for val in expr.values:
                if isinstance(val, ast.FormattedValue):
                    t = self._eval_expr_taint(val.value, tainted_vars, line)
                    if t is not None:
                        return t + [
                            TaintHop(
                                stage="TRANSFORMATION",
                                label="f-string interpolation",
                                line=getattr(expr, "lineno", line),
                                detail="Tainted expression interpolated into f-string",
                            )
                        ]
            return None

        return None

    def _check_sinks_in_node(
        self,
        node: ast.AST,
        tainted_vars: Dict[str, List[TaintHop]],
        function_name: str,
        flows: List[TaintFlow],
    ) -> None:
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Call):
                continue
            callee = get_qualified_name(sub.func)
            sink_meta = self._match_sink(callee)
            if not sink_meta:
                continue

            sink_label, vuln_type, cwe_id = sink_meta

            # For SQL execute(query, params), only the 1st argument (query) is the SQL sink
            args_to_check = sub.args[:1] if callee.endswith(("execute", "executemany")) else sub.args

            for arg in args_to_check:
                taint_trace = self._eval_expr_taint(arg, tainted_vars, sub.lineno)
                if taint_trace:
                    sink_hop = TaintHop(
                        stage="SINK",
                        label=f"{sink_label} ({callee})",
                        line=sub.lineno,
                        detail=f"Tainted data reaches sensitive sink {callee}()",
                    )
                    full_trace = [h.to_dict() for h in taint_trace] + [sink_hop.to_dict()]
                    flows.append(
                        TaintFlow(
                            source_name=taint_trace[0].label,
                            sink_name=callee,
                            vuln_type=vuln_type,
                            cwe_id=cwe_id,
                            source_line=taint_trace[0].line,
                            sink_line=sub.lineno,
                            sink_column=sub.col_offset + 1,
                            function_name=function_name,
                            trace=full_trace,
                        )
                    )
                    break

    @staticmethod
    def _match_sink(callee: str) -> Optional[tuple]:
        if callee in SINK_DEFINITIONS:
            return SINK_DEFINITIONS[callee]
        for suffix in ("execute", "executemany"):
            if callee.endswith("." + suffix):
                return SINK_DEFINITIONS[suffix]
        return None
