"""
Phase 5D: Abstract Syntax Tree (AST) Analyzer & Visualizer.
Extracts functions, classes, imports, assignments, calls, security-sensitive
operations, and builds a structured JSON tree for interactive visualization.
"""

import ast
from typing import Dict, Any, List, Optional


SECURITY_SENSITIVE_SINKS = {
    "eval", "exec", "compile", "open", "__import__",
    "os.system", "os.popen", "os.spawn", "os.execl",
    "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output",
    "pickle.loads", "pickle.load", "cPickle.loads", "yaml.load", "marshal.loads",
    "hashlib.md5", "hashlib.sha1", "md5", "sha1",
    "random.random", "random.randint", "random.choice",
    "cursor.execute", "execute", "executemany",
    "requests.get", "requests.post", "urllib.request.urlopen",
}


def get_qualified_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = get_qualified_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    if isinstance(node, ast.Call):
        return get_qualified_name(node.func)
    return ""


class ASTAnalyzer:
    """Extracts compiler structural metadata and visualization tree from Python AST."""

    def analyze(self, tree: Optional[ast.Module], max_viz_nodes: int = 300) -> Dict[str, Any]:
        if tree is None:
            return {
                "tree": None,
                "functions": [],
                "classes": [],
                "imports": [],
                "assignments": [],
                "calls": [],
                "security_sensitive_ops": [],
            }

        visitor = _ASTExtractorVisitor()
        visitor.visit(tree)

        node_counter = [0]

        def build_viz_node(node: ast.AST) -> Optional[Dict[str, Any]]:
            if node_counter[0] >= max_viz_nodes:
                return None
            node_counter[0] += 1

            node_type = type(node).__name__
            label = self._node_label(node)
            children_viz = []
            for child in ast.iter_child_nodes(node):
                child_dict = build_viz_node(child)
                if child_dict is not None:
                    children_viz.append(child_dict)

            return {
                "id": f"ast-{node_counter[0]}",
                "node_type": node_type,
                "label": label,
                "line": getattr(node, "lineno", None),
                "column": (getattr(node, "col_offset", 0) + 1) if hasattr(node, "col_offset") else None,
                "children": children_viz,
            }

        viz_tree = build_viz_node(tree)

        return {
            "tree": viz_tree,
            "functions": visitor.functions,
            "classes": visitor.classes,
            "imports": visitor.imports,
            "assignments": visitor.assignments,
            "calls": visitor.calls,
            "security_sensitive_ops": visitor.sensitive_ops,
        }

    @staticmethod
    def _node_label(node: ast.AST) -> str:
        if isinstance(node, ast.Module):
            return "Module"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return f"def {node.name}()"
        if isinstance(node, ast.ClassDef):
            return f"class {node.name}"
        if isinstance(node, ast.Name):
            return f"Name({node.id})"
        if isinstance(node, ast.Constant):
            val = repr(node.value)
            if len(val) > 24:
                val = val[:21] + "..."
            return f"Const({val})"
        if isinstance(node, ast.Call):
            qname = get_qualified_name(node.func) or "call"
            return f"Call({qname})"
        if isinstance(node, ast.Attribute):
            return f"Attr(.{node.attr})"
        if isinstance(node, ast.Import):
            return "Import(" + ", ".join(a.name for a in node.names) + ")"
        if isinstance(node, ast.ImportFrom):
            return f"From({node.module or ''})"
        return type(node).__name__


class _ASTExtractorVisitor(ast.NodeVisitor):
    def __init__(self):
        self.functions: List[Dict[str, Any]] = []
        self.classes: List[Dict[str, Any]] = []
        self.imports: List[Dict[str, Any]] = []
        self.assignments: List[Dict[str, Any]] = []
        self.calls: List[Dict[str, Any]] = []
        self.sensitive_ops: List[Dict[str, Any]] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.functions.append({
            "name": node.name,
            "line": node.lineno,
            "column": node.col_offset + 1,
            "args": [a.arg for a in node.args.args],
            "is_async": False,
        })
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.functions.append({
            "name": node.name,
            "line": node.lineno,
            "column": node.col_offset + 1,
            "args": [a.arg for a in node.args.args],
            "is_async": True,
        })
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.classes.append({
            "name": node.name,
            "line": node.lineno,
            "column": node.col_offset + 1,
            "bases": [get_qualified_name(b) for b in node.bases],
        })
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.imports.append({
                "module": alias.name,
                "alias": alias.asname,
                "line": node.lineno,
            })
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            self.imports.append({
                "module": f"{node.module or ''}.{alias.name}".strip("."),
                "alias": alias.asname,
                "line": node.lineno,
            })
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        targets = [get_qualified_name(t) or ast.dump(t) for t in node.targets]
        self.assignments.append({
            "targets": targets,
            "line": node.lineno,
            "column": node.col_offset + 1,
        })
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        callee = get_qualified_name(node.func)
        call_info = {
            "callee": callee,
            "line": node.lineno,
            "column": node.col_offset + 1,
            "arg_count": len(node.args) + len(node.keywords),
        }
        self.calls.append(call_info)

        if callee in SECURITY_SENSITIVE_SINKS or any(
            callee.endswith("." + s) for s in ("execute", "executemany", "system", "popen", "loads")
        ):
            self.sensitive_ops.append(call_info)

        self.generic_visit(node)
