"""
Compiler Design Extension:
1. Control Flow Graph (CFG) & McCabe Cyclomatic Complexity per function.
2. Compiler Optimization & Static Quality Pass:
   - Unreachable / Dead Code after return/break/continue/raise
   - Constant Folding opportunities (e.g. `2 + 3 * 4` -> `14`)
   - Unused imports
"""

import ast
from typing import Dict, Any, List, Optional


class CFGAndOptimizationAnalyzer:
    """Computes per-function CFG/Cyclomatic Complexity and AST compiler optimizations."""

    def analyze(self, tree: Optional[ast.Module]) -> Dict[str, Any]:
        if tree is None:
            return {
                "functions_cfg": [],
                "dead_code": [],
                "constant_folding": [],
                "unused_imports": [],
                "avg_complexity": 0.0,
            }

        functions_cfg = self._analyze_cfg(tree)
        dead_code = self._find_dead_code(tree)
        const_folding = self._find_constant_folding(tree)
        unused_imports = self._find_unused_imports(tree)

        avg_cc = (
            round(sum(f["cyclomatic_complexity"] for f in functions_cfg) / len(functions_cfg), 2)
            if functions_cfg
            else 1.0
        )

        return {
            "functions_cfg": functions_cfg,
            "dead_code": dead_code,
            "constant_folding": const_folding,
            "unused_imports": unused_imports,
            "avg_complexity": avg_cc,
        }

    def _analyze_cfg(self, tree: ast.Module) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue

            decisions = 0
            blocks: List[Dict[str, Any]] = [{"id": "B0", "label": f"ENTRY: {node.name}()", "line": node.lineno}]
            edges: List[Dict[str, str]] = []
            prev_id = "B0"

            for sub in ast.walk(node):
                if isinstance(sub, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
                    decisions += 1
                    bid = f"B{len(blocks)}"
                    blocks.append({"id": bid, "label": f"Branch ({type(sub).__name__})", "line": getattr(sub, "lineno", node.lineno)})
                    edges.append({"from": prev_id, "to": bid})
                    prev_id = bid
                elif isinstance(sub, ast.BoolOp):
                    decisions += max(1, len(sub.values) - 1)

            exit_id = f"B{len(blocks)}"
            blocks.append({"id": exit_id, "label": "EXIT", "line": getattr(node, "end_lineno", node.lineno)})
            edges.append({"from": prev_id, "to": exit_id})

            cc = decisions + 1
            rating = "Low (Simple)" if cc <= 5 else ("Moderate" if cc <= 10 else "High (Complex)")
            results.append({
                "function": node.name,
                "line": node.lineno,
                "cyclomatic_complexity": cc,
                "rating": rating,
                "basic_blocks": blocks,
                "edges": edges,
            })
        return results

    def _find_dead_code(self, tree: ast.Module) -> List[Dict[str, Any]]:
        issues: List[Dict[str, Any]] = []
        terminators = (ast.Return, ast.Raise, ast.Break, ast.Continue)

        def check_block(stmts: List[ast.stmt]) -> None:
            terminated = False
            term_line = 0
            for stmt in stmts:
                if terminated:
                    issues.append({
                        "line": stmt.lineno,
                        "type": "Unreachable Code",
                        "message": f"Statement '{type(stmt).__name__}' is unreachable after terminator on line {term_line}.",
                    })
                    break
                if isinstance(stmt, terminators):
                    terminated = True
                    term_line = stmt.lineno
                for child_attr in ("body", "orelse", "finalbody"):
                    sub_block = getattr(stmt, child_attr, None)
                    if isinstance(sub_block, list):
                        check_block(sub_block)
                if isinstance(stmt, ast.Try):
                    for h in stmt.handlers:
                        check_block(h.body)

        check_block(tree.body)
        return issues

    def _find_constant_folding(self, tree: ast.Module) -> List[Dict[str, Any]]:
        folds: List[Dict[str, Any]] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.BinOp) and isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant):
                if isinstance(node.left.value, (int, float)) and isinstance(node.right.value, (int, float)):
                    try:
                        expr_src = ast.unparse(node)
                        val = eval(compile(ast.Expression(body=node), "<fold>", "eval"), {"__builtins__": {}}, {})
                        folds.append({
                            "line": node.lineno,
                            "expression": expr_src,
                            "folded_value": repr(val),
                        })
                    except Exception:
                        pass
        return folds

    def _find_unused_imports(self, tree: ast.Module) -> List[Dict[str, Any]]:
        imported: Dict[str, int] = {}
        used_names = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    bound = alias.asname or alias.name.split(".")[0]
                    imported[bound] = node.lineno
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name != "*":
                        bound = alias.asname or alias.name
                        imported[bound] = node.lineno
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                used_names.add(node.id)

        return [
            {"name": name, "line": line, "message": f"Imported symbol '{name}' is never used."}
            for name, line in imported.items()
            if name not in used_names
        ]
