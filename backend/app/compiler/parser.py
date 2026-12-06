"""
Phase 5B: Syntax Analyzer using Python's `ast.parse`.
Validates Python grammar, detects invalid expressions/statements,
and reports syntax errors with exact line and column tracking.
"""

import ast
from dataclasses import dataclass, asdict
from typing import Dict, Any, List, Optional


@dataclass
class SyntaxIssue:
    message: str
    line: int
    column: int
    end_line: Optional[int]
    end_column: Optional[int]
    code_line: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class PythonParser:
    """Compiler syntax analyzer backed by Python's `ast.parse`."""

    def parse(self, source_code: str, file_name: str = "untitled.py") -> Dict[str, Any]:
        errors: List[SyntaxIssue] = []
        tree: Optional[ast.Module] = None

        try:
            tree = ast.parse(source_code, filename=file_name, type_comments=True)
        except (SyntaxError, IndentationError, TabError) as exc:
            errors.append(
                SyntaxIssue(
                    message=exc.msg or "Invalid Python syntax",
                    line=exc.lineno or 1,
                    column=exc.offset or 1,
                    end_line=getattr(exc, "end_lineno", None),
                    end_column=getattr(exc, "end_offset", None),
                    code_line=(exc.text or "").rstrip("\n"),
                )
            )
            return {
                "is_valid": False,
                "tree": None,
                "errors": [e.to_dict() for e in errors],
                "stats": {
                    "total_nodes": 0,
                    "functions": 0,
                    "classes": 0,
                    "imports": 0,
                    "if_statements": 0,
                    "loops": 0,
                    "try_blocks": 0,
                    "calls": 0,
                    "assignments": 0,
                    "max_depth": 0,
                },
            }

        stats = self._compute_stats(tree)
        return {
            "is_valid": True,
            "tree": tree,
            "errors": [],
            "stats": stats,
        }

    def _compute_stats(self, tree: ast.AST) -> Dict[str, int]:
        stats = {
            "total_nodes": 0,
            "functions": 0,
            "classes": 0,
            "imports": 0,
            "if_statements": 0,
            "loops": 0,
            "try_blocks": 0,
            "calls": 0,
            "assignments": 0,
            "max_depth": 0,
        }

        def walk(node: ast.AST, depth: int) -> None:
            stats["total_nodes"] += 1
            if depth > stats["max_depth"]:
                stats["max_depth"] = depth

            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                stats["functions"] += 1
            elif isinstance(node, ast.ClassDef):
                stats["classes"] += 1
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                stats["imports"] += 1
            elif isinstance(node, ast.If):
                stats["if_statements"] += 1
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                stats["loops"] += 1
            elif isinstance(node, ast.Try):
                stats["try_blocks"] += 1
            elif isinstance(node, ast.Call):
                stats["calls"] += 1
            elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                stats["assignments"] += 1

            for child in ast.iter_child_nodes(node):
                walk(child, depth + 1)

        walk(tree, 0)
        return stats
