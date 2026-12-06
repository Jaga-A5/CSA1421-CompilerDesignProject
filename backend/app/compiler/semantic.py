"""
Phase 5C: Semantic Analyzer using Python's `symtable` and custom AST analysis.
Implements:
- Scope & symbol table extraction (module, function, class)
- Variable declaration & reference tracking
- Reliably detectable undefined variable checks
- Function declaration & call arity analysis
- Basic literal/constructor type inference & obvious type-mismatch checks
Note: Python is dynamically typed; complete static type checking is not claimed.
"""

import ast
import builtins
import symtable
from typing import Dict, Any, List, Set, Optional


BUILTIN_NAMES = set(dir(builtins))


class SemanticAnalyzer:
    """Compiler semantic analyzer combining `symtable` and AST visitor checks."""

    def analyze(self, source_code: str, tree: Optional[ast.Module], file_name: str = "untitled.py") -> Dict[str, Any]:
        if tree is None:
            return {
                "scopes": [],
                "functions": [],
                "undefined_variables": [],
                "type_warnings": [],
                "call_issues": [],
                "identifier_references": {},
                "limitations": [
                    "Semantic analysis skipped because source code has syntax errors."
                ],
                "stats": {
                    "scope_count": 0,
                    "declared_variables": 0,
                    "undefined_count": 0,
                    "type_warning_count": 0,
                    "call_issue_count": 0,
                },
            }

        scopes = self._extract_symtable(source_code, file_name)
        visitor = _SemanticASTVisitor()
        visitor.visit(tree)

        all_declared = set()
        for sc in scopes:
            all_declared.update(sc["locals"])
            all_declared.update(sc["parameters"])
            all_declared.update(sc["globals"])

        return {
            "scopes": scopes,
            "functions": list(visitor.defined_functions.values()),
            "undefined_variables": visitor.undefined_vars,
            "type_warnings": visitor.type_warnings,
            "call_issues": visitor.call_issues,
            "identifier_references": visitor.references,
            "limitations": [
                "Python is dynamically typed; type checks only cover literal/constructor assignments and obvious mismatches.",
                "Dynamic attributes, exec/eval injections, and runtime monkey-patching cannot be resolved statically.",
            ],
            "stats": {
                "scope_count": len(scopes),
                "declared_variables": len(all_declared),
                "undefined_count": len(visitor.undefined_vars),
                "type_warning_count": len(visitor.type_warnings),
                "call_issue_count": len(visitor.call_issues),
            },
        }

    def _extract_symtable(self, source_code: str, file_name: str) -> List[Dict[str, Any]]:
        scopes: List[Dict[str, Any]] = []
        try:
            root_table = symtable.symtable(source_code, file_name, "exec")
        except SyntaxError:
            return scopes

        def walk_table(table: symtable.SymbolTable, parent_name: Optional[str] = None) -> None:
            symbols = table.get_symbols()
            locals_list = []
            params_list = []
            globals_list = []
            free_list = []

            for sym in symbols:
                name = sym.get_name()
                if sym.is_parameter():
                    params_list.append(name)
                if sym.is_local():
                    locals_list.append(name)
                if sym.is_global():
                    globals_list.append(name)
                if sym.is_free():
                    free_list.append(name)

            scopes.append({
                "name": table.get_name(),
                "type": table.get_type(),
                "parent": parent_name,
                "line": table.get_lineno(),
                "parameters": sorted(params_list),
                "locals": sorted(locals_list),
                "globals": sorted(globals_list),
                "free_vars": sorted(free_list),
            })

            for child in table.get_children():
                walk_table(child, parent_name=table.get_name())

        walk_table(root_table)
        return scopes


class _SemanticASTVisitor(ast.NodeVisitor):
    """Tracks scopes, definitions, references, call arities, and basic types."""

    def __init__(self):
        self.scope_stack: List[Set[str]] = [set(BUILTIN_NAMES)]
        self.type_env_stack: List[Dict[str, str]] = [{}]
        self.defined_functions: Dict[str, Dict[str, Any]] = {}
        self.undefined_vars: List[Dict[str, Any]] = []
        self.type_warnings: List[Dict[str, Any]] = []
        self.call_issues: List[Dict[str, Any]] = []
        self.references: Dict[str, List[int]] = {}

    def _define(self, name: str) -> None:
        self.scope_stack[-1].add(name)

    def _is_defined(self, name: str) -> bool:
        return any(name in scope for scope in reversed(self.scope_stack))

    def _set_type(self, name: str, type_name: str) -> None:
        self.type_env_stack[-1][name] = type_name

    def _get_type(self, name: str) -> Optional[str]:
        for env in reversed(self.type_env_stack):
            if name in env:
                return env[name]
        return None

    def _infer_expr_type(self, node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Constant):
            if node.value is None:
                return "None"
            return type(node.value).__name__
        if isinstance(node, ast.List):
            return "list"
        if isinstance(node, ast.Dict):
            return "dict"
        if isinstance(node, ast.Set):
            return "set"
        if isinstance(node, ast.Tuple):
            return "tuple"
        if isinstance(node, ast.JoinedStr):
            return "str"
        if isinstance(node, ast.Name):
            return self._get_type(node.id)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in {"int", "str", "float", "bool", "list", "dict", "set", "tuple"}:
                return node.func.id
        return None

    def _bind_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            self._define(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._bind_target(elt)
        elif isinstance(target, ast.Starred):
            self._bind_target(target.value)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            self._define(bound)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name == "*":
                continue
            bound = alias.asname or alias.name
            self._define(bound)
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._define(node.name)
        for base in node.bases:
            self.visit(base)
        for dec in node.decorator_list:
            self.visit(dec)
        self.scope_stack.append({"self", "cls"})
        self.type_env_stack.append({})
        for stmt in node.body:
            self.visit(stmt)
        self.scope_stack.pop()
        self.type_env_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._handle_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._handle_function(node)

    def _handle_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._define(node.name)
        args = node.args
        pos_args = [a.arg for a in getattr(args, "posonlyargs", []) + args.args]
        kwonly_args = [a.arg for a in args.kwonlyargs]
        all_params = list(pos_args) + list(kwonly_args)
        if args.vararg:
            all_params.append(args.vararg.arg)
        if args.kwarg:
            all_params.append(args.kwarg.arg)

        min_args = max(0, len(pos_args) - len(args.defaults))
        max_args = None if args.vararg else len(pos_args)

        self.defined_functions[node.name] = {
            "name": node.name,
            "line": node.lineno,
            "parameters": all_params,
            "min_args": min_args,
            "max_args": max_args,
            "has_vararg": args.vararg is not None,
            "has_kwarg": args.kwarg is not None,
        }

        for dec in node.decorator_list:
            self.visit(dec)

        self.scope_stack.append(set(all_params))
        self.type_env_stack.append({})
        for stmt in node.body:
            self.visit(stmt)
        self.scope_stack.pop()
        self.type_env_stack.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        inferred = self._infer_expr_type(node.value)
        for target in node.targets:
            self._bind_target(target)
            if isinstance(target, ast.Name) and inferred:
                self._set_type(target.id, inferred)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value:
            self.visit(node.value)
        self._bind_target(node.target)
        if isinstance(node.target, ast.Name) and node.value:
            inferred = self._infer_expr_type(node.value)
            if inferred:
                self._set_type(node.target.id, inferred)

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        self._bind_target(node.target)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars:
                self._bind_target(item.optional_vars)
        for stmt in node.body:
            self.visit(stmt)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type:
            self.visit(node.type)
        if node.name:
            self._define(node.name)
        for stmt in node.body:
            self.visit(stmt)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node.generators, [node.key, node.value])

    def _visit_comprehension(self, generators: List[ast.comprehension], elts: List[ast.AST]) -> None:
        self.scope_stack.append(set())
        self.type_env_stack.append({})
        for gen in generators:
            self.visit(gen.iter)
            self._bind_target(gen.target)
            for cond in gen.ifs:
                self.visit(cond)
        for elt in elts:
            self.visit(elt)
        self.scope_stack.pop()
        self.type_env_stack.pop()

    def visit_BinOp(self, node: ast.BinOp) -> None:
        self.generic_visit(node)
        left_t = self._infer_expr_type(node.left)
        right_t = self._infer_expr_type(node.right)
        if isinstance(node.op, ast.Add) and left_t and right_t:
            if (left_t == "str" and right_t in {"int", "float"}) or (right_t == "str" and left_t in {"int", "float"}):
                self.type_warnings.append({
                    "line": node.lineno,
                    "column": node.col_offset + 1,
                    "message": f"Potential TypeError: concatenating '{left_t}' and '{right_t}' with '+'",
                })

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name):
            fn_name = node.func.id
            if fn_name in self.defined_functions:
                fn_info = self.defined_functions[fn_name]
                arg_count = len(node.args)
                if arg_count < fn_info["min_args"] and not any(isinstance(a, ast.Starred) for a in node.args):
                    self.call_issues.append({
                        "line": node.lineno,
                        "column": node.col_offset + 1,
                        "function": fn_name,
                        "message": f"Call to '{fn_name}' passes {arg_count} positional args, expected at least {fn_info['min_args']}.",
                    })
                elif fn_info["max_args"] is not None and arg_count > fn_info["max_args"]:
                    self.call_issues.append({
                        "line": node.lineno,
                        "column": node.col_offset + 1,
                        "function": fn_name,
                        "message": f"Call to '{fn_name}' passes {arg_count} positional args, expected at most {fn_info['max_args']}.",
                    })
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self.references.setdefault(node.id, []).append(node.lineno)
            if not self._is_defined(node.id):
                self.undefined_vars.append({
                    "name": node.id,
                    "line": node.lineno,
                    "column": node.col_offset + 1,
                    "message": f"Identifier '{node.id}' may be undefined in this scope.",
                })
