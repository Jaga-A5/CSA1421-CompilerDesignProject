"""Phase 5 tests: Python Lexer (tokenize), Parser (ast.parse), Semantic Analyzer (symtable + AST), and AST Extractor."""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.app.compiler.lexer import PythonLexer
from backend.app.compiler.parser import PythonParser
from backend.app.compiler.semantic import SemanticAnalyzer
from backend.app.compiler.ast_analyzer import ASTAnalyzer
from backend.app.compiler.cfg_optimizer import CFGAndOptimizationAnalyzer


def test_lexer_valid_python():
    code = '''# Sample comment
def greet(name):
    x = 42 + 8
    return f"Hello {name}"
'''
    result = PythonLexer().analyze(code)
    assert result["is_valid"] is True
    assert result["stats"]["keywords"] >= 2  # def, return
    assert result["stats"]["identifiers"] >= 3
    assert result["stats"]["numbers"] == 2
    assert result["stats"]["comments"] == 1
    assert result["stats"]["operators"] >= 2
    assert any(t["category"] == "KEYWORD" and t["value"] == "def" for t in result["tokens"])


def test_lexer_unterminated_string_error():
    code = 'x = "unterminated\n'
    result = PythonLexer().analyze(code)
    assert result["is_valid"] is False
    assert result["stats"]["error_count"] >= 1
    assert len(result["errors"]) >= 1


def test_parser_valid_and_syntax_error():
    parser = PythonParser()
    valid = parser.parse("def add(a, b):\n    return a + b\n")
    assert valid["is_valid"] is True
    assert valid["stats"]["functions"] == 1
    assert valid["stats"]["total_nodes"] > 5

    invalid = parser.parse("def broken(:\n    pass\n")
    assert invalid["is_valid"] is False
    assert len(invalid["errors"]) == 1
    assert invalid["errors"][0]["line"] == 1


def test_semantic_analyzer_scopes_undefined_and_types():
    code = '''
def compute(a, b):
    x = "hello"
    y = 5
    z = x + y
    return missing_var

compute(1)
'''
    parsed = PythonParser().parse(code)
    sem = SemanticAnalyzer().analyze(code, parsed["tree"], "test.py")

    assert sem["stats"]["scope_count"] >= 2  # module + compute
    assert any(u["name"] == "missing_var" for u in sem["undefined_variables"])
    assert len(sem["type_warnings"]) >= 1  # str + int
    assert len(sem["call_issues"]) >= 1  # compute(1) missing arg b


def test_ast_analyzer_extraction_and_viz():
    code = '''
import os

def run_cmd(cmd):
    os.system(cmd)
'''
    parsed = PythonParser().parse(code)
    ast_info = ASTAnalyzer().analyze(parsed["tree"])

    assert ast_info["tree"] is not None
    assert ast_info["tree"]["node_type"] == "Module"
    assert len(ast_info["functions"]) == 1
    assert ast_info["functions"][0]["name"] == "run_cmd"
    assert len(ast_info["imports"]) == 1
    assert any(op["callee"] == "os.system" for op in ast_info["security_sensitive_ops"])


def test_cfg_complexity_dead_code_and_constant_folding():
    code = '''
import math

def check(x):
    y = 2 + 3
    if x > 0:
        return y
        z = 99
    return 0
'''
    parsed = PythonParser().parse(code)
    res = CFGAndOptimizationAnalyzer().analyze(parsed["tree"])

    assert len(res["functions_cfg"]) == 1
    assert res["functions_cfg"][0]["cyclomatic_complexity"] == 2
    assert len(res["dead_code"]) == 1
    assert len(res["constant_folding"]) == 1
    assert res["constant_folding"][0]["folded_value"] == "5"
    assert len(res["unused_imports"]) == 1
    assert res["unused_imports"][0]["name"] == "math"


def test_auto_repair_syntax_and_safe_code():
    from backend.app.ai.assistant import auto_repair_python_syntax, validate_python_syntax
    broken = "def greet(name)\n    print('hi'\n"
    assert validate_python_syntax(broken) is False
    fixed = auto_repair_python_syntax(broken)
    assert validate_python_syntax(fixed) is True


def test_safe_code_preserves_with_open_indentation():
    from backend.app.ai.assistant import AISecurityAssistant, validate_python_syntax
    code = "import os\ndef read_f(name):\n    with open('../' + name, 'r') as f:\n        print(f.read())\n"
    finding = {"type": "Path Traversal", "line": 3, "cwe_id": "CWE-22"}
    safe = AISecurityAssistant().generate_safe_code_preview(code, [finding])
    assert validate_python_syntax(safe) is True
