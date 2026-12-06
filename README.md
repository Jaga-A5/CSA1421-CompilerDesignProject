# VulnX 2.0 — AI-Powered Compiler-Based Source Code Vulnerability Detection & Secure Code Intelligence Platform

VulnX 2.0 is a compiler-driven Static Application Security Testing (SAST) platform and Split-Screen Python IDE.

## Core Compiler & Security Pipeline
1. **Lexical Analysis** (`backend/app/compiler/lexer.py`) — Python `tokenize` with exact `(line, col)` spans and lexical error reporting.
2. **Syntax Analysis** (`backend/app/compiler/parser.py`) — Python `ast.parse()` grammar validation and syntax error diagnostics.
3. **Semantic Analysis** (`backend/app/compiler/semantic.py`) — Python `symtable` scope extraction, undefined variable checks, call arity checks, and basic type warnings.
4. **AST Extraction & Visualization** (`backend/app/compiler/ast_analyzer.py`) — Interactive JSON AST tree and security-sensitive sink extraction.
5. **Taint & Data-Flow Analysis** (`backend/app/compiler/taint_engine.py`) — Source-to-sink tracing (`SOURCE -> VARIABLE -> TRANSFORMATION -> SINK`) with sanitizer recognition.
6. **12 AST SAST Rules & Risk Engine** (`backend/app/security/`) — CWE/OWASP mapped rules with explainable risk scoring.
7. **Split-Screen IDE & Safe Code Recommender** — Execute Python code safely in an isolated subprocess while viewing remediated safe code and line-by-line recommendations side-by-side.
8. **Persistence, GitHub Scanner & PDF/JSON Reports** — SQLAlchemy (SQLite / PostgreSQL), Alembic migrations, safe public GitHub repo scanning, and ReportLab PDF export.

## Clean Environment Installation & Execution

```bash
# 1. Create and activate virtual environment
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Initialize database migrations (optional, run.py auto-creates tables)
flask --app backend.app:create_app db upgrade -d backend/migrations

# 4. Run the web application
python run.py
```

Open **http://localhost:5000** in your browser.

## Running Automated Tests & Accuracy Evaluation

```bash
pytest backend/tests/ -v -s
```
