# VulnX 2.0 — Final-Year B.Tech IT Major Project Report

**Full Title:** AI-Powered Compiler-Based Source Code Vulnerability Detection and Secure Code Intelligence Platform  
**Primary Language Supported:** Python 3  

---

## 1. Abstract
VulnX 2.0 is a compiler-based Static Application Security Testing (SAST) and Secure Code Intelligence platform. Rather than relying solely on fragile regular expressions or opaque LLM prompts, VulnX 2.0 implements a genuine multi-stage Python compiler pipeline—Lexical Analysis (`tokenize`), Syntax Analysis (`ast.parse`), Semantic & Scope Analysis (`symtable`), Abstract Syntax Tree extraction, and Source-to-Sink Taint Analysis—coupled with 12 modular AST security rules, an explainable risk scoring engine, an interactive Split-Screen Compiler IDE with isolated code execution and side-by-side safe code recommendations, SQLite/PostgreSQL persistence, GitHub repository scanning, and downloadable PDF/JSON reports.

## 2. Problem Statement & Objectives
Traditional regex-based linters produce high false-positive rates and miss multi-line data flows, while pure LLM scanners cannot guarantee deterministic detection.  
**Objectives:**
1. Implement deterministic Python compiler front-end stages (Lexer, Parser, Semantic Analyzer, AST Visualizer).
2. Trace untrusted data from sources (`input`, HTTP `request.*`, `os.environ`, `sys.argv`) through transformations and sanitizers to sensitive sinks.
3. Detect 12 OWASP/CWE Python vulnerability categories using AST context.
4. Provide an interactive Split-Screen IDE where developers can run code, inspect compiler outputs, and review/accept validated safe code recommendations side-by-side.
5. Persist projects, scans, findings, and PDF/JSON reports in a PostgreSQL-compatible SQLAlchemy database.

## 3. Existing System vs. Proposed System
- **Existing System (VulnX 1.0):** Custom character tokenizer, linear keyword AST stub, line-by-line regex matching, in-memory report list, no database, no taint tracking, no code execution, no PDF reports.
- **Proposed System (VulnX 2.0):** Genuine `tokenize`/`ast`/`symtable` compiler pipeline, source-to-sink taint engine, 12 AST SAST rules, explainable risk formula, isolated Python IDE runner, side-by-side safe code & AI assistant with AST validation, SQLAlchemy DB + migrations, GitHub scanner, and ReportLab PDF reports.

## 4. System Architecture Diagram

```mermaid
flowchart TD
    U[User / Developer] --> FE[TechWave Split-Screen IDE & Dashboard]
    FE --> API[Flask REST API + Auth / Rate Limiter]
    API --> VAL[Source & Upload Validation]
    VAL --> LEX[Lexical Analyzer - Python tokenize]
    LEX --> SYN[Syntax Analyzer - ast.parse]
    SYN --> SEM[Semantic Analyzer - symtable + AST]
    SYN --> ASTV[AST Extractor & Visualizer]
    SYN --> TAINT[Taint & Data-Flow Engine]
    ASTV --> RULES[12 Modular AST SAST Rules]
    TAINT --> RULES
    RULES --> RISK[Explainable Risk Assessment Engine]
    RISK --> AI[Optional AI Explainer & Safe Code Recommender]
    RISK --> DB[(SQLAlchemy DB: SQLite / PostgreSQL)]
    DB --> REP[PDF & JSON Report Generator]
```

## 5. Database ER Diagram

```mermaid
erDiagram
    USERS ||--o{ PROJECTS : owns
    USERS ||--o{ SCANS : initiates
    USERS ||--o{ REPORTS : generates
    PROJECTS ||--o{ SOURCE_FILES : contains
    PROJECTS ||--o{ SCANS : tracks
    SCANS ||--o{ SOURCE_FILES : snapshots
    SCANS ||--o{ VULNERABILITIES : detects
    SCANS ||--o{ REPORTS : exports
    SOURCE_FILES ||--o{ VULNERABILITIES : locates
    VULNERABILITIES ||--o{ RECOMMENDATIONS : suggests
```

## 6. Risk Scoring Methodology
- **Per-Finding Risk Score (0.0–10.0):** `min(10.0, (BaseImpact + ExploitabilityBoost) * ConfidenceMultiplier)`
  - Confirmed taint flow adds `+0.8`; confirmed AST match adds `+0.3`.
  - Confidence multipliers: `High = 1.0`, `Medium = 0.82`, `Low = 0.65`.
- **Project Security Score (0–100):** `max(0.0, 100.0 - sum(SeverityPenalty * ConfidenceMultiplier))`

## 7. Limitations & Future Scope
- **Limitations:** Python's dynamic typing limits static type inference to literal/constructor assignments; intra-procedural and route-level taint tracking does not resolve dynamic `getattr`/reflection across external libraries.
- **Future Scope:** Inter-procedural call-graph taint analysis across modules, multi-language support (JavaScript/TypeScript via Tree-sitter), and CI/CD GitHub Action integration.

## 8. Final-Year Demonstration Guide
1. Open **Compiler IDE & Scanner** -> Click **Load Sample** -> Click **Run Code** to show live execution output.
2. Click **Compile & Scan** -> Point out **Safe Code & Better Recommendations** on the right pane, and click **Accept** on a recommendation.
3. Walk through the Compiler Sub-tabs: **Vulnerabilities**, **Taint Data-Flow** (`SOURCE -> VARIABLE -> TRANSFORMATION -> SINK`), **Lexical Tokens**, **Syntax & Semantic** (`symtable`), **AST Visualization**, and **AI Security Assistant**.
4. Download the **PDF Report** and **JSON Report**.
5. Open **Security Dashboard** (Chart.js charts + filters), **GitHub Scanner**, and **Scan History**.
