"""
Phase 5A: Lexical Analyzer using Python's standard `tokenize` module.
Performs keyword, identifier, operator, delimiter, numeric constant,
string literal, f-string, and comment classification with exact (line, col)
location tracking and structured lexical error handling.
"""

import io
import keyword
import tokenize
from dataclasses import dataclass, asdict
from typing import List, Dict, Any


OPERATORS = {
    "+", "-", "*", "**", "/", "//", "%", "@",
    "<<", ">>", "&", "|", "^", "~", ":=",
    "<", ">", "<=", ">=", "==", "!=",
    "=", "+=", "-=", "*=", "/=", "//=", "%=", "@=",
    "&=", "|=", "^=", ">>=", "<<=", "**=", "->",
}

DELIMITERS = {
    "(", ")", "[", "]", "{", "}", ",", ":", ".", ";", "...",
}

SKIP_TOKEN_TYPES = {
    tokenize.ENCODING,
    tokenize.ENDMARKER,
    tokenize.NL,
}


@dataclass
class LexToken:
    category: str
    raw_type: str
    value: str
    line: int
    column: int
    end_line: int
    end_column: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class LexicalError:
    message: str
    line: int
    column: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class PythonLexer:
    """Compiler-grade lexical analyzer backed by Python's `tokenize`."""

    def analyze(self, source_code: str, max_tokens_returned: int = 1000) -> Dict[str, Any]:
        tokens: List[LexToken] = []
        errors: List[LexicalError] = []

        stats = {
            "total_tokens": 0,
            "keywords": 0,
            "identifiers": 0,
            "operators": 0,
            "delimiters": 0,
            "numbers": 0,
            "strings": 0,
            "comments": 0,
            "indent_dedent": 0,
            "error_count": 0,
        }

        reader = io.StringIO(source_code).readline
        try:
            for tok in tokenize.generate_tokens(reader):
                if tok.type in SKIP_TOKEN_TYPES:
                    continue

                category = self._classify_token(tok.type, tok.string)
                if category == "NEWLINE":
                    continue

                self._increment_stat(stats, category)
                stats["total_tokens"] += 1

                if len(tokens) < max_tokens_returned:
                    tokens.append(
                        LexToken(
                            category=category,
                            raw_type=tokenize.tok_name.get(tok.type, str(tok.type)),
                            value=tok.string,
                            line=tok.start[0],
                            column=tok.start[1] + 1,
                            end_line=tok.end[0],
                            end_column=tok.end[1] + 1,
                        )
                    )
        except tokenize.TokenError as exc:
            msg, loc = exc.args[0], exc.args[1] if len(exc.args) > 1 else (1, 0)
            errors.append(LexicalError(message=str(msg), line=loc[0], column=loc[1] + 1))
        except IndentationError as exc:
            errors.append(
                LexicalError(
                    message=exc.msg or "Indentation error",
                    line=exc.lineno or 1,
                    column=(exc.offset or 0) + 1,
                )
            )

        stats["error_count"] = len(errors)

        return {
            "tokens": [t.to_dict() for t in tokens],
            "truncated": stats["total_tokens"] > len(tokens),
            "stats": stats,
            "errors": [e.to_dict() for e in errors],
            "is_valid": len(errors) == 0,
        }

    @staticmethod
    def _classify_token(tok_type: int, value: str) -> str:
        if tok_type == tokenize.NAME:
            if keyword.iskeyword(value) or (hasattr(keyword, "issoftkeyword") and keyword.issoftkeyword(value)):
                return "KEYWORD"
            return "IDENTIFIER"
        if tok_type == tokenize.NUMBER:
            return "NUMBER"
        if tok_type in (
            tokenize.STRING,
            getattr(tokenize, "FSTRING_START", -1),
            getattr(tokenize, "FSTRING_MIDDLE", -1),
            getattr(tokenize, "FSTRING_END", -1),
        ):
            return "STRING"
        if tok_type == tokenize.COMMENT:
            return "COMMENT"
        if tok_type in (tokenize.INDENT, tokenize.DEDENT):
            return "INDENT_DEDENT"
        if tok_type == tokenize.NEWLINE:
            return "NEWLINE"
        if tok_type == tokenize.OP:
            if value in DELIMITERS:
                return "DELIMITER"
            return "OPERATOR"
        if tok_type == tokenize.ERRORTOKEN:
            return "ERROR"
        return tokenize.tok_name.get(tok_type, "OTHER")

    @staticmethod
    def _increment_stat(stats: Dict[str, int], category: str) -> None:
        mapping = {
            "KEYWORD": "keywords",
            "IDENTIFIER": "identifiers",
            "OPERATOR": "operators",
            "DELIMITER": "delimiters",
            "NUMBER": "numbers",
            "STRING": "strings",
            "COMMENT": "comments",
            "INDENT_DEDENT": "indent_dedent",
            "ERROR": "error_count",
        }
        key = mapping.get(category)
        if key:
            stats[key] += 1
