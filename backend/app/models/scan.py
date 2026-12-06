"""Scan model storing compiler pipeline outputs, metrics, and risk summary."""

from datetime import datetime, timezone
from ..extensions import db


class Scan(db.Model):
    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    status = db.Column(db.String(32), nullable=False, default="completed", index=True)
    scan_type = db.Column(db.String(32), nullable=False, default="snippet")  # snippet | upload | github
    language = db.Column(db.String(40), nullable=False, default="python")
    file_name = db.Column(db.String(255), nullable=False, default="untitled.py")
    files_scanned = db.Column(db.Integer, nullable=False, default=1)
    duration_ms = db.Column(db.Float, nullable=False, default=0.0)

    security_score = db.Column(db.Float, nullable=False, default=100.0)
    risk_level = db.Column(db.String(32), nullable=False, default="Low")

    total_vulnerabilities = db.Column(db.Integer, nullable=False, default=0)
    critical_count = db.Column(db.Integer, nullable=False, default=0)
    high_count = db.Column(db.Integer, nullable=False, default=0)
    medium_count = db.Column(db.Integer, nullable=False, default=0)
    low_count = db.Column(db.Integer, nullable=False, default=0)
    info_count = db.Column(db.Integer, nullable=False, default=0)

    # Compiler stage outputs stored as portable JSON
    lexer_stats = db.Column(db.JSON, nullable=True)
    syntax_stats = db.Column(db.JSON, nullable=True)
    semantic_stats = db.Column(db.JSON, nullable=True)
    ast_data = db.Column(db.JSON, nullable=True)
    taint_flows = db.Column(db.JSON, nullable=True)
    error_message = db.Column(db.Text, nullable=True)

    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), index=True)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    project = db.relationship("Project", back_populates="scans")
    user = db.relationship("User", back_populates="scans")
    source_files = db.relationship("SourceFile", back_populates="scan", cascade="all, delete-orphan")
    vulnerabilities = db.relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan")
    reports = db.relationship("Report", back_populates="scan", cascade="all, delete-orphan")

    def to_dict(self, include_ast: bool = False) -> dict:
        data = {
            "id": self.id,
            "project_id": self.project_id,
            "user_id": self.user_id,
            "status": self.status,
            "scan_type": self.scan_type,
            "language": self.language,
            "file_name": self.file_name,
            "files_scanned": self.files_scanned,
            "duration_ms": round(self.duration_ms, 2),
            "security_score": self.security_score,
            "risk_level": self.risk_level,
            "total_vulnerabilities": self.total_vulnerabilities,
            "severity_counts": {
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "info": self.info_count,
            },
            "lexer_stats": self.lexer_stats or {},
            "syntax_stats": self.syntax_stats or {},
            "semantic_stats": self.semantic_stats or {},
            "taint_flows": self.taint_flows or [],
            "error_message": self.error_message,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }
        if include_ast:
            data["ast_data"] = self.ast_data or {}
        return data
