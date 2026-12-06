"""SourceFile model storing metadata and content hash for scanned files."""

from datetime import datetime, timezone
from ..extensions import db


class SourceFile(db.Model):
    __tablename__ = "source_files"

    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="CASCADE"), nullable=True, index=True)
    file_name = db.Column(db.String(255), nullable=False)
    file_path = db.Column(db.String(512), nullable=False)
    content_hash = db.Column(db.String(64), nullable=False, index=True)
    line_count = db.Column(db.Integer, nullable=False, default=0)
    size_bytes = db.Column(db.Integer, nullable=False, default=0)
    source_code = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))

    project = db.relationship("Project", back_populates="source_files")
    scan = db.relationship("Scan", back_populates="source_files")
    vulnerabilities = db.relationship("Vulnerability", back_populates="source_file", cascade="all, delete-orphan")

    def to_dict(self, include_source: bool = False) -> dict:
        data = {
            "id": self.id,
            "project_id": self.project_id,
            "scan_id": self.scan_id,
            "file_name": self.file_name,
            "file_path": self.file_path,
            "content_hash": self.content_hash,
            "line_count": self.line_count,
            "size_bytes": self.size_bytes,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
        if include_source:
            data["source_code"] = self.source_code
        return data
