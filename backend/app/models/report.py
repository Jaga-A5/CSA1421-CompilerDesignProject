"""Report model tracking generated PDF and JSON reports."""

from datetime import datetime, timezone
from ..extensions import db


class Report(db.Model):
    __tablename__ = "reports"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    title = db.Column(db.String(255), nullable=False)
    report_format = db.Column(db.String(20), nullable=False, default="json")  # json | pdf
    file_path = db.Column(db.String(512), nullable=True)
    summary = db.Column(db.JSON, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), index=True)

    scan = db.relationship("Scan", back_populates="reports")
    user = db.relationship("User", back_populates="reports")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "user_id": self.user_id,
            "title": self.title,
            "report_format": self.report_format,
            "file_path": self.file_path,
            "summary": self.summary or {},
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
