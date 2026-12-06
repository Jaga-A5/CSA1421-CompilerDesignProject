"""Recommendation model for secure code fixes and review status."""

from datetime import datetime, timezone
from ..extensions import db


VALID_RECOMMENDATION_STATUSES = {"pending", "accepted", "rejected"}


class Recommendation(db.Model):
    __tablename__ = "recommendations"

    id = db.Column(db.Integer, primary_key=True)
    vulnerability_id = db.Column(
        db.Integer, db.ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    original_code = db.Column(db.Text, nullable=False)
    recommended_code = db.Column(db.Text, nullable=False)
    explanation = db.Column(db.Text, nullable=False)
    modified_lines = db.Column(db.JSON, nullable=True)
    is_ai_generated = db.Column(db.Boolean, nullable=False, default=False)
    syntax_valid = db.Column(db.Boolean, nullable=False, default=True)
    status = db.Column(db.String(20), nullable=False, default="pending", index=True)  # pending | accepted | rejected

    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    vulnerability = db.relationship("Vulnerability", back_populates="recommendations")

    def set_status(self, new_status: str) -> None:
        if new_status not in VALID_RECOMMENDATION_STATUSES:
            raise ValueError(f"Invalid status '{new_status}'. Expected one of {sorted(VALID_RECOMMENDATION_STATUSES)}.")
        self.status = new_status

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "vulnerability_id": self.vulnerability_id,
            "original_code": self.original_code,
            "recommended_code": self.recommended_code,
            "explanation": self.explanation,
            "modified_lines": self.modified_lines or [],
            "is_ai_generated": self.is_ai_generated,
            "syntax_valid": self.syntax_valid,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
