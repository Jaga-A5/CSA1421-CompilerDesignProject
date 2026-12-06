"""Projects REST API endpoints."""

from flask import Blueprint, request, jsonify
from ..extensions import db
from ..models.project import Project
from ..utils.security import auth_optional, get_current_user

projects_bp = Blueprint("projects", __name__, url_prefix="/api/projects")


@projects_bp.route("", methods=["GET"])
@auth_optional
def list_projects():
    user = get_current_user()
    if user:
        projects = Project.query.filter(
            (Project.user_id == user.id) | (Project.user_id.is_(None))
        ).order_by(Project.updated_at.desc()).all()
    else:
        projects = Project.query.filter(Project.user_id.is_(None)).order_by(Project.updated_at.desc()).all()
    return jsonify({"success": True, "projects": [p.to_dict() for p in projects]}), 200


@projects_bp.route("", methods=["POST"])
@auth_optional
def create_project():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    if not name or len(name) > 150:
        return jsonify({"success": False, "error": "Project name (1-150 chars) is required."}), 400

    user = get_current_user()
    project = Project(
        user_id=user.id if user else None,
        name=name,
        description=(data.get("description") or "").strip(),
        language="python",
        repo_url=(data.get("repo_url") or "").strip() or None,
    )
    db.session.add(project)
    db.session.commit()
    return jsonify({"success": True, "project": project.to_dict()}), 201


@projects_bp.route("/<int:project_id>", methods=["GET"])
@auth_optional
def get_project(project_id: int):
    project = db.session.get(Project, project_id)
    if not project:
        return jsonify({"success": False, "error": "Project not found."}), 404

    user = get_current_user()
    if project.user_id is not None and (not user or project.user_id != user.id):
        return jsonify({"success": False, "error": "Unauthorized access to project."}), 403

    scans = [s.to_dict() for s in project.scans.order_by(db.desc("created_at")).limit(20).all()]
    data = project.to_dict()
    data["scans"] = scans
    return jsonify({"success": True, "project": data}), 200


@projects_bp.route("/<int:project_id>", methods=["DELETE"])
@auth_optional
def delete_project(project_id: int):
    project = db.session.get(Project, project_id)
    if not project:
        return jsonify({"success": False, "error": "Project not found."}), 404

    user = get_current_user()
    if project.user_id is not None and (not user or project.user_id != user.id):
        return jsonify({"success": False, "error": "Unauthorized access to project."}), 403

    db.session.delete(project)
    db.session.commit()
    return jsonify({"success": True, "message": "Project deleted."}), 200
