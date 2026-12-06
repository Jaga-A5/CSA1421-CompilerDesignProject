"""Phase 4 tests: Auth registration/login/JWT, Projects CRUD, authorization, and validation."""

import os
import sys
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.app import create_app
from backend.app.extensions import db


@pytest.fixture
def client():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        yield app.test_client()
        db.session.remove()
        db.drop_all()


def test_register_login_and_me(client):
    res = client.post("/api/auth/register", json={
        "username": "jaga_dev",
        "email": "jaga@example.com",
        "password": "Password123!",
    })
    assert res.status_code == 201
    data = res.get_json()
    assert data["success"] is True
    token = data["token"]

    me_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_res.status_code == 200
    assert me_res.get_json()["user"]["username"] == "jaga_dev"

    login_res = client.post("/api/auth/login", json={
        "username": "jaga_dev",
        "password": "Password123!",
    })
    assert login_res.status_code == 200
    assert login_res.get_json()["success"] is True


def test_project_crud_and_authorization(client):
    r1 = client.post("/api/auth/register", json={
        "username": "user1", "email": "u1@example.com", "password": "Password123!"
    })
    t1 = r1.get_json()["token"]

    r2 = client.post("/api/auth/register", json={
        "username": "user2", "email": "u2@example.com", "password": "Password123!"
    })
    t2 = r2.get_json()["token"]

    create_res = client.post(
        "/api/projects",
        json={"name": "Private Compiler Repo", "description": "User 1 repo"},
        headers={"Authorization": f"Bearer {t1}"},
    )
    assert create_res.status_code == 201
    pid = create_res.get_json()["project"]["id"]

    # User 2 cannot access User 1's private project
    forbidden = client.get(f"/api/projects/{pid}", headers={"Authorization": f"Bearer {t2}"})
    assert forbidden.status_code == 403

    # User 1 can access and delete
    ok = client.get(f"/api/projects/{pid}", headers={"Authorization": f"Bearer {t1}"})
    assert ok.status_code == 200

    del_res = client.delete(f"/api/projects/{pid}", headers={"Authorization": f"Bearer {t1}"})
    assert del_res.status_code == 200
