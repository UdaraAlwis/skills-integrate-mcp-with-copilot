from fastapi.testclient import TestClient

from src.app import app


client = TestClient(app)


def reset_participants():
    from src.app import activities

    activities["Chess Club"]["participants"] = [
        "michael@mergington.edu",
        "daniel@mergington.edu",
    ]


def test_public_status_is_logged_out():
    reset_participants()
    response = client.get("/auth/status")
    assert response.status_code == 200
    assert response.json() == {"authenticated": False, "username": None}


def test_signup_requires_teacher_login():
    reset_participants()
    response = client.post(
        "/activities/Chess%20Club/signup",
        params={"email": "student@mergington.edu"},
    )
    assert response.status_code == 401


def test_teacher_can_signup_and_unregister():
    reset_participants()
    login = client.post(
        "/auth/login",
        json={"username": "admin", "password": "changeme"},
    )
    assert login.status_code == 200

    signup = client.post(
        "/activities/Chess%20Club/signup",
        params={"email": "student@mergington.edu"},
    )
    assert signup.status_code == 200

    unregister = client.delete(
        "/activities/Chess%20Club/unregister",
        params={"email": "student@mergington.edu"},
    )
    assert unregister.status_code == 200


def test_invalid_login_is_rejected():
    response = client.post(
        "/auth/login",
        json={"username": "admin", "password": "wrong"},
    )
    assert response.status_code == 401
