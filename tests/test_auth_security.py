import importlib

import pytest
from fastapi.testclient import TestClient
from jose import jwt


@pytest.fixture
def client():
    main = importlib.import_module("src.main")
    main.users_db.clear()
    main.login_attempts.clear()
    return TestClient(main.app)


def test_register_duplicate_does_not_enumerate(client):
    payload = {"username": "alice", "password": "StrongPass123"}

    first = client.post("/register", json=payload)
    second = client.post("/register", json=payload)

    assert first.status_code == 201
    assert second.status_code == 201
    assert first.json()["message"] == "Registration request processed"
    assert second.json()["message"] == "Registration request processed"


def test_login_returns_jwt_with_security_claims(client):
    register_payload = {"username": "alice", "password": "StrongPass123"}
    client.post("/register", json=register_payload)

    login = client.post("/login", json=register_payload)
    assert login.status_code == 200

    token = login.json()["access_token"]
    main = importlib.import_module("src.main")
    claims = jwt.get_unverified_claims(token)

    assert claims["sub"] == "alice"
    assert claims["iss"] == main.JWT_ISSUER
    assert claims["aud"] == main.JWT_AUDIENCE
    assert "iat" in claims
    assert "exp" in claims
    assert "jti" in claims


def test_invalid_login_attempts_are_rate_limited(client):
    register_payload = {"username": "alice", "password": "StrongPass123"}
    client.post("/register", json=register_payload)

    for _ in range(5):
        response = client.post("/login", json={"username": "alice", "password": "WrongPass123"})
        assert response.status_code == 401

    blocked = client.post("/login", json={"username": "alice", "password": "WrongPass123"})
    assert blocked.status_code == 429
    assert blocked.json()["detail"] == "Too many failed attempts. Try again later."


def test_auth_validation_errors_are_generic(client):
    bad_register = client.post("/register", json={"username": "bad user", "password": "weak"})

    assert bad_register.status_code == 422
    body = bad_register.json()
    assert body["error"] == "validation_error"
    assert body["detail"] == "Invalid request payload"
    assert body["path"] == "/register"


def test_me_rejects_token_with_wrong_audience(client):
    main = importlib.import_module("src.main")
    register_payload = {"username": "alice", "password": "StrongPass123"}
    client.post("/register", json=register_payload)

    bad_token = jwt.encode(
        {
            "sub": "alice",
            "iss": main.JWT_ISSUER,
            "aud": "wrong-aud",
            "iat": 2000000000,
            "exp": 2000003600,
            "jti": "test-id",
        },
        main.SECRET_KEY,
        algorithm=main.ALGORITHM,
    )

    response = client.get("/me", headers={"Authorization": f"Bearer {bad_token}"})
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid or expired token"


def test_password_is_stored_hashed_with_bcrypt_prefix(client):
    payload = {"username": "alice", "password": "StrongPass123"}
    response = client.post("/register", json=payload)
    assert response.status_code == 201

    main = importlib.import_module("src.main")
    stored_hash = main.users_db["alice"]
    assert stored_hash.startswith("$2")
    assert stored_hash != payload["password"]
