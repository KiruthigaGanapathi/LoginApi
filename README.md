# Login API (FastAPI)

A simple username/password login API built with FastAPI.

## Features

- `POST /register` to create a user
- `POST /login` to authenticate and receive a JWT
- `GET /me` protected endpoint requiring a Bearer token
- Input validation for username/password payloads
- Password hashing with bcrypt
- Structured JSON error responses
- Login brute-force lockout after repeated failed attempts
- JWT claim hardening (`iss`, `aud`, `iat`, `jti`)

## Run locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:JWT_SECRET_KEY="replace-with-a-long-random-secret"
uvicorn src.main:app --reload
```

Open Swagger UI at:

- http://127.0.0.1:8000/docs

## Run tests

```powershell
pip install -r requirements-dev.txt
python -m pytest -q
```

## Example requests

Register:

```http
POST /register
Content-Type: application/json

{
  "username": "alice",
  "password": "SuperSecret123"
}
```

Login:

```http
POST /login
Content-Type: application/json

{
  "username": "alice",
  "password": "SuperSecret123"
}
```

Protected route:

```http
GET /me
Authorization: Bearer <access_token>
```

## Notes

- This example uses an in-memory user store, so data resets when the process restarts.
- Set `JWT_SECRET_KEY` in production. If omitted, the app uses an ephemeral in-memory secret for local development only.

## Validation rules

- Username: 3-50 chars, only `a-z`, `0-9`, `.`, `_`, `-`
- Password: 8-128 chars, no leading/trailing spaces, at least one uppercase, one lowercase, and one number

## Error response format

All errors return:

```json
{
  "error": "validation_error | request_error | internal_server_error",
  "detail": "... or list of field errors ...",
  "path": "/route"
}
```
"# LoginApi" 
