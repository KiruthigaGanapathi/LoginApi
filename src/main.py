from collections import defaultdict
from datetime import datetime, timedelta, timezone
import logging
import os
import re
import secrets
from typing import Dict
from uuid import uuid4

import bcrypt
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from pydantic import BaseModel, Field, field_validator

app = FastAPI(title="Login API", version="1.0.0")
logger = logging.getLogger(__name__)

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
JWT_ISSUER = os.getenv("JWT_ISSUER", "login-api")
JWT_AUDIENCE = os.getenv("JWT_AUDIENCE", "login-api-clients")

# Use an explicit secret from environment in production. If missing, generate an
# ephemeral process-local key to avoid shipping a static hardcoded secret.
SECRET_KEY = os.getenv("JWT_SECRET_KEY") or secrets.token_urlsafe(64)
if not os.getenv("JWT_SECRET_KEY"):
    logger.warning("JWT_SECRET_KEY not set; using an ephemeral in-memory secret")

MAX_FAILED_ATTEMPTS = 5
ATTEMPT_WINDOW_MINUTES = 15
LOCKOUT_MINUTES = 15

security = HTTPBearer(auto_error=False)

# Demo in-memory user store: {username: bcrypt_hash}
users_db: Dict[str, str] = {}
login_attempts: Dict[str, dict] = defaultdict(dict)
USERNAME_PATTERN = re.compile(r"^[a-z0-9_.-]+$")


class ErrorResponse(BaseModel):
    error: str
    detail: object
    path: str


class CredentialsBase(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    password: str = Field(min_length=8, max_length=128)

    @field_validator("username")
    @classmethod
    def normalize_and_validate_username(cls, value: str) -> str:
        username = value.strip().lower()
        if not USERNAME_PATTERN.fullmatch(username):
            raise ValueError("Username may contain only letters, numbers, '.', '_' and '-'")
        return username

    @field_validator("password")
    @classmethod
    def reject_surrounding_whitespace(cls, value: str) -> str:
        if value != value.strip():
            raise ValueError("Password must not contain leading or trailing whitespace")
        return value


class RegisterRequest(CredentialsBase):
    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password must be at most 72 bytes for bcrypt")
        if not re.search(r"[A-Z]", value):
            raise ValueError("Password must include at least one uppercase letter")
        if not re.search(r"[a-z]", value):
            raise ValueError("Password must include at least one lowercase letter")
        if not re.search(r"\d", value):
            raise ValueError("Password must include at least one number")
        return value


class LoginRequest(CredentialsBase):
    pass


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class MessageResponse(BaseModel):
    message: str


def hash_password(password: str) -> str:
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except ValueError:
        return False


def _attempt_key(username: str, request: Request) -> str:
    client_host = request.client.host if request.client else "unknown"
    return f"{username}:{client_host}"


def _is_locked(attempt: dict, now: datetime) -> bool:
    locked_until = attempt.get("locked_until")
    return bool(locked_until and now < locked_until)


def _record_login_failure(username: str, request: Request) -> None:
    now = datetime.now(timezone.utc)
    key = _attempt_key(username, request)
    attempt = login_attempts.get(key, {})
    first_failure = attempt.get("first_failure")
    failures = attempt.get("failures", 0)

    if not first_failure or now - first_failure > timedelta(minutes=ATTEMPT_WINDOW_MINUTES):
        first_failure = now
        failures = 0

    failures += 1
    locked_until = None
    if failures >= MAX_FAILED_ATTEMPTS:
        locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)

    login_attempts[key] = {
        "first_failure": first_failure,
        "failures": failures,
        "locked_until": locked_until,
    }


def _enforce_not_locked(username: str, request: Request) -> None:
    now = datetime.now(timezone.utc)
    key = _attempt_key(username, request)
    attempt = login_attempts.get(key)
    if attempt and _is_locked(attempt, now):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed attempts. Try again later.",
        )


def _clear_login_failures(username: str, request: Request) -> None:
    key = _attempt_key(username, request)
    login_attempts.pop(key, None)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    if request.url.path in {"/login", "/register"}:
        payload = ErrorResponse(error="validation_error", detail="Invalid request payload", path=request.url.path)
        return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, content=payload.model_dump())

    details = [
        {
            "field": ".".join(str(item) for item in error["loc"] if item != "body"),
            "message": error["msg"],
        }
        for error in exc.errors()
    ]
    payload = ErrorResponse(error="validation_error", detail=details, path=request.url.path)
    return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, content=payload.model_dump())


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    payload = ErrorResponse(error="request_error", detail=exc.detail, path=request.url.path)
    return JSONResponse(status_code=exc.status_code, content=payload.model_dump())


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled server error", exc_info=exc)
    payload = ErrorResponse(
        error="internal_server_error",
        detail="An unexpected server error occurred",
        path=request.url.path,
    )
    return JSONResponse(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, content=payload.model_dump())


def create_access_token(subject: str, expires_minutes: int = ACCESS_TOKEN_EXPIRE_MINUTES) -> str:
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=expires_minutes)
    payload = {
        "sub": subject,
        "exp": expire,
        "iat": now,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "jti": str(uuid4()),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> str:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
        )

    token = credentials.credentials
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
            audience=JWT_AUDIENCE,
            issuer=JWT_ISSUER,
            options={"require_sub": True, "require_exp": True, "require_iat": True},
        )
        username = payload.get("sub")
        if not username or username not in users_db:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication credentials",
            )
        return username
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        ) from exc


@app.get("/", response_model=MessageResponse)
def health() -> MessageResponse:
    return MessageResponse(message="Login API is running")


@app.post("/register", status_code=status.HTTP_201_CREATED, response_model=MessageResponse)
def register(payload: RegisterRequest) -> MessageResponse:
    username = payload.username

    # Avoid account enumeration by returning a generic success response even if username exists.
    if username not in users_db:
        users_db[username] = hash_password(payload.password)

    return MessageResponse(message="Registration request processed")


@app.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request) -> TokenResponse:
    username = payload.username
    _enforce_not_locked(username, request)

    hashed_password = users_db.get(username)
    if not hashed_password or not verify_password(payload.password, hashed_password):
        _record_login_failure(username, request)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    _clear_login_failures(username, request)
    token = create_access_token(subject=username)
    return TokenResponse(access_token=token)


@app.get("/me", response_model=MessageResponse)
def me(current_user: str = Depends(get_current_user)) -> MessageResponse:
    return MessageResponse(message=f"Authenticated as {current_user}")
