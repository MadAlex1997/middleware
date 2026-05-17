"""
audit_logger.py
---------------
FastAPI middleware that logs every API call to a Postgres table:

    CREATE TABLE api_audit_log (
        id        BIGSERIAL PRIMARY KEY,
        loglevel  TEXT        NOT NULL DEFAULT 'INFO',
        route     TEXT        NOT NULL,
        method    TEXT        NOT NULL,
        payload   JSONB
    );

Requirements:
    pip install fastapi asyncpg python-jose[cryptography]

Usage:
    from audit_logger import AuditLoggerMiddleware, init_audit_db, close_audit_db

    app = FastAPI()
    app.add_middleware(AuditLoggerMiddleware)

    @app.on_event("startup")
    async def startup():
        await init_audit_db("postgresql://user:pass@host/dbname")

    @app.on_event("shutdown")
    async def shutdown():
        await close_audit_db()
"""

import hashlib
import json
import logging
from typing import Optional

import asyncpg
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.types import ASGIApp

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Database pool (module-level singleton)
# ---------------------------------------------------------------------------

_pool: Optional[asyncpg.Pool] = None

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS api_audit_log (
    id        BIGSERIAL PRIMARY KEY,
    loglevel  TEXT  NOT NULL DEFAULT 'INFO',
    route     TEXT  NOT NULL,
    method    TEXT  NOT NULL,
    payload   JSONB
);
"""


async def init_audit_db(dsn: str) -> None:
    """Call once at application startup."""
    global _pool
    _pool = await asyncpg.create_pool(dsn=dsn, min_size=2, max_size=10)
    async with _pool.acquire() as conn:
        await conn.execute(_CREATE_TABLE_SQL)
    logger.info("Audit log DB pool initialised.")


async def close_audit_db() -> None:
    """Call once at application shutdown."""
    global _pool
    if _pool:
        await _pool.close()
        _pool = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_BODY_METHODS = {"PUT", "POST", "PATCH"}

_BINARY_CONTENT_TYPE_PREFIXES = (
    "application/octet-stream",
    "image/",
    "video/",
    "audio/",
)


def _is_binary_part(content_type: str) -> bool:
    ct = (content_type or "").lower()
    return any(ct.startswith(p) for p in _BINARY_CONTENT_TYPE_PREFIXES)


async def _parse_multipart(request: Request, body: bytes) -> dict:
    """
    Parse a multipart/form-data body part-by-part.
    Text fields are logged as plain values; file/binary parts are hashed.
    """
    from starlette.datastructures import UploadFile
    from starlette.formparsers import MultiPartParser

    # Re-use Starlette's async multipart parser by feeding it the buffered body.
    # We reconstruct a minimal receive callable that yields the body once.
    body_sent = False

    async def receive():
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    parser = MultiPartParser(request.headers, receive)
    form = await parser.parse()

    result: dict = {}
    try:
        for key, value in form.multi_items():
            if isinstance(value, UploadFile):
                file_bytes = await value.read()
                result[key] = {
                    "_file_hash": _hash_bytes(file_bytes),
                    "filename": value.filename,
                    "content_type": value.content_type,
                }
            else:
                result[key] = value
    finally:
        await form.close()

    return result


def _hash_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _decode_keycloak_token(request: Request) -> dict:
    """
    Extract user claims from the Authorization header WITHOUT re-validating
    the signature (validation is assumed to have already happened upstream,
    e.g. via a dependency or reverse-proxy).

    Returns a dict with at least {"sub": ..., "preferred_username": ...}.
    Falls back to an empty dict if no token is present / parseable.
    """
    auth: str = request.headers.get("Authorization", "")
    if not auth.lower().startswith("bearer "):
        return {}

    token = auth.split(" ", 1)[1]
    try:
        # JWT payload is the middle base64url segment – no crypto needed here.
        import base64

        payload_segment = token.split(".")[1]
        # Add padding if necessary
        padding = 4 - len(payload_segment) % 4
        payload_segment += "=" * (padding % 4)
        payload_bytes = base64.urlsafe_b64decode(payload_segment)
        return json.loads(payload_bytes)
    except Exception:
        return {}


def _build_user_info(claims: dict) -> dict:
    """Pick the fields you care about from the Keycloak token claims."""
    return {
        "sub": claims.get("sub"),
        "username": claims.get("preferred_username"),
        "email": claims.get("email"),
        "roles": claims.get("realm_access", {}).get("roles", []),
        "client_id": claims.get("azp"),
    }


async def _read_body_payload(request: Request) -> Optional[dict]:
    """
    Return a JSON-serialisable payload dict for PUT/POST/PATCH requests.
    Text fields are logged as-is; file/binary parts are replaced with a SHA-256 hash.
    Returns None for methods that don't have a body.
    """
    if request.method not in _BODY_METHODS:
        return None

    content_type = request.headers.get("content-type", "")
    body: bytes = await request.body()

    if not body:
        return None

    if content_type.lower().startswith("multipart/form-data"):
        return await _parse_multipart(request, body)

    if _is_binary_part(content_type):
        return {"_file_hash": _hash_bytes(body), "content_type": content_type}

    # Try JSON first
    try:
        return json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        pass

    # Fall back to form data
    if "application/x-www-form-urlencoded" in content_type:
        try:
            from urllib.parse import parse_qs
            parsed = parse_qs(body.decode("utf-8", errors="replace"))
            return {k: v[0] if len(v) == 1 else v for k, v in parsed.items()}
        except Exception:
            pass

    # Last resort: store a hash so we log *something*
    return {"_raw_hash": _hash_bytes(body), "content_type": content_type}


async def _insert_log(
    *,
    loglevel: str,
    route: str,
    method: str,
    payload: Optional[dict],
) -> None:
    if _pool is None:
        logger.warning("Audit DB pool not initialised – skipping log insert.")
        return

    payload_json = json.dumps(payload) if payload is not None else None

    try:
        async with _pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO api_audit_log (loglevel, route, method, payload)
                VALUES ($1, $2, $3, $4::jsonb)
                """,
                loglevel,
                route,
                method,
                payload_json,
            )
    except Exception as exc:
        logger.error("Failed to write audit log: %s", exc)


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------


class AuditLoggerMiddleware(BaseHTTPMiddleware):
    """
    Starlette/FastAPI middleware that:
      1. Reads the Keycloak JWT from Authorization header (no re-validation).
      2. Captures the request body for PUT / POST / PATCH.
         - Regular JSON/form bodies are logged as-is.
         - File uploads are replaced with a SHA-256 hash.
      3. Inserts one row into `api_audit_log` per request.
      4. Sets loglevel = 'ERROR' for 5xx responses, 'WARNING' for 4xx,
         and 'INFO' for everything else.
    """

    def __init__(self, app: ASGIApp, exclude_paths: tuple[str, ...] = ("/health", "/metrics")):
        super().__init__(app)
        self.exclude_paths = exclude_paths

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        # Skip health / metrics endpoints
        if request.url.path in self.exclude_paths:
            return await call_next(request)

        # --- Gather pre-request data ---
        # Prefer the already-validated user from middleware state (covers cookie auth);
        # fall back to decoding the Bearer header for requests without middleware.
        state_user = getattr(request.state, "user", None)
        if state_user is not None:
            user_info = {
                "sub": state_user.sub,
                "username": state_user.username,
                "email": state_user.email,
                "roles": state_user.roles,
                "client_id": None,
            }
        else:
            claims = _decode_keycloak_token(request)
            user_info = _build_user_info(claims)
        body_payload = await _read_body_payload(request)

        # Build the full payload to store
        log_payload: dict = {"user": user_info}
        if body_payload is not None:
            log_payload["body"] = body_payload

        # --- Call the actual route ---
        response: Response = await call_next(request)

        # --- Determine log level from HTTP status ---
        status = response.status_code
        if status >= 500:
            loglevel = "ERROR"
        elif status >= 400:
            loglevel = "WARNING"
        else:
            loglevel = "INFO"

        route = request.url.path
        method = request.method

        # --- Persist asynchronously (fire-and-forget with error handling) ---
        await _insert_log(
            loglevel=loglevel,
            route=route,
            method=method,
            payload=log_payload,
        )

        return response