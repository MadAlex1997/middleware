"""
keycloak_middleware.py
----------------------
FastAPI / Starlette middleware that:
  1. Validates the Keycloak JWT on every request.
  2. Redirects unauthenticated browser traffic to the Keycloak login page
     (Authorization Code flow) and API clients get a 401 JSON response.
  3. Exposes a fully-parsed KeycloakUser on request.state.user, including
     flattened realm + client roles.

Requirements:
    pip install fastapi python-jose[cryptography] httpx starlette

Keycloak public keys are fetched once from the JWKS endpoint and cached;
they are refreshed automatically on key-not-found (key rotation).

─────────────────────────────────────────────────────────────────────────────
Quick-start
─────────────────────────────────────────────────────────────────────────────
    from keycloak_middleware import KeycloakMiddleware, KeycloakSettings, require_roles

    settings = KeycloakSettings(
        server_url  = "https://auth.example.com",
        realm       = "myrealm",
        client_id   = "myapp",
        client_secret = "...",          # needed for token exchange (code flow)
        app_base_url  = "https://myapp.example.com",
    )

    app = FastAPI()
    app.add_middleware(KeycloakMiddleware, settings=settings)

    # Optional: protect a route to specific roles
    @app.get("/admin")
    async def admin(request: Request, _=Depends(require_roles("admin"))):
        return {"user": request.state.user.username}
─────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import logging
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode, urlparse

import httpx
from jose import JWTError, jwk, jwt
from jose.utils import base64url_decode
from starlette.datastructures import URL
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.types import ASGIApp
from fastapi import Depends, HTTPException

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class KeycloakSettings:
    server_url: str          # e.g. "https://auth.example.com"
    realm: str               # e.g. "myrealm"
    client_id: str
    client_secret: str
    app_base_url: str        # e.g. "https://myapp.example.com" (no trailing slash)

    # Optional override for server-to-server calls (JWKS, token exchange).
    # Useful in Docker where the app container reaches Keycloak via an internal
    # hostname while the browser uses a different public hostname.
    internal_server_url: Optional[str] = None

    # Paths that never require authentication
    public_paths: tuple[str, ...] = ("/health", "/metrics", "/favicon.ico", "/docs", "/openapi.json", "/redoc")

    # Where Keycloak should redirect after login (relative path)
    redirect_path: str = "/auth/callback"

    # Cookie names
    access_token_cookie: str = "kc_access_token"
    refresh_token_cookie: str = "kc_refresh_token"
    state_cookie: str = "kc_oauth_state"

    # Algorithm expected in the JWT header
    algorithms: list[str] = field(default_factory=lambda: ["RS256"])

    # Seconds before cached JWKS is considered stale
    jwks_cache_ttl: int = 3600

    @property
    def realm_url(self) -> str:
        return f"{self.server_url.rstrip('/')}/realms/{self.realm}"

    @property
    def _internal_realm_url(self) -> str:
        base = (self.internal_server_url or self.server_url).rstrip("/")
        return f"{base}/realms/{self.realm}"

    @property
    def jwks_uri(self) -> str:
        return f"{self._internal_realm_url}/protocol/openid-connect/certs"

    @property
    def auth_endpoint(self) -> str:
        return f"{self.realm_url}/protocol/openid-connect/auth"

    @property
    def token_endpoint(self) -> str:
        return f"{self._internal_realm_url}/protocol/openid-connect/token"

    @property
    def logout_endpoint(self) -> str:
        return f"{self.realm_url}/protocol/openid-connect/logout"

    @property
    def redirect_uri(self) -> str:
        return f"{self.app_base_url.rstrip('/')}{self.redirect_path}"


# ---------------------------------------------------------------------------
# User model (attached to request.state.user)
# ---------------------------------------------------------------------------

@dataclass
class KeycloakUser:
    sub: str
    username: str
    email: Optional[str]
    first_name: Optional[str]
    last_name: Optional[str]
    realm_roles: List[str]
    client_roles: Dict[str, List[str]]   # keyed by client_id
    raw_claims: Dict[str, Any]

    @property
    def roles(self) -> List[str]:
        """All realm roles + roles for every client, flattened."""
        all_roles = list(self.realm_roles)
        for r in self.client_roles.values():
            all_roles.extend(r)
        return all_roles

    def has_role(self, *roles: str) -> bool:
        """Return True if the user has ANY of the supplied roles."""
        user_roles = set(self.roles)
        return bool(user_roles.intersection(roles))

    def has_all_roles(self, *roles: str) -> bool:
        """Return True if the user has ALL of the supplied roles."""
        user_roles = set(self.roles)
        return user_roles.issuperset(roles)

    @classmethod
    def from_claims(cls, claims: Dict[str, Any]) -> "KeycloakUser":
        realm_roles: List[str] = (
            claims.get("realm_access", {}).get("roles", [])
        )
        resource_access: Dict[str, Any] = claims.get("resource_access", {})
        client_roles: Dict[str, List[str]] = {
            client: data.get("roles", [])
            for client, data in resource_access.items()
        }
        return cls(
            sub=claims.get("sub", ""),
            username=claims.get("preferred_username", ""),
            email=claims.get("email"),
            first_name=claims.get("given_name"),
            last_name=claims.get("family_name"),
            realm_roles=realm_roles,
            client_roles=client_roles,
            raw_claims=claims,
        )


# ---------------------------------------------------------------------------
# JWKS cache
# ---------------------------------------------------------------------------

class JWKSCache:
    def __init__(self, settings: KeycloakSettings) -> None:
        self._settings = settings
        self._keys: Dict[str, Any] = {}   # kid → JWK key object
        self._fetched_at: float = 0.0

    async def get_key(self, kid: str) -> Any:
        if time.monotonic() - self._fetched_at > self._settings.jwks_cache_ttl:
            await self._refresh()
        if kid not in self._keys:
            # Key not found – might be a recently rotated key; try once more
            await self._refresh()
        return self._keys.get(kid)

    async def _refresh(self) -> None:
        async with httpx.AsyncClient() as client:
            resp = await client.get(self._settings.jwks_uri, timeout=10)
            resp.raise_for_status()
        jwks = resp.json()
        self._keys = {
            k["kid"]: jwk.construct(k)
            for k in jwks.get("keys", [])
            if "kid" in k
        }
        self._fetched_at = time.monotonic()
        log.debug("JWKS refreshed – %d keys loaded.", len(self._keys))


# ---------------------------------------------------------------------------
# Token helpers
# ---------------------------------------------------------------------------

async def _validate_token(token: str, cache: JWKSCache, settings: KeycloakSettings) -> Dict[str, Any]:
    """
    Validate a JWT against Keycloak's JWKS.
    Raises JWTError on any failure.
    """
    # Peek at the header to get the kid
    header = jwt.get_unverified_header(token)
    kid: str = header.get("kid", "")
    key = await cache.get_key(kid)
    if key is None:
        raise JWTError(f"Unknown key id: {kid!r}")

    claims = jwt.decode(
        token,
        key,
        algorithms=settings.algorithms,
        audience=settings.client_id,
        options={"verify_aud": True},
    )
    return claims


async def _exchange_code_for_tokens(code: str, settings: KeycloakSettings) -> Dict[str, Any]:
    """Exchange an authorization code for tokens."""
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            settings.token_endpoint,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": settings.redirect_uri,
                "client_id": settings.client_id,
                "client_secret": settings.client_secret,
            },
            timeout=10,
        )
        resp.raise_for_status()
    return resp.json()


async def _refresh_access_token(refresh_token: str, settings: KeycloakSettings) -> Optional[Dict[str, Any]]:
    """Use a refresh token to obtain a new access token. Returns None on failure."""
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                settings.token_endpoint,
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": settings.client_id,
                    "client_secret": settings.client_secret,
                },
                timeout=10,
            )
            resp.raise_for_status()
        return resp.json()
    except Exception as exc:
        log.debug("Token refresh failed: %s", exc)
        return None


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------

class KeycloakMiddleware(BaseHTTPMiddleware):
    """
    Starlette middleware that authenticates every request via Keycloak.

    Token resolution order:
      1. Authorization: Bearer <token>   header   (API clients)
      2. kc_access_token                 cookie   (browser clients)
         → if expired, attempt silent refresh via kc_refresh_token cookie
         → if refresh fails, redirect to Keycloak login page

    On success:
      • request.state.user  →  KeycloakUser instance
      • request.state.token →  raw access token string

    On failure (API client):
      • 401 JSON response

    On failure (browser client):
      • 302 redirect to Keycloak login, with `next` encoded in state
    """

    def __init__(self, app: ASGIApp, settings: KeycloakSettings) -> None:
        super().__init__(app)
        self.settings = settings
        self._jwks = JWKSCache(settings)

    # ------------------------------------------------------------------
    # Core dispatch
    # ------------------------------------------------------------------

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        # ── 1. Always-public paths ──────────────────────────────────────
        if self._is_public(request):
            return await call_next(request)

        # ── 2. Handle OAuth callback ────────────────────────────────────
        if request.url.path == self.settings.redirect_path:
            return await self._handle_callback(request)

        # ── 3. Handle logout ────────────────────────────────────────────
        if request.url.path == "/auth/logout":
            return self._handle_logout(request)

        # ── 4. Resolve token ────────────────────────────────────────────
        token, source = self._extract_token(request)

        if token:
            try:
                claims = await _validate_token(token, self._jwks, self.settings)
                request.state.user = KeycloakUser.from_claims(claims)
                request.state.token = token
                response = await call_next(request)
                return response
            except JWTError as exc:
                log.debug("Token validation failed (%s): %s", source, exc)

                # If it came from a cookie, try to refresh silently
                if source == "cookie":
                    refreshed = await self._try_refresh(request)
                    if refreshed:
                        return refreshed

        # ── 5. Unauthenticated ──────────────────────────────────────────
        return self._deny(request)

    # ------------------------------------------------------------------
    # OAuth callback  (/auth/callback?code=…&state=…)
    # ------------------------------------------------------------------

    async def _handle_callback(self, request: Request) -> Response:
        code = request.query_params.get("code")
        state = request.query_params.get("state")

        # CSRF: verify state matches the cookie we set at login redirect
        saved_state = request.cookies.get(self.settings.state_cookie, "")
        if not code or not state or state != saved_state:
            return JSONResponse({"detail": "Invalid OAuth state."}, status_code=400)

        try:
            token_data = await _exchange_code_for_tokens(code, self.settings)
        except httpx.HTTPStatusError as exc:
            log.error("Token exchange failed: %s", exc)
            return JSONResponse({"detail": "Token exchange failed."}, status_code=502)

        # Decode `next` from the state (format: "<random>|<next_url>")
        next_url = "/"
        if "|" in state:
            next_url = state.split("|", 1)[1] or "/"

        response = RedirectResponse(url=next_url, status_code=302)
        self._set_token_cookies(response, token_data)

        # Clear the state cookie
        response.delete_cookie(self.settings.state_cookie)
        return response

    # ------------------------------------------------------------------
    # Logout  (/auth/logout)
    # ------------------------------------------------------------------

    def _handle_logout(self, request: Request) -> Response:
        response = RedirectResponse(
            url=self.settings.logout_endpoint
                + "?"
                + urlencode({
                    "client_id": self.settings.client_id,
                    "post_logout_redirect_uri": self.settings.app_base_url,
                }),
            status_code=302,
        )
        response.delete_cookie(self.settings.access_token_cookie)
        response.delete_cookie(self.settings.refresh_token_cookie)
        return response

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _is_public(self, request: Request) -> bool:
        path = request.url.path
        return any(path == p or path.startswith(p + "/") for p in self.settings.public_paths)

    def _extract_token(self, request: Request) -> tuple[Optional[str], str]:
        """Returns (token, source) where source is 'header' or 'cookie'."""
        auth = request.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth.split(" ", 1)[1], "header"

        cookie_token = request.cookies.get(self.settings.access_token_cookie)
        if cookie_token:
            return cookie_token, "cookie"

        return None, "none"

    def _is_browser(self, request: Request) -> bool:
        accept = request.headers.get("accept", "")
        return "text/html" in accept

    def _deny(self, request: Request) -> Response:
        """Return 401 for API clients; redirect to login for browsers."""
        if self._is_browser(request):
            return self._redirect_to_login(request)
        return JSONResponse(
            {"detail": "Not authenticated. Provide a valid Bearer token."},
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
        )

    def _redirect_to_login(self, request: Request) -> Response:
        # CSRF state = random nonce | next URL
        nonce = secrets.token_hex(16)
        next_url = str(request.url)
        state = f"{nonce}|{next_url}"

        params = urlencode({
            "response_type": "code",
            "client_id": self.settings.client_id,
            "redirect_uri": self.settings.redirect_uri,
            "scope": "openid profile email",
            "state": state,
        })
        login_url = f"{self.settings.auth_endpoint}?{params}"

        response = RedirectResponse(url=login_url, status_code=302)
        response.set_cookie(
            self.settings.state_cookie,
            state,
            httponly=True,
            samesite="lax",
            max_age=300,  # 5-minute window to complete login
        )
        return response

    async def _try_refresh(self, request: Request) -> Optional[Response]:
        """
        Attempt a silent token refresh using the refresh token cookie.
        Returns a new Response with updated cookies on success, None on failure.
        """
        refresh_token = request.cookies.get(self.settings.refresh_token_cookie)
        if not refresh_token:
            return None

        token_data = await _refresh_access_token(refresh_token, self.settings)
        if not token_data:
            return None

        new_access_token = token_data.get("access_token")
        if not new_access_token:
            return None

        try:
            claims = await _validate_token(new_access_token, self._jwks, self.settings)
        except JWTError:
            return None

        # Re-run the request with the refreshed token injected into state
        # We can't replay the request through the middleware cleanly, so we
        # redirect to the same URL — the new cookie will be sent along.
        response = RedirectResponse(url=str(request.url), status_code=302)
        self._set_token_cookies(response, token_data)
        return response

    def _set_token_cookies(self, response: Response, token_data: Dict[str, Any]) -> None:
        access_token = token_data.get("access_token", "")
        refresh_token = token_data.get("refresh_token", "")
        expires_in = int(token_data.get("expires_in", 300))
        refresh_expires_in = int(token_data.get("refresh_expires_in", 1800))

        cookie_kwargs = dict(httponly=True, samesite="lax", secure=True)

        if access_token:
            response.set_cookie(
                self.settings.access_token_cookie,
                access_token,
                max_age=expires_in,
                **cookie_kwargs,
            )
        if refresh_token:
            response.set_cookie(
                self.settings.refresh_token_cookie,
                refresh_token,
                max_age=refresh_expires_in,
                **cookie_kwargs,
            )


# ---------------------------------------------------------------------------
# FastAPI dependency helpers
# ---------------------------------------------------------------------------

def get_current_user(request: Request) -> KeycloakUser:
    """Dependency: returns the authenticated user or raises 401."""
    user: Optional[KeycloakUser] = getattr(request.state, "user", None)
    if user is None:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    return user


def require_roles(*roles: str):
    """
    Dependency factory: raises 403 if the user doesn't have ANY of the roles.

    Usage:
        @app.get("/admin")
        async def admin(request: Request, _=Depends(require_roles("admin", "superuser"))):
            ...
    """
    def _check(user: KeycloakUser = Depends(get_current_user)) -> KeycloakUser:
        if not user.has_role(*roles):
            raise HTTPException(
                status_code=403,
                detail=f"Requires one of these roles: {list(roles)}",
            )
        return user
    return _check


def require_all_roles(*roles: str):
    """
    Dependency factory: raises 403 unless the user has ALL of the roles.
    """
    def _check(user: KeycloakUser = Depends(get_current_user)) -> KeycloakUser:
        if not user.has_all_roles(*roles):
            raise HTTPException(
                status_code=403,
                detail=f"Requires all of these roles: {list(roles)}",
            )
        return user
    return _check