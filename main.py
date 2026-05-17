"""
main.py  –  FastAPI app with Keycloak auth + audit logging
"""

import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request, UploadFile, File
from pydantic import BaseModel

from audit_log import AuditLoggerMiddleware, init_audit_db, close_audit_db
from keycloak import (
    KeycloakMiddleware,
    KeycloakSettings,
    KeycloakUser,
    get_current_user,
    require_roles,
    require_all_roles,
)

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

kc_settings = KeycloakSettings(
    server_url          = os.environ.get("KEYCLOAK_URL", "https://auth.example.com"),
    internal_server_url = os.environ.get("KEYCLOAK_INTERNAL_URL") or None,
    realm               = os.environ.get("KEYCLOAK_REALM", "myrealm"),
    client_id           = os.environ.get("KEYCLOAK_CLIENT_ID", "myapp"),
    client_secret       = os.environ.get("KEYCLOAK_CLIENT_SECRET", "change-me"),
    app_base_url        = os.environ.get("APP_BASE_URL", "https://myapp.example.com"),
    public_paths        = ("/health", "/metrics", "/docs", "/openapi.json", "/redoc", "/favicon.ico"),
    redirect_path       = "/auth/callback",
)

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://user:password@localhost/mydb")


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_audit_db(DATABASE_URL)
    yield
    await close_audit_db()


# ---------------------------------------------------------------------------
# App + middleware
# ---------------------------------------------------------------------------

app = FastAPI(lifespan=lifespan)

# Order matters: Keycloak runs first so request.state.user is set
# before AuditLoggerMiddleware reads it.
app.add_middleware(AuditLoggerMiddleware)
app.add_middleware(KeycloakMiddleware, settings=kc_settings)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/health")
async def health():
    """Public – no auth required."""
    return {"status": "ok"}


@app.get("/me")
async def me(user: KeycloakUser = Depends(get_current_user)):
    return {
        "sub":          user.sub,
        "username":     user.username,
        "email":        user.email,
        "realm_roles":  user.realm_roles,
        "client_roles": user.client_roles,
        "all_roles":    user.roles,
    }


@app.get("/items")
async def list_items(request: Request, user: KeycloakUser = Depends(get_current_user)):
    return {"items": [], "requested_by": user.username}


class Item(BaseModel):
    name: str
    price: float


@app.post("/items")
async def create_item(item: Item, user: KeycloakUser = Depends(get_current_user)):
    return {"created": item, "by": user.username}


# Requires "editor" OR "admin"
@app.put("/items/{item_id}")
async def update_item(
    item_id: int,
    item: Item,
    user: KeycloakUser = Depends(require_roles("editor", "admin")),
):
    return {"updated": item_id, "item": item, "by": user.username}


# Requires BOTH "admin" AND "superuser"
@app.delete("/items/{item_id}")
async def delete_item(
    item_id: int,
    user: KeycloakUser = Depends(require_all_roles("admin", "superuser")),
):
    return {"deleted": item_id, "by": user.username}


@app.post("/upload")
async def upload_file(
    file: UploadFile = File(...),
    user: KeycloakUser = Depends(get_current_user),
):
    return {"filename": file.filename, "uploaded_by": user.username}


@app.get("/auth/logout", include_in_schema=True)
async def logout():
    """Handled by KeycloakMiddleware before reaching this handler."""