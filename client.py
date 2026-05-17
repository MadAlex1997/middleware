"""
client.py — CLI client that logs in via Keycloak (ROPC flow) and runs an
interactive httpx session with the access token pre-loaded as "editor" role.

Usage:
    python client.py [--base-url URL] [--username USER] [--password PASS]
    python client.py --help
"""

import argparse
import code
import os
import sys

import httpx


def login(base_url: str, realm: str, client_id: str, client_secret: str,
          username: str, password: str) -> dict:
    token_url = f"{base_url.rstrip('/')}/realms/{realm}/protocol/openid-connect/token"
    with httpx.Client() as c:
        resp = c.post(token_url, data={
            "grant_type":    "password",
            "client_id":     client_id,
            "client_secret": client_secret,
            "username":      username,
            "password":      password,
            "scope":         "openid profile email",
        }, timeout=10)
    resp.raise_for_status()
    return resp.json()


def make_client(app_base_url: str, access_token: str) -> httpx.Client:
    return httpx.Client(
        base_url=app_base_url,
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=30,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Authenticated httpx editor session")
    parser.add_argument("--app-url",       default=os.getenv("APP_BASE_URL",          "http://localhost:8000"))
    parser.add_argument("--keycloak-url",  default=os.getenv("KEYCLOAK_URL",          "http://localhost:8080"))
    parser.add_argument("--realm",         default=os.getenv("KEYCLOAK_REALM",        "myrealm"))
    parser.add_argument("--client-id",     default=os.getenv("KEYCLOAK_CLIENT_ID",    "myapp"))
    parser.add_argument("--client-secret", default=os.getenv("KEYCLOAK_CLIENT_SECRET","change-me"))
    parser.add_argument("--username",      default=os.getenv("KC_USERNAME", ""))
    parser.add_argument("--password",      default=os.getenv("KC_PASSWORD", ""))
    args = parser.parse_args()

    username = args.username or input("Username: ")
    password = args.password or __import__("getpass").getpass("Password: ")

    print(f"Logging in as {username!r} …", end=" ", flush=True)
    try:
        tokens = login(
            args.keycloak_url, args.realm,
            args.client_id, args.client_secret,
            username, password,
        )
    except httpx.HTTPStatusError as exc:
        print("FAILED")
        sys.exit(f"Login error {exc.response.status_code}: {exc.response.text}")

    access_token  = tokens["access_token"]
    refresh_token = tokens.get("refresh_token", "")
    expires_in    = tokens.get("expires_in", "?")
    print(f"OK  (token expires in {expires_in}s)")

    client = make_client(args.app_url, access_token)

    banner = f"""
httpx editor session — authenticated as {username!r}
  base_url : {args.app_url}
  token    : {access_token[:20]}…  (expires in {expires_in}s)

Available locals:
  client         — httpx.Client with Bearer token pre-set
  access_token   — raw JWT string
  refresh_token  — refresh JWT string (if issued)
  tokens         — full token response dict

Example:
  r = client.get("/me"); print(r.json())
  r = client.put("/items/1", json={{"name": "x", "price": 9.99}}); print(r.status_code)
"""
    print(banner)

    local_vars = {
        "client":        client,
        "access_token":  access_token,
        "refresh_token": refresh_token,
        "tokens":        tokens,
        "httpx":         httpx,
    }

    try:
        code.interact(local=local_vars, banner="", exitmsg="Goodbye.")
    finally:
        client.close()


if __name__ == "__main__":
    main()
