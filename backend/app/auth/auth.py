"""
Minimal JWT auth + role-based access control for the dashboard/API.

Two roles: "analyst" (read findings, view dashboard) and "admin"
(everything analyst can do + trigger pipeline runs, create tickets,
manage users). In-memory user store is a placeholder for the demo —
swap for a real users table + bcrypt password hashing before anything
resembling production use.
"""
import os
import time
import jwt  # PyJWT

SECRET_KEY = os.environ.get("JWT_SECRET", "dev-only-change-me")
ALGORITHM = "HS256"
TOKEN_TTL_SECONDS = 8 * 3600

# placeholder user store: username -> (password, role). Replace with a
# real DB + hashed passwords; plaintext here is ONLY for hackathon demo speed.
_USERS = {
    "analyst1": {"password": "changeme", "role": "analyst"},
    "admin1": {"password": "changeme", "role": "admin"},
}

ROLE_PERMISSIONS = {
    "analyst": {"view_findings", "view_dashboard"},
    # "manage_data" is deliberately separate from "trigger_pipeline" --
    # running a scan is safe/routine, wiping the whole findings database
    # is destructive and irreversible, so it gets its own explicit
    # permission even though only admins currently hold both.
    "admin": {"view_findings", "view_dashboard", "trigger_pipeline", "create_ticket", "manage_users", "manage_data"},
}


def login(username: str, password: str) -> str | None:
    user = _USERS.get(username)
    if not user or user["password"] != password:
        return None
    payload = {
        "sub": username,
        "role": user["role"],
        "iat": int(time.time()),
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def verify_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        return None


def has_permission(token: str, permission: str) -> bool:
    claims = verify_token(token)
    if not claims:
        return False
    return permission in ROLE_PERMISSIONS.get(claims.get("role", ""), set())


if __name__ == "__main__":
    t = login("admin1", "changeme")
    print("token:", t)
    print("valid claims:", verify_token(t))
    print("can trigger_pipeline:", has_permission(t, "trigger_pipeline"))
    bad = login("analyst1", "changeme")
    print("analyst can trigger_pipeline:", has_permission(bad, "trigger_pipeline"))
