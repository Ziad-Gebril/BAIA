"""Password, session-token, CSRF, and deployment-security helpers."""

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError, VerificationError


MIN_PASSWORD_LENGTH = 14
MAX_PASSWORD_LENGTH = 1024
COMMON_PASSWORDS = frozenset({
    "passwordpassword", "correcthorsebatterystaple", "letmeinletmein",
    "welcome1234567", "adminadmin1234", "changemechangeme",
})
_password_hasher = PasswordHasher()


@dataclass(frozen=True)
class AuthSettings:
    environment: str
    cookie_name: str
    cookie_secure: bool
    cookie_samesite: str
    allowed_origin: str
    idle_seconds: int
    absolute_seconds: int
    workflow_api_key: str
    internal_api_key: str
    rate_limit_key: bytes
    trusted_proxy_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]


def load_auth_settings() -> AuthSettings:
    """Load explicit settings and reject unsafe or incomplete production config."""
    environment = os.getenv("APP_ENV", "")
    if environment not in {"development", "production"}:
        raise RuntimeError("APP_ENV must be explicitly set to development or production")

    secure_value = os.getenv("AUTH_COOKIE_SECURE", "").lower()
    if secure_value not in {"true", "false"}:
        raise RuntimeError("AUTH_COOKIE_SECURE must be explicitly true or false")
    cookie_secure = secure_value == "true"

    allowed_origin = os.getenv("AUTH_ALLOWED_ORIGIN", "").rstrip("/")
    parsed_origin = urlsplit(allowed_origin)
    if (
        not allowed_origin
        or parsed_origin.scheme not in {"http", "https"}
        or not parsed_origin.netloc
        or parsed_origin.path
        or parsed_origin.query
        or parsed_origin.fragment
        or parsed_origin.username
        or parsed_origin.password
    ):
        raise RuntimeError("AUTH_ALLOWED_ORIGIN must be one exact browser origin")

    trusted_raw = os.getenv("TRUSTED_PROXY_CIDRS", "").strip()
    trusted_networks = tuple(
        ipaddress.ip_network(item.strip(), strict=False)
        for item in trusted_raw.split(",") if item.strip()
    )
    if environment == "production":
        if not cookie_secure:
            raise RuntimeError("Production requires AUTH_COOKIE_SECURE=true")
        if parsed_origin.scheme != "https":
            raise RuntimeError("Production AUTH_ALLOWED_ORIGIN must use HTTPS")
        if not trusted_networks:
            raise RuntimeError("Production requires TRUSTED_PROXY_CIDRS")

    cookie_samesite = os.getenv("AUTH_COOKIE_SAMESITE", "lax").lower()
    if cookie_samesite not in {"lax", "strict"}:
        raise RuntimeError("AUTH_COOKIE_SAMESITE must be lax or strict")
    if cookie_samesite == "none" and not cookie_secure:
        raise RuntimeError("SameSite=None requires a Secure cookie")

    try:
        idle_seconds = int(os.getenv("SESSION_IDLE_SECONDS", "1800"))
        absolute_seconds = int(os.getenv("SESSION_ABSOLUTE_SECONDS", "43200"))
    except ValueError as error:
        raise RuntimeError("Session durations must be integers") from error
    if idle_seconds < 60 or absolute_seconds < idle_seconds:
        raise RuntimeError("Session durations are invalid")

    workflow_api_key = os.getenv("LEADFLOW_WORKFLOW_API_KEY", "")
    if len(workflow_api_key) < 32:
        raise RuntimeError("LEADFLOW_WORKFLOW_API_KEY must contain at least 32 characters")
    rate_limit_key = os.getenv("AUTH_RATE_LIMIT_KEY", "").encode("utf-8")
    if len(rate_limit_key) < 32:
        raise RuntimeError("AUTH_RATE_LIMIT_KEY must contain at least 32 bytes")
    internal_api_key = os.getenv("LEADFLOW_INTERNAL_API_KEY", "")
    if internal_api_key and hmac.compare_digest(workflow_api_key, internal_api_key):
        raise RuntimeError("LEADFLOW_WORKFLOW_API_KEY and LEADFLOW_INTERNAL_API_KEY must be distinct")
    if environment == "production" and len(internal_api_key) < 32:
        raise RuntimeError("Production requires a distinct LEADFLOW_INTERNAL_API_KEY of at least 32 characters")

    return AuthSettings(
        environment=environment,
        cookie_name="__Host-baia_session" if environment == "production" else "baia_session",
        cookie_secure=cookie_secure,
        cookie_samesite=cookie_samesite,
        allowed_origin=allowed_origin,
        idle_seconds=idle_seconds,
        absolute_seconds=absolute_seconds,
        workflow_api_key=workflow_api_key,
        internal_api_key=internal_api_key,
        rate_limit_key=rate_limit_key,
        trusted_proxy_networks=trusted_networks,
    )


def validate_password_strength(password: str, email: str = "") -> None:
    if len(password) < MIN_PASSWORD_LENGTH or len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH} characters")
    if password.casefold() in COMMON_PASSWORDS:
        raise ValueError("Choose a less common password")
    normalized_email = email.casefold().strip()
    local_part = normalized_email.split("@", 1)[0]
    if normalized_email and (password.casefold() == normalized_email or (len(local_part) >= 4 and local_part in password.casefold())):
        raise ValueError("Password must not contain the account email")
    categories = sum((
        bool(re.search(r"[a-z]", password)),
        bool(re.search(r"[A-Z]", password)),
        bool(re.search(r"[0-9]", password)),
        bool(re.search(r"[^A-Za-z0-9]", password)),
    ))
    if categories < 3:
        raise ValueError("Password must use at least three character types")


def hash_password(password: str, email: str = "") -> str:
    validate_password_strength(password, email)
    return _password_hasher.hash(password)


@lru_cache(maxsize=1)
def _dummy_password_hash() -> str:
    return _password_hasher.hash(secrets.token_urlsafe(32))


def verify_password(password: str, encoded_hash: str | None) -> bool:
    candidate = encoded_hash or _dummy_password_hash()
    try:
        return _password_hasher.verify(candidate, password) if encoded_hash else (
            _password_hasher.verify(candidate, password) and False
        )
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def password_hash_needs_upgrade(encoded_hash: str) -> bool:
    try:
        return _password_hasher.check_needs_rehash(encoded_hash)
    except (InvalidHashError, VerificationError):
        return False


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def session_token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def session_csrf_token(token: str) -> str:
    """Derive a stable, session-bound CSRF proof without disclosing the cookie token."""
    return hmac.new(token.encode("utf-8"), b"baia-dashboard-csrf-v1", hashlib.sha256).hexdigest()


def rate_limit_bucket(scope: str, value: str, key: bytes) -> str:
    return hmac.new(key, f"{scope}:{value}".encode("utf-8"), hashlib.sha256).hexdigest()


def client_address(request, settings: AuthSettings) -> str:
    """Honor forwarded addresses only when the direct peer is a trusted proxy."""
    peer = request.client.host if request.client else "unknown"
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if not any(peer_ip in network for network in settings.trusted_proxy_networks):
        return str(peer_ip)

    forwarded = request.headers.get("x-forwarded-for", "")
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for item in forwarded.split(","):
        try:
            candidates.append(ipaddress.ip_address(item.strip()))
        except ValueError:
            continue
    candidates.append(peer_ip)
    # Walk from the trusted proxy inward; the first untrusted hop is the client.
    for candidate in reversed(candidates):
        if not any(candidate in network for network in settings.trusted_proxy_networks):
            return str(candidate)
    return str(candidates[0]) if candidates else str(peer_ip)

