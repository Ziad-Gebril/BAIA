"""Persistence for dashboard users, opaque sessions, and login throttles."""

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

import psycopg

from leadflow.db.connection import connect


USER_COLUMNS = "id, email, email_normalized, display_name, password_hash, role, is_active, must_change_password, created_at, updated_at, last_login_at"
SAFE_USER_COLUMNS = "id, email, display_name, role, is_active, must_change_password, created_at, updated_at, last_login_at"


def _user(row: tuple[Any, ...], *, safe: bool = False) -> dict[str, Any]:
    keys = SAFE_USER_COLUMNS.split(", ") if safe else USER_COLUMNS.split(", ")
    return dict(zip(keys, row, strict=True))


def get_user_by_email(email_normalized: str) -> dict[str, Any] | None:
    with connect() as connection:
        row = connection.execute(
            f"SELECT {USER_COLUMNS} FROM dashboard_users WHERE email_normalized = %s",
            (email_normalized,),
        ).fetchone()
    return _user(row) if row else None


def get_user_by_id(user_id: UUID) -> dict[str, Any] | None:
    with connect() as connection:
        row = connection.execute(
            f"SELECT {SAFE_USER_COLUMNS} FROM dashboard_users WHERE id = %s",
            (user_id,),
        ).fetchone()
    return _user(row, safe=True) if row else None


def administrator_exists() -> bool:
    with connect() as connection:
        return bool(connection.execute(
            "SELECT EXISTS (SELECT 1 FROM dashboard_users WHERE role = 'admin')"
        ).fetchone()[0])


def active_administrator_count() -> int:
    with connect() as connection:
        return int(connection.execute(
            "SELECT count(*) FROM dashboard_users WHERE role = 'admin' AND is_active IS TRUE"
        ).fetchone()[0])


def create_user(
    *, email: str, email_normalized: str, display_name: str,
    password_hash: str, role: str, must_change_password: bool = False,
) -> dict[str, Any]:
    user_id = uuid4()
    with connect() as connection:
        row = connection.execute(
            f"""INSERT INTO dashboard_users
                (id, email, email_normalized, display_name, password_hash, role,
                 must_change_password)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING {SAFE_USER_COLUMNS}""",
            (user_id, email, email_normalized, display_name, password_hash, role,
             must_change_password),
        ).fetchone()
    return _user(row, safe=True)


def bootstrap_admin(
    *, email: str, email_normalized: str, display_name: str, password_hash: str,
) -> dict[str, Any]:
    """Create the first admin while serializing competing bootstrap attempts."""
    user_id = uuid4()
    with connect() as connection:
        connection.execute(
            "SELECT pg_advisory_xact_lock(hashtext('baia_dashboard_admin_bootstrap'))"
        )
        exists = connection.execute(
            "SELECT EXISTS (SELECT 1 FROM dashboard_users WHERE role = 'admin')"
        ).fetchone()[0]
        if exists:
            raise AdministratorAlreadyExists
        row = connection.execute(
            f"""INSERT INTO dashboard_users
                (id, email, email_normalized, display_name, password_hash, role)
                VALUES (%s, %s, %s, %s, %s, 'admin')
                RETURNING {SAFE_USER_COLUMNS}""",
            (user_id, email, email_normalized, display_name, password_hash),
        ).fetchone()
    return _user(row, safe=True)


class AdministratorAlreadyExists(Exception):
    """Raised when bootstrap would create a second administrator."""


def list_users() -> list[dict[str, Any]]:
    with connect() as connection:
        rows = connection.execute(
            f"SELECT {SAFE_USER_COLUMNS} FROM dashboard_users ORDER BY created_at, email_normalized"
        ).fetchall()
    return [_user(row, safe=True) for row in rows]


def set_user_active(user_id: UUID, active: bool) -> dict[str, Any] | None:
    with connect() as connection:
        row = connection.execute(
            f"""UPDATE dashboard_users SET is_active = %s, updated_at = now()
                WHERE id = %s RETURNING {SAFE_USER_COLUMNS}""",
            (active, user_id),
        ).fetchone()
        if row and not active:
            connection.execute(
                "UPDATE dashboard_sessions SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL",
                (user_id,),
            )
    return _user(row, safe=True) if row else None


def reset_password(user_id: UUID, password_hash: str) -> bool:
    with connect() as connection:
        row = connection.execute(
            """UPDATE dashboard_users
               SET password_hash = %s, must_change_password = TRUE, updated_at = now()
               WHERE id = %s RETURNING id""",
            (password_hash, user_id),
        ).fetchone()
        if row:
            connection.execute(
                "UPDATE dashboard_sessions SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL",
                (user_id,),
            )
    return row is not None


def change_password(user_id: UUID, password_hash: str) -> None:
    with connect() as connection:
        connection.execute(
            """UPDATE dashboard_users
               SET password_hash = %s, must_change_password = FALSE, updated_at = now()
               WHERE id = %s""",
            (password_hash, user_id),
        )
        connection.execute(
            "UPDATE dashboard_sessions SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL",
            (user_id,),
        )


def update_password_hash(user_id: UUID, password_hash: str) -> None:
    with connect() as connection:
        connection.execute(
            "UPDATE dashboard_users SET password_hash = %s, updated_at = now() WHERE id = %s",
            (password_hash, user_id),
        )


def mark_login(user_id: UUID) -> None:
    with connect() as connection:
        connection.execute(
            "UPDATE dashboard_users SET last_login_at = now() WHERE id = %s",
            (user_id,),
        )


def create_session(user_id: UUID, token_hash: str, expires_at: datetime) -> None:
    with connect() as connection:
        connection.execute(
            "INSERT INTO dashboard_sessions (token_hash, user_id, expires_at) VALUES (%s, %s, %s)",
            (token_hash, user_id, expires_at),
        )


def get_session(token_hash: str, *, now: datetime, idle_cutoff: datetime) -> dict[str, Any] | None:
    with connect() as connection:
        row = connection.execute(
            f"""SELECT {', '.join('u.' + col for col in SAFE_USER_COLUMNS.split(', '))},
                       s.expires_at, s.last_seen_at
                FROM dashboard_sessions s
                JOIN dashboard_users u ON u.id = s.user_id
                WHERE s.token_hash = %s AND s.revoked_at IS NULL
                  AND s.expires_at > %s AND s.last_seen_at > %s
                  AND u.is_active IS TRUE""",
            (token_hash, now, idle_cutoff),
        ).fetchone()
    if row is None:
        return None
    keys = SAFE_USER_COLUMNS.split(", ") + ["expires_at", "last_seen_at"]
    return dict(zip(keys, row, strict=True))


def touch_session(token_hash: str, now: datetime) -> None:
    with connect() as connection:
        connection.execute(
            "UPDATE dashboard_sessions SET last_seen_at = %s WHERE token_hash = %s AND revoked_at IS NULL",
            (now, token_hash),
        )


def revoke_session(token_hash: str) -> None:
    with connect() as connection:
        connection.execute(
            "UPDATE dashboard_sessions SET revoked_at = now() WHERE token_hash = %s AND revoked_at IS NULL",
            (token_hash,),
        )


def check_login_limits(bucket_hashes: list[str], now: datetime) -> datetime | None:
    with connect() as connection:
        row = connection.execute(
            """SELECT max(blocked_until) FROM dashboard_login_limits
               WHERE bucket_hash = ANY(%s) AND blocked_until > %s""",
            (bucket_hashes, now),
        ).fetchone()
        connection.execute(
            "DELETE FROM dashboard_login_limits WHERE updated_at < %s",
            (now - timedelta(days=2),),
        )
    return row[0] if row else None


def record_login_failure(bucket_hash: str, now: datetime) -> None:
    with connect() as connection:
        connection.execute(
            """INSERT INTO dashboard_login_limits
                   (bucket_hash, failed_attempts, window_started_at, blocked_until, updated_at)
               VALUES (%s, 1, %s, NULL, %s)
               ON CONFLICT (bucket_hash) DO UPDATE SET
                   failed_attempts = CASE
                       WHEN dashboard_login_limits.window_started_at < %s THEN 1
                       ELSE dashboard_login_limits.failed_attempts + 1 END,
                   window_started_at = CASE
                       WHEN dashboard_login_limits.window_started_at < %s THEN %s
                       ELSE dashboard_login_limits.window_started_at END,
                   blocked_until = CASE
                       WHEN (CASE WHEN dashboard_login_limits.window_started_at < %s THEN 1
                                  ELSE dashboard_login_limits.failed_attempts + 1 END) >= 5
                       THEN %s ELSE NULL END,
                   updated_at = %s""",
            (bucket_hash, now, now, now - timedelta(minutes=15),
             now - timedelta(minutes=15), now, now - timedelta(minutes=15),
             now + timedelta(minutes=15), now),
        )


def clear_account_login_limit(bucket_hash: str) -> None:
    with connect() as connection:
        connection.execute(
            "DELETE FROM dashboard_login_limits WHERE bucket_hash = %s",
            (bucket_hash,),
        )
