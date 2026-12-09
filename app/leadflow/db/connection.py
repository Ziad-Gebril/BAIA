"""PostgreSQL connection configuration."""

import os

import psycopg


class DatabaseUnavailableError(Exception):
    """Raised when PostgreSQL cannot serve an application request."""


def is_database_unavailable(error: psycopg.Error) -> bool:
    """Return whether a PostgreSQL error indicates connectivity or availability."""
    if isinstance(error, (psycopg.OperationalError, psycopg.InterfaceError)):
        return True
    sqlstate = error.sqlstate
    return sqlstate is None or sqlstate[:2] in {"08", "53", "54", "55", "57", "58"}


def connect() -> psycopg.Connection:
    """Open a PostgreSQL connection using the API container environment."""
    try:
        return psycopg.connect(
            host=os.environ["DB_HOST"],
            port=int(os.environ.get("DB_PORT", "5432")),
            dbname=os.environ["DB_NAME"],
            user=os.environ["DB_USER"],
            password=os.environ["DB_PASSWORD"],
            connect_timeout=5,
        )
    except psycopg.Error as error:
        if is_database_unavailable(error):
            raise DatabaseUnavailableError from error
        raise


def check_connection() -> None:
    """Check PostgreSQL connectivity for API readiness."""
    try:
        with connect() as connection:
            connection.execute("SELECT 1")
    except DatabaseUnavailableError:
        raise
    except psycopg.Error as error:
        raise DatabaseUnavailableError from error
