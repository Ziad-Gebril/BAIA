"""Operator-only commands for provisioning the first dashboard administrator."""

import getpass
import sys

from pydantic import EmailStr, TypeAdapter

from leadflow.db.auth import (
    AdministratorAlreadyExists,
    administrator_exists,
    bootstrap_admin,
    get_user_by_email,
    reset_password,
)
from leadflow.services.auth import hash_password


_email_adapter = TypeAdapter(EmailStr)


def bootstrap_admin_command() -> int:
    if administrator_exists():
        print("Bootstrap refused: an administrator already exists.", file=sys.stderr)
        return 1
    try:
        email = str(_email_adapter.validate_python(input("Administrator email: ").strip())).lower()
    except (ValueError, EOFError) as error:
        print(f"Invalid email: {error}", file=sys.stderr)
        return 2
    display_name = input("Administrator display name: ").strip()
    if not display_name or len(display_name) > 200:
        print("Display name must contain 1 to 200 characters.", file=sys.stderr)
        return 2

    password = getpass.getpass("Administrator password (input hidden): ")
    confirmation = getpass.getpass("Confirm administrator password: ")
    if password != confirmation:
        print("Passwords do not match.", file=sys.stderr)
        return 2
    try:
        encoded = hash_password(password, email)
    except ValueError as error:
        print(f"Password rejected: {error}", file=sys.stderr)
        return 2

    try:
        user = bootstrap_admin(
            email=email,
            email_normalized=email,
            display_name=display_name,
            password_hash=encoded,
        )
    except AdministratorAlreadyExists:
        print("Bootstrap refused: an administrator already exists.", file=sys.stderr)
        return 1
    print(f"Administrator created for {user['email']}.")
    return 0


def reset_admin_password_command() -> int:
    try:
        email = str(_email_adapter.validate_python(input("Administrator email: ").strip())).lower()
    except (ValueError, EOFError) as error:
        print(f"Invalid email: {error}", file=sys.stderr)
        return 2
    user = get_user_by_email(email)
    if user is None or user["role"] != "admin":
        print("No administrator exists for that account.", file=sys.stderr)
        return 1
    password = getpass.getpass("New administrator password (input hidden): ")
    confirmation = getpass.getpass("Confirm new administrator password: ")
    if password != confirmation:
        print("Passwords do not match.", file=sys.stderr)
        return 2
    try:
        encoded = hash_password(password, email)
    except ValueError as error:
        print(f"Password rejected: {error}", file=sys.stderr)
        return 2
    reset_password(user["id"], encoded)
    print("Administrator password updated; all sessions were revoked.")
    return 0


def main() -> int:
    commands = {
        "bootstrap-admin": bootstrap_admin_command,
        "reset-admin-password": reset_admin_password_command,
    }
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        print(
            "Usage: python -m leadflow.cli {bootstrap-admin|reset-admin-password}",
            file=sys.stderr,
        )
        return 2
    return commands[sys.argv[1]]()


if __name__ == "__main__":
    raise SystemExit(main())

