"""Safe request and response models for dashboard authentication."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr, TypeAdapter, field_validator


_email_adapter = TypeAdapter(EmailStr)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=320)
    password: SecretStr = Field(min_length=1, max_length=1024)

    @field_validator("email")
    @classmethod
    def valid_email(cls, value: str) -> str:
        try:
            _email_adapter.validate_python(value.strip())
        except ValueError as error:
            raise ValueError("Invalid credentials") from error
        return value.strip()


class UserCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=320)
    display_name: str = Field(min_length=1, max_length=200)
    temporary_password: SecretStr = Field(min_length=1, max_length=1024)

    @field_validator("email")
    @classmethod
    def valid_email(cls, value: str) -> str:
        try:
            _email_adapter.validate_python(value.strip())
        except ValueError as error:
            raise ValueError("A valid email is required") from error
        return value.strip()

    @field_validator("display_name")
    @classmethod
    def nonempty_display_name(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("display_name must contain non-whitespace characters")
        return value.strip()


class PasswordChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: SecretStr = Field(min_length=1, max_length=1024)
    new_password: SecretStr = Field(min_length=1, max_length=1024)


class UserPasswordResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    temporary_password: SecretStr = Field(min_length=1, max_length=1024)


class UserActiveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_active: bool


class AuthUserResponse(BaseModel):
    id: UUID
    email: EmailStr
    display_name: str
    role: Literal["admin", "staff"]
    is_active: bool
    must_change_password: bool
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime | None


class AuthSessionResponse(BaseModel):
    user: AuthUserResponse
    csrf_token: str
    expires_at: datetime


class UserListResponse(BaseModel):
    users: list[AuthUserResponse]

