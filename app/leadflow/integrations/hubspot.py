"""Small, dependency-free HubSpot CRM Contacts API client."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import http.client
import json
import os
import socket
import ssl
from typing import Protocol
from urllib.parse import quote, urlencode, urlsplit

HUBSPOT_API_VERSION = "2026-09"
HUBSPOT_API_HOST = "api.hubapi.com"
HUBSPOT_CONTACTS_PATH = f"/crm/objects/{HUBSPOT_API_VERSION}/contacts"
HUBSPOT_CONNECT_TIMEOUT_SECONDS = 3.0
HUBSPOT_READ_TIMEOUT_SECONDS = 10.0


class HubSpotError(Exception):
    """Safe, structured HubSpot failure without response-body or key content."""

    def __init__(
        self,
        code: str,
        *,
        retryable: bool,
        retry_after_seconds: float | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.retryable = retryable
        self.retry_after_seconds = retry_after_seconds
        self.status_code = status_code


class HubSpotContactNotFound(HubSpotError):
    """The requested contact ID does not exist in the HubSpot account."""


class HubSpotContactConflict(HubSpotError):
    """HubSpot rejected a create because the contact already exists."""


@dataclass(frozen=True)
class HubSpotContact:
    id: str
    properties: dict[str, object]


@dataclass(frozen=True)
class HttpResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes


class HttpTransport(Protocol):
    def request(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HttpResponse: ...


class _HttpsTransport:
    """Use TLS verification with distinct connect and socket read timeouts."""

    def request(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HttpResponse:
        connection = http.client.HTTPSConnection(
            HUBSPOT_API_HOST,
            timeout=HUBSPOT_CONNECT_TIMEOUT_SECONDS,
            context=ssl.create_default_context(),
        )
        try:
            connection.connect()
            if connection.sock is not None:
                connection.sock.settimeout(HUBSPOT_READ_TIMEOUT_SECONDS)
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return HttpResponse(
                status_code=response.status,
                headers={key.lower(): value for key, value in response.getheaders()},
                body=response.read(),
            )
        finally:
            connection.close()


def _retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        try:
            retry_at = parsedate_to_datetime(value)
        except (TypeError, ValueError, OverflowError):
            return None
        if retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=timezone.utc)
        seconds = (retry_at - datetime.now(timezone.utc)).total_seconds()
    return max(0.0, seconds)


class HubSpotClient:
    """Contacts operations using HubSpot's date-versioned REST API."""

    def __init__(
        self,
        service_key: str | None = None,
        *,
        transport: HttpTransport | None = None,
    ) -> None:
        key = service_key if service_key is not None else os.getenv("HUBSPOT_SERVICE_KEY")
        if not key or not key.strip():
            raise HubSpotError("hubspot_credentials_missing", retryable=False)
        self._service_key = key.strip()
        self._transport = transport or _HttpsTransport()

    def find_contact_by_email(self, normalized_email: str) -> HubSpotContact | None:
        path = (
            f"{HUBSPOT_CONTACTS_PATH}/{quote(normalized_email, safe='')}?"
            f"{urlencode({'idProperty': 'email'})}"
        )
        response = self._request("GET", path)
        if response is None:
            return None
        return self._parse_contact(response)

    def create_contact(self, properties: dict[str, str]) -> HubSpotContact:
        response = self._request("POST", HUBSPOT_CONTACTS_PATH, {"properties": properties})
        assert response is not None
        return self._parse_contact(response)

    def update_contact(
        self,
        contact_id: str,
        properties: dict[str, str],
    ) -> HubSpotContact:
        path = f"{HUBSPOT_CONTACTS_PATH}/{quote(contact_id, safe='')}"
        response = self._request("PATCH", path, {"properties": properties})
        assert response is not None
        return self._parse_contact(response)

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, object] | None = None,
    ) -> dict[str, object] | None:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": f"Bearer {self._service_key}",
            "Accept": "application/json",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            response = self._transport.request(method, path, headers, body)
        except (TimeoutError, socket.timeout):
            raise HubSpotError("hubspot_timeout", retryable=True) from None
        except (OSError, http.client.HTTPException):
            raise HubSpotError("hubspot_network_error", retryable=True) from None

        if response.status_code == 404:
            if method == "GET":
                return None
            raise HubSpotContactNotFound(
                "hubspot_contact_not_found",
                retryable=False,
                status_code=404,
            )
        if response.status_code == 409:
            raise HubSpotContactConflict(
                "hubspot_contact_conflict",
                retryable=False,
                status_code=409,
            )
        if response.status_code == 429:
            raise HubSpotError(
                "hubspot_rate_limited",
                retryable=True,
                retry_after_seconds=_retry_after_seconds(response.headers.get("retry-after")),
                status_code=429,
            )
        if response.status_code in {401, 403}:
            raise HubSpotError("hubspot_auth_error", retryable=False, status_code=response.status_code)
        if response.status_code >= 500:
            raise HubSpotError("hubspot_server_error", retryable=True, status_code=response.status_code)
        if response.status_code < 200 or response.status_code >= 300:
            raise HubSpotError("hubspot_invalid_request", retryable=False, status_code=response.status_code)

        try:
            document = json.loads(response.body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HubSpotError("hubspot_invalid_response", retryable=False) from None
        if not isinstance(document, dict):
            raise HubSpotError("hubspot_invalid_response", retryable=False)
        return document

    @staticmethod
    def _parse_contact(document: dict[str, object]) -> HubSpotContact:
        contact_id = document.get("id")
        properties = document.get("properties")
        if (
            isinstance(contact_id, bool)
            or not isinstance(contact_id, (str, int))
            or not str(contact_id)
            or not isinstance(properties, dict)
        ):
            raise HubSpotError("hubspot_invalid_response", retryable=False)
        return HubSpotContact(id=str(contact_id), properties=properties)
