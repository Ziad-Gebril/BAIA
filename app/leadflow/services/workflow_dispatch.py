"""Deliver durable lead-created events to n8n with retry-safe outbox handling."""

import http.client
import json
import logging
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from leadflow.db.workflows import (
    claim_workflow_events,
    mark_workflow_event_delivered,
    mark_workflow_event_failed,
)
from leadflow.services.auth import load_auth_settings

logger = logging.getLogger(__name__)


def _post_event(
    url: str,
    event: dict[str, object],
    workflow_api_key: str,
) -> str | None:
    request = Request(
        url,
        data=json.dumps(event).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-LeadFlow-Workflow-Key": workflow_api_key,
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=10) as response:
            if 200 <= response.status < 300:
                return None
            return f"webhook_http_{response.status}"
    except HTTPError as error:
        return f"webhook_http_{error.code}"
    except (TimeoutError, URLError):
        return "webhook_unavailable"
    except http.client.HTTPException:
        # urllib can raise protocol-level failures (for example, a malformed
        # status line) outside URLError/OSError. Treat them as retryable so the
        # claimed event is returned to the durable outbox instead of waiting
        # for its lease to expire.
        return "webhook_network_error"
    except ValueError:
        return "webhook_url_invalid"
    except OSError:
        return "webhook_network_error"


def dispatch_pending_workflow_events() -> None:
    """Deliver a batch; failures remain in PostgreSQL and receive a retry time."""
    workflow_api_key = load_auth_settings().workflow_api_key
    url = os.getenv(
        "N8N_NEW_LEAD_WEBHOOK_URL",
        "http://gateway:8080/webhook/leadflow-new-lead",
    ).strip()
    events = claim_workflow_events()
    for event in events:
        error_code = (
            "webhook_url_not_configured"
            if not url
            else _post_event(url, event["event_payload"], workflow_api_key)
        )
        if error_code is None:
            mark_workflow_event_delivered(event["id"])
        else:
            mark_workflow_event_failed(event["id"], event["attempts"], error_code)
            logger.warning("Lead workflow event delivery failed (%s); retry scheduled", error_code)
