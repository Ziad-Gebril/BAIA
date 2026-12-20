"""Generate runtime-only derived workflow and credential files for proof D.

Reads the checked-in production workflow exports read-only and writes derived
copies under an ephemeral runtime directory (never into the repository):

  * webhook nodes have Header Auth disabled (gateway is the authenticator)
  * W1 "Queue Workflow 002 CRM Sync" URL targets the proof gateway
  * W1/W2 internal HTTP Request nodes reference proof n8n credentials
  * W1 responseMode=responseNode and W2 responseMode=onReceived are preserved
  * Wait node behaviour in W2 is unchanged

The derived credential JSON contains test-only keys and must only be written to
an ephemeral mode-700 runtime directory. It is never committed or logged.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
W1_SOURCE = ROOT / "workflows/n8n/workflow_001_new_lead_processing.json"
W2_SOURCE = ROOT / "workflows/n8n/workflow_002_hubspot_crm_synchronization.json"

WORKFLOW_CRED_NAME = "Proof Workflow Header Auth"
INTERNAL_CRED_NAME = "Proof Internal Header Auth"
WORKFLOW_CRED_ID = "proofWorkflowKey"
INTERNAL_CRED_ID = "proofInternalKey"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _nodes(workflow: dict) -> dict[str, dict]:
    return {node["name"]: node for node in workflow["nodes"]}


def emit_credentials(output: Path) -> None:
    workflow_key = os.getenv("PROOF_WORKFLOW_KEY", "")
    internal_key = os.getenv("PROOF_INTERNAL_KEY", "")
    if len(workflow_key) < 32 or len(internal_key) < 32:
        raise SystemExit("Proof keys must come from the ephemeral environment")
    if workflow_key == internal_key:
        raise SystemExit("Proof workflow and internal keys must be distinct")
    credentials = [
        {
            "id": WORKFLOW_CRED_ID,
            "name": WORKFLOW_CRED_NAME,
            "type": "httpHeaderAuth",
            "data": {"name": "X-LeadFlow-Workflow-Key", "value": workflow_key},
        },
        {
            "id": INTERNAL_CRED_ID,
            "name": INTERNAL_CRED_NAME,
            "type": "httpHeaderAuth",
            "data": {"name": "X-LeadFlow-Internal-Key", "value": internal_key},
        },
    ]
    output.write_text(json.dumps(credentials, indent=2), encoding="utf-8")
    os.chmod(output, 0o600)


def _bind(node: dict, credential_id: str, credential_name: str) -> None:
    node["credentials"] = {
        "httpHeaderAuth": {"id": credential_id, "name": credential_name}
    }


def derive_workflows(out_dir: Path, gateway_url: str, credential_ids: Path | None) -> None:
    ids = {WORKFLOW_CRED_NAME: WORKFLOW_CRED_ID, INTERNAL_CRED_NAME: INTERNAL_CRED_ID}
    if credential_ids is not None:
        loaded = json.loads(credential_ids.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise SystemExit("Credential ID map must be a JSON object")
        for name in ids:
            value = loaded.get(name)
            if isinstance(value, str) and value:
                ids[name] = value

    w1 = _load(W1_SOURCE)
    w2 = _load(W2_SOURCE)

    w1_nodes = _nodes(w1)
    w2_nodes = _nodes(w2)

    # Defensive source assertions so this derivation cannot silently drift.
    if w1_nodes["New Lead Webhook"]["parameters"].get("authentication") != "headerAuth":
        raise SystemExit("Unexpected W1 source webhook authentication")
    if w2_nodes["CRM Sync Webhook"]["parameters"].get("authentication") != "headerAuth":
        raise SystemExit("Unexpected W2 source webhook authentication")
    if w1_nodes["New Lead Webhook"]["parameters"].get("responseMode") != "responseNode":
        raise SystemExit("W1 responseMode changed")
    if w2_nodes["CRM Sync Webhook"]["parameters"].get("responseMode") != "onReceived":
        raise SystemExit("W2 responseMode changed")
    if w1_nodes["New Lead Webhook"]["parameters"].get("path") != "leadflow-new-lead":
        raise SystemExit("W1 webhook path changed")
    if w2_nodes["CRM Sync Webhook"]["parameters"].get("path") != "leadflow-crm-sync":
        raise SystemExit("W2 webhook path changed")

    # Gateway is the authenticator in proof D; webhook nodes have no auth.
    w1_nodes["New Lead Webhook"]["parameters"]["authentication"] = "none"
    w1_nodes["New Lead Webhook"].pop("credentials", None)
    w2_nodes["CRM Sync Webhook"]["parameters"]["authentication"] = "none"
    w2_nodes["CRM Sync Webhook"].pop("credentials", None)

    # W1 queues W2 through the gateway, not directly to n8n.
    w1_nodes["Queue Workflow 002 CRM Sync"]["parameters"]["url"] = (
        gateway_url.rstrip("/") + "/webhook/leadflow-crm-sync"
    )
    _bind(
        w1_nodes["Queue Workflow 002 CRM Sync"],
        ids[WORKFLOW_CRED_NAME],
        WORKFLOW_CRED_NAME,
    )

    # Internal API calls from n8n use proof-only n8n credentials.
    for name in ("Fetch Workflow Routing Data", "Record Idempotent Follow-up"):
        _bind(w1_nodes[name], ids[WORKFLOW_CRED_NAME], WORKFLOW_CRED_NAME)
    _bind(
        w2_nodes["Call FastAPI CRM Sync"],
        ids[INTERNAL_CRED_NAME],
        INTERNAL_CRED_NAME,
    )

    # W2 Wait node is left unchanged on purpose; retry/wait/resume is proven
    # with the production Wait semantics and the API's 30s first backoff.
    if w2_nodes["Wait Until FastAPI Retry Time"]["type"] != "n8n-nodes-base.wait":
        raise SystemExit("W2 Wait node missing")

    w1_path = out_dir / "workflow_001_proof.json"
    w2_path = out_dir / "workflow_002_proof.json"
    w1_text = json.dumps(w1, indent=2)
    w2_text = json.dumps(w2, indent=2)

    for secret_env in ("PROOF_WORKFLOW_KEY", "PROOF_INTERNAL_KEY"):
        secret = os.getenv(secret_env, "")
        if secret and (secret in w1_text or secret in w2_text):
            raise SystemExit(f"Derived workflow would embed {secret_env}; refusing")

    w1_path.write_text(w1_text, encoding="utf-8")
    w2_path.write_text(w2_text, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--emit-credentials", type=Path)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--gateway-url", default="http://gateway:8080")
    parser.add_argument("--credential-ids", type=Path)
    args = parser.parse_args()

    if args.emit_credentials:
        emit_credentials(args.emit_credentials)
        return
    if not args.out_dir:
        parser.error("--out-dir is required when not emitting credentials")
    args.out_dir.mkdir(parents=True, exist_ok=True)
    derive_workflows(args.out_dir, args.gateway_url, args.credential_ids)


if __name__ == "__main__":
    main()
