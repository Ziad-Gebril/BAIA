CREATE TABLE workflow_event_outbox (
    id UUID PRIMARY KEY,
    lead_id UUID NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL CHECK (event_type = 'lead.created'),
    event_payload JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'dispatching', 'delivered')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_until TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at TIMESTAMPTZ,
    CONSTRAINT workflow_event_outbox_lead_event_unique UNIQUE (lead_id, event_type)
);

CREATE INDEX workflow_event_outbox_pending_idx
    ON workflow_event_outbox (next_attempt_at, created_at)
    WHERE status IN ('pending', 'dispatching');

CREATE TABLE lead_follow_up_actions (
    id UUID PRIMARY KEY,
    lead_id UUID NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
    workflow_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'pending_human_review')),
    notification_mode TEXT NOT NULL CHECK (notification_mode = 'mock'),
    notification_label TEXT NOT NULL CHECK (notification_label IN ('normal', 'human_review')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT lead_follow_up_actions_lead_workflow_unique UNIQUE (lead_id, workflow_key)
);
