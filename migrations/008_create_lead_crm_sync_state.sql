CREATE TABLE lead_crm_sync_state (
    lead_id UUID PRIMARY KEY REFERENCES leads(id) ON DELETE CASCADE,
    sync_status TEXT NOT NULL CHECK (
        sync_status IN ('eligible', 'held_for_review')
    ),
    hubspot_contact_id TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_attempt_at TIMESTAMPTZ,
    next_retry_at TIMESTAMPTZ,
    error_code TEXT CHECK (
        error_code IS NULL OR error_code ~ '^[a-z][a-z0-9_]{0,63}$'
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lead_crm_sync_state (lead_id, sync_status)
SELECT
    leads.id,
    CASE
        WHEN classifications.requires_human_review IS FALSE
         AND classifications.confidence >= 0.7
         AND classifications.lead_type IN (
             'repair', 'installation', 'replacement', 'maintenance', 'quote', 'other'
         )
         AND classifications.urgency IN ('low', 'medium')
        THEN 'eligible'
        ELSE 'held_for_review'
    END
FROM leads
LEFT JOIN lead_classifications AS classifications
    ON classifications.lead_id = leads.id
ON CONFLICT (lead_id) DO NOTHING;
