CREATE TABLE lead_classifications (
    lead_id UUID PRIMARY KEY REFERENCES leads(id) ON DELETE CASCADE,
    lead_type TEXT NOT NULL,
    urgency TEXT NOT NULL CHECK (urgency IN ('low', 'medium', 'high', 'unknown')),
    intent TEXT NOT NULL CHECK (
        intent IN (
            'service_request',
            'quote_request',
            'product_inquiry',
            'complaint',
            'information_request',
            'other',
            'unknown'
        )
    ),
    summary TEXT NOT NULL,
    requires_human_review BOOLEAN NOT NULL,
    confidence DOUBLE PRECISION NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    source TEXT NOT NULL CHECK (source IN ('openai', 'fallback')),
    model TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
