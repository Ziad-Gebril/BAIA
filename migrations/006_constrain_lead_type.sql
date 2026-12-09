-- Normalize the existing free-text label to the controlled HVAC taxonomy.
-- Preserve the recognizable legacy example while routing all other unsupported
-- values to review instead of rejecting the migration or losing the lead.
UPDATE lead_classifications
SET
    lead_type = CASE lower(btrim(lead_type))
        WHEN 'hvac repair' THEN 'repair'
        WHEN 'hvac installation' THEN 'installation'
        WHEN 'hvac replacement' THEN 'replacement'
        WHEN 'hvac maintenance' THEN 'maintenance'
        WHEN 'hvac quote' THEN 'quote'
        WHEN 'repair' THEN 'repair'
        WHEN 'installation' THEN 'installation'
        WHEN 'replacement' THEN 'replacement'
        WHEN 'maintenance' THEN 'maintenance'
        WHEN 'quote' THEN 'quote'
        WHEN 'other' THEN 'other'
        WHEN 'unknown' THEN 'unknown'
        ELSE 'unknown'
    END,
    requires_human_review = requires_human_review
        OR lower(btrim(lead_type)) NOT IN (
            'repair', 'installation', 'replacement', 'maintenance',
            'quote', 'other', 'unknown'
        )
        OR lower(btrim(lead_type)) = 'unknown';

ALTER TABLE lead_classifications
    ADD CONSTRAINT lead_classifications_lead_type_check
    CHECK (lead_type IN (
        'repair', 'installation', 'replacement', 'maintenance',
        'quote', 'other', 'unknown'
    ));
