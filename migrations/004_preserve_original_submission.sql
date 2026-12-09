ALTER TABLE leads ADD COLUMN original_submission JSONB;

UPDATE leads
SET original_submission = jsonb_build_object(
    'full_name', full_name,
    'email', email,
    'company', company,
    'phone', phone,
    'message', message
)
WHERE original_submission IS NULL;

ALTER TABLE leads ALTER COLUMN original_submission SET NOT NULL;
