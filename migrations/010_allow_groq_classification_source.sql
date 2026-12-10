-- Preserve existing classifications while allowing the temporary Groq provider.
ALTER TABLE lead_classifications
    DROP CONSTRAINT lead_classifications_source_check;

ALTER TABLE lead_classifications
    ADD CONSTRAINT lead_classifications_source_check
    CHECK (source IN ('openai', 'groq', 'fallback'));
