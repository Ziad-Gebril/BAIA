CREATE TABLE leads (
    id UUID PRIMARY KEY,
    full_name TEXT NOT NULL CHECK (char_length(full_name) BETWEEN 1 AND 200),
    email TEXT NOT NULL CONSTRAINT leads_email_unique UNIQUE,
    company TEXT CHECK (company IS NULL OR char_length(company) <= 200),
    phone TEXT CHECK (phone IS NULL OR char_length(phone) <= 50),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
