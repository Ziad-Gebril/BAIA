CREATE UNIQUE INDEX leads_email_normalized_unique ON leads (lower(email));
