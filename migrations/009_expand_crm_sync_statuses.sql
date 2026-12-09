ALTER TABLE lead_crm_sync_state
    DROP CONSTRAINT lead_crm_sync_state_sync_status_check;

ALTER TABLE lead_crm_sync_state
    ADD CONSTRAINT lead_crm_sync_state_sync_status_check
    CHECK (sync_status IN (
        'eligible',
        'held_for_review',
        'synced',
        'retrying',
        'auth_error',
        'failed_permanent',
        'retry_exhausted'
    ));
