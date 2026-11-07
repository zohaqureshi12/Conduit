ALTER TABLE workflows
    ADD COLUMN target_type VARCHAR(20) NOT NULL DEFAULT 'GENERIC'
        CHECK (target_type IN ('DISCORD', 'SLACK', 'GENERIC'));