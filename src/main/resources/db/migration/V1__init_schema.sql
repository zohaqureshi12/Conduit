CREATE TABLE users (
                       id BIGSERIAL PRIMARY KEY,
                       email VARCHAR(255) NOT NULL UNIQUE,
                       password_hash VARCHAR(255),
                       oauth_provider VARCHAR(50),
                       oauth_id VARCHAR(255),
                       api_key_hash VARCHAR(64) UNIQUE,
                       created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                       updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE workflows (
                           id BIGSERIAL PRIMARY KEY,
                           user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                           name VARCHAR(120) NOT NULL,
                           endpoint_token VARCHAR(64) NOT NULL UNIQUE,
                           webhook_secret VARCHAR(255),
                           transform_mode VARCHAR(20) NOT NULL DEFAULT 'TEMPLATE' CHECK (transform_mode IN ('TEMPLATE', 'AI')),
                           template TEXT,
                           ai_prompt TEXT,
                           target_url VARCHAR(2048) NOT NULL,
                           target_headers TEXT,
                           rate_limit_per_min INT NOT NULL DEFAULT 30,
                           is_active BOOLEAN NOT NULL DEFAULT TRUE,
                           created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                           updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_workflows_user_id ON workflows(user_id);

CREATE TABLE execution_logs (
                                id BIGSERIAL PRIMARY KEY,
                                execution_uuid VARCHAR(36) NOT NULL UNIQUE,
                                workflow_id BIGINT NOT NULL REFERENCES workflows(id) ON DELETE CASCADE,
                                status VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'PROCESSING', 'DELIVERED', 'RETRYING', 'DLQ_FAILED')),
                                transform_mode VARCHAR(20) NOT NULL CHECK (transform_mode IN ('TEMPLATE', 'AI')),
                                raw_payload JSONB,
                                payload_truncated BOOLEAN NOT NULL DEFAULT FALSE,
                                transformed_payload TEXT,
                                used_fallback BOOLEAN NOT NULL DEFAULT FALSE,
                                http_status_code INT,
                                error_message TEXT,
                                attempt_count INT NOT NULL DEFAULT 0,
                                latency_ms BIGINT,
                                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                completed_at TIMESTAMPTZ NULL
);

CREATE INDEX idx_execution_logs_workflow_created ON execution_logs(workflow_id, created_at);