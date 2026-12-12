-- =============================================================================
-- TUM-OpenSIEM Application Control-Plane Database Schema (PostgreSQL 16)
--
-- Scope: Application state ONLY (Users, RBAC, Settings, AI Provider Config,
--        Custom Rule Metadata, Alert Webhooks, Incidents, Endpoint Agents).
--        High-volume security telemetry & statutory WORM logs are stored
--        separately in the WORM SHA-256 Ledger and/or ClickHouse log store.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Operator Users & RBAC
CREATE TABLE IF NOT EXISTS app_users (
    user_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username         VARCHAR(64) NOT NULL UNIQUE,
    full_name        VARCHAR(160) NOT NULL,
    role             VARCHAR(32) NOT NULL CHECK (role IN ('Administrator', 'SOCAnalyst', 'ComplianceAuditor')),
    department       VARCHAR(128) NOT NULL DEFAULT '',
    password_salt    BYTEA NOT NULL,
    password_hash    BYTEA NOT NULL,
    is_active        BOOLEAN NOT NULL DEFAULT TRUE,
    permissions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Durable Token Revocation List (EI-VS Rule 4)
CREATE TABLE IF NOT EXISTS auth_revoked_tokens (
    jti             VARCHAR(64) PRIMARY KEY,
    username        VARCHAR(64) NOT NULL,
    revoked_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at_utc  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires ON auth_revoked_tokens (expires_at_utc);

-- 3. System & Compliance Settings
CREATE TABLE IF NOT EXISTS system_settings (
    setting_key     VARCHAR(96) PRIMARY KEY,
    setting_value   JSONB NOT NULL,
    updated_by      VARCHAR(64),
    updated_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. BYOM AI Provider Configurations (API keys encrypted/managed by application layer)
CREATE TABLE IF NOT EXISTS ai_provider_configs (
    config_id           VARCHAR(32) PRIMARY KEY DEFAULT 'default',
    enabled             BOOLEAN NOT NULL DEFAULT FALSE,
    provider            VARCHAR(32) NOT NULL CHECK (provider IN ('ollama', 'openai-compatible', 'gemini', 'anthropic')),
    base_url            TEXT NOT NULL,
    model_name          VARCHAR(160) NOT NULL,
    api_key_ciphertext  TEXT,
    timeout_seconds     INT NOT NULL DEFAULT 45 CHECK (timeout_seconds BETWEEN 5 AND 180),
    temperature         DOUBLE PRECISION NOT NULL DEFAULT 0.1 CHECK (temperature BETWEEN 0.0 AND 1.5),
    max_tokens          INT NOT NULL DEFAULT 1200 CHECK (max_tokens BETWEEN 128 AND 8192),
    updated_by          VARCHAR(64),
    updated_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. AI Threat Analysis Audit & Triage History
CREATE TABLE IF NOT EXISTS ai_analysis_history (
    analysis_id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    requested_by            VARCHAR(64) NOT NULL,
    mode                    VARCHAR(16) NOT NULL CHECK (mode IN ('event', 'batch')),
    target_log_id           VARCHAR(128),
    provider                VARCHAR(32) NOT NULL,
    model_name              VARCHAR(160) NOT NULL,
    is_local_endpoint       BOOLEAN NOT NULL,
    attack_classification   VARCHAR(256),
    severity_assessment     VARCHAR(32),
    confidence              VARCHAR(32),
    summary                 TEXT NOT NULL,
    mitre_techniques        JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommended_actions     JSONB NOT NULL DEFAULT '[]'::jsonb,
    suggested_rule_yaml     TEXT,
    latency_ms              DOUBLE PRECISION NOT NULL DEFAULT 0,
    analyzed_at_utc         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ai_history_analyzed_at ON ai_analysis_history (analyzed_at_utc DESC);

-- 6. Detection Rules Registry (Custom / Uploaded / Toggle State)
CREATE TABLE IF NOT EXISTS detection_rules (
    rule_id         VARCHAR(128) PRIMARY KEY,
    title           VARCHAR(256) NOT NULL,
    level           VARCHAR(32) NOT NULL CHECK (level IN ('informational', 'low', 'medium', 'high', 'critical')),
    source_space    VARCHAR(24) NOT NULL DEFAULT 'custom' CHECK (source_space IN ('standard', 'draft', 'test', 'custom')),
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    rule_yaml       TEXT NOT NULL,
    mitre_tags      JSONB NOT NULL DEFAULT '[]'::jsonb,
    compliance_tags JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_by      VARCHAR(64),
    updated_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. Alert Dispatch Channels (Discord, Slack, Generic Webhook)
CREATE TABLE IF NOT EXISTS alert_channels (
    channel_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            VARCHAR(128) NOT NULL,
    channel_type    VARCHAR(32) NOT NULL CHECK (channel_type IN ('discord', 'slack', 'webhook', 'email')),
    endpoint_url    TEXT NOT NULL,
    min_severity    VARCHAR(32) NOT NULL DEFAULT 'high',
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 8. Endpoint Agents Fleet Registry (Wazuh-inspired control-plane table)
CREATE TABLE IF NOT EXISTS endpoint_agents (
    agent_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hostname        VARCHAR(160) NOT NULL,
    ip_address      VARCHAR(64),
    os_platform     VARCHAR(64),
    os_version      VARCHAR(160),
    agent_group     VARCHAR(64) NOT NULL DEFAULT 'default',
    status          VARCHAR(24) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disconnected', 'revoked')),
    token_hash      BYTEA NOT NULL,
    last_heartbeat  TIMESTAMPTZ,
    enrolled_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agents_status ON endpoint_agents (status);

-- 9. Security Incident / Finding Cases (Triage Workflow)
CREATE TABLE IF NOT EXISTS security_incidents (
    incident_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title           VARCHAR(256) NOT NULL,
    severity        VARCHAR(32) NOT NULL,
    status          VARCHAR(32) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'false_positive')),
    assigned_to     VARCHAR(64),
    related_log_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    mitre_tags      JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes           TEXT NOT NULL DEFAULT '',
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON security_incidents (status, created_at_utc DESC);
-- Case workflow columns (the server adds the same columns on start when AutoEnsureSchema is true). Every
-- statement is idempotent: run this script against an existing database to upgrade it when AutoEnsureSchema is false.
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS external_id VARCHAR(64);
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS created_by VARCHAR(64) NOT NULL DEFAULT 'system';
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS source_ip VARCHAR(64);
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS category VARCHAR(64);
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS notes_json JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS assigned_tier VARCHAR(16);
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS resolution_reason_code VARCHAR(64);
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS acknowledged_at_utc TIMESTAMPTZ;
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS resolved_at_utc TIMESTAMPTZ;
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS resolved_by TEXT;
ALTER TABLE security_incidents ALTER COLUMN resolved_by TYPE TEXT;
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS sla_breach_escalated BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS sla_breach_escalated_at_utc TIMESTAMPTZ;
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS sla_breach_notified_at_utc TIMESTAMPTZ;
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS sla_breach_claimed_at_utc TIMESTAMPTZ;
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS assignment_history_json JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE security_incidents ADD COLUMN IF NOT EXISTS transition_history_json JSONB NOT NULL DEFAULT '[]'::jsonb;
CREATE UNIQUE INDEX IF NOT EXISTS idx_security_incidents_external_id ON security_incidents (external_id) WHERE external_id IS NOT NULL;
