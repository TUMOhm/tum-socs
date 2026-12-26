// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using NpgsqlTypes;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Persistence;

/// <summary>
/// Durable PostgreSQL 16 control-plane store backed by <see cref="NpgsqlDataSource"/>.
/// Uses strictly parameterized SQL queries and enforces fail-closed persistence semantics.
/// </summary>
public sealed class PostgresControlPlaneStore : IControlPlaneStore, IDisposable, IAsyncDisposable
{
    private const int DefaultCommandTimeoutSeconds = 15;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private static readonly string[] SchemaStatements =
    {
        """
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
        ALTER TABLE app_users ADD COLUMN IF NOT EXISTS permissions_json JSONB NOT NULL DEFAULT '[]'::jsonb;
        ALTER TABLE app_users ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(32) NOT NULL DEFAULT 'default';
        """,
        """
        CREATE TABLE IF NOT EXISTS auth_revoked_tokens (
            jti             VARCHAR(64) PRIMARY KEY,
            username        VARCHAR(64) NOT NULL,
            revoked_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            expires_at_utc  TIMESTAMPTZ NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires ON auth_revoked_tokens (expires_at_utc);
        """,
        """
        CREATE TABLE IF NOT EXISTS system_settings (
            setting_key     VARCHAR(96) PRIMARY KEY,
            setting_value   JSONB NOT NULL,
            updated_by      VARCHAR(64),
            updated_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        """,
        """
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
        ALTER TABLE ai_provider_configs ADD COLUMN IF NOT EXISTS pseudonymize_identifiers BOOLEAN NOT NULL DEFAULT TRUE;
        ALTER TABLE ai_provider_configs ADD COLUMN IF NOT EXISTS cross_border_basis TEXT;
        ALTER TABLE ai_provider_configs ADD COLUMN IF NOT EXISTS cross_border_attested_by VARCHAR(64);
        ALTER TABLE ai_provider_configs ADD COLUMN IF NOT EXISTS cross_border_attested_at_utc TIMESTAMPTZ;
        """,
        """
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
        """,
        """
        CREATE TABLE IF NOT EXISTS alert_channels (
            channel_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            name            VARCHAR(128) NOT NULL,
            channel_type    VARCHAR(32) NOT NULL CHECK (channel_type IN ('discord', 'slack', 'teams', 'webhook', 'email')),
            endpoint_url    TEXT NOT NULL,
            min_severity    VARCHAR(32) NOT NULL DEFAULT 'high',
            enabled         BOOLEAN NOT NULL DEFAULT TRUE,
            created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'alert_channels_channel_type_check'
                  AND conrelid = 'alert_channels'::regclass
                  AND pg_get_constraintdef(oid) NOT LIKE '%teams%'
            ) THEN
                ALTER TABLE alert_channels DROP CONSTRAINT alert_channels_channel_type_check;
                ALTER TABLE alert_channels ADD CONSTRAINT alert_channels_channel_type_check
                    CHECK (channel_type IN ('discord', 'slack', 'teams', 'webhook', 'email'));
            END IF;
        END $$;
        ALTER TABLE alert_channels ADD COLUMN IF NOT EXISTS external_id VARCHAR(64);
        ALTER TABLE alert_channels ADD COLUMN IF NOT EXISTS min_risk_score INT NOT NULL DEFAULT 70;
        ALTER TABLE alert_channels ADD COLUMN IF NOT EXISTS last_tested_at_utc TIMESTAMPTZ;
        ALTER TABLE alert_channels ADD COLUMN IF NOT EXISTS last_test_succeeded BOOLEAN;
        CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_channels_external_id ON alert_channels (external_id) WHERE external_id IS NOT NULL;
        """,
        """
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
        ALTER TABLE endpoint_agents ADD COLUMN IF NOT EXISTS external_id VARCHAR(64);
        ALTER TABLE endpoint_agents ADD COLUMN IF NOT EXISTS cpu_usage_percent DOUBLE PRECISION;
        ALTER TABLE endpoint_agents ADD COLUMN IF NOT EXISTS memory_usage_percent DOUBLE PRECISION;
        ALTER TABLE endpoint_agents ADD COLUMN IF NOT EXISTS disk_usage_percent DOUBLE PRECISION;
        ALTER TABLE endpoint_agents ADD COLUMN IF NOT EXISTS installed_packages_count INT;
        ALTER TABLE endpoint_agents ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(32) NOT NULL DEFAULT 'default';
        CREATE INDEX IF NOT EXISTS idx_agents_status ON endpoint_agents (status);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_endpoint_agents_external_id ON endpoint_agents (external_id) WHERE external_id IS NOT NULL;
        """,
        """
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
        CREATE INDEX IF NOT EXISTS idx_incidents_status ON security_incidents (status, created_at_utc DESC);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_security_incidents_external_id ON security_incidents (external_id) WHERE external_id IS NOT NULL;
        """,
        """
        CREATE TABLE IF NOT EXISTS report_templates (
            template_id     VARCHAR(64) PRIMARY KEY,
            name            VARCHAR(160) NOT NULL,
            description     TEXT NOT NULL DEFAULT '',
            audience        VARCHAR(32) NOT NULL DEFAULT 'executive',
            font_preset     VARCHAR(40) NOT NULL DEFAULT 'sarabun',
            window_days     INT NOT NULL DEFAULT 30 CHECK (window_days BETWEEN 1 AND 365),
            document_json   JSONB NOT NULL,
            is_built_in     BOOLEAN NOT NULL DEFAULT FALSE,
            created_by      VARCHAR(64) NOT NULL DEFAULT 'system',
            created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_report_templates_updated ON report_templates (updated_at_utc DESC);
        """,
        """
        CREATE TABLE IF NOT EXISTS report_schedules (
            schedule_id      VARCHAR(64) PRIMARY KEY,
            template_id      VARCHAR(64) NOT NULL,
            name             VARCHAR(160) NOT NULL,
            frequency        VARCHAR(16) NOT NULL CHECK (frequency IN ('daily', 'weekly', 'monthly')),
            day_of_week      INT,
            day_of_month     INT,
            hour_utc         INT NOT NULL DEFAULT 8 CHECK (hour_utc BETWEEN 0 AND 23),
            minute_utc       INT NOT NULL DEFAULT 0 CHECK (minute_utc BETWEEN 0 AND 59),
            enabled          BOOLEAN NOT NULL DEFAULT TRUE,
            delivery_channel VARCHAR(16) NOT NULL CHECK (delivery_channel IN ('email', 's3')),
            email_recipients JSONB NOT NULL DEFAULT '[]'::jsonb,
            s3_prefix        VARCHAR(256),
            last_run_at_utc  TIMESTAMPTZ,
            next_run_at_utc  TIMESTAMPTZ,
            last_status      VARCHAR(32),
            created_by       VARCHAR(64) NOT NULL DEFAULT 'system',
            created_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_report_schedules_updated ON report_schedules (updated_at_utc DESC);
        """,
        """
        CREATE TABLE IF NOT EXISTS report_delivery_runs (
            run_id            VARCHAR(64) PRIMARY KEY,
            schedule_id       VARCHAR(64) NOT NULL,
            template_id       VARCHAR(64) NOT NULL,
            delivery_channel  VARCHAR(16) NOT NULL,
            status            VARCHAR(32) NOT NULL,
            summary           TEXT NOT NULL DEFAULT '',
            artifact_location TEXT,
            triggered_by      VARCHAR(64) NOT NULL DEFAULT 'system',
            executed_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_report_delivery_runs_executed ON report_delivery_runs (executed_at_utc DESC);
        """
    };

    private const string SqlSelectUsers = """
        SELECT username, full_name, role, department, password_salt, password_hash, is_active, permissions_json::text, created_at_utc, updated_at_utc, tenant_id
        FROM app_users
        ORDER BY username ASC;
        """;

    private const string SqlUpsertUser = """
        INSERT INTO app_users (
            username, full_name, role, department, password_salt, password_hash, is_active, permissions_json, created_at_utc, updated_at_utc, tenant_id
        )
        VALUES (
            @username, @full_name, @role, @department, @password_salt, @password_hash, @is_active, @permissions_json, @created_at_utc, @updated_at_utc, @tenant_id
        )
        ON CONFLICT (username) DO UPDATE SET
            full_name = EXCLUDED.full_name,
            role = EXCLUDED.role,
            department = EXCLUDED.department,
            password_salt = EXCLUDED.password_salt,
            password_hash = EXCLUDED.password_hash,
            is_active = EXCLUDED.is_active,
            permissions_json = EXCLUDED.permissions_json,
            updated_at_utc = EXCLUDED.updated_at_utc,
            tenant_id = EXCLUDED.tenant_id;
        """;

    private const string SqlInsertUserIfAbsent = """
        INSERT INTO app_users (
            username, full_name, role, department, password_salt, password_hash, is_active, permissions_json, created_at_utc, updated_at_utc, tenant_id
        )
        VALUES (
            @username, @full_name, @role, @department, @password_salt, @password_hash, @is_active, @permissions_json, @created_at_utc, @updated_at_utc, @tenant_id
        )
        ON CONFLICT (username) DO NOTHING;
        """;

    private const string SqlUpdatePermissionsIfUnchanged = """
        UPDATE app_users
        SET permissions_json = @updated, updated_at_utc = @updated_at_utc
        WHERE LOWER(username) = LOWER(@username) AND permissions_json = @expected;
        """;

    private const string SqlDeleteUser = """
        DELETE FROM app_users WHERE LOWER(username) = LOWER(@username);
        """;

    private const string SqlSelectRevokedTokens = """
        SELECT jti, username, revoked_at_utc, expires_at_utc
        FROM auth_revoked_tokens
        WHERE expires_at_utc > @now_utc;
        """;

    private const string SqlUpsertRevokedToken = """
        INSERT INTO auth_revoked_tokens (jti, username, revoked_at_utc, expires_at_utc)
        VALUES (@jti, @username, @revoked_at_utc, @expires_at_utc)
        ON CONFLICT (jti) DO UPDATE SET
            username = EXCLUDED.username,
            revoked_at_utc = EXCLUDED.revoked_at_utc,
            expires_at_utc = EXCLUDED.expires_at_utc;
        """;

    private const string SqlPurgeExpiredRevokedTokens = """
        DELETE FROM auth_revoked_tokens WHERE expires_at_utc <= @now_utc;
        """;

    private const string SqlSelectSetting = """
        SELECT setting_key, setting_value::text, updated_by, updated_at_utc
        FROM system_settings
        WHERE setting_key = @setting_key;
        """;

    private const string SqlUpsertSetting = """
        INSERT INTO system_settings (setting_key, setting_value, updated_by, updated_at_utc)
        VALUES (@setting_key, @setting_value, @updated_by, @updated_at_utc)
        ON CONFLICT (setting_key) DO UPDATE SET
            setting_value = EXCLUDED.setting_value,
            updated_by = EXCLUDED.updated_by,
            updated_at_utc = EXCLUDED.updated_at_utc;
        """;

    private const string SqlDeleteSetting = """
        DELETE FROM system_settings WHERE setting_key = @setting_key;
        """;

    private const string SqlSelectAiConfig = """
        SELECT config_id, enabled, provider, base_url, model_name, api_key_ciphertext,
               timeout_seconds, temperature, max_tokens, updated_by, updated_at_utc,
               pseudonymize_identifiers, cross_border_basis, cross_border_attested_by, cross_border_attested_at_utc
        FROM ai_provider_configs
        WHERE config_id = @config_id;
        """;

    private const string SqlUpsertAiConfig = """
        INSERT INTO ai_provider_configs (
            config_id, enabled, provider, base_url, model_name, api_key_ciphertext,
            timeout_seconds, temperature, max_tokens, updated_by, updated_at_utc,
            pseudonymize_identifiers, cross_border_basis, cross_border_attested_by, cross_border_attested_at_utc
        )
        VALUES (
            @config_id, @enabled, @provider, @base_url, @model_name, @api_key_ciphertext,
            @timeout_seconds, @temperature, @max_tokens, @updated_by, @updated_at_utc,
            @pseudonymize_identifiers, @cross_border_basis, @cross_border_attested_by, @cross_border_attested_at_utc
        )
        ON CONFLICT (config_id) DO UPDATE SET
            enabled = EXCLUDED.enabled,
            provider = EXCLUDED.provider,
            base_url = EXCLUDED.base_url,
            model_name = EXCLUDED.model_name,
            api_key_ciphertext = EXCLUDED.api_key_ciphertext,
            timeout_seconds = EXCLUDED.timeout_seconds,
            temperature = EXCLUDED.temperature,
            max_tokens = EXCLUDED.max_tokens,
            updated_by = EXCLUDED.updated_by,
            updated_at_utc = EXCLUDED.updated_at_utc,
            pseudonymize_identifiers = EXCLUDED.pseudonymize_identifiers,
            cross_border_basis = EXCLUDED.cross_border_basis,
            cross_border_attested_by = EXCLUDED.cross_border_attested_by,
            cross_border_attested_at_utc = EXCLUDED.cross_border_attested_at_utc;
        """;

    private const string SqlInsertAiHistory = """
        INSERT INTO ai_analysis_history (
            analysis_id, requested_by, mode, target_log_id, provider, model_name, is_local_endpoint,
            attack_classification, severity_assessment, confidence, summary,
            mitre_techniques, recommended_actions, suggested_rule_yaml, latency_ms, analyzed_at_utc
        )
        VALUES (
            @analysis_id, @requested_by, @mode, @target_log_id, @provider, @model_name, @is_local_endpoint,
            @attack_classification, @severity_assessment, @confidence, @summary,
            @mitre_techniques, @recommended_actions, @suggested_rule_yaml, @latency_ms, @analyzed_at_utc
        );
        """;

    private const string SqlSelectRecentAiHistory = """
        SELECT analysis_id, requested_by, mode, target_log_id, provider, model_name, is_local_endpoint,
               attack_classification, severity_assessment, confidence, summary,
               mitre_techniques::text, recommended_actions::text, suggested_rule_yaml, latency_ms, analyzed_at_utc
        FROM ai_analysis_history
        ORDER BY analyzed_at_utc DESC
        LIMIT @limit;
        """;

    private const string SqlSelectAlertChannels = """
        SELECT COALESCE(external_id, channel_id::text) AS resolved_id,
               name, channel_type, endpoint_url, enabled, min_risk_score,
               created_at_utc, updated_at_utc, last_tested_at_utc, last_test_succeeded
        FROM alert_channels
        ORDER BY created_at_utc ASC;
        """;

    private const string SqlUpsertAlertChannel = """
        INSERT INTO alert_channels (
            channel_id, external_id, name, channel_type, endpoint_url, min_severity,
            min_risk_score, enabled, created_at_utc, updated_at_utc, last_tested_at_utc, last_test_succeeded
        )
        VALUES (
            @channel_id, @external_id, @name, @channel_type, @endpoint_url, @min_severity,
            @min_risk_score, @enabled, @created_at_utc, @updated_at_utc, @last_tested_at_utc, @last_test_succeeded
        )
        ON CONFLICT (channel_id) DO UPDATE SET
            external_id = EXCLUDED.external_id,
            name = EXCLUDED.name,
            channel_type = EXCLUDED.channel_type,
            endpoint_url = EXCLUDED.endpoint_url,
            min_severity = EXCLUDED.min_severity,
            min_risk_score = EXCLUDED.min_risk_score,
            enabled = EXCLUDED.enabled,
            updated_at_utc = EXCLUDED.updated_at_utc,
            last_tested_at_utc = EXCLUDED.last_tested_at_utc,
            last_test_succeeded = EXCLUDED.last_test_succeeded;
        """;

    private const string SqlDeleteAlertChannel = """
        DELETE FROM alert_channels
        WHERE channel_id = @channel_id OR LOWER(external_id) = LOWER(@external_id);
        """;

    private const string SqlSelectAgents = """
        SELECT COALESCE(external_id, agent_id::text) AS resolved_id,
               hostname, ip_address, os_platform, os_version, agent_group, status, token_hash,
               cpu_usage_percent, memory_usage_percent, disk_usage_percent, installed_packages_count,
               last_heartbeat, enrolled_at_utc, tenant_id
        FROM endpoint_agents
        ORDER BY enrolled_at_utc DESC;
        """;

    private const string SqlUpsertAgent = """
        INSERT INTO endpoint_agents (
            agent_id, external_id, hostname, ip_address, os_platform, os_version, agent_group,
            status, token_hash, cpu_usage_percent, memory_usage_percent, disk_usage_percent,
            installed_packages_count, last_heartbeat, enrolled_at_utc, tenant_id
        )
        VALUES (
            @agent_id, @external_id, @hostname, @ip_address, @os_platform, @os_version, @agent_group,
            @status, @token_hash, @cpu_usage_percent, @memory_usage_percent, @disk_usage_percent,
            @installed_packages_count, @last_heartbeat, @enrolled_at_utc, @tenant_id
        )
        ON CONFLICT (agent_id) DO UPDATE SET
            external_id = EXCLUDED.external_id,
            hostname = EXCLUDED.hostname,
            ip_address = EXCLUDED.ip_address,
            os_platform = EXCLUDED.os_platform,
            os_version = EXCLUDED.os_version,
            agent_group = EXCLUDED.agent_group,
            status = EXCLUDED.status,
            token_hash = EXCLUDED.token_hash,
            cpu_usage_percent = EXCLUDED.cpu_usage_percent,
            memory_usage_percent = EXCLUDED.memory_usage_percent,
            disk_usage_percent = EXCLUDED.disk_usage_percent,
            installed_packages_count = EXCLUDED.installed_packages_count,
            last_heartbeat = EXCLUDED.last_heartbeat;
        """;

    private const string SqlDeleteAgent = """
        DELETE FROM endpoint_agents
        WHERE agent_id = @agent_id OR LOWER(external_id) = LOWER(@external_id);
        """;

    private const string SqlSelectIncidents = """
        SELECT COALESCE(external_id, incident_id::text) AS resolved_id,
               title, severity, status, description, assigned_to, created_by, source_ip,
               related_log_ids::text, mitre_tags::text, notes_json::text, created_at_utc, updated_at_utc,
               assigned_tier, resolution_reason_code, acknowledged_at_utc, resolved_at_utc, resolved_by,
               sla_breach_escalated, sla_breach_escalated_at_utc,
               assignment_history_json::text, transition_history_json::text, sla_breach_notified_at_utc, category
        FROM security_incidents
        ORDER BY updated_at_utc DESC;
        """;

    private const string SqlUpsertIncident = """
        INSERT INTO security_incidents (
            incident_id, external_id, title, severity, status, category, description, assigned_to, created_by,
            source_ip, related_log_ids, mitre_tags, notes, notes_json, created_at_utc, updated_at_utc,
            assigned_tier, resolution_reason_code, acknowledged_at_utc, resolved_at_utc, resolved_by,
            sla_breach_escalated, sla_breach_escalated_at_utc, assignment_history_json, transition_history_json,
            sla_breach_notified_at_utc
        )
        VALUES (
            @incident_id, @external_id, @title, @severity, @status, @category, @description, @assigned_to, @created_by,
            @source_ip, @related_log_ids, @mitre_tags, @notes, @notes_json, @created_at_utc, @updated_at_utc,
            @assigned_tier, @resolution_reason_code, @acknowledged_at_utc, @resolved_at_utc, @resolved_by,
            @sla_breach_escalated, @sla_breach_escalated_at_utc, @assignment_history_json, @transition_history_json,
            @sla_breach_notified_at_utc
        )
        ON CONFLICT (incident_id) DO UPDATE SET
            external_id = EXCLUDED.external_id,
            title = EXCLUDED.title,
            severity = EXCLUDED.severity,
            status = EXCLUDED.status,
            category = EXCLUDED.category,
            description = EXCLUDED.description,
            assigned_to = EXCLUDED.assigned_to,
            created_by = EXCLUDED.created_by,
            source_ip = EXCLUDED.source_ip,
            related_log_ids = EXCLUDED.related_log_ids,
            mitre_tags = EXCLUDED.mitre_tags,
            notes = EXCLUDED.notes,
            notes_json = EXCLUDED.notes_json,
            updated_at_utc = EXCLUDED.updated_at_utc,
            assigned_tier = EXCLUDED.assigned_tier,
            resolution_reason_code = EXCLUDED.resolution_reason_code,
            acknowledged_at_utc = EXCLUDED.acknowledged_at_utc,
            resolved_at_utc = EXCLUDED.resolved_at_utc,
            resolved_by = EXCLUDED.resolved_by,
            sla_breach_escalated = security_incidents.sla_breach_escalated OR EXCLUDED.sla_breach_escalated,
            sla_breach_escalated_at_utc = COALESCE(security_incidents.sla_breach_escalated_at_utc, EXCLUDED.sla_breach_escalated_at_utc),
            sla_breach_notified_at_utc = COALESCE(security_incidents.sla_breach_notified_at_utc, EXCLUDED.sla_breach_notified_at_utc),
            assignment_history_json = EXCLUDED.assignment_history_json,
            transition_history_json = EXCLUDED.transition_history_json
        """;

    // Status and owner checks ran against a cached copy; commit only if the stored row still matches it.
    private const string SqlUpsertIncidentIfUnchanged = SqlUpsertIncident + """

        WHERE security_incidents.status = @expected_status
          AND security_incidents.assigned_to IS NOT DISTINCT FROM @expected_assigned_to
        """;

    private const string SqlClaimIncidentSlaBreach = """
        UPDATE security_incidents SET sla_breach_claimed_at_utc = @now_utc
        WHERE incident_id = @incident_id
          AND (sla_breach_escalated = FALSE OR sla_breach_notified_at_utc IS NULL)
          AND (sla_breach_claimed_at_utc IS NULL OR sla_breach_claimed_at_utc <= @stale_before_utc)
        RETURNING sla_breach_escalated, sla_breach_notified_at_utc IS NOT NULL, sla_breach_claimed_at_utc;
        """;

    private const string SqlReadIncidentSlaBreachProgress = """
        SELECT sla_breach_escalated_at_utc, sla_breach_notified_at_utc, sla_breach_escalated
        FROM security_incidents
        WHERE incident_id = @incident_id;
        """;

    private const string SqlReleaseIncidentSlaBreachClaim = """
        UPDATE security_incidents SET sla_breach_claimed_at_utc = NULL
        WHERE incident_id = @incident_id AND sla_breach_claimed_at_utc = @claimed_at_utc;
        """;

    // Touches only the SLA progress columns: it never rewrites notes or histories and never recreates a deleted row.
    private const string SqlMarkIncidentSlaBreachProgress = """
        UPDATE security_incidents SET
            sla_breach_escalated = sla_breach_escalated OR (@escalated_at_utc IS NOT NULL),
            sla_breach_escalated_at_utc = COALESCE(sla_breach_escalated_at_utc, @escalated_at_utc),
            sla_breach_notified_at_utc = COALESCE(sla_breach_notified_at_utc, @notified_at_utc),
            updated_at_utc = GREATEST(updated_at_utc, @updated_at_utc)
        WHERE incident_id = @incident_id;
        """;

    private const string SqlDeleteIncident = """
        DELETE FROM security_incidents
        WHERE incident_id = @incident_id OR LOWER(external_id) = LOWER(@external_id);
        """;

    private const string SqlHealthProbe = "SELECT 1;";

    private readonly NpgsqlDataSource _dataSource;
    private readonly ILogger<PostgresControlPlaneStore> _logger;
    private readonly int _commandTimeoutSeconds;
    private readonly bool _autoEnsureSchema;
    private readonly string? _schema;
    private readonly SemaphoreSlim _schemaGate = new(1, 1);
    private volatile bool _schemaEnsured;

    public string BackendName => ControlPlanePersistenceOptions.PostgresBackendName;

    public PostgresControlPlaneStore(
        string connectionString,
        ILogger<PostgresControlPlaneStore>? logger = null,
        int commandTimeoutSeconds = DefaultCommandTimeoutSeconds,
        bool autoEnsureSchema = true,
        string? schema = null)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new ArgumentException("PostgreSQL connection string must not be empty.", nameof(connectionString));
        }

        _logger = logger ?? NullLogger<PostgresControlPlaneStore>.Instance;
        _commandTimeoutSeconds = Math.Clamp(commandTimeoutSeconds, 1, 120);
        _autoEnsureSchema = autoEnsureSchema;

        var csb = new NpgsqlConnectionStringBuilder(connectionString.Trim());
        if (csb.CommandTimeout <= 0)
        {
            csb.CommandTimeout = _commandTimeoutSeconds;
        }

        // A tenant's store: its own schema, and every unqualified table name resolves inside it.
        if (schema != null)
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(schema, "^[a-z][a-z0-9_]{0,62}$", System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)))
            {
                throw new ArgumentException($"Invalid schema name '{schema}'.", nameof(schema));
            }

            _schema = schema;
            csb.SearchPath = schema;
        }

        _dataSource = NpgsqlDataSource.Create(csb.ConnectionString);
    }

    public async Task EnsureSchemaAsync(CancellationToken cancellationToken = default)
    {
        if (_schemaEnsured)
        {
            return;
        }

        await _schemaGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_schemaEnsured)
            {
                return;
            }

            await using var conn = await _dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
            if (_schema != null)
            {
                await using var createSchema = new NpgsqlCommand($"CREATE SCHEMA IF NOT EXISTS \"{_schema}\";", conn) { CommandTimeout = _commandTimeoutSeconds };
                await createSchema.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }

            foreach (string statement in SchemaStatements)
            {
                await using var cmd = new NpgsqlCommand(statement, conn)
                {
                    CommandTimeout = _commandTimeoutSeconds
                };
                await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }

            _schemaEnsured = true;
            _logger.LogInformation("PostgreSQL control-plane schema verified and ready.");
        }
        catch (Exception ex) when (ex is not ControlPlanePersistenceException)
        {
            _logger.LogError(ex, "PostgreSQL control-plane schema initialization failed.");
            throw new ControlPlanePersistenceException("PostgreSQL control-plane schema initialization failed.", ex);
        }
        finally
        {
            _schemaGate.Release();
        }
    }

    public async Task<bool> CheckHealthAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            await using var conn = await _dataSource.OpenConnectionAsync(cancellationToken).ConfigureAwait(false);
            await using var cmd = new NpgsqlCommand(SqlHealthProbe, conn)
            {
                CommandTimeout = Math.Min(_commandTimeoutSeconds, 5)
            };

            object? scalar = await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            return scalar != null && Convert.ToInt32(scalar, CultureInfo.InvariantCulture) == 1;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "PostgreSQL control-plane health probe failed.");
            return false;
        }
    }

    // =========================================================================
    // 1. Users & Revoked Tokens
    // =========================================================================

    public IReadOnlyList<ControlPlaneUserRecord> LoadUsers()
    {
        return ExecuteFailClosed("LoadUsers", conn =>
        {
            var results = new List<ControlPlaneUserRecord>();
            using var cmd = CreateCommand(SqlSelectUsers, conn);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                results.Add(new ControlPlaneUserRecord
                {
                    Username = reader.GetString(0),
                    FullName = reader.GetString(1),
                    Role = NormalizeDbRole(reader.GetString(2)),
                    Department = reader.GetString(3),
                    Salt = reader.GetFieldValue<byte[]>(4),
                    PasswordHash = reader.GetFieldValue<byte[]>(5),
                    IsActive = reader.GetBoolean(6),
                    Permissions = DeserializeStringList(reader.IsDBNull(7) ? null : reader.GetString(7)),
                    CreatedAtUtc = reader.GetFieldValue<DateTimeOffset>(8),
                    UpdatedAtUtc = reader.GetFieldValue<DateTimeOffset>(9),
                    TenantId = reader.GetString(10)
                });
            }

            return results;
        });
    }

    public void UpsertUser(ControlPlaneUserRecord user)
    {
        ArgumentNullException.ThrowIfNull(user);

        ExecuteFailClosed("UpsertUser", conn =>
        {
            using var cmd = CreateCommand(SqlUpsertUser, conn);
            BindUserParameters(cmd, user);
            cmd.ExecuteNonQuery();
            return 0;
        });
    }

    public bool TryInsertUser(ControlPlaneUserRecord user)
    {
        ArgumentNullException.ThrowIfNull(user);

        return ExecuteFailClosed("TryInsertUser", conn =>
        {
            using var cmd = CreateCommand(SqlInsertUserIfAbsent, conn);
            BindUserParameters(cmd, user);
            return cmd.ExecuteNonQuery() == 1;
        });
    }

    private static void BindUserParameters(NpgsqlCommand cmd, ControlPlaneUserRecord user)
    {
        cmd.Parameters.Add(new NpgsqlParameter("username", NpgsqlDbType.Varchar) { Value = Truncate(user.Username.Trim(), 64) });
        cmd.Parameters.Add(new NpgsqlParameter("full_name", NpgsqlDbType.Varchar) { Value = Truncate(user.FullName.Trim(), 160) });
        cmd.Parameters.Add(new NpgsqlParameter("role", NpgsqlDbType.Varchar) { Value = NormalizeDbRole(user.Role) });
        cmd.Parameters.Add(new NpgsqlParameter("department", NpgsqlDbType.Varchar) { Value = Truncate((user.Department ?? string.Empty).Trim(), 128) });
        cmd.Parameters.Add(new NpgsqlParameter("password_salt", NpgsqlDbType.Bytea) { Value = user.Salt });
        cmd.Parameters.Add(new NpgsqlParameter("password_hash", NpgsqlDbType.Bytea) { Value = user.PasswordHash });
        cmd.Parameters.Add(new NpgsqlParameter("is_active", NpgsqlDbType.Boolean) { Value = user.IsActive });
        cmd.Parameters.Add(new NpgsqlParameter("permissions_json", NpgsqlDbType.Jsonb)
        {
            Value = AotJson.Serialize(user.Permissions ?? Array.Empty<string>(), JsonOptions)
        });
        cmd.Parameters.Add(new NpgsqlParameter("created_at_utc", NpgsqlDbType.TimestampTz) { Value = user.CreatedAtUtc.ToUniversalTime() });
        cmd.Parameters.Add(new NpgsqlParameter("updated_at_utc", NpgsqlDbType.TimestampTz) { Value = user.UpdatedAtUtc.ToUniversalTime() });
        cmd.Parameters.Add(new NpgsqlParameter("tenant_id", NpgsqlDbType.Varchar) { Value = TenantIds.Normalize(user.TenantId) });
    }

    /// <inheritdoc />
    public bool TryUpdatePermissions(string username, IReadOnlyList<string> expected, IReadOnlyList<string> updated, DateTimeOffset updatedAtUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        return ExecuteFailClosed("TryUpdatePermissions", conn =>
        {
            using var cmd = CreateCommand(SqlUpdatePermissionsIfUnchanged, conn);
            cmd.Parameters.Add(new NpgsqlParameter("username", NpgsqlDbType.Varchar) { Value = Truncate(username.Trim(), 64) });
            cmd.Parameters.Add(new NpgsqlParameter("expected", NpgsqlDbType.Jsonb) { Value = AotJson.Serialize(expected ?? Array.Empty<string>(), JsonOptions) });
            cmd.Parameters.Add(new NpgsqlParameter("updated", NpgsqlDbType.Jsonb) { Value = AotJson.Serialize(updated ?? Array.Empty<string>(), JsonOptions) });
            cmd.Parameters.Add(new NpgsqlParameter("updated_at_utc", NpgsqlDbType.TimestampTz) { Value = updatedAtUtc.ToUniversalTime() });
            return cmd.ExecuteNonQuery() == 1;
        });
    }

    public bool DeleteUser(string username)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return false;
        }

        return ExecuteFailClosed("DeleteUser", conn =>
        {
            using var cmd = CreateCommand(SqlDeleteUser, conn);
            cmd.Parameters.Add(new NpgsqlParameter("username", NpgsqlDbType.Varchar) { Value = username.Trim() });
            return cmd.ExecuteNonQuery() > 0;
        });
    }

    public IReadOnlyList<ControlPlaneRevokedTokenRecord> LoadRevokedTokens(DateTimeOffset nowUtc)
    {
        return ExecuteFailClosed("LoadRevokedTokens", conn =>
        {
            var results = new List<ControlPlaneRevokedTokenRecord>();
            using var cmd = CreateCommand(SqlSelectRevokedTokens, conn);
            cmd.Parameters.Add(new NpgsqlParameter("now_utc", NpgsqlDbType.TimestampTz) { Value = nowUtc.ToUniversalTime() });
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                results.Add(new ControlPlaneRevokedTokenRecord
                {
                    Jti = reader.GetString(0),
                    Username = reader.GetString(1),
                    RevokedAtUtc = reader.GetFieldValue<DateTimeOffset>(2),
                    ExpiresAtUtc = reader.GetFieldValue<DateTimeOffset>(3)
                });
            }

            return results;
        });
    }

    public void UpsertRevokedToken(ControlPlaneRevokedTokenRecord token)
    {
        ArgumentNullException.ThrowIfNull(token);

        ExecuteFailClosed("UpsertRevokedToken", conn =>
        {
            using var cmd = CreateCommand(SqlUpsertRevokedToken, conn);
            cmd.Parameters.Add(new NpgsqlParameter("jti", NpgsqlDbType.Varchar) { Value = Truncate(token.Jti.Trim(), 64) });
            cmd.Parameters.Add(new NpgsqlParameter("username", NpgsqlDbType.Varchar) { Value = Truncate(token.Username.Trim(), 64) });
            cmd.Parameters.Add(new NpgsqlParameter("revoked_at_utc", NpgsqlDbType.TimestampTz) { Value = token.RevokedAtUtc.ToUniversalTime() });
            cmd.Parameters.Add(new NpgsqlParameter("expires_at_utc", NpgsqlDbType.TimestampTz) { Value = token.ExpiresAtUtc.ToUniversalTime() });
            cmd.ExecuteNonQuery();
            return 0;
        });
    }

    public int PurgeExpiredRevokedTokens(DateTimeOffset nowUtc)
    {
        return ExecuteFailClosed("PurgeExpiredRevokedTokens", conn =>
        {
            using var cmd = CreateCommand(SqlPurgeExpiredRevokedTokens, conn);
            cmd.Parameters.Add(new NpgsqlParameter("now_utc", NpgsqlDbType.TimestampTz) { Value = nowUtc.ToUniversalTime() });
            return cmd.ExecuteNonQuery();
        });
    }

    // =========================================================================
    // 2. System Settings
    // =========================================================================

    public ControlPlaneSettingRecord? LoadSettingJson(string settingKey)
    {
        if (string.IsNullOrWhiteSpace(settingKey))
        {
            return null;
        }

        return ExecuteFailClosed("LoadSettingJson", conn =>
        {
            using var cmd = CreateCommand(SqlSelectSetting, conn);
            cmd.Parameters.Add(new NpgsqlParameter("setting_key", NpgsqlDbType.Varchar) { Value = Truncate(settingKey.Trim(), 96) });
            using var reader = cmd.ExecuteReader();
            if (!reader.Read())
            {
                return null;
            }

            return new ControlPlaneSettingRecord
            {
                SettingKey = reader.GetString(0),
                SettingValueJson = reader.GetString(1),
                UpdatedBy = reader.IsDBNull(2) ? null : reader.GetString(2),
                UpdatedAtUtc = reader.GetFieldValue<DateTimeOffset>(3)
            };
        });
    }

    public void UpsertSettingJson(string settingKey, string jsonValue, string? updatedBy, DateTimeOffset updatedAtUtc)
    {
        if (string.IsNullOrWhiteSpace(settingKey))
        {
            throw new ArgumentException("Setting key is required.", nameof(settingKey));
        }

        ExecuteFailClosed("UpsertSettingJson", conn =>
        {
            using var cmd = CreateCommand(SqlUpsertSetting, conn);
            cmd.Parameters.Add(new NpgsqlParameter("setting_key", NpgsqlDbType.Varchar) { Value = Truncate(settingKey.Trim(), 96) });
            cmd.Parameters.Add(new NpgsqlParameter("setting_value", NpgsqlDbType.Jsonb) { Value = string.IsNullOrWhiteSpace(jsonValue) ? "{}" : jsonValue });
            cmd.Parameters.Add(new NpgsqlParameter("updated_by", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(updatedBy) ? DBNull.Value : Truncate(updatedBy.Trim(), 64)
            });
            cmd.Parameters.Add(new NpgsqlParameter("updated_at_utc", NpgsqlDbType.TimestampTz) { Value = updatedAtUtc.ToUniversalTime() });
            cmd.ExecuteNonQuery();
            return 0;
        });
    }

    public bool DeleteSettingJson(string settingKey)
    {
        if (string.IsNullOrWhiteSpace(settingKey))
        {
            return false;
        }

        return ExecuteFailClosed("DeleteSettingJson", conn =>
        {
            using var cmd = CreateCommand(SqlDeleteSetting, conn);
            cmd.Parameters.Add(new NpgsqlParameter("setting_key", NpgsqlDbType.Varchar) { Value = Truncate(settingKey.Trim(), 96) });
            return cmd.ExecuteNonQuery() > 0;
        });
    }

    // =========================================================================
    // 3. AI Provider Config & Analysis History
    // =========================================================================

    public ControlPlaneAiConfigRecord? LoadAiConfig(string configId = "default")
    {
        string normalizedId = string.IsNullOrWhiteSpace(configId) ? "default" : Truncate(configId.Trim(), 32);

        return ExecuteFailClosed("LoadAiConfig", conn =>
        {
            using var cmd = CreateCommand(SqlSelectAiConfig, conn);
            cmd.Parameters.Add(new NpgsqlParameter("config_id", NpgsqlDbType.Varchar) { Value = normalizedId });
            using var reader = cmd.ExecuteReader();
            if (!reader.Read())
            {
                return null;
            }

            return new ControlPlaneAiConfigRecord
            {
                ConfigId = reader.GetString(0),
                Enabled = reader.GetBoolean(1),
                Provider = reader.GetString(2),
                BaseUrl = reader.GetString(3),
                ModelName = reader.GetString(4),
                ApiKey = reader.IsDBNull(5) ? null : reader.GetString(5),
                TimeoutSeconds = reader.GetInt32(6),
                Temperature = reader.GetDouble(7),
                MaxTokens = reader.GetInt32(8),
                UpdatedBy = reader.IsDBNull(9) ? null : reader.GetString(9),
                UpdatedAtUtc = reader.GetFieldValue<DateTimeOffset>(10),
                PseudonymizeIdentifiers = reader.GetBoolean(11),
                CrossBorderBasis = reader.IsDBNull(12) ? null : reader.GetString(12),
                CrossBorderAttestedBy = reader.IsDBNull(13) ? null : reader.GetString(13),
                CrossBorderAttestedAtUtc = reader.IsDBNull(14) ? null : reader.GetFieldValue<DateTimeOffset>(14)
            };
        });
    }

    public void UpsertAiConfig(ControlPlaneAiConfigRecord config)
    {
        ArgumentNullException.ThrowIfNull(config);

        ExecuteFailClosed("UpsertAiConfig", conn =>
        {
            using var cmd = CreateCommand(SqlUpsertAiConfig, conn);
            cmd.Parameters.Add(new NpgsqlParameter("config_id", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(config.ConfigId) ? "default" : Truncate(config.ConfigId.Trim(), 32)
            });
            cmd.Parameters.Add(new NpgsqlParameter("enabled", NpgsqlDbType.Boolean) { Value = config.Enabled });
            cmd.Parameters.Add(new NpgsqlParameter("provider", NpgsqlDbType.Varchar) { Value = NormalizeAiProvider(config.Provider) });
            cmd.Parameters.Add(new NpgsqlParameter("base_url", NpgsqlDbType.Text) { Value = (config.BaseUrl ?? string.Empty).Trim() });
            cmd.Parameters.Add(new NpgsqlParameter("model_name", NpgsqlDbType.Varchar) { Value = Truncate((config.ModelName ?? string.Empty).Trim(), 160) });
            cmd.Parameters.Add(new NpgsqlParameter("api_key_ciphertext", NpgsqlDbType.Text)
            {
                Value = string.IsNullOrWhiteSpace(config.ApiKey) ? DBNull.Value : config.ApiKey
            });
            cmd.Parameters.Add(new NpgsqlParameter("timeout_seconds", NpgsqlDbType.Integer) { Value = Math.Clamp(config.TimeoutSeconds, 5, 180) });
            cmd.Parameters.Add(new NpgsqlParameter("temperature", NpgsqlDbType.Double) { Value = Math.Clamp(config.Temperature, 0.0, 1.5) });
            cmd.Parameters.Add(new NpgsqlParameter("max_tokens", NpgsqlDbType.Integer) { Value = Math.Clamp(config.MaxTokens, 128, 8192) });
            cmd.Parameters.Add(new NpgsqlParameter("updated_by", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(config.UpdatedBy) ? DBNull.Value : Truncate(config.UpdatedBy.Trim(), 64)
            });
            cmd.Parameters.Add(new NpgsqlParameter("updated_at_utc", NpgsqlDbType.TimestampTz) { Value = config.UpdatedAtUtc.ToUniversalTime() });
            cmd.Parameters.Add(new NpgsqlParameter("pseudonymize_identifiers", NpgsqlDbType.Boolean) { Value = config.PseudonymizeIdentifiers });
            cmd.Parameters.Add(new NpgsqlParameter("cross_border_basis", NpgsqlDbType.Text)
            {
                Value = string.IsNullOrWhiteSpace(config.CrossBorderBasis) ? DBNull.Value : Truncate(config.CrossBorderBasis.Trim(), 1000)
            });
            cmd.Parameters.Add(new NpgsqlParameter("cross_border_attested_by", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(config.CrossBorderAttestedBy) ? DBNull.Value : Truncate(config.CrossBorderAttestedBy.Trim(), 64)
            });
            cmd.Parameters.Add(new NpgsqlParameter("cross_border_attested_at_utc", NpgsqlDbType.TimestampTz)
            {
                Value = config.CrossBorderAttestedAtUtc is { } attestedAt ? attestedAt.ToUniversalTime() : DBNull.Value
            });
            cmd.ExecuteNonQuery();
            return 0;
        });
    }

    public void AppendAiHistory(ControlPlaneAiHistoryRecord entry)
    {
        ArgumentNullException.ThrowIfNull(entry);

        string normalizedMode = string.Equals(entry.Mode, "event", StringComparison.OrdinalIgnoreCase)
            ? "event"
            : "batch";

        ExecuteFailClosed("AppendAiHistory", conn =>
        {
            using var cmd = CreateCommand(SqlInsertAiHistory, conn);
            cmd.Parameters.Add(new NpgsqlParameter("analysis_id", NpgsqlDbType.Uuid)
            {
                Value = entry.AnalysisId == Guid.Empty ? Guid.NewGuid() : entry.AnalysisId
            });
            cmd.Parameters.Add(new NpgsqlParameter("requested_by", NpgsqlDbType.Varchar)
            {
                Value = Truncate(string.IsNullOrWhiteSpace(entry.RequestedBy) ? "system" : entry.RequestedBy.Trim(), 64)
            });
            cmd.Parameters.Add(new NpgsqlParameter("mode", NpgsqlDbType.Varchar) { Value = normalizedMode });
            cmd.Parameters.Add(new NpgsqlParameter("target_log_id", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(entry.TargetLogId) ? DBNull.Value : Truncate(entry.TargetLogId.Trim(), 128)
            });
            cmd.Parameters.Add(new NpgsqlParameter("provider", NpgsqlDbType.Varchar) { Value = Truncate((entry.Provider ?? string.Empty).Trim(), 32) });
            cmd.Parameters.Add(new NpgsqlParameter("model_name", NpgsqlDbType.Varchar) { Value = Truncate((entry.ModelName ?? string.Empty).Trim(), 160) });
            cmd.Parameters.Add(new NpgsqlParameter("is_local_endpoint", NpgsqlDbType.Boolean) { Value = entry.IsLocalEndpoint });
            cmd.Parameters.Add(new NpgsqlParameter("attack_classification", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(entry.AttackClassification) ? DBNull.Value : Truncate(entry.AttackClassification.Trim(), 256)
            });
            cmd.Parameters.Add(new NpgsqlParameter("severity_assessment", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(entry.SeverityAssessment) ? DBNull.Value : Truncate(entry.SeverityAssessment.Trim(), 32)
            });
            cmd.Parameters.Add(new NpgsqlParameter("confidence", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(entry.Confidence) ? DBNull.Value : Truncate(entry.Confidence.Trim(), 32)
            });
            cmd.Parameters.Add(new NpgsqlParameter("summary", NpgsqlDbType.Text) { Value = entry.Summary ?? string.Empty });
            cmd.Parameters.Add(new NpgsqlParameter("mitre_techniques", NpgsqlDbType.Jsonb)
            {
                Value = AotJson.Serialize(entry.MitreTechniques ?? Array.Empty<string>(), JsonOptions)
            });
            cmd.Parameters.Add(new NpgsqlParameter("recommended_actions", NpgsqlDbType.Jsonb)
            {
                Value = AotJson.Serialize(entry.RecommendedActions ?? Array.Empty<string>(), JsonOptions)
            });
            cmd.Parameters.Add(new NpgsqlParameter("suggested_rule_yaml", NpgsqlDbType.Text)
            {
                Value = string.IsNullOrWhiteSpace(entry.SuggestedRuleYaml) ? DBNull.Value : entry.SuggestedRuleYaml
            });
            cmd.Parameters.Add(new NpgsqlParameter("latency_ms", NpgsqlDbType.Double) { Value = entry.LatencyMs });
            cmd.Parameters.Add(new NpgsqlParameter("analyzed_at_utc", NpgsqlDbType.TimestampTz) { Value = entry.AnalyzedAtUtc.ToUniversalTime() });
            cmd.ExecuteNonQuery();
            return 0;
        });
    }

    public IReadOnlyList<ControlPlaneAiHistoryRecord> LoadRecentAiHistory(int limit = 50)
    {
        int cappedLimit = Math.Clamp(limit, 1, 500);

        return ExecuteFailClosed("LoadRecentAiHistory", conn =>
        {
            var results = new List<ControlPlaneAiHistoryRecord>();
            using var cmd = CreateCommand(SqlSelectRecentAiHistory, conn);
            cmd.Parameters.Add(new NpgsqlParameter("limit", NpgsqlDbType.Integer) { Value = cappedLimit });
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                results.Add(new ControlPlaneAiHistoryRecord
                {
                    AnalysisId = reader.GetGuid(0),
                    RequestedBy = reader.GetString(1),
                    Mode = reader.GetString(2),
                    TargetLogId = reader.IsDBNull(3) ? null : reader.GetString(3),
                    Provider = reader.GetString(4),
                    ModelName = reader.GetString(5),
                    IsLocalEndpoint = reader.GetBoolean(6),
                    AttackClassification = reader.IsDBNull(7) ? null : reader.GetString(7),
                    SeverityAssessment = reader.IsDBNull(8) ? null : reader.GetString(8),
                    Confidence = reader.IsDBNull(9) ? null : reader.GetString(9),
                    Summary = reader.GetString(10),
                    MitreTechniques = DeserializeStringList(reader.IsDBNull(11) ? null : reader.GetString(11)),
                    RecommendedActions = DeserializeStringList(reader.IsDBNull(12) ? null : reader.GetString(12)),
                    SuggestedRuleYaml = reader.IsDBNull(13) ? null : reader.GetString(13),
                    LatencyMs = reader.GetDouble(14),
                    AnalyzedAtUtc = reader.GetFieldValue<DateTimeOffset>(15)
                });
            }

            return results;
        });
    }

    // =========================================================================
    // 4. Alert Channels
    // =========================================================================

    public IReadOnlyList<ControlPlaneAlertChannelRecord> LoadAlertChannels()
    {
        return ExecuteFailClosed("LoadAlertChannels", conn =>
        {
            var results = new List<ControlPlaneAlertChannelRecord>();
            using var cmd = CreateCommand(SqlSelectAlertChannels, conn);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                results.Add(new ControlPlaneAlertChannelRecord
                {
                    ChannelId = reader.GetString(0),
                    Name = reader.GetString(1),
                    ChannelType = reader.GetString(2),
                    EndpointUrl = reader.GetString(3),
                    Enabled = reader.GetBoolean(4),
                    MinRiskScore = Math.Clamp(reader.GetInt32(5), 0, 100),
                    CreatedAtUtc = reader.GetFieldValue<DateTimeOffset>(6),
                    UpdatedAtUtc = reader.GetFieldValue<DateTimeOffset>(7),
                    LastTestedAtUtc = reader.IsDBNull(8) ? null : reader.GetFieldValue<DateTimeOffset>(8),
                    LastTestSucceeded = reader.IsDBNull(9) ? null : reader.GetBoolean(9)
                });
            }

            return results;
        });
    }

    public void UpsertAlertChannel(ControlPlaneAlertChannelRecord channel)
    {
        ArgumentNullException.ThrowIfNull(channel);

        string id = channel.ChannelId.Trim();
        int minRiskScore = Math.Clamp(channel.MinRiskScore, 0, 100);
        string minSeverity = MapRiskScoreToSeverity(minRiskScore);

        ExecuteFailClosed("UpsertAlertChannel", conn =>
        {
            using var cmd = CreateCommand(SqlUpsertAlertChannel, conn);
            cmd.Parameters.Add(new NpgsqlParameter("channel_id", NpgsqlDbType.Uuid) { Value = ToDeterministicUuid(id) });
            cmd.Parameters.Add(new NpgsqlParameter("external_id", NpgsqlDbType.Varchar) { Value = Truncate(id, 64) });
            cmd.Parameters.Add(new NpgsqlParameter("name", NpgsqlDbType.Varchar) { Value = Truncate(channel.Name.Trim(), 128) });
            cmd.Parameters.Add(new NpgsqlParameter("channel_type", NpgsqlDbType.Varchar) { Value = NormalizeChannelType(channel.ChannelType) });
            cmd.Parameters.Add(new NpgsqlParameter("endpoint_url", NpgsqlDbType.Text) { Value = (channel.EndpointUrl ?? string.Empty).Trim() });
            cmd.Parameters.Add(new NpgsqlParameter("min_severity", NpgsqlDbType.Varchar) { Value = minSeverity });
            cmd.Parameters.Add(new NpgsqlParameter("min_risk_score", NpgsqlDbType.Integer) { Value = minRiskScore });
            cmd.Parameters.Add(new NpgsqlParameter("enabled", NpgsqlDbType.Boolean) { Value = channel.Enabled });
            cmd.Parameters.Add(new NpgsqlParameter("created_at_utc", NpgsqlDbType.TimestampTz) { Value = channel.CreatedAtUtc.ToUniversalTime() });
            cmd.Parameters.Add(new NpgsqlParameter("updated_at_utc", NpgsqlDbType.TimestampTz) { Value = channel.UpdatedAtUtc.ToUniversalTime() });
            cmd.Parameters.Add(new NpgsqlParameter("last_tested_at_utc", NpgsqlDbType.TimestampTz)
            {
                Value = channel.LastTestedAtUtc.HasValue ? channel.LastTestedAtUtc.Value.ToUniversalTime() : DBNull.Value
            });
            cmd.Parameters.Add(new NpgsqlParameter("last_test_succeeded", NpgsqlDbType.Boolean)
            {
                Value = channel.LastTestSucceeded.HasValue ? channel.LastTestSucceeded.Value : DBNull.Value
            });
            cmd.ExecuteNonQuery();
            return 0;
        });
    }

    public bool DeleteAlertChannel(string channelId)
    {
        if (string.IsNullOrWhiteSpace(channelId))
        {
            return false;
        }

        string trimmed = channelId.Trim();
        return ExecuteFailClosed("DeleteAlertChannel", conn =>
        {
            using var cmd = CreateCommand(SqlDeleteAlertChannel, conn);
            cmd.Parameters.Add(new NpgsqlParameter("channel_id", NpgsqlDbType.Uuid) { Value = ToDeterministicUuid(trimmed) });
            cmd.Parameters.Add(new NpgsqlParameter("external_id", NpgsqlDbType.Varchar) { Value = Truncate(trimmed, 64) });
            return cmd.ExecuteNonQuery() > 0;
        });
    }

    // =========================================================================
    // 5. Endpoint Agents
    // =========================================================================

    public IReadOnlyList<ControlPlaneAgentRecord> LoadAgents()
    {
        return ExecuteFailClosed("LoadAgents", conn =>
        {
            var results = new List<ControlPlaneAgentRecord>();
            using var cmd = CreateCommand(SqlSelectAgents, conn);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                results.Add(new ControlPlaneAgentRecord
                {
                    AgentId = reader.GetString(0),
                    Hostname = reader.GetString(1),
                    IpAddress = reader.IsDBNull(2) ? null : reader.GetString(2),
                    OsPlatform = reader.IsDBNull(3) ? "linux" : reader.GetString(3),
                    OsVersion = reader.IsDBNull(4) ? null : reader.GetString(4),
                    AgentGroup = reader.GetString(5),
                    Status = reader.GetString(6),
                    TokenHash = reader.GetFieldValue<byte[]>(7),
                    CpuUsagePercent = reader.IsDBNull(8) ? null : reader.GetDouble(8),
                    MemoryUsagePercent = reader.IsDBNull(9) ? null : reader.GetDouble(9),
                    DiskUsagePercent = reader.IsDBNull(10) ? null : reader.GetDouble(10),
                    InstalledPackagesCount = reader.IsDBNull(11) ? null : reader.GetInt32(11),
                    LastHeartbeatUtc = reader.IsDBNull(12) ? null : reader.GetFieldValue<DateTimeOffset>(12),
                    EnrolledAtUtc = reader.GetFieldValue<DateTimeOffset>(13),
                    TenantId = reader.GetString(14)
                });
            }

            return results;
        });
    }

    public void UpsertAgent(ControlPlaneAgentRecord agent)
    {
        ArgumentNullException.ThrowIfNull(agent);

        string id = agent.AgentId.Trim();
        ExecuteFailClosed("UpsertAgent", conn =>
        {
            using var cmd = CreateCommand(SqlUpsertAgent, conn);
            cmd.Parameters.Add(new NpgsqlParameter("agent_id", NpgsqlDbType.Uuid) { Value = ToDeterministicUuid(id) });
            cmd.Parameters.Add(new NpgsqlParameter("external_id", NpgsqlDbType.Varchar) { Value = Truncate(id, 64) });
            cmd.Parameters.Add(new NpgsqlParameter("hostname", NpgsqlDbType.Varchar) { Value = Truncate(agent.Hostname.Trim(), 160) });
            cmd.Parameters.Add(new NpgsqlParameter("ip_address", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(agent.IpAddress) ? DBNull.Value : Truncate(agent.IpAddress.Trim(), 64)
            });
            cmd.Parameters.Add(new NpgsqlParameter("os_platform", NpgsqlDbType.Varchar)
            {
                Value = Truncate(string.IsNullOrWhiteSpace(agent.OsPlatform) ? "linux" : agent.OsPlatform.Trim(), 64)
            });
            cmd.Parameters.Add(new NpgsqlParameter("os_version", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(agent.OsVersion) ? DBNull.Value : Truncate(agent.OsVersion.Trim(), 160)
            });
            cmd.Parameters.Add(new NpgsqlParameter("agent_group", NpgsqlDbType.Varchar)
            {
                Value = Truncate(string.IsNullOrWhiteSpace(agent.AgentGroup) ? "default" : agent.AgentGroup.Trim(), 64)
            });
            cmd.Parameters.Add(new NpgsqlParameter("status", NpgsqlDbType.Varchar) { Value = NormalizeAgentStatus(agent.Status) });
            cmd.Parameters.Add(new NpgsqlParameter("token_hash", NpgsqlDbType.Bytea) { Value = agent.TokenHash ?? Array.Empty<byte>() });
            cmd.Parameters.Add(new NpgsqlParameter("cpu_usage_percent", NpgsqlDbType.Double)
            {
                Value = agent.CpuUsagePercent.HasValue ? agent.CpuUsagePercent.Value : DBNull.Value
            });
            cmd.Parameters.Add(new NpgsqlParameter("memory_usage_percent", NpgsqlDbType.Double)
            {
                Value = agent.MemoryUsagePercent.HasValue ? agent.MemoryUsagePercent.Value : DBNull.Value
            });
            cmd.Parameters.Add(new NpgsqlParameter("disk_usage_percent", NpgsqlDbType.Double)
            {
                Value = agent.DiskUsagePercent.HasValue ? agent.DiskUsagePercent.Value : DBNull.Value
            });
            cmd.Parameters.Add(new NpgsqlParameter("installed_packages_count", NpgsqlDbType.Integer)
            {
                Value = agent.InstalledPackagesCount.HasValue ? agent.InstalledPackagesCount.Value : DBNull.Value
            });
            cmd.Parameters.Add(new NpgsqlParameter("last_heartbeat", NpgsqlDbType.TimestampTz)
            {
                Value = agent.LastHeartbeatUtc.HasValue ? agent.LastHeartbeatUtc.Value.ToUniversalTime() : DBNull.Value
            });
            cmd.Parameters.Add(new NpgsqlParameter("enrolled_at_utc", NpgsqlDbType.TimestampTz) { Value = agent.EnrolledAtUtc.ToUniversalTime() });
            cmd.Parameters.Add(new NpgsqlParameter("tenant_id", NpgsqlDbType.Varchar) { Value = TenantIds.Normalize(agent.TenantId) });
            cmd.ExecuteNonQuery();
            return 0;
        });
    }

    public bool DeleteAgent(string agentId)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            return false;
        }

        string trimmed = agentId.Trim();
        return ExecuteFailClosed("DeleteAgent", conn =>
        {
            using var cmd = CreateCommand(SqlDeleteAgent, conn);
            cmd.Parameters.Add(new NpgsqlParameter("agent_id", NpgsqlDbType.Uuid) { Value = ToDeterministicUuid(trimmed) });
            cmd.Parameters.Add(new NpgsqlParameter("external_id", NpgsqlDbType.Varchar) { Value = Truncate(trimmed, 64) });
            return cmd.ExecuteNonQuery() > 0;
        });
    }

    // =========================================================================
    // 6. Security Incidents
    // =========================================================================

    public IReadOnlyList<ControlPlaneIncidentRecord> LoadIncidents()
    {
        return ExecuteFailClosed("LoadIncidents", conn =>
        {
            var results = new List<ControlPlaneIncidentRecord>();
            using var cmd = CreateCommand(SqlSelectIncidents, conn);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                results.Add(new ControlPlaneIncidentRecord
                {
                    IncidentId = reader.GetString(0),
                    Title = reader.GetString(1),
                    Severity = reader.GetString(2),
                    Status = reader.GetString(3),
                    Description = reader.IsDBNull(4) ? string.Empty : reader.GetString(4),
                    AssignedTo = reader.IsDBNull(5) ? null : reader.GetString(5),
                    CreatedBy = reader.IsDBNull(6) ? "system" : reader.GetString(6),
                    SourceIp = reader.IsDBNull(7) ? null : reader.GetString(7),
                    RelatedLogIds = DeserializeStringList(reader.IsDBNull(8) ? null : reader.GetString(8)),
                    MitreTechniques = DeserializeStringList(reader.IsDBNull(9) ? null : reader.GetString(9)),
                    Notes = DeserializeNotesList(reader.IsDBNull(10) ? null : reader.GetString(10)),
                    CreatedAtUtc = reader.GetFieldValue<DateTimeOffset>(11),
                    UpdatedAtUtc = reader.GetFieldValue<DateTimeOffset>(12),
                    AssignedTier = reader.IsDBNull(13) ? null : reader.GetString(13),
                    ResolutionReasonCode = reader.IsDBNull(14) ? null : reader.GetString(14),
                    AcknowledgedAtUtc = reader.IsDBNull(15) ? null : reader.GetFieldValue<DateTimeOffset>(15),
                    ResolvedAtUtc = reader.IsDBNull(16) ? null : reader.GetFieldValue<DateTimeOffset>(16),
                    ResolvedBy = reader.IsDBNull(17) ? null : reader.GetString(17),
                    SlaBreachEscalated = !reader.IsDBNull(18) && reader.GetBoolean(18),
                    SlaBreachEscalatedAtUtc = reader.IsDBNull(19) ? null : reader.GetFieldValue<DateTimeOffset>(19),
                    AssignmentHistory = DeserializeAssignmentHistory(reader.IsDBNull(20) ? null : reader.GetString(20)),
                    TransitionHistory = DeserializeTransitionHistory(reader.IsDBNull(21) ? null : reader.GetString(21)),
                    SlaBreachNotifiedAtUtc = reader.IsDBNull(22) ? null : reader.GetFieldValue<DateTimeOffset>(22),
                    Category = reader.FieldCount > 23 && !reader.IsDBNull(23) ? reader.GetString(23) : null
                });
            }

            return results;
        });
    }

    public void UpsertIncident(ControlPlaneIncidentRecord incident) => UpsertIncidentCore(incident, conditional: false, null, null);

    public bool UpsertIncidentIfUnchanged(ControlPlaneIncidentRecord incident, string expectedStatus, string? expectedAssignedTo)
        => UpsertIncidentCore(incident, conditional: true, expectedStatus, expectedAssignedTo) > 0;

    private int UpsertIncidentCore(ControlPlaneIncidentRecord incident, bool conditional, string? expectedStatus, string? expectedAssignedTo)
    {
        ArgumentNullException.ThrowIfNull(incident);

        string id = incident.IncidentId.Trim();
        var notes = incident.Notes ?? Array.Empty<IncidentNoteDto>();
        string plainNotes = notes.Count == 0
            ? string.Empty
            : string.Join("\n", notes.Select(n => $"[{n.CreatedAtUtc:O}] {n.Author}: {n.Content}"));

        return ExecuteFailClosed("UpsertIncident", conn =>
        {
            using var cmd = CreateCommand(conditional ? SqlUpsertIncidentIfUnchanged : SqlUpsertIncident, conn);
            if (conditional)
            {
                cmd.Parameters.Add(new NpgsqlParameter("expected_status", NpgsqlDbType.Varchar) { Value = NormalizeIncidentStatus(expectedStatus) });
                cmd.Parameters.Add(new NpgsqlParameter("expected_assigned_to", NpgsqlDbType.Varchar)
                {
                    Value = string.IsNullOrWhiteSpace(expectedAssignedTo) ? DBNull.Value : Truncate(expectedAssignedTo.Trim(), 64)
                });
            }

            cmd.Parameters.Add(new NpgsqlParameter("incident_id", NpgsqlDbType.Uuid) { Value = ToDeterministicUuid(id) });
            cmd.Parameters.Add(new NpgsqlParameter("external_id", NpgsqlDbType.Varchar) { Value = Truncate(id, 64) });
            cmd.Parameters.Add(new NpgsqlParameter("title", NpgsqlDbType.Varchar) { Value = Truncate(incident.Title.Trim(), 256) });
            cmd.Parameters.Add(new NpgsqlParameter("severity", NpgsqlDbType.Varchar) { Value = Truncate(incident.Severity.Trim(), 32) });
            cmd.Parameters.Add(new NpgsqlParameter("status", NpgsqlDbType.Varchar) { Value = NormalizeIncidentStatus(incident.Status) });
            cmd.Parameters.Add(new NpgsqlParameter("category", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(incident.Category) ? DBNull.Value : Truncate(incident.Category.Trim(), 64)
            });
            cmd.Parameters.Add(new NpgsqlParameter("description", NpgsqlDbType.Text) { Value = incident.Description ?? string.Empty });
            cmd.Parameters.Add(new NpgsqlParameter("assigned_to", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(incident.AssignedTo) ? DBNull.Value : Truncate(incident.AssignedTo.Trim(), 64)
            });
            cmd.Parameters.Add(new NpgsqlParameter("created_by", NpgsqlDbType.Varchar)
            {
                Value = Truncate(string.IsNullOrWhiteSpace(incident.CreatedBy) ? "system" : incident.CreatedBy.Trim(), 64)
            });
            cmd.Parameters.Add(new NpgsqlParameter("source_ip", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(incident.SourceIp) ? DBNull.Value : Truncate(incident.SourceIp.Trim(), 64)
            });
            cmd.Parameters.Add(new NpgsqlParameter("related_log_ids", NpgsqlDbType.Jsonb)
            {
                Value = AotJson.Serialize(incident.RelatedLogIds ?? Array.Empty<string>(), JsonOptions)
            });
            cmd.Parameters.Add(new NpgsqlParameter("mitre_tags", NpgsqlDbType.Jsonb)
            {
                Value = AotJson.Serialize(incident.MitreTechniques ?? Array.Empty<string>(), JsonOptions)
            });
            cmd.Parameters.Add(new NpgsqlParameter("notes", NpgsqlDbType.Text) { Value = plainNotes });
            cmd.Parameters.Add(new NpgsqlParameter("notes_json", NpgsqlDbType.Jsonb)
            {
                Value = AotJson.Serialize(notes, JsonOptions)
            });
            cmd.Parameters.Add(new NpgsqlParameter("created_at_utc", NpgsqlDbType.TimestampTz) { Value = incident.CreatedAtUtc.ToUniversalTime() });
            cmd.Parameters.Add(new NpgsqlParameter("updated_at_utc", NpgsqlDbType.TimestampTz) { Value = incident.UpdatedAtUtc.ToUniversalTime() });
            cmd.Parameters.Add(new NpgsqlParameter("assigned_tier", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(incident.AssignedTier) ? DBNull.Value : Truncate(incident.AssignedTier.Trim(), 16)
            });
            cmd.Parameters.Add(new NpgsqlParameter("resolution_reason_code", NpgsqlDbType.Varchar)
            {
                Value = string.IsNullOrWhiteSpace(incident.ResolutionReasonCode) ? DBNull.Value : Truncate(incident.ResolutionReasonCode.Trim(), 64)
            });
            cmd.Parameters.Add(new NpgsqlParameter("acknowledged_at_utc", NpgsqlDbType.TimestampTz)
            {
                Value = incident.AcknowledgedAtUtc.HasValue ? incident.AcknowledgedAtUtc.Value.ToUniversalTime() : DBNull.Value
            });
            cmd.Parameters.Add(new NpgsqlParameter("resolved_at_utc", NpgsqlDbType.TimestampTz)
            {
                Value = incident.ResolvedAtUtc.HasValue ? incident.ResolvedAtUtc.Value.ToUniversalTime() : DBNull.Value
            });
            cmd.Parameters.Add(new NpgsqlParameter("resolved_by", NpgsqlDbType.Text)
            {
                Value = string.IsNullOrWhiteSpace(incident.ResolvedBy) ? DBNull.Value : incident.ResolvedBy.Trim()
            });
            cmd.Parameters.Add(new NpgsqlParameter("sla_breach_escalated", NpgsqlDbType.Boolean) { Value = incident.SlaBreachEscalated });
            cmd.Parameters.Add(new NpgsqlParameter("sla_breach_escalated_at_utc", NpgsqlDbType.TimestampTz)
            {
                Value = incident.SlaBreachEscalatedAtUtc.HasValue ? incident.SlaBreachEscalatedAtUtc.Value.ToUniversalTime() : DBNull.Value
            });
            cmd.Parameters.Add(new NpgsqlParameter("sla_breach_notified_at_utc", NpgsqlDbType.TimestampTz)
            {
                Value = incident.SlaBreachNotifiedAtUtc.HasValue ? incident.SlaBreachNotifiedAtUtc.Value.ToUniversalTime() : DBNull.Value
            });
            cmd.Parameters.Add(new NpgsqlParameter("assignment_history_json", NpgsqlDbType.Jsonb)
            {
                Value = AotJson.Serialize(incident.AssignmentHistory ?? Array.Empty<IncidentAssignmentAuditDto>(), JsonOptions)
            });
            cmd.Parameters.Add(new NpgsqlParameter("transition_history_json", NpgsqlDbType.Jsonb)
            {
                Value = AotJson.Serialize(incident.TransitionHistory ?? Array.Empty<IncidentTransitionAuditDto>(), JsonOptions)
            });
            return cmd.ExecuteNonQuery();
        });
    }

    public IncidentSlaBreachClaim? ClaimIncidentSlaBreach(string incidentId, DateTimeOffset nowUtc, TimeSpan lease)
    {
        string trimmed = incidentId.Trim();
        return ExecuteFailClosed("ClaimIncidentSlaBreach", conn =>
        {
            using var cmd = CreateCommand(SqlClaimIncidentSlaBreach, conn);
            cmd.Parameters.Add(new NpgsqlParameter("incident_id", NpgsqlDbType.Uuid) { Value = ToDeterministicUuid(trimmed) });
            cmd.Parameters.Add(new NpgsqlParameter("now_utc", NpgsqlDbType.TimestampTz) { Value = nowUtc.ToUniversalTime() });
            cmd.Parameters.Add(new NpgsqlParameter("stale_before_utc", NpgsqlDbType.TimestampTz) { Value = nowUtc.ToUniversalTime() - lease });
            using var reader = cmd.ExecuteReader();
            return reader.Read()
                ? new IncidentSlaBreachClaim(reader.GetBoolean(0), reader.GetBoolean(1), reader.GetFieldValue<DateTimeOffset>(2))
                : null;
        });
    }

    public IncidentSlaBreachProgress? ReadIncidentSlaBreachProgress(string incidentId)
    {
        string trimmed = incidentId.Trim();
        return ExecuteFailClosed("ReadIncidentSlaBreachProgress", conn =>
        {
            using var cmd = CreateCommand(SqlReadIncidentSlaBreachProgress, conn);
            cmd.Parameters.Add(new NpgsqlParameter("incident_id", NpgsqlDbType.Uuid) { Value = ToDeterministicUuid(trimmed) });
            using var reader = cmd.ExecuteReader();
            if (!reader.Read())
            {
                return null;
            }

            // An escalation flag set without a stored time still counts as escalated.
            DateTimeOffset? escalatedAt = reader.IsDBNull(0) ? null : reader.GetFieldValue<DateTimeOffset>(0);
            if (escalatedAt == null && !reader.IsDBNull(2) && reader.GetBoolean(2))
            {
                escalatedAt = DateTimeOffset.UnixEpoch;
            }

            return new IncidentSlaBreachProgress(
                escalatedAt,
                reader.IsDBNull(1) ? null : reader.GetFieldValue<DateTimeOffset>(1));
        });
    }

    public void ReleaseIncidentSlaBreachClaim(string incidentId, DateTimeOffset? claimedAtUtc)
    {
        if (claimedAtUtc == null)
        {
            return; // not a claim this store issued
        }

        string trimmed = incidentId.Trim();
        ExecuteFailClosed("ReleaseIncidentSlaBreachClaim", conn =>
        {
            using var cmd = CreateCommand(SqlReleaseIncidentSlaBreachClaim, conn);
            cmd.Parameters.Add(new NpgsqlParameter("incident_id", NpgsqlDbType.Uuid) { Value = ToDeterministicUuid(trimmed) });
            cmd.Parameters.Add(new NpgsqlParameter("claimed_at_utc", NpgsqlDbType.TimestampTz) { Value = claimedAtUtc.Value.ToUniversalTime() });
            return cmd.ExecuteNonQuery();
        });
    }

    public bool MarkIncidentSlaBreachProgress(
        string incidentId,
        DateTimeOffset? escalatedAtUtc,
        DateTimeOffset? notifiedAtUtc,
        DateTimeOffset updatedAtUtc)
    {
        string trimmed = incidentId.Trim();
        return ExecuteFailClosed("MarkIncidentSlaBreachProgress", conn =>
        {
            using var cmd = CreateCommand(SqlMarkIncidentSlaBreachProgress, conn);
            cmd.Parameters.Add(new NpgsqlParameter("incident_id", NpgsqlDbType.Uuid) { Value = ToDeterministicUuid(trimmed) });
            cmd.Parameters.Add(new NpgsqlParameter("escalated_at_utc", NpgsqlDbType.TimestampTz)
            {
                Value = escalatedAtUtc.HasValue ? escalatedAtUtc.Value.ToUniversalTime() : DBNull.Value
            });
            cmd.Parameters.Add(new NpgsqlParameter("notified_at_utc", NpgsqlDbType.TimestampTz)
            {
                Value = notifiedAtUtc.HasValue ? notifiedAtUtc.Value.ToUniversalTime() : DBNull.Value
            });
            cmd.Parameters.Add(new NpgsqlParameter("updated_at_utc", NpgsqlDbType.TimestampTz) { Value = updatedAtUtc.ToUniversalTime() });
            return cmd.ExecuteNonQuery() > 0;
        });
    }

    public bool DeleteIncident(string incidentId)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return false;
        }

        string trimmed = incidentId.Trim();
        return ExecuteFailClosed("DeleteIncident", conn =>
        {
            using var cmd = CreateCommand(SqlDeleteIncident, conn);
            cmd.Parameters.Add(new NpgsqlParameter("incident_id", NpgsqlDbType.Uuid) { Value = ToDeterministicUuid(trimmed) });
            cmd.Parameters.Add(new NpgsqlParameter("external_id", NpgsqlDbType.Varchar) { Value = Truncate(trimmed, 64) });
            return cmd.ExecuteNonQuery() > 0;
        });
    }

    // =========================================================================
    // Internal Helpers
    // =========================================================================

    private T ExecuteFailClosed<T>(string operationName, Func<NpgsqlConnection, T> action)
    {
        try
        {
            if (_autoEnsureSchema && !_schemaEnsured)
            {
                EnsureSchemaSync();
            }

            using var conn = _dataSource.OpenConnection();
            return action(conn);
        }
        catch (ControlPlanePersistenceException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "PostgreSQL control-plane operation '{Operation}' failed closed.", operationName);
            throw new ControlPlanePersistenceException(
                $"PostgreSQL control-plane operation '{operationName}' failed. Failing closed.",
                ex);
        }
    }

    private void EnsureSchemaSync()
    {
        if (_schemaEnsured)
        {
            return;
        }

        _schemaGate.Wait();
        try
        {
            if (_schemaEnsured)
            {
                return;
            }

            using var conn = _dataSource.OpenConnection();
            if (_schema != null)
            {
                using var createSchema = CreateCommand($"CREATE SCHEMA IF NOT EXISTS \"{_schema}\";", conn);
                createSchema.ExecuteNonQuery();
            }

            foreach (string statement in SchemaStatements)
            {
                using var cmd = CreateCommand(statement, conn);
                cmd.ExecuteNonQuery();
            }

            _schemaEnsured = true;
            _logger.LogInformation("PostgreSQL control-plane schema verified and ready.");
        }
        catch (Exception ex) when (ex is not ControlPlanePersistenceException)
        {
            _logger.LogError(ex, "PostgreSQL control-plane schema initialization failed.");
            throw new ControlPlanePersistenceException("PostgreSQL control-plane schema initialization failed.", ex);
        }
        finally
        {
            _schemaGate.Release();
        }
    }

    private NpgsqlCommand CreateCommand(string sql, NpgsqlConnection conn) => new(sql, conn)
    {
        CommandTimeout = _commandTimeoutSeconds
    };

    public static Guid ToDeterministicUuid(string value)
    {
        string normalized = (value ?? string.Empty).Trim().ToLowerInvariant();
        if (Guid.TryParse(normalized, out var existing))
        {
            return existing;
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"tum-opensiem:{normalized}"));
        byte[] guidBytes = new byte[16];
        Array.Copy(hash, 0, guidBytes, 0, 16);
        guidBytes[6] = (byte)((guidBytes[6] & 0x0F) | 0x50);
        guidBytes[8] = (byte)((guidBytes[8] & 0x3F) | 0x80);
        return new Guid(guidBytes);
    }

    public static string NormalizeDbRole(string? role)
    {
        if (AdminUserRoles.TryNormalize(role, out string canonical))
        {
            return canonical;
        }

        return (role ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "admin" => AdminUserRoles.Administrator,
            "analyst" => AdminUserRoles.SocAnalyst,
            "auditor" => AdminUserRoles.ComplianceAuditor,
            _ => AdminUserRoles.SocAnalyst
        };
    }

    private static string NormalizeAiProvider(string? provider)
    {
        string normalized = (provider ?? string.Empty).Trim().ToLowerInvariant();
        return AiProviders.Allowed.Contains(normalized) ? normalized : AiProviders.Ollama;
    }

    private static string NormalizeChannelType(string? channelType)
    {
        if (AlertChannelTypes.TryNormalize(channelType, out string canonical))
        {
            return canonical;
        }

        if (string.Equals(channelType?.Trim(), "email", StringComparison.OrdinalIgnoreCase))
        {
            return "email";
        }

        return AlertChannelTypes.Webhook;
    }

    private static string MapRiskScoreToSeverity(int minRiskScore) => minRiskScore switch
    {
        >= 85 => "critical",
        >= 70 => "high",
        >= 40 => "medium",
        _ => "low"
    };

    private static string NormalizeAgentStatus(string? status)
    {
        return (status ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "active" => "active",
            "disconnected" => "disconnected",
            "revoked" => "revoked",
            _ => "pending"
        };
    }

    private static string NormalizeIncidentStatus(string? status)
    {
        return IncidentTaxonomy.TryNormalizeStatus(status, out string normalized)
            ? normalized
            : "open";
    }

    private static string Truncate(string value, int maxLength)
        => value.Length <= maxLength ? value : value[..maxLength];

    private static IReadOnlyList<string> DeserializeStringList(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return Array.Empty<string>();
        }

        try
        {
            return AotJson.Deserialize<List<string>>(json, JsonOptions) ?? new List<string>();
        }
        catch (JsonException)
        {
            return Array.Empty<string>();
        }
    }

    private static IReadOnlyList<IncidentNoteDto> DeserializeNotesList(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return Array.Empty<IncidentNoteDto>();
        }

        try
        {
            return AotJson.Deserialize<List<IncidentNoteDto>>(json, JsonOptions) ?? new List<IncidentNoteDto>();
        }
        catch (JsonException)
        {
            return Array.Empty<IncidentNoteDto>();
        }
    }

    private static IReadOnlyList<IncidentAssignmentAuditDto> DeserializeAssignmentHistory(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return Array.Empty<IncidentAssignmentAuditDto>();
        }

        try
        {
            return AotJson.Deserialize<List<IncidentAssignmentAuditDto>>(json, JsonOptions) ?? new List<IncidentAssignmentAuditDto>();
        }
        catch (JsonException)
        {
            return Array.Empty<IncidentAssignmentAuditDto>();
        }
    }

    private static IReadOnlyList<IncidentTransitionAuditDto> DeserializeTransitionHistory(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return Array.Empty<IncidentTransitionAuditDto>();
        }

        try
        {
            return AotJson.Deserialize<List<IncidentTransitionAuditDto>>(json, JsonOptions) ?? new List<IncidentTransitionAuditDto>();
        }
        catch (JsonException)
        {
            return Array.Empty<IncidentTransitionAuditDto>();
        }
    }

    private NpgsqlConnection OpenStoreConnection()
    {
        if (_autoEnsureSchema && !_schemaEnsured)
        {
            EnsureSchemaSync();
        }
        return _dataSource.OpenConnection();
    }

    public IReadOnlyList<ControlPlaneReportTemplateRecord> LoadReportTemplates()
    {
        return ExecuteFailClosed("LoadReportTemplates", conn =>
        {
            var list = new List<ControlPlaneReportTemplateRecord>();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                SELECT template_id, name, description, audience, font_preset, window_days, document_json::text, is_built_in, created_by, created_at_utc, updated_at_utc
                FROM report_templates
                ORDER BY is_built_in DESC, updated_at_utc DESC;
                """;
            cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(ReadReportTemplate(reader));
            }
            return list;
        });
    }

    internal static ControlPlaneReportTemplateRecord ReadReportTemplate(System.Data.IDataRecord reader) => new()
    {
        TemplateId = reader.GetString(0),
        Name = reader.GetString(1),
        Description = reader.GetString(2),
        Audience = reader.GetString(3),
        FontPreset = reader.GetString(4),
        WindowDays = reader.GetInt32(5),
        DocumentJson = reader.GetString(6),
        IsBuiltIn = reader.GetBoolean(7),
        CreatedBy = reader.GetString(8),
        CreatedAtUtc = new DateTimeOffset(reader.GetDateTime(9), TimeSpan.Zero),
        UpdatedAtUtc = new DateTimeOffset(reader.GetDateTime(10), TimeSpan.Zero)
    };

    public void UpsertReportTemplate(ControlPlaneReportTemplateRecord template)
    {
        ArgumentNullException.ThrowIfNull(template);
        ExecuteFailClosed("UpsertReportTemplate", conn =>
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO report_templates (
                    template_id, name, description, audience, font_preset, window_days, document_json, is_built_in, created_by, created_at_utc, updated_at_utc
                )
                VALUES (
                    @template_id, @name, @description, @audience, @font_preset, @window_days, @document_json, @is_built_in, @created_by, @created_at_utc, @updated_at_utc
                )
                ON CONFLICT (template_id) DO UPDATE SET
                    name = EXCLUDED.name,
                    description = EXCLUDED.description,
                    audience = EXCLUDED.audience,
                    font_preset = EXCLUDED.font_preset,
                    window_days = EXCLUDED.window_days,
                    document_json = EXCLUDED.document_json,
                    updated_at_utc = EXCLUDED.updated_at_utc;
                """;
            cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
            cmd.Parameters.AddWithValue("template_id", template.TemplateId);
            cmd.Parameters.AddWithValue("name", template.Name);
            cmd.Parameters.AddWithValue("description", template.Description);
            cmd.Parameters.AddWithValue("audience", template.Audience);
            cmd.Parameters.AddWithValue("font_preset", template.FontPreset);
            cmd.Parameters.AddWithValue("window_days", template.WindowDays);
            cmd.Parameters.Add(new NpgsqlParameter("document_json", NpgsqlDbType.Jsonb) { Value = template.DocumentJson });
            cmd.Parameters.AddWithValue("is_built_in", template.IsBuiltIn);
            cmd.Parameters.AddWithValue("created_by", template.CreatedBy);
            cmd.Parameters.AddWithValue("created_at_utc", template.CreatedAtUtc);
            cmd.Parameters.AddWithValue("updated_at_utc", template.UpdatedAtUtc);
            return cmd.ExecuteNonQuery();
        });
    }

    public bool DeleteReportTemplate(string templateId)
    {
        return ExecuteFailClosed("DeleteReportTemplate", conn =>
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM report_templates WHERE template_id = @template_id AND is_built_in = FALSE;";
            cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
            cmd.Parameters.AddWithValue("template_id", templateId);
            return cmd.ExecuteNonQuery() > 0;
        });
    }

    public IReadOnlyList<ControlPlaneReportScheduleRecord> LoadReportSchedules()
    {
        return ExecuteFailClosed("LoadReportSchedules", conn =>
        {
            var list = new List<ControlPlaneReportScheduleRecord>();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                SELECT schedule_id, template_id, name, frequency, day_of_week, day_of_month, hour_utc, minute_utc,
                       enabled, delivery_channel, email_recipients::text, s3_prefix, last_run_at_utc, next_run_at_utc,
                       last_status, created_by, created_at_utc, updated_at_utc
                FROM report_schedules
                ORDER BY updated_at_utc DESC;
                """;
            cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(ReadReportSchedule(reader));
            }
            return list;
        });
    }

    internal static ControlPlaneReportScheduleRecord ReadReportSchedule(System.Data.IDataRecord reader)
    {
        string scheduleId = reader.GetString(0);
        string recipientsJson = reader.GetString(10);
        List<string> recipients;
        try
        {
            recipients = AotJson.Deserialize<List<string>>(recipientsJson, JsonOptions)
                ?? throw new ControlPlanePersistenceException(
                    $"Report schedule '{scheduleId}' has a null email_recipients payload.");
        }
        catch (JsonException ex)
        {
            throw new ControlPlanePersistenceException(
                $"Report schedule '{scheduleId}' has an unreadable email_recipients JSON payload.",
                ex);
        }

        return new ControlPlaneReportScheduleRecord
        {
            ScheduleId = scheduleId,
            TemplateId = reader.GetString(1),
            Name = reader.GetString(2),
            Frequency = reader.GetString(3),
            DayOfWeek = reader.IsDBNull(4) ? null : reader.GetInt32(4),
            DayOfMonth = reader.IsDBNull(5) ? null : reader.GetInt32(5),
            HourUtc = reader.GetInt32(6),
            MinuteUtc = reader.GetInt32(7),
            Enabled = reader.GetBoolean(8),
            DeliveryChannel = reader.GetString(9),
            EmailRecipients = recipients,
            S3Prefix = reader.IsDBNull(11) ? null : reader.GetString(11),
            LastRunAtUtc = reader.IsDBNull(12) ? null : new DateTimeOffset(reader.GetDateTime(12), TimeSpan.Zero),
            NextRunAtUtc = reader.IsDBNull(13) ? null : new DateTimeOffset(reader.GetDateTime(13), TimeSpan.Zero),
            LastStatus = reader.IsDBNull(14) ? null : reader.GetString(14),
            CreatedBy = reader.GetString(15),
            CreatedAtUtc = new DateTimeOffset(reader.GetDateTime(16), TimeSpan.Zero),
            UpdatedAtUtc = new DateTimeOffset(reader.GetDateTime(17), TimeSpan.Zero)
        };
    }

    public void UpsertReportSchedule(ControlPlaneReportScheduleRecord schedule)
    {
        ArgumentNullException.ThrowIfNull(schedule);
        ExecuteFailClosed("UpsertReportSchedule", conn =>
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO report_schedules (
                    schedule_id, template_id, name, frequency, day_of_week, day_of_month, hour_utc, minute_utc,
                    enabled, delivery_channel, email_recipients, s3_prefix, last_run_at_utc, next_run_at_utc,
                    last_status, created_by, created_at_utc, updated_at_utc
                )
                VALUES (
                    @schedule_id, @template_id, @name, @frequency, @day_of_week, @day_of_month, @hour_utc, @minute_utc,
                    @enabled, @delivery_channel, @email_recipients, @s3_prefix, @last_run_at_utc, @next_run_at_utc,
                    @last_status, @created_by, @created_at_utc, @updated_at_utc
                )
                ON CONFLICT (schedule_id) DO UPDATE SET
                    template_id = EXCLUDED.template_id,
                    name = EXCLUDED.name,
                    frequency = EXCLUDED.frequency,
                    day_of_week = EXCLUDED.day_of_week,
                    day_of_month = EXCLUDED.day_of_month,
                    hour_utc = EXCLUDED.hour_utc,
                    minute_utc = EXCLUDED.minute_utc,
                    enabled = EXCLUDED.enabled,
                    delivery_channel = EXCLUDED.delivery_channel,
                    email_recipients = EXCLUDED.email_recipients,
                    s3_prefix = EXCLUDED.s3_prefix,
                    last_run_at_utc = EXCLUDED.last_run_at_utc,
                    next_run_at_utc = EXCLUDED.next_run_at_utc,
                    last_status = EXCLUDED.last_status,
                    updated_at_utc = EXCLUDED.updated_at_utc;
                """;
            cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
            cmd.Parameters.AddWithValue("schedule_id", schedule.ScheduleId);
            cmd.Parameters.AddWithValue("template_id", schedule.TemplateId);
            cmd.Parameters.AddWithValue("name", schedule.Name);
            cmd.Parameters.AddWithValue("frequency", schedule.Frequency);
            cmd.Parameters.AddWithValue("day_of_week", (object?)schedule.DayOfWeek ?? DBNull.Value);
            cmd.Parameters.AddWithValue("day_of_month", (object?)schedule.DayOfMonth ?? DBNull.Value);
            cmd.Parameters.AddWithValue("hour_utc", schedule.HourUtc);
            cmd.Parameters.AddWithValue("minute_utc", schedule.MinuteUtc);
            cmd.Parameters.AddWithValue("enabled", schedule.Enabled);
            cmd.Parameters.AddWithValue("delivery_channel", schedule.DeliveryChannel);
            cmd.Parameters.Add(new NpgsqlParameter("email_recipients", NpgsqlDbType.Jsonb)
            {
                Value = AotJson.Serialize(schedule.EmailRecipients ?? new List<string>(), JsonOptions)
            });
            cmd.Parameters.AddWithValue("s3_prefix", (object?)schedule.S3Prefix ?? DBNull.Value);
            cmd.Parameters.AddWithValue("last_run_at_utc", (object?)schedule.LastRunAtUtc ?? DBNull.Value);
            cmd.Parameters.AddWithValue("next_run_at_utc", (object?)schedule.NextRunAtUtc ?? DBNull.Value);
            cmd.Parameters.AddWithValue("last_status", (object?)schedule.LastStatus ?? DBNull.Value);
            cmd.Parameters.AddWithValue("created_by", schedule.CreatedBy);
            cmd.Parameters.AddWithValue("created_at_utc", schedule.CreatedAtUtc);
            cmd.Parameters.AddWithValue("updated_at_utc", schedule.UpdatedAtUtc);
            return cmd.ExecuteNonQuery();
        });
    }

    public bool DeleteReportSchedule(string scheduleId)
    {
        return ExecuteFailClosed("DeleteReportSchedule", conn =>
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM report_schedules WHERE schedule_id = @schedule_id;";
            cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
            cmd.Parameters.AddWithValue("schedule_id", scheduleId);
            return cmd.ExecuteNonQuery() > 0;
        });
    }

    public void UpsertReportDeliveryRun(ControlPlaneReportDeliveryRunRecord run)
    {
        ArgumentNullException.ThrowIfNull(run);
        ExecuteFailClosed("UpsertReportDeliveryRun", conn =>
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO report_delivery_runs (
                    run_id, schedule_id, template_id, delivery_channel, status, summary, artifact_location, triggered_by, executed_at_utc
                )
                VALUES (
                    @run_id, @schedule_id, @template_id, @delivery_channel, @status, @summary, @artifact_location, @triggered_by, @executed_at_utc
                )
                ON CONFLICT (run_id) DO UPDATE SET
                    status = EXCLUDED.status,
                    summary = EXCLUDED.summary,
                    artifact_location = EXCLUDED.artifact_location,
                    executed_at_utc = EXCLUDED.executed_at_utc;
                """;
            cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
            cmd.Parameters.AddWithValue("run_id", run.RunId);
            cmd.Parameters.AddWithValue("schedule_id", run.ScheduleId);
            cmd.Parameters.AddWithValue("template_id", run.TemplateId);
            cmd.Parameters.AddWithValue("delivery_channel", run.DeliveryChannel);
            cmd.Parameters.AddWithValue("status", run.Status);
            cmd.Parameters.AddWithValue("summary", run.Summary);
            cmd.Parameters.AddWithValue("artifact_location", (object?)run.ArtifactLocation ?? DBNull.Value);
            cmd.Parameters.AddWithValue("triggered_by", run.TriggeredBy);
            cmd.Parameters.AddWithValue("executed_at_utc", run.ExecutedAtUtc);
            return cmd.ExecuteNonQuery();
        });
    }

    public IReadOnlyList<ControlPlaneReportDeliveryRunRecord> LoadRecentReportDeliveryRuns(int limit = 50)
    {
        int bounded = Math.Clamp(limit, 1, 200);
        return ExecuteFailClosed("LoadRecentReportDeliveryRuns", conn =>
        {
            var list = new List<ControlPlaneReportDeliveryRunRecord>();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                SELECT run_id, schedule_id, template_id, delivery_channel, status, summary, artifact_location, triggered_by, executed_at_utc
                FROM report_delivery_runs
                ORDER BY executed_at_utc DESC
                LIMIT @limit;
                """;
            cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
            cmd.Parameters.AddWithValue("limit", bounded);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(ReadReportDeliveryRun(reader));
            }
            return list;
        });
    }

    internal static ControlPlaneReportDeliveryRunRecord ReadReportDeliveryRun(System.Data.IDataRecord reader) => new()
    {
        RunId = reader.GetString(0),
        ScheduleId = reader.GetString(1),
        TemplateId = reader.GetString(2),
        DeliveryChannel = reader.GetString(3),
        Status = reader.GetString(4),
        Summary = reader.GetString(5),
        ArtifactLocation = reader.IsDBNull(6) ? null : reader.GetString(6),
        TriggeredBy = reader.GetString(7),
        ExecutedAtUtc = new DateTimeOffset(reader.GetDateTime(8), TimeSpan.Zero)
    };

    public void Dispose()
    {
        _dataSource.Dispose();
        _schemaGate.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        await _dataSource.DisposeAsync().ConfigureAwait(false);
        _schemaGate.Dispose();
    }
}
