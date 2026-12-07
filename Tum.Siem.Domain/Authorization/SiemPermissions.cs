// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Domain.Authorization;

/// <summary>
/// Metadata describing a canonical granular RBAC permission.
/// </summary>
public sealed record PermissionDefinition(
    string Code,
    string Module,
    string Label,
    string Description,
    IReadOnlyList<string> DefaultRoles);

/// <summary>
/// Canonical 39-permission granular RBAC catalog, claim type, default role templates,
/// and strict fail-closed permission validation utilities.
/// </summary>
public static class SiemPermissions
{
    public const string ClaimType = "permission";

    public const string RadarRead = "radar:read";
    public const string LogsRead = "logs:read";
    public const string LogsIngest = "logs:ingest";
    public const string IncidentsRead = "incidents:read";
    public const string IncidentsWrite = "incidents:write";
    public const string IncidentsDelete = "incidents:delete";
    public const string RulesRead = "rules:read";
    public const string RulesWrite = "rules:write";
    public const string RulesDelete = "rules:delete";
    public const string PurpleOperate = "purple:operate";
    public const string DecodersRead = "decoders:read";
    public const string PostureRead = "posture:read";
    public const string PostureScan = "posture:scan";
    public const string AgentsRead = "agents:read";
    public const string AgentsManage = "agents:manage";
    public const string AgentsDelete = "agents:delete";
    public const string AiAnalyze = "ai:analyze";
    public const string AiConfigure = "ai:configure";
    public const string HuntingRun = "hunting:run";
    public const string OtRead = "ot:read";
    public const string OtManage = "ot:manage";
    public const string ComplianceRead = "compliance:read";
    public const string ComplianceWrite = "compliance:write";
    public const string AuditRead = "audit:read";
    public const string AuditExport = "audit:export";
    public const string IntegrationsRead = "integrations:read";
    public const string IntegrationsOperate = "integrations:operate";
    public const string DeploymentRead = "deployment:read";
    public const string InfraOperate = "infra:operate";
    public const string UsersRead = "users:read";
    public const string UsersManage = "users:manage";
    public const string UsersDelete = "users:delete";
    public const string GroupsManage = "groups:manage";
    public const string AlertsRead = "alerts:read";
    public const string AlertsManage = "alerts:manage";
    public const string AlertsDelete = "alerts:delete";
    public const string SettingsRead = "settings:read";
    public const string SettingsManage = "settings:manage";
    public const string OidcManage = "oidc:manage";

    private static readonly string[] AllThreeRoles =
    [
        AdminUserRoles.Administrator,
        AdminUserRoles.SocAnalyst,
        AdminUserRoles.ComplianceAuditor
    ];

    private static readonly string[] AdminAndAnalystRoles =
    [
        AdminUserRoles.Administrator,
        AdminUserRoles.SocAnalyst
    ];

    private static readonly string[] AdminAndAuditorRoles =
    [
        AdminUserRoles.Administrator,
        AdminUserRoles.ComplianceAuditor
    ];

    private static readonly string[] AdminOnlyRoles =
    [
        AdminUserRoles.Administrator
    ];

    public static IReadOnlyList<PermissionDefinition> Catalog { get; } =
    [
        new(RadarRead, "Radar & Graph", "View Threat Radar & Attack Graph",
            "Read real-time dashboard metrics, threat radar summaries, and correlated attack graphs.", AllThreeRoles),
        new(LogsRead, "Log Explorer", "Query & Inspect Logs",
            "Query tamper-proof logs, view live feeds, inspect dataset catalogs, and verify cryptographic receipts.", AllThreeRoles),
        new(LogsIngest, "Log Ingestion", "Ingest Telemetry & Datasets",
            "Ingest telemetry events, decoded raw log batches, digital receipts, and sample datasets.", AdminAndAnalystRoles),
        new(IncidentsRead, "Incidents", "View Security Incidents",
            "List and inspect security incidents, triage timelines, and findings.", AllThreeRoles),
        new(IncidentsWrite, "Incidents", "Create & Triage Incidents",
            "Create new security incident cases, update status/assignee, and append triage notes.", AdminAndAnalystRoles),
        new(IncidentsDelete, "Incidents", "Delete Security Incidents",
            "Permanently delete security incident records.", AdminOnlyRoles),
        new(RulesRead, "Detection Rules", "View & Sandbox-Test Sigma Rules",
            "Inspect loaded Sigma detection rules and run ephemeral sandbox rule evaluations.", AllThreeRoles),
        new(RulesWrite, "Detection Rules", "Create, Upload & Toggle Sigma Rules",
            "Register, upload, or toggle active state of Sigma detection rules.", AdminOnlyRoles),
        new(RulesDelete, "Detection Rules", "Delete Sigma Rules",
            "Permanently delete Sigma detection rules from the rule store.", AdminOnlyRoles),
        new(PurpleOperate, "Detection Rules", "Enable AI & Purple-Synthesized Rules",
            "Enable Sigma rules staged disabled by the AI gate or purple-team synthesis (DoA Level 2 approval; audited).", AdminOnlyRoles),
        new(DecodersRead, "Log Decoders", "Inspect & Dry-Run Log Decoders",
            "View registered log decoders and run dry-run log parsing with PII preview.", AdminAndAnalystRoles),
        new(PostureRead, "Posture & CVE", "View SCA Posture Baselines",
            "Evaluate live Security Configuration Assessment (SCA) posture controls.", AllThreeRoles),
        new(PostureScan, "Posture & CVE", "Run Live CVE Vulnerability Scans",
            "Correlate software package inventories against live OSV.dev vulnerability feeds.", AdminAndAnalystRoles),
        new(AgentsRead, "Endpoint Agents", "View Endpoint Agents & FIM Telemetry",
            "View enrolled endpoint agent fleet status, passive FIM status, and tampering alerts.", AdminAndAnalystRoles),
        new(AgentsManage, "Endpoint Agents", "Enroll, Group & Baseline Endpoint Agents",
            "Enroll endpoint agents, manage agent groups, submit FIM traces, and set binary baselines.", AdminOnlyRoles),
        new(AgentsDelete, "Endpoint Agents", "Revoke & Delete Endpoint Agents",
            "Revoke agent credentials and remove endpoint agent registrations.", AdminOnlyRoles),
        new(AiAnalyze, "AI Analyzer", "Run AI Threat Analysis",
            "View masked AI provider status and invoke AI-assisted threat triage.", AdminAndAnalystRoles),
        new(HuntingRun, "Threat Hunting", "Run & Review Autonomous Hunts",
            "Run the built-in hunt hypotheses (H1 upload-then-egress, H2 outage + auth burst) and review the hunt run audit trail.", AdminAndAnalystRoles),
        new(OtRead, "OT Hygiene & Drift", "View OT Baselines & Alerts",
            "View deterministic OT drift baselines (learning/active) and OT hygiene alerts (unauthorized writes, off-shift setpoints, drift).", AdminAndAnalystRoles),
        new(OtManage, "OT Hygiene & Drift", "Reset OT Baselines",
            "Reset a device's drift baselines after maintenance or recalibration so it relearns.", AdminOnlyRoles),
        new(AiConfigure, "AI Analyzer", "Configure & Test AI Providers",
            "Configure BYOM AI provider settings, credentials, and run live connectivity tests.", AdminOnlyRoles),
        new(ComplianceRead, "Compliance", "View Compliance, PDPA & WORM Verification",
            "Inspect compliance policies, multi-framework scorecards, PDPA redaction, and verify WORM chains.", AllThreeRoles),
        new(ComplianceWrite, "Compliance", "Modify Compliance & PDPA Policies",
            "Modify WORM retention policies, auto-PII masking controls, and PDPA rule toggles.", AdminOnlyRoles),
        new(AuditRead, "Compliance", "Read Web Usage Audit Logs",
            "Inspect hash-chained web activity audit logs, login events, and OWASP forensic details.", AdminAndAuditorRoles),
        new(AuditExport, "Compliance", "Export Web Usage Audit Logs",
            "Download CSV and JSON forensic exports of the web activity audit trail.", AdminAndAuditorRoles),
        new(IntegrationsRead, "Cloud & Docker", "View Cloud & Docker Connectors",
            "Inspect configured Docker Engine, GitHub, Microsoft Graph, AWS CloudTrail, and GCP collectors.", AdminOnlyRoles),
        new(IntegrationsOperate, "Cloud & Docker", "Configure, Test & Sync Connectors",
            "Configure endpoints/tokens, test connectivity, and ingest cloud/container audit events into WORM.", AdminOnlyRoles),
        new(DeploymentRead, "Deployment & Infra", "View Deployment Presets, Nodes & Governor",
            "Generate/download deployment manifests, view cluster host metrics, and inspect sampling governor telemetry.", AdminOnlyRoles),
        new(InfraOperate, "Deployment & Infra", "Operate Infrastructure, Governor & Data Purge",
            "Register nodes, execute host orchestration commands/scaling, configure sampling governor, and purge datasets.", AdminOnlyRoles),
        new(UsersRead, "Administration", "View Users, Roles & Permission Groups",
            "Read SIEM operator accounts, effective permission matrices, and RBAC group directories.", AdminOnlyRoles),
        new(UsersManage, "Administration", "Create & Edit Users",
            "Create operator accounts, edit profiles/roles, toggle active status, reset passwords, and set direct permissions.", AdminOnlyRoles),
        new(UsersDelete, "Administration", "Delete User Accounts",
            "Permanently delete operator user accounts.", AdminOnlyRoles),
        new(GroupsManage, "Administration", "Manage Permission Groups & Memberships",
            "Create, update, add/remove members, customize group permission matrices, and delete RBAC groups.", AdminOnlyRoles),
        new(AlertsRead, "Administration", "View Outbound Alert Channels",
            "Inspect configured Discord, Slack, and webhook notification channels (masked endpoints).", AdminOnlyRoles),
        new(AlertsManage, "Administration", "Create, Edit & Test Alert Channels",
            "Create, update, toggle, and run live connectivity tests on outbound alert channels.", AdminOnlyRoles),
        new(AlertsDelete, "Administration", "Delete Outbound Alert Channels",
            "Permanently delete outbound alert notification channels.", AdminOnlyRoles),
        new(SettingsRead, "Administration", "View System Settings",
            "Inspect runtime SIEM engine parameters, defense mode, and retention settings.", AdminOnlyRoles),
        new(SettingsManage, "Administration", "Modify System Settings",
            "Persist runtime SIEM engine configuration, defense mode, retention thresholds, and CORS origins.", AdminOnlyRoles),
        new(OidcManage, "Administration", "Configure OAuth 2.0 / OIDC SSO",
            "Configure External IdP endpoints (Google, Microsoft, GitHub, Keycloak) and test OIDC discovery.", AdminOnlyRoles)
    ];

    public static IReadOnlyList<string> AllCodes { get; } = Catalog
        .Select(d => d.Code)
        .ToArray();

    private static readonly Dictionary<string, int> CanonicalOrder = Catalog
        .Select((def, index) => (def.Code, index))
        .ToDictionary(x => x.Code, x => x.index, StringComparer.OrdinalIgnoreCase);

    private static readonly Dictionary<string, string> CanonicalCodeMap = Catalog
        .ToDictionary(d => d.Code, d => d.Code, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyDictionary<string, IReadOnlyList<string>> RoleTemplates { get; } =
        new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
        {
            [AdminUserRoles.Administrator] = BuildRoleTemplate(AdminUserRoles.Administrator),
            [AdminUserRoles.SocAnalyst] = BuildRoleTemplate(AdminUserRoles.SocAnalyst),
            [AdminUserRoles.ComplianceAuditor] = BuildRoleTemplate(AdminUserRoles.ComplianceAuditor)
        };

    private static string[] BuildRoleTemplate(string role) =>
        Catalog
            .Where(d => d.DefaultRoles.Contains(role, StringComparer.OrdinalIgnoreCase))
            .Select(d => d.Code)
            .ToArray();

    public static bool IsValidPermission(string? code)
        => !string.IsNullOrWhiteSpace(code) && CanonicalCodeMap.ContainsKey(code.Trim());

    public static IReadOnlyList<string> GetDefaultPermissionsForRole(string? role)
    {
        if (AdminUserRoles.TryNormalize(role, out string canonicalRole) &&
            RoleTemplates.TryGetValue(canonicalRole, out var template))
        {
            return template;
        }

        return RoleTemplates[AdminUserRoles.SocAnalyst];
    }

    /// <summary>
    /// Validates and canonicalizes a list of permission codes, failing closed if any code is unknown or empty.
    /// </summary>
    public static bool TryNormalizePermissions(
        IEnumerable<string>? permissions,
        out IReadOnlyList<string> normalized,
        out IReadOnlyList<string> invalidCodes)
    {
        var validSet = new HashSet<string>(StringComparer.Ordinal);
        var invalidList = new List<string>();

        if (permissions != null)
        {
            foreach (string raw in permissions)
            {
                if (string.IsNullOrWhiteSpace(raw))
                {
                    invalidList.Add(raw ?? string.Empty);
                    continue;
                }

                string trimmed = raw.Trim();
                if (CanonicalCodeMap.TryGetValue(trimmed, out string? canonical))
                {
                    validSet.Add(canonical);
                }
                else
                {
                    invalidList.Add(trimmed);
                }
            }
        }

        if (invalidList.Count > 0)
        {
            normalized = Array.Empty<string>();
            invalidCodes = invalidList.Distinct(StringComparer.Ordinal).ToArray();
            return false;
        }

        normalized = validSet
            .OrderBy(c => CanonicalOrder[c])
            .ToArray();
        invalidCodes = Array.Empty<string>();
        return true;
    }

    /// <summary>Version of the role templates; records written before it get the one-time upgrade.</summary>
    public const int TemplateVersion = 4;

    /// <summary>Codes each template version added (release 2.0 is version 2). A record saved at version v is upgraded
    /// with the codes of every later version, once.</summary>
    private static readonly (int Version, string[] Codes)[] AddedByTemplateVersion =
    [
        (3, [HuntingRun, OtRead, OtManage]),
        (4, [PurpleOperate]),
    ];

    private static readonly HashSet<string> Legacy22AdminCodes = new(new[]
    {
        RadarRead, LogsRead, LogsIngest, IncidentsRead, IncidentsWrite,
        RulesRead, RulesWrite, DecodersRead, PostureRead, PostureScan,
        AgentsRead, AgentsManage, AiAnalyze, AiConfigure, ComplianceRead,
        ComplianceWrite, AuditRead, AuditExport, IntegrationsRead, IntegrationsOperate,
        DeploymentRead, UsersManage
    }, StringComparer.Ordinal);

    /// <summary>
    /// Resolves effective permissions for a user record.
    /// Legacy persisted records without explicit current schema provenance (<paramref name="allowLegacyMigration"/> = true)
    /// holding the exact legacy 22-code preset are promoted to the current Administrator template.
    /// </summary>
    public static IReadOnlyList<string> ResolveEffectivePermissions(
        string? role,
        IReadOnlyList<string>? storedPermissions,
        bool allowLegacyMigration = false,
        bool promotePreviousTemplate = false,
        int savedTemplateVersion = 2)
    {
        if (storedPermissions == null || storedPermissions.Count == 0)
        {
            return GetDefaultPermissionsForRole(role);
        }

        var validSet = new HashSet<string>(StringComparer.Ordinal);
        foreach (string raw in storedPermissions)
        {
            if (!string.IsNullOrWhiteSpace(raw) &&
                CanonicalCodeMap.TryGetValue(raw.Trim(), out string? canonical))
            {
                validSet.Add(canonical);
            }
        }

        if (validSet.Count == 0)
        {
            return GetDefaultPermissionsForRole(role);
        }

        // One-time upgrade, only for records written before the new codes existed (the caller decides from the record's
        // provenance): a list that is exactly the previous template (today's minus the codes added since) is the
        // template, so it gains the new codes. A list saved by this release is never promoted, so an administrator's
        // revocation of a new code survives reloads; any other list is a custom grant and is kept as it is.
        if (promotePreviousTemplate)
        {
            var template = GetDefaultPermissionsForRole(role);
            var addedSince = AddedByTemplateVersion.Where(a => a.Version > savedTemplateVersion).SelectMany(a => a.Codes).ToHashSet(StringComparer.Ordinal);
            var previousTemplate = template.Where(c => !addedSince.Contains(c)).ToHashSet(StringComparer.Ordinal);
            if (previousTemplate.Count < template.Count && validSet.SetEquals(previousTemplate))
            {
                return template;
            }
        }

        // Seamless schema migration: only for legacy persisted records (never newly created accounts)
        // holding the EXACT legacy 22-code preset from before CRUD+Action split.
        // Explicit set equality prevents escalating custom/restricted administrator sets (Sourcery CR-08).
        if (allowLegacyMigration &&
            string.Equals(role, AdminUserRoles.Administrator, StringComparison.OrdinalIgnoreCase) &&
            !validSet.Contains(UsersRead) &&
            !validSet.Contains(GroupsManage) &&
            validSet.SetEquals(Legacy22AdminCodes))
        {
            return GetDefaultPermissionsForRole(AdminUserRoles.Administrator);
        }

        return validSet
            .OrderBy(c => CanonicalOrder[c])
            .ToArray();
    }

    public static PermissionCatalogResponse BuildCatalogResponse() => new()
    {
        Permissions = Catalog
            .Select(d => new PermissionDefinitionDto
            {
                Code = d.Code,
                Module = d.Module,
                Label = d.Label,
                Description = d.Description,
                DefaultRoles = d.DefaultRoles
            })
            .ToArray(),
        RoleTemplates = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
        {
            [AdminUserRoles.Administrator] = RoleTemplates[AdminUserRoles.Administrator],
            [AdminUserRoles.SocAnalyst] = RoleTemplates[AdminUserRoles.SocAnalyst],
            [AdminUserRoles.ComplianceAuditor] = RoleTemplates[AdminUserRoles.ComplianceAuditor]
        }
    };
}
