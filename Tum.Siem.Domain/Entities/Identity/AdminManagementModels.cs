// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Domain.Entities.Identity;

/// <summary>
/// Canonical RBAC roles supported by TUM-OpenSIEM user management.
/// </summary>
public static class AdminUserRoles
{
    public const string Administrator = "Administrator";
    public const string SocAnalyst = "SOCAnalyst";
    public const string ComplianceAuditor = "ComplianceAuditor";

    private static readonly Dictionary<string, string> CanonicalMap = new(StringComparer.OrdinalIgnoreCase)
    {
        [Administrator] = Administrator,
        [SocAnalyst] = SocAnalyst,
        [ComplianceAuditor] = ComplianceAuditor
    };

    public static bool TryNormalize(string? role, out string canonicalRole)
    {
        if (string.IsNullOrWhiteSpace(role))
        {
            canonicalRole = string.Empty;
            return false;
        }

        return CanonicalMap.TryGetValue(role.Trim(), out canonicalRole!);
    }
}

/// <summary>
/// Compact reference to an RBAC permission group a user belongs to.
/// </summary>
public sealed record UserGroupRefDto
{
    public string GroupId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
}

/// <summary>
/// Sanitized user account representation returned by administration endpoints.
/// Never contains passwords, salts, or password hashes.
/// </summary>
public sealed record ManagedUserDto
{
    public string Username { get; init; } = string.Empty;
    public string FullName { get; init; } = string.Empty;
    public string Role { get; init; } = string.Empty;
    public string Department { get; init; } = string.Empty;
    public string TenantId { get; init; } = TenantIds.Default;
    public bool IsActive { get; init; } = true;
    public IReadOnlyList<string> Permissions { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> DirectPermissions { get; init; } = Array.Empty<string>();
    public IReadOnlyList<UserGroupRefDto> Groups { get; init; } = Array.Empty<UserGroupRefDto>();
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }

    /// <summary>
    /// Immutable identity of this account incarnation: a username that is deleted and recreated gets a new value, so
    /// tokens bound to it cannot authenticate the replacement. Derived from the creation instant at microsecond
    /// precision (what every user store round-trips), so it needs no extra column.
    /// </summary>
    public string AccountId { get; init; } = string.Empty;
}

/// <summary>
/// Admin request payload for creating a new user account.
/// </summary>
public sealed record CreateUserRequest
{
    public string Username { get; init; } = string.Empty;
    public string Password { get; init; } = string.Empty;
    public string FullName { get; init; } = string.Empty;
    public string Role { get; init; } = AdminUserRoles.SocAnalyst;
    public string Department { get; init; } = string.Empty;

    /// <summary>Only default-tenant admins may set another tenant; others always create in their own tenant.</summary>
    public string? TenantId { get; init; }
    public bool IsActive { get; init; } = true;
    public IReadOnlyList<string>? Permissions { get; init; }
    public IReadOnlyList<string>? GroupIds { get; init; }
}

/// <summary>
/// Admin request payload for updating an existing user's profile, role, active state, permissions, or password.
/// </summary>
public sealed record UpdateUserRequest
{
    public string? FullName { get; init; }
    public string? Role { get; init; }
    public string? Department { get; init; }
    public bool? IsActive { get; init; }
    public string? NewPassword { get; init; }
    public string? Password { get; init; }
    public IReadOnlyList<string>? Permissions { get; init; }
    public IReadOnlyList<string>? GroupIds { get; init; }
}

/// <summary>
/// Group-based RBAC definition containing assigned granular permissions and member usernames.
/// </summary>
public sealed record PermissionGroupDto
{
    public string GroupId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public IReadOnlyList<string> Permissions { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> MemberUsernames { get; init; } = Array.Empty<string>();
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

/// <summary>
/// Admin request payload for creating or updating an RBAC permission group.
/// </summary>
public sealed record UpsertPermissionGroupRequest
{
    public string? GroupId { get; init; }
    public string Name { get; init; } = string.Empty;
    public string? Description { get; init; }
    public IReadOnlyList<string> Permissions { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string>? MemberUsernames { get; init; }
}

/// <summary>
/// Response payload returned after deleting an RBAC permission group.
/// </summary>
public sealed record DeletePermissionGroupResponse
{
    public bool Deleted { get; init; }
    public string GroupId { get; init; } = string.Empty;
}

/// <summary>
/// Serializable metadata for a single granular RBAC permission.
/// </summary>
public sealed record PermissionDefinitionDto
{
    public string Code { get; init; } = string.Empty;
    public string Module { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public IReadOnlyList<string> DefaultRoles { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Complete permission catalog and default role templates returned by GET /api/users/permissions.
/// </summary>
public sealed record PermissionCatalogResponse
{
    public IReadOnlyList<PermissionDefinitionDto> Permissions { get; init; } = Array.Empty<PermissionDefinitionDto>();
    public IReadOnlyDictionary<string, IReadOnlyList<string>> RoleTemplates { get; init; } = new Dictionary<string, IReadOnlyList<string>>();
}

/// <summary>
/// Response payload returned after deleting a user account.
/// </summary>
public sealed record DeleteUserResponse
{
    public bool Deleted { get; init; }
    public string Username { get; init; } = string.Empty;
}

/// <summary>
/// Supported outbound alert notification channel types.
/// </summary>
public static class AlertChannelTypes
{
    public const string Discord = "discord";
    public const string Slack = "slack";
    public const string Webhook = "webhook";
    public const string Teams = "teams";
    public const string Email = "email";

    private static readonly HashSet<string> AllowedSet = new(StringComparer.OrdinalIgnoreCase)
    {
        Discord,
        Slack,
        Webhook,
        Teams,
        Email
    };

    public static bool TryNormalize(string? type, out string canonicalType)
    {
        if (string.IsNullOrWhiteSpace(type))
        {
            canonicalType = string.Empty;
            return false;
        }

        string trimmed = type.Trim().ToLowerInvariant();
        if (trimmed is "msteams" or "microsoftteams" or "ms-teams")
        {
            canonicalType = Teams;
            return true;
        }

        if (trimmed is "smtp")
        {
            canonicalType = Email;
            return true;
        }

        if (AllowedSet.Contains(trimmed))
        {
            canonicalType = trimmed;
            return true;
        }

        canonicalType = string.Empty;
        return false;
    }
}

/// <summary>
/// Sanitized alert notification channel view model with masked webhook endpoint URL.
/// </summary>
public sealed record AlertChannelDto
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Type { get; set; } = AlertChannelTypes.Webhook;
    public string EndpointUrlMasked { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public int MinRiskScore { get; set; } = 70;
    public IReadOnlyList<string> SeverityFilter { get; set; } = Array.Empty<string>();
    public IReadOnlyList<string> RuleTagFilter { get; set; } = Array.Empty<string>();
    public bool HasSigningSecret { get; set; }
    public string? SmtpHost { get; set; }
    public int? SmtpPort { get; set; }
    public bool SmtpUseTls { get; set; } = true;
    public string? SmtpFromAddress { get; set; }
    public IReadOnlyList<string> SmtpToAddresses { get; set; } = Array.Empty<string>();
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
    public DateTimeOffset? LastTestedAtUtc { get; set; }
    public bool? LastTestSucceeded { get; set; }
}

/// <summary>
/// Admin request payload for adding a new outbound alert notification channel.
/// </summary>
public sealed record CreateAlertChannelRequest
{
    public string Name { get; set; } = string.Empty;
    public string Type { get; set; } = AlertChannelTypes.Webhook;
    public string EndpointUrl { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public int MinRiskScore { get; set; } = 70;
    public IReadOnlyList<string>? SeverityFilter { get; set; }
    public IReadOnlyList<string>? RuleTagFilter { get; set; }
    public string? SigningSecret { get; set; }
    public string? SmtpHost { get; set; }
    public int? SmtpPort { get; set; }
    public bool? SmtpUseTls { get; set; }
    public string? SmtpUsername { get; set; }
    public string? SmtpPassword { get; set; }
    public string? SmtpFromAddress { get; set; }
    public IReadOnlyList<string>? SmtpToAddresses { get; set; }
}

/// <summary>
/// Admin request payload for updating an existing alert notification channel.
/// </summary>
public sealed record UpdateAlertChannelRequest
{
    public string? Name { get; set; }
    public string? Type { get; set; }
    public string? EndpointUrl { get; set; }
    public bool? Enabled { get; set; }
    public int? MinRiskScore { get; set; }
    public IReadOnlyList<string>? SeverityFilter { get; set; }
    public IReadOnlyList<string>? RuleTagFilter { get; set; }
    public string? SigningSecret { get; set; }
    public string? SmtpHost { get; set; }
    public int? SmtpPort { get; set; }
    public bool? SmtpUseTls { get; set; }
    public string? SmtpUsername { get; set; }
    public string? SmtpPassword { get; set; }
    public string? SmtpFromAddress { get; set; }
    public IReadOnlyList<string>? SmtpToAddresses { get; set; }
}

/// <summary>
/// Result of a live HTTP connectivity test against a configured alert channel.
/// </summary>
public sealed record AlertChannelTestResponse
{
    public bool Success { get; init; }
    public int? StatusCode { get; init; }
    public long LatencyMs { get; init; }
    public string Message { get; init; } = string.Empty;
    public DateTimeOffset TestedAtUtc { get; init; }
}

/// <summary>
/// Response payload returned after deleting an alert notification channel.
/// </summary>
public sealed record DeleteAlertChannelResponse
{
    public bool Deleted { get; init; }
    public string Id { get; init; } = string.Empty;
}

/// <summary>
/// Runtime SIEM system settings returned by GET/PUT /api/settings/system.
/// </summary>
public sealed record SystemSettingsDto
{
    public string ApplicationName { get; init; } = string.Empty;
    public string Environment { get; init; } = string.Empty;
    public double AlertRiskThreshold { get; init; } = 70.0;
    public bool EnableAutoPiiMasking { get; init; } = true;
    public bool EnableThreatDetection { get; init; } = true;
    public bool EnableMerkleChaining { get; init; } = true;
    public int WormRetentionDays { get; init; } = 90;
    public string RetentionPolicyName { get; init; } = "Global Default";
    public int AdvisoryMinRetentionDays { get; init; } = 90;
    public int MaxWormRetentionDays { get; init; } = 3650;
    public bool EnforcePolicyFloor { get; init; }
    public int HotSearchRetentionDays { get; init; } = 90;
    public int OtTelemetryRetentionDays { get; init; } = 90;
    public string? RetentionWarning { get; init; }
    public double? DiskUsagePercent { get; init; }
    public string? DiskWatermarkAlert { get; init; }
    public double? EstimatedDaysRemaining { get; init; }
    public string? ClockSkewWarning { get; init; }
    public string LedgerCalendarBasis { get; init; } = "Gregorian UTC (tumlog_yyyyMMdd.jsonl)";
    public string NtpServerHost { get; init; } = "pool.ntp.org";
    public string DefenseMode { get; init; } = nameof(ThreatDefenseMode.AuditOnly);
    public string DisplayCalendar { get; init; } = Configuration.DisplayCalendarSystems.DefaultCalendar;
    public string DisplayTimeZone { get; init; } = Configuration.DisplayCalendarSystems.DefaultTimeZone;
    public IReadOnlyList<string> CorsOrigins { get; init; } = Array.Empty<string>();
    public DateTimeOffset? UpdatedAtUtc { get; init; }
}

/// <summary>
/// Admin request payload for updating and persisting runtime SIEM system settings.
/// </summary>
public sealed record UpdateSystemSettingsRequest
{
    public string? ApplicationName { get; init; }
    public string? Environment { get; init; }
    public double? AlertRiskThreshold { get; init; }
    public bool? EnableAutoPiiMasking { get; init; }
    public bool? EnableThreatDetection { get; init; }
    public bool? EnableMerkleChaining { get; init; }
    public int? WormRetentionDays { get; init; }
    public string? RetentionPolicyName { get; init; }
    public int? AdvisoryMinRetentionDays { get; init; }
    public int? MaxWormRetentionDays { get; init; }
    public bool? EnforcePolicyFloor { get; init; }
    public bool ConfirmRetentionShortening { get; init; }
    /// <summary>Optional: the from/to retention the operator confirmed. If sent and stale, the update is refused (409).</summary>
    public int? ConfirmedFromRetentionDays { get; init; }
    public int? ConfirmedToRetentionDays { get; init; }
    public string? NtpServerHost { get; init; }
    public string? DefenseMode { get; init; }
    public string? DisplayCalendar { get; init; }
    public string? DisplayTimeZone { get; init; }
    public string[]? CorsOrigins { get; init; }
}
