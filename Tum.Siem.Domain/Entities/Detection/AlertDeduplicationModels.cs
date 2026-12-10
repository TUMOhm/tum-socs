// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Domain.Entities.Detection;

/// <summary>
/// Configurable per-tenant time-window alert deduplication and grouping policy.
/// </summary>
public sealed record AlertDeduplicationPolicyDto
{
    public bool Enabled { get; set; } = true;
    public int WindowSeconds { get; set; } = 300;
    public int MaxOccurrencesPerGroup { get; set; } = 10_000;
    public int MaxActiveGroups { get; set; } = 10_000;
    public bool GroupByRule { get; set; } = true;
    public bool GroupBySourceIp { get; set; } = true;
    public bool GroupByTargetHost { get; set; } = true;
    public DateTimeOffset UpdatedAtUtc { get; set; }
    public string? UpdatedBy { get; set; }
}

/// <summary>
/// Request payload to update a tenant's alert deduplication policy.
/// </summary>
public sealed record UpdateAlertDeduplicationPolicyRequest
{
    public bool Enabled { get; init; } = true;
    public int WindowSeconds { get; init; } = 300;
    public int MaxOccurrencesPerGroup { get; init; } = 10_000;
    public int MaxActiveGroups { get; init; } = 10_000;
    public bool GroupByRule { get; init; } = true;
    public bool GroupBySourceIp { get; init; } = true;
    public bool GroupByTargetHost { get; init; } = true;
}

/// <summary>
/// Collapsed alert group tracking occurrence count and first/last-seen timestamps within a deduplication window.
/// </summary>
public sealed record AlertGroupRecord
{
    public string GroupId { get; init; } = string.Empty;
    public string GroupKey { get; init; } = string.Empty;
    public string TenantId { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string? RuleId { get; init; }
    public string? SourceIp { get; init; }
    public string? TargetHost { get; init; }
    public string SeverityBand { get; init; } = string.Empty;
    public double RiskScore { get; init; }
    public int OccurrenceCount { get; init; } = 1;
    public DateTimeOffset FirstSeenUtc { get; init; }
    public DateTimeOffset LastSeenUtc { get; init; }
    public DateTimeOffset WindowExpiresAtUtc { get; init; }
}

/// <summary>
/// Scoped alert suppression / allowlist rule with mandatory expiration and audit metadata.
/// </summary>
public sealed record AlertSuppressionRuleDto
{
    public string Id { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public string? RuleId { get; set; }
    public string? TitlePattern { get; set; }
    public string? SourceIpCidr { get; set; }
    public string? TargetHost { get; set; }
    public string? ServiceName { get; set; }
    public bool Enabled { get; set; } = true;
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
    public DateTimeOffset ExpiresAtUtc { get; set; }
    public string CreatedBy { get; set; } = "system";
}

/// <summary>
/// Request payload to create a scoped alert suppression / allowlist rule.
/// </summary>
public sealed record CreateAlertSuppressionRuleRequest
{
    public string Name { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
    public string? RuleId { get; init; }
    public string? TitlePattern { get; init; }
    public string? SourceIpCidr { get; init; }
    public string? TargetHost { get; init; }
    public string? ServiceName { get; init; }
    public bool Enabled { get; init; } = true;
    public DateTimeOffset ExpiresAtUtc { get; init; }
}

/// <summary>
/// Request payload to update an existing scoped alert suppression / allowlist rule.
/// </summary>
public sealed record UpdateAlertSuppressionRuleRequest
{
    public string? Name { get; init; }
    public string? Reason { get; init; }
    public string? RuleId { get; init; }
    public string? TitlePattern { get; init; }
    public string? SourceIpCidr { get; init; }
    public string? TargetHost { get; init; }
    public string? ServiceName { get; init; }
    public bool? Enabled { get; init; }
    public DateTimeOffset? ExpiresAtUtc { get; init; }
}

/// <summary>
/// Result of evaluating an alert against suppression rules and time-window deduplication.
/// </summary>
public sealed record AlertDeduplicationEvaluation
{
    public bool ShouldDispatch { get; init; } = true;
    public bool IsSuppressed { get; init; }
    public bool IsDuplicate { get; init; }
    public string? SuppressionRuleId { get; init; }
    public AlertGroupRecord? Group { get; init; }
}

/// <summary>
/// Response envelope for active deduplicated alert groups.
/// </summary>
public sealed record AlertGroupListResponse
{
    public IReadOnlyList<AlertGroupRecord> Groups { get; init; } = Array.Empty<AlertGroupRecord>();
    public int TotalCount { get; init; }
}

/// <summary>
/// Response envelope for scoped alert suppression rules.
/// </summary>
public sealed record AlertSuppressionRuleListResponse
{
    public IReadOnlyList<AlertSuppressionRuleDto> Rules { get; init; } = Array.Empty<AlertSuppressionRuleDto>();
    public int TotalCount { get; init; }
}
