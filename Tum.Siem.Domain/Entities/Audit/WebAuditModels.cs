// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Domain.Entities.Audit;

/// <summary>
/// Canonical outcome classification for an audited HTTP request/operator action.
/// </summary>
public static class WebAuditOutcomes
{
    public const string Success = "Success";
    public const string Denied = "Denied";
    public const string ClientError = "ClientError";
    public const string ServerError = "ServerError";
}

/// <summary>
/// Immutable, SHA-256 hash-chained Audit.NET-inspired web activity record capturing who accessed
/// the SIEM API/UI, what action was performed, timing, client origin, and authorization outcome.
/// </summary>
public sealed record WebAuditEventRecord
{
    public string EventId { get; set; } = Guid.NewGuid().ToString("N");
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string EventType { get; set; } = "WEB_API_REQUEST";
    public string Username { get; set; } = "anonymous";
    public string? UserRole { get; init; }
    public string AuthScheme { get; set; } = "Anonymous";
    public string HttpMethod { get; set; } = "GET";
    public string RequestPath { get; set; } = "/";
    public string? QueryStringMasked { get; init; }
    public string? ControllerName { get; init; }
    public string? ActionName { get; init; }
    public string ActionCategory { get; set; } = "General";
    public string ActionSummary { get; set; } = string.Empty;
    public string? ActionDescription { get; init; }
    public string? TargetResource { get; init; }
    public string EventSeverity { get; set; } = "Informational";
    public string? SessionId { get; init; }
    public bool IsNoisePolling { get; init; }
    public int StatusCode { get; init; }
    public double DurationMs { get; init; }
    public string ClientIp { get; set; } = "unknown";
    public string? UserAgent { get; init; }
    public string TraceId { get; set; } = string.Empty;
    public string Outcome { get; set; } = WebAuditOutcomes.Success;
    public string? ExceptionType { get; init; }
    public bool WormMirrored { get; init; }
    public int HashVersion { get; set; } = 1;
    public string PreviousHashSha256 { get; set; } = string.Empty;
    public string IntegrityHashSha256 { get; set; } = string.Empty;
}

/// <summary>
/// Filter criteria for querying operator web activity audit logs.
/// </summary>
public sealed record WebAuditQueryFilter
{
    public string? Username { get; init; }
    public string? Method { get; init; }
    public string? PathContains { get; init; }
    public string? ActionCategory { get; init; }
    public string? Outcome { get; init; }
    public string? EventSeverity { get; init; }
    public bool IncludePolling { get; set; } = true;
    public int? MinStatus { get; init; }
    public int? MaxStatus { get; init; }
    public DateTimeOffset? FromUtc { get; init; }
    public DateTimeOffset? ToUtc { get; init; }
    public int Limit { get; set; } = 100;
    public int Offset { get; init; }
}

/// <summary>
/// Count summary entry for top actors or categories in web audit telemetry.
/// </summary>
public sealed record WebAuditBucketCount
{
    public string Key { get; set; } = string.Empty;
    public int Count { get; init; }
}

/// <summary>
/// Aggregated KPI and activity breakdown returned with web audit queries.
/// </summary>
public sealed record WebAuditSummaryStats
{
    public int TotalEvents { get; init; }
    public int Last24HoursCount { get; init; }
    public int DeniedCount { get; init; }
    public int ErrorCount { get; init; }
    public int UniqueUsersCount { get; init; }
    public int UniqueIpsCount { get; init; }
    public int WormMirroredCount { get; init; }
    public int HighSeverityCount { get; init; }
    public int PollingFilteredCount { get; init; }
    public bool HashChainValid { get; set; } = true;
    public IReadOnlyList<WebAuditBucketCount> TopUsers { get; set; } = Array.Empty<WebAuditBucketCount>();
    public IReadOnlyList<WebAuditBucketCount> TopCategories { get; set; } = Array.Empty<WebAuditBucketCount>();
}

/// <summary>
/// Paginated response payload for GET /api/audit/web.
/// </summary>
public sealed record WebAuditQueryResponse
{
    public int TotalMatched { get; init; }
    public int Limit { get; init; }
    public int Offset { get; init; }
    public WebAuditSummaryStats Summary { get; set; } = new();
    public IReadOnlyList<WebAuditEventRecord> Events { get; set; } = Array.Empty<WebAuditEventRecord>();
}

/// <summary>
/// Control-character sanitizer shared across audit domain, infrastructure, and middleware.
/// </summary>
public static class AuditTextSanitizer
{
    public static string? StripControlChars(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return value;
        }

        bool hasControl = false;
        foreach (char c in value)
        {
            if (char.IsControl(c))
            {
                hasControl = true;
                break;
            }
        }

        if (!hasControl)
        {
            return value;
        }

        return string.Create(value.Length, value, static (span, src) =>
        {
            for (int i = 0; i < src.Length; i++)
            {
                span[i] = char.IsControl(src[i]) ? ' ' : src[i];
            }
        }).Trim();
    }
}
