// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Tum.Siem.Domain.Entities.Audit;

/// <summary>
/// Delivery states of the WORM mirror of one web audit record (see <see cref="WormMirrorDeliveryStatus"/>).
/// </summary>
public static class WormMirrorStates
{
    /// <summary>The record is not mirrored: its route is not mirrored by policy, or no WORM ledger is configured.</summary>
    public const string NotApplicable = "NotApplicable";

    /// <summary>The mirror append was handed to the ledger and has not been acknowledged yet.</summary>
    public const string Pending = "Pending";

    /// <summary>The ledger acknowledged the append: the mirror exists.</summary>
    public const string Confirmed = "Confirmed";

    /// <summary>Delivery is uncertain: the wait for the ledger's acknowledgement expired, or the append faulted after it may have written (a failed flush whose rollback also failed can keep the bytes). The mirror may or may not exist; a late success becomes <see cref="Confirmed"/>.</summary>
    public const string Unconfirmed = "Unconfirmed";

    /// <summary>The append was cancelled before the ledger wrote it, or never reached the ledger: no mirror exists. A fault that may have left bytes behind is <see cref="Unconfirmed"/>, not this.</summary>
    public const string Failed = "Failed";

    /// <summary>The record is mirror-intended but this process has no delivery history for it (for example it was loaded from disk after a restart).</summary>
    public const string Unknown = "Unknown";
}

/// <summary>
/// Explicit delivery status of the WORM mirror of a web audit record. It is held beside the record, in process memory,
/// and is never part of the record's integrity hash or its JSONL line (the record is immutable once chained).
/// <see cref="WebAuditEventRecord.WormMirrored"/> stays the durable statement of mirror intent.
/// </summary>
/// <param name="State">One of <see cref="WormMirrorStates"/>.</param>
/// <param name="AttemptCount">How many times an append to the WORM ledger was attempted for this record.</param>
/// <param name="LastAttemptUtc">When the latest attempt was started (UTC); null when none was made.</param>
/// <param name="LastError">A fixed reason code for why the latest attempt failed (never exception text); null unless it failed.</param>
public sealed record WormMirrorDeliveryStatus(
    string State = WormMirrorStates.NotApplicable,
    int AttemptCount = 0,
    DateTimeOffset? LastAttemptUtc = null,
    string? LastError = null);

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

    /// <summary>
    /// Durable mirror intent: the WORM mirror was requested for this record. It does not say the mirror exists; see
    /// <see cref="WormMirror"/> for the delivery outcome.
    /// </summary>
    public bool WormMirrored { get; init; }

    /// <summary>
    /// Delivery status of the mirror, attached to query and export results (never written to the JSONL line or hashed).
    /// Omitted from the JSON of a record that has none attached.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public WormMirrorDeliveryStatus? WormMirror { get; init; }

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
    /// <summary>Records whose WORM mirror was requested (intent), whether or not the ledger acknowledged it.</summary>
    public int WormMirroredCount { get; init; }

    /// <summary>Records whose WORM mirror the ledger acknowledged in this process.</summary>
    public int WormMirrorConfirmedCount { get; init; }

    /// <summary>Records whose WORM mirror was requested but is unconfirmed or failed in this process.</summary>
    public int WormMirrorUndeliveredCount { get; init; }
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
