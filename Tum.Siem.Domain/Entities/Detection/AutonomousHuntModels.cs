// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Detection;

/// <summary>Built-in hunt hypotheses the autonomous worker runs.</summary>
public static class HuntTemplates
{
    /// <summary>H1: an oversized POST to a PHP/Java endpoint, then an allowed outbound connection from the same host to a rare destination within 10 minutes.</summary>
    public const string WebUploadThenRareEgress = "h1-web-upload-rare-egress";

    /// <summary>H2: a cloud service outage signal with a coinciding AUTH.FAILED burst (z-score), plus OAuth/phishing anomalies in that window.</summary>
    public const string OutageAuthBurst = "h2-outage-auth-burst";

    /// <summary>Every template.</summary>
    public static readonly IReadOnlyList<string> All = [WebUploadThenRareEgress, OutageAuthBurst];
}

/// <summary>One thing a hunt found, with the events that support it.</summary>
public sealed record HuntFinding
{
    public string Template { get; set; } = string.Empty;
    public string Summary { get; set; } = string.Empty;

    /// <summary>The host, destination or service the finding is about.</summary>
    public string Entity { get; set; } = string.Empty;

    public DateTimeOffset FirstSeenUtc { get; set; }
    public DateTimeOffset LastSeenUtc { get; set; }
    public IReadOnlyList<string> EvidenceLogIds { get; set; } = Array.Empty<string>();

    /// <summary>A containment proposal registered as pending in the human approval gate (never executed by the hunt).</summary>
    public string? ProposedContainmentId { get; set; }
}

/// <summary>Audit record of one hunt run (persisted).</summary>
public sealed record HuntRunRecord
{
    public string Id { get; set; } = string.Empty;

    /// <summary>Reserved for multi-tenant deployments; null in a single-tenant install.</summary>
    public string? TenantId { get; set; }

    public string Template { get; set; } = string.Empty;

    /// <summary>"schedule" or "manual".</summary>
    public string Trigger { get; set; } = string.Empty;

    public string? RequestedBy { get; set; }
    public DateTimeOffset StartedAtUtc { get; set; }
    public DateTimeOffset FinishedAtUtc { get; set; }
    public DateTimeOffset WindowFromUtc { get; set; }
    public DateTimeOffset WindowToUtc { get; set; }

    /// <summary>The query backend that answered (ClickHouse, or the in-memory recent window).</summary>
    public string Backend { get; set; } = string.Empty;

    public long EventsScanned { get; set; }

    /// <summary>True when a query hit the per-run row cap, so the run did not see every matching event.</summary>
    public bool Truncated { get; set; }

    /// <summary>"completed" or "failed".</summary>
    public string Status { get; set; } = string.Empty;

    public string? Error { get; set; }
    public IReadOnlyList<HuntFinding> Findings { get; set; } = Array.Empty<HuntFinding>();

    /// <summary>False when the run could not be written to the audit file (it is lost on restart).</summary>
    public bool AuditPersisted { get; set; }
}
