// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Detection;

/// <summary>An event a model's answer relies on, as the model cited it.</summary>
public sealed record EvidenceCitation(string LogId, string? TamperProofHash, DateTimeOffset? TimestampUtc, string? Claim = null);

/// <summary>A citation that did not check out against the log store, and why.</summary>
public sealed record RejectedEvidenceCitation(EvidenceCitation Citation, string Reason);

/// <summary>Citations split into those the log store confirms and those stripped.</summary>
public sealed record EvidenceCitationVerification(IReadOnlyList<EvidenceCitation> Verified, IReadOnlyList<RejectedEvidenceCitation> Rejected);

/// <summary>An analyst's natural-language hunt question.</summary>
public sealed record PromptQueryRequest
{
    public string Question { get; init; } = string.Empty;
}

/// <summary>The validated event-query DSL the model proposed for a question (never SQL), ready to run.</summary>
public sealed record PromptQueryTranslation
{
    public string DslQuery { get; init; } = string.Empty;
    public DateTimeOffset FromUtc { get; init; }
    public DateTimeOffset ToUtc { get; init; }
    public string? Category { get; init; }
    public int Limit { get; init; }
}
