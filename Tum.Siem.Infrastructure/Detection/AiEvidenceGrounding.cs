// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>One event exactly as it was sent to the model: its id, timestamp and every text field the model could read.</summary>
internal sealed record GroundingEvidence(string? LogId, DateTimeOffset? TimestampUtc, string Text);

/// <summary>
/// Deterministic check of a model's answer against the evidence batch it was given: every cited event must be one of
/// those events (and, if a timestamp is cited, at that time), and every indicator of compromise must literally occur in
/// that evidence. Nothing the model says is trusted; ungrounded citations and indicators are flagged, and indicators
/// are moved out of the trusted list so a fabricated IOC is never presented as evidence.
/// </summary>
internal static class AiEvidenceGrounding
{
    private static readonly TimeSpan TimestampTolerance = TimeSpan.FromSeconds(1);

    public static AiThreatAnalysisResponse Apply(AiThreatAnalysisResponse analysis, IReadOnlyList<GroundingEvidence> evidence)
    {
        var byId = evidence
            .Where(e => !string.IsNullOrWhiteSpace(e.LogId))
            .GroupBy(e => e.LogId!.Trim(), StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

        var refs = analysis.EvidenceRefs
            .Select(r => Verify(r, byId))
            .ToList();

        string corpus = string.Join("\n", evidence.Select(e => e.Text));
        var groundedIocs = new List<string>();
        var ungroundedIocs = new List<string>();
        foreach (string ioc in analysis.IndicatorsOfCompromise)
        {
            // Verbatim means case-sensitive: /Admin is not /admin, and a path or URL of another case is not the evidence.
            (ioc.Trim().Length > 0 && corpus.Contains(ioc.Trim(), StringComparison.Ordinal) ? groundedIocs : ungroundedIocs).Add(ioc);
        }

        // Events with ids were sent, so the answer must cite them; with inline events (no ids) there is nothing to cite.
        bool refsMissing = byId.Count > 0 && refs.Count == 0;
        int checkedCount = refs.Count + analysis.IndicatorsOfCompromise.Count;
        int groundedCount = refs.Count(r => r.Grounded) + groundedIocs.Count;

        return analysis with
        {
            EvidenceRefs = refs,
            IndicatorsOfCompromise = groundedIocs,
            UngroundedIndicators = ungroundedIocs,
            EvidenceRefsMissing = refsMissing,
            GroundingRatio = checkedCount == 0 ? null : Math.Round((double)groundedCount / checkedCount, 3),
            HasUngroundedClaims = refsMissing || analysis.EvidenceRefsTruncated || ungroundedIocs.Count > 0 || refs.Any(r => !r.Grounded)
        };
    }

    /// <summary>Marks the citation; a grounded one without a timestamp takes the matched event's (for links into the evidence).</summary>
    private static AiEvidenceReference Verify(AiEvidenceReference reference, Dictionary<string, GroundingEvidence> byId)
    {
        bool grounded = IsGrounded(reference, byId);
        DateTimeOffset? timestamp = reference.TimestampUtc;
        if (grounded && timestamp == null && byId.TryGetValue(reference.LogId.Trim(), out var matched))
        {
            timestamp = matched.TimestampUtc;
        }

        return reference with { Grounded = grounded, TimestampUtc = timestamp };
    }

    private static bool IsGrounded(AiEvidenceReference reference, Dictionary<string, GroundingEvidence> byId)
    {
        if (reference.TimestampInvalid ||
            string.IsNullOrWhiteSpace(reference.LogId) || !byId.TryGetValue(reference.LogId.Trim(), out var evidence))
        {
            return false;   // missing or fabricated event id
        }

        if (reference.TimestampUtc is { } cited)
        {
            return evidence.TimestampUtc is { } actual && (cited - actual).Duration() <= TimestampTolerance;
        }

        return true;
    }
}
