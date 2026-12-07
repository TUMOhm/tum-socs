// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.RegularExpressions;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Query;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Checks a model's cited events against the log store itself, not just the batch it was shown: a citation stands only
/// if an event with that <c>log_id</c> exists, carries the same <c>tamper_proof_hash</c>, and (when a time is cited) was
/// sealed within a second of it. Everything else is stripped. If the store cannot be reached nothing is verified:
/// fail closed rather than pass unchecked claims through.
/// </summary>
public static partial class EvidenceCitationVerifier
{
    /// <summary>The <see cref="IEvidenceCitationVerifier"/> port over the registered log store.</summary>
    public sealed class Service(ILogQueryStore store) : IEvidenceCitationVerifier
    {
        public Task<EvidenceCitationVerification> VerifyAsync(IReadOnlyList<EvidenceCitation> citations, CancellationToken cancellationToken = default)
            => EvidenceCitationVerifier.VerifyAsync(citations, store, cancellationToken);
    }

    public const int MaxCitations = 50;
    private static readonly TimeSpan TimestampTolerance = TimeSpan.FromSeconds(1);

    [GeneratedRegex("^[A-Za-z0-9_-]{1,64}$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex LogIdRegex();

    public static async Task<EvidenceCitationVerification> VerifyAsync(
        IReadOnlyList<EvidenceCitation> citations,
        ILogQueryStore store,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(citations);
        ArgumentNullException.ThrowIfNull(store);

        var verified = new List<EvidenceCitation>();
        var rejected = new List<RejectedEvidenceCitation>();
        foreach (var citation in citations.Take(MaxCitations))
        {
            string? reason = await CheckAsync(citation, store, cancellationToken).ConfigureAwait(false);
            if (reason == null)
            {
                verified.Add(citation);
            }
            else
            {
                rejected.Add(new RejectedEvidenceCitation(citation, reason));
            }
        }

        rejected.AddRange(citations.Skip(MaxCitations).Select(c => new RejectedEvidenceCitation(c, $"more than {MaxCitations} citations")));
        return new EvidenceCitationVerification(verified, rejected);
    }

    private static async Task<string?> CheckAsync(EvidenceCitation citation, ILogQueryStore store, CancellationToken cancellationToken)
    {
        string logId = citation.LogId?.Trim() ?? string.Empty;
        if (!LogIdRegex().IsMatch(logId))
        {
            return "not a log id";
        }

        if (string.IsNullOrWhiteSpace(citation.TamperProofHash))
        {
            return "no tamper_proof_hash cited";
        }

        EventQueryResult result;
        try
        {
            result = await store.QueryAsync(new EventQueryRequest { Query = $"logid:{logId}", Limit = 2 }, cancellationToken).ConfigureAwait(false);
        }
        catch (LogStoreUnavailableException)
        {
            return "log store unavailable";
        }

        var match = result.Items.FirstOrDefault(e => string.Equals(e.LogId, logId, StringComparison.Ordinal));
        if (match == null)
        {
            return "no such event";
        }

        if (!string.Equals(match.TamperProofHash, citation.TamperProofHash.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return "tamper_proof_hash does not match the sealed event";
        }

        if (citation.TimestampUtc is { } cited && (cited - match.TimestampUtc).Duration() > TimestampTolerance)
        {
            return "timestamp does not match the sealed event";
        }

        return null;
    }
}
