// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Contracts.Ingestion;

namespace Tum.Siem.Application.Ports.Ingestion;

/// <summary>
/// Pipeline orchestrator for ingesting, validating, threat-evaluating, and alerting on events.
/// </summary>
public interface IEventIngestionPipeline
{
    /// <summary>
    /// Processes an incoming log entry through PII masking, Sigma correlation, risk scoring, and alert dispatch.
    /// </summary>
    Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default);

    /// <summary>
    /// Ingests a batch: entries are sealed together (one group-commit fsync where the ledger supports it) in list
    /// order, then evaluated in list order. Returns one result per entry, in order; a failed entry carries its error.
    /// The default implementation ingests one entry at a time.
    /// </summary>
    async Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
    {
        var results = new List<IngestBatchResult>(entries.Count);
        foreach (var entry in entries)
        {
            try
            {
                results.Add(new IngestBatchResult(await IngestAsync(entry, cancellationToken).ConfigureAwait(false), null));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                results.Add(new IngestBatchResult(null, ex));
            }
        }

        return results;
    }

    /// <summary>
    /// Finishes an entry that sealed but whose processing failed (<see cref="IngestBatchResult.SealedEntry"/>): canary
    /// check on <paramref name="raw"/> and evaluation of <paramref name="sealedEntry"/>, without appending it again.
    /// The default implementation has nothing to finish, because its batch never reports a sealed entry.
    /// </summary>
    Task<IngestLogResponse> ResumeSealedAsync(TumLogEntry raw, TumLogEntry sealedEntry, CancellationToken cancellationToken = default)
        => Task.FromResult(new IngestLogResponse { LogId = sealedEntry.LogId });
}
