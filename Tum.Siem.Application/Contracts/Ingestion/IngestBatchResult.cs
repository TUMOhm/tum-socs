// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Application.Contracts.Ingestion;

/// <summary>
/// Outcome of one entry in a batch ingest: a response, or the exception that entry failed with.
/// </summary>
public sealed record IngestBatchResult(IngestLogResponse? Response, Exception? Error)
{
    /// <summary>
    /// Set with <see cref="Error"/> when the entry sealed and its processing (canary report, evaluation) then failed.
    /// The entry is in the ledger: a retry must not append it again, but should finish it with
    /// <c>IEventIngestionPipeline.ResumeSealedAsync</c>.
    /// </summary>
    public TumLogEntry? SealedEntry { get; init; }
}
