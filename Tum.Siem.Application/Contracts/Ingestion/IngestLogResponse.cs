// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Ingestion;

/// <summary>
/// Response returned upon successful ingestion and correlation of a log entry.
/// </summary>
public sealed record IngestLogResponse
{
    public string LogId { get; init; } = string.Empty;
    public string TamperProofHash { get; init; } = string.Empty;
    public string MerkleRoot { get; init; } = string.Empty;
    public int PiiRedacted { get; init; }
    public double RiskScore { get; init; }
    public string SeverityBand { get; init; } = string.Empty;
    public int SigmaMatchesCount { get; init; }
    public DateTimeOffset TimestampUtc { get; init; }
    public bool SampledOut { get; init; }
    public int SampleWeight { get; init; } = 1;

    /// <summary>Behavioral anomalies this event completed (machine cadence, low-and-slow, high-entropy payload), with features.</summary>
    public IReadOnlyList<Tum.Siem.Domain.Entities.Detection.BehavioralFinding> BehavioralFindings { get; init; } = Array.Empty<Tum.Siem.Domain.Entities.Detection.BehavioralFinding>();
}
