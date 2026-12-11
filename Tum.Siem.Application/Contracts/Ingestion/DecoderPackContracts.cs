// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Tum.Log.Core.Models.Decoders;

namespace Tum.Siem.Application.Contracts.Ingestion;

/// <summary>
/// Inventory of loaded declarative decoder packs and any validation errors from the current atomic snapshot.
/// </summary>
public sealed record DecoderPackInventoryResult
{
    public long Generation { get; init; }
    public DateTimeOffset LoadedAtUtc { get; init; }
    public string DirectoryStatus { get; init; } = "disabled";
    public int TotalLoaded { get; init; }
    public int TotalErrors { get; init; }
    public int MaxPackFileBytes { get; init; } = DecoderPackLimits.MaxPackFileBytes;
    public IReadOnlyList<DecoderPackSummary> Packs { get; init; } = Array.Empty<DecoderPackSummary>();
    public IReadOnlyList<DecoderPackValidationError> Errors { get; init; } = Array.Empty<DecoderPackValidationError>();
}

/// <summary>
/// Result of validating a declarative decoder pack definition and optionally dry-run testing it against a sample log line.
/// </summary>
public sealed record ValidateDecoderPackResult
{
    public bool Valid { get; init; }
    public DecoderPackSummary? Pack { get; init; }
    public IReadOnlyList<DecoderPackValidationError> Errors { get; init; } = Array.Empty<DecoderPackValidationError>();

    public bool SampleTested { get; init; }
    public bool SampleMatched { get; init; }
    public bool SampleDecoded { get; init; }

    public string? EventName { get; init; }
    public string? StandardAction { get; init; }
    public string? Category { get; init; }
    public string? Severity { get; init; }
    public DateTimeOffset? TimestampUtc { get; init; }
    public string? Hostname { get; init; }
    public string? ApplicationName { get; init; }
    public string? ClientIp { get; init; }
    public string? DestinationIp { get; init; }
    public int? SourcePort { get; init; }
    public int? DestinationPort { get; init; }
    public string? Protocol { get; init; }
    public string? UserId { get; init; }
    public string? HttpMethod { get; init; }
    public string? RequestPath { get; init; }
    public int? StatusCode { get; init; }
    public string? Action { get; init; }
    public DecoderPackLogSource? LogSource { get; init; }
    public string? SanitizedPayload { get; init; }
    public int PiiRedactedCount { get; init; }
    public IReadOnlyList<string> RedactedPiiTypes { get; init; } = Array.Empty<string>();
    public Dictionary<string, string> ExtractedFields { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> Attributes { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public string? FailureReason { get; init; }
}
