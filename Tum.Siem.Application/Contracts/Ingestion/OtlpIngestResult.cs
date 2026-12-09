// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Ingestion;

public enum OtlpIngestOutcome
{
    Success = 0,
    PartialSuccess = 1,
    InvalidPayload = 2,
    UnsupportedMediaType = 3,
    PayloadTooLarge = 4,
    StorageUnavailable = 5
}

/// <summary>
/// Outcome of an OpenTelemetry OTLP/HTTP (<c>POST /v1/logs</c>) ingestion request.
/// </summary>
public sealed record OtlpIngestResult(
    OtlpIngestOutcome Outcome,
    int ReceivedRecords,
    int SealedRecords,
    int RejectedRecords,
    string? ErrorMessage = null);
