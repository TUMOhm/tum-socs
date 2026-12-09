// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Contracts.Ingestion;

namespace Tum.Siem.Application.Ports.Ingestion;

/// <summary>
/// Port for decoding and ingesting OpenTelemetry OTLP/HTTP log batches (<c>POST /v1/logs</c>).
/// </summary>
public interface IOtlpLogsIngestionService
{
    Task<OtlpIngestResult> IngestAsync(
        ReadOnlyMemory<byte> payload,
        string? contentType,
        string? clientIp,
        CancellationToken cancellationToken = default);
}
