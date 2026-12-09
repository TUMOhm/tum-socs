// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.Json;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Ingestion;

/// <summary>
/// Parses OpenTelemetry OTLP/HTTP log export payloads (JSON or Protobuf) and ingests them
/// through <see cref="IEventIngestionPipeline"/> (PII masking, WORM ledger, ClickHouse, Sigma).
/// </summary>
public sealed class OtlpLogsIngestionService : IOtlpLogsIngestionService
{
    private readonly IEventIngestionPipeline _pipeline;
    private readonly ILogger<OtlpLogsIngestionService> _logger;

    public OtlpLogsIngestionService(
        IEventIngestionPipeline pipeline,
        ILogger<OtlpLogsIngestionService> logger)
    {
        _pipeline = pipeline ?? throw new ArgumentNullException(nameof(pipeline));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task<OtlpIngestResult> IngestAsync(
        ReadOnlyMemory<byte> payload,
        string? contentType,
        string? clientIp,
        CancellationToken cancellationToken = default)
    {
        if (payload.IsEmpty)
        {
            return new OtlpIngestResult(
                OtlpIngestOutcome.InvalidPayload,
                0,
                0,
                0,
                "OTLP payload must not be empty.");
        }

        if (payload.Length > OtlpLogsParser.MaxPayloadBytes)
        {
            return new OtlpIngestResult(
                OtlpIngestOutcome.PayloadTooLarge,
                0,
                0,
                0,
                $"OTLP payload exceeds maximum size of {OtlpLogsParser.MaxPayloadBytes} bytes.");
        }

        string mediaType = NormalizeMediaType(contentType);
        bool isJson = mediaType == "application/json";
        bool isProtobuf = mediaType is "application/x-protobuf" or "application/protobuf";

        if (!isJson && !isProtobuf)
        {
            return new OtlpIngestResult(
                OtlpIngestOutcome.UnsupportedMediaType,
                0,
                0,
                0,
                $"Unsupported Content-Type '{contentType ?? "(none)"}'. Expected application/json or application/x-protobuf.");
        }

        IReadOnlyList<TumLogEntry> entries;
        try
        {
            entries = isJson
                ? OtlpLogsParser.ParseJson(payload, clientIp)
                : OtlpLogsParser.ParseProtobuf(payload, clientIp);
        }
        catch (Exception ex) when (ex is JsonException or FormatException or ArgumentException)
        {
            string safeFormat = isJson ? "application/json" : "application/x-protobuf";
            _logger.LogWarning(ex, "Rejected malformed OTLP payload ({Format}, {Bytes} bytes).", safeFormat, payload.Length);
            return new OtlpIngestResult(
                OtlpIngestOutcome.InvalidPayload,
                0,
                0,
                0,
                ex.Message);
        }

        if (entries.Count == 0)
        {
            return new OtlpIngestResult(OtlpIngestOutcome.Success, 0, 0, 0);
        }

        IReadOnlyList<IngestBatchResult> results = await _pipeline
            .IngestBatchAsync(entries, cancellationToken)
            .ConfigureAwait(false);

        int sealedCount = 0;
        string? firstError = null;
        for (int i = 0; i < results.Count; i++)
        {
            IngestBatchResult r = results[i];
            if (r.Response is not null || r.SealedEntry is not null)
            {
                sealedCount++;
            }
            else if (firstError is null && r.Error is not null)
            {
                firstError = r.Error.Message;
            }
        }

        int rejectedCount = entries.Count - sealedCount;
        if (sealedCount == 0)
        {
            return new OtlpIngestResult(
                OtlpIngestOutcome.StorageUnavailable,
                entries.Count,
                0,
                rejectedCount,
                firstError ?? "Failed to seal OTLP log records into WORM storage.");
        }

        if (rejectedCount > 0)
        {
            return new OtlpIngestResult(
                OtlpIngestOutcome.PartialSuccess,
                entries.Count,
                sealedCount,
                rejectedCount,
                firstError);
        }

        return new OtlpIngestResult(OtlpIngestOutcome.Success, entries.Count, sealedCount, 0);
    }

    private static string NormalizeMediaType(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType))
            return string.Empty;

        int semi = contentType.IndexOf(';');
        string raw = semi >= 0 ? contentType[..semi] : contentType;
        return raw.Trim().ToLowerInvariant();
    }
}
