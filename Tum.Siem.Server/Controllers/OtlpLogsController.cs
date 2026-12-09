// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Authorization;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// OpenTelemetry OTLP/HTTP log ingestion endpoint (<c>POST /v1/logs</c>).
/// Supports <c>application/json</c> and <c>application/x-protobuf</c> payloads.
/// </summary>
[Authorize(Policy = SiemPermissions.LogsIngest)]
[ApiController]
[Route("v1/logs")]
public sealed class OtlpLogsController : ControllerBase
{
    private const int MaxPayloadBytes = 8 * 1024 * 1024;
    private readonly IOtlpLogsIngestionService _otlpService;

    public OtlpLogsController(IOtlpLogsIngestionService otlpService)
    {
        _otlpService = otlpService ?? throw new ArgumentNullException(nameof(otlpService));
    }

    /// <summary>
    /// Ingests an OTLP ExportLogsServiceRequest payload into the SIEM pipeline.
    /// </summary>
    [HttpPost]
    [RequestSizeLimit(MaxPayloadBytes)]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status413PayloadTooLarge)]
    [ProducesResponseType(StatusCodes.Status415UnsupportedMediaType)]
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> IngestLogs(CancellationToken cancellationToken)
    {
        if (Request.ContentLength is > MaxPayloadBytes)
        {
            return StatusCode(StatusCodes.Status413PayloadTooLarge, new
            {
                error = $"OTLP payload exceeds maximum size of {MaxPayloadBytes} bytes."
            });
        }

        (byte[]? payload, bool exceededLimit) = await ReadBoundedBodyAsync(Request.Body, MaxPayloadBytes, cancellationToken);
        if (exceededLimit || payload is null)
        {
            return StatusCode(StatusCodes.Status413PayloadTooLarge, new
            {
                error = $"OTLP payload exceeds maximum size of {MaxPayloadBytes} bytes."
            });
        }

        string? clientIp = HttpContext.Connection.RemoteIpAddress?.ToString();
        OtlpIngestResult result = await _otlpService.IngestAsync(
            payload,
            Request.ContentType,
            clientIp,
            cancellationToken);

        return result.Outcome switch
        {
            OtlpIngestOutcome.Success => Ok(new
            {
                partialSuccess = new { rejectedLogRecords = 0 },
                receivedRecords = result.ReceivedRecords,
                sealedRecords = result.SealedRecords
            }),
            OtlpIngestOutcome.PartialSuccess => Ok(new
            {
                partialSuccess = new
                {
                    rejectedLogRecords = result.RejectedRecords,
                    errorMessage = result.ErrorMessage
                },
                receivedRecords = result.ReceivedRecords,
                sealedRecords = result.SealedRecords
            }),
            OtlpIngestOutcome.InvalidPayload => BadRequest(new { error = result.ErrorMessage }),
            OtlpIngestOutcome.UnsupportedMediaType => StatusCode(StatusCodes.Status415UnsupportedMediaType, new { error = result.ErrorMessage }),
            OtlpIngestOutcome.PayloadTooLarge => StatusCode(StatusCodes.Status413PayloadTooLarge, new { error = result.ErrorMessage }),
            OtlpIngestOutcome.StorageUnavailable => StatusCode(StatusCodes.Status503ServiceUnavailable, new { error = result.ErrorMessage }),
            _ => StatusCode(StatusCodes.Status500InternalServerError, new { error = "Unexpected OTLP ingestion outcome." })
        };
    }

    private static async Task<(byte[]? Payload, bool ExceededLimit)> ReadBoundedBodyAsync(
        Stream body,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        using var ms = new MemoryStream();
        byte[] buffer = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            int totalRead = 0;
            while (true)
            {
                int read = await body.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken);
                if (read == 0)
                    break;

                totalRead += read;
                if (totalRead > maxBytes)
                    return (null, true);

                ms.Write(buffer, 0, read);
            }

            return (ms.ToArray(), false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
