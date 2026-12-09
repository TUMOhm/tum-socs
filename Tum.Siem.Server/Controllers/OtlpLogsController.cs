// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers;
using System.IO.Compression;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Authorization;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// OpenTelemetry OTLP/HTTP log ingestion endpoint (<c>POST /v1/logs</c>).
/// Supports <c>application/json</c> and <c>application/x-protobuf</c> payloads (with optional <c>Content-Encoding: gzip</c>).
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

        (byte[]? payload, bool exceededLimit) = await ReadBoundedStreamAsync(Request.Body, MaxPayloadBytes, cancellationToken);
        if (exceededLimit || payload is null)
        {
            return StatusCode(StatusCodes.Status413PayloadTooLarge, new
            {
                error = $"OTLP payload exceeds maximum size of {MaxPayloadBytes} bytes."
            });
        }

        if (IsGzipEncoded(Request.Headers.ContentEncoding))
        {
            try
            {
                using var compressedStream = new MemoryStream(payload, writable: false);
                using var gzipStream = new GZipStream(compressedStream, CompressionMode.Decompress);
                (byte[]? decompressed, bool decompressedTooLarge) = await ReadBoundedStreamAsync(gzipStream, MaxPayloadBytes, cancellationToken);
                if (decompressedTooLarge || decompressed is null)
                {
                    return StatusCode(StatusCodes.Status413PayloadTooLarge, new
                    {
                        error = $"Decompressed OTLP payload exceeds maximum size of {MaxPayloadBytes} bytes."
                    });
                }

                payload = decompressed;
            }
            catch (InvalidDataException)
            {
                return BadRequest(new { error = "Invalid gzip-compressed OTLP payload." });
            }
        }

        string? clientIp = HttpContext.Connection.RemoteIpAddress?.ToString();
        OtlpIngestResult result = await _otlpService.IngestAsync(
            payload,
            Request.ContentType,
            clientIp,
            cancellationToken);

        bool wantsProtobuf = IsProtobufContentType(Request.ContentType);

        return result.Outcome switch
        {
            OtlpIngestOutcome.Success => wantsProtobuf
                ? File(EncodeExportLogsServiceResponse(0, null), "application/x-protobuf")
                : Ok(new
                {
                    partialSuccess = new { rejectedLogRecords = 0 },
                    receivedRecords = result.ReceivedRecords,
                    sealedRecords = result.SealedRecords
                }),
            OtlpIngestOutcome.PartialSuccess => wantsProtobuf
                ? File(EncodeExportLogsServiceResponse(result.RejectedRecords, result.ErrorMessage), "application/x-protobuf")
                : Ok(new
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

    private static bool IsGzipEncoded(Microsoft.Extensions.Primitives.StringValues contentEncoding)
    {
        foreach (string? val in contentEncoding)
        {
            if (string.Equals(val?.Trim(), "gzip", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool IsProtobufContentType(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType))
            return false;

        int semi = contentType.IndexOf(';');
        string mediaType = (semi >= 0 ? contentType[..semi] : contentType).Trim();
        return string.Equals(mediaType, "application/x-protobuf", StringComparison.OrdinalIgnoreCase)
            || string.Equals(mediaType, "application/protobuf", StringComparison.OrdinalIgnoreCase);
    }

    private static byte[] EncodeExportLogsServiceResponse(int rejectedRecords, string? errorMessage)
    {
        if (rejectedRecords <= 0 && string.IsNullOrEmpty(errorMessage))
            return Array.Empty<byte>();

        using var partialMs = new MemoryStream();
        if (rejectedRecords > 0)
        {
            WriteVarint(partialMs, (1 << 3) | 0); // ExportLogsPartialSuccess.rejected_log_records (int64)
            WriteVarint(partialMs, (ulong)rejectedRecords);
        }
        if (!string.IsNullOrEmpty(errorMessage))
        {
            byte[] errBytes = Encoding.UTF8.GetBytes(errorMessage);
            WriteVarint(partialMs, (2 << 3) | 2); // ExportLogsPartialSuccess.error_message (string)
            WriteVarint(partialMs, (ulong)errBytes.Length);
            partialMs.Write(errBytes, 0, errBytes.Length);
        }

        byte[] partialBytes = partialMs.ToArray();
        using var respMs = new MemoryStream();
        WriteVarint(respMs, (1 << 3) | 2); // ExportLogsServiceResponse.partial_success
        WriteVarint(respMs, (ulong)partialBytes.Length);
        respMs.Write(partialBytes, 0, partialBytes.Length);
        return respMs.ToArray();
    }

    private static void WriteVarint(MemoryStream ms, ulong value)
    {
        while (value >= 0x80)
        {
            ms.WriteByte((byte)((value & 0x7F) | 0x80));
            value >>= 7;
        }
        ms.WriteByte((byte)value);
    }

    private static async Task<(byte[]? Payload, bool ExceededLimit)> ReadBoundedStreamAsync(
        Stream stream,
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
                int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken);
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
