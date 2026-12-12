// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models.Decoders;
using Tum.Log.Infrastructure.Decoders;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Authorization;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Live raw log decoding, declarative decoder pack management, PII-sanitized preview, and multi-format ingestion endpoints.
/// </summary>
[Authorize]
[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public sealed class DecodersController : ControllerBase
{
    /// <summary>
    /// Maximum number of raw log lines accepted in a single batch ingestion call.
    /// </summary>
    public const int MaxBatchSize = 100;

    /// <summary>
    /// Maximum HTTP request body size accepted by the pack validate/test endpoint (128 KB).
    /// </summary>
    public const long MaxPackValidateRequestBytes = 128 * 1024;

    private readonly IEventIngestionPipeline _ingestionPipeline;
    private readonly ITumPiiSanitizer _piiSanitizer;
    private readonly ILogDecoderPipeline _decoderPipeline;
    private readonly IDecoderPackService? _decoderPackService;

    public DecodersController(
        IEventIngestionPipeline ingestionPipeline,
        ITumPiiSanitizer? piiSanitizer = null,
        ILogDecoderPipeline? decoderPipeline = null,
        IDecoderPackService? decoderPackService = null)
    {
        _ingestionPipeline = ingestionPipeline ?? throw new ArgumentNullException(nameof(ingestionPipeline));
        _piiSanitizer = piiSanitizer ?? new TumPiiSanitizer();
        _decoderPipeline = decoderPipeline ?? LogDecoderPipeline.CreateDefault();
        _decoderPackService = decoderPackService;
    }

    /// <summary>
    /// Lists all registered raw log decoders, their priorities, and supported wire/file formats.
    /// </summary>
    [Authorize(Policy = SiemPermissions.DecodersRead)]
    [HttpGet]
    [ProducesResponseType(typeof(DecoderInventoryResponse), StatusCodes.Status200OK)]
    public IActionResult GetDecoders()
    {
        var decoders = _decoderPipeline.RegisteredDecoders;
        return Ok(new DecoderInventoryResponse
        {
            TotalDecoders = decoders.Count,
            MaxRawLogLength = LogDecoderPipeline.MaxRawLogLength,
            MaxBatchSize = MaxBatchSize,
            Decoders = decoders
        });
    }

    /// <summary>
    /// Lists all loaded declarative YAML/JSON decoder packs and any validation errors from the active atomic snapshot.
    /// </summary>
    [Authorize(Policy = SiemPermissions.DecodersRead)]
    [HttpGet("packs")]
    [ProducesResponseType(typeof(DecoderPackInventoryResult), StatusCodes.Status200OK)]
    public IActionResult GetPacks()
    {
        if (_decoderPackService is null)
        {
            return Ok(new DecoderPackInventoryResult
            {
                Generation = 0,
                LoadedAtUtc = DateTimeOffset.UtcNow,
                DirectoryStatus = "disabled",
                TotalLoaded = 0,
                TotalErrors = 0,
                MaxPackFileBytes = DecoderPackLimits.MaxPackFileBytes
            });
        }

        return Ok(_decoderPackService.GetInventory());
    }

    /// <summary>
    /// Validates a declarative YAML/JSON decoder pack in isolation and optionally tests it against a sample log line
    /// (with PII redaction preview and without mutating live pipeline state or writing to WORM storage).
    /// Guarded by the administrator <see cref="SiemPermissions.SettingsManage"/> policy and strict payload size caps.
    /// </summary>
    [Authorize(Policy = SiemPermissions.SettingsManage)]
    [HttpPost("packs/validate")]
    [RequestSizeLimit(MaxPackValidateRequestBytes)]
    [ProducesResponseType(typeof(ValidateDecoderPackResult), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public IActionResult ValidatePack([FromBody] ValidateDecoderPackRequest? request)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.PackText))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Payload",
                Detail = "The 'packText' field is required and cannot be empty.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        int packBytes = Encoding.UTF8.GetByteCount(request.PackText);
        if (packBytes > DecoderPackLimits.MaxPackFileBytes)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Payload Too Large",
                Detail = $"Pack definition ({packBytes} bytes) exceeds maximum permitted size of {DecoderPackLimits.MaxPackFileBytes} bytes.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (!string.IsNullOrEmpty(request.SampleLine) && request.SampleLine.Length > LogDecoderPipeline.MaxRawLogLength)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Payload Too Large",
                Detail = $"Sample line exceeds maximum permitted length of {LogDecoderPipeline.MaxRawLogLength} characters.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (_decoderPackService is null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Service Unavailable",
                Detail = "Declarative decoder pack service is not configured.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }

        var result = _decoderPackService.ValidateAndTest(request.PackText, request.SampleLine, request.SourceHint);
        return Ok(result);
    }

    /// <summary>
    /// Triggers an immediate atomic reload of declarative decoder packs from the configured directory.
    /// </summary>
    [Authorize(Policy = SiemPermissions.SettingsManage)]
    [HttpPost("packs/reload")]
    [ProducesResponseType(typeof(DecoderPackInventoryResult), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    public IActionResult ReloadPacks()
    {
        if (_decoderPackService is null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Service Unavailable",
                Detail = "Declarative decoder pack service is not configured.",
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }

        try
        {
            return Ok(_decoderPackService.Reload());
        }
        catch (DecoderStudioConflictException ex)
        {
            return StatusCode(StatusCodes.Status409Conflict, new ProblemDetails
            {
                Title = "Reload Deferred",
                Detail = ex.Message,
                Status = StatusCodes.Status409Conflict
            });
        }
        catch (DecoderStudioRecoveryRequiredException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Recovery Required",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
    }

    /// <summary>
    /// Decodes a single raw log line and returns normalized fields plus a PII-sanitized preview
    /// without persisting to WORM storage.
    /// </summary>
    [Authorize(Policy = SiemPermissions.DecodersRead)]
    [HttpPost("parse")]
    [ProducesResponseType(typeof(ParseRawLogResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public IActionResult Parse([FromBody] ParseRawLogRequest? request)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.RawLog))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Payload",
                Detail = "The 'rawLog' field is required and cannot be empty.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (request.RawLog.Length > LogDecoderPipeline.MaxRawLogLength)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Payload Too Large",
                Detail = $"Raw log exceeds maximum permitted length of {LogDecoderPipeline.MaxRawLogLength} characters.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var decoded = _decoderPipeline.Decode(request.RawLog);
        var previewEntry = decoded.ToTumLogEntry(request.SourceHint);

        // PII-sanitize preview fields without writing to WORM
        var (sanitizedPayload, payloadDetections) = _piiSanitizer.SanitizeText(previewEntry.PayloadSanitized);
        var piiTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int totalPiiCount = payloadDetections.Count;
        foreach (var det in payloadDetections)
        {
            piiTypes.Add(det.Type.ToString());
        }

        string? sanitizedPath = previewEntry.RequestPath;
        if (!string.IsNullOrEmpty(sanitizedPath))
        {
            var (pathClean, pathDetections) = _piiSanitizer.SanitizeText(sanitizedPath);
            sanitizedPath = pathClean;
            totalPiiCount += pathDetections.Count;
            foreach (var det in pathDetections)
            {
                piiTypes.Add(det.Type.ToString());
            }
        }

        string? sanitizedUser = previewEntry.UserId;
        if (!string.IsNullOrEmpty(sanitizedUser))
        {
            var (userClean, userDetections) = _piiSanitizer.SanitizeText(sanitizedUser);
            sanitizedUser = userClean;
            totalPiiCount += userDetections.Count;
            foreach (var det in userDetections)
            {
                piiTypes.Add(det.Type.ToString());
            }
        }

        var sanitizedFields = new Dictionary<string, string>(decoded.ExtractedFields.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in decoded.ExtractedFields)
        {
            var (valClean, _) = _piiSanitizer.SanitizeText(kvp.Value);
            sanitizedFields[kvp.Key] = valClean;
        }

        return Ok(new ParseRawLogResponse
        {
            Success = decoded.Success,
            DecoderName = decoded.DecoderName,
            Format = decoded.Format,
            AppliedDecoders = decoded.AppliedDecoders,
            EventName = previewEntry.EventName,
            StandardAction = previewEntry.StandardAction,
            Category = previewEntry.Category.ToString(),
            Severity = previewEntry.Severity,
            TimestampUtc = previewEntry.TimestampUtc,
            Hostname = decoded.Hostname,
            ApplicationName = previewEntry.ApplicationName,
            ClientIp = previewEntry.ClientIp,
            DestinationIp = decoded.DestinationIp,
            SourcePort = decoded.SourcePort,
            DestinationPort = decoded.DestinationPort,
            Protocol = decoded.Protocol,
            UserId = sanitizedUser,
            HttpMethod = previewEntry.HttpMethod,
            RequestPath = sanitizedPath,
            StatusCode = previewEntry.StatusCode,
            Action = decoded.Action,
            SanitizedPayload = sanitizedPayload,
            PiiRedactedCount = totalPiiCount,
            RedactedPiiTypes = piiTypes.OrderBy(t => t, StringComparer.Ordinal).ToList(),
            ExtractedFields = sanitizedFields,
            FailureReason = decoded.FailureReason
        });
    }

    /// <summary>
    /// Decodes one or more raw logs (up to 100 per batch) and ingests them through the live
    /// SIEM pipeline (WORM Merkle chaining, PII redaction, Sigma evaluation, and Dynamic Risk scoring).
    /// </summary>
    [Authorize(Policy = SiemPermissions.LogsIngest)]
    [HttpPost("ingest")]
    [ProducesResponseType(typeof(IngestRawLogsResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> Ingest(
        [FromBody] IngestRawLogsRequest? request,
        CancellationToken cancellationToken)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Payload",
                Detail = "Request payload cannot be null.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var rawLines = new List<string>();
        if (!string.IsNullOrEmpty(request.RawLog))
        {
            rawLines.Add(request.RawLog);
        }

        if (request.RawLogs is { Count: > 0 })
        {
            rawLines.AddRange(request.RawLogs);
        }

        if (rawLines.Count == 0)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Payload",
                Detail = "Provide either 'rawLog' or a non-empty 'rawLogs' array.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (rawLines.Count > MaxBatchSize)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Batch Limit Exceeded",
                Detail = $"A maximum of {MaxBatchSize} raw log lines may be ingested per request (received {rawLines.Count}).",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var items = new List<IngestedRawLogItem>(rawLines.Count);
        int ingestedCount = 0;
        int decodedCount = 0;
        int failedCount = 0;
        int totalSigmaMatches = 0;
        int totalPiiRedacted = 0;

        for (int i = 0; i < rawLines.Count; i++)
        {
            string line = rawLines[i];
            if (string.IsNullOrWhiteSpace(line))
            {
                failedCount++;
                items.Add(new IngestedRawLogItem
                {
                    Index = i,
                    Ingested = false,
                    Decoded = false,
                    Error = "Raw log entry is empty or whitespace."
                });
                continue;
            }

            if (line.Length > LogDecoderPipeline.MaxRawLogLength)
            {
                failedCount++;
                items.Add(new IngestedRawLogItem
                {
                    Index = i,
                    Ingested = false,
                    Decoded = false,
                    Error = $"Raw log exceeds maximum permitted length of {LogDecoderPipeline.MaxRawLogLength} characters."
                });
                continue;
            }

            var decoded = _decoderPipeline.Decode(line);
            var entry = decoded.ToTumLogEntry(request.SourceHint);
            var ingestionResult = await _ingestionPipeline.IngestAsync(entry, cancellationToken);

            ingestedCount++;
            if (decoded.Success)
            {
                decodedCount++;
            }

            totalSigmaMatches += ingestionResult.SigmaMatchesCount;
            totalPiiRedacted += ingestionResult.PiiRedacted;

            items.Add(new IngestedRawLogItem
            {
                Index = i,
                Ingested = true,
                Decoded = decoded.Success,
                DecoderName = decoded.DecoderName,
                Format = decoded.Format,
                AppliedDecoders = decoded.AppliedDecoders,
                EventName = entry.EventName,
                ClientIp = entry.ClientIp,
                UserId = entry.UserId,
                HttpMethod = entry.HttpMethod,
                RequestPath = entry.RequestPath,
                StatusCode = entry.StatusCode,
                Ingestion = ingestionResult
            });
        }

        return Ok(new IngestRawLogsResponse
        {
            TotalReceived = rawLines.Count,
            IngestedCount = ingestedCount,
            DecodedCount = decodedCount,
            FailedCount = failedCount,
            TotalSigmaMatches = totalSigmaMatches,
            TotalPiiRedacted = totalPiiRedacted,
            Results = items
        });
    }
}

/// <summary>
/// Request payload for validating a declarative YAML/JSON decoder pack and optionally testing it on a sample log line.
/// </summary>
public sealed record ValidateDecoderPackRequest
{
    public string PackText { get; init; } = string.Empty;
    public string? SampleLine { get; init; }
    public string? SourceHint { get; init; }
}

/// <summary>
/// Inventory response describing all active raw log decoders.
/// </summary>
public sealed record DecoderInventoryResponse
{
    public int TotalDecoders { get; init; }
    public int MaxRawLogLength { get; init; }
    public int MaxBatchSize { get; init; }
    public IReadOnlyList<DecoderDescriptor> Decoders { get; init; } = Array.Empty<DecoderDescriptor>();
}

/// <summary>
/// Request payload for dry-run decoding and PII-sanitized preview.
/// </summary>
public sealed record ParseRawLogRequest
{
    public string RawLog { get; init; } = string.Empty;
    public string? SourceHint { get; init; }
}

/// <summary>
/// Normalized and PII-sanitized preview response produced without writing to WORM storage.
/// </summary>
public sealed record ParseRawLogResponse
{
    public bool Success { get; init; }
    public string DecoderName { get; init; } = string.Empty;
    public string Format { get; init; } = string.Empty;
    public IReadOnlyList<string> AppliedDecoders { get; init; } = Array.Empty<string>();
    public string EventName { get; init; } = string.Empty;
    public string StandardAction { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
    public string Severity { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string? Hostname { get; init; }
    public string ApplicationName { get; init; } = string.Empty;
    public string ClientIp { get; init; } = string.Empty;
    public string? DestinationIp { get; init; }
    public int? SourcePort { get; init; }
    public int? DestinationPort { get; init; }
    public string? Protocol { get; init; }
    public string? UserId { get; init; }
    public string? HttpMethod { get; init; }
    public string? RequestPath { get; init; }
    public int? StatusCode { get; init; }
    public string? Action { get; init; }
    public string SanitizedPayload { get; init; } = string.Empty;
    public int PiiRedactedCount { get; init; }
    public IReadOnlyList<string> RedactedPiiTypes { get; init; } = Array.Empty<string>();
    public Dictionary<string, string> ExtractedFields { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public string? FailureReason { get; init; }
}

/// <summary>
/// Request payload for ingesting a single raw log line or a batch of up to 100 raw log lines.
/// </summary>
public sealed record IngestRawLogsRequest
{
    public string? RawLog { get; init; }
    public List<string>? RawLogs { get; init; }
    public string? SourceHint { get; init; }
}

/// <summary>
/// Batch summary returned after decoding and ingesting raw logs through the SIEM pipeline.
/// </summary>
public sealed record IngestRawLogsResponse
{
    public int TotalReceived { get; init; }
    public int IngestedCount { get; init; }
    public int DecodedCount { get; init; }
    public int FailedCount { get; init; }
    public int TotalSigmaMatches { get; init; }
    public int TotalPiiRedacted { get; init; }
    public List<IngestedRawLogItem> Results { get; init; } = new();
}

/// <summary>
/// Per-line decode and ingestion outcome for <see cref="IngestRawLogsResponse"/>.
/// </summary>
public sealed record IngestedRawLogItem
{
    public int Index { get; init; }
    public bool Ingested { get; init; }
    public bool Decoded { get; init; }
    public string DecoderName { get; init; } = string.Empty;
    public string Format { get; init; } = string.Empty;
    public IReadOnlyList<string> AppliedDecoders { get; init; } = Array.Empty<string>();
    public string EventName { get; init; } = string.Empty;
    public string? ClientIp { get; init; }
    public string? UserId { get; init; }
    public string? HttpMethod { get; init; }
    public string? RequestPath { get; init; }
    public int? StatusCode { get; init; }
    public IngestLogResponse? Ingestion { get; init; }
    public string? Error { get; init; }
}
