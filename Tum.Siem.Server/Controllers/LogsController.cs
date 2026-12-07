// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Server.DTOs.Requests;

namespace Tum.Siem.Server.Controllers;

[Authorize]
[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public sealed class LogsController : ControllerBase
{
    private readonly IEventIngestionPipeline _pipeline;
    private readonly ITamperProofLogStorage _storage;
    private readonly ILogQueryStore _queryStore;
    private readonly ILogger<LogsController> _logger;
    private readonly SiemServerOptions _options;

    /// <summary>Time window searched when a log query gives no <c>fromUtc</c>.</summary>
    public static readonly TimeSpan DefaultQueryWindow = TimeSpan.FromHours(24);

    public LogsController(
        IEventIngestionPipeline pipeline,
        ITamperProofLogStorage storage,
        ILogQueryStore queryStore,
        ILogger<LogsController>? logger = null,
        IOptions<SiemServerOptions>? options = null)
    {
        _pipeline = pipeline ?? throw new ArgumentNullException(nameof(pipeline));
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _queryStore = queryStore ?? throw new ArgumentNullException(nameof(queryStore));
        _logger = logger ?? NullLogger<LogsController>.Instance;
        _options = options?.Value ?? new SiemServerOptions();
    }

    private int EffectiveMaxBatchSize => Math.Clamp(_options.MaxIngestBatchSize, 1, 5_000);
    private TimeSpan EffectiveDefaultQueryWindow => TimeSpan.FromHours(Math.Clamp(_options.DefaultLogQueryWindowHours, 1, 8_760));

    /// <summary>
    /// Ingests a raw security telemetry event through WORM chaining, PII sanitization, and Sigma correlation.
    /// </summary>
    [Authorize(Policy = SiemPermissions.LogsIngest)]
    [HttpPost("ingest")]
    [ProducesResponseType(typeof(IngestLogResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> Ingest([FromBody] TumLogEntry? entry, CancellationToken cancellationToken)
    {
        if (entry == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Payload",
                Detail = "Log entry payload cannot be null.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var result = await _pipeline.IngestAsync(entry, cancellationToken);
        return Ok(result);
    }

    /// <summary>Events per batch request.</summary>
    public const int MaxBatchSize = 500;

    /// <summary>
    /// Ingests up to <see cref="MaxBatchSize"/> events in one request. They are sealed into the WORM ledger in list
    /// order with shared (group-commit) fsyncs, so a batch costs about one disk flush instead of one per event; each
    /// event is then evaluated in order, as on the single-event path. The answer lists every event: <c>sealed</c>
    /// events are durable and must not be sent again; resend only the ones that did not seal.
    /// </summary>
    [Authorize(Policy = SiemPermissions.LogsIngest)]
    [HttpPost("ingest/batch")]
    [RequestSizeLimit(8 * 1024 * 1024)]
    [ProducesResponseType(typeof(IngestBatchHttpResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> IngestBatch([FromBody] List<TumLogEntry?>? entries, CancellationToken cancellationToken)
    {
        int maxBatch = EffectiveMaxBatchSize;
        if (entries is not { Count: > 0 } || entries.Count > maxBatch || entries.Any(e => e == null))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Batch",
                Detail = $"Send a JSON array of 1 to {maxBatch} log entries (no nulls).",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var results = await _pipeline.IngestBatchAsync(entries!, cancellationToken);
        var logged = new HashSet<Exception>(ReferenceEqualityComparer.Instance);
        for (int i = 0; i < results.Count; i++)
        {
            // The client only sees a generic retry hint, so the cause has to be in the server log (TS-143).
            // Type and stack only: the message of an error raised before masking may quote raw event data.
            // Once per error: entries deferred behind a failed evaluation share its exception.
            if (results[i].Error is { } error && logged.Add(error))
            {
                try
                {
                    _logger.LogWarning("Batch item {Index} of {Count} ({Sealed}): {ErrorType} (inner {InnerType}) at {StackTrace}",
                        i, results.Count, results[i].SealedEntry != null ? "sealed, evaluation failed" : "not sealed",
                        error.GetType().FullName, error.InnerException?.GetType().FullName, error.StackTrace);
                }
                catch
                {
                    // A failing log provider must not cost the client its per-item receipt.
                }
            }
        }

        var items = results.Select((r, i) => new IngestBatchHttpItem
        {
            Index = i,
            LogId = r.Response?.LogId ?? r.SealedEntry?.LogId,
            Sealed = r.Response != null || r.SealedEntry != null,
            RiskScore = r.Response?.RiskScore,
            Error = r.Error == null ? null : r.SealedEntry != null ? "Sealed, but evaluation failed." : "Not sealed; send it again."
        }).ToList();

        var response = new IngestBatchHttpResponse { Received = entries.Count, Sealed = items.Count(i => i.Sealed), Items = items };
        // Nothing durable at all: the ledger refused the batch, so ask the client to retry it as a whole.
        return response.Sealed == 0 ? StatusCode(StatusCodes.Status503ServiceUnavailable, response) : Ok(response);
    }

    /// <summary>
    /// Executes a Lucene-style query. Runs in ClickHouse over the full history when the columnar store
    /// is configured; otherwise over the recent in-memory ledger window. <c>backend</c> in the result says which.
    /// </summary>
    [Authorize(Policy = SiemPermissions.LogsRead)]
    [HttpGet("query")]
    [ProducesResponseType(typeof(EventQueryResult), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> Query([FromQuery] QueryLogsRequest request, CancellationToken cancellationToken = default)
    {
        request ??= new QueryLogsRequest();

        // Always bounded on both ends: default end is now, default start is one window before the end.
        // Default end: now, rounded up to the whole second, so consoles polling the same view in the same second send the
        // identical query and share one ClickHouse round trip (TS-124). An explicit toUtc is used as given.
        DateTimeOffset to = (request.ToUtc ?? CeilingToSecond(DateTimeOffset.UtcNow)).ToUniversalTime();   // one time basis for checks and maths
        TimeSpan defaultWindow = EffectiveDefaultQueryWindow;
        if (request.FromUtc is null && to - DateTimeOffset.MinValue < defaultWindow)
        {
            return InvalidTimeRange("toUtc is too early to apply the default search window; pass fromUtc.");
        }

        DateTimeOffset from = request.FromUtc ?? to - defaultWindow;
        if (from > to)
        {
            return InvalidTimeRange("fromUtc must be earlier than or equal to toUtc (default: now).");
        }

        var queryRequest = new EventQueryRequest
        {
            Query = string.IsNullOrWhiteSpace(request.Query) ? "*" : request.Query,
            Limit = request.Limit > 0 ? request.Limit : 100,
            Offset = Math.Max(0, request.Offset),
            FromUtc = from,
            ToUtc = to
        };

        var result = await _queryStore.QueryAsync(queryRequest, cancellationToken);
        return Ok(result);
    }

    private static DateTimeOffset CeilingToSecond(DateTimeOffset value)
        => new(value.UtcTicks + (TimeSpan.TicksPerSecond - value.UtcTicks % TimeSpan.TicksPerSecond) % TimeSpan.TicksPerSecond, TimeSpan.Zero);

    private BadRequestObjectResult InvalidTimeRange(string detail) => BadRequest(new ProblemDetails
    {
        Title = "Invalid Time Range",
        Detail = detail,
        Status = StatusCodes.Status400BadRequest
    });

    /// <summary>
    /// Stream of recent tamper-evident logs for real-time console feeds.
    /// </summary>
    [Authorize(Policy = SiemPermissions.LogsRead)]
    [HttpGet("live")]
    [HttpGet("/api/events/live")]
    [ProducesResponseType(typeof(IReadOnlyList<TumLogEntry>), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetLiveFeed([FromQuery] int limit = 30)
    {
        int cappedLimit = Math.Clamp(limit, 1, 200);
        var entries = await _storage.GetRecentEntriesAsync(cappedLimit);
        return Ok(entries);
    }
}

/// <summary>Answer to <c>POST /api/logs/ingest/batch</c>.</summary>
public sealed record IngestBatchHttpResponse
{
    public int Received { get; init; }
    public int Sealed { get; init; }
    public IReadOnlyList<IngestBatchHttpItem> Items { get; init; } = Array.Empty<IngestBatchHttpItem>();
}

/// <summary>One event of a batch, by its position in the request.</summary>
public sealed record IngestBatchHttpItem
{
    public int Index { get; init; }
    public string? LogId { get; init; }

    /// <summary>Durable in the WORM ledger: do not send it again.</summary>
    public bool Sealed { get; init; }

    public double? RiskScore { get; init; }
    public string? Error { get; init; }
}
