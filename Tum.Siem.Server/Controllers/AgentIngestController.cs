// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Memory;
using Tum.Log.Core.Interfaces;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Batch envelope submitted by enrolled standalone endpoint agents to POST /api/agents/{agentId}/events.
/// </summary>
public sealed record AgentEventBatchRequest
{
    public IReadOnlyList<AgentSubmittedEventDto>? Events { get; init; }
}

/// <summary>
/// Individual FIM alert or tailed log event submitted by an authenticated endpoint agent.
/// </summary>
public sealed record AgentSubmittedEventDto
{
    /// <summary>Agent-assigned id, the same on every retry; an event whose id was already sealed is not sealed again.</summary>
    public string? EventId { get; init; }
    public string? EventName { get; init; }
    public string? Severity { get; init; }
    public string? Message { get; init; }
    public string? SourcePath { get; init; }
    public string? FileHashBefore { get; init; }
    public string? FileHashAfter { get; init; }
    public string? Category { get; init; }
    public DateTimeOffset? TimestampUtc { get; init; }

    /// <summary>YARA rule names and tags the agent matched against <see cref="SourcePath"/> (FIM.YARA_MATCH events).</summary>
    public IReadOnlyList<string>? YaraRules { get; init; }
    public IReadOnlyList<string>? YaraTags { get; init; }
}

/// <summary>
/// Response returned after ingesting a validated endpoint agent event batch.
/// </summary>
public sealed record AgentEventBatchResponse
{
    public string AgentId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public int IngestedCount { get; init; }
    public IReadOnlyList<string> LogIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<IngestLogResponse> Results { get; init; } = Array.Empty<IngestLogResponse>();
}

/// <summary>
/// Dedicated endpoint for enrolled endpoint agents to submit FIM alerts and tailed log batches
/// authenticated via constant-time X-Agent-Token verification.
/// </summary>
[AllowAnonymous]
[ApiController]
[Route("api/agents")]
[Produces("application/json")]
public sealed class AgentIngestController : ControllerBase
{
    public const int MaxEventsPerBatch = 100;
    public const int MaxEventIdLength = 128;

    // Events already sealed, by agent and EventId. A batch that failed part-way is retried whole by the agent; the
    // events that did seal are answered from here instead of being appended a second time, and one whose processing
    // failed after the seal is finished on the retry (ResumeSealedAsync) before it is answered.
    // ponytail: in-memory, per server process and 15 min. The agent retries within seconds, so that covers it; a retry
    // that lands after a restart or on another replica can still duplicate. A ledger-side index would close that.
    private static readonly MemoryCache SealedEvents = new(new MemoryCacheOptions { SizeLimit = 200_000 });
    private static readonly TimeSpan SealedEventTtl = TimeSpan.FromMinutes(15);
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, SemaphoreSlim> AgentGates = new(StringComparer.Ordinal);

    /// <summary>A sealed event: its final response, or the sealed entry whose processing is still to finish.</summary>
    private sealed record SealedEvent(IngestLogResponse? Done, TumLogEntry? Unfinished);

    private static void Remember(string key, SealedEvent state)
        => SealedEvents.Set(key, state, new MemoryCacheEntryOptions { Size = 1, AbsoluteExpirationRelativeToNow = SealedEventTtl });

    private static readonly Dictionary<string, string> CanonicalSeverities =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Trace"] = "Trace",
            ["Debug"] = "Debug",
            ["Information"] = "Information",
            ["Info"] = "Information",
            ["Warning"] = "Warning",
            ["Warn"] = "Warning",
            ["Error"] = "Error",
            ["Critical"] = "Critical"
        };

    private readonly IAgentFleetService _agentFleet;
    private readonly IEventIngestionPipeline _pipeline;
    private readonly ILogDecoderPipeline? _decoders;

    public AgentIngestController(
        IAgentFleetService agentFleet,
        IEventIngestionPipeline pipeline,
        ILogDecoderPipeline? decoders = null)
    {
        _agentFleet = agentFleet ?? throw new ArgumentNullException(nameof(agentFleet));
        _pipeline = pipeline ?? throw new ArgumentNullException(nameof(pipeline));
        _decoders = decoders;
    }

    /// <summary>
    /// Ingests a batch of up to 100 FIM or tailed log events from an enrolled endpoint agent
    /// directly into the WORM Merkle ledger, PII masking, Sigma rule engine, and live attack feed.
    /// </summary>
    [HttpPost("{agentId}/events")]
    [ProducesResponseType(typeof(AgentEventBatchResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> IngestEvents(
        string agentId,
        [FromBody] AgentEventBatchRequest? request,
        [FromHeader(Name = AgentsController.AgentTokenHeaderName)] string? agentToken = null,
        CancellationToken cancellationToken = default)
    {
        // Fail-closed authentication first via X-Agent-Token constant-time verification.
        if (string.IsNullOrWhiteSpace(agentToken))
        {
            return Unauthorized(new ProblemDetails
            {
                Title = "Agent Authentication Required",
                Detail = $"Missing required '{AgentsController.AgentTokenHeaderName}' header.",
                Status = StatusCodes.Status401Unauthorized
            });
        }

        AgentSummaryDto? agent = _agentFleet.RecordHeartbeat(agentId, agentToken, new AgentHeartbeatRequest());
        if (agent == null)
        {
            return Unauthorized(new ProblemDetails
            {
                Title = "Agent Authentication Failed",
                Detail = "Invalid agent identifier or X-Agent-Token.",
                Status = StatusCodes.Status401Unauthorized
            });
        }

        if (request?.Events == null || request.Events.Count == 0)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Agent Event Batch",
                Detail = "A non-empty 'events' array is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (request.Events.Count > MaxEventsPerBatch)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Agent Event Batch Too Large",
                Detail = $"A maximum of {MaxEventsPerBatch} events may be submitted per batch.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        string clientIp = !string.IsNullOrWhiteSpace(agent.IpAddress)
            ? agent.IpAddress
            : HttpContext?.Connection?.RemoteIpAddress?.ToString() ?? "unknown";

        if (request.Events.Any(e => e?.EventId is { Length: > MaxEventIdLength }))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Agent Event Batch",
                Detail = $"'eventId' may be at most {MaxEventIdLength} characters.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        // Each id is looked up before any event is sealed, so a repeated id in one batch would seal twice. The agent
        // assigns a fresh id per event, so a repeat is a bug or a forged batch: reject it. Events without an id are fine.
        var ids = request.Events.Select(e => e?.EventId?.Trim()).Where(id => !string.IsNullOrEmpty(id)).ToList();
        if (ids.Count != ids.Distinct(StringComparer.Ordinal).Count())
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Agent Event Batch",
                Detail = "'eventId' values must be unique within a batch.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        // One request per agent at a time: a retry that arrives while the first attempt is still sealing waits for it
        // and then finds its events in SealedEvents, instead of submitting them a second time. Released on failure too.
        // ponytail: per-agent, not per-event; agents send one batch at a time, so this costs nothing in practice.
        var gate = AgentGates.GetOrAdd(agent.AgentId, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await IngestUnderGateAsync(request, agent, clientIp, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task<IActionResult> IngestUnderGateAsync(AgentEventBatchRequest request, AgentSummaryDto agent, string clientIp, CancellationToken cancellationToken)
    {
        string applicationName = $"agent:{agent.Hostname}";

        // The agent's events belong to the tenant that enrolled it (the request itself is anonymous).
        using var tenantScope = TenantScope.Use(agent.TenantId);
        var submittedEvents = (request.Events ?? []).Where(submitted => submitted != null).ToList();
        var answers = new IngestLogResponse?[submittedEvents.Count];
        var fresh = new List<(int Index, string? Key, TumLogEntry Entry)>();
        var unfinished = new List<(int Index, string Key, TumLogEntry Raw, TumLogEntry Sealed)>();
        for (int i = 0; i < submittedEvents.Count; i++)
        {
            string? key = string.IsNullOrWhiteSpace(submittedEvents[i].EventId) ? null : $"{agent.AgentId}/{submittedEvents[i].EventId!.Trim()}";
            var raw = MapToLogEntry(submittedEvents[i], agent, applicationName, clientIp, _decoders);
            if (key != null && SealedEvents.TryGetValue(key, out SealedEvent? earlier) && earlier != null)
            {
                if (earlier.Done is { } done)
                {
                    answers[i] = done;   // sealed and processed by an earlier attempt of this batch
                }
                else
                {
                    unfinished.Add((i, key, raw, earlier.Unfinished!));   // sealed earlier, processing still owed
                }
            }
            else
            {
                fresh.Add((i, key, raw));
            }
        }

        // Finish what an earlier attempt sealed but could not process, without appending it again.
        Exception? firstError = null;
        foreach (var (index, key, raw, sealedEntry) in unfinished)
        {
            try
            {
                answers[index] = await _pipeline.ResumeSealedAsync(raw, sealedEntry, cancellationToken).ConfigureAwait(false);
                Remember(key, new SealedEvent(answers[index], null));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                firstError ??= ex;   // still owed; the next retry tries again
            }
        }

        // One batch: the ledger seals it with shared (group-commit) fsyncs, in submission order, then each event is
        // evaluated in order. A storage failure still fails the request (500), as it did per event, so the agent retries;
        // every event that did seal is remembered first, so the retry does not append it again.
        var batch = fresh.Count == 0
            ? Array.Empty<IngestBatchResult>()
            : await _pipeline.IngestBatchAsync(fresh.Select(f => f.Entry).ToList(), cancellationToken).ConfigureAwait(false);
        for (int j = 0; j < batch.Count; j++)
        {
            if (batch[j].Response is { } response)
            {
                answers[fresh[j].Index] = response;
                if (fresh[j].Key is { } key)
                {
                    Remember(key, new SealedEvent(response, null));
                }
            }
            else if (batch[j].SealedEntry is { } sealedEntry && fresh[j].Key is { } pendingKey)
            {
                Remember(pendingKey, new SealedEvent(null, sealedEntry));
            }

            firstError ??= batch[j].Error;
        }

        if (firstError != null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(firstError).Throw();
        }

        var results = answers.Select(r => r!).ToList();
        var logIds = results.Select(r => r.LogId).ToList();

        if (results.Count == 0)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Agent Event Batch",
                Detail = "Batch contained no valid event entries.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(new AgentEventBatchResponse
        {
            AgentId = agent.AgentId,
            Hostname = agent.Hostname,
            IngestedCount = results.Count,
            LogIds = logIds,
            Results = results
        });
    }

    /// <summary>The agent's tailed-log event name: its message is a raw log line from a file on the host.</summary>
    public const string TailedLogLineEvent = "AGENT.LOG_LINE";

    private static TumLogEntry MapToLogEntry(
        AgentSubmittedEventDto submitted,
        AgentSummaryDto agent,
        string applicationName,
        string clientIp,
        ILogDecoderPipeline? decoders = null)
    {
        // A tailed log line is decoded like syslog or the decoder API would (nginx, sshd, auditd, Spring, PHP-FPM ...),
        // so it reaches Sigma with its structured fields; the agent's identity stays on the entry.
        if (decoders != null && string.Equals(submitted.EventName?.Trim(), TailedLogLineEvent, StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(submitted.Message) && decoders.Decode(submitted.Message.Trim()) is { Success: true } decoded)
        {
            var entry = decoded.ToTumLogEntry(applicationName);
            if (decoded.TimestampUtc == null && submitted.TimestampUtc is { } capturedAt)
            {
                entry.TimestampUtc = capturedAt;
            }

            if (string.IsNullOrWhiteSpace(decoded.ClientIp))
            {
                entry.ClientIp = clientIp;   // the line names no client: attribute it to the agent's host
            }

            var attributes = entry.Attributes ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrWhiteSpace(decoded.ApplicationName))
            {
                attributes["source_app"] = decoded.ApplicationName;   // e.g. nginx; ApplicationName stays "agent:<host>"
            }

            entry.ApplicationName = applicationName;
            entry.AuthenticatedAgentId = agent.AgentId;
            attributes["agent_id"] = agent.AgentId;

            // Hostname is the enrolled agent that read the file; a host the line itself names is kept beside it.
            if (attributes.TryGetValue(TumLogAttributes.Hostname, out string? named) &&
                !string.Equals(named, agent.Hostname, StringComparison.OrdinalIgnoreCase))
            {
                attributes["log_hostname"] = named;
            }

            attributes[TumLogAttributes.Hostname] = agent.Hostname;
            if (!string.IsNullOrWhiteSpace(submitted.SourcePath))
            {
                attributes["source_path"] = submitted.SourcePath.Trim();
            }

            entry.Attributes = attributes;
            var payload = new StringBuilder(entry.PayloadSanitized);
            AppendMetadataField(payload, "agentId", agent.AgentId);
            AppendMetadataField(payload, "sourcePath", submitted.SourcePath);
            entry.PayloadSanitized = payload.ToString();
            return entry;
        }

        string eventName = string.IsNullOrWhiteSpace(submitted.EventName)
            ? "AGENT.EVENT"
            : submitted.EventName.Trim();

        bool isFimEvent = eventName.StartsWith("FIM.", StringComparison.OrdinalIgnoreCase) ||
                          !string.IsNullOrWhiteSpace(submitted.FileHashBefore) ||
                          !string.IsNullOrWhiteSpace(submitted.FileHashAfter);

        string severity = NormalizeSeverity(submitted.Severity);
        LogCategory category = ParseCategory(submitted.Category, isFimEvent);

        var payloadBuilder = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(submitted.Message))
        {
            payloadBuilder.Append(submitted.Message.Trim());
        }

        AppendMetadataField(payloadBuilder, "agentId", agent.AgentId);
        AppendMetadataField(payloadBuilder, "sourcePath", submitted.SourcePath);
        AppendMetadataField(payloadBuilder, "fileHashBefore", submitted.FileHashBefore);
        AppendMetadataField(payloadBuilder, "fileHashAfter", submitted.FileHashAfter);
        AppendMetadataField(payloadBuilder, "yaraRules", JoinBounded(submitted.YaraRules, MaxYaraRules));
        AppendMetadataField(payloadBuilder, "yaraTags", JoinBounded(submitted.YaraTags, MaxYaraTags));

        var nativeAttributes = BuildNativeLogSourceAttributes(eventName, submitted.SourcePath, isFimEvent);

        return new TumLogEntry
        {
            TimestampUtc = submitted.TimestampUtc ?? DateTimeOffset.UtcNow,
            EventName = eventName,
            Category = category,
            Severity = severity,
            ApplicationName = applicationName,
            AuthenticatedAgentId = agent.AgentId,
            ClientIp = clientIp,
            RequestPath = string.IsNullOrWhiteSpace(submitted.SourcePath) ? null : submitted.SourcePath.Trim(),
            StandardAction = isFimEvent ? "FILE.INTEGRITY" : "ENDPOINT.TELEMETRY",
            PayloadSanitized = payloadBuilder.ToString(),
            Attributes = nativeAttributes
        };
    }

    [NonAction]
    public static Dictionary<string, string>? BuildNativeLogSourceAttributes(
        string eventName,
        string? sourcePath,
        bool isFimEvent)
    {
        var attrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        if (isFimEvent)
        {
            TumLogAttributes.SetLogSource(attrs, "tumlog", "fim", "file_modification");
        }
        else if (eventName.StartsWith("SysmonEvent_", StringComparison.OrdinalIgnoreCase))
        {
            string? cat = eventName switch
            {
                _ when eventName.StartsWith("SysmonEvent_1_", StringComparison.OrdinalIgnoreCase) => "process_creation",
                _ when eventName.StartsWith("SysmonEvent_3_", StringComparison.OrdinalIgnoreCase) => "network_connection",
                _ when eventName.StartsWith("SysmonEvent_10_", StringComparison.OrdinalIgnoreCase) => "process_access",
                _ when eventName.StartsWith("SysmonEvent_11_", StringComparison.OrdinalIgnoreCase) => "file_event",
                _ when eventName.StartsWith("SysmonEvent_12_", StringComparison.OrdinalIgnoreCase)
                    || eventName.StartsWith("SysmonEvent_13_", StringComparison.OrdinalIgnoreCase)
                    || eventName.StartsWith("SysmonEvent_14_", StringComparison.OrdinalIgnoreCase) => "registry_event",
                _ => null
            };
            TumLogAttributes.SetLogSource(attrs, "windows", "sysmon", cat);
        }
        else if (eventName.StartsWith("WindowsEvent_", StringComparison.OrdinalIgnoreCase))
        {
            string service = !string.IsNullOrWhiteSpace(sourcePath) && sourcePath.StartsWith("winevt://", StringComparison.OrdinalIgnoreCase)
                ? sourcePath[9..].Trim()
                : (eventName.Split('_') is { Length: >= 2 } p ? p[1] : "windows");
            if (service.Contains("Sysmon", StringComparison.OrdinalIgnoreCase))
            {
                service = "sysmon";
            }

            string[] parts = eventName.Split('_');
            string? cat = parts.Length >= 3 && parts[^1] == "4688" && service.Contains("security", StringComparison.OrdinalIgnoreCase)
                ? "process_creation"
                : null;
            TumLogAttributes.SetLogSource(attrs, "windows", service, cat);
        }
        else if (eventName.StartsWith("Journald_", StringComparison.OrdinalIgnoreCase))
        {
            string unit = eventName.Length > 9 ? eventName[9..] : string.Empty;
            string? cat = unit.Contains("ssh", StringComparison.OrdinalIgnoreCase) || unit.Contains("sudo", StringComparison.OrdinalIgnoreCase)
                ? "authentication"
                : null;
            TumLogAttributes.SetLogSource(attrs, "linux", "systemd-journald", cat);
        }
        else if (!string.IsNullOrWhiteSpace(sourcePath))
        {
            if (sourcePath.StartsWith("winevt://", StringComparison.OrdinalIgnoreCase))
            {
                TumLogAttributes.SetLogSource(attrs, "windows", sourcePath[9..], null);
            }
            else if (sourcePath.StartsWith("journald://", StringComparison.OrdinalIgnoreCase))
            {
                TumLogAttributes.SetLogSource(attrs, "linux", "systemd-journald", null);
            }
        }

        return TumLogAttributes.Normalize(attrs);
    }

    public const int MaxYaraRules = 32;
    public const int MaxYaraTags = 64;
    private const int MaxYaraNameLength = 128;

    private static string? JoinBounded(IReadOnlyList<string>? values, int maxCount)
    {
        if (values is null || values.Count == 0)
        {
            return null;
        }

        return string.Join(",", values
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Select(v => v.Trim().Length > MaxYaraNameLength ? v.Trim()[..MaxYaraNameLength] : v.Trim())
            .Take(maxCount));
    }

    private static void AppendMetadataField(StringBuilder sb, string key, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        if (sb.Length > 0)
        {
            sb.Append(" | ");
        }

        sb.Append(key).Append('=').Append(value.Trim());
    }

    private static string NormalizeSeverity(string? severity)
    {
        if (!string.IsNullOrWhiteSpace(severity) &&
            CanonicalSeverities.TryGetValue(severity.Trim(), out string? canonical))
        {
            return canonical;
        }

        return "Information";
    }

    private static LogCategory ParseCategory(string? category, bool isFimEvent)
    {
        if (!string.IsNullOrWhiteSpace(category) &&
            Enum.TryParse<LogCategory>(category.Trim(), ignoreCase: true, out LogCategory parsed) &&
            Enum.IsDefined(typeof(LogCategory), parsed))
        {
            return parsed;
        }

        return isFimEvent ? LogCategory.SecurityThreat : LogCategory.AuditTrail;
    }
}
