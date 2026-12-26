// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Ingests Falco alerts. Falco (modern_ebpf driver) does the kernel tracing and writes one JSON alert per line
/// (<c>json_output: true</c> with <c>file_output</c>); this reader tails that file with <see cref="LogFileTailer"/>,
/// maps each alert to an <see cref="AgentEventDto"/>, and drops what is oversized, malformed, below the minimum
/// priority, or over the per-second rate limit (each counted).
/// </summary>
public sealed class FalcoAlertReader
{
    public const string EventName = "FALCO.ALERT";
    public const int DefaultMaxPendingRetryEvents = 4096;
    private const int MaxMessageChars = 4096;
    private const int MaxFieldValueChars = 512;
    private const int MaxHeaderCharsKept = 1024;

    /// <summary>Falco priorities, most severe first; the index is the rank used for filtering.</summary>
    private static readonly string[] Priorities =
        ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug"];

    /// <summary>The <c>output_fields</c> keys carried on the event, in display order.</summary>
    private static readonly string[] SelectedFields =
    [
        "proc.name", "proc.cmdline", "user.name", "container.id", "container.image.repository",
        "fd.name", "k8s.ns.name", "k8s.pod.name",
    ];

    private readonly LogFileTailer _tailer;
    private readonly string _filePath;
    private readonly int _maxLineBytes;
    private readonly int _minimumRank;
    private readonly int _maxEventsPerSecond;
    private readonly int _maxPendingRetryEvents;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Queue<AgentEventDto> _pendingRetryEvents = new();
    private readonly object _retryLock = new();
    private long _windowStartSecond = long.MinValue;
    private int _windowCount;
    private long _oversized;
    private long _reportedOversized;
    private long _reportedMalformed;
    private long _reportedRateLimited;

    public FalcoAlertReader(
        string alertFilePath,
        string minimumPriority,
        int maxLineBytes,
        int maxEventsPerSecond,
        Func<DateTimeOffset>? clock = null,
        int maxPendingRetryEvents = DefaultMaxPendingRetryEvents)
    {
        if (string.IsNullOrWhiteSpace(alertFilePath))
        {
            throw new ArgumentException("Falco alert file path is required.", nameof(alertFilePath));
        }

        int rank = PriorityRank(minimumPriority);
        if (rank < 0)
        {
            throw new ArgumentException($"Falco priority '{minimumPriority}' is not one of {string.Join(", ", Priorities)}.", nameof(minimumPriority));
        }

        _filePath = Path.GetFullPath(alertFilePath.Trim());
        _tailer = new LogFileTailer([_filePath], startAtEndOnFirstSeen: true, discardOversizedLines: true);
        _minimumRank = rank;
        _maxLineBytes = Math.Clamp(maxLineBytes, 1, AgentOptions.MaxFalcoLineBytes);
        _maxEventsPerSecond = Math.Max(1, maxEventsPerSecond);
        _maxPendingRetryEvents = Math.Max(1, maxPendingRetryEvents);
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Number of undelivered Falco events queued for retry.</summary>
    public int PendingRetryEventCount
    {
        get
        {
            lock (_retryLock)
            {
                return _pendingRetryEvents.Count;
            }
        }
    }

    /// <summary>Alert lines skipped for exceeding the byte limit.</summary>
    public long OversizedLines => _oversized + _tailer.OversizedLinesDiscarded;

    /// <summary>Lines skipped because they were not a Falco JSON alert.</summary>
    public long MalformedLines { get; private set; }

    /// <summary>Alerts dropped for being less severe than the minimum priority.</summary>
    public long BelowPriorityDropped { get; private set; }

    /// <summary>Alerts dropped by the per-second rate limit.</summary>
    public long RateLimitedDropped { get; private set; }

    /// <summary>The reader for the options, or null unless Falco is enabled on Linux.</summary>
    public static FalcoAlertReader? TryCreate(AgentOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!options.FalcoEnabled || !OperatingSystem.IsLinux() || string.IsNullOrWhiteSpace(options.FalcoAlertFilePath))
        {
            return null;
        }

        return new FalcoAlertReader(
            options.FalcoAlertFilePath,
            options.FalcoMinimumPriority,
            options.FalcoMaxLineBytes,
            options.FalcoMaxEventsPerSecond);
    }

    public static bool IsValidPriority(string? priority) => PriorityRank(priority) >= 0;

    /// <summary>Starts at the end of the alert file so alerts from before the agent started are not replayed.</summary>
    public void SeedAtEnd() => _ = _tailer.PollNewLines(1);

    /// <summary>
    /// Restores undelivered Falco events (preserving original <see cref="AgentEventDto.EventId"/> values)
    /// into a bounded FIFO retry queue so they are retried on the next poll without unbounded memory growth.
    /// </summary>
    public void RestoreEvents(IReadOnlyList<AgentEventDto>? events)
    {
        if (events is null || events.Count == 0)
        {
            return;
        }

        lock (_retryLock)
        {
            foreach (AgentEventDto ev in events)
            {
                _pendingRetryEvents.Enqueue(ev);
                while (_pendingRetryEvents.Count > _maxPendingRetryEvents)
                {
                    _pendingRetryEvents.Dequeue();
                }
            }
        }
    }

    /// <summary>Drains previously undelivered events first, then reads new alerts appended since the last poll.</summary>
    public IReadOnlyList<AgentEventDto> PollNewEvents(int maxLines = 200)
    {
        int limit = Math.Max(1, maxLines);
        var events = new List<AgentEventDto>();

        lock (_retryLock)
        {
            while (events.Count < limit && _pendingRetryEvents.Count > 0)
            {
                events.Add(_pendingRetryEvents.Dequeue());
            }
        }

        if (events.Count < limit)
        {
            foreach (TailedLogLine line in _tailer.PollNewLines(limit - events.Count))
            {
                AgentEventDto? dto = Accept(line.Line);
                if (dto is not null)
                {
                    events.Add(dto);
                }
            }
        }

        return events;
    }

    /// <summary>A one-line summary of what was dropped since the last call, or null when nothing was.</summary>
    public string? TakeDropReport()
    {
        long oversized = OversizedLines - _reportedOversized;
        long malformed = MalformedLines - _reportedMalformed;
        long limited = RateLimitedDropped - _reportedRateLimited;
        if (oversized == 0 && malformed == 0 && limited == 0)
        {
            return null;
        }

        _reportedOversized = OversizedLines;
        _reportedMalformed = MalformedLines;
        _reportedRateLimited = RateLimitedDropped;
        return $"[TUM-AGENT] Falco dropped oversized={oversized} malformed={malformed} rateLimited={limited} (totals {OversizedLines}/{MalformedLines}/{RateLimitedDropped})";
    }

    private AgentEventDto? Accept(string line)
    {
        if (Encoding.UTF8.GetByteCount(line) > _maxLineBytes)
        {
            _oversized++;
            return null;
        }

        AgentEventDto? dto = ParseAlert(line, _filePath, out int rank);
        if (dto is null)
        {
            MalformedLines++;
            return null;
        }

        if (rank > _minimumRank)
        {
            BelowPriorityDropped++;
            return null;
        }

        long second = _clock().ToUnixTimeSeconds();
        if (second != _windowStartSecond)
        {
            _windowStartSecond = second;
            _windowCount = 0;
        }

        if (_windowCount >= _maxEventsPerSecond)
        {
            RateLimitedDropped++;
            return null;
        }

        _windowCount++;
        return dto;
    }

    /// <summary>Maps one Falco JSON line to an event, or null when it is not a Falco alert.</summary>
    public static AgentEventDto? ParseAlert(string line, string sourcePath) => ParseAlert(line, sourcePath, out _);

    private static AgentEventDto? ParseAlert(string line, string sourcePath, out int rank)
    {
        try
        {
            return ParseAlertCore(line, sourcePath, out rank);
        }
        catch (InvalidOperationException)
        {
            // A string that deserialized as a JsonElement can still fail to decode later (e.g. a lone surrogate).
            rank = -1;
            return null;
        }
    }

    private static AgentEventDto? ParseAlertCore(string line, string sourcePath, out int rank)
    {
        rank = -1;
        FalcoAlert? alert;
        try
        {
            alert = JsonSerializer.Deserialize(line, FalcoJsonContext.Default.FalcoAlert);
        }
        catch (JsonException)
        {
            return null;
        }

        if (alert is null || string.IsNullOrWhiteSpace(alert.Rule))
        {
            return null;
        }

        rank = PriorityRank(alert.Priority);
        if (rank < 0)
        {
            return null;
        }

        var message = new StringBuilder();
        message.Append("[falco] ").Append(alert.Rule.Trim()).Append(" (").Append(Priorities[rank]).Append(')');
        int headerLength = Math.Min(message.Length, MaxHeaderCharsKept);
        if (!string.IsNullOrWhiteSpace(alert.Output))
        {
            message.Append(": ").Append(alert.Output.Trim());
        }

        if (alert.OutputFields is not null)
        {
            foreach (string key in SelectedFields)
            {
                if (alert.OutputFields.TryGetValue(key, out JsonElement value) && FieldText(value) is { Length: > 0 } text)
                {
                    message.Append(" | ").Append(key).Append('=').Append(text);
                }
            }
        }

        // Tags, source and hostname come last but are kept: the output and fields before them are cut first.
        var tags = new StringBuilder();
        var origin = new StringBuilder();
        if (alert.Tags is { Count: > 0 })
        {
            // MITRE ids (T1059) and tactic tags (mitre_execution) pass through untouched.
            tags.Append(" | tags=").Append(string.Join(',', alert.Tags.Where(t => !string.IsNullOrWhiteSpace(t)).Select(t => t.Trim())));
        }

        if (!string.IsNullOrWhiteSpace(alert.Source))
        {
            origin.Append(" | source=").Append(Cap(alert.Source.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(alert.Hostname))
        {
            origin.Append(" | hostname=").Append(Cap(alert.Hostname.Trim()));
        }

        tags.Length = Math.Min(tags.Length, MaxMessageChars - origin.Length - headerLength);
        message.Length = Math.Min(message.Length, MaxMessageChars - origin.Length - tags.Length);
        message.Append(tags).Append(origin);
        return new AgentEventDto
        {
            EventName = EventName,
            Severity = MapSeverity(rank),
            Message = message.ToString(),
            SourcePath = sourcePath,
            Category = "SecurityThreat",
            TimestampUtc = ParseTime(alert.Time),
        };
    }

    private static int PriorityRank(string? priority)
    {
        if (string.IsNullOrWhiteSpace(priority))
        {
            return -1;
        }

        string p = priority.Trim();
        if (p.Equals("Info", StringComparison.OrdinalIgnoreCase))
        {
            return Array.IndexOf(Priorities, "Informational");
        }

        for (int i = 0; i < Priorities.Length; i++)
        {
            if (Priorities[i].Equals(p, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    // Agent/server severity scale: Trace, Debug, Information, Warning, Error, Critical.
    private static string MapSeverity(int rank) => rank switch
    {
        <= 2 => "Critical",
        3 => "Error",
        4 => "Warning",
        <= 6 => "Information",
        _ => "Debug",
    };

    private static DateTimeOffset ParseTime(string? time) =>
        !string.IsNullOrWhiteSpace(time) &&
        DateTimeOffset.TryParse(time, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset parsed)
            ? parsed
            : DateTimeOffset.UtcNow;

    private static string? FieldText(JsonElement value)
    {
        string? text = value.ValueKind switch
        {
            JsonValueKind.String => value.GetString(),
            JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => value.GetRawText(),
            _ => null,
        };

        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        return Cap(text.Trim());
    }

    private static string Cap(string text) => text.Length > MaxFieldValueChars ? text[..MaxFieldValueChars] : text;
}

/// <summary>The parts of a Falco JSON alert the agent reads.</summary>
internal sealed class FalcoAlert
{
    [JsonPropertyName("time")] public string? Time { get; set; }
    [JsonPropertyName("rule")] public string? Rule { get; set; }
    [JsonPropertyName("priority")] public string? Priority { get; set; }
    [JsonPropertyName("output")] public string? Output { get; set; }
    [JsonPropertyName("source")] public string? Source { get; set; }
    [JsonPropertyName("hostname")] public string? Hostname { get; set; }
    [JsonPropertyName("tags")] public List<string>? Tags { get; set; }
    [JsonPropertyName("output_fields")] public Dictionary<string, JsonElement>? OutputFields { get; set; }
}

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = false)]
[JsonSerializable(typeof(FalcoAlert))]
internal sealed partial class FalcoJsonContext : JsonSerializerContext
{
}
