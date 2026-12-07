// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Native Linux <c>systemd-journald</c> reader using structured <c>journalctl --output=json</c>
/// with atomic <c>__CURSOR</c> checkpointing, deadline-bounded reads, and strict <c>ArgumentList</c> invocation.
/// </summary>
public sealed class SystemdJournaldReader
{
    private const int JournalctlDeadlineMs = 3000;

    private static readonly string[] JournalctlCandidatePaths =
    [
        "/usr/bin/journalctl",
        "/bin/journalctl",
        "/usr/sbin/journalctl",
    ];

    // A journalctl -p value: one level or a "from..to" range, by number or name.
    private static readonly System.Text.RegularExpressions.Regex PriorityPattern = new(
        @"^(?:[0-7]|emerg|alert|crit|err|warning|notice|info|debug)(?:\.\.(?:[0-7]|emerg|alert|crit|err|warning|notice|info|debug))?$",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private readonly IReadOnlyList<string> _units;
    private readonly string? _priority;
    private readonly Func<int, string?, bool, (List<string> Lines, int ExitCode)>? _runJournalctl;
    private readonly string? _cursorDirectory;
    private readonly object _lock = new();
    private string? _lastCursor;
    private string? _pendingCursor;
    private bool _seededEmpty;
    private bool _journalctlMissing;

    /// <param name="priority">Optional journalctl <c>-p</c> filter; see <see cref="IsValidPriority"/>.</param>
    /// <param name="runJournalctl">Test seam replacing the journalctl process: (maxLines, cursor, filtered by unit/priority) to (lines, exit code).</param>
    /// <exception cref="ArgumentException"><paramref name="priority"/> is not a journalctl priority or range.</exception>
    public SystemdJournaldReader(
        IEnumerable<string>? units = null,
        string? cursorDirectory = null,
        string? priority = null,
        Func<int, string?, bool, (List<string> Lines, int ExitCode)>? runJournalctl = null)
    {
        if (!string.IsNullOrWhiteSpace(priority) && !IsValidPriority(priority))
        {
            throw new ArgumentException(
                $"Journald priority '{priority}' is not 0-7, a level name (emerg..debug), or a range such as err..warning.",
                nameof(priority));
        }

        _priority = string.IsNullOrWhiteSpace(priority) ? null : priority.Trim().ToLowerInvariant();
        _runJournalctl = runJournalctl;
        _units = units is null
            ? Array.Empty<string>()
            : units.Where(u => !string.IsNullOrWhiteSpace(u)).Select(u => u.Trim()).Distinct(StringComparer.Ordinal).ToArray();
        _cursorDirectory = string.IsNullOrWhiteSpace(cursorDirectory) ? null : Path.GetFullPath(cursorDirectory.Trim());
        _lastCursor = LoadCursor();
    }

    public string? CommittedCursor
    {
        get { lock (_lock) { return _lastCursor; } }
    }

    /// <summary>
    /// Seeds the initial cursor at the latest journal entry (or marks startup boundary if empty)
    /// when no persisted cursor exists.
    /// </summary>
    [ExcludeFromCodeCoverage(Justification = "Invokes Linux journalctl binary.")]
    public void SeedAtEnd()
    {
        if ((_runJournalctl is null && !OperatingSystem.IsLinux()) || _journalctlMissing || !string.IsNullOrWhiteSpace(_lastCursor) || _seededEmpty)
        {
            return;
        }

        lock (_lock)
        {
            if (!string.IsNullOrWhiteSpace(_lastCursor) || _seededEmpty)
            {
                return;
            }

            // Seek to the newest entry of any unit and priority: with -u/-p, a journal whose existing entries all fall
            // outside the filters would leave no start position, and the first poll would read only a tail window of
            // what arrived. Polls from this cursor still apply the filters.
            (var lines, int exitCode) = RunJournalctl(maxLines: 1, cursor: null, applyFilters: false);
            foreach (string line in lines)
            {
                (_, string? cursor) = ParseJournalJsonLine(line);
                if (!string.IsNullOrWhiteSpace(cursor))
                {
                    _lastCursor = cursor;
                    SaveCursor(cursor);
                    return;
                }
            }

            if (exitCode == 0)
            {
                _seededEmpty = true;
            }
        }
    }

    /// <summary>
    /// Polls new structured journald events since the last <c>__CURSOR</c>.
    /// Call <see cref="CommitCheckpoints"/> after the SIEM accepts the batch.
    /// </summary>
    [ExcludeFromCodeCoverage(Justification = "Invokes Linux journalctl binary.")]
    public IReadOnlyList<AgentEventDto> PollNewEvents(int maxEvents = 200)
    {
        if ((_runJournalctl is null && !OperatingSystem.IsLinux()) || _journalctlMissing || maxEvents <= 0)
        {
            return Array.Empty<AgentEventDto>();
        }

        var results = new List<AgentEventDto>();
        lock (_lock)
        {
            string? startCursor = _pendingCursor ?? _lastCursor;
            (var lines, int exitCode) = RunJournalctl(maxLines: maxEvents + 1, cursor: startCursor);

            // Recover from a stale/rejected cursor by resetting to tail instead of staying stuck.
            if (exitCode != 0 && !string.IsNullOrWhiteSpace(startCursor))
            {
                _lastCursor = null;
                _pendingCursor = null;
                (lines, _) = RunJournalctl(maxLines: maxEvents, cursor: null);
                startCursor = null;
            }

            bool skippedInclusive = false;
            foreach (string line in lines)
            {
                (AgentEventDto? dto, string? cursor) = ParseJournalJsonLine(line);
                if (!skippedInclusive && !string.IsNullOrWhiteSpace(startCursor) && string.Equals(cursor, startCursor, StringComparison.Ordinal))
                {
                    skippedInclusive = true;
                    continue;
                }

                if (dto is not null)
                {
                    if (results.Count >= maxEvents)
                    {
                        break;
                    }

                    results.Add(dto);
                    if (!string.IsNullOrWhiteSpace(cursor))
                    {
                        _pendingCursor = cursor;
                    }
                }
                else if (!string.IsNullOrWhiteSpace(cursor))
                {
                    _pendingCursor = cursor;
                }
            }
        }

        return results;
    }

    /// <summary>
    /// Persists the pending journald cursor after the SIEM server confirms batch ingestion.
    /// </summary>
    public void CommitCheckpoints()
    {
        lock (_lock)
        {
            if (!string.IsNullOrWhiteSpace(_pendingCursor))
            {
                _lastCursor = _pendingCursor;
                SaveCursor(_pendingCursor);
                _pendingCursor = null;
            }
        }
    }

    /// <summary>
    /// Discards the unacknowledged cursor after a failed SIEM send so the next poll retries those events.
    /// </summary>
    public void ResetPendingCheckpoints()
    {
        lock (_lock)
        {
            _pendingCursor = null;
        }
    }

    public static string? ResolveJournalctlPath(Func<string, bool>? fileExists = null)
    {
        var check = fileExists ?? File.Exists;
        foreach (string candidate in JournalctlCandidatePaths)
        {
            if (check(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    /// <summary>True for a journalctl <c>-p</c> value: 0-7 or emerg..debug, optionally as a <c>from..to</c> range.</summary>
    public static bool IsValidPriority(string? priority) =>
        !string.IsNullOrWhiteSpace(priority) && MatchesPriority(priority.Trim());

    private static bool MatchesPriority(string priority)
    {
        try
        {
            return PriorityPattern.IsMatch(priority);
        }
        catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
        {
            return false; // treat as invalid
        }
    }

    public static IReadOnlyList<string> BuildJournalctlArgs(int maxLines, string? cursor, IReadOnlyList<string> units, string? priority = null)
    {
        var args = new List<string> { "--output=json", "--no-pager" };
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            args.Add($"--cursor={cursor}");
        }
        else
        {
            args.Add($"--lines={Math.Max(1, maxLines)}");
        }

        foreach (string unit in units)
        {
            args.Add("-u");
            args.Add(unit);
        }

        if (IsValidPriority(priority))
        {
            args.Add("-p");
            args.Add(priority!.Trim().ToLowerInvariant());
        }

        return args;
    }

    public static (AgentEventDto? Event, string? Cursor) ParseJournalJsonLine(string jsonLine)
    {
        if (string.IsNullOrWhiteSpace(jsonLine))
        {
            return (null, null);
        }

        try
        {
            using var doc = JsonDocument.Parse(jsonLine);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return (null, null);
            }

            string? cursor = ReadStringProp(root, "__CURSOR");
            string unit = ReadStringProp(root, "_SYSTEMD_UNIT")
                ?? ReadStringProp(root, "SYSLOG_IDENTIFIER")
                ?? ReadStringProp(root, "_COMM")
                ?? "journald";

            string? message = ReadMessageProp(root);
            if (string.IsNullOrWhiteSpace(message))
            {
                if (string.IsNullOrWhiteSpace(cursor))
                {
                    return (null, null);
                }

                message = $"[{unit}] (journald entry with non-inline or empty MESSAGE)";
            }

            string priority = ReadStringProp(root, "PRIORITY") ?? "6";
            DateTimeOffset timestampUtc = DateTimeOffset.UtcNow;
            string? rtMicros = ReadStringProp(root, "__REALTIME_TIMESTAMP");
            if (!string.IsNullOrWhiteSpace(rtMicros) &&
                long.TryParse(rtMicros, NumberStyles.Integer, CultureInfo.InvariantCulture, out long micros) &&
                micros > 0)
            {
                timestampUtc = DateTimeOffset.FromUnixTimeMilliseconds(micros / 1000);
            }

            string sanitizedUnit = new string(unit.Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_' ? c : '_').ToArray());
            var dto = new AgentEventDto
            {
                EventId = !string.IsNullOrWhiteSpace(cursor)
                    ? $"jnl_{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(cursor)))[..24]}"
                    : Guid.NewGuid().ToString("N"),
                EventName = $"Journald_{sanitizedUnit}",
                Severity = MapSyslogPriorityToSeverity(priority),
                Message = message.Length > 4096 ? message[..4096] : message,
                SourcePath = $"journald://{unit}",
                Category = unit.Contains("sshd", StringComparison.OrdinalIgnoreCase) || unit.Contains("sudo", StringComparison.OrdinalIgnoreCase)
                    ? "SecurityAlert"
                    : "AuditTrail",
                TimestampUtc = timestampUtc,
            };

            return (dto, cursor);
        }
        catch
        {
            return (null, null);
        }
    }

    private static string? ReadMessageProp(JsonElement root)
    {
        if (!root.TryGetProperty("MESSAGE", out var prop))
        {
            return null;
        }

        if (prop.ValueKind == JsonValueKind.String)
        {
            return prop.GetString();
        }

        if (prop.ValueKind == JsonValueKind.Array)
        {
            var bytes = new List<byte>();
            foreach (var elem in prop.EnumerateArray())
            {
                if (elem.ValueKind == JsonValueKind.Number && elem.TryGetByte(out byte b))
                {
                    bytes.Add(b);
                }
            }

            return bytes.Count > 0 ? Encoding.UTF8.GetString(bytes.ToArray()) : null;
        }

        return null;
    }

    private static string MapSyslogPriorityToSeverity(string priority) => priority switch
    {
        "0" or "1" or "2" => "Critical",
        "3" => "Error",
        "4" => "Warning",
        _ => "Information",
    };

    private static string? ReadStringProp(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var prop))
        {
            return null;
        }

        return prop.ValueKind switch
        {
            JsonValueKind.String => prop.GetString(),
            JsonValueKind.Number => prop.GetRawText(),
            _ => null,
        };
    }

    [ExcludeFromCodeCoverage(Justification = "Invokes Linux journalctl binary.")]
    private (List<string> Lines, int ExitCode) RunJournalctl(int maxLines, string? cursor, bool applyFilters = true)
    {
        if (_runJournalctl is not null)
        {
            return _runJournalctl(maxLines, cursor, applyFilters);
        }

        var lines = new List<string>();
        string? executable = ResolveJournalctlPath();
        if (executable is null)
        {
            _journalctlMissing = true;
            return (lines, -1);
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = executable,
                RedirectStandardOutput = true,
                RedirectStandardError = false,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            foreach (string arg in applyFilters ? BuildJournalctlArgs(maxLines, cursor, _units, _priority) : BuildJournalctlArgs(maxLines, cursor, Array.Empty<string>()))
            {
                psi.ArgumentList.Add(arg);
            }

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return (lines, -1);
            }

            var sw = Stopwatch.StartNew();
            using var killer = new Timer(_ =>
            {
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
            }, null, JournalctlDeadlineMs, Timeout.Infinite);

            while (lines.Count < maxLines && sw.ElapsedMilliseconds < JournalctlDeadlineMs)
            {
                string? line = proc.StandardOutput.ReadLine();
                if (line is null)
                {
                    break;
                }

                if (!string.IsNullOrWhiteSpace(line))
                {
                    lines.Add(line);
                }
            }

            if (lines.Count >= maxLines || sw.ElapsedMilliseconds >= JournalctlDeadlineMs)
            {
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
                return (lines, 0);
            }

            proc.WaitForExit(500);
            return (lines, proc.HasExited ? proc.ExitCode : 0);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            _journalctlMissing = true;
            return (lines, -1);
        }
        catch
        {
            return (lines, -1);
        }
    }

    private string? LoadCursor()
    {
        if (_cursorDirectory is null)
        {
            return null;
        }

        try
        {
            string file = Path.Combine(_cursorDirectory, "journald.cursor");
            if (!File.Exists(file))
            {
                return null;
            }
            string raw = File.ReadAllText(file).Trim();
            return string.IsNullOrWhiteSpace(raw) ? null : raw;
        }
        catch
        {
            return null;
        }
    }

    private void SaveCursor(string cursor)
    {
        if (_cursorDirectory is null)
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(_cursorDirectory);
            string file = Path.Combine(_cursorDirectory, "journald.cursor");
            string tmp = $"{file}.tmp";
            File.WriteAllText(tmp, cursor);
            File.Move(tmp, file, overwrite: true);
        }
        catch
        {
            // Non-fatal cursor persistence failure
        }
    }
}
