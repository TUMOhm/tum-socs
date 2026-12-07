// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Native Linux <c>systemd-journald</c> reader using structured <c>journalctl --output=json</c>
/// with persistent <c>__CURSOR</c> tracking and strict <c>ArgumentList</c> invocation (zero shell).
/// Degrades gracefully on non-Linux hosts or when <c>journalctl</c> is unavailable.
/// </summary>
public sealed class SystemdJournaldReader
{
    private readonly IReadOnlyList<string> _units;
    private readonly string? _cursorDirectory;
    private readonly object _lock = new();
    private string? _lastCursor;
    private bool _journalctlMissing;

    public SystemdJournaldReader(IEnumerable<string>? units = null, string? cursorDirectory = null)
    {
        _units = units is null
            ? Array.Empty<string>()
            : units.Where(u => !string.IsNullOrWhiteSpace(u)).Select(u => u.Trim()).Distinct(StringComparer.Ordinal).ToArray();
        _cursorDirectory = string.IsNullOrWhiteSpace(cursorDirectory) ? null : Path.GetFullPath(cursorDirectory.Trim());
        _lastCursor = LoadCursor();
    }

    /// <summary>
    /// Seeds the initial cursor at the latest journal entry when no persisted cursor exists.
    /// </summary>
    public void SeedAtEnd()
    {
        if (!OperatingSystem.IsLinux() || _journalctlMissing || !string.IsNullOrWhiteSpace(_lastCursor))
        {
            return;
        }

        lock (_lock)
        {
            if (!string.IsNullOrWhiteSpace(_lastCursor))
            {
                return;
            }

            var lines = RunJournalctl(maxLines: 1, afterCursor: null);
            foreach (string line in lines)
            {
                (_, string? cursor) = ParseJournalJsonLine(line);
                if (!string.IsNullOrWhiteSpace(cursor))
                {
                    _lastCursor = cursor;
                    SaveCursor(cursor);
                    break;
                }
            }
        }
    }

    /// <summary>
    /// Polls new structured journald events since the last <c>__CURSOR</c>.
    /// Returns empty on non-Linux hosts or when <c>journalctl</c> is unavailable.
    /// </summary>
    public IReadOnlyList<AgentEventDto> PollNewEvents(int maxEvents = 200)
    {
        if (!OperatingSystem.IsLinux() || _journalctlMissing || maxEvents <= 0)
        {
            return Array.Empty<AgentEventDto>();
        }

        var results = new List<AgentEventDto>();
        lock (_lock)
        {
            var lines = RunJournalctl(maxLines: maxEvents, afterCursor: _lastCursor);
            foreach (string line in lines)
            {
                (AgentEventDto? dto, string? cursor) = ParseJournalJsonLine(line);
                if (!string.IsNullOrWhiteSpace(cursor))
                {
                    _lastCursor = cursor;
                    SaveCursor(cursor);
                }

                if (dto is not null)
                {
                    results.Add(dto);
                }
            }
        }

        return results;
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
            string? message = ReadStringProp(root, "MESSAGE");
            if (string.IsNullOrWhiteSpace(message))
            {
                return (null, cursor);
            }

            string unit = ReadStringProp(root, "_SYSTEMD_UNIT")
                ?? ReadStringProp(root, "SYSLOG_IDENTIFIER")
                ?? ReadStringProp(root, "_COMM")
                ?? "journald";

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
                    ? $"jnl_{Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(cursor)))[..24]}"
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

    private List<string> RunJournalctl(int maxLines, string? afterCursor)
    {
        var lines = new List<string>();
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "journalctl",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            psi.ArgumentList.Add("--output=json");
            psi.ArgumentList.Add("--no-pager");
            psi.ArgumentList.Add($"--lines={maxLines}");
            if (!string.IsNullOrWhiteSpace(afterCursor))
            {
                psi.ArgumentList.Add($"--after-cursor={afterCursor}");
            }
            foreach (string unit in _units)
            {
                psi.ArgumentList.Add("-u");
                psi.ArgumentList.Add(unit);
            }

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return lines;
            }

            while (proc.StandardOutput.ReadLine() is { } line)
            {
                if (!string.IsNullOrWhiteSpace(line))
                {
                    lines.Add(line);
                }
            }

            proc.WaitForExit(3000);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            _journalctlMissing = true;
        }
        catch
        {
            // Non-fatal journald poll error
        }

        return lines;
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
            File.WriteAllText(file, cursor);
        }
        catch
        {
            // Non-fatal cursor persistence failure
        }
    }
}
