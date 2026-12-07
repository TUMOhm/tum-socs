// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Xml.Linq;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Native Windows Event Log &amp; Sysmon reader using <c>wevtapi.dll</c> (Native-AOT safe).
/// Tracks per-channel <c>EventRecordID</c> cursors and degrades gracefully on non-Windows hosts
/// or inaccessible channels without fabricating telemetry.
/// </summary>
public sealed partial class WindowsEventLogReader
{
    private const uint EvtQueryChannelPath = 0x1;
    private const uint EvtQueryReverseDirection = 0x200;
    private const int EvtRenderEventXml = 1;
    private const int ErrorInsufficientBuffer = 122;

    private readonly IReadOnlyList<string> _channels;
    private readonly string? _cursorDirectory;
    private readonly Dictionary<string, long> _lastRecordIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();

    public WindowsEventLogReader(IEnumerable<string> channels, string? cursorDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(channels);
        _channels = channels
            .Where(c => !string.IsNullOrWhiteSpace(c))
            .Select(c => c.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        _cursorDirectory = string.IsNullOrWhiteSpace(cursorDirectory) ? null : Path.GetFullPath(cursorDirectory.Trim());

        foreach (string ch in _channels)
        {
            long? persisted = LoadCursor(ch);
            if (persisted.HasValue)
            {
                _lastRecordIds[ch] = persisted.Value;
            }
        }
    }

    public IReadOnlyList<string> ConfiguredChannels => _channels;

    /// <summary>
    /// Seeds initial cursors at the latest record ID for channels without a persisted cursor,
    /// so daemon startup tails new events instead of flooding historical logs.
    /// </summary>
    public void SeedAtEnd()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        lock (_lock)
        {
            foreach (string channel in _channels)
            {
                if (_lastRecordIds.ContainsKey(channel))
                {
                    continue;
                }

                long? latest = TryReadLatestRecordId(channel);
                if (latest.HasValue)
                {
                    _lastRecordIds[channel] = latest.Value;
                    SaveCursor(channel, latest.Value);
                }
            }
        }
    }

    /// <summary>
    /// Polls new Windows Event Log / Sysmon records across all configured channels.
    /// Returns empty on non-Windows hosts.
    /// </summary>
    public IReadOnlyList<AgentEventDto> PollNewEvents(int maxEvents = 200)
    {
        if (!OperatingSystem.IsWindows() || maxEvents <= 0 || _channels.Count == 0)
        {
            return Array.Empty<AgentEventDto>();
        }

        var results = new List<AgentEventDto>();
        lock (_lock)
        {
            foreach (string channel in _channels)
            {
                if (results.Count >= maxEvents)
                {
                    break;
                }

                PollChannel(channel, maxEvents, results);
            }
        }

        return results;
    }

    [ExcludeFromCodeCoverage(Justification = "Windows wevtapi.dll P/Invoke cannot execute on Linux CI runners.")]
    private void PollChannel(string channel, int maxEvents, List<AgentEventDto> results)
    {
        int remaining = maxEvents - results.Count;
        long afterRecordId = _lastRecordIds.TryGetValue(channel, out long id) ? id : 0;
        string query = afterRecordId > 0
            ? $"*[System[EventRecordID>{afterRecordId}]]"
            : "*";

        IntPtr hQuery = EvtQuery(IntPtr.Zero, channel, query, EvtQueryChannelPath);
        if (hQuery == IntPtr.Zero)
        {
            return;
        }

        try
        {
            int batchSize = Math.Min(remaining, 64);
            var handles = new IntPtr[batchSize];
            while (results.Count < maxEvents &&
                   EvtNext(hQuery, batchSize, handles, 500, 0, out int returned) &&
                   returned > 0)
            {
                for (int i = 0; i < returned; i++)
                {
                    IntPtr hEvent = handles[i];
                    try
                    {
                        string? xml = RenderEventXml(hEvent);
                        if (xml is null)
                        {
                            continue;
                        }

                        (AgentEventDto? dto, long? recId) = ParseEventXml(xml, channel);
                        if (recId.HasValue && (!_lastRecordIds.TryGetValue(channel, out long cur) || recId.Value > cur))
                        {
                            _lastRecordIds[channel] = recId.Value;
                            SaveCursor(channel, recId.Value);
                        }

                        if (dto is not null)
                        {
                            results.Add(dto);
                        }
                    }
                    finally
                    {
                        EvtClose(hEvent);
                    }
                }
            }
        }
        finally
        {
            EvtClose(hQuery);
        }
    }

    public static (AgentEventDto? Event, long? RecordId) ParseEventXml(string xml, string fallbackChannel)
    {
        if (string.IsNullOrWhiteSpace(xml))
        {
            return (null, null);
        }

        try
        {
            var doc = XDocument.Parse(xml, LoadOptions.None);
            var root = doc.Root;
            if (root is null)
            {
                return (null, null);
            }

            XNamespace ns = root.Name.Namespace;
            var sys = root.Element(ns + "System");
            if (sys is null)
            {
                return (null, null);
            }

            string channel = sys.Element(ns + "Channel")?.Value ?? fallbackChannel;
            string provider = sys.Element(ns + "Provider")?.Attribute("Name")?.Value ?? channel;
            string eventIdText = sys.Element(ns + "EventID")?.Value ?? "0";
            string levelText = sys.Element(ns + "Level")?.Value ?? "4";
            string computer = sys.Element(ns + "Computer")?.Value ?? Environment.MachineName;

            long? recordId = long.TryParse(sys.Element(ns + "EventRecordID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long rid)
                ? rid
                : null;

            DateTimeOffset timestampUtc = DateTimeOffset.UtcNow;
            string? sysTime = sys.Element(ns + "TimeCreated")?.Attribute("SystemTime")?.Value;
            if (!string.IsNullOrWhiteSpace(sysTime) &&
                DateTimeOffset.TryParse(sysTime, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsedTime))
            {
                timestampUtc = parsedTime;
            }

            var dataFields = new List<string>();
            var eventData = root.Element(ns + "EventData");
            if (eventData is not null)
            {
                foreach (var d in eventData.Elements(ns + "Data"))
                {
                    string name = d.Attribute("Name")?.Value ?? "Data";
                    string val = d.Value;
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        dataFields.Add($"{name}={val}");
                    }
                }
            }

            bool isSysmon = channel.Contains("Sysmon", StringComparison.OrdinalIgnoreCase)
                || provider.Contains("Sysmon", StringComparison.OrdinalIgnoreCase);

            string eventName = isSysmon
                ? $"SysmonEvent_{eventIdText}_{MapSysmonEventSuffix(eventIdText)}"
                : $"WindowsEvent_{SanitizeChannelToken(channel)}_{eventIdText}";

            string message = dataFields.Count > 0
                ? $"[{channel}] EventID={eventIdText} Provider={provider} Host={computer} | {string.Join("; ", dataFields)}"
                : $"[{channel}] EventID={eventIdText} Provider={provider} Host={computer}";

            string deterministicId = recordId.HasValue
                ? $"win_{SanitizeChannelToken(channel)}_{recordId.Value}"
                : Guid.NewGuid().ToString("N");

            var dto = new AgentEventDto
            {
                EventId = deterministicId,
                EventName = eventName,
                Severity = MapWindowsLevelToSeverity(levelText, eventIdText, isSysmon),
                Message = message.Length > 4096 ? message[..4096] : message,
                SourcePath = $"winevt://{channel}",
                Category = isSysmon || string.Equals(channel, "Security", StringComparison.OrdinalIgnoreCase)
                    ? "SecurityAlert"
                    : "AuditTrail",
                TimestampUtc = timestampUtc,
            };

            return (dto, recordId);
        }
        catch
        {
            return (null, null);
        }
    }

    private static string MapWindowsLevelToSeverity(string level, string eventId, bool isSysmon)
    {
        if (isSysmon && eventId is "1" or "3" or "7" or "8" or "10" or "11")
        {
            return "Warning";
        }

        return level switch
        {
            "1" => "Critical",
            "2" => "Error",
            "3" => "Warning",
            _ => "Information",
        };
    }

    private static string MapSysmonEventSuffix(string eventId) => eventId switch
    {
        "1" => "ProcessCreate",
        "3" => "NetworkConnect",
        "7" => "ImageLoaded",
        "8" => "CreateRemoteThread",
        "10" => "ProcessAccess",
        "11" => "FileCreate",
        "12" or "13" or "14" => "RegistryEvent",
        "22" => "DnsQuery",
        _ => "Event",
    };

    private static string SanitizeChannelToken(string channel)
    {
        var sb = new StringBuilder(channel.Length);
        foreach (char c in channel)
        {
            sb.Append(char.IsLetterOrDigit(c) ? c : '_');
        }
        return sb.ToString();
    }

    [ExcludeFromCodeCoverage(Justification = "Windows wevtapi.dll P/Invoke cannot execute on Linux CI runners.")]
    private static long? TryReadLatestRecordId(string channel)
    {
        IntPtr hQuery = EvtQuery(IntPtr.Zero, channel, "*", EvtQueryChannelPath | EvtQueryReverseDirection);
        if (hQuery == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var handles = new IntPtr[1];
            if (EvtNext(hQuery, 1, handles, 500, 0, out int returned) && returned == 1)
            {
                try
                {
                    string? xml = RenderEventXml(handles[0]);
                    if (xml is not null)
                    {
                        (_, long? recId) = ParseEventXml(xml, channel);
                        return recId;
                    }
                }
                finally
                {
                    EvtClose(handles[0]);
                }
            }
        }
        finally
        {
            EvtClose(hQuery);
        }

        return null;
    }

    [ExcludeFromCodeCoverage(Justification = "Windows wevtapi.dll P/Invoke cannot execute on Linux CI runners.")]
    private static string? RenderEventXml(IntPtr hEvent)
    {
        EvtRender(IntPtr.Zero, hEvent, EvtRenderEventXml, 0, IntPtr.Zero, out int bufferUsed, out _);
        if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer || bufferUsed <= 0)
        {
            return null;
        }

        IntPtr buffer = Marshal.AllocHGlobal(bufferUsed);
        try
        {
            if (!EvtRender(IntPtr.Zero, hEvent, EvtRenderEventXml, bufferUsed, buffer, out _, out _))
            {
                return null;
            }
            return Marshal.PtrToStringUni(buffer);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private long? LoadCursor(string channel)
    {
        if (_cursorDirectory is null)
        {
            return null;
        }

        try
        {
            string file = Path.Combine(_cursorDirectory, $"winevt_{SanitizeChannelToken(channel)}.cursor");
            if (!File.Exists(file))
            {
                return null;
            }

            string raw = File.ReadAllText(file).Trim();
            return long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out long val) ? val : null;
        }
        catch
        {
            return null;
        }
    }

    private void SaveCursor(string channel, long recordId)
    {
        if (_cursorDirectory is null)
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(_cursorDirectory);
            string file = Path.Combine(_cursorDirectory, $"winevt_{SanitizeChannelToken(channel)}.cursor");
            File.WriteAllText(file, recordId.ToString(CultureInfo.InvariantCulture));
        }
        catch
        {
            // Non-fatal cursor persistence failure
        }
    }

    [LibraryImport("wevtapi.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial IntPtr EvtQuery(IntPtr session, string path, string query, uint flags);

    [LibraryImport("wevtapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EvtNext(IntPtr resultSet, int eventArraySize, [Out] IntPtr[] eventArray, int timeout, uint flags, out int returned);

    [LibraryImport("wevtapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EvtRender(IntPtr context, IntPtr fragment, int flags, int bufferSize, IntPtr buffer, out int bufferUsed, out int propertyCount);

    [LibraryImport("wevtapi.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EvtClose(IntPtr handle);
}
