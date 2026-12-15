// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Collects live OS socket-to-process correlations from authentic kernel/OS interfaces
/// (<c>/proc/net/*</c> + <c>/proc/&lt;pid&gt;/fd/*</c> on Linux; <c>iphlpapi.dll</c> extended tables on Windows).
/// Never fabricates telemetry: inaccessible fields or unsupported platforms yield null/empty results with warnings.
/// </summary>
public sealed partial class SocketConnectionCollector
{
    private const int MaxProcNetLines = 10_000;
    private const int MaxProcessesToScan = 4096;
    private const int MaxFdsPerProcess = 1024;
    private const int MaxCommandLineChars = 512;
    public const int DefaultMaxSeenKeys = 4096;

    private readonly TimeSpan _interval;
    private readonly int _maxConnections;
    private readonly int _maxSeenKeys;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<CancellationToken, SocketCorrelationSnapshot> _collectFunc;
    private readonly HashSet<string> _seenConnections = new(StringComparer.Ordinal);
    private readonly List<AgentEventDto> _pendingRetryEvents = new();
    private string? _pendingWarningReport;
    private DateTimeOffset _nextWarningLogUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _nextPollUtc = DateTimeOffset.MinValue;

    public SocketConnectionCollector(
        TimeSpan interval,
        int maxConnections = AgentOptions.DefaultSocketCollectorMaxConnections,
        Func<DateTimeOffset>? clock = null,
        Func<CancellationToken, SocketCorrelationSnapshot>? collectFunc = null,
        int maxSeenKeys = DefaultMaxSeenKeys)
    {
        _interval = interval < TimeSpan.FromSeconds(1) ? TimeSpan.FromSeconds(1) : interval;
        _maxConnections = Math.Clamp(maxConnections, 1, AgentOptions.MaxAllowedSocketCollectorConnections);
        _maxSeenKeys = Math.Max(1, maxSeenKeys);
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _collectFunc = collectFunc ?? (ct => CollectSnapshot(_maxConnections, ct));
    }

    private const uint AfInet = 2;
    private const uint AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const int UdpTableOwnerPid = 1;
    private const uint ErrorInsufficientBuffer = 122;
    private const uint Win32NoError = 0;

    /// <summary>
    /// Creates a collector when <see cref="AgentOptions.SocketCollectorEnabled"/> is true; otherwise returns null.
    /// </summary>
    public static SocketConnectionCollector? TryCreate(AgentOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!options.SocketCollectorEnabled)
        {
            return null;
        }

        return new SocketConnectionCollector(
            TimeSpan.FromSeconds(options.SocketCollectorIntervalSeconds),
            options.SocketCollectorMaxConnections);
    }

    /// <summary>
    /// Seeds the seen-connection set at startup so pre-existing sockets are not emitted as new deltas
    /// until the first scheduled interval elapses.
    /// </summary>
    public void SeedBaseline(CancellationToken cancellationToken = default)
    {
        SocketCorrelationSnapshot snapshot = _collectFunc(cancellationToken);
        _seenConnections.Clear();
        if (snapshot.PlatformSupported && snapshot.Warnings.Count == 0)
        {
            foreach (AgentSocketConnectionItem conn in snapshot.Connections)
            {
                if (_seenConnections.Count >= _maxSeenKeys)
                {
                    break;
                }

                _seenConnections.Add(BuildConnectionKey(conn));
            }
        }

        RecordWarnings(snapshot.Warnings, _clock());
        _nextPollUtc = _clock().Add(_interval);
    }

    /// <summary>
    /// Restores undelivered socket events (preserving original <see cref="AgentEventDto.EventId"/> values)
    /// so they are retried on the next flush.
    /// </summary>
    public void RestoreEvents(IReadOnlyList<AgentEventDto> events)
    {
        if (events is null || events.Count == 0)
        {
            return;
        }

        int remaining = Math.Max(0, _maxConnections - _pendingRetryEvents.Count);
        for (int i = 0; i < events.Count && i < remaining; i++)
        {
            _pendingRetryEvents.Add(events[i]);
        }
    }

    /// <summary>
    /// Returns a bounded, rate-limited warning summary if collection produced warnings since the last check.
    /// </summary>
    public string? TakeWarningReport()
    {
        string? report = _pendingWarningReport;
        _pendingWarningReport = null;
        return report;
    }

    private void RecordWarnings(IReadOnlyList<string> warnings, DateTimeOffset now)
    {
        if (warnings.Count == 0 || now < _nextWarningLogUtc)
        {
            return;
        }

        _nextWarningLogUtc = now.AddMinutes(5);
        string summary = string.Join("; ", warnings.Take(3));
        _pendingWarningReport = warnings.Count > 3
            ? $"[TUM-AGENT] SocketCollector warnings ({warnings.Count}): {summary} (+{warnings.Count - 3} more)"
            : $"[TUM-AGENT] SocketCollector warnings: {summary}";
    }

    /// <summary>
    /// Polls newly observed socket-to-process correlations when the configured interval has elapsed,
    /// or returns previously undelivered events queued via <see cref="RestoreEvents"/>.
    /// </summary>
    public IReadOnlyList<AgentEventDto> PollNewEvents(int maxEvents, CancellationToken cancellationToken = default)
    {
        int limit = Math.Clamp(maxEvents, 1, _maxConnections);

        if (_pendingRetryEvents.Count > 0)
        {
            int take = Math.Min(limit, _pendingRetryEvents.Count);
            List<AgentEventDto> retryBatch = _pendingRetryEvents.GetRange(0, take);
            _pendingRetryEvents.RemoveRange(0, take);
            return retryBatch;
        }

        DateTimeOffset now = _clock();
        if (now < _nextPollUtc)
        {
            return Array.Empty<AgentEventDto>();
        }

        _nextPollUtc = now.Add(_interval);

        SocketCorrelationSnapshot snapshot = _collectFunc(cancellationToken);
        RecordWarnings(snapshot.Warnings, now);

        if (!snapshot.PlatformSupported || snapshot.Warnings.Count > 0)
        {
            // Never expire live keys on unsupported or failed/partial snapshots.
            return Array.Empty<AgentEventDto>();
        }

        var liveKeys = new HashSet<string>(snapshot.Connections.Count, StringComparer.Ordinal);
        foreach (AgentSocketConnectionItem conn in snapshot.Connections)
        {
            liveKeys.Add(BuildConnectionKey(conn));
        }

        // Expire keys for connections that disappeared from this successful snapshot.
        _seenConnections.IntersectWith(liveKeys);

        if (snapshot.Connections.Count == 0)
        {
            return Array.Empty<AgentEventDto>();
        }

        var events = new List<AgentEventDto>();

        foreach (AgentSocketConnectionItem conn in snapshot.Connections)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (events.Count >= limit)
            {
                break;
            }

            string key = BuildConnectionKey(conn);
            if (_seenConnections.Contains(key))
            {
                continue;
            }

            if (_seenConnections.Count >= _maxSeenKeys)
            {
                _seenConnections.IntersectWith(liveKeys);
                if (_seenConnections.Count >= _maxSeenKeys)
                {
                    break;
                }
            }

            _seenConnections.Add(key);
            events.Add(conn.ToAgentEvent(snapshot.CollectedAtUtc));
        }

        return events;
    }

    /// <summary>
    /// Collects a point-in-time snapshot of live OS sockets correlated with owning processes.
    /// </summary>
    public static SocketCorrelationSnapshot CollectSnapshot(
        int maxConnections = AgentOptions.DefaultSocketCollectorMaxConnections,
        CancellationToken cancellationToken = default)
    {
        int boundedMax = Math.Clamp(maxConnections, 1, AgentOptions.MaxAllowedSocketCollectorConnections);

        if (OperatingSystem.IsLinux())
        {
            return CollectLinuxSnapshot("/proc", boundedMax, readLinkTarget: null, cancellationToken);
        }

        if (OperatingSystem.IsWindows())
        {
            return CollectWindowsSnapshot(boundedMax, cancellationToken);
        }

        return new SocketCorrelationSnapshot
        {
            CollectedAtUtc = DateTimeOffset.UtcNow,
            PlatformSupported = false,
            Connections = Array.Empty<AgentSocketConnectionItem>(),
            Warnings = [$"socketCollector: live socket correlation is not supported on {RuntimeInformation.OSDescription}."]
        };
    }

    /// <summary>
    /// Parses Linux <c>/proc/net/{tcp,tcp6,udp,udp6}</c> and correlates socket inodes against
    /// <c>/proc/&lt;pid&gt;/fd/*</c> and <c>/proc/&lt;pid&gt;/{comm,cmdline}</c>.
    /// </summary>
    public static SocketCorrelationSnapshot CollectLinuxSnapshot(
        string procRoot,
        int maxConnections = AgentOptions.DefaultSocketCollectorMaxConnections,
        Func<string, string?>? readLinkTarget = null,
        CancellationToken cancellationToken = default)
    {
        var warnings = new List<string>();
        var rawSockets = new List<ParsedProcSocket>();

        ReadProcNetTable(Path.Combine(procRoot, "net", "tcp"), "TCP", isIpv6: false, isUdp: false, rawSockets, warnings);
        ReadProcNetTable(Path.Combine(procRoot, "net", "tcp6"), "TCP6", isIpv6: true, isUdp: false, rawSockets, warnings);
        ReadProcNetTable(Path.Combine(procRoot, "net", "udp"), "UDP", isIpv6: false, isUdp: true, rawSockets, warnings);
        ReadProcNetTable(Path.Combine(procRoot, "net", "udp6"), "UDP6", isIpv6: true, isUdp: true, rawSockets, warnings);

        Dictionary<ulong, ProcProcessMetadata> inodeMap = BuildLinuxInodeProcessMap(
            procRoot,
            readLinkTarget ?? DefaultReadLinkTarget,
            warnings,
            cancellationToken);

        int boundedMax = Math.Clamp(maxConnections, 1, AgentOptions.MaxAllowedSocketCollectorConnections);
        var items = new List<AgentSocketConnectionItem>(Math.Min(rawSockets.Count, boundedMax));

        foreach (ParsedProcSocket sock in rawSockets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (items.Count >= boundedMax)
            {
                break;
            }

            ProcProcessMetadata? owner = sock.Inode is > 0 && inodeMap.TryGetValue(sock.Inode.Value, out ProcProcessMetadata found)
                ? found
                : null;

            items.Add(new AgentSocketConnectionItem
            {
                Protocol = sock.Protocol,
                LocalAddress = sock.LocalAddress,
                LocalPort = sock.LocalPort,
                RemoteAddress = sock.RemoteAddress,
                RemotePort = sock.RemotePort,
                State = sock.State,
                Pid = owner?.Pid,
                ProcessName = owner?.ProcessName,
                CommandLine = owner?.CommandLine,
                Inode = sock.Inode is > 0 ? sock.Inode : null
            });
        }

        return new SocketCorrelationSnapshot
        {
            CollectedAtUtc = DateTimeOffset.UtcNow,
            PlatformSupported = true,
            Connections = items,
            Warnings = warnings
        };
    }

    private static string? DefaultReadLinkTarget(string fdPath)
    {
        try
        {
            return new FileInfo(fdPath).LinkTarget;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return null;
        }
    }

    private static void ReadProcNetTable(
        string path,
        string protocol,
        bool isIpv6,
        bool isUdp,
        List<ParsedProcSocket> destination,
        List<string> warnings)
    {
        if (!File.Exists(path))
        {
            return;
        }

        try
        {
            int lineCount = 0;
            foreach (string line in File.ReadLines(path))
            {
                lineCount++;
                if (lineCount == 1)
                {
                    continue; // Header row
                }

                if (lineCount > MaxProcNetLines)
                {
                    warnings.Add($"{path}: truncated after {MaxProcNetLines} lines.");
                    break;
                }

                if (TryParseProcNetLine(line, protocol, isIpv6, isUdp, out ParsedProcSocket parsed))
                {
                    destination.Add(parsed);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            warnings.Add($"{path}: {ex.Message}");
        }
    }

    internal static bool TryParseProcNetLine(
        string line,
        string protocol,
        bool isIpv6,
        bool isUdp,
        out ParsedProcSocket parsed)
    {
        parsed = default;
        if (string.IsNullOrWhiteSpace(line))
        {
            return false;
        }

        string[] cols = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        // Columns: sl(0), local_address(1), rem_address(2), st(3), tx_queue:rx_queue(4), tr:tm->when(5), retrnsmt(6), uid(7), timeout(8), inode(9)
        if (cols.Length < 10)
        {
            return false;
        }

        if (!TryParseProcEndpoint(cols[1], isIpv6, out string localIp, out int localPort))
        {
            return false;
        }

        if (!TryParseProcEndpoint(cols[2], isIpv6, out string remoteIp, out int remotePort))
        {
            return false;
        }

        string state = MapLinuxSocketState(cols[3], isUdp);
        ulong? inode = ulong.TryParse(cols[9], NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong parsedInode) && parsedInode > 0
            ? parsedInode
            : null;

        bool hasRemote = remotePort > 0 || (remoteIp != "0.0.0.0" && remoteIp != "::");
        parsed = new ParsedProcSocket(
            protocol,
            localIp,
            localPort,
            hasRemote ? remoteIp : null,
            hasRemote ? remotePort : null,
            state,
            inode);
        return true;
    }

    public static bool TryParseProcEndpoint(string token, bool isIpv6, out string ipAddress, out int port)
    {
        ipAddress = string.Empty;
        port = 0;

        int colon = token.IndexOf(':');
        if (colon <= 0 || colon == token.Length - 1)
        {
            return false;
        }

        ReadOnlySpan<char> ipHex = token.AsSpan(0, colon);
        ReadOnlySpan<char> portHex = token.AsSpan(colon + 1);

        if (!int.TryParse(portHex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out port) || port < 0 || port > 65535)
        {
            return false;
        }

        if (!isIpv6)
        {
            if (ipHex.Length != 8 || !uint.TryParse(ipHex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint raw))
            {
                return false;
            }

            Span<byte> bytes = stackalloc byte[4];
            if (!BitConverter.TryWriteBytes(bytes, raw))
            {
                return false;
            }

            ipAddress = new IPAddress(bytes).ToString();
            return true;
        }

        if (ipHex.Length != 32)
        {
            return false;
        }

        Span<byte> v6Bytes = stackalloc byte[16];
        for (int i = 0; i < 4; i++)
        {
            if (!uint.TryParse(ipHex.Slice(i * 8, 8), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint word))
            {
                return false;
            }

            if (!BitConverter.TryWriteBytes(v6Bytes.Slice(i * 4, 4), word))
            {
                return false;
            }
        }

        ipAddress = new IPAddress(v6Bytes).ToString();
        return true;
    }

    private static string MapLinuxSocketState(string hexState, bool isUdp)
    {
        if (!byte.TryParse(hexState, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out byte code))
        {
            return "UNKNOWN";
        }

        if (isUdp)
        {
            return code switch
            {
                0x01 => "ESTABLISHED",
                0x07 => "BOUND",
                _ => $"UDP_0x{code:X2}"
            };
        }

        return code switch
        {
            0x01 => "ESTABLISHED",
            0x02 => "SYN_SENT",
            0x03 => "SYN_RECV",
            0x04 => "FIN_WAIT1",
            0x05 => "FIN_WAIT2",
            0x06 => "TIME_WAIT",
            0x07 => "CLOSE",
            0x08 => "CLOSE_WAIT",
            0x09 => "LAST_ACK",
            0x0A => "LISTEN",
            0x0B => "CLOSING",
            0x0C => "NEW_SYN_RECV",
            _ => $"TCP_0x{code:X2}"
        };
    }

    private static Dictionary<ulong, ProcProcessMetadata> BuildLinuxInodeProcessMap(
        string procRoot,
        Func<string, string?> readLinkTarget,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        var map = new Dictionary<ulong, ProcProcessMetadata>();
        if (!Directory.Exists(procRoot))
        {
            return map;
        }

        int scannedProcs = 0;
        IEnumerable<string> procDirs;
        try
        {
            procDirs = Directory.EnumerateDirectories(procRoot);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            warnings.Add($"{procRoot}: {ex.Message}");
            return map;
        }

        foreach (string procDir in procDirs)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string name = Path.GetFileName(procDir);
            if (!int.TryParse(name, NumberStyles.None, CultureInfo.InvariantCulture, out int pid) || pid <= 0)
            {
                continue;
            }

            scannedProcs++;
            if (scannedProcs > MaxProcessesToScan)
            {
                warnings.Add($"{procRoot}: stopped process fd scan after {MaxProcessesToScan} processes.");
                break;
            }

            string fdDir = Path.Combine(procDir, "fd");
            if (!Directory.Exists(fdDir))
            {
                continue;
            }

            ProcProcessMetadata? metadata = null;
            try
            {
                int scannedFds = 0;
                foreach (string fdPath in Directory.EnumerateFiles(fdDir))
                {
                    scannedFds++;
                    if (scannedFds > MaxFdsPerProcess)
                    {
                        break;
                    }

                    string? target = readLinkTarget(fdPath);
                    if (TryParseSocketInode(target, out ulong inode) && !map.ContainsKey(inode))
                    {
                        metadata ??= ReadLinuxProcessMetadata(procDir, pid);
                        map[inode] = metadata.Value;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Process exited or permission denied; skip without fabricating.
            }
        }

        return map;
    }

    public static bool TryParseSocketInode(string? linkTarget, out ulong inode)
    {
        inode = 0;
        if (string.IsNullOrWhiteSpace(linkTarget))
        {
            return false;
        }

        const string prefix = "socket:[";
        if (!linkTarget.StartsWith(prefix, StringComparison.Ordinal) || !linkTarget.EndsWith(']'))
        {
            return false;
        }

        ReadOnlySpan<char> inner = linkTarget.AsSpan(prefix.Length, linkTarget.Length - prefix.Length - 1);
        return ulong.TryParse(inner, NumberStyles.None, CultureInfo.InvariantCulture, out inode) && inode > 0;
    }

    private static ProcProcessMetadata ReadLinuxProcessMetadata(string procDir, int pid)
    {
        string? comm = null;
        try
        {
            string commPath = Path.Combine(procDir, "comm");
            if (File.Exists(commPath))
            {
                string raw = File.ReadAllText(commPath).Trim();
                if (!string.IsNullOrWhiteSpace(raw))
                {
                    comm = raw;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            comm = null;
        }

        string? cmdline = null;
        try
        {
            string cmdlinePath = Path.Combine(procDir, "cmdline");
            if (File.Exists(cmdlinePath))
            {
                using var fs = new FileStream(cmdlinePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                byte[] buffer = new byte[MaxCommandLineChars * 2];
                int totalRead = 0;
                while (totalRead < buffer.Length)
                {
                    int n = fs.Read(buffer, totalRead, buffer.Length - totalRead);
                    if (n <= 0)
                    {
                        break;
                    }

                    totalRead += n;
                }

                if (totalRead > 0)
                {
                    string raw = System.Text.Encoding.UTF8.GetString(buffer, 0, totalRead).Replace('\0', ' ').Trim();
                    if (!string.IsNullOrWhiteSpace(raw))
                    {
                        cmdline = raw.Length > MaxCommandLineChars ? raw[..MaxCommandLineChars] : raw;
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            cmdline = null;
        }

        return new ProcProcessMetadata(pid, comm, cmdline);
    }

    private static SocketCorrelationSnapshot CollectWindowsSnapshot(int maxConnections, CancellationToken cancellationToken)
    {
        var warnings = new List<string>();
        var items = new List<AgentSocketConnectionItem>();
        var processCache = new Dictionary<int, (string? Name, string? CommandLine)>();

        CollectWindowsTcpTable(AfInet, isIpv6: false, maxConnections, items, processCache, warnings, cancellationToken);
        CollectWindowsTcpTable(AfInet6, isIpv6: true, maxConnections, items, processCache, warnings, cancellationToken);
        CollectWindowsUdpTable(AfInet, isIpv6: false, maxConnections, items, processCache, warnings, cancellationToken);
        CollectWindowsUdpTable(AfInet6, isIpv6: true, maxConnections, items, processCache, warnings, cancellationToken);

        return new SocketCorrelationSnapshot
        {
            CollectedAtUtc = DateTimeOffset.UtcNow,
            PlatformSupported = true,
            Connections = items,
            Warnings = warnings
        };
    }

    private delegate uint WindowsTableQuery(IntPtr pTable, ref uint pdwSize);
    private delegate AgentSocketConnectionItem WindowsRowParser(ReadOnlySpan<byte> row);

    private static byte[]? TryReadWindowsTableBuffer(
        string apiName,
        uint addressFamily,
        WindowsTableQuery query,
        List<string> warnings)
    {
        uint bufferSize = 0;
        uint status = query(IntPtr.Zero, ref bufferSize);
        if (status != ErrorInsufficientBuffer && status != Win32NoError)
        {
            warnings.Add($"{apiName}(af={addressFamily}): win32={status}");
            return null;
        }

        if (bufferSize < 4 || bufferSize > 32 * 1024 * 1024)
        {
            return null;
        }

        IntPtr buffer = Marshal.AllocHGlobal((int)bufferSize);
        try
        {
            status = query(buffer, ref bufferSize);
            if (status != Win32NoError)
            {
                warnings.Add($"{apiName}(af={addressFamily}): win32={status}");
                return null;
            }

            byte[] managed = new byte[(int)bufferSize];
            Marshal.Copy(buffer, managed, 0, managed.Length);
            return managed;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static void ParseWindowsTableRows(
        ReadOnlySpan<byte> buffer,
        int rowSize,
        int maxConnections,
        List<AgentSocketConnectionItem> items,
        WindowsRowParser parseRow,
        CancellationToken cancellationToken)
    {
        if (buffer.Length < 4 || items.Count >= maxConnections)
        {
            return;
        }

        int rowCount = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(buffer[..4]);
        if (rowCount <= 0)
        {
            return;
        }

        for (int i = 0; i < rowCount && items.Count < maxConnections; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int offset = 4 + (i * rowSize);
            if (offset + rowSize > buffer.Length)
            {
                break;
            }

            items.Add(parseRow(buffer.Slice(offset, rowSize)));
        }
    }

    private static void CollectWindowsTcpTable(
        uint addressFamily,
        bool isIpv6,
        int maxConnections,
        List<AgentSocketConnectionItem> items,
        Dictionary<int, (string? Name, string? CommandLine)> processCache,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        if (items.Count >= maxConnections)
        {
            return;
        }

        byte[]? managed = TryReadWindowsTableBuffer(
            "GetExtendedTcpTable",
            addressFamily,
            (IntPtr ptr, ref uint size) => GetExtendedTcpTable(ptr, ref size, true, addressFamily, TcpTableOwnerPidAll, 0),
            warnings);
        if (managed is null)
        {
            return;
        }

        ParseWindowsTcpTableBuffer(
            managed,
            isIpv6,
            maxConnections,
            pid => ResolveWindowsProcess(pid, processCache),
            items,
            cancellationToken);
    }

    /// <summary>
    /// Parses a Windows <c>MIB_TCPTABLE_OWNER_PID</c> or <c>MIB_TCP6TABLE_OWNER_PID</c> buffer into
    /// <see cref="AgentSocketConnectionItem"/> entries. Pure and cross-platform testable.
    /// </summary>
    public static void ParseWindowsTcpTableBuffer(
        ReadOnlySpan<byte> buffer,
        bool isIpv6,
        int maxConnections,
        Func<int, (string? Name, string? CommandLine)> resolveProcess,
        List<AgentSocketConnectionItem> items,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(resolveProcess);
        ArgumentNullException.ThrowIfNull(items);

        int rowSize = isIpv6 ? 56 : 24;
        ParseWindowsTableRows(buffer, rowSize, maxConnections, items, row =>
        {
            if (!isIpv6)
            {
                uint stateCode = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row[..4]);
                uint localAddr = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(4, 4));
                int localPort = NetworkPortToHost(System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(8, 4)));
                uint remoteAddr = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(12, 4));
                int remotePort = NetworkPortToHost(System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(16, 4)));
                int pid = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(row.Slice(20, 4));

                bool hasRemote = remotePort > 0 || remoteAddr != 0;
                (string? procName, string? cmdLine) = resolveProcess(pid);

                return new AgentSocketConnectionItem
                {
                    Protocol = "TCP",
                    LocalAddress = new IPAddress(localAddr).ToString(),
                    LocalPort = localPort,
                    RemoteAddress = hasRemote ? new IPAddress(remoteAddr).ToString() : null,
                    RemotePort = hasRemote ? remotePort : null,
                    State = MapWindowsTcpState(stateCode),
                    Pid = pid > 0 ? pid : null,
                    ProcessName = procName,
                    CommandLine = cmdLine,
                    Inode = null
                };
            }

            uint localScopeId = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(16, 4));
            var localIp6 = new IPAddress(row[..16], localScopeId);
            int localPort6 = NetworkPortToHost(System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(20, 4)));
            uint remoteScopeId = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(40, 4));
            var remoteIp6 = new IPAddress(row.Slice(24, 16), remoteScopeId);
            int remotePort6 = NetworkPortToHost(System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(44, 4)));
            uint stateCode6 = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(48, 4));
            int pid6 = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(row.Slice(52, 4));

            bool hasRemote6 = remotePort6 > 0 || !remoteIp6.Equals(IPAddress.IPv6Any);
            (string? procName6, string? cmdLine6) = resolveProcess(pid6);

            return new AgentSocketConnectionItem
            {
                Protocol = "TCP6",
                LocalAddress = localIp6.ToString(),
                LocalPort = localPort6,
                RemoteAddress = hasRemote6 ? remoteIp6.ToString() : null,
                RemotePort = hasRemote6 ? remotePort6 : null,
                State = MapWindowsTcpState(stateCode6),
                Pid = pid6 > 0 ? pid6 : null,
                ProcessName = procName6,
                CommandLine = cmdLine6,
                Inode = null
            };
        }, cancellationToken);
    }

    private static void CollectWindowsUdpTable(
        uint addressFamily,
        bool isIpv6,
        int maxConnections,
        List<AgentSocketConnectionItem> items,
        Dictionary<int, (string? Name, string? CommandLine)> processCache,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        if (items.Count >= maxConnections)
        {
            return;
        }

        byte[]? managed = TryReadWindowsTableBuffer(
            "GetExtendedUdpTable",
            addressFamily,
            (IntPtr ptr, ref uint size) => GetExtendedUdpTable(ptr, ref size, true, addressFamily, UdpTableOwnerPid, 0),
            warnings);
        if (managed is null)
        {
            return;
        }

        ParseWindowsUdpTableBuffer(
            managed,
            isIpv6,
            maxConnections,
            pid => ResolveWindowsProcess(pid, processCache),
            items,
            cancellationToken);
    }

    /// <summary>
    /// Parses a Windows <c>MIB_UDPTABLE_OWNER_PID</c> or <c>MIB_UDP6TABLE_OWNER_PID</c> buffer into
    /// <see cref="AgentSocketConnectionItem"/> entries. Pure and cross-platform testable.
    /// </summary>
    public static void ParseWindowsUdpTableBuffer(
        ReadOnlySpan<byte> buffer,
        bool isIpv6,
        int maxConnections,
        Func<int, (string? Name, string? CommandLine)> resolveProcess,
        List<AgentSocketConnectionItem> items,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(resolveProcess);
        ArgumentNullException.ThrowIfNull(items);

        int rowSize = isIpv6 ? 28 : 12;
        ParseWindowsTableRows(buffer, rowSize, maxConnections, items, row =>
        {
            if (!isIpv6)
            {
                uint localAddr = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row[..4]);
                int localPort = NetworkPortToHost(System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(4, 4)));
                int pid = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(row.Slice(8, 4));
                (string? procName, string? cmdLine) = resolveProcess(pid);

                return new AgentSocketConnectionItem
                {
                    Protocol = "UDP",
                    LocalAddress = new IPAddress(localAddr).ToString(),
                    LocalPort = localPort,
                    RemoteAddress = null,
                    RemotePort = null,
                    State = "BOUND",
                    Pid = pid > 0 ? pid : null,
                    ProcessName = procName,
                    CommandLine = cmdLine,
                    Inode = null
                };
            }

            uint localScopeId = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(16, 4));
            var localIp6 = new IPAddress(row[..16], localScopeId);
            int localPort6 = NetworkPortToHost(System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(20, 4)));
            int pid6 = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(row.Slice(24, 4));
            (string? procName6, string? cmdLine6) = resolveProcess(pid6);

            return new AgentSocketConnectionItem
            {
                Protocol = "UDP6",
                LocalAddress = localIp6.ToString(),
                LocalPort = localPort6,
                RemoteAddress = null,
                RemotePort = null,
                State = "BOUND",
                Pid = pid6 > 0 ? pid6 : null,
                ProcessName = procName6,
                CommandLine = cmdLine6,
                Inode = null
            };
        }, cancellationToken);
    }

    public static (string? Name, string? CommandLine) ResolveWindowsProcess(
        int pid,
        Dictionary<int, (string? Name, string? CommandLine)> cache)
    {
        if (pid <= 0)
        {
            return (null, null);
        }

        if (cache.TryGetValue(pid, out var cached))
        {
            return cached;
        }

        string? name = null;
        try
        {
            using Process proc = Process.GetProcessById(pid);
            name = string.IsNullOrWhiteSpace(proc.ProcessName) ? null : proc.ProcessName;
        }
        catch
        {
            // Process exited or access denied; leave null per EI-VS Rule 4.
            name = null;
        }

        // Actual process command line is not exposed reliably without WMI/NtQueryInformationProcess;
        // leave null rather than substituting MainModule.FileName.
        cache[pid] = (name, null);
        return (name, null);
    }

    public static int NetworkPortToHost(uint dwPort)
    {
        return (int)(((dwPort & 0xFF) << 8) | ((dwPort >> 8) & 0xFF));
    }

    public static string MapWindowsTcpState(uint state) => state switch
    {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => $"TCP_{state}"
    };

    private static string BuildConnectionKey(AgentSocketConnectionItem item) =>
        $"{item.Protocol}|{item.LocalAddress}|{item.LocalPort}|{item.RemoteAddress ?? ""}|{item.RemotePort?.ToString(CultureInfo.InvariantCulture) ?? ""}|{item.State}|{item.Pid?.ToString(CultureInfo.InvariantCulture) ?? ""}";

    [LibraryImport("iphlpapi.dll", SetLastError = true)]
    private static partial uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref uint pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        uint ulAf,
        int tableClass,
        uint reserved);

    [LibraryImport("iphlpapi.dll", SetLastError = true)]
    private static partial uint GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref uint pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        uint ulAf,
        int tableClass,
        uint reserved);

    internal readonly record struct ParsedProcSocket(
        string Protocol,
        string LocalAddress,
        int LocalPort,
        string? RemoteAddress,
        int? RemotePort,
        string State,
        ulong? Inode);

    private readonly record struct ProcProcessMetadata(int Pid, string? ProcessName, string? CommandLine);
}
