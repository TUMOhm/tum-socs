// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Infrastructure.Operations;

public sealed partial class HostTelemetryService : IHostTelemetryService
{
    private readonly Dictionary<string, HostNodeMetrics> _nodes = new();
    private readonly object _lock = new();

    private DateTimeOffset _lastCpuCheck = DateTimeOffset.UtcNow;
    private TimeSpan _lastTotalProcessorTime;
    private readonly Process _currentProcess;

    private bool _hasPriorNetworkSample;
    private long _lastBytesReceived;
    private long _lastBytesSent;
    private DateTimeOffset _lastNetworkCheck = DateTimeOffset.UtcNow;

    public HostTelemetryService()
    {
        _currentProcess = Process.GetCurrentProcess();
        _lastTotalProcessorTime = _currentProcess.TotalProcessorTime;

        if (TryReadInterfaceTotals(out long rx, out long tx))
        {
            _lastBytesReceived = rx;
            _lastBytesSent = tx;
            _hasPriorNetworkSample = true;
        }

        // Initialize local node
        var local = GatherLocalMetricsInternal();
        _nodes[local.NodeId] = local;
    }

    public HostNodeMetrics GetLocalHostMetrics()
    {
        lock (_lock)
        {
            var updated = GatherLocalMetricsInternal();
            _nodes[updated.NodeId] = updated;
            return updated;
        }
    }

    public IReadOnlyList<HostNodeMetrics> GetAllNodes()
    {
        lock (_lock)
        {
            var local = GatherLocalMetricsInternal();
            _nodes[local.NodeId] = local;

            return _nodes.Values.OrderBy(n => n.Hostname).ToList();
        }
    }

    public void RegisterOrUpdateNode(HostNodeMetrics node)
    {
        ArgumentNullException.ThrowIfNull(node);
        lock (_lock)
        {
            _nodes[node.NodeId] = node;
        }
    }

    private HostNodeMetrics GatherLocalMetricsInternal()
    {
        var now = DateTimeOffset.UtcNow;
        double elapsedSec = Math.Max(0.1, (now - _lastCpuCheck).TotalSeconds);

        double? processCpuPercent = null;
        long workingSetBytes = 0;
        try
        {
            _currentProcess.Refresh();
            var currentProcTime = _currentProcess.TotalProcessorTime;
            double cpuUsedMs = (currentProcTime - _lastTotalProcessorTime).TotalMilliseconds;
            _lastTotalProcessorTime = currentProcTime;
            _lastCpuCheck = now;

            processCpuPercent = Math.Clamp(
                Math.Round((cpuUsedMs / (elapsedSec * 1000.0 * Environment.ProcessorCount)) * 100.0, 1),
                0.0,
                100.0);
            workingSetBytes = _currentProcess.WorkingSet64;
        }
        catch
        {
            processCpuPercent = null;
        }

        // Authentic OS Physical Memory (Windows GlobalMemoryStatusEx / Linux /proc/meminfo); null if unavailable.
        (long? totalRam, long? availRam, long? usedRam) = ReadAuthenticHostMemory();

        // Physical Disk Metrics
        var disks = new List<DiskMetrics>();
        try
        {
            foreach (var drive in DriveInfo.GetDrives())
            {
                if (drive.IsReady && (drive.DriveType == DriveType.Fixed || drive.DriveType == DriveType.Network))
                {
                    disks.Add(new DiskMetrics
                    {
                        MountPoint = drive.Name,
                        TotalBytes = drive.TotalSize,
                        FreeBytes = drive.AvailableFreeSpace,
                        ReadIops = null,
                        WriteIops = null
                    });
                }
            }
        }
        catch
        {
            // Disk probe error; do not fabricate fake drives or metrics
        }

        // Primary non-loopback IPv4 address (null if unavailable)
        string? primaryIp = ResolvePrimaryIpAddress();

        // Real Network Throughput via OS Network Interfaces (null if unavailable)
        double? inboundKbps = null;
        double? outboundKbps = null;
        if (TryReadInterfaceTotals(out long currentBytesRecv, out long currentBytesSent))
        {
            double netElapsedSec = Math.Max(0.1, (now - _lastNetworkCheck).TotalSeconds);
            if (_hasPriorNetworkSample &&
                currentBytesRecv >= _lastBytesReceived &&
                currentBytesSent >= _lastBytesSent)
            {
                inboundKbps = Math.Round(((currentBytesRecv - _lastBytesReceived) * 8.0) / (netElapsedSec * 1024.0), 1);
                outboundKbps = Math.Round(((currentBytesSent - _lastBytesSent) * 8.0) / (netElapsedSec * 1024.0), 1);
            }

            _lastBytesReceived = currentBytesRecv;
            _lastBytesSent = currentBytesSent;
            _lastNetworkCheck = now;
            _hasPriorNetworkSample = true;
        }

        // Active Socket Connections (null if OS permission restricts inspection)
        int? established = null;
        int? timeWait = null;
        int? listen = null;

        try
        {
            var ipProps = IPGlobalProperties.GetIPGlobalProperties();
            var tcpConns = ipProps.GetActiveTcpConnections();
            int estCount = 0;
            int twCount = 0;
            foreach (var c in tcpConns)
            {
                if (c.State == TcpState.Established) estCount++;
                else if (c.State == TcpState.TimeWait) twCount++;
            }
            established = estCount;
            timeWait = twCount;
            listen = ipProps.GetActiveTcpListeners().Length;
        }
        catch
        {
            established = null;
            listen = null;
            timeWait = null;
        }

        double? memRatio = (totalRam > 0 && usedRam.HasValue)
            ? (double)usedRam.Value / totalRam.Value
            : null;

        var status = ((processCpuPercent > 90.0) || (memRatio > 0.92))
            ? NodeHealthStatus.Critical
            : ((processCpuPercent > 75.0) || (memRatio > 0.80))
                ? NodeHealthStatus.Warning
                : NodeHealthStatus.Healthy;

        return new HostNodeMetrics
        {
            NodeId = "local-master-node",
            Hostname = Environment.MachineName,
            IpAddress = primaryIp,
            OsDescription = Environment.OSVersion.ToString(),
            CpuCoreCount = Environment.ProcessorCount,
            CpuUsagePercent = processCpuPercent,
            ProcessCpuUsagePercent = processCpuPercent,
            TotalMemoryBytes = totalRam,
            UsedMemoryBytes = usedRam,
            AvailableMemoryBytes = availRam,
            ProcessWorkingSetBytes = workingSetBytes,
            Disks = disks,
            InboundKbps = inboundKbps,
            OutboundKbps = outboundKbps,
            TcpEstablishedCount = established,
            TcpTimeWaitCount = timeWait,
            TcpListenCount = listen,
            TelemetryScope = "OSHostMemoryAndNetwork;ProcessCpu",
            Status = status,
            LastHeartbeatUtc = DateTimeOffset.UtcNow
        };
    }

    private static bool TryReadInterfaceTotals(out long bytesReceived, out long bytesSent)
    {
        bytesReceived = 0;
        bytesSent = 0;
        bool foundActiveNonLoopback = false;

        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus == OperationalStatus.Up &&
                    ni.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                {
                    var stats = ni.GetIPv4Statistics();
                    bytesReceived += stats.BytesReceived;
                    bytesSent += stats.BytesSent;
                    foundActiveNonLoopback = true;
                }
            }
        }
        catch
        {
            return false;
        }

        return foundActiveNonLoopback;
    }

    private static string? ResolvePrimaryIpAddress()
    {
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                var props = ni.GetIPProperties();
                foreach (var addr in props.UnicastAddresses)
                {
                    if (addr.Address.AddressFamily == AddressFamily.InterNetwork &&
                        !System.Net.IPAddress.IsLoopback(addr.Address))
                    {
                        return addr.Address.ToString();
                    }
                }
            }
        }
        catch
        {
            return null;
        }

        return null;
    }

    private static (long? Total, long? Available, long? Used) ReadAuthenticHostMemory()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var memStatus = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
                if (GlobalMemoryStatusEx(ref memStatus) && memStatus.ullTotalPhys > 0)
                {
                    long total = (long)Math.Min(memStatus.ullTotalPhys, long.MaxValue);
                    long avail = (long)Math.Min(memStatus.ullAvailPhys, (ulong)total);
                    long used = Math.Max(0L, total - avail);
                    return (total, avail, used);
                }
            }
            else if (OperatingSystem.IsLinux() && File.Exists("/proc/meminfo"))
            {
                long? memTotalKb = null;
                long? memAvailKb = null;
                foreach (string line in File.ReadLines("/proc/meminfo"))
                {
                    if (line.StartsWith("MemTotal:", StringComparison.Ordinal))
                    {
                        memTotalKb = ParseMemInfoKb(line);
                    }
                    else if (line.StartsWith("MemAvailable:", StringComparison.Ordinal))
                    {
                        memAvailKb = ParseMemInfoKb(line);
                    }

                    if (memTotalKb.HasValue && memAvailKb.HasValue)
                    {
                        break;
                    }
                }

                if (memTotalKb is > 0 && memAvailKb is >= 0)
                {
                    long total = memTotalKb.Value * 1024L;
                    long avail = Math.Min(memAvailKb.Value * 1024L, total);
                    long used = Math.Max(0L, total - avail);
                    return (total, avail, used);
                }
            }
        }
        catch
        {
            return (null, null, null);
        }

        return (null, null, null);
    }

    private static long? ParseMemInfoKb(string line)
    {
        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 2 && long.TryParse(parts[1], out long kb) ? kb : null;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);
}
