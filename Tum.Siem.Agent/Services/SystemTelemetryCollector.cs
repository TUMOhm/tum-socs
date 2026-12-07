// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Collects authentic OS and kernel telemetry without synthetic fallbacks.
/// Any metric that cannot be read from real OS/kernel interfaces returns null.
/// </summary>
public sealed partial class SystemTelemetryCollector
{
    private readonly object _cpuLock = new();
    private CpuSample? _previousCpuSample;

    private readonly record struct CpuSample(ulong IdleTicks, ulong TotalTicks);

    /// <summary>
    /// Collects a snapshot of authentic OS metrics.
    /// On the first call when CPU sampling requires two deltas, waits briefly for an authentic kernel delta sample.
    /// </summary>
    public async Task<AgentHeartbeatPayload> CollectAsync(CancellationToken cancellationToken = default)
    {
        double? cpuPercent = await CollectCpuUsagePercentAsync(cancellationToken).ConfigureAwait(false);
        return BuildPayload(cpuPercent);
    }

    /// <summary>
    /// Synchronous collection of authentic OS metrics. Returns null for CPU if no prior kernel sample exists yet.
    /// </summary>
    public AgentHeartbeatPayload Collect()
    {
        double? cpuPercent = TrySampleCpuDelta();
        return BuildPayload(cpuPercent);
    }

    private static AgentHeartbeatPayload BuildPayload(double? cpuPercent)
    {
        return new AgentHeartbeatPayload
        {
            IpAddress = GetPrimaryLocalIpAddress(),
            OsVersion = GetAuthenticOsVersion(),
            CpuUsagePercent = ClampPercentageOrNull(cpuPercent),
            MemoryUsagePercent = ClampPercentageOrNull(GetMemoryUsagePercent()),
            DiskUsagePercent = ClampPercentageOrNull(GetDiskUsagePercent()),
            InstalledPackagesCount = GetInstalledPackagesCount()
        };
    }

    private static string GetAuthenticOsVersion()
    {
        string description = RuntimeInformation.OSDescription?.Trim() ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(description))
        {
            return description;
        }

        return Environment.OSVersion.VersionString;
    }

    private static string? GetPrimaryLocalIpAddress()
    {
        try
        {
            IPAddress? ipv6Fallback = null;
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                IPInterfaceProperties props = nic.GetIPProperties();
                foreach (UnicastIPAddressInformation unicast in props.UnicastAddresses)
                {
                    IPAddress addr = unicast.Address;
                    if (IPAddress.IsLoopback(addr))
                    {
                        continue;
                    }

                    if (addr.AddressFamily == AddressFamily.InterNetwork)
                    {
                        byte[] bytes = addr.GetAddressBytes();
                        // Skip APIPA link-local 169.254.x.x if a routable IPv4 exists
                        if (bytes[0] == 169 && bytes[1] == 254)
                        {
                            continue;
                        }

                        return addr.ToString();
                    }

                    if (addr.AddressFamily == AddressFamily.InterNetworkV6 && !addr.IsIPv6LinkLocal && ipv6Fallback == null)
                    {
                        ipv6Fallback = addr;
                    }
                }
            }

            return ipv6Fallback?.ToString();
        }
        catch
        {
            return null;
        }
    }

    private static double? GetDiskUsagePercent()
    {
        try
        {
            string? rootPath = Path.GetPathRoot(AppContext.BaseDirectory);
            DriveInfo[] drives = DriveInfo.GetDrives();

            DriveInfo? target = null;
            if (!string.IsNullOrWhiteSpace(rootPath))
            {
                target = drives.FirstOrDefault(d =>
                    d.IsReady &&
                    d.TotalSize > 0 &&
                    string.Equals(d.Name, rootPath, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal));
            }

            target ??= drives.FirstOrDefault(d => d.IsReady && d.TotalSize > 0 && d.DriveType == DriveType.Fixed);
            if (target == null || target.TotalSize <= 0)
            {
                return null;
            }

            double usedBytes = target.TotalSize - target.AvailableFreeSpace;
            return Math.Round((usedBytes / target.TotalSize) * 100.0, 2);
        }
        catch
        {
            return null;
        }
    }

    private static double? GetMemoryUsagePercent()
    {
        try
        {
            if (OperatingSystem.IsLinux())
            {
                return ReadLinuxMemoryUsagePercent();
            }

            if (OperatingSystem.IsWindows())
            {
                return ReadWindowsMemoryUsagePercent();
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    private static double? ReadLinuxMemoryUsagePercent()
    {
        const string memInfoPath = "/proc/meminfo";
        if (!File.Exists(memInfoPath))
        {
            return null;
        }

        ulong? memTotalKb = null;
        ulong? memAvailableKb = null;
        ulong? memFreeKb = null;

        foreach (string line in File.ReadLines(memInfoPath))
        {
            if (line.StartsWith("MemTotal:", StringComparison.Ordinal))
            {
                memTotalKb = ParseProcMemInfoKb(line);
            }
            else if (line.StartsWith("MemAvailable:", StringComparison.Ordinal))
            {
                memAvailableKb = ParseProcMemInfoKb(line);
            }
            else if (line.StartsWith("MemFree:", StringComparison.Ordinal))
            {
                memFreeKb = ParseProcMemInfoKb(line);
            }

            if (memTotalKb.HasValue && memAvailableKb.HasValue)
            {
                break;
            }
        }

        if (!memTotalKb.HasValue || memTotalKb.Value == 0)
        {
            return null;
        }

        ulong? avail = memAvailableKb ?? memFreeKb;
        if (!avail.HasValue || avail.Value > memTotalKb.Value)
        {
            return null;
        }

        double used = memTotalKb.Value - avail.Value;
        return Math.Round((used / memTotalKb.Value) * 100.0, 2);
    }

    private static ulong? ParseProcMemInfoKb(string line)
    {
        string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2 && ulong.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong value))
        {
            return value;
        }

        return null;
    }

    private static double? ReadWindowsMemoryUsagePercent()
    {
        var status = new MEMORYSTATUSEX
        {
            dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>()
        };

        if (!GlobalMemoryStatusEx(ref status) || status.ullTotalPhys == 0)
        {
            return null;
        }

        double used = status.ullTotalPhys - status.ullAvailPhys;
        return Math.Round((used / status.ullTotalPhys) * 100.0, 2);
    }

    private async Task<double?> CollectCpuUsagePercentAsync(CancellationToken cancellationToken)
    {
        bool hadPrevious;
        lock (_cpuLock)
        {
            hadPrevious = _previousCpuSample.HasValue;
        }

        if (!hadPrevious)
        {
            // Capture initial authentic OS tick baseline, then wait briefly to compute a real delta.
            _ = TrySampleCpuDelta();
            try
            {
                await Task.Delay(120, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return null;
            }
        }

        return TrySampleCpuDelta();
    }

    private double? TrySampleCpuDelta()
    {
        CpuSample? current = ReadRawCpuSample();
        if (!current.HasValue)
        {
            return null;
        }

        lock (_cpuLock)
        {
            CpuSample? previous = _previousCpuSample;
            _previousCpuSample = current;

            if (!previous.HasValue)
            {
                return null;
            }

            if (current.Value.TotalTicks <= previous.Value.TotalTicks ||
                current.Value.IdleTicks < previous.Value.IdleTicks)
            {
                return null;
            }

            ulong totalDelta = current.Value.TotalTicks - previous.Value.TotalTicks;
            ulong idleDelta = current.Value.IdleTicks - previous.Value.IdleTicks;

            if (totalDelta == 0)
            {
                return null;
            }

            ulong busyDelta = totalDelta >= idleDelta ? totalDelta - idleDelta : 0;
            return Math.Round(((double)busyDelta / totalDelta) * 100.0, 2);
        }
    }

    private static CpuSample? ReadRawCpuSample()
    {
        try
        {
            if (OperatingSystem.IsLinux())
            {
                return ReadLinuxCpuSample();
            }

            if (OperatingSystem.IsWindows())
            {
                return ReadWindowsCpuSample();
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    private static CpuSample? ReadLinuxCpuSample()
    {
        const string statPath = "/proc/stat";
        if (!File.Exists(statPath))
        {
            return null;
        }

        using var reader = new StreamReader(statPath);
        string? firstLine = reader.ReadLine();
        if (string.IsNullOrWhiteSpace(firstLine) || !firstLine.StartsWith("cpu ", StringComparison.Ordinal))
        {
            return null;
        }

        string[] parts = firstLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 5)
        {
            return null;
        }

        ulong total = 0;
        ulong idle = 0;
        for (int i = 1; i < parts.Length; i++)
        {
            if (!ulong.TryParse(parts[i], NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong ticks))
            {
                return null;
            }

            total += ticks;
            // Column 4 (index 4) is idle; column 5 (index 5) is iowait
            if (i == 4 || i == 5)
            {
                idle += ticks;
            }
        }

        return new CpuSample(idle, total);
    }

    private static CpuSample? ReadWindowsCpuSample()
    {
        if (!GetSystemTimes(out FILETIME idleTime, out FILETIME kernelTime, out FILETIME userTime))
        {
            return null;
        }

        ulong idle = FileTimeToUInt64(idleTime);
        ulong kernel = FileTimeToUInt64(kernelTime);
        ulong user = FileTimeToUInt64(userTime);

        // On Windows, kernelTime already includes idleTime.
        ulong total = kernel + user;
        return new CpuSample(idle, total);
    }

    private static ulong FileTimeToUInt64(FILETIME ft)
    {
        return ((ulong)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    }

    private static int? GetInstalledPackagesCount()
    {
        try
        {
            // Authentic Debian/Ubuntu dpkg status database on Linux.
            if (OperatingSystem.IsLinux())
            {
                const string dpkgStatusPath = "/var/lib/dpkg/status";
                if (File.Exists(dpkgStatusPath))
                {
                    int count = 0;
                    foreach (string line in File.ReadLines(dpkgStatusPath))
                    {
                        if (string.Equals(line, "Status: install ok installed", StringComparison.Ordinal))
                        {
                            count++;
                        }
                    }

                    return count;
                }
            }

            // Unsupported on other platforms without shelling out: return null per EI-VS v2.0.0.
            return null;
        }
        catch
        {
            return null;
        }
    }

    private static double? ClampPercentageOrNull(double? value)
    {
        if (!value.HasValue || double.IsNaN(value.Value) || double.IsInfinity(value.Value))
        {
            return null;
        }

        return Math.Round(Math.Clamp(value.Value, 0.0, 100.0), 2);
    }

    [StructLayout(LayoutKind.Sequential)]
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

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSystemTimes(out FILETIME lpIdleTime, out FILETIME lpKernelTime, out FILETIME lpUserTime);
}
