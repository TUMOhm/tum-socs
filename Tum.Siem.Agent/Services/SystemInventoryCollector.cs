// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Collects authentic OS IT Hygiene inventory (installed software packages, listening TCP/UDP ports,
/// running processes, and network interfaces) directly from real host OS/kernel interfaces.
/// Never fabricates metrics; inaccessible sources yield empty collections and explicit warnings.
/// </summary>
public sealed class SystemInventoryCollector
{
    private const int MaxPackages = 500;
    private const int MaxProcesses = 150;
    private const int MaxPorts = 300;

    public static AgentInventoryReportPayload Collect(CancellationToken cancellationToken = default)
    {
        var warnings = new List<string>();

        IReadOnlyList<AgentPackageItem> packages = CollectPackages(warnings);
        IReadOnlyList<AgentListeningPortItem> ports = CollectListeningPorts(warnings);
        IReadOnlyList<AgentProcessItem> processes = CollectProcesses(warnings, cancellationToken);
        IReadOnlyList<AgentNetworkInterfaceItem> nics = CollectNetworkInterfaces(warnings);

        return new AgentInventoryReportPayload
        {
            OsDescription = RuntimeInformation.OSDescription?.Trim() ?? Environment.OSVersion.VersionString,
            Architecture = RuntimeInformation.OSArchitecture.ToString(),
            Hostname = Environment.MachineName,
            CollectedAtUtc = DateTimeOffset.UtcNow,
            Packages = packages,
            ListeningPorts = ports,
            Processes = processes,
            NetworkInterfaces = nics,
            CollectionWarnings = warnings
        };
    }

    private static IReadOnlyList<AgentNetworkInterfaceItem> CollectNetworkInterfaces(List<string> warnings)
    {
        try
        {
            var result = new List<AgentNetworkInterfaceItem>();
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                string? mac = null;
                try
                {
                    byte[] addrBytes = nic.GetPhysicalAddress().GetAddressBytes();
                    if (addrBytes.Length > 0)
                    {
                        mac = string.Join(":", addrBytes.Select(b => b.ToString("X2")));
                    }
                }
                catch
                {
                    // Ignore MAC lookup failure
                }

                var ips = new List<string>();
                try
                {
                    foreach (UnicastIPAddressInformation u in nic.GetIPProperties().UnicastAddresses)
                    {
                        if (!IPAddress.IsLoopback(u.Address) && !u.Address.IsIPv6LinkLocal)
                        {
                            ips.Add(u.Address.ToString());
                        }
                    }
                }
                catch
                {
                    // Ignore IP lookup failure
                }

                result.Add(new AgentNetworkInterfaceItem
                {
                    Name = nic.Name,
                    InterfaceType = nic.NetworkInterfaceType.ToString(),
                    Status = nic.OperationalStatus.ToString(),
                    MacAddress = mac,
                    IpAddresses = ips
                });
            }

            return result;
        }
        catch (Exception ex)
        {
            warnings.Add($"networkInterfaces: {ex.Message}");
            return Array.Empty<AgentNetworkInterfaceItem>();
        }
    }

    private static IReadOnlyList<AgentListeningPortItem> CollectListeningPorts(List<string> warnings)
    {
        try
        {
            var props = IPGlobalProperties.GetIPGlobalProperties();
            var list = new List<AgentListeningPortItem>();

            foreach (IPEndPoint ep in props.GetActiveTcpListeners())
            {
                list.Add(new AgentListeningPortItem
                {
                    Protocol = "TCP",
                    LocalAddress = ep.Address.ToString(),
                    LocalPort = ep.Port,
                    State = "LISTEN"
                });
            }

            foreach (IPEndPoint ep in props.GetActiveUdpListeners())
            {
                list.Add(new AgentListeningPortItem
                {
                    Protocol = "UDP",
                    LocalAddress = ep.Address.ToString(),
                    LocalPort = ep.Port,
                    State = "BOUND"
                });
            }

            return list
                .GroupBy(p => $"{p.Protocol}|{p.LocalAddress}|{p.LocalPort}")
                .Select(g => g.First())
                .OrderBy(p => p.LocalPort)
                .ThenBy(p => p.Protocol)
                .Take(MaxPorts)
                .ToList();
        }
        catch (Exception ex)
        {
            warnings.Add($"listeningPorts: {ex.Message}");
            return Array.Empty<AgentListeningPortItem>();
        }
    }

    /// <summary>
    /// Parent pid from /proc/&lt;pid&gt;/stat (field 4, after the parenthesised name, which may itself contain spaces or
    /// parentheses). Null off Linux or when the process is gone.
    /// ponytail: Linux only; Windows lineage comes from Security 4688 (ParentProcessName). Add NtQueryInformationProcess
    /// if Windows inventory needs it.
    /// </summary>
    internal static int? ReadParentPid(int pid)
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        try
        {
            return ParseParentPid(File.ReadAllText($"/proc/{pid}/stat"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public static int? ParseParentPid(string stat)
    {
        int close = stat.LastIndexOf(')');
        if (close < 0)
        {
            return null;
        }

        string[] rest = stat[(close + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return rest.Length >= 2 && int.TryParse(rest[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int ppid)
            ? ppid
            : null;
    }

    private static IReadOnlyList<AgentProcessItem> CollectProcesses(
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        try
        {
            Process[] all = Process.GetProcesses();
            var items = new List<AgentProcessItem>(Math.Min(all.Length, MaxProcesses));
            var names = new Dictionary<int, string>();
            try
            {
                foreach (Process proc in all)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        double mb = Math.Round(proc.WorkingSet64 / (1024.0 * 1024.0), 2);
                        names[proc.Id] = proc.ProcessName;
                        items.Add(new AgentProcessItem
                        {
                            Pid = proc.Id,
                            Name = proc.ProcessName,
                            WorkingSetMb = mb,
                            ParentPid = ReadParentPid(proc.Id)
                        });
                    }
                    catch
                    {
                        // Process exited or access denied
                    }
                }
            }
            finally
            {
                foreach (Process proc in all)
                {
                    proc.Dispose();
                }
            }

            return items
                .Select(p => p.ParentPid is int ppid && names.TryGetValue(ppid, out string? parent) ? p with { ParentName = parent } : p)
                .OrderByDescending(p => p.WorkingSetMb)
                .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                .Take(MaxProcesses)
                .ToList();
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            warnings.Add($"processes: {ex.Message}");
            return Array.Empty<AgentProcessItem>();
        }
    }

    private static IReadOnlyList<AgentPackageItem> CollectPackages(List<string> warnings)
    {
        if (OperatingSystem.IsLinux())
        {
            return CollectLinuxPackages(warnings);
        }

        if (OperatingSystem.IsWindows())
        {
            return CollectWindowsPackages(warnings);
        }

        warnings.Add($"packages: automated package enumeration not available on {RuntimeInformation.OSDescription}.");
        return Array.Empty<AgentPackageItem>();
    }

    private static IReadOnlyList<AgentPackageItem> CollectLinuxPackages(List<string> warnings)
    {
        try
        {
            const string dpkgStatus = "/var/lib/dpkg/status";
            if (File.Exists(dpkgStatus))
            {
                return ParseDpkgStatusFile(dpkgStatus);
            }

            const string apkDb = "/lib/apk/db/installed";
            if (File.Exists(apkDb))
            {
                return ParseApkInstalledFile(apkDb);
            }

            warnings.Add("packages: neither /var/lib/dpkg/status nor /lib/apk/db/installed found.");
            return Array.Empty<AgentPackageItem>();
        }
        catch (Exception ex)
        {
            warnings.Add($"packages: {ex.Message}");
            return Array.Empty<AgentPackageItem>();
        }
    }

    public static IReadOnlyList<AgentPackageItem> ParseDpkgStatusFile(string filePath)
    {
        var items = new List<AgentPackageItem>();
        string? name = null;
        string? version = null;
        string? arch = null;
        string? status = null;

        void Flush()
        {
            if (!string.IsNullOrWhiteSpace(name) &&
                !string.IsNullOrWhiteSpace(version) &&
                (status == null || status.Contains("installed", StringComparison.OrdinalIgnoreCase)))
            {
                items.Add(new AgentPackageItem
                {
                    Ecosystem = "Debian",
                    Name = name,
                    Version = version,
                    Architecture = arch
                });
            }

            name = null;
            version = null;
            arch = null;
            status = null;
        }

        foreach (string line in File.ReadLines(filePath))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                Flush();
                if (items.Count >= MaxPackages) break;
                continue;
            }

            if (line.StartsWith("Package:", StringComparison.Ordinal)) name = line[8..].Trim();
            else if (line.StartsWith("Version:", StringComparison.Ordinal)) version = line[8..].Trim();
            else if (line.StartsWith("Architecture:", StringComparison.Ordinal)) arch = line[13..].Trim();
            else if (line.StartsWith("Status:", StringComparison.Ordinal)) status = line[7..].Trim();
        }

        if (items.Count < MaxPackages) Flush();
        return items;
    }

    public static IReadOnlyList<AgentPackageItem> ParseApkInstalledFile(string filePath)
    {
        var items = new List<AgentPackageItem>();
        string? name = null;
        string? version = null;
        string? arch = null;

        void Flush()
        {
            if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(version))
            {
                items.Add(new AgentPackageItem
                {
                    Ecosystem = "Alpine",
                    Name = name,
                    Version = version,
                    Architecture = arch
                });
            }

            name = null;
            version = null;
            arch = null;
        }

        foreach (string line in File.ReadLines(filePath))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                Flush();
                if (items.Count >= MaxPackages) break;
                continue;
            }

            if (line.StartsWith("P:", StringComparison.Ordinal)) name = line[2..].Trim();
            else if (line.StartsWith("V:", StringComparison.Ordinal)) version = line[2..].Trim();
            else if (line.StartsWith("A:", StringComparison.Ordinal)) arch = line[2..].Trim();
        }

        if (items.Count < MaxPackages) Flush();
        return items;
    }

    [SupportedOSPlatform("windows")]
    private static List<AgentPackageItem> CollectWindowsPackages(List<string> warnings)
    {
        var collected = new Dictionary<string, AgentPackageItem>(StringComparer.OrdinalIgnoreCase);

        void ScanRegistryRoot(RegistryKey baseKey, string subKeyPath)
        {
            try
            {
                using RegistryKey? root = baseKey.OpenSubKey(subKeyPath, writable: false);
                if (root == null) return;

                foreach (string childName in root.GetSubKeyNames())
                {
                    if (collected.Count >= MaxPackages) break;
                    try
                    {
                        using RegistryKey? appKey = root.OpenSubKey(childName, writable: false);
                        if (appKey == null) continue;

                        string? displayName = appKey.GetValue("DisplayName")?.ToString()?.Trim();
                        if (string.IsNullOrWhiteSpace(displayName)) continue;

                        string version = appKey.GetValue("DisplayVersion")?.ToString()?.Trim() ?? "unknown";
                        string? publisher = appKey.GetValue("Publisher")?.ToString()?.Trim();

                        string dedupeKey = $"{displayName}|{version}";
                        collected.TryAdd(dedupeKey, new AgentPackageItem
                        {
                            Ecosystem = "Windows",
                            Name = displayName,
                            Version = version,
                            Architecture = RuntimeInformation.OSArchitecture.ToString(),
                            Description = publisher
                        });
                    }
                    catch
                    {
                        // Skip unreadable subkey
                    }
                }
            }
            catch (Exception ex)
            {
                warnings.Add($"registry({subKeyPath}): {ex.Message}");
            }
        }

        ScanRegistryRoot(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
        ScanRegistryRoot(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall");
        ScanRegistryRoot(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");

        return collected.Values
            .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .Take(MaxPackages)
            .ToList();
    }
}
