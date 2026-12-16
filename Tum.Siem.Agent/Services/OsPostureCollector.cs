// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using Microsoft.Win32;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Opt-in, compile-time allowlist-only, read-only OS security posture collector.
/// Zero RCE invariant: never executes server-supplied commands, scripts, or dynamic rules;
/// all inspected paths and registry keys are compile-time constants.
/// Never fabricates values: missing, denied, or unsupported checks report Available = false and Value = null.
/// </summary>
public sealed partial class OsPostureCollector
{
    public const int MaxFileBytes = 256 * 1024;
    public const int MaxLinesPerFile = 4096;
    public const int MaxValueChars = 128;
    public const int MaxObservationsPerPoll = 64;

    private readonly TimeSpan _interval;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<CancellationToken, OsPostureSnapshot> _collectFunc;
    private readonly List<AgentEventDto> _pendingRetryEvents = new();
    private string? _pendingWarningReport;
    private DateTimeOffset _nextWarningLogUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _nextPollUtc = DateTimeOffset.MinValue;

    public OsPostureCollector(
        TimeSpan interval,
        Func<DateTimeOffset>? clock = null,
        Func<CancellationToken, OsPostureSnapshot>? collectFunc = null)
    {
        _interval = interval < TimeSpan.FromSeconds(AgentOptions.MinPosturePollIntervalSeconds)
            ? TimeSpan.FromSeconds(AgentOptions.MinPosturePollIntervalSeconds)
            : interval;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _collectFunc = collectFunc ?? CollectSnapshot;
    }

    /// <summary>
    /// Creates a collector when <see cref="AgentOptions.EnablePostureCollector"/> is true; otherwise returns null.
    /// </summary>
    public static OsPostureCollector? TryCreate(AgentOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!options.EnablePostureCollector)
        {
            return null;
        }

        return new OsPostureCollector(TimeSpan.FromSeconds(options.PosturePollIntervalSeconds));
    }

    /// <summary>
    /// Restores undelivered posture events (preserving original <see cref="AgentEventDto.EventId"/> values)
    /// so they are retried on the next flush.
    /// </summary>
    public void RestoreEvents(IReadOnlyList<AgentEventDto> events)
    {
        if (events is null || events.Count == 0)
        {
            return;
        }

        int remaining = Math.Max(0, MaxObservationsPerPoll - _pendingRetryEvents.Count);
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

    /// <summary>
    /// Polls OS posture observations when the configured interval has elapsed,
    /// or returns previously undelivered events queued via <see cref="RestoreEvents"/>.
    /// </summary>
    public IReadOnlyList<AgentEventDto> PollNewEvents(int maxEvents, CancellationToken cancellationToken = default)
    {
        int limit = Math.Clamp(maxEvents, 1, MaxObservationsPerPoll);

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

        OsPostureSnapshot snapshot = _collectFunc(cancellationToken);
        _nextPollUtc = now.Add(_interval);
        RecordWarnings(snapshot.Warnings, now);

        if (!snapshot.PlatformSupported || snapshot.Observations.Count == 0)
        {
            return Array.Empty<AgentEventDto>();
        }

        int count = Math.Min(limit, snapshot.Observations.Count);
        var events = new List<AgentEventDto>(count);
        for (int i = 0; i < count; i++)
        {
            events.Add(snapshot.Observations[i].ToAgentEvent(snapshot.CollectedAtUtc));
        }

        return events;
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
            ? $"[TUM-AGENT] OsPostureCollector warnings ({warnings.Count}): {summary} (+{warnings.Count - 3} more)"
            : $"[TUM-AGENT] OsPostureCollector warnings: {summary}";
    }

    /// <summary>
    /// Collects a one-shot read-only OS posture snapshot for the current host platform.
    /// </summary>
    public static OsPostureSnapshot CollectSnapshot(CancellationToken cancellationToken = default)
    {
        if (OperatingSystem.IsWindows())
        {
            return CollectWindowsSnapshot(cancellationToken);
        }

        if (OperatingSystem.IsLinux())
        {
            return CollectLinuxSnapshot("/", cancellationToken);
        }

        return new OsPostureSnapshot
        {
            CollectedAtUtc = DateTimeOffset.UtcNow,
            Platform = RuntimeInformation.OSDescription,
            PlatformSupported = false,
            Observations = Array.Empty<OsPostureObservation>(),
            Warnings = new[] { "OS posture collection is supported only on Windows and Linux." }
        };
    }

    /// <summary>
    /// Collects read-only Windows security posture observations from hardcoded Win32 APIs and HKLM registry paths.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static OsPostureSnapshot CollectWindowsSnapshot(
        CancellationToken cancellationToken = default,
        Func<string, string, (bool Available, string? Value, string? UnavailableReason)>? registryReader = null,
        Func<(bool Available, string? Value, string? UnavailableReason)>? minPasswordLengthReader = null)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var readReg = registryReader ?? ReadHklmDwordValue;
        var readMinPassLen = minPasswordLengthReader ?? ReadWindowsMinPasswordLength;

        var observations = new List<OsPostureObservation>(7);
        var warnings = new List<string>();

        var (minPassAvail, minPassVal, minPassReason) = readMinPassLen();
        observations.Add(new OsPostureObservation
        {
            CheckKey = "windows.password.min_length",
            Platform = "windows",
            Source = "Win32:NetUserModalsGet(level=0)",
            Available = minPassAvail,
            Value = minPassVal,
            UnavailableReason = minPassReason
        });

        AddRegistryObservation(
            observations,
            checkKey: "windows.smb.v1",
            subKeyPath: @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            valueName: "SMB1",
            readReg: readReg);

        AddRegistryObservation(
            observations,
            checkKey: "windows.defender.disable_realtime_monitoring",
            subKeyPath: @"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            valueName: "DisableRealtimeMonitoring",
            readReg: readReg);

        AddRegistryObservation(
            observations,
            checkKey: "windows.uac.enable_lua",
            subKeyPath: @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            valueName: "EnableLUA",
            readReg: readReg);

        AddRegistryObservation(
            observations,
            checkKey: "windows.firewall.domain_profile",
            subKeyPath: @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
            valueName: "EnableFirewall",
            readReg: readReg);

        AddRegistryObservation(
            observations,
            checkKey: "windows.firewall.standard_profile",
            subKeyPath: @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
            valueName: "EnableFirewall",
            readReg: readReg);

        AddRegistryObservation(
            observations,
            checkKey: "windows.firewall.public_profile",
            subKeyPath: @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
            valueName: "EnableFirewall",
            readReg: readReg);

        foreach (OsPostureObservation obs in observations)
        {
            if (!obs.Available && obs.UnavailableReason == "access_denied")
            {
                warnings.Add($"{obs.CheckKey}: access_denied");
            }
        }

        return new OsPostureSnapshot
        {
            CollectedAtUtc = DateTimeOffset.UtcNow,
            Platform = "windows",
            PlatformSupported = true,
            Observations = observations,
            Warnings = warnings
        };
    }

    private static void AddRegistryObservation(
        List<OsPostureObservation> observations,
        string checkKey,
        string subKeyPath,
        string valueName,
        Func<string, string, (bool Available, string? Value, string? UnavailableReason)> readReg)
    {
        var (available, value, reason) = readReg(subKeyPath, valueName);
        observations.Add(new OsPostureObservation
        {
            CheckKey = checkKey,
            Platform = "windows",
            Source = $@"HKLM\{subKeyPath}\{valueName}",
            Available = available,
            Value = value,
            UnavailableReason = reason
        });
    }

    [SupportedOSPlatform("windows")]
    private static (bool Available, string? Value, string? UnavailableReason) ReadHklmDwordValue(string subKeyPath, string valueName)
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(subKeyPath, writable: false);
            if (key is null)
            {
                return (false, null, "not_found");
            }

            object? raw = key.GetValue(valueName, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (raw is null)
            {
                return (false, null, "not_configured");
            }

            return raw switch
            {
                int intVal => (true, intVal.ToString(CultureInfo.InvariantCulture), null),
                uint uintVal => (true, uintVal.ToString(CultureInfo.InvariantCulture), null),
                long longVal => (true, longVal.ToString(CultureInfo.InvariantCulture), null),
                string strVal => (true, TruncateValue(strVal.Trim()), null),
                _ => (false, null, "unsupported_type")
            };
        }
        catch (UnauthorizedAccessException)
        {
            return (false, null, "access_denied");
        }
        catch (SecurityException)
        {
            return (false, null, "access_denied");
        }
        catch (IOException)
        {
            return (false, null, "io_error");
        }
    }

    [SupportedOSPlatform("windows")]
    private static (bool Available, string? Value, string? UnavailableReason) ReadWindowsMinPasswordLength()
    {
        IntPtr buffer = IntPtr.Zero;
        try
        {
            uint status = NetUserModalsGet(serverName: null, level: 0, out buffer);
            if (status != 0 || buffer == IntPtr.Zero)
            {
                string reason = status == 5 ? "access_denied" : $"win32_error_{status}";
                return (false, null, reason);
            }

            UserModalsInfo0 info = Marshal.PtrToStructure<UserModalsInfo0>(buffer);
            return (true, info.MinPasswdLen.ToString(CultureInfo.InvariantCulture), null);
        }
        catch (UnauthorizedAccessException)
        {
            return (false, null, "access_denied");
        }
        catch (SecurityException)
        {
            return (false, null, "access_denied");
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                _ = NetApiBufferFree(buffer);
            }
        }
    }

    /// <summary>
    /// Collects read-only Linux security posture observations from hardcoded /etc and /proc paths
    /// using strictly bounded reads. <paramref name="rootPath"/> allows unit tests to point at a temp root.
    /// </summary>
    public static OsPostureSnapshot CollectLinuxSnapshot(string rootPath = "/", CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        string effectiveRoot = string.IsNullOrWhiteSpace(rootPath) ? "/" : rootPath;
        var observations = new List<OsPostureObservation>(7);
        var warnings = new List<string>();

        string loginDefsPath = JoinRoot(effectiveRoot, "etc", "login.defs");
        observations.Add(ReadKeyValueCheck(
            checkKey: "linux.password.min_len",
            logicalSource: "/etc/login.defs",
            filePath: loginDefsPath,
            targetKey: "PASS_MIN_LEN",
            equalsSeparated: false,
            firstMatchWins: false));

        string sshdConfigPath = JoinRoot(effectiveRoot, "etc", "ssh", "sshd_config");
        observations.Add(ReadKeyValueCheck(
            checkKey: "linux.ssh.permit_root_login",
            logicalSource: "/etc/ssh/sshd_config",
            filePath: sshdConfigPath,
            targetKey: "PermitRootLogin",
            equalsSeparated: false,
            firstMatchWins: true));

        observations.Add(ReadKeyValueCheck(
            checkKey: "linux.ssh.password_authentication",
            logicalSource: "/etc/ssh/sshd_config",
            filePath: sshdConfigPath,
            targetKey: "PasswordAuthentication",
            equalsSeparated: false,
            firstMatchWins: true));

        string aslrPath = JoinRoot(effectiveRoot, "proc", "sys", "kernel", "randomize_va_space");
        observations.Add(ReadSingleLineCheck(
            checkKey: "linux.kernel.randomize_va_space",
            logicalSource: "/proc/sys/kernel/randomize_va_space",
            filePath: aslrPath));

        string ipForwardPath = JoinRoot(effectiveRoot, "proc", "sys", "net", "ipv4", "ip_forward");
        observations.Add(ReadSingleLineCheck(
            checkKey: "linux.kernel.ip_forward",
            logicalSource: "/proc/sys/net/ipv4/ip_forward",
            filePath: ipForwardPath));

        string pwqualityPath = JoinRoot(effectiveRoot, "etc", "security", "pwquality.conf");
        observations.Add(ReadKeyValueCheck(
            checkKey: "linux.pam.pwquality_minlen",
            logicalSource: "/etc/security/pwquality.conf",
            filePath: pwqualityPath,
            targetKey: "minlen",
            equalsSeparated: true,
            firstMatchWins: false));

        string pamCommonPasswordPath = JoinRoot(effectiveRoot, "etc", "pam.d", "common-password");
        observations.Add(ReadPamCommonPasswordCheck(pamCommonPasswordPath));

        foreach (OsPostureObservation obs in observations)
        {
            if (!obs.Available && obs.UnavailableReason == "access_denied")
            {
                warnings.Add($"{obs.CheckKey}: access_denied");
            }
        }

        return new OsPostureSnapshot
        {
            CollectedAtUtc = DateTimeOffset.UtcNow,
            Platform = "linux",
            PlatformSupported = true,
            Observations = observations,
            Warnings = warnings
        };
    }

    private static string JoinRoot(string rootPath, params string[] segments)
    {
        string combined = rootPath;
        foreach (string segment in segments)
        {
            combined = Path.Combine(combined, segment);
        }

        return combined;
    }

    private static OsPostureObservation ReadSingleLineCheck(string checkKey, string logicalSource, string filePath)
    {
        if (!TryReadBoundedLines(filePath, out List<string> lines, out string? unavailableReason))
        {
            return UnavailableLinux(checkKey, logicalSource, unavailableReason!);
        }

        foreach (string rawLine in lines)
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length > 0)
            {
                return AvailableLinux(checkKey, logicalSource, TruncateValue(trimmed));
            }
        }

        return UnavailableLinux(checkKey, logicalSource, "not_configured");
    }

    private static OsPostureObservation ReadKeyValueCheck(
        string checkKey,
        string logicalSource,
        string filePath,
        string targetKey,
        bool equalsSeparated,
        bool firstMatchWins)
    {
        if (!TryReadBoundedLines(filePath, out List<string> lines, out string? unavailableReason))
        {
            return UnavailableLinux(checkKey, logicalSource, unavailableReason!);
        }

        string? matchedValue = null;
        foreach (string rawLine in lines)
        {
            string line = StripCommentAndTrim(rawLine);
            if (line.Length == 0)
            {
                continue;
            }

            string? parsed = equalsSeparated
                ? TryParseEqualsDirective(line, targetKey)
                : TryParseWhitespaceDirective(line, targetKey);

            if (parsed is not null)
            {
                matchedValue = parsed;
                if (firstMatchWins)
                {
                    break;
                }
            }
        }

        return matchedValue is not null
            ? AvailableLinux(checkKey, logicalSource, TruncateValue(matchedValue))
            : UnavailableLinux(checkKey, logicalSource, "not_configured");
    }

    private static OsPostureObservation ReadPamCommonPasswordCheck(string filePath)
    {
        const string checkKey = "linux.pam.common_password_pwquality";
        const string logicalSource = "/etc/pam.d/common-password";

        if (!TryReadBoundedLines(filePath, out List<string> lines, out string? unavailableReason))
        {
            return UnavailableLinux(checkKey, logicalSource, unavailableReason!);
        }

        string? minlenValue = null;
        bool hasPwquality = false;

        foreach (string rawLine in lines)
        {
            string line = StripCommentAndTrim(rawLine);
            if (line.Length == 0)
            {
                continue;
            }

            if (line.Contains("pam_pwquality.so", StringComparison.Ordinal))
            {
                hasPwquality = true;
                string? tokenMinlen = ExtractPamTokenValue(line, "minlen=");
                if (tokenMinlen is not null)
                {
                    minlenValue = tokenMinlen;
                }
            }
            else if (minlenValue is null && line.Contains("pam_unix.so", StringComparison.Ordinal))
            {
                string? tokenMinlen = ExtractPamTokenValue(line, "minlen=");
                if (tokenMinlen is not null)
                {
                    minlenValue = tokenMinlen;
                }
            }
        }

        if (minlenValue is not null)
        {
            return AvailableLinux(checkKey, logicalSource, TruncateValue($"minlen={minlenValue}"));
        }

        if (hasPwquality)
        {
            return AvailableLinux(checkKey, logicalSource, "pam_pwquality.so");
        }

        return UnavailableLinux(checkKey, logicalSource, "not_configured");
    }

    private static string? ExtractPamTokenValue(string line, string prefix)
    {
        string[] tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        foreach (string token in tokens)
        {
            if (token.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                string value = token[prefix.Length..].Trim();
                if (value.Length > 0)
                {
                    return value;
                }
            }
        }

        return null;
    }

    private static string StripCommentAndTrim(string rawLine)
    {
        int hashIndex = rawLine.IndexOf('#');
        string withoutComment = hashIndex >= 0 ? rawLine[..hashIndex] : rawLine;
        return withoutComment.Trim();
    }

    private static string? TryParseWhitespaceDirective(string line, string targetKey)
    {
        int splitIdx = -1;
        for (int i = 0; i < line.Length; i++)
        {
            if (char.IsWhiteSpace(line[i]))
            {
                splitIdx = i;
                break;
            }
        }

        if (splitIdx <= 0)
        {
            return null;
        }

        string key = line[..splitIdx];
        if (!key.Equals(targetKey, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string rest = line[(splitIdx + 1)..].Trim();
        if (rest.Length == 0)
        {
            return null;
        }

        int nextSpace = -1;
        for (int i = 0; i < rest.Length; i++)
        {
            if (char.IsWhiteSpace(rest[i]))
            {
                nextSpace = i;
                break;
            }
        }

        return nextSpace > 0 ? rest[..nextSpace] : rest;
    }

    private static string? TryParseEqualsDirective(string line, string targetKey)
    {
        int eqIdx = line.IndexOf('=');
        if (eqIdx <= 0)
        {
            return null;
        }

        string key = line[..eqIdx].Trim();
        if (!key.Equals(targetKey, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string val = line[(eqIdx + 1)..].Trim();
        return val.Length > 0 ? val : null;
    }

    internal static bool TryReadBoundedLines(string filePath, out List<string> lines, out string? unavailableReason)
    {
        lines = new List<string>();
        unavailableReason = null;

        try
        {
            using var fs = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite,
                bufferSize: 4096,
                FileOptions.SequentialScan);

            if (fs.CanSeek && fs.Length > MaxFileBytes)
            {
                unavailableReason = "file_too_large";
                return false;
            }

            byte[] buffer = new byte[MaxFileBytes + 1];
            int totalRead = 0;
            while (totalRead < buffer.Length)
            {
                int n = fs.Read(buffer, totalRead, buffer.Length - totalRead);
                if (n == 0)
                {
                    break;
                }

                totalRead += n;
            }

            if (totalRead > MaxFileBytes)
            {
                unavailableReason = "file_too_large";
                return false;
            }

            using var ms = new MemoryStream(buffer, 0, totalRead, writable: false);
            using var reader = new StreamReader(ms);
            while (lines.Count < MaxLinesPerFile)
            {
                string? line = reader.ReadLine();
                if (line is null)
                {
                    break;
                }

                lines.Add(line);
            }

            return true;
        }
        catch (FileNotFoundException)
        {
            unavailableReason = "not_found";
            return false;
        }
        catch (DirectoryNotFoundException)
        {
            unavailableReason = "not_found";
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            unavailableReason = "access_denied";
            return false;
        }
        catch (SecurityException)
        {
            unavailableReason = "access_denied";
            return false;
        }
        catch (IOException)
        {
            unavailableReason = "io_error";
            return false;
        }
    }

    private static OsPostureObservation AvailableLinux(string checkKey, string logicalSource, string value) => new()
    {
        CheckKey = checkKey,
        Platform = "linux",
        Source = logicalSource,
        Available = true,
        Value = value
    };

    private static OsPostureObservation UnavailableLinux(string checkKey, string logicalSource, string reason) => new()
    {
        CheckKey = checkKey,
        Platform = "linux",
        Source = logicalSource,
        Available = false,
        Value = null,
        UnavailableReason = reason
    };

    private static string TruncateValue(string value) =>
        value.Length <= MaxValueChars ? value : value[..MaxValueChars];

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint NetUserModalsGet(string? serverName, uint level, out IntPtr bufPtr);

    [LibraryImport("netapi32.dll")]
    private static partial uint NetApiBufferFree(IntPtr buffer);

    [StructLayout(LayoutKind.Sequential)]
    private struct UserModalsInfo0
    {
        public uint MinPasswdLen;
        public uint MaxPasswdAge;
        public uint MinPasswdAge;
        public uint ForceLogoff;
        public uint PasswordHistLen;
    }
}
