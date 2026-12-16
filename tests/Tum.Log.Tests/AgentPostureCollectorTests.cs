// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Xunit;

namespace Tum.Log.Tests;

public sealed class AgentPostureCollectorTests
{
    [Fact]
    public void LinuxCollector_Parses_Config_And_Proc_Files_From_Temp_Root()
    {
        string root = CreateTempRoot();
        try
        {
            WriteFixtureFile(root, "etc/login.defs", """
                # Default password aging
                PASS_MAX_DAYS   90
                PASS_MIN_LEN    12 # inline comment
                """);

            WriteFixtureFile(root, "etc/ssh/sshd_config", """
                # OpenSSH server configuration
                Port 22
                PermitRootLogin prohibit-password
                PermitRootLogin yes
                PasswordAuthentication no
                """);

            WriteFixtureFile(root, "proc/sys/kernel/randomize_va_space", "2\n");
            WriteFixtureFile(root, "proc/sys/net/ipv4/ip_forward", "0\n");

            WriteFixtureFile(root, "etc/security/pwquality.conf", """
                # Password quality
                minlen = 14
                dcredit = -1
                """);

            WriteFixtureFile(root, "etc/pam.d/common-password", """
                password requisite pam_pwquality.so retry=3 minlen=14
                password [success=1 default=ignore] pam_unix.so obscure sha512
                """);

            OsPostureSnapshot snapshot = OsPostureCollector.CollectLinuxSnapshot(root);

            Assert.True(snapshot.PlatformSupported);
            Assert.Equal("linux", snapshot.Platform);
            Assert.Empty(snapshot.Warnings);
            Assert.Equal(7, snapshot.Observations.Count);

            AssertObservation(snapshot, "linux.password.min_len", true, "12", "/etc/login.defs");
            // OpenSSH sshd_config uses first-obtained value
            AssertObservation(snapshot, "linux.ssh.permit_root_login", true, "prohibit-password", "/etc/ssh/sshd_config");
            AssertObservation(snapshot, "linux.ssh.password_authentication", true, "no", "/etc/ssh/sshd_config");
            AssertObservation(snapshot, "linux.kernel.randomize_va_space", true, "2", "/proc/sys/kernel/randomize_va_space");
            AssertObservation(snapshot, "linux.kernel.ip_forward", true, "0", "/proc/sys/net/ipv4/ip_forward");
            AssertObservation(snapshot, "linux.pam.pwquality_minlen", true, "14", "/etc/security/pwquality.conf");
            AssertObservation(snapshot, "linux.pam.common_password_pwquality", true, "minlen=14", "/etc/pam.d/common-password");
        }
        finally
        {
            DeleteTempRoot(root);
        }
    }

    [Fact]
    public void LinuxCollector_Missing_And_Unconfigured_Files_Return_Null_Never_Fabricated()
    {
        string root = CreateTempRoot();
        try
        {
            // Empty sshd_config with only comments -> not_configured; other files missing -> not_found
            WriteFixtureFile(root, "etc/ssh/sshd_config", "# only comments\n");

            OsPostureSnapshot snapshot = OsPostureCollector.CollectLinuxSnapshot(root);

            Assert.True(snapshot.PlatformSupported);
            Assert.Equal(7, snapshot.Observations.Count);

            foreach (OsPostureObservation obs in snapshot.Observations)
            {
                Assert.False(obs.Available);
                Assert.Null(obs.Value);
                Assert.False(string.IsNullOrWhiteSpace(obs.UnavailableReason));
            }

            Assert.Equal("not_found", GetObservation(snapshot, "linux.password.min_len").UnavailableReason);
            Assert.Equal("not_configured", GetObservation(snapshot, "linux.ssh.permit_root_login").UnavailableReason);
            Assert.Equal("not_configured", GetObservation(snapshot, "linux.ssh.password_authentication").UnavailableReason);
            Assert.Equal("not_found", GetObservation(snapshot, "linux.kernel.randomize_va_space").UnavailableReason);
        }
        finally
        {
            DeleteTempRoot(root);
        }
    }

    [Fact]
    public void LinuxCollector_Rejects_Oversized_File_Without_Unbounded_Allocation()
    {
        string root = CreateTempRoot();
        try
        {
            string largePath = Path.Combine(root, "etc", "login.defs");
            Directory.CreateDirectory(Path.GetDirectoryName(largePath)!);
            File.WriteAllBytes(largePath, new byte[OsPostureCollector.MaxFileBytes + 128]);

            OsPostureSnapshot snapshot = OsPostureCollector.CollectLinuxSnapshot(root);
            OsPostureObservation obs = GetObservation(snapshot, "linux.password.min_len");

            Assert.False(obs.Available);
            Assert.Null(obs.Value);
            Assert.Equal("file_too_large", obs.UnavailableReason);
        }
        finally
        {
            DeleteTempRoot(root);
        }
    }

    [Fact]
    public void OptIn_Toggle_And_Options_Normalization_Work_As_Expected()
    {
        var defaultOptions = new AgentOptions();
        Assert.False(defaultOptions.EnablePostureCollector);
        Assert.Equal(AgentOptions.DefaultPosturePollIntervalSeconds, defaultOptions.PosturePollIntervalSeconds);
        Assert.Null(OsPostureCollector.TryCreate(defaultOptions));

        AgentOptions deserialized = AgentOptions.DeserializeFromJson("""
            {
              "enablePostureCollector": true,
              "posturePollIntervalSeconds": 5
            }
            """);

        Assert.True(deserialized.EnablePostureCollector);
        Assert.Equal(AgentOptions.MinPosturePollIntervalSeconds, deserialized.PosturePollIntervalSeconds);
        Assert.NotNull(OsPostureCollector.TryCreate(deserialized));
    }

    [Fact]
    public void Collector_Respects_Poll_Interval_And_Preserves_EventIds_On_Restore()
    {
        DateTimeOffset now = new(2026, 12, 16, 5, 0, 0, TimeSpan.Zero);
        int collectCalls = 0;

        var collector = new OsPostureCollector(
            TimeSpan.FromSeconds(120),
            clock: () => now,
            collectFunc: _ =>
            {
                collectCalls++;
                return new OsPostureSnapshot
                {
                    CollectedAtUtc = now,
                    Platform = "linux",
                    PlatformSupported = true,
                    Observations = new[]
                    {
                        new OsPostureObservation
                        {
                            CheckKey = "linux.kernel.randomize_va_space",
                            Platform = "linux",
                            Source = "/proc/sys/kernel/randomize_va_space",
                            Available = true,
                            Value = "2"
                        }
                    }
                };
            });

        IReadOnlyList<AgentEventDto> firstPoll = collector.PollNewEvents(10);
        Assert.Single(firstPoll);
        Assert.Equal(1, collectCalls);
        Assert.Equal("AGENT.OS_POSTURE", firstPoll[0].EventName);
        Assert.Equal("Information", firstPoll[0].Severity);
        Assert.Equal("AuditTrail", firstPoll[0].Category);

        // Before interval elapses, no new collection occurs
        now = now.AddSeconds(30);
        Assert.Empty(collector.PollNewEvents(10));
        Assert.Equal(1, collectCalls);

        // Restoring undelivered events preserves exact EventId and replays on next poll
        collector.RestoreEvents(firstPoll);
        IReadOnlyList<AgentEventDto> retried = collector.PollNewEvents(10);
        Assert.Single(retried);
        Assert.Equal(firstPoll[0].EventId, retried[0].EventId);
        Assert.Equal(1, collectCalls);

        // Once interval elapses, next poll collects again
        now = now.AddSeconds(91);
        IReadOnlyList<AgentEventDto> secondPoll = collector.PollNewEvents(10);
        Assert.Single(secondPoll);
        Assert.Equal(2, collectCalls);
    }

    [Fact]
    public void WindowsSnapshot_Collects_Allowlisted_Checks_And_Reports_Unavailable_Without_Fabrication()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        OsPostureSnapshot snapshot = OsPostureCollector.CollectWindowsSnapshot(
            registryReader: (subKey, valueName) =>
            {
                if (subKey.EndsWith("LanmanServer\\Parameters", StringComparison.OrdinalIgnoreCase))
                {
                    return (true, "0", null);
                }

                if (subKey.EndsWith("Real-Time Protection", StringComparison.OrdinalIgnoreCase))
                {
                    return (false, null, "access_denied");
                }

                return (false, null, "not_configured");
            },
            minPasswordLengthReader: () => (true, "12", null));

        Assert.True(snapshot.PlatformSupported);
        Assert.Equal("windows", snapshot.Platform);
        Assert.Equal(7, snapshot.Observations.Count);
        Assert.Contains("windows.defender.disable_realtime_monitoring: access_denied", snapshot.Warnings);

        AssertObservation(snapshot, "windows.password.min_length", true, "12", "Win32:NetUserModalsGet(level=0)");
        AssertObservation(snapshot, "windows.smb.v1", true, "0", @"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1");
        AssertObservation(snapshot, "windows.defender.disable_realtime_monitoring", false, null, @"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring");
    }

    [Fact]
    public void AotJsonContext_RoundTrips_Posture_Snapshot_And_EventBatch()
    {
        var snapshot = new OsPostureSnapshot
        {
            CollectedAtUtc = new DateTimeOffset(2026, 12, 16, 5, 0, 0, TimeSpan.Zero),
            Platform = "linux",
            PlatformSupported = true,
            Observations = new[]
            {
                new OsPostureObservation
                {
                    CheckKey = "linux.kernel.ip_forward",
                    Platform = "linux",
                    Source = "/proc/sys/net/ipv4/ip_forward",
                    Available = true,
                    Value = "0"
                },
                new OsPostureObservation
                {
                    CheckKey = "linux.pam.pwquality_minlen",
                    Platform = "linux",
                    Source = "/etc/security/pwquality.conf",
                    Available = false,
                    Value = null,
                    UnavailableReason = "not_found"
                }
            }
        };

        string snapshotJson = JsonSerializer.Serialize(snapshot, AgentJsonContext.Default.OsPostureSnapshot);
        OsPostureSnapshot? roundTripped = JsonSerializer.Deserialize(snapshotJson, AgentJsonContext.Default.OsPostureSnapshot);

        Assert.NotNull(roundTripped);
        Assert.Equal("linux", roundTripped.Platform);
        Assert.Equal(2, roundTripped.Observations.Count);
        Assert.Equal("0", roundTripped.Observations[0].Value);
        Assert.Null(roundTripped.Observations[1].Value);
        Assert.Equal("not_found", roundTripped.Observations[1].UnavailableReason);

        var batch = new AgentEventBatchPayload
        {
            Events = snapshot.Observations.Select(o => o.ToAgentEvent(snapshot.CollectedAtUtc)).ToList()
        };
        string batchJson = JsonSerializer.Serialize(batch, AgentJsonContext.Default.AgentEventBatchPayload);
        AgentEventBatchPayload? roundTrippedBatch = JsonSerializer.Deserialize(batchJson, AgentJsonContext.Default.AgentEventBatchPayload);

        Assert.NotNull(roundTrippedBatch);
        Assert.Equal(2, roundTrippedBatch.Events.Count);
        Assert.All(roundTrippedBatch.Events, e => Assert.Equal("AGENT.OS_POSTURE", e.EventName));
    }

    private static OsPostureObservation GetObservation(OsPostureSnapshot snapshot, string checkKey) =>
        snapshot.Observations.Single(o => o.CheckKey == checkKey);

    private static void AssertObservation(OsPostureSnapshot snapshot, string checkKey, bool available, string? expectedValue, string expectedSource)
    {
        OsPostureObservation obs = GetObservation(snapshot, checkKey);
        Assert.Equal(available, obs.Available);
        Assert.Equal(expectedValue, obs.Value);
        Assert.Equal(expectedSource, obs.Source);
    }

    private static string CreateTempRoot()
    {
        string path = Path.Combine(Path.GetTempPath(), $"posture_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void WriteFixtureFile(string root, string relativePath, string content)
    {
        string fullPath = Path.Combine(root, relativePath.Replace('/', Path.DirectorySeparatorChar));
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
        File.WriteAllText(fullPath, content);
    }

    private static void DeleteTempRoot(string root)
    {
        try
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup
        }
    }
}
