// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Agent.Configuration;
using AgentProgram = Tum.Siem.Agent.Program;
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
    public void LinuxCollector_Handles_Pam_Fallbacks_Empty_Files_And_Truncation()
    {
        string root = CreateTempRoot();
        try
        {
            // Empty proc file -> not_configured; pam_pwquality without minlen -> module presence
            WriteFixtureFile(root, "proc/sys/kernel/randomize_va_space", "\n");
            WriteFixtureFile(root, "etc/pam.d/common-password", "password requisite pam_pwquality.so retry=3\n");
            WriteFixtureFile(root, "etc/security/pwquality.conf", $"minlen = {new string('9', 200)}\n");

            OsPostureSnapshot snapshot = OsPostureCollector.CollectLinuxSnapshot(root);

            AssertObservation(snapshot, "linux.kernel.randomize_va_space", false, null, "/proc/sys/kernel/randomize_va_space");
            Assert.Equal("not_configured", GetObservation(snapshot, "linux.kernel.randomize_va_space").UnavailableReason);
            AssertObservation(snapshot, "linux.pam.common_password_pwquality", true, "pam_pwquality.so", "/etc/pam.d/common-password");
            Assert.Equal(OsPostureCollector.MaxValueChars, GetObservation(snapshot, "linux.pam.pwquality_minlen").Value!.Length);

            // pam_unix.so fallback with minlen=
            WriteFixtureFile(root, "etc/pam.d/common-password", "password sufficient pam_unix.so minlen=10\n");
            OsPostureSnapshot unixSnapshot = OsPostureCollector.CollectLinuxSnapshot(root);
            AssertObservation(unixSnapshot, "linux.pam.common_password_pwquality", true, "minlen=10", "/etc/pam.d/common-password");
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
            WriteFixtureFile(root, "etc/ssh/sshd_config", "# only comments\nPermitRootLogin\n");

            OsPostureSnapshot snapshot = OsPostureCollector.CollectLinuxSnapshot(root);

            Assert.True(snapshot.PlatformSupported);
            Assert.Equal(7, snapshot.Observations.Count);

            foreach (OsPostureObservation obs in snapshot.Observations)
            {
                Assert.False(obs.Available);
                Assert.Null(obs.Value);
                Assert.False(string.IsNullOrWhiteSpace(obs.UnavailableReason));
                AgentEventDto evt = obs.ToAgentEvent();
                Assert.Contains("unavailable=", evt.Message, StringComparison.Ordinal);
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
    public void OptIn_Toggle_EnvOverrides_And_Options_Normalization_Work_As_Expected()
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

        string? prevEnabled = Environment.GetEnvironmentVariable("TUM_ENABLE_POSTURE_COLLECTOR");
        string? prevInterval = Environment.GetEnvironmentVariable("TUM_POSTURE_POLL_INTERVAL_SEC");
        try
        {
            Environment.SetEnvironmentVariable("TUM_ENABLE_POSTURE_COLLECTOR", "true");
            Environment.SetEnvironmentVariable("TUM_POSTURE_POLL_INTERVAL_SEC", "1800");
            var envOptions = new AgentOptions();
            AgentOptions.ApplyEnvironmentOverrides(envOptions);
            Assert.True(envOptions.EnablePostureCollector);
            Assert.Equal(1800, envOptions.PosturePollIntervalSeconds);
        }
        finally
        {
            Environment.SetEnvironmentVariable("TUM_ENABLE_POSTURE_COLLECTOR", prevEnabled);
            Environment.SetEnvironmentVariable("TUM_POSTURE_POLL_INTERVAL_SEC", prevInterval);
        }
    }

    [Fact]
    public void Collector_Respects_Poll_Interval_Warnings_And_Restore()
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
                    },
                    Warnings = new[] { "w1", "w2", "w3", "w4" }
                };
            });

        IReadOnlyList<AgentEventDto> firstPoll = collector.PollNewEvents(10);
        Assert.Single(firstPoll);
        Assert.Equal(1, collectCalls);
        Assert.Equal("AGENT.OS_POSTURE", firstPoll[0].EventName);
        Assert.Equal("Information", firstPoll[0].Severity);
        Assert.Equal("AuditTrail", firstPoll[0].Category);

        string? warningReport = collector.TakeWarningReport();
        Assert.NotNull(warningReport);
        Assert.Contains("+1 more", warningReport, StringComparison.Ordinal);
        Assert.Null(collector.TakeWarningReport());

        // Before interval elapses, no new collection occurs
        now = now.AddSeconds(30);
        Assert.Empty(collector.PollNewEvents(10));
        Assert.Equal(1, collectCalls);

        // No-op restores
        collector.RestoreEvents(null);
        collector.RestoreEvents(Array.Empty<AgentEventDto>());

        // Restoring undelivered events preserves exact EventId and replays on next poll
        collector.RestoreEvents(firstPoll);
        IReadOnlyList<AgentEventDto> retried = collector.PollNewEvents(10);
        Assert.Single(retried);
        Assert.Equal(firstPoll[0].EventId, retried[0].EventId);
        Assert.Equal(1, collectCalls);

        // Once interval elapses, next poll collects again (rate-limited warnings stay suppressed within 5m)
        now = now.AddSeconds(91);
        IReadOnlyList<AgentEventDto> secondPoll = collector.PollNewEvents(10);
        Assert.Single(secondPoll);
        Assert.Equal(2, collectCalls);
        Assert.Null(collector.TakeWarningReport());

        // Unsupported platform snapshot emits 0 events
        var unsupportedCollector = new OsPostureCollector(
            TimeSpan.FromSeconds(60),
            clock: () => now,
            collectFunc: _ => new OsPostureSnapshot { Platform = "freebsd", PlatformSupported = false });
        Assert.Empty(unsupportedCollector.PollNewEvents(10));
    }

    [Fact]
    public async Task Program_RunPostureOnceAsync_Handles_NoCreds_InvalidConfig_And_HttpDelivery()
    {
        int noCredsExit = await AgentProgram.RunPostureOnceAsync(new AgentOptions(), CancellationToken.None);
        Assert.Equal(0, noCredsExit);

        int badConfigExit = await AgentProgram.RunPostureOnceAsync(
            new AgentOptions { AgentId = "agt-1", AgentToken = "tok", ServerUrl = "ftp://invalid" },
            CancellationToken.None);
        Assert.Equal(2, badConfigExit);

        int sentRequests = 0;
        using var okHandler = new StubHttpHandler(_ =>
        {
            sentRequests++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"agentId":"agt-1","hostname":"h","ingestedCount":7,"logIds":[]}""")
            };
        });
        var validOptions = new AgentOptions
        {
            AgentId = "agt-1",
            AgentToken = "tok",
            ServerUrl = "https://siem.example.internal",
            MaxRetryAttempts = 0
        };
        int okExit = await AgentProgram.RunPostureOnceAsync(validOptions, CancellationToken.None, okHandler);
        Assert.Equal(0, okExit);
        if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
        {
            Assert.True(sentRequests >= 1);
        }

        using var failHandler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError));
        int failExit = await AgentProgram.RunPostureOnceAsync(validOptions, CancellationToken.None, failHandler);
        if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
        {
            Assert.Equal(1, failExit);
        }
    }

    [Fact]
    public async Task Program_FlushPendingEventsAsync_Polls_Warnings_And_Restores_PostureEvents_On_Failure()
    {
        DateTimeOffset now = new(2026, 12, 16, 5, 0, 0, TimeSpan.Zero);
        var collector = new OsPostureCollector(
            TimeSpan.FromSeconds(120),
            clock: () => now,
            collectFunc: _ => new OsPostureSnapshot
            {
                CollectedAtUtc = now,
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
                    }
                },
                Warnings = new[] { "single_warning" }
            });

        var options = new AgentOptions
        {
            AgentId = "agt-1",
            AgentToken = "tok",
            ServerUrl = "https://siem.example.internal",
            MaxBatchSize = 50,
            MaxRetryAttempts = 0
        };

        using var fim = new FileIntegrityMonitor(Array.Empty<string>(), 1024, 50, false);
        var tailer = new LogFileTailer(Array.Empty<string>(), startAtEndOnFirstSeen: false);
        using var failHandler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError));
        using var client = new SiemServerClient(options, failHandler);

        bool sentOk = await AgentProgram.FlushPendingEventsAsync(
            fim,
            tailer,
            winEvtReader: null,
            journaldReader: null,
            client,
            options,
            CancellationToken.None,
            postureCollector: collector);

        Assert.False(sentOk);
        // Warning report was consumed by FlushPendingEventsAsync
        Assert.Null(collector.TakeWarningReport());
        // Undelivered event was restored and is returned on next poll
        IReadOnlyList<AgentEventDto> restored = collector.PollNewEvents(10);
        Assert.Single(restored);
        Assert.Equal("AGENT.OS_POSTURE", restored[0].EventName);
    }

    [Fact]
    public async Task Program_Main_Help_PostureOnce_And_UnknownArg_Return_Expected_ExitCodes()
    {
        Assert.Equal(0, await AgentProgram.Main(new[] { "--help" }));
        Assert.Equal(2, await AgentProgram.Main(new[] { "--unknown-posture-flag" }));

        string root = CreateTempRoot();
        try
        {
            string cfgPath = Path.Combine(root, "agent.json");
            File.WriteAllText(cfgPath, """{"enablePostureCollector":true}""");
            Assert.Equal(0, await AgentProgram.Main(new[] { "--config", cfgPath, "--posture-once" }));
        }
        finally
        {
            DeleteTempRoot(root);
        }
    }

    [Fact]
    public async Task Program_RunDiagnosticOnceAsync_With_PostureEnabled_Collects_And_Sends_Events()
    {
        var noCredsOptions = new AgentOptions
        {
            EnablePostureCollector = true,
            EnableWindowsEventLog = false,
            EnableJournald = false
        };
        Assert.Equal(0, await AgentProgram.RunDiagnosticOnceAsync(noCredsOptions, CancellationToken.None));

        using var okHandler = new StubHttpHandler(req =>
        {
            string path = req.RequestUri?.AbsolutePath ?? string.Empty;
            if (path.EndsWith("/heartbeat", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"agentId":"agt-1","hostname":"h","status":"Online"}""")
                };
            }

            if (path.EndsWith("/events", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"agentId":"agt-1","hostname":"h","ingestedCount":7,"logIds":[]}""")
                };
            }

            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
        });

        var withCredsOptions = new AgentOptions
        {
            AgentId = "agt-1",
            AgentToken = "tok",
            ServerUrl = "https://siem.example.internal",
            EnablePostureCollector = true,
            EnableWindowsEventLog = false,
            EnableJournald = false,
            MaxRetryAttempts = 0
        };
        Assert.Equal(0, await AgentProgram.RunDiagnosticOnceAsync(withCredsOptions, CancellationToken.None, okHandler));
    }

    [Fact]
    public void FormatDiagnosticLines_And_Linux_Malformed_Directives_Handle_Edge_Cases()
    {
        var unsupported = new OsPostureSnapshot
        {
            Platform = "unknown",
            PlatformSupported = false,
            Warnings = new[] { "unsupported" }
        };
        var (summary, json) = OsPostureCollector.FormatDiagnosticLines(unsupported, "edgehost");
        Assert.Contains("Supported=False", summary, StringComparison.Ordinal);
        Assert.Contains("\"platformSupported\":false", json, StringComparison.Ordinal);

        string root = CreateTempRoot();
        try
        {
            WriteFixtureFile(root, "etc/security/pwquality.conf", "no_equals_here\nminlen = \nother = 12\n");
            OsPostureSnapshot snap = OsPostureCollector.CollectLinuxSnapshot(root);
            Assert.Equal("not_configured", GetObservation(snap, "linux.pam.pwquality_minlen").UnavailableReason);
        }
        finally
        {
            DeleteTempRoot(root);
        }
    }

    [Fact]
    public void WindowsSnapshot_Collects_All_Allowlisted_Checks_Cross_Platform_Via_Delegates()
    {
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

                if (subKey.EndsWith("Policies\\System", StringComparison.OrdinalIgnoreCase))
                {
                    return (true, "1", null);
                }

                if (subKey.EndsWith("DomainProfile", StringComparison.OrdinalIgnoreCase))
                {
                    return (true, "1", null);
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
        AssertObservation(snapshot, "windows.uac.enable_lua", true, "1", @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA");
        AssertObservation(snapshot, "windows.firewall.domain_profile", true, "1", @"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\EnableFirewall");
        AssertObservation(snapshot, "windows.firewall.standard_profile", false, null, @"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall");
        AssertObservation(snapshot, "windows.firewall.public_profile", false, null, @"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\EnableFirewall");

        OsPostureSnapshot deniedMinPass = OsPostureCollector.CollectWindowsSnapshot(
            registryReader: (_, _) => (false, null, "not_found"),
            minPasswordLengthReader: () => (false, null, "access_denied"));
        Assert.Contains("windows.password.min_length: access_denied", deniedMinPass.Warnings);
    }

    [Fact]
    public void CollectSnapshot_And_FormatDiagnosticLines_Produce_Valid_Aot_Output()
    {
        OsPostureSnapshot hostSnapshot = OsPostureCollector.CollectSnapshot();
        Assert.False(string.IsNullOrWhiteSpace(hostSnapshot.Platform));

        var (summaryLine, jsonLine) = OsPostureCollector.FormatDiagnosticLines(hostSnapshot, "testhost");
        Assert.StartsWith("[TUM-AGENT --posture-once] Host=testhost", summaryLine, StringComparison.Ordinal);
        Assert.StartsWith("[TUM-AGENT --posture-once] Posture={", jsonLine, StringComparison.Ordinal);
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

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }
}
