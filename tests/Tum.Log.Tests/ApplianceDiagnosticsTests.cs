// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Infrastructure.Operations.Diagnostics;
using Tum.Siem.Infrastructure.Operations.Syslog;
using Tum.Siem.Server.Cli;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Comprehensive tests for appliance self-diagnostics (ClickHouse, NTP clock, TLS certs &amp; CRLs,
/// WORM ledger, PostgreSQL control plane, listener ports), GET /api/diagnostics RBAC &amp; secret hygiene,
/// and the --diagnose CLI exit codes &amp; output modes.
/// </summary>
public sealed class ApplianceDiagnosticsTests : IDisposable
{
    private readonly string _tempRoot;

    public ApplianceDiagnosticsTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"tum-diag-tests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup of temp directory.
        }
    }

    // =========================================================================
    // 1. ClickHouse Diagnostics (connectivity, system.disks, system.tables TTL)
    // =========================================================================

    [Fact]
    public async Task ClickHouse_Unconfigured_Reports_Skipped()
    {
        var checker = new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions { Endpoint = null },
            new DiagnosticsOptions(),
            () => new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK))));

        var checks = await checker.RunAsync(CancellationToken.None);

        var conn = Assert.Single(checks);
        Assert.Equal("clickhouse.connectivity", conn.Id);
        Assert.Equal(DiagnosticStatus.Skipped, conn.Status);
    }

    [Theory]
    [InlineData("TTL toDateTime(timestamp) + INTERVAL 90 DAY DELETE", "TTL toDateTime(timestamp) + INTERVAL 90 DAY")]
    [InlineData("TTL toDateTime(timestamp) + toIntervalDay(90) DELETE", "TTL toDateTime(timestamp) + toIntervalDay(90)")]
    public async Task ClickHouse_Healthy_Disk_And_Matching_Ttl_Pass(string logTtlClause, string otTtlClause)
    {
        var handler = new StubHttpHandler(req =>
        {
            string sql = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            if (sql.Contains("SELECT 1", StringComparison.Ordinal))
            {
                return TextResponse("1\n");
            }
            if (sql.Contains("system.disks", StringComparison.Ordinal))
            {
                return TextResponse("{\"name\":\"default\",\"path\":\"/var/lib/clickhouse/\",\"free_space\":\"70000000000\",\"total_space\":\"100000000000\"}\n");
            }
            if (sql.Contains("system.tables", StringComparison.Ordinal))
            {
                string row1 = $"{{\"name\":\"tum_security_logs\",\"create_table_query\":\"CREATE TABLE tum_siem.tum_security_logs (timestamp DateTime64(3, 'UTC')) ENGINE = ReplacingMergeTree() ORDER BY timestamp {logTtlClause}\"}}";
                string row2 = $"{{\"name\":\"ot_telemetry_metrics\",\"create_table_query\":\"CREATE TABLE tum_siem.ot_telemetry_metrics (timestamp DateTime64(3, 'UTC')) ENGINE = MergeTree ORDER BY timestamp {otTtlClause}\"}}";
                return TextResponse(row1 + "\n" + row2 + "\n");
            }

            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        });

        var checker = new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions
            {
                Endpoint = "http://127.0.0.1:8123",
                Database = "tum_siem",
                Table = "tum_security_logs",
                RetentionDays = 90,
                OtTelemetryRetentionDays = 90
            },
            new DiagnosticsOptions(),
            () => new HttpClient(handler));

        var checks = await checker.RunAsync(CancellationToken.None);

        Assert.Equal(3, checks.Count);
        Assert.Equal(DiagnosticStatus.Pass, checks.Single(c => c.Id == "clickhouse.connectivity").Status);
        var disk = checks.Single(c => c.Id == "clickhouse.disk");
        Assert.Equal(DiagnosticStatus.Pass, disk.Status);
        Assert.Equal("30.0", disk.Details!["usedPercent"]);
        Assert.Equal(DiagnosticStatus.Pass, checks.Single(c => c.Id == "clickhouse.ttl").Status);
    }

    [Theory]
    [InlineData(15_000_000_000L, 100_000_000_000L, DiagnosticStatus.Warn)] // 85% used -> warn (>= 80%)
    [InlineData(5_000_000_000L, 100_000_000_000L, DiagnosticStatus.Fail)]  // 95% used -> fail (>= 90%)
    public async Task ClickHouse_Disk_Watermarks_Trigger_Warn_And_Fail(long freeBytes, long totalBytes, string expectedStatus)
    {
        var handler = new StubHttpHandler(req =>
        {
            string sql = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            if (sql.Contains("SELECT 1", StringComparison.Ordinal)) return TextResponse("1\n");
            if (sql.Contains("system.disks", StringComparison.Ordinal))
            {
                return TextResponse($"{{\"name\":\"default\",\"path\":\"/var/lib/clickhouse/\",\"free_space\":\"{freeBytes}\",\"total_space\":\"{totalBytes}\"}}\n");
            }

            return TextResponse("{\"name\":\"tum_security_logs\",\"create_table_query\":\"CREATE TABLE x ENGINE = ReplacingMergeTree() TTL toDateTime(timestamp) + INTERVAL 90 DAY DELETE\"}\n");
        });

        var checker = new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions { Endpoint = "http://127.0.0.1:8123", RetentionDays = 90 },
            new DiagnosticsOptions { ClickHouseDiskWarnPercent = 80.0, ClickHouseDiskFailPercent = 90.0 },
            () => new HttpClient(handler));

        var checks = await checker.RunAsync(CancellationToken.None);
        var disk = checks.Single(c => c.Id == "clickhouse.disk");

        Assert.Equal(expectedStatus, disk.Status);
        Assert.False(string.IsNullOrWhiteSpace(disk.Remediation));
    }

    [Fact]
    public async Task ClickHouse_Ttl_Mismatch_Fails_With_Remediation()
    {
        var handler = new StubHttpHandler(req =>
        {
            string sql = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            if (sql.Contains("SELECT 1", StringComparison.Ordinal)) return TextResponse("1\n");
            if (sql.Contains("system.disks", StringComparison.Ordinal))
            {
                return TextResponse("{\"name\":\"default\",\"path\":\"/data\",\"free_space\":50000000000,\"total_space\":100000000000}\n");
            }

            string row1 = "{\"name\":\"tum_security_logs\",\"create_table_query\":\"CREATE TABLE tum_siem.tum_security_logs ENGINE = ReplacingMergeTree() TTL toDateTime(timestamp) + INTERVAL 90 DAY DELETE\"}";
            string row2 = "{\"name\":\"ot_telemetry_metrics\",\"create_table_query\":\"CREATE TABLE tum_siem.ot_telemetry_metrics ENGINE = MergeTree TTL toDateTime(timestamp) + toIntervalDay(30)\"}";
            return TextResponse(row1 + "\n" + row2 + "\n");
        });

        var checker = new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions
            {
                Endpoint = "http://127.0.0.1:8123",
                RetentionDays = 180,
                OtTelemetryRetentionDays = 90
            },
            new DiagnosticsOptions(),
            () => new HttpClient(handler));

        var checks = await checker.RunAsync(CancellationToken.None);
        var ttl = checks.Single(c => c.Id == "clickhouse.ttl");

        Assert.Equal(DiagnosticStatus.Fail, ttl.Status);
        Assert.Contains("expected 180d", ttl.Message);
        Assert.Contains("expected 90d", ttl.Message);
        Assert.Contains("ALTER TABLE", ttl.Remediation);
    }

    [Fact]
    public async Task ClickHouse_Unreachable_Fails_Connectivity()
    {
        var handler = new StubHttpHandler(_ => throw new HttpRequestException("Connection refused"));
        var checker = new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions { Endpoint = "http://127.0.0.1:8123" },
            new DiagnosticsOptions(),
            () => new HttpClient(handler));

        var checks = await checker.RunAsync(CancellationToken.None);

        var conn = Assert.Single(checks);
        Assert.Equal(DiagnosticStatus.Fail, conn.Status);
        Assert.False(string.IsNullOrWhiteSpace(conn.Remediation));
    }

    // =========================================================================
    // 2. Clock / SNTP Diagnostics (pass / warn / fail / not configured)
    // =========================================================================

    [Fact]
    public async Task Clock_Not_Configured_Warns_And_Never_Fabricates_Offset()
    {
        var checker = new ClockDiagnosticsChecker(
            new SiemServerOptions { NtpServerHost = "   " },
            new DiagnosticsOptions(),
            ntpCheckEnabled: true);

        var result = await checker.RunAsync(CancellationToken.None);

        Assert.Equal("clock.ntp", result.Id);
        Assert.Equal(DiagnosticStatus.Warn, result.Status);
        Assert.Contains("not configured", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("offsetMs", result.Details!.Keys);
    }

    [Theory]
    [InlineData(0.0, DiagnosticStatus.Pass)]
    [InlineData(2.0, DiagnosticStatus.Warn)]
    [InlineData(8.0, DiagnosticStatus.Fail)]
    public async Task Clock_Sntp_Skew_Evaluates_Pass_Warn_Fail_Against_Thresholds(double skewSeconds, string expectedStatus)
    {
        using var fakeNtp = new FakeSntpServer();
        var serveTask = fakeNtp.ServeOnceAsync(TimeSpan.FromSeconds(skewSeconds));

        var checker = new ClockDiagnosticsChecker(
            new SiemServerOptions { NtpServerHost = "127.0.0.1" },
            new DiagnosticsOptions
            {
                NtpPort = fakeNtp.Port,
                NtpTimeoutMs = 2_000,
                ClockWarnSkewMs = 1_000,
                ClockFailSkewMs = 5_000
            },
            ntpCheckEnabled: true);

        var result = await checker.RunAsync(CancellationToken.None);
        await serveTask;

        Assert.Equal(expectedStatus, result.Status);
        Assert.True(result.Details!.ContainsKey("offsetMs"));
    }

    [Fact]
    public async Task Clock_Custom_Skew_Thresholds_Are_Honored()
    {
        using var fakeNtp = new FakeSntpServer();
        var serveTask = fakeNtp.ServeOnceAsync(TimeSpan.FromMilliseconds(900));

        var checker = new ClockDiagnosticsChecker(
            new SiemServerOptions { NtpServerHost = "127.0.0.1" },
            new DiagnosticsOptions
            {
                NtpPort = fakeNtp.Port,
                NtpTimeoutMs = 2_000,
                ClockWarnSkewMs = 200,
                ClockFailSkewMs = 500
            },
            ntpCheckEnabled: true);

        var result = await checker.RunAsync(CancellationToken.None);
        await serveTask;

        Assert.Equal(DiagnosticStatus.Fail, result.Status);
    }

    [Fact]
    public async Task Clock_Unreachable_Sntp_Server_Fails()
    {
        using var silentUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)silentUdp.Client.LocalEndPoint!).Port;

        var checker = new ClockDiagnosticsChecker(
            new SiemServerOptions { NtpServerHost = "127.0.0.1" },
            new DiagnosticsOptions { NtpPort = port, NtpTimeoutMs = 300 },
            ntpCheckEnabled: true);

        var result = await checker.RunAsync(CancellationToken.None);

        Assert.Equal(DiagnosticStatus.Fail, result.Status);
        Assert.False(string.IsNullOrWhiteSpace(result.Remediation));
    }

    // =========================================================================
    // 3. TLS Certificates & CRLs (expiry, SAN, chain, CRL pass/warn/fail/skipped)
    // =========================================================================

    [Fact]
    public async Task Tls_Valid_CaSigned_Cert_With_San_And_No_Crl_Passes_Cert_And_Skips_Crl()
    {
        using var ca = new TestCa("Test SIEM Root CA");
        string caPath = WriteFile("ca.pem", ca.ExportPem());
        using var leaf = ca.IssueServerCert("siem.test.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["siem.test.local"]);
        string certPath = WriteFile("https.pem", leaf.ExportCertificatePem());

        var checker = new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                ExpectedHostName = "siem.test.local",
                CustomCaBundlePath = caPath
            },
            new SiemServerOptions(),
            syslogOptions: null,
            httpListenerInfo: new StubHttpListenerInfo(
                bound: ["https://0.0.0.0:5200"],
                configured: ["https://0.0.0.0:5200"],
                certs: [new ConfiguredTlsCertificateInfo("default", certPath, null, null, null)]));

        var checks = await checker.RunAsync(CancellationToken.None);

        var https = checks.Single(c => c.Id == "tls.https");
        Assert.Equal(DiagnosticStatus.Pass, https.Status);
        Assert.Equal("true", https.Details!["sanMatch"]);
        Assert.Equal("true", https.Details!["chainValid"]);

        var syslog = checks.Single(c => c.Id == "tls.syslog");
        Assert.Equal(DiagnosticStatus.Skipped, syslog.Status);

        var crl = checks.Single(c => c.Id == "tls.crl");
        Assert.Equal(DiagnosticStatus.Skipped, crl.Status);
    }

    [Theory]
    [InlineData(15, DiagnosticStatus.Warn)]   // < 30d -> warn
    [InlineData(3, DiagnosticStatus.Fail)]    // < 7d -> fail
    [InlineData(-2, DiagnosticStatus.Fail)]   // expired -> fail
    public async Task Tls_Cert_Expiry_Windows_Trigger_Warn_And_Fail(int daysUntilExpiry, string expectedStatus)
    {
        using var ca = new TestCa("Expiry CA");
        string caPath = WriteFile($"ca-exp-{daysUntilExpiry}.pem", ca.ExportPem());
        using var leaf = ca.IssueServerCert(
            "siem.expiry.local",
            DateTimeOffset.UtcNow.AddDays(-10),
            DateTimeOffset.UtcNow.AddDays(daysUntilExpiry),
            ["*.expiry.local"]);
        string certPath = WriteFile($"leaf-exp-{daysUntilExpiry}.pem", leaf.ExportCertificatePem());

        var checker = new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                ExpectedHostName = "siem.expiry.local",
                CustomCaBundlePath = caPath,
                CertWarnDays = 30,
                CertFailDays = 7
            },
            new SiemServerOptions(),
            httpListenerInfo: new StubHttpListenerInfo(
                certs: [new ConfiguredTlsCertificateInfo("default", certPath, null, null, null)]));

        var checks = await checker.RunAsync(CancellationToken.None);
        var https = checks.Single(c => c.Id == "tls.https");

        Assert.Equal(expectedStatus, https.Status);
        Assert.Equal("true", https.Details!["sanMatch"]); // wildcard SAN matched!
    }

    [Fact]
    public async Task Tls_San_Mismatch_And_Untrusted_Chain_Fail()
    {
        using var trustedCa = new TestCa("Trusted CA");
        using var rogueCa = new TestCa("Rogue CA");
        string trustedCaPath = WriteFile("trusted-ca.pem", trustedCa.ExportPem());
        using var leaf = rogueCa.IssueServerCert("wrong.host.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(60), ["wrong.host.local"]);
        string certPath = WriteFile("bad-leaf.pem", leaf.ExportCertificatePem());

        var checker = new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                ExpectedHostName = "siem.corp.local",
                CustomCaBundlePath = trustedCaPath
            },
            new SiemServerOptions(),
            httpListenerInfo: new StubHttpListenerInfo(
                certs: [new ConfiguredTlsCertificateInfo("default", certPath, null, null, null)]));

        var checks = await checker.RunAsync(CancellationToken.None);
        var https = checks.Single(c => c.Id == "tls.https");

        Assert.Equal(DiagnosticStatus.Fail, https.Status);
        Assert.Equal("false", https.Details!["sanMatch"]);
        Assert.Equal("false", https.Details!["chainValid"]);
        Assert.Contains("SAN", https.Message);
        Assert.Contains("chain", https.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(72, DiagnosticStatus.Pass)]   // 3 days left -> pass
    [InlineData(6, DiagnosticStatus.Warn)]    // < 24h left -> warn
    [InlineData(-2, DiagnosticStatus.Fail)]   // expired -> fail
    public async Task Tls_Crl_Check_Evaluates_Pass_Warn_Fail(int hoursUntilNextUpdate, string expectedStatus)
    {
        using var ca = new TestCa("Syslog mTLS CA");
        string caPath = WriteFile($"syslog-ca-{hoursUntilNextUpdate}.pem", ca.ExportPem());
        using var serverCert = ca.IssueServerCert("syslog.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["syslog.local"]);
        string certPath = WriteFile($"syslog-cert-{hoursUntilNextUpdate}.pem", serverCert.ExportCertificatePem());
        byte[] crlDer = ca.CreateCrl(DateTimeOffset.UtcNow.AddHours(hoursUntilNextUpdate));
        string crlPath = WriteFile($"syslog-{hoursUntilNextUpdate}.crl", new string(PemEncoding.Write("X509 CRL", crlDer)));

        var checker = new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                ExpectedHostName = "syslog.local",
                CrlWarnHours = 24
            },
            new SiemServerOptions(),
            syslogOptions: new SyslogListenerOptions
            {
                TlsPort = 6514,
                TlsCertificatePath = certPath,
                TlsClientCaPath = caPath,
                TlsClientCrlPath = crlPath
            });

        var checks = await checker.RunAsync(CancellationToken.None);

        Assert.Equal(DiagnosticStatus.Pass, checks.Single(c => c.Id == "tls.syslog").Status);
        var crl = checks.Single(c => c.Id == "tls.crl");
        Assert.Equal(expectedStatus, crl.Status);
    }

    // =========================================================================
    // 4. WORM Ledger, PostgreSQL Control Plane & Listener Ports
    // =========================================================================

    [Fact]
    public async Task Worm_Ledger_Healthy_Writable_Dir_Passes_And_Reuses_Cached_Verifier()
    {
        string ledgerDir = Path.Combine(_tempRoot, "ledger-ok");
        Directory.CreateDirectory(ledgerDir);
        var countingStorage = new CountingVerifyStorage(intact: true);
        var cache = new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5));

        var service = BuildDiagnosticsService(
            ledgerDir: ledgerDir,
            storage: countingStorage,
            verifier: cache);

        var first = await service.RunDiagnosticsAsync();
        var second = await service.RunDiagnosticsAsync();

        Assert.Equal(DiagnosticStatus.Pass, first.Checks.Single(c => c.Id == "worm.ledger").Status);
        Assert.Equal(DiagnosticStatus.Pass, second.Checks.Single(c => c.Id == "worm.ledger").Status);
        Assert.Equal(1, countingStorage.VerifyCalls);
    }

    [Fact]
    public async Task Worm_Ledger_Missing_Dir_Tampered_Chain_And_Timeout_Fail()
    {
        // Case A: Missing directory
        string missingDir = Path.Combine(_tempRoot, "does-not-exist");
        var svcMissing = BuildDiagnosticsService(ledgerDir: missingDir, storage: new CountingVerifyStorage(intact: true));
        var reportMissing = await svcMissing.RunDiagnosticsAsync();
        Assert.Equal(DiagnosticStatus.Fail, reportMissing.Checks.Single(c => c.Id == "worm.ledger").Status);

        // Case B: Broken / tampered chain
        string tamperedDir = Path.Combine(_tempRoot, "ledger-tampered");
        Directory.CreateDirectory(tamperedDir);
        var svcTampered = BuildDiagnosticsService(ledgerDir: tamperedDir, storage: new CountingVerifyStorage(intact: false));
        var reportTampered = await svcTampered.RunDiagnosticsAsync();
        var tamperedCheck = reportTampered.Checks.Single(c => c.Id == "worm.ledger");
        Assert.Equal(DiagnosticStatus.Fail, tamperedCheck.Status);
        Assert.Contains("broken or tampered", tamperedCheck.Message, StringComparison.OrdinalIgnoreCase);

        // Case C: Bounded wait exceeded (slow verifier)
        string slowDir = Path.Combine(_tempRoot, "ledger-slow");
        Directory.CreateDirectory(slowDir);
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var svcSlow = BuildDiagnosticsService(
            ledgerDir: slowDir,
            storage: new SlowVerifyStorage(() => tcs.Task),
            diagnosticsOptions: new DiagnosticsOptions { LedgerVerifyWaitMs = 150 });

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var reportSlow = await svcSlow.RunDiagnosticsAsync();
        sw.Stop();
        tcs.TrySetResult(true);

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"Expected bounded wait, took {sw.Elapsed}");
        Assert.Equal(DiagnosticStatus.Fail, reportSlow.Checks.Single(c => c.Id == "worm.ledger").Status);
    }

    [Theory]
    [InlineData(null, DiagnosticStatus.Skipped)]
    [InlineData(true, DiagnosticStatus.Pass)]
    [InlineData(false, DiagnosticStatus.Fail)]
    public async Task Postgres_Control_Plane_Reports_Skipped_Pass_Fail(bool? healthy, string expectedStatus)
    {
        string ledgerDir = Path.Combine(_tempRoot, $"pg-{healthy?.ToString() ?? "none"}");
        Directory.CreateDirectory(ledgerDir);
        IControlPlaneStore? store = healthy.HasValue ? new StubControlPlaneStore(healthy.Value) : null;

        var svc = BuildDiagnosticsService(ledgerDir: ledgerDir, controlPlaneStore: store);
        var report = await svc.RunDiagnosticsAsync();

        Assert.Equal(expectedStatus, report.Checks.Single(c => c.Id == "control_plane.postgres").Status);
    }

    [Fact]
    public async Task Listener_Ports_Reports_Pass_When_Bound_And_Fail_When_Configured_But_Unbound()
    {
        string ledgerDir = Path.Combine(_tempRoot, "listeners");
        Directory.CreateDirectory(ledgerDir);

        // Case A: Configured syslog ports NOT bound (service null) -> fail
        var unboundSvc = BuildDiagnosticsService(
            ledgerDir: ledgerDir,
            syslogOptions: new SyslogListenerOptions { UdpPort = 5514, TcpPort = 5514 },
            syslogListener: null,
            httpListenerInfo: new StubHttpListenerInfo(bound: ["http://127.0.0.1:5200"]));
        var unboundReport = await unboundSvc.RunDiagnosticsAsync();
        Assert.Equal(DiagnosticStatus.Fail, unboundReport.Checks.Single(c => c.Id == "listeners.ports").Status);

        // Case B: Real bound ephemeral UDP + TCP syslog listener + HTTP/OTLP -> pass
        var services = new ServiceCollection().BuildServiceProvider();
        var syslogOpts = new SyslogListenerOptions { BindAddress = "127.0.0.1", UdpPort = 0, TcpPort = 0 };
        using var syslogService = new SyslogListenerService(
            Options.Create(syslogOpts),
            services.GetRequiredService<IServiceScopeFactory>(),
            LogDecoderPipeline.CreateDefault(),
            NullLogger<SyslogListenerService>.Instance);

        await syslogService.StartAsync(CancellationToken.None);
        try
        {
            var boundSvc = BuildDiagnosticsService(
                ledgerDir: ledgerDir,
                syslogOptions: syslogOpts,
                syslogListener: syslogService,
                httpListenerInfo: new StubHttpListenerInfo(bound: ["http://127.0.0.1:5200"]));
            var boundReport = await boundSvc.RunDiagnosticsAsync();
            var check = boundReport.Checks.Single(c => c.Id == "listeners.ports");

            Assert.Equal(DiagnosticStatus.Pass, check.Status);
            Assert.Contains("syslog-udp:", check.Message);
            Assert.Contains("syslog-tcp:", check.Message);
            Assert.Equal("enabled (/v1/logs on HTTP/HTTPS listener)", check.Details!["otlp"]);
        }
        finally
        {
            await syslogService.StopAsync(CancellationToken.None);
        }
    }

    // =========================================================================
    // 5. Secret-Leak Assertion on Source-Generated JSON Output
    // =========================================================================

    [Fact]
    public async Task Diagnostics_Json_Never_Leaks_Secrets_ConnectionStrings_Or_PrivateKeyMaterial()
    {
        const string chPassword = "CH_SENTINEL_PASSWORD_987654";
        const string pfxPassword = "PFX_SENTINEL_PASSWORD_543210";
        const string pgSecret = "PG_SENTINEL_CONN_SECRET_112233";
        const string soarSecret = "SOAR_SENTINEL_HMAC_KEY_4455667788990011";

        string ledgerDir = Path.Combine(_tempRoot, "secret-check");
        Directory.CreateDirectory(ledgerDir);

        using var ca = new TestCa("Secret Check CA");
        string caPath = WriteFile("sec-ca.pem", ca.ExportPem());
        using var leaf = ca.IssueServerCert("siem.secret.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["siem.secret.local"]);
        byte[] pfxBytes = leaf.Export(X509ContentType.Pfx, pfxPassword);
        string pfxPath = Path.Combine(_tempRoot, "https-secret.pfx");
        await File.WriteAllBytesAsync(pfxPath, pfxBytes);

        // Even when ClickHouse fails and Postgres throws an exception whose message contains a connection string,
        // the serialized diagnostics JSON must never echo any secret or key material.
        var svc = BuildDiagnosticsService(
            ledgerDir: ledgerDir,
            siemOptions: new SiemServerOptions
            {
                StorageDirectory = ledgerDir,
                NtpServerHost = string.Empty,
                SoarWebhookSigningKey = soarSecret
            },
            clickHouseOptions: new ClickHouseStorageOptions
            {
                Endpoint = "http://127.0.0.1:8123",
                Username = "ch_admin_user",
                Password = chPassword
            },
            diagnosticsOptions: new DiagnosticsOptions
            {
                ExpectedHostName = "siem.secret.local",
                CustomCaBundlePath = caPath
            },
            clickHouseHandler: new StubHttpHandler(_ => throw new HttpRequestException($"Auth failed for ch_admin_user:{chPassword}")),
            controlPlaneStore: new ThrowingControlPlaneStore($"Host=pg;Username=siem;Password={pgSecret}"),
            httpListenerInfo: new StubHttpListenerInfo(
                bound: ["https://127.0.0.1:5200"],
                certs: [new ConfiguredTlsCertificateInfo("default", pfxPath, null, pfxPassword, "siem.secret.local")]));

        var controller = new DiagnosticsController(svc);
        var contentResult = Assert.IsType<Microsoft.AspNetCore.Mvc.ContentResult>(await controller.GetDiagnostics(CancellationToken.None));
        string json = contentResult.Content ?? string.Empty;

        Assert.DoesNotContain(chPassword, json, StringComparison.Ordinal);
        Assert.DoesNotContain(pfxPassword, json, StringComparison.Ordinal);
        Assert.DoesNotContain(pgSecret, json, StringComparison.Ordinal);
        Assert.DoesNotContain(soarSecret, json, StringComparison.Ordinal);
        Assert.DoesNotContain("Password=", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("BEGIN PRIVATE KEY", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("BEGIN RSA PRIVATE KEY", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("BEGIN EC PRIVATE KEY", json, StringComparison.OrdinalIgnoreCase);
    }

    // =========================================================================
    // 6. GET /api/diagnostics RBAC Denial (401 / 403 / 200)
    // =========================================================================

    [Fact]
    public async Task Diagnostics_Endpoint_Enforces_Admin_Rbac_Fail_Closed()
    {
        string storageDir = Path.Combine(_tempRoot, "rbac-api");
        Directory.CreateDirectory(storageDir);

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = storageDir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_fast_diag_test",
            ["Siem:NtpCheckEnabled"] = "false",
            ["Auth:SigningKey"] = "diag-rbac-integration-signing-key-32-bytes-minimum!!",
            ["Auth:AdminPassword"] = "DiagAdmin!2026",
            ["Auth:AnalystPassword"] = "DiagAnalyst!2026",
            ["Auth:AuditorPassword"] = "DiagAuditor!2026"
        });

        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(DiagnosticsController).Assembly);

        await using var app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();

        try
        {
            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

            // 1. Unauthenticated -> 401
            using (var anonResp = await client.GetAsync("/api/diagnostics"))
            {
                Assert.Equal(HttpStatusCode.Unauthorized, anonResp.StatusCode);
            }

            // 2. SOCAnalyst (no settings:read) -> 403
            string analystToken = await LoginAsync(client, "analyst", "DiagAnalyst!2026");
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", analystToken);
            using (var analystResp = await client.GetAsync("/api/diagnostics"))
            {
                Assert.Equal(HttpStatusCode.Forbidden, analystResp.StatusCode);
            }

            // 3. ComplianceAuditor (no settings:read) -> 403
            string auditorToken = await LoginAsync(client, "auditor", "DiagAuditor!2026");
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auditorToken);
            using (var auditorResp = await client.GetAsync("/api/diagnostics"))
            {
                Assert.Equal(HttpStatusCode.Forbidden, auditorResp.StatusCode);
            }

            // 4. Administrator (has settings:read) -> 200 OK with valid JSON report
            string adminToken = await LoginAsync(client, "admin", "DiagAdmin!2026");
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            using (var adminResp = await client.GetAsync("/api/diagnostics"))
            {
                Assert.Equal(HttpStatusCode.OK, adminResp.StatusCode);
                string body = await adminResp.Content.ReadAsStringAsync();
                Assert.DoesNotContain("DiagAdmin!2026", body, StringComparison.Ordinal);
                Assert.DoesNotContain("diag-rbac-integration-signing-key", body, StringComparison.Ordinal);

                var parsed = JsonSerializer.Deserialize<DiagnosticsReport>(body, new JsonSerializerOptions(JsonSerializerDefaults.Web));
                Assert.NotNull(parsed);
                Assert.True(parsed!.Checks.Count >= 5);
                Assert.Contains(parsed.Checks, c => c.Id == "worm.ledger" && c.Status == DiagnosticStatus.Pass);
                Assert.Contains(parsed.Checks, c => c.Id == "clock.ntp" && c.Status == DiagnosticStatus.Warn);
            }
        }
        finally
        {
            await app.StopAsync();
        }
    }

    // =========================================================================
    // 7. CLI --diagnose Exit Codes & Output Formats
    // =========================================================================

    [Fact]
    public async Task DiagnoseCommand_Returns_Zero_On_Pass_Or_Warn_And_NonZero_On_Fail_Or_Usage()
    {
        var passReport = MakeReport(DiagnosticStatus.Pass,
            new DiagnosticCheckResult { Id = "worm.ledger", Name = "WORM", Category = "worm", Status = DiagnosticStatus.Pass, Message = "OK" });
        var warnReport = MakeReport(DiagnosticStatus.Warn,
            new DiagnosticCheckResult { Id = "clock.ntp", Name = "NTP", Category = "clock", Status = DiagnosticStatus.Warn, Message = "Not configured", Remediation = "Configure NTP." });
        var failReport = MakeReport(DiagnosticStatus.Fail,
            new DiagnosticCheckResult { Id = "clickhouse.connectivity", Name = "ClickHouse", Category = "clickhouse", Status = DiagnosticStatus.Fail, Message = "Unreachable", Remediation = "Start ClickHouse." });

        // Pass -> exit 0, table output
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int passExit = await DiagnoseCommand.RunAsync(Array.Empty<string>(), stdout, stderr, _ => Task.FromResult(passReport));
        Assert.Equal(0, passExit);
        Assert.Contains("worm.ledger", stdout.ToString());
        Assert.Contains("PASS", stdout.ToString());

        // Warn -> exit 0, remediation printed
        stdout = new StringWriter();
        int warnExit = await DiagnoseCommand.RunAsync(Array.Empty<string>(), stdout, stderr, _ => Task.FromResult(warnReport));
        Assert.Equal(0, warnExit);
        Assert.Contains("Remediation Hints:", stdout.ToString());
        Assert.Contains("Configure NTP.", stdout.ToString());

        // Fail -> exit 1 + --json produces valid DiagnosticsReport
        stdout = new StringWriter();
        int failExit = await DiagnoseCommand.RunAsync(["--json"], stdout, stderr, _ => Task.FromResult(failReport));
        Assert.Equal(1, failExit);
        var parsedJson = JsonSerializer.Deserialize<DiagnosticsReport>(stdout.ToString(), new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.NotNull(parsedJson);
        Assert.Equal(DiagnosticStatus.Fail, parsedJson!.OverallStatus);

        // Remote --url mode -> exit 1 on failing report
        string remoteJson = JsonSerializer.Serialize(failReport, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        using var remoteClient = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(remoteJson, Encoding.UTF8, "application/json")
        }));
        stdout = new StringWriter();
        int remoteExit = await DiagnoseCommand.RunAsync(["--url", "https://siem.local:5200", "--json"], stdout, stderr, remoteHttpClient: remoteClient);
        Assert.Equal(1, remoteExit);

        // Invalid CLI argument -> exit 2
        stderr = new StringWriter();
        int usageExit = await DiagnoseCommand.RunAsync(["--bogus-flag"], stdout, stderr);
        Assert.Equal(2, usageExit);
        Assert.Contains("Usage:", stderr.ToString());
    }

    // =========================================================================
    // Test Helpers & Doubles (Strictly inside tests/)
    // =========================================================================

    private ApplianceDiagnosticsService BuildDiagnosticsService(
        string ledgerDir,
        ITamperProofLogStorage? storage = null,
        CachedLedgerIntegrityVerifier? verifier = null,
        SiemServerOptions? siemOptions = null,
        ClickHouseStorageOptions? clickHouseOptions = null,
        DiagnosticsOptions? diagnosticsOptions = null,
        HttpMessageHandler? clickHouseHandler = null,
        IControlPlaneStore? controlPlaneStore = null,
        SyslogListenerOptions? syslogOptions = null,
        SyslogListenerService? syslogListener = null,
        IHttpListenerInfoProvider? httpListenerInfo = null)
    {
        var tumLogOpts = new TumLogOptions { StorageDirectory = ledgerDir };
        var siemOpts = siemOptions ?? new SiemServerOptions { StorageDirectory = ledgerDir, NtpServerHost = string.Empty };
        var chOpts = clickHouseOptions ?? new ClickHouseStorageOptions();
        var diagOpts = diagnosticsOptions ?? new DiagnosticsOptions();
        var handler = clickHouseHandler ?? new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK));

        return new ApplianceDiagnosticsService(
            storage ?? new CountingVerifyStorage(intact: true),
            verifier ?? new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5)),
            tumLogOpts,
            siemOpts,
            chOpts,
            diagOpts,
            ntpCheckEnabled: !string.IsNullOrWhiteSpace(siemOpts.NtpServerHost),
            clickHouseHttpClientFactory: () => new HttpClient(handler),
            crlHttpClientFactory: null,
            controlPlaneStore: controlPlaneStore,
            syslogOptions: syslogOptions,
            syslogListener: syslogListener,
            httpListenerInfo: httpListenerInfo);
    }

    private string WriteFile(string relativeName, string content)
    {
        string path = Path.Combine(_tempRoot, relativeName);
        File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return path;
    }

    private static async Task<string> LoginAsync(HttpClient client, string username, string password)
    {
        client.DefaultRequestHeaders.Authorization = null;
        using var resp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Username = username,
            Password = password
        });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var payload = await resp.Content.ReadFromJsonAsync<LoginResponse>();
        Assert.NotNull(payload);
        return payload!.Token;
    }

    private static HttpResponseMessage TextResponse(string body) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(body, Encoding.UTF8, "text/plain")
    };

    private static DiagnosticsReport MakeReport(string overall, params DiagnosticCheckResult[] checks) => new()
    {
        OverallStatus = overall,
        GeneratedAtUtc = DateTimeOffset.UtcNow,
        TotalDurationMs = 12.3,
        Engine = "TUM-OpenSIEM Sovereign Edition",
        Version = "2.0.0",
        Summary = new DiagnosticsSummary
        {
            TotalChecks = checks.Length,
            PassedCount = checks.Count(c => c.Status == DiagnosticStatus.Pass),
            WarnCount = checks.Count(c => c.Status == DiagnosticStatus.Warn),
            FailCount = checks.Count(c => c.Status == DiagnosticStatus.Fail),
            SkippedCount = checks.Count(c => c.Status == DiagnosticStatus.Skipped)
        },
        Checks = checks.ToList()
    };

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(responder(request));
    }

    private sealed class StubHttpListenerInfo(
        IReadOnlyList<string>? bound = null,
        IReadOnlyList<string>? configured = null,
        IReadOnlyList<ConfiguredTlsCertificateInfo>? certs = null) : IHttpListenerInfoProvider
    {
        public IReadOnlyList<string> GetBoundHttpAddresses() => bound ?? Array.Empty<string>();
        public IReadOnlyList<string> GetConfiguredHttpUrls() => configured ?? Array.Empty<string>();
        public IReadOnlyList<ConfiguredTlsCertificateInfo> GetConfiguredHttpCertificates() => certs ?? Array.Empty<ConfiguredTlsCertificateInfo>();
    }

    private sealed class FakeSntpServer : IDisposable
    {
        private readonly UdpClient _udp = new(new IPEndPoint(IPAddress.Loopback, 0));
        public int Port => ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;

        public Task ServeOnceAsync(TimeSpan offset, byte stratum = 1, byte leap = 0) => Task.Run(async () =>
        {
            var req = await _udp.ReceiveAsync();
            var reply = new byte[48];
            reply[0] = (byte)((leap << 6) | 0x20 | 4); // VN=4, Mode=4 (server)
            reply[1] = stratum;
            Array.Copy(req.Buffer, 40, reply, 24, 8);
            var serverNow = DateTimeOffset.UtcNow + offset;
            NtpTimeSyncService.WriteTimestamp(reply.AsSpan(32), serverNow);
            NtpTimeSyncService.WriteTimestamp(reply.AsSpan(40), serverNow);
            await _udp.SendAsync(reply, reply.Length, req.RemoteEndPoint);
        });

        public void Dispose() => _udp.Dispose();
    }

    private sealed class TestCa : IDisposable
    {
        private readonly RSA _key = RSA.Create(2048);
        public X509Certificate2 Certificate { get; }

        public TestCa(string commonName)
        {
            var req = new CertificateRequest($"CN={commonName}", _key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
            Certificate = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddYears(2));
        }

        public string ExportPem() => Certificate.ExportCertificatePem();

        public X509Certificate2 IssueServerCert(string cn, DateTimeOffset notBefore, DateTimeOffset notAfter, IEnumerable<string> dnsSans)
        {
            using var leafKey = RSA.Create(2048);
            var req = new CertificateRequest($"CN={cn}", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            var san = new SubjectAlternativeNameBuilder();
            foreach (string dns in dnsSans)
            {
                san.AddDnsName(dns);
            }
            req.CertificateExtensions.Add(san.Build());
            byte[] serial = RandomNumberGenerator.GetBytes(12);
            serial[0] &= 0x7F;
            serial[0] |= 0x01;
            using var pubCert = req.Create(Certificate, notBefore, notAfter, serial);
            return pubCert.CopyWithPrivateKey(leafKey);
        }

        public byte[] CreateCrl(DateTimeOffset nextUpdate)
        {
            var now = DateTimeOffset.UtcNow;
            var thisUpdate = nextUpdate <= now ? nextUpdate.AddHours(-24) : now.AddMinutes(-5);
            var builder = new CertificateRevocationListBuilder();
            return builder.Build(
                Certificate,
                crlNumber: 1,
                nextUpdate: nextUpdate,
                hashAlgorithm: HashAlgorithmName.SHA256,
                rsaSignaturePadding: RSASignaturePadding.Pkcs1,
                thisUpdate: thisUpdate);
        }

        public void Dispose()
        {
            Certificate.Dispose();
            _key.Dispose();
        }
    }

    private sealed class CountingVerifyStorage(bool intact) : ITamperProofLogStorage
    {
        private int _calls;
        public int VerifyCalls => Volatile.Read(ref _calls);

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new NotImplementedException();

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            return Task.FromResult(intact);
        }

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);
    }

    private sealed class SlowVerifyStorage(Func<Task<bool>> verifyFunc) : ITamperProofLogStorage
    {
        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new NotImplementedException();
        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default) => verifyFunc();
        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());
        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);
    }

    private sealed class StubControlPlaneStore(bool healthy) : IControlPlaneStore
    {
        public string BackendName => ControlPlanePersistenceOptions.PostgresBackendName;
        public Task EnsureSchemaAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<bool> CheckHealthAsync(CancellationToken cancellationToken = default) => Task.FromResult(healthy);
        public IReadOnlyList<ControlPlaneUserRecord> LoadUsers() => Array.Empty<ControlPlaneUserRecord>();
        public void UpsertUser(ControlPlaneUserRecord user) { }
        public bool DeleteUser(string username) => false;
        public IReadOnlyList<ControlPlaneRevokedTokenRecord> LoadRevokedTokens(DateTimeOffset nowUtc) => Array.Empty<ControlPlaneRevokedTokenRecord>();
        public void UpsertRevokedToken(ControlPlaneRevokedTokenRecord token) { }
        public int PurgeExpiredRevokedTokens(DateTimeOffset nowUtc) => 0;
        public ControlPlaneSettingRecord? LoadSettingJson(string settingKey) => null;
        public void UpsertSettingJson(string settingKey, string jsonValue, string? updatedBy, DateTimeOffset updatedAtUtc) { }
        public ControlPlaneAiConfigRecord? LoadAiConfig(string configId = "default") => null;
        public void UpsertAiConfig(ControlPlaneAiConfigRecord config) { }
        public void AppendAiHistory(ControlPlaneAiHistoryRecord entry) { }
        public IReadOnlyList<ControlPlaneAiHistoryRecord> LoadRecentAiHistory(int limit = 50) => Array.Empty<ControlPlaneAiHistoryRecord>();
        public IReadOnlyList<ControlPlaneAlertChannelRecord> LoadAlertChannels() => Array.Empty<ControlPlaneAlertChannelRecord>();
        public void UpsertAlertChannel(ControlPlaneAlertChannelRecord channel) { }
        public bool DeleteAlertChannel(string channelId) => false;
        public IReadOnlyList<ControlPlaneAgentRecord> LoadAgents() => Array.Empty<ControlPlaneAgentRecord>();
        public void UpsertAgent(ControlPlaneAgentRecord agent) { }
        public bool DeleteAgent(string agentId) => false;
        public IReadOnlyList<ControlPlaneIncidentRecord> LoadIncidents() => Array.Empty<ControlPlaneIncidentRecord>();
        public void UpsertIncident(ControlPlaneIncidentRecord incident) { }
        public bool DeleteIncident(string incidentId) => false;
    }

    private sealed class ThrowingControlPlaneStore(string sensitiveError) : IControlPlaneStore
    {
        public string BackendName => ControlPlanePersistenceOptions.PostgresBackendName;
        public Task EnsureSchemaAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<bool> CheckHealthAsync(CancellationToken cancellationToken = default) => throw new InvalidOperationException(sensitiveError);
        public IReadOnlyList<ControlPlaneUserRecord> LoadUsers() => Array.Empty<ControlPlaneUserRecord>();
        public void UpsertUser(ControlPlaneUserRecord user) { }
        public bool DeleteUser(string username) => false;
        public IReadOnlyList<ControlPlaneRevokedTokenRecord> LoadRevokedTokens(DateTimeOffset nowUtc) => Array.Empty<ControlPlaneRevokedTokenRecord>();
        public void UpsertRevokedToken(ControlPlaneRevokedTokenRecord token) { }
        public int PurgeExpiredRevokedTokens(DateTimeOffset nowUtc) => 0;
        public ControlPlaneSettingRecord? LoadSettingJson(string settingKey) => null;
        public void UpsertSettingJson(string settingKey, string jsonValue, string? updatedBy, DateTimeOffset updatedAtUtc) { }
        public ControlPlaneAiConfigRecord? LoadAiConfig(string configId = "default") => null;
        public void UpsertAiConfig(ControlPlaneAiConfigRecord config) { }
        public void AppendAiHistory(ControlPlaneAiHistoryRecord entry) { }
        public IReadOnlyList<ControlPlaneAiHistoryRecord> LoadRecentAiHistory(int limit = 50) => Array.Empty<ControlPlaneAiHistoryRecord>();
        public IReadOnlyList<ControlPlaneAlertChannelRecord> LoadAlertChannels() => Array.Empty<ControlPlaneAlertChannelRecord>();
        public void UpsertAlertChannel(ControlPlaneAlertChannelRecord channel) { }
        public bool DeleteAlertChannel(string channelId) => false;
        public IReadOnlyList<ControlPlaneAgentRecord> LoadAgents() => Array.Empty<ControlPlaneAgentRecord>();
        public void UpsertAgent(ControlPlaneAgentRecord agent) { }
        public bool DeleteAgent(string agentId) => false;
        public IReadOnlyList<ControlPlaneIncidentRecord> LoadIncidents() => Array.Empty<ControlPlaneIncidentRecord>();
        public void UpsertIncident(ControlPlaneIncidentRecord incident) { }
        public bool DeleteIncident(string incidentId) => false;
    }
}
