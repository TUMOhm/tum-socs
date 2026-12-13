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
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Infrastructure.Operations.Diagnostics;
using Tum.Siem.Infrastructure.Operations.Snmp;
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
    private static readonly JsonSerializerOptions WebJsonOptions = new(JsonSerializerDefaults.Web);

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
    [InlineData(1_004L, 10_000L, DiagnosticStatus.Warn)]                   // 89.96% used, shown as 90.0% -> still warn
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
        string keyPath = WriteFile("https.key", leaf.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());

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
                certs: [new ConfiguredTlsCertificateInfo("default", certPath, keyPath, null, null)]));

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
        string keyPath = WriteFile($"leaf-exp-{daysUntilExpiry}.key", leaf.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());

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
                certs: [new ConfiguredTlsCertificateInfo("default", certPath, keyPath, null, null)]));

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
        string keyPath = WriteFile("bad-leaf.key", leaf.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());

        var checker = new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                ExpectedHostName = "siem.corp.local",
                CustomCaBundlePath = trustedCaPath
            },
            new SiemServerOptions(),
            httpListenerInfo: new StubHttpListenerInfo(
                certs: [new ConfiguredTlsCertificateInfo("default", certPath, keyPath, null, null)]));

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
        string keyPath = WriteFile($"syslog-cert-{hoursUntilNextUpdate}.key", serverCert.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());
        byte[] crlDer = ca.CreateCrl(DateTimeOffset.UtcNow.AddHours(hoursUntilNextUpdate));
        string crlPath = WriteFile($"syslog-{hoursUntilNextUpdate}.crl", new string(PemEncoding.Write("X509 CRL", crlDer)));

        var checker = new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                ExpectedHostName = "syslog.local",
                CustomCaBundlePath = caPath,
                CrlWarnHours = 24
            },
            new SiemServerOptions(),
            syslogOptions: new SyslogListenerOptions
            {
                TlsPort = 6514,
                TlsCertificatePath = certPath,
                TlsCertificateKeyPath = keyPath,
                TlsClientCaPath = caPath,
                TlsClientCrlPath = crlPath
            });

        var checks = await checker.RunAsync(CancellationToken.None);

        Assert.Equal(DiagnosticStatus.Pass, checks.Single(c => c.Id == "tls.syslog").Status);
        var crl = checks.Single(c => c.Id == "tls.crl");
        Assert.Equal(expectedStatus, crl.Status);
    }

    [Theory]
    [InlineData(true, DiagnosticStatus.Pass)]    // stale CRL already replaced by a fresh one from the same key
    [InlineData(false, DiagnosticStatus.Fail)]   // the stale CRL is the only one: the listener rejects every client
    public async Task Syslog_Crl_Expiry_Is_Judged_On_The_Crl_The_Listener_Uses(bool withReplacement, string expectedStatus)
    {
        using var ca = new TestCa("Syslog Replaced CRL CA");
        string tag = withReplacement ? "replaced" : "only";
        string caPath = WriteFile($"syslog-crlsel-ca-{tag}.pem", ca.ExportPem());
        using var serverCert = ca.IssueServerCert("syslog.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["syslog.local"]);
        string certPath = WriteFile($"syslog-crlsel-cert-{tag}.pem", serverCert.ExportCertificatePem());
        string keyPath = WriteFile($"syslog-crlsel-cert-{tag}.key", serverCert.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());
        string pem = new string(PemEncoding.Write("X509 CRL", ca.CreateCrl(DateTimeOffset.UtcNow.AddHours(-2))));
        if (withReplacement)
        {
            pem += "\n" + new string(PemEncoding.Write("X509 CRL", ca.CreateCrl(DateTimeOffset.UtcNow.AddHours(72))));
        }

        string crlPath = WriteFile($"syslog-crlsel-{tag}.crl", pem);
        var checks = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions { ExpectedHostName = "syslog.local", CustomCaBundlePath = caPath, CrlWarnHours = 24 },
            new SiemServerOptions(),
            syslogOptions: new SyslogListenerOptions
            {
                TlsPort = 6514,
                TlsCertificatePath = certPath,
                TlsCertificateKeyPath = keyPath,
                TlsClientCaPath = caPath,
                TlsClientCrlPath = crlPath
            }).RunAsync(CancellationToken.None);

        var crl = checks.Single(c => c.Id == "tls.crl");
        Assert.Equal(expectedStatus, crl.Status);
        Assert.Equal(withReplacement ? "2" : "1", crl.Details!["crlsVerified"]);
    }

    [Fact]
    public async Task Syslog_Pkcs12_Certificate_Is_Recognised_By_Content_Not_Name()
    {
        using var ca = new TestCa("Syslog Pkcs12 Content CA");
        string caPath = WriteFile("syslog-p12content-ca.pem", ca.ExportPem());
        using var leaf = ca.IssueServerCert("syslog.p12.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["syslog.p12.local"]);
        string certPath = Path.Combine(_tempRoot, "server.cert");
        await File.WriteAllBytesAsync(certPath, leaf.Export(X509ContentType.Pfx, "p12-pw"));

        var checks = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions { ExpectedHostName = "syslog.p12.local", CustomCaBundlePath = caPath },
            new SiemServerOptions(),
            syslogOptions: new SyslogListenerOptions
            {
                TlsPort = 6514,
                TlsCertificatePath = certPath,
                TlsCertificatePassword = "p12-pw",
                TlsClientCaPath = caPath
            }).RunAsync(CancellationToken.None);

        var syslog = checks.Single(c => c.Id == "tls.syslog");
        Assert.Equal(DiagnosticStatus.Pass, syslog.Status);
        Assert.Equal("true", syslog.Details!["hasPrivateKey"]);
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

                var parsed = JsonSerializer.Deserialize<DiagnosticsReport>(body, WebJsonOptions);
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
        int passExit = await DiagnoseCommand.RunAsync(Array.Empty<string>(), stdout, stderr, _ => Task.FromResult(passReport), getEnvironmentVariable: _ => null);
        Assert.Equal(0, passExit);
        Assert.Contains("worm.ledger", stdout.ToString());
        Assert.Contains("PASS", stdout.ToString());

        // Warn -> exit 0, remediation printed
        stdout = new StringWriter();
        int warnExit = await DiagnoseCommand.RunAsync(Array.Empty<string>(), stdout, stderr, _ => Task.FromResult(warnReport), getEnvironmentVariable: _ => null);
        Assert.Equal(0, warnExit);
        Assert.Contains("Remediation Hints:", stdout.ToString());
        Assert.Contains("Configure NTP.", stdout.ToString());

        // Fail -> exit 1 + --json produces valid DiagnosticsReport
        stdout = new StringWriter();
        int failExit = await DiagnoseCommand.RunAsync(["--json"], stdout, stderr, _ => Task.FromResult(failReport), getEnvironmentVariable: _ => null);
        Assert.Equal(1, failExit);
        var parsedJson = JsonSerializer.Deserialize<DiagnosticsReport>(stdout.ToString(), WebJsonOptions);
        Assert.NotNull(parsedJson);
        Assert.Equal(DiagnosticStatus.Fail, parsedJson!.OverallStatus);

        // Remote --url mode -> exit 1 on failing report
        string remoteJson = JsonSerializer.Serialize(failReport, WebJsonOptions);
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
    // 8. Regression Tests for Review Findings & Security Invariants
    // =========================================================================

    [Fact]
    public async Task Offline_Cli_Mode_Reports_Configured_Listeners_As_Unverified_Instead_Of_Unbound()
    {
        string ledgerDir = Path.Combine(_tempRoot, "offline-listeners");
        Directory.CreateDirectory(ledgerDir);

        // Offline CLI mode with configured syslog/SNMP/HTTP/dedicated OTLP ports -> Warn (unverified), NOT Fail
        var svc = BuildDiagnosticsService(
            ledgerDir: ledgerDir,
            diagnosticsOptions: new DiagnosticsOptions { OtlpEnabled = true, OtlpPort = 4318 },
            syslogOptions: new SyslogListenerOptions { UdpPort = 5514, TcpPort = 5514, TlsPort = 6514 },
            syslogListener: null,
            snmpOptions: new SnmpTrapListenerOptions { UdpPort = 1162 },
            snmpListener: null,
            httpListenerInfo: new StubHttpListenerInfo(configured: ["https://0.0.0.0:5200"]));

        var offlineReport = await svc.RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli);
        var offlineCheck = offlineReport.Checks.Single(c => c.Id == "listeners.ports");

        Assert.Equal(DiagnosticStatus.Warn, offlineCheck.Status);
        Assert.Equal("offline_cli", offlineCheck.Details!["mode"]);
        Assert.Equal("unverified_offline (5514)", offlineCheck.Details["syslogUdp"]);
        Assert.Equal("unverified_offline (5514)", offlineCheck.Details["syslogTcp"]);
        Assert.Equal("unverified_offline (6514)", offlineCheck.Details["syslogTls"]);
        Assert.Equal("unverified_offline (1162)", offlineCheck.Details["snmpUdp"]);
        Assert.Equal("unverified_offline (4318/v1/logs)", offlineCheck.Details["otlp"]);
        Assert.Contains("unverified", offlineCheck.Message, StringComparison.OrdinalIgnoreCase);

        // Live host mode STILL fails closed when configured ports are unbound
        var liveReport = await svc.RunDiagnosticsAsync(DiagnosticsExecutionMode.LiveHost);
        var liveCheck = liveReport.Checks.Single(c => c.Id == "listeners.ports");
        Assert.Equal(DiagnosticStatus.Fail, liveCheck.Status);
        Assert.Contains("not bound", liveCheck.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Tls_Listener_Certificates_Require_Matching_Private_Key_While_Additional_Certs_Allow_Public_Only()
    {
        using var ca = new TestCa("Key Check CA");
        string caPath = WriteFile("key-check-ca.pem", ca.ExportPem());
        using var serverCert = ca.IssueServerCert("siem.keycheck.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["siem.keycheck.local"]);
        using var otherCert = ca.IssueServerCert("other.keycheck.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["other.keycheck.local"]);

        string pubCertPath = WriteFile("pub-only.pem", serverCert.ExportCertificatePem());
        string combinedPemPath = WriteFile("combined.pem",
            serverCert.ExportCertificatePem() + "\n" + serverCert.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());
        string wrongKeyPath = WriteFile("wrong.key", otherCert.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());
        string pfxPath = Path.Combine(_tempRoot, "syslog-with-key.pfx");
        await File.WriteAllBytesAsync(pfxPath, serverCert.Export(X509ContentType.Pfx, "test-pfx-pw"));

        // 1. Syslog public PEM with no KeyPath -> Fail (SyslogListenerService rejects certificates without private key)
        var syslogNoKey = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions { ExpectedHostName = "siem.keycheck.local" },
            new SiemServerOptions(),
            syslogOptions: new SyslogListenerOptions
            {
                TlsPort = 6514,
                TlsCertificatePath = pubCertPath,
                TlsClientCaPath = caPath
            }).RunAsync(CancellationToken.None);
        var syslogNoKeyCheck = syslogNoKey.Single(c => c.Id == "tls.syslog");
        Assert.Equal(DiagnosticStatus.Fail, syslogNoKeyCheck.Status);
        Assert.Equal("false", syslogNoKeyCheck.Details!["hasPrivateKey"]);
        Assert.Contains("private key", syslogNoKeyCheck.Message, StringComparison.OrdinalIgnoreCase);

        // 2. Syslog combined PEM without TlsCertificateKeyPath -> Fail (SyslogListenerService requires KeyPath for PEM or PKCS#12)
        var syslogCombined = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions { ExpectedHostName = "siem.keycheck.local" },
            new SiemServerOptions(),
            syslogOptions: new SyslogListenerOptions
            {
                TlsPort = 6514,
                TlsCertificatePath = combinedPemPath,
                TlsClientCaPath = caPath
            }).RunAsync(CancellationToken.None);
        Assert.Equal(DiagnosticStatus.Fail, syslogCombined.Single(c => c.Id == "tls.syslog").Status);

        // 3. Syslog PEM with mismatched private key -> Fail
        var syslogWrongKey = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions { ExpectedHostName = "siem.keycheck.local" },
            new SiemServerOptions(),
            syslogOptions: new SyslogListenerOptions
            {
                TlsPort = 6514,
                TlsCertificatePath = pubCertPath,
                TlsCertificateKeyPath = wrongKeyPath,
                TlsClientCaPath = caPath
            }).RunAsync(CancellationToken.None);
        var wrongKeyCheck = syslogWrongKey.Single(c => c.Id == "tls.syslog");
        Assert.Equal(DiagnosticStatus.Fail, wrongKeyCheck.Status);
        Assert.Contains("does not match", wrongKeyCheck.Message, StringComparison.OrdinalIgnoreCase);

        // 4. Syslog PKCS#12 with embedded private key -> Pass
        var syslogPfx = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions { ExpectedHostName = "siem.keycheck.local", CustomCaBundlePath = caPath },
            new SiemServerOptions(),
            syslogOptions: new SyslogListenerOptions
            {
                TlsPort = 6514,
                TlsCertificatePath = pfxPath,
                TlsCertificatePassword = "test-pfx-pw",
                TlsClientCaPath = caPath
            }).RunAsync(CancellationToken.None);
        var pfxCheck = syslogPfx.Single(c => c.Id == "tls.syslog");
        Assert.Equal(DiagnosticStatus.Pass, pfxCheck.Status);
        Assert.Equal("true", pfxCheck.Details!["hasPrivateKey"]);

        // 5. HTTPS public or combined PEM with no KeyPath -> Fail (Kestrel); KeyPath pointing at the combined file -> Pass; Additional public-only cert -> Pass
        var httpsNoKey = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                ExpectedHostName = "siem.keycheck.local",
                CustomCaBundlePath = caPath,
                AdditionalCertificates =
                [
                    new DiagnosticCertificateTarget
                    {
                        Name = "Upstream Peer",
                        Path = pubCertPath,
                        ExpectedHostName = "siem.keycheck.local"
                    }
                ]
            },
            new SiemServerOptions(),
            httpListenerInfo: new StubHttpListenerInfo(certs:
            [
                new ConfiguredTlsCertificateInfo("publicOnly", pubCertPath, null, null, null),
                new ConfiguredTlsCertificateInfo("combinedPem", combinedPemPath, null, null, null),
                new ConfiguredTlsCertificateInfo("combinedKeyPath", combinedPemPath, combinedPemPath, null, null)
            ])).RunAsync(CancellationToken.None);

        Assert.Equal(DiagnosticStatus.Fail, httpsNoKey.Single(c => c.Id == "tls.https.publiconly").Status);
        Assert.Equal(DiagnosticStatus.Fail, httpsNoKey.Single(c => c.Id == "tls.https.combinedpem").Status);
        Assert.Equal(DiagnosticStatus.Pass, httpsNoKey.Single(c => c.Id == "tls.https.combinedkeypath").Status);
        Assert.Equal(DiagnosticStatus.Pass, httpsNoKey.Single(c => c.Id == "tls.cert.upstream-peer").Status);
    }

    [Fact]
    public async Task Tls_Crl_Fails_When_Required_Trust_Roots_Missing_Or_Empty_And_Warns_When_Optional_Unverified()
    {
        using var ca = new TestCa("CRL Trust CA");
        using var rogueCa = new TestCa("Rogue CRL CA");
        string caPath = WriteFile("crl-trust-ca.pem", ca.ExportPem());
        string emptyCaPath = WriteFile("empty-ca.pem", "not a certificate");
        byte[] crlDer = ca.CreateCrl(DateTimeOffset.UtcNow.AddHours(72));
        string crlPath = WriteFile("valid-future.crl", new string(PemEncoding.Write("X509 CRL", crlDer)));
        byte[] rogueCrlDer = rogueCa.CreateCrl(DateTimeOffset.UtcNow.AddHours(72));
        string rogueCrlPath = WriteFile("rogue-future.crl", new string(PemEncoding.Write("X509 CRL", rogueCrlDer)));

        // 1. Syslog CRL with missing TlsClientCaPath -> Fail (never Pass on timestamps alone)
        var missingCaChecks = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions(),
            new SiemServerOptions(),
            syslogOptions: new SyslogListenerOptions
            {
                TlsPort = 6514,
                TlsClientCaPath = Path.Combine(_tempRoot, "no-such-ca.pem"),
                TlsClientCrlPath = crlPath
            }).RunAsync(CancellationToken.None);
        var missingCaCrl = missingCaChecks.Single(c => c.Id == "tls.crl");
        Assert.Equal(DiagnosticStatus.Fail, missingCaCrl.Status);
        Assert.Equal("0", missingCaCrl.Details!["crlsVerified"]);

        // 2. Syslog CRL with empty TlsClientCaPath -> Fail
        var emptyCaChecks = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions(),
            new SiemServerOptions(),
            syslogOptions: new SyslogListenerOptions
            {
                TlsPort = 6514,
                TlsClientCaPath = emptyCaPath,
                TlsClientCrlPath = crlPath
            }).RunAsync(CancellationToken.None);
        Assert.Equal(DiagnosticStatus.Fail, emptyCaChecks.Single(c => c.Id == "tls.crl").Status);

        // 3. Syslog CRL signed by untrusted CA -> Fail
        var rogueChecks = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions(),
            new SiemServerOptions(),
            syslogOptions: new SyslogListenerOptions
            {
                TlsPort = 6514,
                TlsClientCaPath = caPath,
                TlsClientCrlPath = rogueCrlPath
            }).RunAsync(CancellationToken.None);
        Assert.Equal(DiagnosticStatus.Fail, rogueChecks.Single(c => c.Id == "tls.crl").Status);

        // 4. Optional CRL without CustomCaBundlePath -> Warn (explicitly unverified signature, crlsVerified = 0)
        var optionalUnverified = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions { CrlPathsOrUrls = [crlPath] },
            new SiemServerOptions()).RunAsync(CancellationToken.None);
        var unverifiedCrl = optionalUnverified.Single(c => c.Id == "tls.crl");
        Assert.Equal(DiagnosticStatus.Warn, unverifiedCrl.Status);
        Assert.Equal("0", unverifiedCrl.Details!["crlsVerified"]);
        Assert.Equal("1", unverifiedCrl.Details["crlsSignatureUnverified"]);
        Assert.Contains("signature was not verified", unverifiedCrl.Message, StringComparison.OrdinalIgnoreCase);

        // 5. Optional CRL with configured but missing/empty CustomCaBundlePath -> Fail
        var optionalBadCa = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                CustomCaBundlePath = emptyCaPath,
                CrlPathsOrUrls = [crlPath]
            },
            new SiemServerOptions()).RunAsync(CancellationToken.None);
        Assert.Equal(DiagnosticStatus.Fail, optionalBadCa.Single(c => c.Id == "tls.crl").Status);

        // 6. Optional CRL with valid CustomCaBundlePath -> Pass (signature verified)
        var optionalVerified = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                CustomCaBundlePath = caPath,
                CrlPathsOrUrls = [crlPath]
            },
            new SiemServerOptions()).RunAsync(CancellationToken.None);
        var verifiedCrl = optionalVerified.Single(c => c.Id == "tls.crl");
        Assert.Equal(DiagnosticStatus.Pass, verifiedCrl.Status);
        Assert.Equal("1", verifiedCrl.Details!["crlsVerified"]);
    }

    [Fact]
    public async Task Local_Cli_Diagnostics_Does_Not_Create_Missing_Ledger_Directory_And_Reports_Fail()
    {
        string missingDir = Path.Combine(_tempRoot, "missing-worm-dir-never-create");
        Assert.False(Directory.Exists(missingDir));

        var report = await DiagnoseCommand.RunLocalDiagnosticsAsync(
            cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = missingDir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_diag_test",
                ["Siem:NtpCheckEnabled"] = "false",
                ["Siem:Syslog:UdpPort"] = "5514"
            }));

        Assert.False(Directory.Exists(missingDir), "Local CLI diagnostics must never create a missing ledger directory.");

        var worm = report.Checks.Single(c => c.Id == "worm.ledger");
        Assert.Equal(DiagnosticStatus.Fail, worm.Status);
        Assert.Equal("false", worm.Details!["directoryExists"]);

        // Also verifies Finding 1 end-to-end through DiagnoseCommand.RunLocalDiagnosticsAsync:
        var listeners = report.Checks.Single(c => c.Id == "listeners.ports");
        Assert.Equal(DiagnosticStatus.Warn, listeners.Status);
        Assert.Equal("unverified_offline (5514)", listeners.Details!["syslogUdp"]);
    }

    [Fact]
    public async Task Offline_Ledger_Snapshot_Verifier_Handles_Live_Appends_Hmac_Key_And_Tampering()
    {
        string ledgerDir = Path.Combine(_tempRoot, "offline-snapshot-ledger");
        byte[] hmacKey = RandomNumberGenerator.GetBytes(32);

        // Write valid entries using a real live TamperProofLogChain instance
        var liveChain = new TamperProofLogChain(new TumLogOptions
        {
            StorageDirectory = ledgerDir,
            LedgerHmacKey = hmacKey
        });
        for (int i = 0; i < 5; i++)
        {
            await liveChain.AppendEntryAsync(new TumLogEntry
            {
                EventName = $"diag.event.{i}",
                Severity = "INFO",
                PayloadSanitized = $"payload-{i}"
            });
        }

        // 1. Offline CLI diagnostics with matching HMAC key -> Pass (no separate startup-head comparison)
        var svc = BuildDiagnosticsService(ledgerDir: ledgerDir, ledgerHmacKey: hmacKey);
        var passReport = await svc.RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli);
        var passWorm = passReport.Checks.Single(c => c.Id == "worm.ledger");
        Assert.Equal(DiagnosticStatus.Pass, passWorm.Status);
        Assert.Equal("offline_snapshot", passWorm.Details!["verificationMode"]);
        Assert.Equal("5", passWorm.Details["entriesVerified"]);

        // 2. Concurrent valid appends from the live writer NEVER cause a false TamperDetected verdict
        using var cts = new CancellationTokenSource();
        var writerTask = Task.Run(async () =>
        {
            for (int i = 0; i < 40 && !cts.IsCancellationRequested; i++)
            {
                await liveChain.AppendEntryAsync(new TumLogEntry
                {
                    EventName = $"concurrent.event.{i}",
                    Severity = "INFO",
                    PayloadSanitized = $"live-append-{i}"
                });
                await Task.Delay(2);
            }
        });

        for (int attempt = 0; attempt < 5; attempt++)
        {
            var snap = await TamperProofLogChain.VerifyDirectorySnapshotAsync(ledgerDir, hmacKey);
            Assert.NotEqual(TamperProofLogChain.OfflineLedgerSnapshotStatus.TamperDetected, snap.Status);
        }

        await writerTask;

        // 3. Wrong/missing HMAC key on v3 ledger -> Fail (TamperDetected)
        var wrongKeySvc = BuildDiagnosticsService(ledgerDir: ledgerDir, ledgerHmacKey: null);
        var wrongKeyReport = await wrongKeySvc.RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli);
        Assert.Equal(DiagnosticStatus.Fail, wrongKeyReport.Checks.Single(c => c.Id == "worm.ledger").Status);

        // 4. Genuine tampering on disk -> Fail (TamperDetected)
        // The writer names files by UTC date, so a run across midnight can leave two; corrupt the last one.
        string ledgerFile = Directory.GetFiles(ledgerDir, "tumlog_*.jsonl").OrderBy(f => f, StringComparer.Ordinal).Last();
        await File.AppendAllTextAsync(ledgerFile, "{\"corrupt\":true\n");
        var tamperedReport = await svc.RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli);
        Assert.Equal(DiagnosticStatus.Fail, tamperedReport.Checks.Single(c => c.Id == "worm.ledger").Status);
        Assert.Contains("broken or tampered", tamperedReport.Checks.Single(c => c.Id == "worm.ledger").Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DiagnoseCommand_Rejects_Insecure_Flag_Cleartext_Http_With_Token_And_Invalid_Remote_Payloads()
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();

        // 1. --insecure is rejected (exit 2)
        int insecureExit = await DiagnoseCommand.RunAsync(["--url", "https://siem.local:5200", "--insecure"], stdout, stderr);
        Assert.Equal(2, insecureExit);
        Assert.Contains("--ca-cert", stderr.ToString());

        // 2. Plain http:// with TUM_SIEM_TOKEN is rejected BEFORE sending any HTTP request
        int requestsSent = 0;
        using var spyClient = new HttpClient(new StubHttpHandler(_ =>
        {
            Interlocked.Increment(ref requestsSent);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }));
        stderr = new StringWriter();
        int httpCredExit = await DiagnoseCommand.RunAsync(
            ["--url", "http://127.0.0.1:5200"],
            stdout,
            stderr,
            remoteHttpClient: spyClient,
            getEnvironmentVariable: key => key == DiagnoseCommand.TokenEnvVar ? "secret-admin-bearer-token" : null);
        Assert.Equal(1, httpCredExit);
        Assert.Equal(0, requestsSent);
        Assert.Contains("http://", stderr.ToString());

        // 3. Invalid --cert-sha256 format -> exit 2
        stderr = new StringWriter();
        int badPinExit = await DiagnoseCommand.RunAsync(["--url", "https://siem.local:5200", "--cert-sha256", "not-hex"], stdout, stderr);
        Assert.Equal(2, badPinExit);

        // 4. Remote HTTP 200 with '{}' or empty checks or contradicting summary -> exit 1 (never exit 0!)
        string[] invalidPayloads =
        [
            "{}",
            """{"overallStatus":"pass","generatedAtUtc":"2026-12-10T00:00:00Z","engine":"TUM","summary":{"totalChecks":0},"checks":[]}""",
            """{"overallStatus":"pass","generatedAtUtc":"2026-12-10T00:00:00Z","engine":"TUM","summary":{"totalChecks":1,"passedCount":1,"failCount":0},"checks":[{"id":"worm.ledger","status":"fail","message":"broken"}]}""",
            """{"overallStatus":"pass","generatedAtUtc":"2026-12-10T00:00:00Z","engine":"TUM","summary":{"totalChecks":1,"passedCount":1},"checks":[{"id":"worm.ledger","status":"bogus","message":"bad"}]}"""
        ];

        foreach (string payload in invalidPayloads)
        {
            using var badClient = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json")
            }));
            stdout = new StringWriter();
            stderr = new StringWriter();
            int exit = await DiagnoseCommand.RunAsync(
                ["--url", "https://siem.local:5200"],
                stdout,
                stderr,
                remoteHttpClient: badClient,
                getEnvironmentVariable: _ => null);
            Assert.Equal(1, exit);
            Assert.Equal(string.Empty, stdout.ToString());
        }
    }

    [Fact]
    public async Task DiagnoseCommand_Authenticates_SelfSigned_Https_With_CaCert_Or_Sha256_Pin_Before_Sending_Token()
    {
        using var ca = new TestCa("Loopback Test CA");
        using var wrongCa = new TestCa("Wrong Loopback CA");
        string caPath = WriteFile("loopback-ca.pem", ca.ExportPem());
        string wrongCaPath = WriteFile("wrong-loopback-ca.pem", wrongCa.ExportPem());

        using var serverCert = ca.IssueServerCert(
            "localhost",
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30),
            ["localhost"],
            [IPAddress.Loopback]);
        // Export and re-import as PKCS#12 so Kestrel SslStream can use the private key on Windows and Linux.
        using var kestrelCert = new X509Certificate2(serverCert.Export(X509ContentType.Pkcs12));
        string expectedPin = Convert.ToHexString(kestrelCert.GetCertHash(HashAlgorithmName.SHA256));
        string wrongPin = new string('0', 64);

        var receivedTokens = new List<string>();
        var validReport = MakeReport(DiagnosticStatus.Pass,
            new DiagnosticCheckResult { Id = "worm.ledger", Name = "WORM", Category = "worm", Status = DiagnosticStatus.Pass, Message = "Intact" });
        string reportJson = JsonSerializer.Serialize(validReport, WebJsonOptions);

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(IPAddress.Loopback, 0, lo => lo.UseHttps(kestrelCert));
        });

        await using var app = builder.Build();
        app.MapGet("/api/diagnostics", (HttpContext ctx) =>
        {
            if (ctx.Request.Headers.TryGetValue("Authorization", out var auth))
            {
                receivedTokens.Add(auth.ToString());
            }

            return Results.Content(reportJson, "application/json; charset=utf-8");
        });

        await app.StartAsync();
        try
        {
            string httpsUrl = app.Urls.First();
            const string adminToken = "pinned-https-admin-token-42";
            Func<string, string?> envWithToken = key => key == DiagnoseCommand.TokenEnvVar ? adminToken : null;

            // 1. Wrong CA -> TLS fails before sending token!
            var stderr = new StringWriter();
            int wrongCaExit = await DiagnoseCommand.RunAsync(
                ["--url", httpsUrl, "--ca-cert", wrongCaPath],
                new StringWriter(),
                stderr,
                getEnvironmentVariable: envWithToken);
            Assert.Equal(1, wrongCaExit);
            Assert.Empty(receivedTokens);

            // 2. Wrong SHA-256 pin -> TLS fails before sending token!
            int wrongPinExit = await DiagnoseCommand.RunAsync(
                ["--url", httpsUrl, "--cert-sha256", wrongPin],
                new StringWriter(),
                new StringWriter(),
                getEnvironmentVariable: envWithToken);
            Assert.Equal(1, wrongPinExit);
            Assert.Empty(receivedTokens);

            // 3. Valid --ca-cert -> peer authenticated, token sent, exit 0
            var stdout = new StringWriter();
            int caExit = await DiagnoseCommand.RunAsync(
                ["--url", httpsUrl, "--ca-cert", caPath, "--json"],
                stdout,
                new StringWriter(),
                getEnvironmentVariable: envWithToken);
            Assert.Equal(0, caExit);
            Assert.Single(receivedTokens);
            Assert.Equal($"Bearer {adminToken}", receivedTokens[0]);

            // 4. Valid --cert-sha256 (colon-delimited) -> peer authenticated, exit 0
            string colonPin = string.Join(":", Enumerable.Range(0, 32).Select(i => expectedPin.Substring(i * 2, 2)));
            int pinExit = await DiagnoseCommand.RunAsync(
                ["--url", httpsUrl, "--cert-sha256", colonPin],
                new StringWriter(),
                new StringWriter(),
                getEnvironmentVariable: envWithToken);
            Assert.Equal(0, pinExit);
            Assert.Equal(2, receivedTokens.Count);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    // =========================================================================
    // 9. Coverage & Edge-Case Tests (ServerHttpListenerInfoProvider, Checkers, CLI)
    // =========================================================================

    [Fact]
    public void ServerHttpListenerInfoProvider_Reads_Bound_Addresses_Urls_And_Kestrel_Certificates()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ASPNETCORE_URLS"] = "https://0.0.0.0:5200",
                ["Kestrel:Certificates:Default:Path"] = "/certs/default.pem",
                ["Kestrel:Certificates:Default:KeyPath"] = "/certs/default.key",
                ["Kestrel:Endpoints:Api:Url"] = "https://siem.example.com:8443",
                ["Kestrel:Endpoints:Api:Certificate:Path"] = "/certs/api.pfx",
                ["Kestrel:Endpoints:Api:Certificate:Password"] = "secret",
                ["Kestrel:Endpoints:Wildcard:Url"] = "https://0.0.0.0:9443",
                ["Kestrel:Endpoints:Wildcard:Certificate:Path"] = "/certs/wild.pem",
                ["Kestrel:Endpoints:NoCert:Url"] = "http://127.0.0.1:8080"
            })
            .Build();

        var features = new FeatureCollection();
        var addrFeature = new ServerAddressesFeature();
        addrFeature.Addresses.Add("https://127.0.0.1:5200");
        features.Set<IServerAddressesFeature>(addrFeature);

        var provider = new ServerHttpListenerInfoProvider(config, new StubServer(features));

        Assert.Equal(["https://127.0.0.1:5200"], provider.GetBoundHttpAddresses());
        Assert.Contains("https://0.0.0.0:5200", provider.GetConfiguredHttpUrls());
        Assert.Contains("https://siem.example.com:8443", provider.GetConfiguredHttpUrls());

        var certs = provider.GetConfiguredHttpCertificates();
        Assert.Equal(3, certs.Count);
        Assert.Contains(certs, c => c.Name == "default" && c.KeyPath == "/certs/default.key" && c.ExpectedHostName == null);
        Assert.Contains(certs, c => c.Name == "Api" && c.ExpectedHostName == "siem.example.com");
        Assert.Contains(certs, c => c.Name == "Wildcard" && c.ExpectedHostName == null);

        // Null server -> empty bound addresses
        var offlineProvider = new ServerHttpListenerInfoProvider(config, server: null);
        Assert.Empty(offlineProvider.GetBoundHttpAddresses());
    }

    [Fact]
    public async Task ClickHouse_Checker_Covers_Invalid_Config_Empty_Disks_Zero_Retention_And_Errors()
    {
        // 1. Invalid configuration (non-loopback http with credentials without AllowInsecureTransport) -> Fail
        var invalidConfig = await new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions { Endpoint = "http://clickhouse.remote:8123", Username = "admin", Password = "secret", AllowInsecureTransport = false },
            new DiagnosticsOptions(),
            () => new HttpClient(new StubHttpHandler(_ => TextResponse("1\n")))).RunAsync(CancellationToken.None);
        Assert.Equal(DiagnosticStatus.Fail, Assert.Single(invalidConfig).Status);

        // 2. Unexpected SELECT 1 payload -> Fail
        var unexpectedSelect = await new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions { Endpoint = "http://127.0.0.1:8123" },
            new DiagnosticsOptions(),
            () => new HttpClient(new StubHttpHandler(_ => TextResponse("unexpected\n")))).RunAsync(CancellationToken.None);
        Assert.Equal(DiagnosticStatus.Fail, Assert.Single(unexpectedSelect).Status);

        // 3. Empty system.disks -> Warn; RetentionDays=0 with no TTL & missing OT table -> Pass; Basic Auth attached
        bool sawBasicAuth = false;
        var handler3 = new StubHttpHandler(req =>
        {
            if (req.Headers.Authorization?.Scheme == "Basic") sawBasicAuth = true;
            string sql = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            if (sql.Contains("SELECT 1", StringComparison.Ordinal)) return TextResponse("1\n");
            if (sql.Contains("system.disks", StringComparison.Ordinal)) return TextResponse("\n");
            return TextResponse("{\"name\":\"tum_security_logs\",\"create_table_query\":\"CREATE TABLE tum_siem.tum_security_logs ENGINE = ReplacingMergeTree() ORDER BY timestamp\"}\n");
        });
        var checks3 = await new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions
            {
                Endpoint = "http://127.0.0.1:8123",
                Username = "diag",
                Password = "pw",
                RetentionDays = 0
            },
            new DiagnosticsOptions(),
            () => new HttpClient(handler3)).RunAsync(CancellationToken.None);
        Assert.True(sawBasicAuth);
        Assert.Equal(DiagnosticStatus.Warn, checks3.Single(c => c.Id == "clickhouse.disk").Status);
        Assert.Equal(DiagnosticStatus.Pass, checks3.Single(c => c.Id == "clickhouse.ttl").Status);

        // 4. RetentionDays=0 when table still has TTL -> Fail; multiple disks picks worst
        var handler4 = new StubHttpHandler(req =>
        {
            string sql = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            if (sql.Contains("SELECT 1", StringComparison.Ordinal)) return TextResponse("1\n");
            if (sql.Contains("system.disks", StringComparison.Ordinal))
            {
                return TextResponse(
                    "{\"name\":\"d1\",\"path\":\"/d1\",\"free_space\":900,\"total_space\":1000}\n" +
                    "{\"name\":\"d2\",\"path\":\"/d2\",\"free_space\":150,\"total_space\":1000}\n");
            }
            return TextResponse("{\"name\":\"tum_security_logs\",\"create_table_query\":\"CREATE TABLE x ENGINE = MergeTree TTL toDateTime(timestamp) + INTERVAL 90 DAY DELETE\"}\n");
        });
        var checks4 = await new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions { Endpoint = "http://127.0.0.1:8123", RetentionDays = 0 },
            new DiagnosticsOptions(),
            () => new HttpClient(handler4)).RunAsync(CancellationToken.None);
        Assert.Equal("d2", checks4.Single(c => c.Id == "clickhouse.disk").Details!["diskName"]);
        Assert.Equal(DiagnosticStatus.Fail, checks4.Single(c => c.Id == "clickhouse.ttl").Status);

        // 5. Missing log table -> Warn; invalid identifier -> Fail; exception in disks/tables -> Fail
        var missingTableHandler = new StubHttpHandler(req =>
        {
            string sql = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            if (sql.Contains("SELECT 1", StringComparison.Ordinal)) return TextResponse("1\n");
            if (sql.Contains("system.disks", StringComparison.Ordinal)) throw new HttpRequestException("disks failed");
            return TextResponse("\n");
        });
        var checks5 = await new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions { Endpoint = "http://127.0.0.1:8123", RetentionDays = 90 },
            new DiagnosticsOptions(),
            () => new HttpClient(missingTableHandler)).RunAsync(CancellationToken.None);
        Assert.Equal(DiagnosticStatus.Fail, checks5.Single(c => c.Id == "clickhouse.disk").Status);
        Assert.Equal(DiagnosticStatus.Warn, checks5.Single(c => c.Id == "clickhouse.ttl").Status);

        var badIdChecks = await new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions { Endpoint = "http://127.0.0.1:8123", Database = "bad-db;DROP", Table = "tum_security_logs" },
            new DiagnosticsOptions(),
            () => new HttpClient(new StubHttpHandler(_ => TextResponse("1\n")))).RunAsync(CancellationToken.None);
        Assert.Equal(DiagnosticStatus.Fail, badIdChecks.Single(c => c.Id == "clickhouse.ttl").Status);

        // 6. ParseTtlDays boundary cases
        Assert.Null(ClickHouseDiagnosticsChecker.ParseTtlDays(null));
        Assert.Null(ClickHouseDiagnosticsChecker.ParseTtlDays("CREATE TABLE x (a Int32) ENGINE = MergeTree"));
        Assert.Null(ClickHouseDiagnosticsChecker.ParseTtlDays("CREATE TABLE x TTL timestamp + INTERVAL 1 HOUR"));
    }

    [Fact]
    public async Task Tls_Checker_Covers_Missing_Files_Ip_San_Remote_Crl_Der_And_Default_Host_Resolution()
    {
        using var ca = new TestCa("Edge Case CA");
        string caPath = WriteFile("edge-ca.pem", ca.ExportPem());
        using var futureCert = ca.IssueServerCert(
            "10.0.0.5",
            DateTimeOffset.UtcNow.AddDays(5),
            DateTimeOffset.UtcNow.AddDays(90),
            [],
            [IPAddress.Parse("10.0.0.5")]);
        string futureCertPath = WriteFile("future.pem", futureCert.ExportCertificatePem());
        string futureKeyPath = WriteFile("future.key", futureCert.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());
        string corruptPath = WriteFile("corrupt.pem", "not-a-valid-cert");
        byte[] derCrl = ca.CreateCrl(DateTimeOffset.UtcNow.AddHours(48));
        string derCrlPath = Path.Combine(_tempRoot, "binary.crl");
        await File.WriteAllBytesAsync(derCrlPath, derCrl);
        string emptyCrlPath = WriteFile("empty.crl", "-----BEGIN SOMETHING ELSE-----\nAA==\n-----END SOMETHING ELSE-----\n");

        // 1. No HTTPS cert configured (with https:// URL) -> Warn
        var noHttps = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions(),
            new SiemServerOptions { PublicBaseUrl = "https://siem.public.local:5200" },
            httpListenerInfo: new StubHttpListenerInfo(configured: ["https://0.0.0.0:5200"])).RunAsync(CancellationToken.None);
        Assert.Equal(DiagnosticStatus.Warn, noHttps.Single(c => c.Id == "tls.https").Status);

        // 2. Empty path, missing cert, missing key, corrupt cert, future NotBefore, IP SAN match
        var edgeChecks = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                CustomCaBundlePath = caPath,
                AdditionalCertificates =
                [
                    new DiagnosticCertificateTarget { Name = "Empty", Path = "   " },
                    new DiagnosticCertificateTarget { Name = "Missing", Path = Path.Combine(_tempRoot, "missing.pem") },
                    new DiagnosticCertificateTarget { Name = "MissingKey", Path = futureCertPath, KeyPath = Path.Combine(_tempRoot, "missing.key") },
                    new DiagnosticCertificateTarget { Name = "Corrupt", Path = corruptPath },
                    new DiagnosticCertificateTarget { Name = "Future", Path = futureCertPath, KeyPath = futureKeyPath, ExpectedHostName = "10.0.0.5" }
                ]
            },
            new SiemServerOptions()).RunAsync(CancellationToken.None);

        Assert.Equal(DiagnosticStatus.Fail, edgeChecks.Single(c => c.Id == "tls.cert.empty").Status);
        Assert.Equal(DiagnosticStatus.Fail, edgeChecks.Single(c => c.Id == "tls.cert.missing").Status);
        Assert.Equal(DiagnosticStatus.Fail, edgeChecks.Single(c => c.Id == "tls.cert.missingkey").Status);
        Assert.Equal(DiagnosticStatus.Fail, edgeChecks.Single(c => c.Id == "tls.cert.corrupt").Status);
        var futureCheck = edgeChecks.Single(c => c.Id == "tls.cert.future");
        Assert.Equal(DiagnosticStatus.Fail, futureCheck.Status);
        Assert.Equal("true", futureCheck.Details!["sanMatch"]); // IP SAN matched!
        Assert.Contains("not valid until", futureCheck.Message, StringComparison.OrdinalIgnoreCase);

        // 3. SAN matching edge cases (IP mismatch, multi-label wildcard rejection, empty expected host)
        Assert.False(TlsCertificateDiagnosticsChecker.CertificateMatchesHost(futureCert, "10.0.0.6"));
        Assert.True(TlsCertificateDiagnosticsChecker.CertificateMatchesHost(futureCert, ""));
        using var wildCert = ca.IssueServerCert("*.corp.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(60), ["*.corp.local"]);
        Assert.True(TlsCertificateDiagnosticsChecker.CertificateMatchesHost(wildCert, "a.corp.local"));
        Assert.False(TlsCertificateDiagnosticsChecker.CertificateMatchesHost(wildCert, "a.b.corp.local"));

        // 4. Remote HTTP CRL fetch + DER CRL + missing CRL + empty CRL blocks
        var remoteCrlHandler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(derCrl)
        });
        var remoteCrlChecks = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                CustomCaBundlePath = caPath,
                CrlPathsOrUrls = ["https://ca.example.local/root.crl", derCrlPath]
            },
            new SiemServerOptions(),
            crlHttpClientFactory: () => new HttpClient(remoteCrlHandler)).RunAsync(CancellationToken.None);
        var crlPass = remoteCrlChecks.Single(c => c.Id == "tls.crl");
        Assert.Equal(DiagnosticStatus.Pass, crlPass.Status);
        Assert.Equal("2", crlPass.Details!["crlsVerified"]);

        var badCrlChecks = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                CustomCaBundlePath = caPath,
                CrlPathsOrUrls = [Path.Combine(_tempRoot, "does-not-exist.crl"), emptyCrlPath]
            },
            new SiemServerOptions()).RunAsync(CancellationToken.None);
        Assert.Equal(DiagnosticStatus.Fail, badCrlChecks.Single(c => c.Id == "tls.crl").Status);
    }

    [Fact]
    public async Task Clock_And_DiagnoseCommand_Cover_Unsynchronized_Stratum_Help_And_Error_Branches()
    {
        // Unsynchronized NTP stratum 0 -> Fail
        using var unsyncNtp = new FakeSntpServer();
        var serveTask = unsyncNtp.ServeOnceAsync(TimeSpan.Zero, stratum: 0, leap: 3);
        var unsyncResult = await new ClockDiagnosticsChecker(
            new SiemServerOptions { NtpServerHost = "127.0.0.1" },
            new DiagnosticsOptions { NtpPort = unsyncNtp.Port, NtpTimeoutMs = 2_000 },
            ntpCheckEnabled: true).RunAsync(CancellationToken.None);
        await serveTask;
        Assert.Equal(DiagnosticStatus.Fail, unsyncResult.Status);

        // Disabled NTP check -> Warn
        var disabledResult = await new ClockDiagnosticsChecker(
            new SiemServerOptions { NtpServerHost = "pool.ntp.org" },
            new DiagnosticsOptions(),
            ntpCheckEnabled: false).RunAsync(CancellationToken.None);
        Assert.Equal(DiagnosticStatus.Warn, disabledResult.Status);

        // DiagnoseCommand: IsInvocation, --help, invalid --url, remote 500, local exception, long check id truncation
        Assert.True(DiagnoseCommand.IsInvocation(["--diagnose"]));
        Assert.True(DiagnoseCommand.IsInvocation(["diagnose", "--json"]));
        Assert.False(DiagnoseCommand.IsInvocation(["--other"]));
        Assert.False(DiagnoseCommand.IsInvocation(Array.Empty<string>()));

        var helpOut = new StringWriter();
        Assert.Equal(0, await DiagnoseCommand.RunAsync(["--help"], helpOut, new StringWriter()));
        Assert.Contains("--ca-cert", helpOut.ToString());

        Assert.Equal(2, await DiagnoseCommand.RunAsync(["--url", "ftp://invalid.local"], new StringWriter(), new StringWriter()));

        using var errClient = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError)));
        Assert.Equal(1, await DiagnoseCommand.RunAsync(["--url", "https://siem.local:5200"], new StringWriter(), new StringWriter(), remoteHttpClient: errClient, getEnvironmentVariable: _ => null));

        Assert.Equal(1, await DiagnoseCommand.RunAsync(Array.Empty<string>(), new StringWriter(), new StringWriter(), _ => throw new InvalidOperationException("boom")));

        var longIdOut = new StringWriter();
        var longIdReport = MakeReport(DiagnosticStatus.Pass, new DiagnosticCheckResult
        {
            Id = "this.check.identifier.is.longer.than.thirty.two.characters",
            Name = "Long",
            Category = "test",
            Status = DiagnosticStatus.Pass,
            Message = "OK"
        });
        await DiagnoseCommand.WriteHumanTableAsync(longIdReport, longIdOut);
        Assert.Contains("...", longIdOut.ToString());
    }

    // =========================================================================
    // Review regressions (round 6)
    // =========================================================================

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Diagnose_Rejects_An_Explicitly_Empty_Certificate_Fingerprint(string pin)
    {
        int requests = 0;
        using var client = new HttpClient(new StubHttpHandler(_ =>
        {
            requests++;
            return new HttpResponseMessage(HttpStatusCode.OK);
        }));
        var stderr = new StringWriter();

        int exit = await DiagnoseCommand.RunAsync(
            ["--url", "https://siem.example.test", "--cert-sha256", pin],
            new StringWriter(),
            stderr,
            remoteHttpClient: client,
            getEnvironmentVariable: _ => null);

        Assert.Equal(2, exit);
        Assert.Equal(0, requests);
        Assert.Contains("--cert-sha256", stderr.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Worm_Ledger_Check_Uses_The_Storage_Directory_Exactly_As_Configured()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Win32 path normalization drops trailing spaces; Linux keeps them as part of the name
        }

        string ledgerDir = Path.Combine(_tempRoot, "ledger-trailing ");
        Directory.CreateDirectory(ledgerDir);

        var report = await BuildDiagnosticsService(ledgerDir).RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli);

        Assert.Equal("true", report.Checks.Single(c => c.Id == "worm.ledger").Details!["directoryExists"]);
    }

    [Fact]
    public async Task Tls_Explicit_Expected_Host_Overrides_The_Endpoint_Url_Host()
    {
        using var ca = new TestCa("Override Host CA");
        string caPath = WriteFile("override-ca.pem", ca.ExportPem());
        using var leaf = ca.IssueServerCert("siem.example.test", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["siem.example.test"]);
        string certPath = WriteFile("override.pem", leaf.ExportCertificatePem());
        string keyPath = WriteFile("override.key", leaf.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());

        var checks = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions { ExpectedHostName = "siem.example.test", CustomCaBundlePath = caPath },
            new SiemServerOptions(),
            syslogOptions: null,
            httpListenerInfo: new StubHttpListenerInfo(
                bound: ["https://localhost:8443"],
                configured: ["https://localhost:8443"],
                certs: [new ConfiguredTlsCertificateInfo("default", certPath, keyPath, null, "localhost")])).RunAsync(CancellationToken.None);

        var https = checks.Single(c => c.Id == "tls.https");
        Assert.Equal("true", https.Details!["sanMatch"]);
        Assert.Equal(DiagnosticStatus.Pass, https.Status);
    }

    [Fact]
    public async Task Syslog_Crl_Reports_A_Trusted_Issuer_That_Has_No_Crl()
    {
        using var serverCa = new TestCa("Syslog Gap Server CA");
        using var senderA = new TestCa("Syslog Gap Sender A");
        using var senderB = new TestCa("Syslog Gap Sender B");
        string serverCaPath = WriteFile("crlgap-server-ca.pem", serverCa.ExportPem());
        string senderBundle = WriteFile("crlgap-senders.pem", senderA.ExportPem() + "\n" + senderB.ExportPem());
        using var cert = serverCa.IssueServerCert("siem.syslog.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["siem.syslog.local"]);
        string certPath = WriteFile("crlgap-server.pem", cert.ExportCertificatePem());
        string keyPath = WriteFile("crlgap-server.key", cert.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());
        string crlA = new string(PemEncoding.Write("X509 CRL", senderA.CreateCrl(DateTimeOffset.UtcNow.AddHours(72))));
        string crlB = new string(PemEncoding.Write("X509 CRL", senderB.CreateCrl(DateTimeOffset.UtcNow.AddHours(72))));

        async Task<DiagnosticCheckResult> Run(string crlPem)
        {
            string crlPath = WriteFile("crlgap-" + Guid.NewGuid().ToString("N")[..6] + ".crl", crlPem);
            var checks = await new TlsCertificateDiagnosticsChecker(
                new DiagnosticsOptions { ExpectedHostName = "siem.syslog.local", CustomCaBundlePath = serverCaPath },
                new SiemServerOptions(),
                syslogOptions: new SyslogListenerOptions
                {
                    TlsPort = 6514,
                    TlsCertificatePath = certPath,
                    TlsCertificateKeyPath = keyPath,
                    TlsClientCaPath = senderBundle,
                    TlsClientCrlPath = crlPath
                }).RunAsync(CancellationToken.None);
            return checks.Single(c => c.Id == "tls.crl");
        }

        var onlyA = await Run(crlA);
        Assert.Equal(DiagnosticStatus.Warn, onlyA.Status);
        Assert.Contains("Syslog Gap Sender B", onlyA.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("Syslog Gap Sender A'", onlyA.Message, StringComparison.Ordinal);

        Assert.Equal(DiagnosticStatus.Pass, (await Run(crlA + "\n" + crlB)).Status);
    }

    [Fact]
    public async Task Listener_Ports_Never_Report_Otlp_As_Disabled_While_The_Route_Is_Served()
    {
        string ledgerDir = Path.Combine(_tempRoot, "otlp-check-ledger");
        Directory.CreateDirectory(ledgerDir);
        var svc = BuildDiagnosticsService(
            ledgerDir,
            diagnosticsOptions: new DiagnosticsOptions { OtlpEnabled = false },
            httpListenerInfo: new StubHttpListenerInfo(bound: ["http://127.0.0.1:5200"], configured: ["http://127.0.0.1:5200"]));

        var ports = (await svc.RunDiagnosticsAsync()).Checks.Single(c => c.Id == "listeners.ports");

        Assert.NotEqual("disabled", ports.Details!["otlp"]);
        Assert.StartsWith("unverified", ports.Details["otlp"], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Siem:Syslog:UdpPort")]
    [InlineData("Siem:SnmpTrap:UdpPort")]
    public async Task Local_Diagnostics_Report_An_Unbindable_Listener_Port_On_The_Port_Check(string key)
    {
        var report = await DiagnoseCommand.RunLocalDiagnosticsAsync(
            cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = Path.Combine(_tempRoot, "unbindable-" + key.Replace(':', '-')),
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_diag_test",
                ["Siem:NtpCheckEnabled"] = "false",
                [key] = "not-a-port"
            }));

        var ports = report.Checks.Single(c => c.Id == "listeners.ports");
        Assert.Equal(DiagnosticStatus.Fail, ports.Status);
        Assert.Contains("configuration invalid", ports.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("not-a-port", ports.Message, StringComparison.Ordinal);
        Assert.Contains(report.Checks, c => c.Id == "worm.ledger");
    }

    [Fact]
    public async Task Local_Diagnostics_Report_An_Invalid_Worm_Archive_Setting_Instead_Of_Aborting()
    {
        var report = await DiagnoseCommand.RunLocalDiagnosticsAsync(
            cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = Path.Combine(_tempRoot, "invalid-worm-archive"),
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_diag_test",
                ["Siem:NtpCheckEnabled"] = "false",
                ["Siem:WormArchive:ArchiveAfterDays"] = "-1"
            }));

        var check = report.Checks.Single(c => c.Id == "worm.archive.config");
        Assert.Equal(DiagnosticStatus.Fail, check.Status);
        Assert.Contains("ArchiveAfterDays", check.Message, StringComparison.Ordinal);
        Assert.Contains(report.Checks, c => c.Id == "worm.ledger");
    }

    [Fact]
    public async Task Local_Diagnostics_Report_An_Unbindable_Diagnostics_Option_And_Still_Run_The_Checks()
    {
        var report = await DiagnoseCommand.RunLocalDiagnosticsAsync(
            cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = Path.Combine(_tempRoot, "unbindable-diagnostics"),
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_diag_test",
                ["Siem:NtpCheckEnabled"] = "false",
                ["Siem:Diagnostics:ProbeTimeoutSeconds"] = "not-a-number"
            }));

        var config = report.Checks.Single(c => c.Id == "diagnostics.config");
        Assert.Equal(DiagnosticStatus.Fail, config.Status);
        Assert.DoesNotContain("not-a-number", config.Message, StringComparison.Ordinal);
        Assert.Equal(DiagnosticStatus.Fail, report.OverallStatus);
        Assert.Contains(report.Checks, c => c.Id == "worm.ledger");
        Assert.Contains(report.Checks, c => c.Id == "listeners.ports");
    }

    [Fact]
    public async Task Offline_Snapshot_Does_Not_Report_An_Append_Finished_During_The_Scan_As_Tampering()
    {
        var (ledgerDir, newest, lines) = await FixedNameLedgerAsync("finishing-append-ledger", 3);
        string half = lines[2][..(lines[2].Length / 2)];
        string prefix = lines[0] + "\n" + lines[1] + "\n";
        await File.WriteAllTextAsync(newest, prefix + half);

        // The writer completes the record after the verifier saw an unterminated tail that had not grown yet.
        var finished = await TamperProofLogChain.VerifyDirectorySnapshotAsync(
            ledgerDir, null, afterFrontier: null, CancellationToken.None,
            afterTailCheck: () => File.AppendAllText(newest, lines[2][half.Length..] + "\n"));
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.VerifiedSnapshotWithLiveWriter, finished.Status);
        Assert.Equal(2, finished.EntriesVerified);

        // A torn tail that stays put is the file's real end and is still judged.
        await File.WriteAllTextAsync(newest, prefix + half);
        var stable = await TamperProofLogChain.VerifyDirectorySnapshotAsync(ledgerDir);
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.TamperDetected, stable.Status);
        Assert.Equal(2, stable.EntriesVerified);

        // A complete prefix with a forged record stays a hard failure even while the tail is still being written.
        string forged = lines[1].Replace("\"e1\"", "\"x1\"", StringComparison.Ordinal);
        await File.WriteAllTextAsync(newest, lines[0] + "\n" + forged + "\n" + half);
        var broken = await TamperProofLogChain.VerifyDirectorySnapshotAsync(
            ledgerDir, null, afterFrontier: null, CancellationToken.None,
            afterTailCheck: () => File.AppendAllText(newest, lines[2][half.Length..] + "\n"));
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.TamperDetected, broken.Status);
    }

    [Fact]
    public async Task Offline_Snapshot_Judges_A_Bom_Like_Tail_After_The_Last_Record()
    {
        var (ledgerDir, newest, _) = await FixedNameLedgerAsync("bom-tail-ledger", 2);
        await using (var fs = new FileStream(newest, FileMode.Append, FileAccess.Write))
        {
            fs.Write([0xEF, 0xBB, 0xBF]); // malformed bytes, not a record, after the newline of the last one
        }

        var result = await TamperProofLogChain.VerifyDirectorySnapshotAsync(ledgerDir);

        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.TamperDetected, result.Status);
        Assert.Equal(2, result.EntriesVerified);
    }

    [Fact]
    public async Task Offline_Snapshot_Keeps_The_Unstable_Verdict_When_A_Rolled_Back_File_Grows_Again()
    {
        var (ledgerDir, newest, lines) = await FixedNameLedgerAsync("shrink-regrow-ledger", 3);
        string half = lines[2][..(lines[2].Length / 2)];
        await File.WriteAllTextAsync(newest, lines[0] + "\n" + lines[1] + "\n" + half);

        // The batch is rolled back after its torn tail was seen; the writer then appends past the old end while the
        // verifier is still settling the rollback verdict.
        bool regrown = false;
        var result = await TamperProofLogChain.VerifyDirectorySnapshotAsync(
            ledgerDir, null, afterFrontier: null, CancellationToken.None,
            afterTailCheck: () => File.WriteAllText(newest, lines[0] + "\n"),
            afterRollbackObserved: () =>
            {
                File.WriteAllText(newest, string.Concat(lines.Select(l => l + "\n")) + lines[0] + "\n");
                regrown = true;
            });

        Assert.True(regrown, "the regrowth must happen after the verifier observed the shrink");
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.SnapshotUnstable, result.Status);
    }

    [Fact]
    public async Task Offline_Snapshot_Does_Not_Count_An_Unterminated_Tail_That_Grows_While_It_Is_Verified()
    {
        var (ledgerDir, newest, lines) = await FixedNameLedgerAsync("tail-grows-ledger", 3);
        // A complete record without its newline is accepted by the ledger at startup.
        await File.WriteAllTextAsync(newest, lines[0] + "\n" + lines[1] + "\n" + lines[2]);

        // Unchanged EOF record: still counted.
        var stable = await TamperProofLogChain.VerifyDirectorySnapshotAsync(ledgerDir);
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.VerifiedIntact, stable.Status);
        Assert.Equal(3, stable.EntriesVerified);

        // An append starts while the tail record is being verified: it may have joined that record, so only the
        // complete prefix is reported.
        bool grew = false;
        var growing = await TamperProofLogChain.VerifyDirectorySnapshotAsync(
            ledgerDir, null, afterFrontier: null, CancellationToken.None,
            afterTailScan: () =>
            {
                File.AppendAllText(newest, "{\"next\":");
                grew = true;
            });
        Assert.True(grew);
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.VerifiedSnapshotWithLiveWriter, growing.Status);
        Assert.Equal(2, growing.EntriesVerified);
    }

    [Fact]
    public async Task Offline_Snapshot_Does_Not_Count_An_Unterminated_Tail_That_Is_Appended_To_After_It_Was_Verified()
    {
        var (ledgerDir, newest, lines) = await FixedNameLedgerAsync("tail-appended-after-ledger", 3);
        await File.WriteAllTextAsync(newest, lines[0] + "\n" + lines[1] + "\n" + lines[2]);

        // The append starts after the tail was read and accepted, before the final length check: it may have joined the
        // tail record to the next one on disk, so the record is not reported as verified.
        bool appended = false;
        var result = await TamperProofLogChain.VerifyDirectorySnapshotAsync(
            ledgerDir, null, afterFrontier: null, CancellationToken.None,
            afterPendingTailCheck: () =>
            {
                File.AppendAllText(newest, "{\"next\":");
                appended = true;
            });

        Assert.True(appended);
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.VerifiedSnapshotWithLiveWriter, result.Status);
        Assert.Equal(2, result.EntriesVerified);
    }

    [Fact]
    public async Task Local_Diagnostics_Report_An_Snmp_V3_User_The_Binder_Drops()
    {
        var report = await DiagnoseCommand.RunLocalDiagnosticsAsync(
            cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = Path.Combine(_tempRoot, "snmp-v3-dropped"),
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_diag_test",
                ["Siem:NtpCheckEnabled"] = "false",
                ["Siem:SnmpTrap:UdpPort"] = "50162",
                ["Siem:SnmpTrap:V3Users:0:Username"] = "ok-user",
                ["Siem:SnmpTrap:V3Users:1:Username"] = "bad-user",
                ["Siem:SnmpTrap:V3Users:1:AuthProtocol"] = "not-a-protocol"
            }));

        var ports = report.Checks.Single(c => c.Id == "listeners.ports");
        Assert.Equal(DiagnosticStatus.Fail, ports.Status);
        Assert.Contains("V3Users", ports.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("not-a-protocol", ports.Message, StringComparison.Ordinal);
        Assert.Contains("omitted", ports.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("refuse to start", ports.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Local_Diagnostics_Report_Syslog_Tls_As_Unverified_When_The_Syslog_Settings_Cannot_Be_Read()
    {
        var report = await DiagnoseCommand.RunLocalDiagnosticsAsync(
            cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = Path.Combine(_tempRoot, "syslog-tls-unreadable"),
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_diag_test",
                ["Siem:NtpCheckEnabled"] = "false",
                ["Siem:Syslog:UdpPort"] = "not-a-port",
                ["Siem:Syslog:TlsPort"] = "6514",
                ["Siem:Syslog:TlsCertificatePath"] = Path.Combine(_tempRoot, "syslog.pem")
            }));

        var tls = report.Checks.Single(c => c.Id == "tls.syslog");
        Assert.Equal(DiagnosticStatus.Warn, tls.Status);
        Assert.Contains("unverified", tls.Message, StringComparison.Ordinal);

        // Settings that bind and enable no TLS still read as disabled.
        var plain = await DiagnoseCommand.RunLocalDiagnosticsAsync(
            cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = Path.Combine(_tempRoot, "syslog-tls-off"),
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_diag_test",
                ["Siem:NtpCheckEnabled"] = "false",
                ["Siem:Syslog:UdpPort"] = "50514"
            }));
        Assert.Equal(DiagnosticStatus.Skipped, plain.Checks.Single(c => c.Id == "tls.syslog").Status);
    }

    [Theory]
    [InlineData(42L, 100L, DiagnosticStatus.Fail)]   // exactly 58% used: at the fail threshold
    [InlineData(43L, 100L, DiagnosticStatus.Warn)]   // 57% used
    [InlineData(51L, 100L, DiagnosticStatus.Pass)]   // 49% used
    public async Task ClickHouse_Disk_Threshold_Is_Inclusive_At_The_Exact_Percentage(long freeBytes, long totalBytes, string expected)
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

        var checks = await new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions { Endpoint = "http://127.0.0.1:8123", RetentionDays = 90 },
            new DiagnosticsOptions { ClickHouseDiskWarnPercent = 50.0, ClickHouseDiskFailPercent = 58.0 },
            () => new HttpClient(handler)).RunAsync(CancellationToken.None);

        Assert.Equal(expected, checks.Single(c => c.Id == "clickhouse.disk").Status);
    }

    private static async Task<IReadOnlyList<DiagnosticCheckResult>> RunClickHouseChecker(string disksBody, string tablesBody, int retentionDays = 90)
    {
        var handler = new StubHttpHandler(req =>
        {
            string sql = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            if (sql.Contains("SELECT 1", StringComparison.Ordinal)) return TextResponse("1\n");
            return TextResponse(sql.Contains("system.disks", StringComparison.Ordinal) ? disksBody : tablesBody);
        });
        return await new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions { Endpoint = "http://127.0.0.1:8123", RetentionDays = retentionDays },
            new DiagnosticsOptions { ClickHouseDiskWarnPercent = 50.0, ClickHouseDiskFailPercent = 58.0 },
            () => new HttpClient(handler)).RunAsync(CancellationToken.None);
    }

    [Fact]
    public async Task ClickHouse_Worst_Disk_Is_Chosen_By_Exact_Usage_So_A_Nearly_Full_Disk_Cannot_Mask_A_Full_One()
    {
        // Both fractions round to 1.0 as binary doubles; only exact arithmetic tells them apart.
        string disks =
            "{\"name\":\"a\",\"path\":\"/a\",\"free_space\":\"1\",\"total_space\":\"100000000000000000\"}\n" +
            "{\"name\":\"b\",\"path\":\"/b\",\"free_space\":\"0\",\"total_space\":\"100000000000000000\"}\n";
        var handler = new StubHttpHandler(req =>
        {
            string sql = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            if (sql.Contains("SELECT 1", StringComparison.Ordinal)) return TextResponse("1\n");
            return TextResponse(sql.Contains("system.disks", StringComparison.Ordinal) ? disks : Ttl90Table);
        });

        var checks = await new ClickHouseDiagnosticsChecker(
            new ClickHouseStorageOptions { Endpoint = "http://127.0.0.1:8123", RetentionDays = 90 },
            new DiagnosticsOptions { ClickHouseDiskWarnPercent = 50.0, ClickHouseDiskFailPercent = 100.0 },
            () => new HttpClient(handler)).RunAsync(CancellationToken.None);

        Assert.Equal(DiagnosticStatus.Fail, checks.Single(c => c.Id == "clickhouse.disk").Status);
    }

    private const string Ttl90Table = "{\"name\":\"tum_security_logs\",\"create_table_query\":\"CREATE TABLE x ENGINE = MergeTree TTL toDateTime(timestamp) + INTERVAL 90 DAY DELETE\"}\n";

    [Theory]
    [InlineData("0")]                      // a broken disk reports zero capacity
    [InlineData("18446744073709551615")]   // unlimited object storage reports UInt64.MaxValue
    public async Task ClickHouse_Disk_Without_A_Valid_Capacity_Is_Never_Reported_As_Pass(string totalSpace)
    {
        var checks = await RunClickHouseChecker(
            $"{{\"name\":\"s3\",\"path\":\"/s3\",\"free_space\":\"0\",\"total_space\":\"{totalSpace}\"}}\n", Ttl90Table);

        var disk = checks.Single(c => c.Id == "clickhouse.disk");
        Assert.Equal(DiagnosticStatus.Warn, disk.Status);
        Assert.Contains("cannot be verified", disk.Message, StringComparison.Ordinal);
        Assert.Equal("1", disk.Details!["unmeasurableDiskCount"]);
    }

    [Fact]
    public async Task ClickHouse_Disk_Check_Still_Evaluates_Finite_Disks_Next_To_An_Unmeasurable_One()
    {
        var checks = await RunClickHouseChecker(
            "{\"name\":\"s3\",\"path\":\"/s3\",\"free_space\":0,\"total_space\":18446744073709551615}\n" +
            "{\"name\":\"d1\",\"path\":\"/d1\",\"free_space\":10,\"total_space\":100}\n", Ttl90Table);

        var disk = checks.Single(c => c.Id == "clickhouse.disk");
        Assert.Equal(DiagnosticStatus.Fail, disk.Status);
        Assert.Equal("d1", disk.Details!["diskName"]);
        Assert.Equal("1", disk.Details["unmeasurableDiskCount"]);
    }

    [Fact]
    public async Task ClickHouse_Ttl_Remediation_Tells_Operators_To_Preserve_Other_Ttl_Rules()
    {
        string moveAndWrongDelete = "{\"name\":\"tum_security_logs\",\"create_table_query\":\"CREATE TABLE x ENGINE = MergeTree TTL toDateTime(timestamp) + INTERVAL 30 DAY TO VOLUME 'cold', toDateTime(timestamp) + INTERVAL 10 DAY DELETE\"}\n";
        var wrong = (await RunClickHouseChecker("{\"name\":\"d\",\"path\":\"/d\",\"free_space\":90,\"total_space\":100}\n", moveAndWrongDelete)).Single(c => c.Id == "clickhouse.ttl");
        Assert.Equal(DiagnosticStatus.Fail, wrong.Status);
        Assert.Contains("SHOW CREATE TABLE", wrong.Remediation, StringComparison.Ordinal);
        Assert.Contains("TO VOLUME", wrong.Remediation, StringComparison.Ordinal);

        var disabled = (await RunClickHouseChecker("{\"name\":\"d\",\"path\":\"/d\",\"free_space\":90,\"total_space\":100}\n", Ttl90Table, retentionDays: 0)).Single(c => c.Id == "clickhouse.ttl");
        Assert.Equal(DiagnosticStatus.Fail, disabled.Status);
        Assert.Contains("SHOW CREATE TABLE", disabled.Remediation, StringComparison.Ordinal);
        Assert.Contains("whole TTL clause", disabled.Remediation, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Tls_Additional_Certificates_Whose_Names_Normalize_Alike_Get_Distinct_Check_Ids()
    {
        var checks = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions
            {
                AdditionalCertificates =
                [
                    new DiagnosticCertificateTarget { Name = "Lab CA", Path = Path.Combine(_tempRoot, "a-missing.pem") },
                    new DiagnosticCertificateTarget { Name = "Lab-CA", Path = Path.Combine(_tempRoot, "b-missing.pem") },
                    new DiagnosticCertificateTarget { Name = "Other", Path = Path.Combine(_tempRoot, "c-missing.pem") }
                ]
            },
            new SiemServerOptions()).RunAsync(CancellationToken.None);

        var ids = checks.Where(c => c.Id.StartsWith("tls.cert.", StringComparison.Ordinal)).Select(c => c.Id).ToList();
        Assert.Equal(3, ids.Count);
        Assert.Equal(3, ids.Distinct(StringComparer.Ordinal).Count());
        Assert.Contains("tls.cert.lab-ca", ids);
        Assert.Contains("tls.cert.other", ids);
    }

    [Theory]
    [InlineData(false)]   // missing file
    [InlineData(true)]    // present but holds no certificate
    public async Task Syslog_Tls_Fails_When_The_Sender_Ca_Cannot_Be_Loaded_Even_Without_A_Crl(bool fileExists)
    {
        using var ca = new TestCa("Syslog Bad Sender CA");
        string caPath = WriteFile("badsender-ca.pem", ca.ExportPem());
        using var serverCert = ca.IssueServerCert("syslog.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["syslog.local"]);
        string certPath = WriteFile("badsender-cert.pem", serverCert.ExportCertificatePem());
        string keyPath = WriteFile("badsender-cert.key", serverCert.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());
        string senderCa = fileExists
            ? WriteFile("badsender-empty.pem", "no certificates here")
            : Path.Combine(_tempRoot, "badsender-missing.pem");

        var checks = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions { ExpectedHostName = "syslog.local", CustomCaBundlePath = caPath },
            new SiemServerOptions(),
            syslogOptions: new SyslogListenerOptions
            {
                TlsPort = 6514,
                TlsCertificatePath = certPath,
                TlsCertificateKeyPath = keyPath,
                TlsClientCaPath = senderCa
            }).RunAsync(CancellationToken.None);

        var crl = checks.Single(c => c.Id == "tls.crl");
        Assert.Equal(DiagnosticStatus.Fail, crl.Status);
        Assert.Contains("TlsClientCaPath", crl.Message, StringComparison.Ordinal);
        Assert.Contains("refuse to start", crl.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Crl_Http_Client_Request_Uris_Are_Not_Logged()
    {
        var sink = new CapturingLoggerProvider();
        var services = new ServiceCollection();
        services.AddLogging(b => b.SetMinimumLevel(LogLevel.Trace).AddProvider(sink));
        // Production registration; only the transport is replaced so the request reaches a stub instead of the network.
        int requests = 0;
        Tum.Siem.Infrastructure.DependencyInjection.AddDiagnosticsCrlHttpClient(services)
            .ConfigurePrimaryHttpMessageHandler(() => new StubHttpHandler(_ =>
            {
                Interlocked.Increment(ref requests);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }));
        using var provider = services.BuildServiceProvider();

        using var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient(ApplianceDiagnosticsService.CrlHttpClientName);
        client.GetAsync("https://crl.example.test/list.crl?signature=SECRET").GetAwaiter().GetResult().Dispose();

        Assert.Equal(1, requests);
        Assert.DoesNotContain(sink.Messages, m => m.Contains("SECRET", StringComparison.Ordinal));
    }

    private sealed class CapturingLoggerProvider : ILoggerProvider
    {
        public System.Collections.Concurrent.ConcurrentBag<string> Messages { get; } = new();
        public ILogger CreateLogger(string categoryName) => new Capture(Messages);
        public void Dispose() { }

        private sealed class Capture(System.Collections.Concurrent.ConcurrentBag<string> sink) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => sink.Add(formatter(state, exception));
        }
    }

    [Fact]
    public async Task Syslog_Crl_Warns_When_Sender_Trust_Has_No_Crl_Even_If_Another_Crl_Passes()
    {
        using var ca = new TestCa("Syslog NoCrl CA");
        string caPath = WriteFile("nocrl-ca.pem", ca.ExportPem());
        using var serverCert = ca.IssueServerCert("syslog.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["syslog.local"]);
        string certPath = WriteFile("nocrl-cert.pem", serverCert.ExportCertificatePem());
        string keyPath = WriteFile("nocrl-cert.key", serverCert.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());
        string extraCrl = WriteFile("nocrl-extra.crl", new string(PemEncoding.Write("X509 CRL", ca.CreateCrl(DateTimeOffset.UtcNow.AddHours(72)))));

        async Task<DiagnosticCheckResult> Run(string? clientCa, string? extra)
        {
            var checks = await new TlsCertificateDiagnosticsChecker(
                new DiagnosticsOptions
                {
                    ExpectedHostName = "syslog.local",
                    CustomCaBundlePath = caPath,
                    CrlPathsOrUrls = extra == null ? new List<string>() : new List<string> { extra }
                },
                new SiemServerOptions(),
                syslogOptions: new SyslogListenerOptions
                {
                    TlsPort = 6514,
                    TlsCertificatePath = certPath,
                    TlsCertificateKeyPath = keyPath,
                    TlsClientCaPath = clientCa
                }).RunAsync(CancellationToken.None);
            return checks.Single(c => c.Id == "tls.crl");
        }

        var none = await Run(caPath, null);
        Assert.Equal(DiagnosticStatus.Warn, none.Status);
        Assert.Contains("TlsClientCrlPath", none.Message, StringComparison.Ordinal);

        var unrelated = await Run(caPath, extraCrl);
        Assert.Equal(DiagnosticStatus.Warn, unrelated.Status);
        Assert.Contains("TlsClientCrlPath", unrelated.Message, StringComparison.Ordinal);

        // No sender trust and no CRL target: nothing to check.
        Assert.Equal(DiagnosticStatus.Skipped, (await Run(null, null)).Status);
        Assert.Equal(DiagnosticStatus.Pass, (await Run(null, extraCrl)).Status);
    }

    [Fact]
    public async Task Syslog_Sender_Ca_Problem_Is_Not_A_Startup_Failure_When_The_Tls_Port_Is_Unset()
    {
        using var ca = new TestCa("Syslog Staged CA");
        using var serverCert = ca.IssueServerCert("syslog.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["syslog.local"]);
        string certPath = WriteFile("staged-cert.pem", serverCert.ExportCertificatePem());
        string keyPath = WriteFile("staged-cert.key", serverCert.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());

        async Task<DiagnosticCheckResult> Run(int? tlsPort)
        {
            var checks = await new TlsCertificateDiagnosticsChecker(
                new DiagnosticsOptions { ExpectedHostName = "syslog.local" },
                new SiemServerOptions(),
                syslogOptions: new SyslogListenerOptions
                {
                    TlsPort = tlsPort,
                    TlsCertificatePath = certPath,
                    TlsCertificateKeyPath = keyPath,
                    TlsClientCaPath = Path.Combine(_tempRoot, "staged-missing-ca.pem")
                }).RunAsync(CancellationToken.None);
            return checks.Single(c => c.Id == "tls.crl");
        }

        // The listener reads the sender CA only when TlsPort is set: staged files alone cannot stop it from starting.
        var staged = await Run(null);
        Assert.Equal(DiagnosticStatus.Skipped, staged.Status);
        Assert.DoesNotContain("refuse to start", staged.Message, StringComparison.Ordinal);

        var enabled = await Run(6514);
        Assert.Equal(DiagnosticStatus.Fail, enabled.Status);
        Assert.Contains("refuse to start", enabled.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Syslog_Crl_Path_Is_Checked_Exactly_As_The_Listener_Receives_It()
    {
        using var ca = new TestCa("Syslog Padded CA");
        string caPath = WriteFile("padded-ca.pem", ca.ExportPem());
        using var serverCert = ca.IssueServerCert("syslog.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["syslog.local"]);
        string certPath = WriteFile("padded-cert.pem", serverCert.ExportCertificatePem());
        string keyPath = WriteFile("padded-cert.key", serverCert.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());
        string crlPath = WriteFile("padded.crl", new string(PemEncoding.Write("X509 CRL", ca.CreateCrl(DateTimeOffset.UtcNow.AddHours(72)))));

        async Task<DiagnosticCheckResult> Run(string crl)
        {
            var checks = await new TlsCertificateDiagnosticsChecker(
                new DiagnosticsOptions { ExpectedHostName = "syslog.local", CustomCaBundlePath = caPath },
                new SiemServerOptions(),
                syslogOptions: new SyslogListenerOptions
                {
                    TlsPort = 6514,
                    TlsCertificatePath = certPath,
                    TlsCertificateKeyPath = keyPath,
                    TlsClientCaPath = caPath,
                    TlsClientCrlPath = crl
                }).RunAsync(CancellationToken.None);
            return checks.Single(c => c.Id == "tls.crl");
        }

        Assert.Equal(DiagnosticStatus.Pass, (await Run(crlPath)).Status);

        // A leading space makes a different path on Linux, and the listener passes the value unchanged.
        var padded = await Run(" " + crlPath);
        Assert.Equal(DiagnosticStatus.Fail, padded.Status);
        Assert.Contains("not found", padded.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("http://siem.example.test")]
    public async Task Diagnose_Rejects_A_Certificate_Pin_Without_A_Remote_Https_Target(string? url)
    {
        bool ranLocally = false;
        int requests = 0;
        using var client = new HttpClient(new StubHttpHandler(_ =>
        {
            requests++;
            return new HttpResponseMessage(HttpStatusCode.OK);
        }));
        var stderr = new StringWriter();

        int exit = await DiagnoseCommand.RunAsync(
            ["--cert-sha256", new string('a', 64)],
            new StringWriter(),
            stderr,
            localRunner: _ =>
            {
                ranLocally = true;
                return Task.FromResult(new DiagnosticsReport());
            },
            remoteHttpClient: client,
            getEnvironmentVariable: name => name == DiagnoseCommand.UrlEnvVar ? url : null);

        Assert.Equal(2, exit);
        Assert.False(ranLocally);
        Assert.Equal(0, requests);
        Assert.Contains("https://", stderr.ToString(), StringComparison.Ordinal);

        // An HTTPS target from the environment is accepted with the pin: the request reaches the remote client.
        var passJson = JsonSerializer.Serialize(
            MakeReport(DiagnosticStatus.Pass,
                new DiagnosticCheckResult { Id = "worm.ledger", Name = "WORM", Category = "worm", Status = DiagnosticStatus.Pass, Message = "OK" }),
            WebJsonOptions);
        var remoteRequests = new List<Uri?>();
        using var passClient = new HttpClient(new StubHttpHandler(request =>
        {
            remoteRequests.Add(request.RequestUri);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(passJson, Encoding.UTF8, "application/json")
            };
        }));
        int remoteExit = await DiagnoseCommand.RunAsync(
            ["--cert-sha256", new string('a', 64)],
            new StringWriter(),
            new StringWriter(),
            localRunner: _ =>
            {
                ranLocally = true;
                return Task.FromResult(new DiagnosticsReport());
            },
            remoteHttpClient: passClient,
            getEnvironmentVariable: name => name == DiagnoseCommand.UrlEnvVar ? "https://siem.example.test" : null);
        Assert.Equal(0, remoteExit);
        Assert.False(ranLocally);
        var remoteRequest = Assert.Single(remoteRequests);
        Assert.Equal(Uri.UriSchemeHttps, remoteRequest!.Scheme);
        Assert.Equal("siem.example.test", remoteRequest.Host);
    }

    [Theory]
    [InlineData("pass", "warn", "pass", false)]      // a warn row cannot read as pass
    [InlineData("pass", "pass", "fail", false)]      // fail claimed with only passing checks
    [InlineData("fail", "warn", "warn", false)]      // fail claimed with only warnings
    [InlineData("warn", "warn", "pass", true)]
    [InlineData("fail", "warn", "pass", true)]
    [InlineData("pass", "skipped", "pass", true)]    // skipped checks do not change the verdict
    public void Remote_Report_Overall_Status_Must_Follow_Its_Check_Rows(string overall, string checkA, string checkB, bool valid)
    {
        // Parameters: claimed overall, then the status of each of the two checks; valid cases claim the derived verdict.
        string[] statuses = [checkA, checkB];
        string derived = statuses.Contains("fail") ? "fail" : statuses.Contains("warn") ? "warn" : "pass";
        var report = new DiagnosticsReport
        {
            OverallStatus = valid ? derived : overall,
            GeneratedAtUtc = DateTimeOffset.UtcNow,
            Engine = "e",
            Summary = new DiagnosticsSummary
            {
                TotalChecks = 2,
                PassedCount = statuses.Count(s => s == "pass"),
                WarnCount = statuses.Count(s => s == "warn"),
                FailCount = statuses.Count(s => s == "fail"),
                SkippedCount = statuses.Count(s => s == "skipped")
            },
            Checks = statuses.Select((s, i) => new DiagnosticCheckResult { Id = $"c{i}", Name = $"c{i}", Category = "x", Status = s, Message = "m" }).ToList()
        };

        if (valid)
        {
            Assert.Equal(derived, DiagnoseCommand.ValidateRemoteReport(report).OverallStatus);
        }
        else
        {
            Assert.Throws<InvalidDataException>(() => DiagnoseCommand.ValidateRemoteReport(report));
        }
    }

    [Theory]
    [InlineData("https://siem.example.test/proxy?token=x", "/proxy/api/diagnostics", "?token=x")]
    [InlineData("https://siem.example.test?x=1#frag", "/api/diagnostics", "?x=1")]
    [InlineData("https://siem.example.test/api/diagnostics?x=1", "/api/diagnostics", "?x=1")]
    [InlineData("https://siem.example.test/", "/api/diagnostics", "")]
    public async Task Diagnose_Appends_The_Endpoint_To_The_Url_Path_Not_Its_Query(string url, string expectedPath, string expectedQuery)
    {
        var passJson = JsonSerializer.Serialize(
            MakeReport(DiagnosticStatus.Pass,
                new DiagnosticCheckResult { Id = "worm.ledger", Name = "WORM", Category = "worm", Status = DiagnosticStatus.Pass, Message = "OK" }),
            WebJsonOptions);
        Uri? requested = null;
        using var client = new HttpClient(new StubHttpHandler(request =>
        {
            requested = request.RequestUri;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(passJson, Encoding.UTF8, "application/json") };
        }));

        int exit = await DiagnoseCommand.RunAsync(["--url", url], new StringWriter(), new StringWriter(), remoteHttpClient: client, getEnvironmentVariable: _ => null);

        Assert.Equal(0, exit);
        Assert.NotNull(requested);
        Assert.Equal(expectedPath, requested!.AbsolutePath);
        Assert.Equal(expectedQuery, requested.Query);
        Assert.Equal(string.Empty, requested.Fragment);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Diagnose_Rejects_An_Empty_Ca_Cert_Path(string value)
    {
        bool ranLocally = false;
        var stderr = new StringWriter();

        int exit = await DiagnoseCommand.RunAsync(
            ["--ca-cert", value],
            new StringWriter(),
            stderr,
            localRunner: _ =>
            {
                ranLocally = true;
                return Task.FromResult(new DiagnosticsReport());
            },
            getEnvironmentVariable: _ => null);

        Assert.Equal(2, exit);
        Assert.False(ranLocally);
        Assert.Contains("--ca-cert", stderr.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Local_Diagnostics_Reject_An_Out_Of_Range_Listener_Port_But_Keep_Zero_Valid()
    {
        var svc = BuildDiagnosticsService(
            ledgerDir: Path.Combine(_tempRoot, "port-range"),
            syslogOptions: new SyslogListenerOptions { UdpPort = 65536 });
        var report = await svc.RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli);
        var ports = report.Checks.Single(c => c.Id == "listeners.ports");
        Assert.Equal(DiagnosticStatus.Fail, ports.Status);
        Assert.Contains("Siem:Syslog:UdpPort=65536", ports.Message, StringComparison.Ordinal);

        var negative = await BuildDiagnosticsService(
            ledgerDir: Path.Combine(_tempRoot, "port-range"),
            snmpOptions: new SnmpTrapListenerOptions { UdpPort = -1 }).RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli);
        Assert.Equal(DiagnosticStatus.Fail, negative.Checks.Single(c => c.Id == "listeners.ports").Status);

        var boundary = await BuildDiagnosticsService(
            ledgerDir: Path.Combine(_tempRoot, "port-range"),
            syslogOptions: new SyslogListenerOptions { UdpPort = 0, TcpPort = 65535 }).RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli);
        Assert.Equal(DiagnosticStatus.Warn, boundary.Checks.Single(c => c.Id == "listeners.ports").Status);
    }

    [Fact]
    public async Task Local_Diagnostics_Reject_An_Out_Of_Range_Otlp_Port_Only_When_The_Check_Is_Enabled()
    {
        string dir = Path.Combine(_tempRoot, "otlp-port-range");
        var enabled = await BuildDiagnosticsService(
            ledgerDir: dir,
            diagnosticsOptions: new DiagnosticsOptions { OtlpEnabled = true, OtlpPort = 65536 }).RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli);
        var ports = enabled.Checks.Single(c => c.Id == "listeners.ports");
        Assert.Equal(DiagnosticStatus.Fail, ports.Status);
        Assert.Contains("Siem:Diagnostics:OtlpPort=65536", ports.Message, StringComparison.Ordinal);

        var disabled = await BuildDiagnosticsService(
            ledgerDir: dir,
            diagnosticsOptions: new DiagnosticsOptions { OtlpEnabled = false, OtlpPort = 65536 }).RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli);
        Assert.DoesNotContain("OtlpPort", disabled.Checks.Single(c => c.Id == "listeners.ports").Message, StringComparison.Ordinal);

        var boundary = await BuildDiagnosticsService(
            ledgerDir: dir,
            diagnosticsOptions: new DiagnosticsOptions { OtlpEnabled = true, OtlpPort = 65535 }).RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli);
        Assert.DoesNotContain("OtlpPort", boundary.Checks.Single(c => c.Id == "listeners.ports").Message, StringComparison.Ordinal);
    }

    // =========================================================================
    // Test Helpers & Doubles (Strictly inside tests/)
    // =========================================================================

    private static ApplianceDiagnosticsService BuildDiagnosticsService(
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
        SnmpTrapListenerOptions? snmpOptions = null,
        SnmpTrapListenerService? snmpListener = null,
        IHttpListenerInfoProvider? httpListenerInfo = null,
        ITenantContext? tenantContext = null,
        byte[]? ledgerHmacKey = null)
    {
        var tumLogOpts = new TumLogOptions { StorageDirectory = ledgerDir, LedgerHmacKey = ledgerHmacKey };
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
            snmpOptions: snmpOptions,
            snmpListener: snmpListener,
            httpListenerInfo: httpListenerInfo,
            tenantContext: tenantContext);
    }

    /// <summary>
    /// Writes <paramref name="count"/> chained entries, then moves every line into one ledger file with a fixed name, so a
    /// test never depends on the appends staying within one UTC date.
    /// </summary>
    private async Task<(string Dir, string Newest, string[] Lines)> FixedNameLedgerAsync(string name, int count)
    {
        string ledgerDir = Path.Combine(_tempRoot, name);
        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir });
        for (int i = 0; i < count; i++)
        {
            await chain.AppendEntryAsync(new TumLogEntry { EventName = $"e{i}", Severity = "INFO", PayloadSanitized = "p" });
        }

        var files = Directory.GetFiles(ledgerDir, "tumlog_*.jsonl").OrderBy(f => f, StringComparer.Ordinal).ToList();
        var lines = new List<string>();
        foreach (string file in files)
        {
            lines.AddRange((await File.ReadAllLinesAsync(file)).Where(l => l.Length > 0));
            File.Delete(file);
        }

        string newest = Path.Combine(ledgerDir, "tumlog_20000102.jsonl");
        await File.WriteAllTextAsync(newest, string.Concat(lines.Select(l => l + "\n")));
        return (ledgerDir, newest, lines.ToArray());
    }

    [Fact]
    public async Task Offline_Snapshot_Reports_Unstable_Not_Tampered_When_The_Newest_File_Shrinks_Mid_Scan()
    {
        var (ledgerDir, newest, lines) = await FixedNameLedgerAsync("unstable-ledger", 3);
        Assert.Equal(3, lines.Length);

        var intact = await TamperProofLogChain.VerifyDirectorySnapshotAsync(ledgerDir);
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.VerifiedIntact, intact.Status);
        Assert.Equal(3, intact.EntriesVerified);

        // A rolled-back batch: the captured length includes the last line, which is gone before it is read.
        var rolledBack = await TamperProofLogChain.VerifyDirectorySnapshotAsync(
            ledgerDir, null, () => File.WriteAllText(newest, lines[0] + "\n" + lines[1] + "\n"), CancellationToken.None);
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.SnapshotUnstable, rolledBack.Status);

        // An older file that shrinks is never the writer's rollback: still tampering.
        string older = Path.Combine(ledgerDir, "tumlog_20000101.jsonl");
        await File.WriteAllTextAsync(older, string.Concat(lines.Select(l => l + "\n")));
        await File.WriteAllTextAsync(newest, string.Empty);
        var olderShrank = await TamperProofLogChain.VerifyDirectorySnapshotAsync(
            ledgerDir, null, () => File.WriteAllText(older, lines[0] + "\n"), CancellationToken.None);
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.TamperDetected, olderShrank.Status);
    }

    [Fact]
    public async Task Offline_Snapshot_Reports_Unstable_When_The_Newest_File_Shrinks_Just_Before_Its_Tail_Is_Read()
    {
        var (ledgerDir, newest, lines) = await FixedNameLedgerAsync("tail-race-ledger", 3);

        var result = await TamperProofLogChain.VerifyDirectorySnapshotAsync(
            ledgerDir, null, afterFrontier: null, CancellationToken.None,
            beforeTailRead: () => File.WriteAllText(newest, lines[0] + "\n"));

        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.SnapshotUnstable, result.Status);
    }

    [Fact]
    public async Task Offline_Snapshot_Keeps_Tamper_Verdict_For_A_Break_In_The_Retained_Prefix_Of_A_Rolled_Back_File()
    {
        var (ledgerDir, newest, lines) = await FixedNameLedgerAsync("prefix-break-ledger", 3);
        string forged = lines[1].Replace("\"e1\"", "\"x1\"", StringComparison.Ordinal);
        Assert.NotEqual(lines[1], forged);
        await File.WriteAllTextAsync(newest, lines[0] + "\n" + forged + "\n" + lines[2] + "\n");

        // Only the last batch is rolled back; the forged record stays in the bytes the writer never touches.
        var result = await TamperProofLogChain.VerifyDirectorySnapshotAsync(
            ledgerDir, null, () => File.WriteAllText(newest, lines[0] + "\n" + forged + "\n"), CancellationToken.None);

        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.TamperDetected, result.Status);
        Assert.Equal(1, result.EntriesVerified);
    }

    [Fact]
    public async Task Offline_Snapshot_Honors_A_Cancelled_Token_Even_When_There_Are_No_Ledger_Files()
    {
        string emptyDir = Path.Combine(_tempRoot, "empty-cancel-ledger");
        Directory.CreateDirectory(emptyDir);

        var uncancelled = await TamperProofLogChain.VerifyDirectorySnapshotAsync(emptyDir);
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.VerifiedIntact, uncancelled.Status);
        Assert.Equal(0, uncancelled.EntriesVerified);

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => TamperProofLogChain.VerifyDirectorySnapshotAsync(emptyDir, null, cts.Token));
    }

    [Fact]
    public async Task Offline_Snapshot_Counts_Only_Records_That_Verified()
    {
        var (ledgerDir, newest, lines) = await FixedNameLedgerAsync("count-ledger", 2);
        string forged = lines[1].Replace("\"e1\"", "\"x1\"", StringComparison.Ordinal);
        Assert.NotEqual(lines[1], forged);
        await File.WriteAllTextAsync(newest, lines[0] + "\n" + forged + "\n");

        var result = await TamperProofLogChain.VerifyDirectorySnapshotAsync(ledgerDir);

        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.TamperDetected, result.Status);
        Assert.Equal(1, result.EntriesVerified);
    }

    [Fact]
    public async Task Offline_Ledger_Check_Fails_Closed_On_Unstable_Snapshot_And_On_A_Scan_That_Ignores_The_Budget()
    {
        string ledgerDir = Path.Combine(_tempRoot, "budget-ledger");
        Directory.CreateDirectory(ledgerDir);

        var unstable = BuildOfflineLedgerService(ledgerDir, (_, _, _) => Task.FromResult(
            new TamperProofLogChain.OfflineLedgerSnapshotResult(TamperProofLogChain.OfflineLedgerSnapshotStatus.SnapshotUnstable, 2)));
        var unstableCheck = (await unstable.RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli)).Checks.Single(c => c.Id == "worm.ledger");
        Assert.Equal(DiagnosticStatus.Fail, unstableCheck.Status);
        Assert.Contains("inconclusive", unstableCheck.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("tampered", unstableCheck.Message, StringComparison.OrdinalIgnoreCase);

        // Blocks the calling thread and never looks at the token, like a stalled directory enumeration or stat.
        using var release = new ManualResetEventSlim();
        var stalled = BuildOfflineLedgerService(ledgerDir, (_, _, _) =>
        {
            release.Wait(TimeSpan.FromSeconds(10), CancellationToken.None);
            return Task.FromResult(new TamperProofLogChain.OfflineLedgerSnapshotResult(
                TamperProofLogChain.OfflineLedgerSnapshotStatus.VerifiedIntact, 0));
        });
        var stalledCheck = (await stalled.RunDiagnosticsAsync(DiagnosticsExecutionMode.OfflineCli)).Checks.Single(c => c.Id == "worm.ledger");
        release.Set();
        Assert.Equal(DiagnosticStatus.Fail, stalledCheck.Status);
        Assert.Contains("did not complete", stalledCheck.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{"generatedAtUtc":"2026-01-01T00:00:00Z","engine":"e","summary":{"totalChecks":1,"passedCount":1},"checks":[{"id":"a","message":"m","status":"pass"}]}""", false)]
    [InlineData("""{"overallStatus":"pass","generatedAtUtc":"2026-01-01T00:00:00Z","engine":"e","summary":{"totalChecks":1,"passedCount":1},"checks":[{"id":"a","message":"m"}]}""", false)]
    [InlineData("""{"overallStatus":"pass","generatedAtUtc":"2026-01-01T00:00:00Z","engine":"e","summary":{"totalChecks":1,"passedCount":1},"checks":[{"id":"a","message":"m","status":"pass"}]}""", true)]
    public void Remote_Report_With_An_Omitted_Verdict_Is_Rejected(string json, bool valid)
    {
        var report = JsonSerializer.Deserialize<DiagnosticsReport>(json, WebJsonOptions);
        if (valid)
        {
            Assert.Equal(DiagnosticStatus.Pass, DiagnoseCommand.ValidateRemoteReport(report).OverallStatus);
        }
        else
        {
            Assert.Throws<InvalidDataException>(() => DiagnoseCommand.ValidateRemoteReport(report));
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Diagnose_Rejects_An_Explicitly_Empty_Url_Without_Running_Local_Checks(string url)
    {
        bool ranLocally = false;
        var stderr = new StringWriter();
        int exit = await DiagnoseCommand.RunAsync(
            ["--url", url],
            new StringWriter(),
            stderr,
            localRunner: _ =>
            {
                ranLocally = true;
                return Task.FromResult(new DiagnosticsReport());
            },
            getEnvironmentVariable: _ => "https://siem.example.test");

        Assert.Equal(2, exit);
        Assert.False(ranLocally);
        Assert.Contains("empty", stderr.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Siem:Storage:ClickHouse:Endpoint", "ftp://clickhouse", "clickhouse.connectivity")]
    [InlineData("ConnectionStrings:AppDatabase", "Host=db.invalid;Port=not-a-number;Database=siem;Username=u", "control_plane.postgres")]
    public async Task Local_Diagnostics_Report_Invalid_Settings_As_A_Failed_Check(string key, string value, string checkId)
    {
        var report = await DiagnoseCommand.RunLocalDiagnosticsAsync(
            cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = Path.Combine(_tempRoot, "invalid-settings"),
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_diag_test",
                ["Siem:NtpCheckEnabled"] = "false",
                [key] = value
            }));

        Assert.Equal(DiagnosticStatus.Fail, report.Checks.Single(c => c.Id == checkId).Status);
        Assert.Contains(report.Checks, c => c.Id == "worm.ledger");
    }

    [Fact]
    public async Task Local_Diagnostics_Report_An_Unbindable_ClickHouse_Value_As_A_Failed_Check()
    {
        var report = await DiagnoseCommand.RunLocalDiagnosticsAsync(
            cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = Path.Combine(_tempRoot, "unbindable-clickhouse"),
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_diag_test",
                ["Siem:NtpCheckEnabled"] = "false",
                ["Siem:Storage:ClickHouse:Endpoint"] = "https://clickhouse.invalid:8443",
                ["Siem:Storage:ClickHouse:BatchSize"] = "not-a-number"
            }));

        var check = report.Checks.Single(c => c.Id == "clickhouse.connectivity");
        Assert.Equal(DiagnosticStatus.Fail, check.Status);
        Assert.Contains("configuration invalid", check.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("not-a-number", check.Message, StringComparison.Ordinal);
        Assert.Contains(report.Checks, c => c.Id == "worm.ledger");
    }

    [Theory]
    [InlineData("Siem:SnmpTrap")]
    [InlineData("Siem:Syslog")]
    public async Task Local_Diagnostics_Do_Not_Construct_Listeners_With_Unparseable_Settings(string section)
    {
        var report = await DiagnoseCommand.RunLocalDiagnosticsAsync(
            cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = Path.Combine(_tempRoot, "bad-cidr-" + section.Replace(':', '-')),
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_diag_test",
                ["Siem:NtpCheckEnabled"] = "false",
                [section + ":UdpPort"] = "50162",
                [section + ":TenantSources:0:Cidr"] = "not-a-cidr",
                [section + ":TenantSources:0:TenantId"] = "default"
            }));

        var ports = report.Checks.Single(c => c.Id == "listeners.ports");
        Assert.Equal("offline_cli", ports.Details!["mode"]);
        Assert.Contains(report.Checks, c => c.Id == "worm.ledger");
    }

    [Theory]
    [InlineData("ORDER BY timestamp TTL toDateTime(timestamp) + toIntervalDay(90) SETTINGS index_granularity = 8192", true, 90)]
    [InlineData("ORDER BY timestamp TTL toDateTime(timestamp) + INTERVAL 30 DAY TO VOLUME 'cold', toDateTime(timestamp) + INTERVAL 90 DAY DELETE", true, 90)]
    [InlineData("ORDER BY timestamp TTL `timestamp` + toIntervalDay(90)", true, 90)]
    [InlineData("ORDER BY timestamp TTL ingested_at + INTERVAL 90 DAY DELETE", false, null)]
    [InlineData("ORDER BY timestamp TTL toDateTime(ingested_at) + toIntervalDay(90)", false, null)]
    [InlineData("ORDER BY timestamp TTL Timestamp + toIntervalDay(90)", false, null)]
    [InlineData("ORDER BY t TTL toDateTime(t) + INTERVAL 90 DAY TO DISK 'cold'", true, null)]
    [InlineData("ORDER BY t TTL toDateTime(t) + INTERVAL 7 DAY RECOMPRESS CODEC(ZSTD(9))", true, null)]
    [InlineData("(a String TTL t + INTERVAL 1 DAY, t DateTime) ORDER BY t COMMENT 'TTL 5'", true, null)]
    [InlineData("ORDER BY t TTL t + toIntervalHour(1)", false, null)]
    [InlineData("ORDER BY t TTL t + toIntervalDay(90) WHERE severity = 'DEBUG'", false, null)]
    [InlineData("ORDER BY t TTL t + toIntervalDay(90), t + toIntervalMonth(1)", false, null)]
    [InlineData("ORDER BY timestamp TTL toDateTime(timestamp) + INTERVAL 90 DAY DELETE", true, 90)]
    [InlineData("ORDER BY t TTL toStartOfMonth(t) + toIntervalDay(90)", false, null)]
    [InlineData("ORDER BY t TTL t + toIntervalDay(90) DELETE WHERE severity = 'cold RECOMPRESS CODEC'", false, null)]
    [InlineData("ORDER BY t TTL t + toIntervalDay(90) DELETE WHERE path = 'x TO DISK '", false, null)]
    public void Deletion_Ttl_Is_Told_Apart_From_Move_Rules_And_Unverifiable_Rules(string tail, bool verifiable, int? days)
    {
        Assert.Equal(verifiable, ClickHouseDiagnosticsChecker.TryParseDeleteTtlDays("CREATE TABLE d.x " + tail, out int? actual));
        Assert.Equal(days, actual);
    }

    [Fact]
    public void Deletion_Ttl_Parse_Of_Adversarial_Inputs_Is_Fast_And_Never_Throws()
    {
        string longQuoted = new string('x', 200_000);
        string escapes = string.Concat(Enumerable.Repeat("\\'a", 50_000));
        string[] tails =
        {
            $"ORDER BY t TTL t + toIntervalDay(90) DELETE WHERE severity = '{longQuoted}'",
            $"ORDER BY t TTL t + toIntervalDay(90) DELETE WHERE severity = '{longQuoted} RECOMPRESS CODEC",
            $"ORDER BY t TTL t + toIntervalDay(90) DELETE WHERE s = '{escapes}'",
            "ORDER BY t TTL " + new string(' ', 100_000) + "t + toIntervalDay(90)",
            "ORDER BY t TTL " + string.Concat(Enumerable.Repeat("toDateTime(", 20_000)),
            "ORDER BY t TTL t + toIntervalDay(90) WHERE " + string.Concat(Enumerable.Repeat("'a' ", 50_000)),
        };

        var sw = System.Diagnostics.Stopwatch.StartNew();
        foreach (string tail in tails)
        {
            bool verifiable = ClickHouseDiagnosticsChecker.TryParseDeleteTtlDays("CREATE TABLE d.x " + tail, out int? days);
            Assert.False(verifiable && days.HasValue);
        }

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"adversarial TTL parse took {sw.Elapsed}");
    }

    [Fact]
    public void Deletion_Ttl_Regex_Timeout_Is_Unverifiable_Not_An_Exception()
    {
        bool verifiable = ClickHouseDiagnosticsChecker.TryParseDeleteTtlDays(
            "CREATE TABLE d.x ORDER BY t TTL timestamp + toIntervalDay(90)",
            out int? days,
            _ => throw new RegexMatchTimeoutException());

        Assert.False(verifiable);
        Assert.Null(days);
    }

    [Theory]
    [InlineData(90, "TO VOLUME 'cold'", DiagnosticStatus.Fail)]
    [InlineData(0, "TO VOLUME 'cold'", DiagnosticStatus.Pass)]
    [InlineData(0, "DELETE WHERE severity = 'DEBUG'", DiagnosticStatus.Fail)]
    public async Task ClickHouse_Ttl_Check_Counts_Only_Deletion_Rules(int retentionDays, string action, string expected)
    {
        string row = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["name"] = "tum_security_logs",
            ["create_table_query"] = $"CREATE TABLE d.tum_security_logs ORDER BY timestamp TTL toDateTime(timestamp) + toIntervalDay(90) {action}"
        });
        var handler = new StubHttpHandler(request =>
        {
            string sql = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            return TextResponse(sql.Contains("system.tables", StringComparison.Ordinal) ? row + "\n" : "1\n");
        });
        var options = new ClickHouseStorageOptions { Endpoint = "http://127.0.0.1:8123", RetentionDays = retentionDays };

        var checks = await new ClickHouseDiagnosticsChecker(options, new DiagnosticsOptions(), () => new HttpClient(handler))
            .RunAsync(CancellationToken.None);

        Assert.Equal(expected, checks.Single(c => c.Id == "clickhouse.ttl").Status);
    }

    [Theory]
    [InlineData("1.3.6.1.5.5.7.3.1", true)]
    [InlineData(null, true)]
    [InlineData("1.3.6.1.5.5.7.3.2", false)]
    public async Task Https_Certificate_And_Custom_Ca_Pinning_Require_The_Server_Auth_Purpose(string? eku, bool accepted)
    {
        using var ca = new TestCa("Purpose CA");
        string caPath = WriteFile("purpose-ca.pem", ca.ExportPem());
        using var cert = ca.IssueServerCert("siem.purpose.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["siem.purpose.local"], eku: eku);
        string certPath = WriteFile("purpose.pem", cert.ExportCertificatePem());
        string keyPath = WriteFile("purpose.key", cert.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem());

        var checks = await new TlsCertificateDiagnosticsChecker(
            new DiagnosticsOptions { ExpectedHostName = "siem.purpose.local", CustomCaBundlePath = caPath },
            new SiemServerOptions(),
            httpListenerInfo: new StubHttpListenerInfo(certs: [new ConfiguredTlsCertificateInfo("default", certPath, keyPath, null, null)]))
            .RunAsync(CancellationToken.None);
        Assert.Equal(accepted ? DiagnosticStatus.Pass : DiagnosticStatus.Fail, checks.Single(c => c.Id == "tls.https").Status);

        using var root = X509Certificate2.CreateFromPem(ca.ExportPem());
        Assert.Equal(accepted, DiagnoseCommand.ValidateServerCertificate(
            cert, null, System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors, [root], null));
    }

    [Fact]
    public async Task Syslog_Tls_Uses_Server_Trust_Bundle_Listener_Key_Rules_And_A_Local_Crl_File()
    {
        using var serverCa = new TestCa("Syslog Server CA");
        using var senderCa = new TestCa("Syslog Sender CA");
        string serverCaPath = WriteFile("syslog-server-ca.pem", serverCa.ExportPem());
        string senderCaPath = WriteFile("syslog-sender-ca.pem", senderCa.ExportPem());
        using var cert = serverCa.IssueServerCert("siem.syslog.local", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), ["siem.syslog.local"]);
        string certPath = WriteFile("syslog-server.pem", cert.ExportCertificatePem());
        using RSA key = cert.GetRSAPrivateKey()!;
        string keyPath = WriteFile("syslog.key", key.ExportPkcs8PrivateKeyPem());
        string encryptedKeyPath = WriteFile("syslog-encrypted.key", new string(PemEncoding.Write(
            "ENCRYPTED PRIVATE KEY",
            key.ExportEncryptedPkcs8PrivateKey("key-pw", new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000)))));

        async Task<IReadOnlyList<DiagnosticCheckResult>> Run(string key, string? password, string? crl = null)
            => await new TlsCertificateDiagnosticsChecker(
                new DiagnosticsOptions { ExpectedHostName = "siem.syslog.local", CustomCaBundlePath = serverCaPath },
                new SiemServerOptions(),
                syslogOptions: new SyslogListenerOptions
                {
                    TlsPort = 6514,
                    TlsCertificatePath = certPath,
                    TlsCertificateKeyPath = key,
                    TlsCertificatePassword = password,
                    TlsClientCaPath = senderCaPath,
                    TlsClientCrlPath = crl
                },
                crlHttpClientFactory: () => new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(senderCa.CreateCrl(DateTimeOffset.UtcNow.AddHours(72)))
                }))).RunAsync(CancellationToken.None);

        // Server certificate and sender CA differ; an unused password does not break an unencrypted key.
        var good = await Run(keyPath, "unused-password");
        Assert.Equal(DiagnosticStatus.Pass, good.Single(c => c.Id == "tls.syslog").Status);

        // The listener cannot load an encrypted PEM key even with the right password.
        var encrypted = await Run(encryptedKeyPath, "key-pw");
        Assert.Equal(DiagnosticStatus.Fail, encrypted.Single(c => c.Id == "tls.syslog").Status);

        var urlCrl = await Run(keyPath, null, "https://crl.example.test/sender.crl");
        var crlCheck = urlCrl.Single(c => c.Id == "tls.crl");
        Assert.Equal(DiagnosticStatus.Fail, crlCheck.Status);
        Assert.Contains("local file", crlCheck.Message, StringComparison.Ordinal);
    }

    private static ApplianceDiagnosticsService BuildOfflineLedgerService(
        string ledgerDir,
        Func<string, byte[]?, CancellationToken, Task<TamperProofLogChain.OfflineLedgerSnapshotResult>> verifier)
        => new(
            () => new CountingVerifyStorage(intact: true),
            new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5)),
            new TumLogOptions { StorageDirectory = ledgerDir },
            Options.Create(new SiemServerOptions { StorageDirectory = ledgerDir, NtpServerHost = string.Empty }),
            Options.Create(new ClickHouseStorageOptions()),
            Options.Create(new DiagnosticsOptions { LedgerVerifyWaitMs = 200 }),
            new ConfigurationBuilder().Build(),
            new StubHttpClientFactory())
        {
            OfflineSnapshotVerifier = verifier
        };

    private sealed class StubHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new();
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

    private sealed class StubServer(IFeatureCollection features) : IServer
    {
        public IFeatureCollection Features { get; } = features;
        public Task StartAsync<TContext>(IHttpApplication<TContext> application, CancellationToken cancellationToken) where TContext : notnull => Task.CompletedTask;
        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public void Dispose() { }
    }

    private sealed class FakeSntpServer : IDisposable
    {
        private readonly UdpClient _udp = new(new IPEndPoint(IPAddress.Loopback, 0));
        public int Port => ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;

        public Task ServeOnceAsync(TimeSpan offset, byte stratum = 1, byte leap = 0) => Task.Run(async () =>
        {
            // Bounded: a probe that never sends must fail its own assertion, not hang the test run.
            using var receiveTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            UdpReceiveResult req;
            try
            {
                req = await _udp.ReceiveAsync(receiveTimeout.Token);
            }
            catch (OperationCanceledException)
            {
                return;
            }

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

        public X509Certificate2 IssueServerCert(
            string cn,
            DateTimeOffset notBefore,
            DateTimeOffset notAfter,
            IEnumerable<string> dnsSans,
            IEnumerable<IPAddress>? ipSans = null,
            string? eku = "1.3.6.1.5.5.7.3.1")
        {
            using var leafKey = RSA.Create(2048);
            var req = new CertificateRequest($"CN={cn}", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            if (eku != null)
            {
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(eku) }, false));
            }

            var san = new SubjectAlternativeNameBuilder();
            foreach (string dns in dnsSans)
            {
                san.AddDnsName(dns);
            }
            if (ipSans != null)
            {
                foreach (var ip in ipSans)
                {
                    san.AddIpAddress(ip);
                }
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
