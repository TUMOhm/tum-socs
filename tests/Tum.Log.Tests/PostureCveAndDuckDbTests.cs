// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Tum.Log.Tests.Harnesses;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;
using Xunit.Abstractions;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Infrastructure.Ingestion;

namespace Tum.Log.Tests;

public sealed partial class PostureCveAndDuckDbTests
{
    [GeneratedRegex("^[0-9a-f]{64}$")]
    private static partial Regex Sha256HexPattern();
    private readonly ITestOutputHelper _output;

    public PostureCveAndDuckDbTests(ITestOutputHelper output)
    {
        _output = output;
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;

        public HttpRequestMessage? LastRequest { get; private set; }
        public string? LastRequestBody { get; private set; }

        public StubHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
        {
            _handler = handler;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequest = request;
            if (request.Content != null)
            {
                LastRequestBody = await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            }

            return await _handler(request, cancellationToken).ConfigureAwait(false);
        }
    }

    [Fact]
    public void EvaluateScaBaseline_AllEightControlsPass_WhenRuntimeConfigIsHardened()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "tum_sca_pass_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var tumOptions = new TumLogOptions
            {
                Environment = "Production",
                WormRetentionDays = 90,
                EnableMerkleChaining = true,
                EnableAutoPiiMasking = true,
                EnableThreatDetection = true,
                DefenseMode = ThreatDefenseMode.AuditOnly,
                StorageDirectory = tempDir,
                NtpServerHost = "time.navy.mi.th"
            };

            var siemOptions = new SiemServerOptions
            {
                Environment = "Production",
                AlertRiskThreshold = 70.0,
                CorsOrigins = new[] { "https://siem.example.co.th" }
            };

            string dummyCertPath = Path.Combine(tempDir, "tum-siem-server.pem");
            File.WriteAllText(dummyCertPath, "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----");

            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Auth:SigningKey"] = "9f82b7e1c4a0d5f631829b4a7e1c2f3d4e5a6b7c8d9e0f1a",
                    ["ASPNETCORE_URLS"] = "https://+:5200",
                    ["Kestrel:Certificates:Default:Path"] = dummyCertPath,
                    ["ConnectionStrings:AppDatabase"] = "Host=tum-app-db;Port=5432;Database=tum_siem_app;Username=tum_app;Password=test;SSL Mode=VerifyFull;Root Certificate=/app/certs/root-ca.pem"
                })
                .Build();

            using var httpClient = new HttpClient(new StubHttpMessageHandler((_, _) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))));
            var governor = new SmartSamplingGovernor();

            var service = new PostureAndCveService(
                tumOptions,
                siemOptions,
                config,
                httpClient,
                governor,
                environmentReader: _ => null);

            var report = service.EvaluateScaBaseline();

            Assert.Equal(9, report.TotalControls);
            Assert.Equal(9, report.PassedCount);
            Assert.Equal(0, report.WarningCount);
            Assert.Equal(0, report.FailedCount);
            Assert.Equal(100.0, report.ComplianceScorePercent);
            Assert.Equal(ScaControlStatus.Pass, report.OverallStatus);

            var controlIds = report.Controls.Select(c => c.ControlId).ToHashSet(StringComparer.Ordinal);
            Assert.Contains("CCA-26-WORM", controlIds);
            Assert.Contains("PDPA-PII", controlIds);
            Assert.Contains("SIEM-THREAT", controlIds);
            Assert.Contains("AUTH-SECRET", controlIds);
            Assert.Contains("CORS-ORIGIN", controlIds);
            Assert.Contains("STORAGE-DIR", controlIds);
            Assert.Contains("NTP-SYNC", controlIds);
            Assert.Contains("SAMPLE-GUARD", controlIds);
            Assert.Contains("TLS-TRANSPORT", controlIds);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }
    }

    [Fact]
    public void EvaluateScaBaseline_ReportsTruthfulFailuresAndWarnings_WhenMisconfigured()
    {
        string missingDir = Path.Combine(Path.GetTempPath(), "tum_sca_missing_" + Guid.NewGuid().ToString("N"));

        var tumOptions = new TumLogOptions
        {
            WormRetentionDays = 30,
            EnableMerkleChaining = false,
            EnableAutoPiiMasking = false,
            EnableThreatDetection = false,
            StorageDirectory = missingDir,
            NtpServerHost = ""
        };

        var siemOptions = new SiemServerOptions
        {
            AlertRiskThreshold = 99.0,
            CorsOrigins = new[] { "*" }
        };

        var emptyConfig = new ConfigurationBuilder().Build();
        using var httpClient = new HttpClient(new StubHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))));

        var service = new PostureAndCveService(
            tumOptions,
            siemOptions,
            emptyConfig,
            httpClient,
            environmentReader: _ => null);

        var report = service.EvaluateScaBaseline();

        Assert.Equal(9, report.TotalControls);
        Assert.Equal(0, report.PassedCount);
        Assert.Equal(1, report.WarningCount); // SAMPLE-GUARD at 99.0 -> Warning
        Assert.Equal(8, report.FailedCount);  // Includes TLS-TRANSPORT Fail in Production without HTTPS
        Assert.Equal(ScaControlStatus.Fail, report.OverallStatus);

        Assert.Equal(ScaControlStatus.Fail, report.Controls.Single(c => c.ControlId == "CCA-26-WORM").Status);
        Assert.Equal(ScaControlStatus.Fail, report.Controls.Single(c => c.ControlId == "PDPA-PII").Status);
        Assert.Equal(ScaControlStatus.Fail, report.Controls.Single(c => c.ControlId == "SIEM-THREAT").Status);
        Assert.Equal(ScaControlStatus.Fail, report.Controls.Single(c => c.ControlId == "AUTH-SECRET").Status);
        Assert.Equal(ScaControlStatus.Fail, report.Controls.Single(c => c.ControlId == "CORS-ORIGIN").Status);
        Assert.Equal(ScaControlStatus.Fail, report.Controls.Single(c => c.ControlId == "STORAGE-DIR").Status);
        Assert.Equal(ScaControlStatus.Fail, report.Controls.Single(c => c.ControlId == "NTP-SYNC").Status);
        Assert.Equal(ScaControlStatus.Warning, report.Controls.Single(c => c.ControlId == "SAMPLE-GUARD").Status);
        Assert.Equal(ScaControlStatus.Fail, report.Controls.Single(c => c.ControlId == "TLS-TRANSPORT").Status);
    }

    [Fact]
    public async Task ScanPackagesForCvesAsync_QueriesPinnedOsvBatchEndpoint_AndMapsVulnerabilities()
    {
        const string osvJson = """
        {
          "results": [
            {
              "vulns": [
                {
                  "id": "GHSA-jf85-cpcp-j695",
                  "aliases": ["CVE-2019-10744"],
                  "summary": "Prototype Pollution in lodash",
                  "published": "2019-07-26T00:00:00Z",
                  "modified": "2024-01-15T12:00:00Z",
                  "severity": [
                    { "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }
                  ],
                  "database_specific": {
                    "severity": "CRITICAL"
                  }
                }
              ]
            },
            {}
          ]
        }
        """;

        var handler = new StubHttpMessageHandler((req, _) =>
        {
            var resp = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(osvJson, Encoding.UTF8, "application/json")
            };
            return Task.FromResult(resp);
        });

        using var httpClient = new HttpClient(handler);
        var service = new PostureAndCveService(
            new TumLogOptions(),
            new SiemServerOptions(),
            new ConfigurationBuilder().Build(),
            httpClient);

        var scanResult = await service.ScanPackagesForCvesAsync(new CveScanRequest
        {
            Packages = new List<PackageCoordinate>
            {
                new() { Ecosystem = "npm", Name = "lodash", Version = "4.17.11" },
                new() { Ecosystem = "NuGet", Name = "Newtonsoft.Json", Version = "13.0.3" }
            }
        });

        Assert.NotNull(handler.LastRequest);
        Assert.Equal(HttpMethod.Post, handler.LastRequest!.Method);
        Assert.Equal(PostureAndCveService.OsvBatchEndpointUrl, handler.LastRequest.RequestUri?.ToString());
        Assert.Contains("\"lodash\"", handler.LastRequestBody);
        Assert.Contains("\"Newtonsoft.Json\"", handler.LastRequestBody);

        Assert.Equal(PostureAndCveService.OsvBatchEndpointUrl, scanResult.DataSource);
        Assert.Equal(2, scanResult.TotalPackagesScanned);
        Assert.Equal(1, scanResult.VulnerablePackagesCount);
        Assert.Equal(1, scanResult.TotalVulnerabilitiesFound);

        var lodashResult = scanResult.Results[0];
        Assert.Equal(1, lodashResult.VulnerabilityCount);
        Assert.Equal("GHSA-jf85-cpcp-j695", lodashResult.Vulnerabilities[0].Id);
        Assert.Contains("CVE-2019-10744", lodashResult.Vulnerabilities[0].Aliases);
        Assert.Equal("CRITICAL", lodashResult.Vulnerabilities[0].Severity);
        Assert.Equal("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", lodashResult.Vulnerabilities[0].CvssScore);

        var newtonsoftResult = scanResult.Results[1];
        Assert.Equal(0, newtonsoftResult.VulnerabilityCount);
        Assert.Empty(newtonsoftResult.Vulnerabilities);
    }

    [Fact]
    public async Task ScanPackagesForCvesAsync_EnforcesBatchLimitAndValidation()
    {
        using var httpClient = new HttpClient(new StubHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))));
        var service = new PostureAndCveService(
            new TumLogOptions(),
            new SiemServerOptions(),
            new ConfigurationBuilder().Build(),
            httpClient);

        // Empty package list -> validation exception
        await Assert.ThrowsAsync<CveScanValidationException>(() =>
            service.ScanPackagesForCvesAsync(new CveScanRequest { Packages = new List<PackageCoordinate>() }));

        // > 100 packages -> validation exception
        var oversized = Enumerable.Range(1, 101)
            .Select(i => new PackageCoordinate { Ecosystem = "NuGet", Name = $"Pkg.{i}", Version = "1.0.0" })
            .ToList();
        await Assert.ThrowsAsync<CveScanValidationException>(() =>
            service.ScanPackagesForCvesAsync(new CveScanRequest { Packages = oversized }));
    }

    [Fact]
    public async Task PostureController_FailsClosedWith503OsvUnavailable_AndEnforcesAuthorizeAttribute()
    {
        // Verify [Authorize] attribute on PostureController
        Assert.NotNull(typeof(PostureController).GetCustomAttribute<AuthorizeAttribute>());

        // Simulate unreachable OSV.dev network error
        var networkFailHandler = new StubHttpMessageHandler((_, _) =>
            throw new HttpRequestException("Simulated DNS/network unreachable"));

        using var httpClient = new HttpClient(networkFailHandler);
        var service = new PostureAndCveService(
            new TumLogOptions(),
            new SiemServerOptions(),
            new ConfigurationBuilder().Build(),
            httpClient);

        var controller = new PostureController(service);

        var actionResult = await controller.ScanPackagesForCves(
            new CveScanRequest
            {
                Packages = new List<PackageCoordinate>
                {
                    new() { Ecosystem = "NuGet", Name = "DuckDB.NET.Data.Full", Version = "1.5.6.1" }
                }
            },
            CancellationToken.None);

        var objectResult = Assert.IsType<ObjectResult>(actionResult);
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, objectResult.StatusCode);

        var problem = Assert.IsType<ProblemDetails>(objectResult.Value);
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, problem.Status);
        Assert.True(problem.Extensions.TryGetValue("errorCode", out object? code));
        Assert.Equal("OSV_UNAVAILABLE", code?.ToString());

        // Also verify GET /api/posture/sca returns 200 OK with ScaBaselineReport (9 controls including TLS-TRANSPORT)
        var scaResult = Assert.IsType<OkObjectResult>(controller.GetScaBaseline());
        var scaReport = Assert.IsType<ScaBaselineReport>(scaResult.Value);
        Assert.Equal(9, scaReport.TotalControls);
    }

    [Fact]
    public async Task ScanPackagesForCvesAsync_FailsClosedOnTimeout()
    {
        var slowHandler = new StubHttpMessageHandler(async (_, ct) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(5), ct);
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        using var httpClient = new HttpClient(slowHandler);
        var service = new PostureAndCveService(
            new TumLogOptions(),
            new SiemServerOptions(),
            new ConfigurationBuilder().Build(),
            httpClient,
            osvTimeout: TimeSpan.FromMilliseconds(100));

        var ex = await Assert.ThrowsAsync<OsvUpstreamUnavailableException>(() =>
            service.ScanPackagesForCvesAsync(new CveScanRequest
            {
                Packages = new List<PackageCoordinate>
                {
                    new() { Ecosystem = "npm", Name = "react", Version = "19.0.0" }
                }
            }));

        Assert.Equal("OSV_UNAVAILABLE", ex.ErrorCode);
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, ex.StatusCode);
    }

    [Fact]
    public async Task DiskFlushedSoakBenchmark_SmokeRun_ProducesValidEivsMetrics()
    {
        int warmUpMs = ReadEnvInt("TUM_SOAK_WARMUP_MS", 1000);
        int sampleCount = ReadEnvInt("TUM_SOAK_SAMPLES", 10);
        int sampleWindowMs = ReadEnvInt("TUM_SOAK_WINDOW_MS", 200);

        var runner = new DiskFlushedSoakBenchmarkRunner();
        var report = await runner.RunAsync(new DiskFlushedSoakBenchmarkConfig
        {
            WarmUpDurationMs = warmUpMs,
            SampleCount = sampleCount,
            SampleWindowMs = sampleWindowMs,
            UseFullLogEnginePipeline = true,
            VerifyChainAfterRun = true
        });

        Assert.True(report.Hardware.PersistentDiskFlushEnabled);
        Assert.False(string.IsNullOrWhiteSpace(report.Hardware.CpuModel));
        Assert.True(report.Hardware.LogicalCoreCount > 0);
        Assert.False(string.IsNullOrWhiteSpace(report.Hardware.OsDescription));
        Assert.False(string.IsNullOrWhiteSpace(report.Hardware.DotNetRuntime));
        Assert.Equal(sampleCount, report.SampleCount);
        Assert.Equal(sampleCount, report.Samples.Count);
        Assert.True(report.TotalMeasuredEvents > 0);
        Assert.True(report.TotalLedgerBytesOnDisk > 0);
        Assert.True(report.ChainIntegrityVerified);
        Assert.True(report.SustainedEpsMean > 0.0);
        Assert.True(report.SampleVariance >= 0.0);
        Assert.True(report.Ci95LowerEps <= report.SustainedEpsMean);
        Assert.True(report.Ci95UpperEps >= report.SustainedEpsMean);
        Assert.True(report.LatencyP50Ms > 0.0);
        Assert.True(report.LatencyP50Ms <= report.LatencyP90Ms);
        Assert.True(report.LatencyP90Ms <= report.LatencyP99Ms);
        Assert.Matches(Sha256HexPattern(), report.ReportSha256Digest);

        string? artifactPath = Environment.GetEnvironmentVariable("TUM_SOAK_REPORT_OUT");
        if (!string.IsNullOrWhiteSpace(artifactPath))
        {
            string fileSha256 = DiskFlushedSoakBenchmarkRunner.WriteReportArtifact(report, artifactPath);
            Assert.Matches(Sha256HexPattern(), fileSha256);
            _output.WriteLine($"[EI-VS BENCHMARK] Artifact written: {artifactPath} (SHA-256: {fileSha256})");
        }

        _output.WriteLine($"[EI-VS DISK-FLUSHED WORM SOAK] CPU={report.Hardware.CpuModel} ({report.Hardware.LogicalCoreCount} logical cores), RAM={report.Hardware.TotalPhysicalRamGiB} GiB, FS={report.Hardware.FilesystemType}");
        _output.WriteLine($"[EI-VS DISK-FLUSHED WORM SOAK] Flush={report.Hardware.DiskFlushSemantics}");
        _output.WriteLine($"[EI-VS DISK-FLUSHED WORM SOAK] WarmUp={report.WarmUpDurationMs}ms ({report.WarmUpEventsWritten} events), Samples=N={report.SampleCount} x {report.SampleWindowMs}ms, Measured={report.TotalMeasuredEvents} events ({report.TotalLedgerBytesOnDisk} bytes)");
        _output.WriteLine($"[EI-VS DISK-FLUSHED WORM SOAK] Sustained EPS Mean={report.SustainedEpsMean:F2} EPS, Variance={report.SampleVariance:F4}, 95% CI=[{report.Ci95LowerEps:F2}, {report.Ci95UpperEps:F2}] EPS");
        _output.WriteLine($"[EI-VS DISK-FLUSHED WORM SOAK] Latency p50={report.LatencyP50Ms:F3}ms, p90={report.LatencyP90Ms:F3}ms, p99={report.LatencyP99Ms:F3}ms, ChainIntact={report.ChainIntegrityVerified}");
        _output.WriteLine($"[EI-VS DISK-FLUSHED WORM SOAK] Canonical Report SHA-256={report.ReportSha256Digest}");
    }

    private static int ReadEnvInt(string name, int fallback)
    {
        string? raw = Environment.GetEnvironmentVariable(name);
        return int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int value) && value > 0
            ? value
            : fallback;
    }
}
