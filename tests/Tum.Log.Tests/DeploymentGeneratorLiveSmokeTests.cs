// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Live smoke verification for the Deployment Generator:
/// 1. Exercises POST /api/deployment/generate and /api/deployment/download over a live HTTP server for all tiers
///    plus negative/boundary validation checks.
/// 2. Extracts generated Docker Compose bundles to disk and validates them with real <c>docker compose config</c>
///    when Docker Compose CLI is installed (CI and local dev hosts).
/// 3. Executes generated <c>init-clickhouse.sql</c> against a live ClickHouse server when
///    <c>TUM_TEST_CLICKHOUSE_ENDPOINT</c> is configured (CI job "ClickHouse Integration").
/// </summary>
public sealed class DeploymentGeneratorLiveSmokeTests : IAsyncLifetime
{
    private readonly string _storageDir = Path.Combine(Path.GetTempPath(), "deploy_smoke_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private HttpClient? _adminClient;
    private HttpClient? _anonClient;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_storageDir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:AppDatabase"] = "",
            ["Siem:Storage:ClickHouse:Endpoint"] = "",
            ["Siem:StorageDirectory"] = _storageDir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_deploy_smoke",
            ["Auth:SigningKey"] = "deploy-smoke-test-signing-key-32-bytes-minimum!!",
            ["Auth:AdminPassword"] = "DeploySmokeAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(DeploymentController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        var baseUri = new Uri(_app.Urls.First());
        _anonClient = new HttpClient { BaseAddress = baseUri };
        _adminClient = new HttpClient { BaseAddress = baseUri };

        var login = await (await _adminClient.PostAsJsonAsync(
                "/api/auth/login",
                new LoginRequest { Username = "admin", Password = "DeploySmokeAdmin!2026" }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        Assert.NotNull(login);
        Assert.False(string.IsNullOrWhiteSpace(login!.Token));
        _adminClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.Token);
    }

    public async Task DisposeAsync()
    {
        _adminClient?.Dispose();
        _anonClient?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_storageDir, recursive: true); } catch { }
    }

    [Fact]
    public async Task Deployment_Api_Enforces_Auth_And_Rejects_Invalid_Input_Boundaries()
    {
        // Unauthenticated requests must fail closed with 401
        var unauth = await _anonClient!.GetAsync("/api/deployment/presets");
        Assert.Equal(HttpStatusCode.Unauthorized, unauth.StatusCode);

        // Domain YAML/shell injection attempt rejected
        var badDomain = await _adminClient!.PostAsJsonAsync("/api/deployment/generate", new DeploymentConfigDto
        {
            Tier = ArchitectureTier.SingleNodeLab,
            DomainName = "siem.local\n  privileged: true"
        });
        Assert.True(
            badDomain.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.InternalServerError,
            $"Expected error status for injected domain, got {badDomain.StatusCode}");

        // Out-of-range port rejected
        var badPort = await _adminClient!.PostAsJsonAsync("/api/deployment/generate", new DeploymentConfigDto
        {
            Tier = ArchitectureTier.SingleNodeLab,
            DomainName = "siem.lab.local",
            HttpPort = 70000
        });
        Assert.True(
            badPort.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.InternalServerError,
            $"Expected error status for out-of-range port, got {badPort.StatusCode}");
    }

    [Theory]
    [InlineData(ArchitectureTier.SingleNodeLab, "docker-compose.yml")]
    [InlineData(ArchitectureTier.EnterpriseCluster, "docker-compose.enterprise.yml")]
    public async Task Generated_Compose_Zip_Passes_Real_Docker_Compose_Config_Validation(ArchitectureTier tier, string composeFileName)
    {
        // Download real ZIP from live HTTP endpoint
        var downloadResponse = await _adminClient!.PostAsJsonAsync("/api/deployment/download", new DeploymentConfigDto
        {
            Tier = tier,
            DomainName = "siem-smoke.example.internal",
            HttpPort = 15200,
            SyslogUdpPort = 15514,
            SyslogTcpPort = 15515,
            WormRetentionDays = 90,
            TimeZone = "UTC",
            NtpServerHost = "pool.ntp.org",
            ClickHousePassword = "SmokeClickHousePassword2026"
        });
        Assert.Equal(HttpStatusCode.OK, downloadResponse.StatusCode);
        byte[] zipBytes = await downloadResponse.Content.ReadAsByteArrayAsync();
        Assert.NotEmpty(zipBytes);

        string extractDir = Path.Combine(Path.GetTempPath(), "compose_validate_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(extractDir);
        try
        {
            string extractRoot = Path.GetFullPath(extractDir);
            string extractRootWithSep = extractRoot.EndsWith(Path.DirectorySeparatorChar)
                ? extractRoot
                : extractRoot + Path.DirectorySeparatorChar;
            using (var ms = new MemoryStream(zipBytes))
            using (var archive = new ZipArchive(ms, ZipArchiveMode.Read))
            {
                foreach (var entry in archive.Entries)
                {
                    if (string.IsNullOrEmpty(entry.Name))
                    {
                        continue;
                    }

                    string targetPath = Path.GetFullPath(Path.Combine(extractRoot, entry.FullName));
                    if (!targetPath.StartsWith(extractRootWithSep, StringComparison.Ordinal))
                    {
                        throw new InvalidOperationException($"Archive entry '{entry.FullName}' escapes extraction root.");
                    }

                    string? parent = Path.GetDirectoryName(targetPath);
                    if (!string.IsNullOrEmpty(parent))
                    {
                        Directory.CreateDirectory(parent);
                    }

                    using var src = entry.Open();
                    using var dst = File.Create(targetPath);
                    await src.CopyToAsync(dst);
                }
            }

            // Create local bind-mount directory referenced by generated compose files
            Directory.CreateDirectory(Path.Combine(extractDir, "rules"));
            string composePath = Path.Combine(extractDir, composeFileName);
            Assert.True(File.Exists(composePath), $"Expected generated {composeFileName} in ZIP archive.");

            // Validate using real `docker compose config -q` (client-side schema & interpolation validation; never starts containers)
            if (TryFindDockerCompose(out string? executable, out string prefixArgs))
            {
                string args = $"{prefixArgs} --project-name tum_smoke_cfg_{Guid.NewGuid().ToString("N")[..8]} -f \"{composePath}\" config -q".Trim();
                var (exitCode, stdout, stderr) = await RunProcessAsync(executable!, args, extractDir);
                Assert.True(
                    exitCode == 0,
                    $"docker compose config failed for {tier} ({composeFileName}) with exit code {exitCode}.\nSTDOUT: {stdout}\nSTDERR: {stderr}");
            }
            else if (string.Equals(Environment.GetEnvironmentVariable("CI"), "true", StringComparison.OrdinalIgnoreCase))
            {
                Assert.Fail("CI runner is expected to have 'docker compose' available to validate generated compose bundles.");
            }
        }
        finally
        {
            try { Directory.Delete(extractDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task Generated_NationalFlashCrowd_Bundle_Produces_Valid_Json_And_Helm_Manifests()
    {
        var response = await _adminClient!.PostAsJsonAsync("/api/deployment/generate", new DeploymentConfigDto
        {
            Tier = ArchitectureTier.NationalFlashCrowd,
            DomainName = "siem-national.example.internal",
            ReplicaCount = 6,
            StorageSizeGb = 200,
            EnableSmartSamplingSurge = true,
            ClickHousePassword = "NationalClickHousePass2026"
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var bundle = await response.Content.ReadFromJsonAsync<DeploymentBundleResponse>();
        Assert.NotNull(bundle);
        var surgeJsonFile = Assert.Single(bundle!.Files, f => f.Path == "surge-governor.json");
        using var doc = JsonDocument.Parse(surgeJsonFile.Content);
        Assert.True(doc.RootElement.GetProperty("surgeGovernor").GetProperty("enabled").GetBoolean());

        var helmValues = Assert.Single(bundle.Files, f => f.Path == "helm-values.yaml");
        Assert.Contains("siem-national.example.internal", helmValues.Content, StringComparison.Ordinal);
        Assert.Contains("replicaCount: 6", helmValues.Content, StringComparison.Ordinal);

        var keda = Assert.Single(bundle.Files, f => f.Path == "keda-autoscaler.yaml");
        Assert.Contains("kind: ScaledObject", keda.Content, StringComparison.Ordinal);
    }

    private static bool TryFindDockerCompose(out string? executable, out string prefixArgs)
    {
        executable = null;
        prefixArgs = string.Empty;
        try
        {
            var psi = new ProcessStartInfo("docker", "compose version")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            // A cold CLI plugin start on a runner busy with the test suite and coverage can take well over 5 s.
            if (p != null && p.WaitForExit(60_000) && p.ExitCode == 0)
            {
                executable = "docker";
                prefixArgs = "compose";
                return true;
            }
        }
        catch
        {
            // docker not installed in environment
        }

        return false;
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunProcessAsync(
        string fileName,
        string arguments,
        string workingDirectory)
    {
        var psi = new ProcessStartInfo(fileName, arguments)
        {
            WorkingDirectory = workingDirectory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var process = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {fileName}");
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return (process.ExitCode, await stdoutTask, await stderrTask);
    }
}

/// <summary>
/// Live ClickHouse validation of the DDL generated by <see cref="DeploymentGeneratorService"/>
/// (CI job "ClickHouse Integration"). Runs when <c>TUM_TEST_CLICKHOUSE_ENDPOINT</c> is set; otherwise returns immediately.
/// </summary>
[Trait("Category", "ClickHouseIntegration")]
public sealed class DeploymentGeneratorClickHouseLiveTests : IAsyncLifetime
{
    private static readonly string? Endpoint = Environment.GetEnvironmentVariable("TUM_TEST_CLICKHOUSE_ENDPOINT");
    private readonly string _database = "tum_deploy_it_" + Guid.NewGuid().ToString("N")[..10];
    private static bool Enabled => !string.IsNullOrWhiteSpace(Endpoint);

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        if (!Enabled) return;
        using var http = new HttpClient();
        await http.PostAsync(
            Endpoint!.TrimEnd('/') + "/",
            new StringContent($"DROP DATABASE IF EXISTS {_database}", Encoding.UTF8, "text/plain"));
    }

    [Theory]
    [InlineData(ArchitectureTier.SingleNodeLab)]
    [InlineData(ArchitectureTier.EnterpriseCluster)]
    public async Task Generated_Init_ClickHouse_Sql_Executes_Cleanly_On_Live_ClickHouse(ArchitectureTier tier)
    {
        if (!Enabled) return;

        var service = new DeploymentGeneratorService();
        var bundle = service.GenerateBundle(new DeploymentConfigDto
        {
            Tier = tier,
            DomainName = "siem-ch-ddl.example.internal",
            ClickHousePassword = "LiveDdlTestPassword2026"
        });
        var sqlFile = Assert.Single(bundle.Files, f => f.Path == "init-clickhouse.sql");

        // Scope generated DDL to an isolated throwaway database so tests never touch shared state.
        string scopedSql = sqlFile.Content.Replace("tum_siem", _database, StringComparison.Ordinal);
        string[] statements = scopedSql
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(s => string.Join('\n', s.Split('\n').Where(line => !line.TrimStart().StartsWith("--", StringComparison.Ordinal))).Trim())
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .ToArray();

        Assert.True(statements.Length >= 2, "Expected CREATE DATABASE and CREATE TABLE statements in init-clickhouse.sql.");

        using var http = new HttpClient();
        foreach (string stmt in statements)
        {
            var resp = await http.PostAsync(Endpoint!.TrimEnd('/') + "/", new StringContent(stmt, Encoding.UTF8, "text/plain"));
            string body = await resp.Content.ReadAsStringAsync();
            Assert.True(resp.IsSuccessStatusCode, $"ClickHouse rejected generated DDL statement:\n{stmt}\nResponse ({resp.StatusCode}): {body}");
        }

        var showResp = await http.PostAsync(
            Endpoint!.TrimEnd('/') + "/",
            new StringContent($"SHOW CREATE TABLE {_database}.tum_events", Encoding.UTF8, "text/plain"));
        string schema = await showResp.Content.ReadAsStringAsync();
        Assert.True(showResp.IsSuccessStatusCode, schema);
        Assert.Contains("ReplacingMergeTree", schema, StringComparison.Ordinal);
    }
}
