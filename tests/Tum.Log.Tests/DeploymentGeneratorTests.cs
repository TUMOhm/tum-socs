// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.IO.Compression;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Server.Controllers;
using Xunit;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Infrastructure.Operations;

namespace Tum.Trust.Security.Tests;

public class DeploymentGeneratorTests
{
    private readonly DeploymentGeneratorService _service = new();

    [Fact]
    public void GenerateBundle_SingleNodeLab_Should_Generate_Valid_Files()
    {
        var config = new DeploymentConfigDto
        {
            Tier = ArchitectureTier.SingleNodeLab,
            DomainName = "siem.lab.local",
            HttpPort = 5200,
            WormRetentionDays = 90
        };

        var bundle = _service.GenerateBundle(config);

        Assert.Equal(ArchitectureTier.SingleNodeLab, bundle.Tier);
        Assert.NotEmpty(bundle.Files);
        Assert.Contains(bundle.Files, f => f.Path == "docker-compose.yml" && f.Content.Contains("clickhouse/clickhouse-server"));
        Assert.Contains(bundle.Files, f => f.Path == ".env" && f.Content.Contains("WORM_RETENTION_DAYS=90"));
        Assert.Contains(bundle.Files, f => f.Path == "init-clickhouse.sql");
        Assert.Contains(bundle.Files, f => f.Path == "start.sh");
        Assert.NotNull(bundle.Hardware);
        Assert.Equal("5,000 EPS", bundle.Hardware.MaxSustainedEps);
    }

    [Fact]
    public void GenerateBundle_EnterpriseCluster_Should_Include_Redpanda_And_Sysctl()
    {
        var config = new DeploymentConfigDto
        {
            Tier = ArchitectureTier.EnterpriseCluster,
            DomainName = "siem.enterprise.corp",
            EnableRedpandaQueue = true
        };

        var bundle = _service.GenerateBundle(config);

        Assert.Equal(ArchitectureTier.EnterpriseCluster, bundle.Tier);
        Assert.Contains(bundle.Files, f => f.Path == "docker-compose.enterprise.yml" && f.Content.Contains("redpanda"));
        Assert.Contains(bundle.Files, f => f.Path == "sysctl-tuning.conf" && f.Content.Contains("somaxconn"));
        Assert.Equal("50,000 EPS", bundle.Hardware.MaxSustainedEps);
        Assert.Equal("25,000 Concurrent Users", bundle.Hardware.PeakConcurrencyUsers);
    }

    [Fact]
    public void GenerateBundle_NationalFlashCrowd_Should_Include_Helm_And_KEDA_Autoscaler()
    {
        var config = new DeploymentConfigDto
        {
            Tier = ArchitectureTier.NationalFlashCrowd,
            DomainName = "siem.ocsc.go.th",
            ReplicaCount = 6,
            EnableSmartSamplingSurge = true
        };

        var bundle = _service.GenerateBundle(config);

        Assert.Equal(ArchitectureTier.NationalFlashCrowd, bundle.Tier);
        Assert.Contains(bundle.Files, f => f.Path == "helm-values.yaml" && f.Content.Contains("siem.ocsc.go.th"));
        Assert.Contains(bundle.Files, f => f.Path == "keda-autoscaler.yaml" && f.Content.Contains("ScaledObject"));
        Assert.Contains(bundle.Files, f => f.Path == "surge-governor.json" && f.Content.Contains("guaranteedForensicRetention"));
        Assert.Contains(bundle.Files, f => f.Path == "deploy-k8s.sh");
        Assert.Equal("> 150,000 EPS", bundle.Hardware.MaxSustainedEps);
    }

    [Fact]
    public async Task GenerateZipArchiveAsync_Should_Create_Valid_Zip_With_All_Files()
    {
        var config = new DeploymentConfigDto
        {
            Tier = ArchitectureTier.EnterpriseCluster
        };

        byte[] zipBytes = await _service.GenerateZipArchiveAsync(config);
        Assert.NotNull(zipBytes);
        Assert.True(zipBytes.Length > 0);

        using var memoryStream = new MemoryStream(zipBytes);
        using var archive = new ZipArchive(memoryStream, ZipArchiveMode.Read);

        var bundle = _service.GenerateBundle(config);
        Assert.Equal(bundle.Files.Count, archive.Entries.Count);

        foreach (var expectedFile in bundle.Files)
        {
            var entry = archive.GetEntry(expectedFile.Path);
            Assert.NotNull(entry);
        }
    }

    [Fact]
    public void DeploymentController_Should_Return_Bundle_And_Presets()
    {
        var controller = new DeploymentController(_service);

        var result = controller.Generate(new DeploymentConfigDto { Tier = ArchitectureTier.SingleNodeLab });
        var okResult = Assert.IsType<OkObjectResult>(result);
        var bundle = Assert.IsType<DeploymentBundleResponse>(okResult.Value);
        Assert.Equal(ArchitectureTier.SingleNodeLab, bundle.Tier);

        var presetsResult = controller.GetPresets();
        var presetsOk = Assert.IsType<OkObjectResult>(presetsResult);
        Assert.NotNull(presetsOk.Value);
    }

    [Fact]
    public void GenerateBundle_Should_Use_Global_Defaults_And_Externalize_TimeZone()
    {
        var defaultBundle = _service.GenerateBundle(new DeploymentConfigDto { Tier = ArchitectureTier.SingleNodeLab });
        var defaultCompose = Assert.Single(defaultBundle.Files, f => f.Path == "docker-compose.yml").Content;
        Assert.Contains("Siem__NtpServerHost=pool.ntp.org", defaultCompose, StringComparison.Ordinal);
        Assert.Contains("TZ=UTC", defaultCompose, StringComparison.Ordinal);

        var customBundle = _service.GenerateBundle(new DeploymentConfigDto
        {
            Tier = ArchitectureTier.EnterpriseCluster,
            NtpServerHost = "0.pool.ntp.org,1.pool.ntp.org",
            TimeZone = "Europe/Berlin"
        });
        var customCompose = Assert.Single(customBundle.Files, f => f.Path == "docker-compose.enterprise.yml").Content;
        Assert.Contains("Siem__NtpServerHost=0.pool.ntp.org,1.pool.ntp.org", customCompose, StringComparison.Ordinal);
        Assert.Contains("TZ=Europe/Berlin", customCompose, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(ArchitectureTier.SingleNodeLab, "docker-compose.yml")]
    [InlineData(ArchitectureTier.EnterpriseCluster, "docker-compose.enterprise.yml")]
    public void GenerateBundle_Compose_Uses_NonRoot_Ports_Runtime_EnvVars_And_LedgerPermissions(ArchitectureTier tier, string composePath)
    {
        var bundle = _service.GenerateBundle(new DeploymentConfigDto
        {
            Tier = tier,
            SyslogUdpPort = 514,
            SyslogTcpPort = 514,
            WormRetentionDays = 120,
            ClickHousePassword = "UnitTestClickHousePass2026"
        });

        var compose = Assert.Single(bundle.Files, f => f.Path == composePath).Content;
        Assert.Contains("514:5514/udp", compose, StringComparison.Ordinal);
        Assert.Contains("514:5514/tcp", compose, StringComparison.Ordinal);
        Assert.DoesNotContain("514:514/udp", compose, StringComparison.Ordinal);
        Assert.Contains("Siem__Syslog__UdpPort=5514", compose, StringComparison.Ordinal);
        Assert.Contains("Siem__Syslog__TcpPort=5514", compose, StringComparison.Ordinal);
        Assert.Contains("Siem__Storage__ClickHouse__Endpoint=http://clickhouse:8123", compose, StringComparison.Ordinal);
        Assert.Contains("Siem__Storage__ClickHouse__Database=tum_siem", compose, StringComparison.Ordinal);
        Assert.Contains("Siem__Storage__ClickHouse__Username=tum_admin", compose, StringComparison.Ordinal);
        Assert.Contains("Siem__Storage__ClickHouse__Password=UnitTestClickHousePass2026", compose, StringComparison.Ordinal);
        Assert.Contains("Siem__Storage__ClickHouse__AllowInsecureTransport=true", compose, StringComparison.Ordinal);
        Assert.Contains("Siem__WormRetentionDays=120", compose, StringComparison.Ordinal);
        Assert.Contains("TUM_ADMIN_PASSWORD=", compose, StringComparison.Ordinal);
        Assert.Contains("ledger-permissions:", compose, StringComparison.Ordinal);
        Assert.Contains("condition: service_completed_successfully", compose, StringComparison.Ordinal);

        if (tier == ArchitectureTier.SingleNodeLab)
        {
            var envFile = Assert.Single(bundle.Files, f => f.Path == ".env").Content;
            Assert.Contains("TUM_ADMIN_PASSWORD=", envFile, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData(ArchitectureTier.SingleNodeLab, "init-clickhouse.sql")]
    [InlineData(ArchitectureTier.EnterpriseCluster, "init-clickhouse.sql")]
    [InlineData(ArchitectureTier.NationalFlashCrowd, "clickhouse-cluster.sql")]
    public void GenerateBundle_ClickHouse_Schema_Matches_ClickHouseSinkAdapter_Canonical_Ddl(ArchitectureTier tier, string sqlPath)
    {
        var bundle = _service.GenerateBundle(new DeploymentConfigDto
        {
            Tier = tier,
            WormRetentionDays = 180
        });
        var sqlFile = Assert.Single(bundle.Files, f => f.Path == sqlPath);
        string ddl = sqlFile.Content;

        Assert.Contains("log_id String,", ddl, StringComparison.Ordinal);
        Assert.Contains("client_ip String,", ddl, StringComparison.Ordinal);
        Assert.Contains("request_path Nullable(String),", ddl, StringComparison.Ordinal);
        Assert.Contains("http_method LowCardinality(Nullable(String)),", ddl, StringComparison.Ordinal);
        Assert.Contains("status_code Nullable(Int32),", ddl, StringComparison.Ordinal);
        Assert.Contains("execution_duration_ms Float64,", ddl, StringComparison.Ordinal);
        Assert.Contains("payload_sanitized String,", ddl, StringComparison.Ordinal);
        Assert.Contains("previous_entry_hash FixedString(64),", ddl, StringComparison.Ordinal);
        Assert.Contains("correlation_id String,", ddl, StringComparison.Ordinal);
        Assert.Contains("standard_action LowCardinality(String),", ddl, StringComparison.Ordinal);
        Assert.Contains("defense_mode LowCardinality(String),", ddl, StringComparison.Ordinal);
        Assert.Contains("compliance_flags UInt32,", ddl, StringComparison.Ordinal);
        Assert.Contains("attributes Map(String, String),", ddl, StringComparison.Ordinal);
        Assert.Contains("INDEX payload_ngram lowerUTF8(payload_sanitized) TYPE ngrambf_v1(3, 65536, 3, 0) GRANULARITY 4", ddl, StringComparison.Ordinal);
        Assert.Contains("INDEX idx_client_ip lowerUTF8(client_ip) TYPE tokenbf_v1(16384, 3, 0) GRANULARITY 4", ddl, StringComparison.Ordinal);
        Assert.Contains("INDEX idx_user_id lowerUTF8(ifNull(user_id, '')) TYPE tokenbf_v1(16384, 3, 0) GRANULARITY 4", ddl, StringComparison.Ordinal);
        Assert.Contains("INDEX idx_correlation_id correlation_id TYPE bloom_filter(0.01) GRANULARITY 4", ddl, StringComparison.Ordinal);
        Assert.Contains("PARTITION BY toYYYYMMDD(timestamp)", ddl, StringComparison.Ordinal);
        Assert.Contains("ORDER BY (timestamp, log_id)", ddl, StringComparison.Ordinal);
        Assert.Contains("INTERVAL 180 DAY DELETE", ddl, StringComparison.Ordinal);
    }
}
