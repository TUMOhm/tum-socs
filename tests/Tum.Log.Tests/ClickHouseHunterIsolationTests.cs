// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Text.RegularExpressions;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Hunting cannot starve ingestion: payload n-gram index, and the read-only hunter role's limits.</summary>
public sealed partial class ClickHouseHunterIsolationTests
{
    [GeneratedRegex(@"GRANT ([^;]*?) ON [^;]*? TO tum_hunter_ro;")]
    private static partial Regex HunterGrantRegex();
    [Fact]
    public void New_And_Existing_Tables_Get_The_Payload_Ngram_Index()
    {
        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions { Database = "tum", TableName = "logs" });
        Assert.Contains("INDEX payload_ngram lowerUTF8(payload_sanitized) TYPE ngrambf_v1(3, 65536, 3, 0) GRANULARITY 4", adapter.GetSchemaDefinitionSql(), StringComparison.Ordinal);
        Assert.Equal("ALTER TABLE tum.logs ADD INDEX IF NOT EXISTS payload_ngram lowerUTF8(payload_sanitized) TYPE ngrambf_v1(3, 65536, 3, 0) GRANULARITY 4;", adapter.GetPayloadIndexMigrationSql());
    }

    [Fact]
    public void The_Hunter_Role_Is_Read_Only_And_Bounded()
    {
        string script = File.ReadAllText(Find("deploy", "helm", "tum-opensiem", "files", "clickhouse-initdb", "10-tum-roles.sh"));

        Assert.DoesNotContain("\r\n", script, StringComparison.Ordinal);   // runs in a Linux container
        foreach (string limit in new[] { "readonly = 1", "max_threads = 2", "os_thread_priority = 19", "max_execution_time = 15", "max_rows_to_read = 5000000", "max_memory_usage = 2147483648", "max_concurrent_queries_for_user = 2", "use_skip_indexes_if_final = 1" })
        {
            Assert.Contains(limit, script, StringComparison.Ordinal);
        }

        var hunterGrants = HunterGrantRegex().Matches(script);
        Assert.NotEmpty(hunterGrants);
        Assert.All(hunterGrants, g => Assert.Equal("SELECT", g.Groups[1].Value.Trim()));   // nothing but SELECT
        Assert.Contains("ALTER QUOTA tum_hunter_ro_quota TO tum_hunter_ro;", script, StringComparison.Ordinal);
        Assert.Contains("ALTER SETTINGS PROFILE tum_hunter_ro_profile SETTINGS ${HUNTER_SETTINGS};", script, StringComparison.Ordinal);   // existing volumes
        Assert.Contains("ALTER USER tum_hunter_ro IDENTIFIED WITH sha256_password BY", script, StringComparison.Ordinal);   // a changed password applies on re-run
        Assert.Contains("--host \"${CLICKHOUSE_HOST:-localhost}\"", script, StringComparison.Ordinal);
    }

    [Fact]
    public void The_Staging_Stack_Applies_The_Roles_On_Every_Start_Before_The_Siem()
    {
        string compose = File.ReadAllText(Find("tests", "staging-e2e", "docker-compose.staging-e2e.yml")).Replace("\r\n", "\n", StringComparison.Ordinal);

        int roles = compose.IndexOf("\n  clickhouse-roles:\n", StringComparison.Ordinal);
        Assert.True(roles > 0, "a one-shot clickhouse-roles service");
        string service = compose[roles..compose.IndexOf("\n\n", roles + 1, StringComparison.Ordinal)];
        Assert.Contains("entrypoint: [\"sh\", \"/roles/10-tum-roles.sh\"]", service, StringComparison.Ordinal);
        Assert.Contains("CLICKHOUSE_HOST=clickhouse", service, StringComparison.Ordinal);
        Assert.Contains("CLICKHOUSE_HUNTER_PASSWORD=", service, StringComparison.Ordinal);
        Assert.Contains("condition: service_healthy", service, StringComparison.Ordinal);

        int siem = compose.IndexOf("\n  tum-siem-staging:\n", StringComparison.Ordinal);
        Assert.True(siem > 0);
        Assert.Contains("clickhouse-roles:\n        condition: service_completed_successfully", compose[siem..], StringComparison.Ordinal);
    }

    private static string Find(params string[] parts)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string candidate = Path.Combine(dir.FullName, Path.Combine(parts));
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException(Path.Combine(parts));
    }
}
