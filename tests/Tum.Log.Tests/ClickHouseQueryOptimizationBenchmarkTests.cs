// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Query;
using Xunit;
using Xunit.Abstractions;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// EI-VS Rule 5 reproducible micro-benchmark and skip-index query-plan verification for TS-247.
/// Measures <see cref="ClickHouseQueryTranslator.Translate"/> latency/throughput (p50/p90/p99, 95% CI)
/// and verifies that translated predicates align with the selective skip indexes in
/// <see cref="ClickHouseSinkAdapter.GetSchemaDefinitionSql"/>.
/// </summary>
public sealed class ClickHouseQueryOptimizationBenchmarkTests
{
    private readonly ITestOutputHelper _output;

    public ClickHouseQueryOptimizationBenchmarkTests(ITestOutputHelper output) => _output = output;

    [Fact]
    public void QueryTranslator_MicroBenchmark_And_SkipIndex_Plan_Verification()
    {
        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
        {
            Database = "tum_siem",
            TableName = "tum_events"
        });
        string ddl = adapter.GetSchemaDefinitionSql();

        string[] workload =
        {
            "ip:203.0.113.42",
            "ip:192.168.1.0/24",
            "ip:10.0.*",
            "user:svc_siem_ingest",
            "correlation_id:9f86d081884c7d659a2feaa0c55ad015",
            "\"UNION SELECT\" AND severity:Critical",
            "192.168.1 AND category:SecurityThreat"
        };

        // 1. Verify skip-index eligibility for every workload query.
        Assert.Contains("INDEX payload_ngram lowerUTF8(payload_sanitized) TYPE ngrambf_v1", ddl, StringComparison.Ordinal);
        Assert.Contains("INDEX idx_client_ip lowerUTF8(client_ip) TYPE tokenbf_v1", ddl, StringComparison.Ordinal);
        Assert.Contains("INDEX idx_user_id lowerUTF8(ifNull(user_id, '')) TYPE tokenbf_v1", ddl, StringComparison.Ordinal);
        Assert.Contains("INDEX idx_correlation_id correlation_id TYPE bloom_filter", ddl, StringComparison.Ordinal);
        Assert.Contains("INDEX idx_event_name_ngram lowerUTF8(event_name) TYPE ngrambf_v1", ddl, StringComparison.Ordinal);
        Assert.Contains("INDEX idx_request_path_ngram lowerUTF8(ifNull(request_path, '')) TYPE ngrambf_v1", ddl, StringComparison.Ordinal);

        foreach (string query in workload)
        {
            var filter = ClickHouseQueryTranslator.Translate(query);
            Assert.DoesNotContain("ilike(client_ip", filter.Sql, StringComparison.Ordinal);
            Assert.DoesNotContain("ilike(ifNull(user_id", filter.Sql, StringComparison.Ordinal);
            Assert.DoesNotContain("ilike(payload_sanitized", filter.Sql, StringComparison.Ordinal);
        }

        // 2. Warm-up (JIT + regex/pool stabilization).
        const int warmupIterations = 500;
        for (int i = 0; i < warmupIterations; i++)
        {
            _ = ClickHouseQueryTranslator.Translate(workload[i % workload.Length]);
        }

        // 3. Measured sample run (2,000 translations).
        const int sampleCount = 2_000;
        double[] latenciesUs = new double[sampleCount];
        var sw = new Stopwatch();
        for (int i = 0; i < sampleCount; i++)
        {
            string q = workload[i % workload.Length];
            sw.Restart();
            var filter = ClickHouseQueryTranslator.Translate(q);
            sw.Stop();
            Assert.NotEmpty(filter.Sql);
            latenciesUs[i] = sw.Elapsed.TotalMicroseconds;
        }

        Array.Sort(latenciesUs);
        double p50 = latenciesUs[(int)(sampleCount * 0.50)];
        double p90 = latenciesUs[(int)(sampleCount * 0.90)];
        double p99 = latenciesUs[(int)(sampleCount * 0.99)];
        double mean = latenciesUs.Average();
        double sumSq = latenciesUs.Sum(x => (x - mean) * (x - mean));
        double stdDev = Math.Sqrt(sumSq / (sampleCount - 1));
        double ci95 = 1.96 * stdDev / Math.Sqrt(sampleCount);

        _output.WriteLine(
            $"Env: {RuntimeInformation.FrameworkDescription}, OS={RuntimeInformation.OSDescription}, " +
            $"Cores={Environment.ProcessorCount}, Storage=N/A (in-memory translation), Network=N/A");
        _output.WriteLine(
            $"Samples={sampleCount}, Warmup={warmupIterations}, Mean={mean:F2} us (±{ci95:F2} us 95% CI), " +
            $"p50={p50:F2} us, p90={p90:F2} us, p99={p99:F2} us");

        // Sanity bound: even on heavily loaded CI runners, translating 1 query must stay well under 5 ms p99.
        Assert.True(p99 < 5_000.0, $"Expected p99 < 5000 us, observed {p99:F2} us");
    }
}
