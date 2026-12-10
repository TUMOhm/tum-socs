// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Operations;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Query;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Live ClickHouse integration proofs for:
/// 1. WORM SHA-256 Merkle chain parity between on-disk JSONL ledger, live ClickHouse rows, and
///    <see cref="ReplicationTailLogQueryStore"/> read-your-writes + fail-closed tamper detection.
/// 2. <see cref="AutonomousHuntService"/> (H1 web upload -> rare egress; H2 cloud outage + AUTH.FAILED burst)
///    executing paginated queries directly against live ClickHouse and registering pending containment proposals
///    without autonomous execution.
/// Runs in CI job "ClickHouse Integration" when <c>TUM_TEST_CLICKHOUSE_ENDPOINT</c> is set; otherwise returns immediately.
/// </summary>
[Trait("Category", "ClickHouseIntegration")]
public sealed class WormAndHuntClickHouseLiveTests : IAsyncLifetime
{
    private static readonly string? Endpoint = Environment.GetEnvironmentVariable("TUM_TEST_CLICKHOUSE_ENDPOINT");
    private readonly string _database = "tum_worm_hunt_" + Guid.NewGuid().ToString("N")[..10];
    private readonly string _table = "events_" + Guid.NewGuid().ToString("N")[..10];
    private readonly string _ledgerDir = Path.Combine(Path.GetTempPath(), "worm_hunt_ch_" + Guid.NewGuid().ToString("N"));
    private ClickHouseSinkAdapter? _adapter;
    private static bool Enabled => !string.IsNullOrWhiteSpace(Endpoint);

    public async Task InitializeAsync()
    {
        if (!Enabled) return;
        Directory.CreateDirectory(_ledgerDir);
        _adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
        {
            EndpointUri = Endpoint!,
            Database = _database,
            TableName = _table,
            AutoCreateSchema = true
        });
        await _adapter.InitializeAsync();
    }

    public async Task DisposeAsync()
    {
        if (!Enabled) return;
        using var http = new HttpClient();
        await http.PostAsync(Endpoint!.TrimEnd('/') + "/", new StringContent($"DROP DATABASE IF EXISTS {_database}", Encoding.UTF8, "text/plain"));
        _adapter?.Dispose();
        try { Directory.Delete(_ledgerDir, recursive: true); } catch { }
    }

    private sealed class RecordingExecutor : IContainmentExecutor
    {
        public int ExecutedCount { get; private set; }
        public Task<ContainmentExecutionResult> ExecuteAsync(ContainmentProposalDto proposal, CancellationToken cancellationToken = default)
        {
            ExecutedCount++;
            return Task.FromResult(new ContainmentExecutionResult(true, "executed"));
        }
    }

    [Fact]
    public async Task Worm_Merkle_Chain_Replicates_With_Exact_Hash_Parity_ReadYourWrites_And_Tamper_Detection()
    {
        if (!Enabled) return;

        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _ledgerDir });
        var tailStore = new ReplicationTailLogQueryStore(_adapter!, chain, new EventQueryEngine());

        var receipts = new List<TamperProofReceipt>();
        for (int i = 0; i < 4; i++)
        {
            receipts.Add(await chain.AppendEntryAsync(new TumLogEntry
            {
                LogId = $"worm-ch-{i}",
                EventName = "WORM.CH.PARITY",
                Severity = i == 3 ? "Critical" : "Information",
                StatusCode = i == 3 ? 403 : 200,
                ClientIp = "198.51.100.33",
                PayloadSanitized = $"worm parity payload #{i}",
                TimestampUtc = DateTimeOffset.UtcNow.AddSeconds(-10 + i)
            }));
        }

        // 1. Read-your-writes BEFORE ClickHouse replication completes: tail store finds all 4 events immediately
        var preRep = await tailStore.QueryAsync(new EventQueryRequest { Query = "event:WORM.CH.PARITY" });
        Assert.Equal(4, preRep.TotalMatched);

        // 2. Replicate sealed ledger entries into live ClickHouse
        var replicator = new ColumnarLedgerReplicator(
            _adapter!,
            new LedgerFileReader(_ledgerDir),
            Path.Combine(_ledgerDir, ".replication", "worm_parity.checkpoint.json"),
            batchSize: 50);
        Assert.Equal(4, await replicator.ReplicateBatchAsync());

        // 3. Query directly from live ClickHouse and verify exact tamper_proof_hash & merkle_root parity
        var chResult = await _adapter!.QueryAsync(new EventQueryRequest { Query = "event:WORM.CH.PARITY", Limit = 50 });
        Assert.Equal(4, chResult.TotalMatched);
        var byId = chResult.Items.ToDictionary(e => e.LogId, StringComparer.Ordinal);
        foreach (var receipt in receipts)
        {
            Assert.True(byId.TryGetValue(receipt.LogId, out var chEntry));
            Assert.Equal(receipt.EntryHashSha256, chEntry!.TamperProofHash);
            Assert.Equal(receipt.PreviousEntryHashSha256, chEntry.PreviousEntryHash);
            Assert.Equal(receipt.MerkleRootSha256, chEntry.MerkleRoot);
        }

        // 4. On-disk WORM chain verifies intact, then fails closed when 1 byte is altered on disk
        Assert.True(await chain.VerifyChainIntegrityAsync());
        string ledgerFile = Assert.Single(Directory.GetFiles(_ledgerDir, "tumlog_*.jsonl", SearchOption.TopDirectoryOnly));
        string raw = await File.ReadAllTextAsync(ledgerFile, Encoding.UTF8);
        string corrupted = raw.Replace("worm parity payload #2", "worm parity payload #X", StringComparison.Ordinal);
        Assert.NotEqual(raw, corrupted);
        await File.WriteAllTextAsync(ledgerFile, corrupted, Encoding.UTF8);

        var verifier = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _ledgerDir });
        Assert.False(await verifier.VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Autonomous_Hunt_H1_And_H2_Detect_Campaigns_Against_Live_ClickHouse_Without_Auto_Executing()
    {
        if (!Enabled) return;

        var now = DateTimeOffset.UtcNow;
        var t0 = now.AddMinutes(-20);
        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _ledgerDir });
        var executor = new RecordingExecutor();
        var containment = new ContainmentApprovalService(chain, executor);

        // Seed H1 campaign (oversized PHP POST + rare public egress within 10 min) + common baseline destination
        var events = new List<TumLogEntry>();
        for (int i = 0; i < 4; i++)
        {
            events.Add(new TumLogEntry
            {
                LogId = $"h1-common-{i}",
                TimestampUtc = t0.AddHours(-2).AddMinutes(i),
                EventName = "FIREWALL.ALLOW",
                ClientIp = "10.0.0.5",
                Attributes = new() { [TumLogAttributes.Hostname] = "web-live-01", [TumLogAttributes.DestinationIp] = "93.184.216.34", [TumLogAttributes.DestinationPort] = "443" }
            });
        }

        events.Add(new TumLogEntry
        {
            LogId = "h1-upload-1",
            TimestampUtc = t0,
            EventName = "HTTP.REQUEST",
            HttpMethod = "POST",
            RequestPath = "/uploads/shell.php",
            StatusCode = 200,
            ClientIp = "198.51.100.20",
            Attributes = new() { [TumLogAttributes.Hostname] = "web-live-01", [TumLogAttributes.BytesReceived] = "3500000" }
        });
        events.Add(new TumLogEntry
        {
            LogId = "h1-rare-egress",
            TimestampUtc = t0.AddMinutes(3),
            EventName = "FIREWALL.ALLOW",
            ClientIp = "10.0.0.5",
            Attributes = new() { [TumLogAttributes.Hostname] = "web-live-01", [TumLogAttributes.DestinationIp] = "185.220.101.77", [TumLogAttributes.DestinationPort] = "443" }
        });

        // Seed H2 campaign: ~1 baseline AUTH.FAILED per 5-min bucket over preceding 24h + outage + 40-event burst + OAuth consent
        for (int b = 0; b < 288; b++)
        {
            events.Add(new TumLogEntry
            {
                LogId = $"h2-base-{b}",
                TimestampUtc = t0.AddDays(-1).AddMinutes(b * 5),
                EventName = "AUTH.FAILED",
                ClientIp = "198.51.100.1",
                UserId = "u" + (b % 7)
            });
        }

        events.Add(new TumLogEntry
        {
            LogId = "h2-outage",
            TimestampUtc = t0,
            EventName = "CLOUD.SERVICE.OUTAGE",
            ApplicationName = "MicrosoftGraph",
            PayloadSanitized = "Exchange Online outage"
        });

        for (int i = 0; i < 40; i++)
        {
            events.Add(new TumLogEntry
            {
                LogId = $"h2-burst-{i}",
                TimestampUtc = t0.AddMinutes(5).AddSeconds(i),
                EventName = "AUTH.FAILED",
                ClientIp = "185.220.101.88",
                UserId = "victim-" + i
            });
        }

        events.Add(new TumLogEntry
        {
            LogId = "h2-oauth",
            TimestampUtc = t0.AddMinutes(7),
            EventName = "OAUTH.CONSENT.GRANTED",
            UserId = "victim-0",
            PayloadSanitized = "oauth consent to unverified app"
        });

        Assert.Equal(events.Count, await _adapter!.IngestBatchAsync(events));

        string runsFile = Path.Combine(_ledgerDir, "hunting", "hunt_runs.jsonl");
        var hunt = new AutonomousHuntService(_adapter, containment, runsFile);

        // Execute H1 against live ClickHouse
        var h1Run = await hunt.RunAsync(HuntTemplates.WebUploadThenRareEgress, t0.AddHours(-3), now, "manual", "ci-analyst");
        Assert.Equal("completed", h1Run.Status);
        Assert.True(h1Run.AuditPersisted);
        var h1Finding = Assert.Single(h1Run.Findings);
        Assert.Equal("185.220.101.77", h1Finding.Entity);
        Assert.NotNull(h1Finding.ProposedContainmentId);

        // Containment is pending human approval and NEVER auto-executed
        var proposal = Assert.Single(containment.List(ContainmentStatuses.Pending));
        Assert.Equal("185.220.101.77", proposal.Target);
        Assert.Equal(0, executor.ExecutedCount);

        // Execute H2 against live ClickHouse
        var h2Run = await hunt.RunAsync(HuntTemplates.OutageAuthBurst, t0.AddMinutes(-30), now, "manual", "ci-analyst");
        Assert.Equal("completed", h2Run.Status);
        Assert.True(h2Run.AuditPersisted);
        var h2Finding = Assert.Single(h2Run.Findings);
        Assert.Equal("MicrosoftGraph", h2Finding.Entity);
        Assert.Contains("1 OAuth/phishing", h2Finding.Summary, StringComparison.Ordinal);
        Assert.True(File.Exists(runsFile));

        // Negative: benign empty window produces 0 findings
        var quietRun = await hunt.RunAsync(HuntTemplates.WebUploadThenRareEgress, now.AddHours(-48), now.AddHours(-40), "manual", "ci-analyst");
        Assert.Equal("completed", quietRun.Status);
        Assert.Empty(quietRun.Findings);
    }
}
