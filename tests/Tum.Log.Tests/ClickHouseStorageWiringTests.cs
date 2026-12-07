// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Query;
using Tum.Trust.Security.Infrastructure.Serialization;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    /// <summary>Temp ledger directory with helpers to write ledger lines directly.</summary>
    public abstract class LedgerDirectoryFixture : IDisposable
    {
        protected readonly string Dir = Path.Combine(Path.GetTempPath(), "ledger_repl_" + Guid.NewGuid().ToString("N"));

        protected LedgerDirectoryFixture() => Directory.CreateDirectory(Dir);

        public void Dispose()
        {
            GC.SuppressFinalize(this);
            if (Directory.Exists(Dir))
            {
                try { Directory.Delete(Dir, true); } catch { }
            }
        }

        protected static string Line(string logId)
            => JsonSerializer.Serialize(new TumLogEntry { LogId = logId, EventName = "AUTH.FAIL" }, TumLogJsonSerializerContext.Default.TumLogEntry);

        protected void WriteLedger(string day, params string[] logIds)
            => File.AppendAllText(Path.Combine(Dir, $"tumlog_{day}.jsonl"), string.Concat(logIds.Select(id => Line(id) + "\n")));

        protected void AppendRaw(string day, string text)
            => File.AppendAllText(Path.Combine(Dir, $"tumlog_{day}.jsonl"), text);

        protected string CheckpointPath => Path.Combine(Dir, ".replication", "test.checkpoint.json");
    }

    public class ClickHouseStorageWiringTests : LedgerDirectoryFixture
    {
        private ServiceProvider BuildProvider(Dictionary<string, string?> extraConfig)
        {
            var values = new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = Dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_fast_test"
            };
            foreach (var kv in extraConfig)
            {
                values[kv.Key] = kv.Value;
            }

            var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<IConfiguration>(configuration);
            services.AddSiemInfrastructure(configuration);
            return services.BuildServiceProvider();
        }

        private static bool HasReplicationService(ServiceProvider provider)
            => provider.GetServices<IHostedService>().OfType<ColumnarReplicationService>().Any();

        [Fact]
        public void Without_Endpoint_Nothing_ClickHouse_Is_Registered()
        {
            using var provider = BuildProvider(new Dictionary<string, string?>());

            Assert.False(HasReplicationService(provider));
            Assert.Empty(provider.GetServices<ColumnarLedgerReplicator>());
            Assert.IsType<InMemoryRecentLogQueryStore>(provider.GetRequiredService<ILogQueryStore>());
        }

        [Fact]
        public void With_Endpoint_Replication_Feeds_ClickHouse_From_The_Ledger_Not_From_The_Dispatcher()
        {
            using var provider = BuildProvider(new Dictionary<string, string?>
            {
                ["Siem:Storage:ClickHouse:Endpoint"] = " http://127.0.0.1:8123 ",
                ["Siem:Storage:ClickHouse:Database"] = "siem_prod",
                ["Siem:Storage:ClickHouse:Table"] = "events",
                ["Siem:Storage:ClickHouse:Username"] = "writer",
                ["Siem:Storage:ClickHouse:Password"] = "s3cret",
                ["Siem:Storage:ClickHouse:BatchSize"] = "250"
            });

            var sinkOptions = provider.GetRequiredService<ClickHouseSinkOptions>();
            Assert.Equal("http://127.0.0.1:8123", sinkOptions.EndpointUri);
            Assert.Equal("writer", sinkOptions.Username);
            Assert.Equal("s3cret", sinkOptions.Password);
            var adapter = provider.GetRequiredService<ClickHouseSinkAdapter>();
            Assert.Contains("CREATE TABLE IF NOT EXISTS siem_prod.events", adapter.GetSchemaDefinitionSql());
            Assert.IsType<ReplicationTailLogQueryStore>(provider.GetRequiredService<ILogQueryStore>());   // ClickHouse plus the not-yet-replicated ledger tail

            var replicator = Assert.Single(provider.GetServices<ColumnarLedgerReplicator>());
            Assert.Equal(StorageSinkType.ClickHouseColumnar, replicator.SinkType);
            Assert.Equal(250, replicator.BatchSize);
            Assert.True(HasReplicationService(provider));

            // Ingestion must not wait on ClickHouse: it is not a per-entry dispatcher destination.
            var tumOptions = provider.GetRequiredService<TumLogOptions>();
            Assert.DoesNotContain(tumOptions.Destinations, d => d.SinkType == StorageSinkType.ClickHouseColumnar);
        }

        [Theory]
        [InlineData("http://clickhouse:8123", "writer", "pw", null, false)]
        [InlineData("http://clickhouse:8123", "writer", "pw", "true", true)]
        [InlineData("http://ch.example.com:8123", "writer", "pw", "true", false)]
        [InlineData("https://clickhouse:8443", "writer", "pw", null, true)]
        [InlineData("http://localhost:8123", "writer", "pw", null, true)]
        [InlineData("http://127.0.0.1:8123", "writer", "pw", null, true)]
        [InlineData("http://clickhouse:8123", null, null, null, true)]
        [InlineData("ftp://clickhouse", null, null, null, false)]
        public void Cleartext_Credentials_To_Remote_Hosts_Require_Explicit_Opt_In(
            string endpoint, string? user, string? password, string? allowInsecure, bool accepted)
        {
            var options = new ClickHouseStorageOptions
            {
                Endpoint = endpoint,
                Username = user,
                Password = password,
                AllowInsecureTransport = allowInsecure == "true"
            };

            var ex = Record.Exception(options.Validate);
            Assert.Equal(accepted, ex == null);
            if (!accepted)
            {
                Assert.IsType<InvalidOperationException>(ex);
                Assert.DoesNotContain("pw", ex!.Message);
            }
        }

        [Fact]
        public void Checkpoint_Is_Keyed_On_The_Destination()
        {
            static string Name(string endpoint, string db = "tum_siem", string table = "tum_security_logs")
                => new ClickHouseStorageOptions { Endpoint = endpoint, Database = db, Table = table }.CheckpointFileName;

            string baseline = Name("http://clickhouse:8123");
            Assert.Matches(@"^clickhouse-[0-9a-f]{12}\.checkpoint\.json$", baseline);
            Assert.Equal(baseline, Name(" HTTP://ClickHouse:8123/ "));          // same destination, different spelling
            Assert.NotEqual(baseline, Name("http://clickhouse-2:8123"));       // new endpoint -> full replay
            Assert.NotEqual(baseline, Name("http://clickhouse:8123", db: "other"));
            Assert.NotEqual(baseline, Name("http://clickhouse:8123", table: "events_v2"));
            Assert.NotEqual(Name("https://clickhouse:8443/TenantA"), Name("https://clickhouse:8443/tenanta")); // path case preserved

            // Path case is significant: a reverse proxy may route /Blue and /blue to different servers.
            Assert.NotEqual(Name("https://proxy.example/Blue"), Name("https://proxy.example/blue"));
            Assert.Equal(Name("https://proxy.example/Blue"), Name("HTTPS://PROXY.example/Blue/"));
        }

        [Fact]
        public void Checkpoint_Name_Is_Unchanged_For_Existing_Lowercase_Endpoints()
        {
            // Deployments upgrading must keep their checkpoint (no surprise full replay).
            static string Legacy(string endpoint)
            {
                string identity = $"{endpoint.Trim().TrimEnd('/').ToLowerInvariant()}|tum_siem|tum_security_logs";
                string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(identity)));
                return $"clickhouse-{hash[..12].ToLowerInvariant()}.checkpoint.json";
            }

            foreach (string endpoint in new[] { "http://clickhouse:8123", "https://ch.internal:8443", "http://localhost", "http://ch:8123/sub/path" })
            {
                Assert.Equal(Legacy(endpoint), new ClickHouseStorageOptions { Endpoint = endpoint }.CheckpointFileName);
            }
        }

        [Fact]
        public async Task Verify_Snapshot_Head_Belongs_To_The_Verified_Ledger()
        {
            var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Dir });
            TamperProofLogChain storage = chain;

            var genesis = await storage.VerifyChainWithRecentEntriesAsync(500);
            Assert.True(genesis.ChainIntact);
            Assert.Empty(genesis.RecentEntries);

            await chain.AppendEntryAsync(new TumLogEntry { LogId = "e1" });
            var receipt = await chain.AppendEntryAsync(new TumLogEntry { LogId = "e2" });

            var snapshot = await storage.VerifyChainWithRecentEntriesAsync(500);
            Assert.True(snapshot.ChainIntact);
            Assert.Equal("e2", snapshot.RecentEntries[0].LogId);
            Assert.Equal(receipt.EntryHashSha256, snapshot.RecentEntries[0].TamperProofHash);
            Assert.Equal(receipt.MerkleRootSha256, snapshot.RecentEntries[0].MerkleRoot);
        }

        [Theory]
        [InlineData("siem; DROP TABLE x", "events")]
        [InlineData("siem", "events FORMAT CSV")]
        [InlineData("siem.other", "events")]
        [InlineData("", "events")]
        [InlineData("1siem", "events")]
        public void Adapter_Rejects_Non_Identifier_Database_Or_Table(string database, string table)
        {
            Assert.Throws<ArgumentException>(() => new ClickHouseSinkAdapter(new ClickHouseSinkOptions
            {
                Database = database,
                TableName = table
            }));
        }

        [Fact]
        public async Task Adapter_Inserts_A_Whole_Batch_In_One_Request()
        {
            var handler = new RecordingHandler();
            var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
            {
                EndpointUri = "http://clickhouse:8123",
                Database = "siem_prod",
                TableName = "events",
                CustomHttpMessageHandler = handler
            });

            var batch = Enumerable.Range(0, 3).Select(i => new TumLogEntry { LogId = $"b{i}" }).ToList();
            Assert.Equal(3, await adapter.IngestBatchAsync(batch));

            var request = Assert.Single(handler.Requests);
            string query = Uri.UnescapeDataString(request.Url);
            Assert.Contains("INSERT INTO siem_prod.events FORMAT JSONEachRow", query);
            Assert.DoesNotContain("async_insert", query);
            Assert.Equal(3, request.Body.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
        }

        private sealed class RecordingHandler : HttpMessageHandler
        {
            public List<(string Url, string Body)> Requests { get; } = new();

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                Requests.Add((request.RequestUri!.AbsoluteUri, request.Content == null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken)));
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(string.Empty) };
            }
        }
    }

    public class LedgerFileReaderTests : LedgerDirectoryFixture
    {
        private static readonly string[] ExpectedFirstBatch = ["a1", "a2", "b1"];
        private static readonly string[] ExpectedSecondBatch = ["b2", "b3"];
        private static readonly string[] ExpectedSingleA1 = ["a1"];
        private static readonly string[] ExpectedSingleA2 = ["a2"];
        private static readonly string[] ExpectedA1B1 = ["a1", "b1"];
        private static readonly string[] ExpectedSingleC1 = ["c1"];
        private static readonly string[] ExpectedPurgedNew = ["new1", "new2", "new3"];
        private static readonly string[] ExpectedSingleA3 = ["a3"];
        private static readonly string[] ExpectedA1A2 = ["a1", "a2"];
        [Fact]
        public async Task Reads_Across_Files_In_Order_Honors_Max_And_Resumes()
        {
            WriteLedger("20261101", "a1", "a2");
            WriteLedger("20261102", "b1", "b2", "b3");
            var reader = new LedgerFileReader(Dir);

            var first = await reader.ReadAsync(null, 3);
            Assert.Equal(ExpectedFirstBatch, first.Entries.Select(e => e.LogId));

            var second = await reader.ReadAsync(first.Next, 10);
            Assert.Equal(ExpectedSecondBatch, second.Entries.Select(e => e.LogId));

            var caughtUp = await reader.ReadAsync(second.Next, 10);
            Assert.Empty(caughtUp.Entries);
            Assert.Equal(second.Next, caughtUp.Next);
        }

        [Fact]
        public async Task Line_Still_Being_Written_Is_Not_Consumed_Until_Complete()
        {
            WriteLedger("20261101", "a1");
            string full = Line("a2");
            AppendRaw("20261101", full.Substring(0, 20));
            var reader = new LedgerFileReader(Dir);

            var partial = await reader.ReadAsync(null, 10);
            Assert.Equal(ExpectedSingleA1, partial.Entries.Select(e => e.LogId));

            AppendRaw("20261101", string.Concat(full.AsSpan(20), "\n"));
            var completed = await reader.ReadAsync(partial.Next, 10);
            Assert.Equal(ExpectedSingleA2, completed.Entries.Select(e => e.LogId));
        }

        [Fact]
        public async Task Partial_Tail_In_An_Older_File_Is_Skipped()
        {
            WriteLedger("20261101", "a1");
            AppendRaw("20261101", "{\"LogId\":\"torn");
            WriteLedger("20261102", "b1");

            var result = await new LedgerFileReader(Dir).ReadAsync(null, 10);
            Assert.Equal(ExpectedA1B1, result.Entries.Select(e => e.LogId));
            Assert.Equal("tumlog_20261102.jsonl", result.Next!.FileName);
        }

        [Fact]
        public async Task Missing_Checkpoint_File_Continues_With_Later_File_And_Shrunk_File_Restarts()
        {
            WriteLedger("20261103", "c1");
            var reader = new LedgerFileReader(Dir);

            var afterDeletedFile = await reader.ReadAsync(new LedgerPosition("tumlog_20261101.jsonl", 999), 10);
            Assert.Equal(ExpectedSingleC1, afterDeletedFile.Entries.Select(e => e.LogId));

            var recreated = await reader.ReadAsync(new LedgerPosition("tumlog_20261103.jsonl", 1_000_000), 10);
            Assert.Equal(ExpectedSingleC1, recreated.Entries.Select(e => e.LogId));
        }

        [Fact]
        public async Task File_Recreated_Under_The_Same_Name_Is_Read_From_The_Start()
        {
            WriteLedger("20261101", "old1", "old2");
            var reader = new LedgerFileReader(Dir);
            var checkpoint = (await reader.ReadAsync(null, 10)).Next!;
            Assert.NotNull(checkpoint.Fingerprint);

            // Admin purge deletes the file; new entries recreate the same daily file, at least as long as before.
            File.Delete(Path.Combine(Dir, "tumlog_20261101.jsonl"));
            WriteLedger("20261101", "new1", "new2", "new3");
            Assert.True(new FileInfo(Path.Combine(Dir, "tumlog_20261101.jsonl")).Length >= checkpoint.Offset);

            var afterPurge = await reader.ReadAsync(checkpoint, 10);
            Assert.Equal(ExpectedPurgedNew, afterPurge.Entries.Select(e => e.LogId));
        }

        [Fact]
        public async Task File_That_Only_Grew_Resumes_At_The_Checkpoint()
        {
            WriteLedger("20261101", "a1", "a2");
            var reader = new LedgerFileReader(Dir);
            var checkpoint = (await reader.ReadAsync(null, 10)).Next!;

            WriteLedger("20261101", "a3");
            var grown = await reader.ReadAsync(checkpoint, 10);
            Assert.Equal(ExpectedSingleA3, grown.Entries.Select(e => e.LogId));
            Assert.Equal(checkpoint.Fingerprint, grown.Next!.Fingerprint);
        }

        [Fact]
        public async Task Corrupt_Lines_Are_Counted_And_Passed_Over()
        {
            WriteLedger("20261101", "a1");
            AppendRaw("20261101", "not json\n\n");
            WriteLedger("20261101", "a2");

            var result = await new LedgerFileReader(Dir).ReadAsync(null, 10);
            Assert.Equal(ExpectedA1A2, result.Entries.Select(e => e.LogId));
            Assert.Equal(1, result.SkippedLines);
        }
    }

    public class ColumnarLedgerReplicatorTests : LedgerDirectoryFixture
    {
        private static readonly string[] ExpectedFourEntries = ["a1", "a2", "a3", "a4"];
        private static readonly string[] ExpectedTwoEntries = ["a1", "a2"];
        private static readonly string[] ExpectedEarlyEntries = ["early1", "early2"];
        private ColumnarLedgerReplicator Create(FakeSink sink, int batchSize = 2)
            => new(sink, new LedgerFileReader(Dir), CheckpointPath, batchSize);

        [Fact]
        public async Task Replicates_In_Batches_And_Resumes_From_Checkpoint_After_Restart()
        {
            WriteLedger("20261101", "a1", "a2", "a3");
            var sink = new FakeSink();

            var replicator = Create(sink);
            Assert.Equal(2, await replicator.ReplicateBatchAsync());
            Assert.Equal(1, await replicator.ReplicateBatchAsync());
            Assert.Equal(0, await replicator.ReplicateBatchAsync());

            WriteLedger("20261101", "a4");
            var restarted = Create(sink);
            Assert.Equal(1, await restarted.ReplicateBatchAsync());

            Assert.Equal(ExpectedFourEntries, sink.Written.Select(e => e.LogId));
            Assert.Equal(2, sink.InitializeCalls); // once per replicator instance, not per batch
        }

        [Fact]
        public async Task Failed_Insert_Keeps_The_Checkpoint_So_The_Batch_Is_Retried()
        {
            WriteLedger("20261101", "a1", "a2");
            var sink = new FakeSink { FailIngestTimes = 1 };
            var replicator = Create(sink, batchSize: 10);

            await Assert.ThrowsAsync<HttpRequestException>(() => replicator.ReplicateBatchAsync());
            Assert.Null(replicator.Checkpoint);

            Assert.Equal(2, await replicator.ReplicateBatchAsync());
            Assert.Equal(ExpectedTwoEntries, sink.Written.Select(e => e.LogId));
        }

        [Fact]
        public async Task Entries_Written_Before_The_Table_Exists_Are_Delivered_Once_It_Does()
        {
            WriteLedger("20261101", "early1", "early2");
            var sink = new FakeSink { FailInitializeTimes = 2 };
            var replicator = Create(sink, batchSize: 10);

            await Assert.ThrowsAsync<HttpRequestException>(() => replicator.ReplicateBatchAsync());
            await Assert.ThrowsAsync<HttpRequestException>(() => replicator.ReplicateBatchAsync());
            Assert.Equal(2, await replicator.ReplicateBatchAsync());
            Assert.Equal(ExpectedEarlyEntries, sink.Written.Select(e => e.LogId));
        }

        [Fact]
        public async Task Unreadable_Checkpoint_Restarts_From_The_Beginning()
        {
            WriteLedger("20261101", "a1");
            Directory.CreateDirectory(Path.GetDirectoryName(CheckpointPath)!);
            File.WriteAllText(CheckpointPath, "{broken");

            var sink = new FakeSink();
            Assert.Equal(1, await Create(sink).ReplicateBatchAsync());
            Assert.Equal("tumlog_20261101.jsonl", JsonSerializer.Deserialize(File.ReadAllText(CheckpointPath),
                TumLogJsonSerializerContext.Default.LedgerPosition)!.FileName);
        }

        [Fact]
        public async Task Service_Retries_Until_The_Sink_Recovers_And_Stops_Cleanly()
        {
            var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Dir });
            for (int i = 0; i < 5; i++)
            {
                await chain.AppendEntryAsync(new TumLogEntry { LogId = $"live{i}" });
            }

            var sink = new FakeSink { FailIngestTimes = 2 };
            var service = new ColumnarReplicationService(
                new[] { Create(sink, batchSize: 100) },
                NullLogger<ColumnarReplicationService>.Instance,
                pollInterval: TimeSpan.FromMilliseconds(10),
                initialRetryDelay: TimeSpan.FromMilliseconds(5));

            await service.StartAsync(CancellationToken.None);
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (sink.Written.Count < 5 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(10);
            }

            await service.StopAsync(CancellationToken.None);
            Assert.Equal(Enumerable.Range(0, 5).Select(i => $"live{i}"), sink.Written.Select(e => e.LogId));
            Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
        }

        [Fact]
        public async Task Verification_Snapshot_Captures_Its_Count_And_Detached_Entries()
        {
            var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Dir });
            var entry = new TumLogEntry { LogId = "e1" };
            await chain.AppendEntryAsync(entry);

            var snapshot = await chain.VerifyChainWithRecentEntriesAsync(10);
            string sealedHash = snapshot.RecentEntries[0].TamperProofHash;
            await chain.AppendEntryAsync(entry);              // re-appending mutates the caller's object in place

            Assert.Equal(1, snapshot.TotalEntryCount);
            Assert.Equal(sealedHash, snapshot.RecentEntries[0].TamperProofHash);
            Assert.NotSame(entry, snapshot.RecentEntries[0]);
        }

        [Fact]
        public async Task Paused_Replicator_Starts_No_Batch_And_Reset_Requires_A_Pause()
        {
            WriteLedger("20261101", "a1");
            var sink = new FakeSink();
            var replicator = Create(sink);

            await Assert.ThrowsAsync<InvalidOperationException>(() => replicator.ResetProjectionAsync());

            var pause = await replicator.PauseAsync();
            var batch = replicator.ReplicateBatchAsync();
            await Task.Delay(100);
            Assert.False(batch.IsCompleted);                  // blocked while paused
            Assert.Empty(sink.Written);

            await pause.DisposeAsync();
            Assert.Equal(1, await batch);
            await pause.DisposeAsync();                       // idempotent: must not over-release the gate
            Assert.Equal(0, await replicator.ReplicateBatchAsync());
        }

        [Fact]
        public async Task Reset_Is_Refused_While_A_Batch_Is_In_Flight()
        {
            WriteLedger("20261101", "a1");
            var sink = new FakeSink { IngestGate = new TaskCompletionSource() };
            var replicator = Create(sink);

            var batch = replicator.ReplicateBatchAsync();   // owns the gate, but is not a pause
            await Assert.ThrowsAsync<InvalidOperationException>(() => replicator.ResetProjectionAsync());
            Assert.Equal(0, sink.TruncateCalls);

            sink.IngestGate.SetResult();
            Assert.Equal(1, await batch);
        }

        [Fact]
        public async Task Interrupted_Reset_Is_Finished_On_Restart_Instead_Of_Resuming_From_The_Old_Checkpoint()
        {
            WriteLedger("20261101", "a1", "a2");
            var sink = new FakeSink();
            Assert.Equal(2, await Create(sink, batchSize: 10).ReplicateBatchAsync());
            Assert.True(File.Exists(CheckpointPath));

            // Crash after the reset intent was recorded and the store emptied, before the checkpoint was removed.
            File.WriteAllText(CheckpointPath + ".reset-pending", "x");
            await sink.TruncateAsync();

            var restarted = Create(sink, batchSize: 10);
            Assert.Null(restarted.Checkpoint);
            Assert.Equal(2, await restarted.ReplicateBatchAsync());
            Assert.Equal(ExpectedTwoEntries, sink.Written.Select(e => e.LogId));
            Assert.False(File.Exists(CheckpointPath + ".reset-pending"));
        }

        private sealed class FakeSink : IColumnarSinkAdapter
        {
            private readonly object _gate = new();
            private readonly List<TumLogEntry> _written = new();

            public int FailIngestTimes { get; set; }
            public int FailInitializeTimes { get; set; }
            public int InitializeCalls { get; private set; }

            public List<TumLogEntry> Written
            {
                get { lock (_gate) return _written.ToList(); }
            }

            public StorageSinkType SinkType => StorageSinkType.ClickHouseColumnar;
            public bool IsEnabled => true;

            public Task InitializeAsync(CancellationToken cancellationToken = default)
            {
                InitializeCalls++;
                if (FailInitializeTimes-- > 0) throw new HttpRequestException("table missing / store down");
                return Task.CompletedTask;
            }

            /// <summary>When set, ingestion waits on it (to hold a batch in flight).</summary>
            public TaskCompletionSource? IngestGate { get; set; }

            public async Task<int> IngestBatchAsync(IReadOnlyList<TumLogEntry> batch, CancellationToken cancellationToken = default)
            {
                if (FailIngestTimes-- > 0) throw new HttpRequestException("store down");
                if (IngestGate != null) await IngestGate.Task;
                lock (_gate) _written.AddRange(batch);
                return batch.Count;
            }

            public string GetSchemaDefinitionSql() => string.Empty;

            public int TruncateCalls { get; private set; }
            public bool FailTruncate { get; set; }

            public Task TruncateAsync(CancellationToken cancellationToken = default)
            {
                if (FailTruncate) throw new HttpRequestException("store down");
                TruncateCalls++;
                lock (_gate) _written.Clear();
                return Task.CompletedTask;
            }

            public void Dispose() { }
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}
