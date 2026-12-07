// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    /// <summary>
    /// The ledger keeps only a bounded window in memory; verification, export and restart must still
    /// cover the full history on disk.
    /// </summary>
    public class TamperProofLogChainBoundedWindowTests : IDisposable
    {
        private static readonly DateTimeOffset Start = new(2026, 11, 1, 0, 0, 0, TimeSpan.Zero);
        private static readonly string[] ExpectedRestartRecentIds = ["e0029", "e0028", "e0027", "e0026", "e0025"];
        private readonly string _dir = Path.Combine(Path.GetTempPath(), "ledger_window_" + Guid.NewGuid().ToString("N"));

        public void Dispose()
        {
            if (Directory.Exists(_dir))
            {
                try { Directory.Delete(_dir, true); } catch { }
            }
            GC.SuppressFinalize(this);
        }

        private TamperProofLogChain CreateChain(int capacity)
            => new(new TumLogOptions { StorageDirectory = _dir, RecentEntryCacheSize = capacity });

        private static async Task AppendAsync(TamperProofLogChain chain, int from, int count)
        {
            for (int i = from; i < from + count; i++)
            {
                await chain.AppendEntryAsync(new TumLogEntry
                {
                    LogId = $"e{i:D4}",
                    EventName = "AUTH.FAIL",
                    TimestampUtc = Start.AddMinutes(i),
                    PayloadSanitized = $"attempt {i}"
                });
            }
        }

        private static TumAuditExportBundle ParseExport(string json)
            => JsonSerializer.Deserialize(json, TumLogJsonSerializerContext.Default.TumAuditExportBundle)!;

        [Fact]
        public async Task Recent_Window_Is_Capped_At_Capacity_And_Newest_First()
        {
            var chain = CreateChain(capacity: 10);
            await AppendAsync(chain, 0, 100);

            var recent = await chain.GetRecentEntriesAsync(1000);

            Assert.Equal(10, recent.Count);
            Assert.Equal(Enumerable.Range(90, 10).Reverse().Select(i => $"e{i:D4}"), recent.Select(e => e.LogId));
            Assert.Equal(3, (await chain.GetRecentEntriesAsync(3)).Count);
            Assert.Empty(await chain.GetRecentEntriesAsync(0));
        }

        [Fact]
        public async Task Verification_And_Export_Cover_Entries_Outside_The_Window()
        {
            var chain = CreateChain(capacity: 5);
            await AppendAsync(chain, 0, 40);

            Assert.True(await chain.VerifyChainIntegrityAsync());

            var all = ParseExport(await chain.ExportComplianceAuditLogAsync(Start, Start.AddDays(1)));
            Assert.True(all.ChainIntegrityVerified);
            Assert.Equal(40, all.TotalEntriesAudited);
            Assert.Equal("e0000", all.Entries.First().LogId);

            // A range that lies entirely outside the in-memory window.
            var early = ParseExport(await chain.ExportComplianceAuditLogAsync(Start.AddMinutes(10), Start.AddMinutes(19)));
            Assert.Equal(Enumerable.Range(10, 10).Select(i => $"e{i:D4}"), early.Entries.Select(e => e.LogId));
        }

        [Fact]
        public async Task Restart_Restores_Head_And_Window_And_Continues_The_Chain()
        {
            var first = CreateChain(capacity: 5);
            await AppendAsync(first, 0, 30);

            var restarted = CreateChain(capacity: 5);
            var recent = await restarted.GetRecentEntriesAsync(100);
            Assert.Equal(ExpectedRestartRecentIds, recent.Select(e => e.LogId));
            Assert.True(await restarted.VerifyChainIntegrityAsync());

            await AppendAsync(restarted, 30, 3);
            Assert.True(await restarted.VerifyChainIntegrityAsync());
            Assert.Equal(33, ParseExport(await restarted.ExportComplianceAuditLogAsync(Start, Start.AddDays(1))).TotalEntriesAudited);
        }

        [Fact]
        public async Task Tampering_With_An_Entry_Outside_The_Window_Is_Detected()
        {
            var chain = CreateChain(capacity: 5);
            await AppendAsync(chain, 0, 30);

            string file = Directory.GetFiles(_dir, "tumlog_*.jsonl").Single();
            var lines = File.ReadAllLines(file);
            lines[3] = lines[3].Replace("attempt 3", "attempt X", StringComparison.Ordinal);
            File.WriteAllLines(file, lines);

            Assert.False(await chain.VerifyChainIntegrityAsync());

            // Export still returns the data, flagged as unverified, so an auditor can see what was altered.
            var export = ParseExport(await chain.ExportComplianceAuditLogAsync(Start, Start.AddDays(1)));
            Assert.False(export.ChainIntegrityVerified);
            Assert.Equal(30, export.TotalEntriesAudited);
        }

        [Fact]
        public async Task Truncating_The_Ledger_Tail_Is_Detected()
        {
            var chain = CreateChain(capacity: 5);
            await AppendAsync(chain, 0, 30);

            string file = Directory.GetFiles(_dir, "tumlog_*.jsonl").Single();
            var lines = File.ReadAllLines(file);
            File.WriteAllLines(file, lines.Take(lines.Length - 1));

            Assert.False(await chain.VerifyChainIntegrityAsync());
        }

        [Fact]
        public void Capacity_Below_One_Is_Rejected()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => CreateChain(capacity: 0));
        }

        [Fact]
        public async Task Very_Large_Capacity_Does_Not_Overflow_The_Trim_Check()
        {
            // capacity + capacity/4 would overflow int; appends must still succeed and stay readable.
            var chain = CreateChain(capacity: int.MaxValue - 1);
            await AppendAsync(chain, 0, 3);

            Assert.Equal(3, (await chain.GetRecentEntriesAsync(10)).Count);
            Assert.True(await chain.VerifyChainIntegrityAsync());
        }

        [Fact]
        public async Task Export_Contains_Entries_As_Sealed_At_Append_Time()
        {
            // Contract (ITamperProofLogStorage.ExportComplianceAuditLogAsync): delivery status is set after
            // sealing and is not evidence, so the export shows it in its append-time state.
            var options = new TumLogOptions { StorageDirectory = _dir };
            options.AddClickHouseSink(); // destination without an adapter -> delivery fails after the append
            var chain = new TamperProofLogChain(options);
            var dispatcher = new LogSinkDispatcher(options, chain);

            var entry = new TumLogEntry { LogId = "dispatched", EventName = "AUTH.FAIL", TimestampUtc = Start };
            await dispatcher.DispatchAsync(entry);
            Assert.True(entry.FailedSinks.ContainsKey(StorageSinkType.ClickHouseColumnar)); // live object has the outcome

            var exported = Assert.Single(ParseExport(await chain.ExportComplianceAuditLogAsync(Start, Start.AddMinutes(1))).Entries);
            Assert.Equal("dispatched", exported.LogId);
            Assert.Empty(exported.FailedSinks);                       // sealed record predates delivery
            Assert.True(ParseExport(await chain.ExportComplianceAuditLogAsync(Start, Start.AddMinutes(1))).ChainIntegrityVerified);
        }
    }
}
