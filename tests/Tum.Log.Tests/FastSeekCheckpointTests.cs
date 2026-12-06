// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;
using Xunit.Abstractions;

namespace Tum.Log.Tests
{
    public sealed class FastSeekCheckpointTests : IDisposable
    {
        private readonly string _tempDir;
        private readonly ITestOutputHelper _output;

        public FastSeekCheckpointTests(ITestOutputHelper output)
        {
            _output = output;
            _tempDir = Path.Combine(Path.GetTempPath(), $"tumlog-fastseek-{Guid.NewGuid():N}");
            Directory.CreateDirectory(_tempDir);
        }

        public void Dispose()
        {
            if (Directory.Exists(_tempDir))
            {
                try { Directory.Delete(_tempDir, recursive: true); } catch { /* best-effort cleanup */ }
            }
        }

        private TumLogOptions CreateOptions() => new()
        {
            StorageDirectory = _tempDir,
            RecentEntryCacheSize = 10
        };

        private static TumLogEntry CreateEntry(string name, int idx) => new()
        {
            EventName = name,
            Category = LogCategory.AuditTrail,
            PayloadSanitized = $"payload-{idx}",
            ClientIp = "10.0.0.1"
        };

        [Fact]
        public async Task MultiDayLedger_WritesCheckpointsOnFirstStart_AndFastSeeksOnSubsequentStarts()
        {
            var options = CreateOptions();
            var writer = new TamperProofLogChain(options);
            for (int i = 0; i < 6; i++)
            {
                await writer.AppendEntryAsync(CreateEntry($"EVT.{i}", i));
            }

            string todayFile = Directory.GetFiles(_tempDir, "tumlog_*.jsonl").Single();
            string[] lines = File.ReadAllLines(todayFile);
            Assert.Equal(6, lines.Length);

            File.WriteAllLines(Path.Combine(_tempDir, "tumlog_20261201.jsonl"), lines[0..2]);
            File.WriteAllLines(Path.Combine(_tempDir, "tumlog_20261202.jsonl"), lines[2..4]);
            File.WriteAllLines(todayFile, lines[4..6]);

            // First startup after historical files exist: scans from genesis and writes .checkpoint.json for completed files.
            var firstRestart = new TamperProofLogChain(options);
            Assert.False(firstRestart.UsedFastSeekCheckpointOnStartup);
            Assert.Equal(6, firstRestart.TotalEntryCount);
            Assert.True(File.Exists(Path.Combine(_tempDir, "tumlog_20261201.jsonl.checkpoint.json")));
            Assert.True(File.Exists(Path.Combine(_tempDir, "tumlog_20261202.jsonl.checkpoint.json")));
            Assert.False(File.Exists(todayFile + ".checkpoint.json"));

            // Second startup: fast-seeks past completed historical files using tumlog_20261202.jsonl.checkpoint.json.
            var fastRestart = new TamperProofLogChain(options);
            Assert.True(fastRestart.UsedFastSeekCheckpointOnStartup);
            Assert.Equal(6, fastRestart.TotalEntryCount);

            var recent = await fastRestart.GetRecentEntriesAsync(10);
            Assert.Equal(6, recent.Count);

            // Appending after fast-seek must continue the chain cleanly and pass full verification.
            var receipt = await fastRestart.AppendEntryAsync(CreateEntry("EVT.6", 6));
            Assert.Equal(7, fastRestart.TotalEntryCount);
            Assert.NotNull(receipt);

            bool isValid = await fastRestart.VerifyChainIntegrityAsync();
            Assert.True(isValid);
        }

        [Fact]
        public async Task TamperedCheckpointHash_FailsClosedAndFallsBackToScan()
        {
            var options = CreateOptions();
            var writer = new TamperProofLogChain(options);
            for (int i = 0; i < 4; i++)
            {
                await writer.AppendEntryAsync(CreateEntry($"EVT.{i}", i));
            }

            string todayFile = Directory.GetFiles(_tempDir, "tumlog_*.jsonl").Single();
            string[] lines = File.ReadAllLines(todayFile);
            string day1 = Path.Combine(_tempDir, "tumlog_20261201.jsonl");
            File.WriteAllLines(day1, lines[0..2]);
            File.WriteAllLines(todayFile, lines[2..4]);

            var seed = new TamperProofLogChain(options);
            Assert.True(File.Exists(day1 + ".checkpoint.json"));

            // Corrupt the checkpoint integrity hash
            string cpPath = day1 + ".checkpoint.json";
            string corrupted = File.ReadAllText(cpPath).Replace("\"checkpointIntegrityHash\": \"", "\"checkpointIntegrityHash\": \"0000");
            File.WriteAllText(cpPath, corrupted);

            var restart = new TamperProofLogChain(options);
            Assert.False(restart.UsedFastSeekCheckpointOnStartup);
            Assert.Equal(4, restart.TotalEntryCount);
        }

        [Fact]
        public async Task ModifiedLedgerFileLength_InvalidatesCheckpoint()
        {
            var options = CreateOptions();
            var writer = new TamperProofLogChain(options);
            for (int i = 0; i < 4; i++)
            {
                await writer.AppendEntryAsync(CreateEntry($"EVT.{i}", i));
            }

            string todayFile = Directory.GetFiles(_tempDir, "tumlog_*.jsonl").Single();
            string[] lines = File.ReadAllLines(todayFile);
            string day1 = Path.Combine(_tempDir, "tumlog_20261201.jsonl");
            File.WriteAllLines(day1, lines[0..2]);
            File.WriteAllLines(todayFile, lines[2..4]);

            var seed = new TamperProofLogChain(options);
            Assert.True(File.Exists(day1 + ".checkpoint.json"));

            // Append extra whitespace to day1 so its file length no longer matches fileLengthBytes in checkpoint
            File.AppendAllText(day1, " \n");

            var restart = new TamperProofLogChain(options);
            Assert.False(restart.UsedFastSeekCheckpointOnStartup);
            Assert.Equal(4, restart.TotalEntryCount);
        }

        [Fact]
        public async Task FastSeekStartupBenchmark_MeasuresColdScanVsCheckpointSeek()
        {
            var options = CreateOptions();
            var writer = new TamperProofLogChain(options);
            const int totalEntries = 10_000;
            const int days = 10;
            int perDay = totalEntries / days;

            for (int offset = 0; offset < totalEntries; offset += 500)
            {
                var batch = Enumerable.Range(offset, 500)
                    .Select(i => writer.AppendEntryAsync(CreateEntry($"BENCH.EVT.{i % 20}", i)));
                await Task.WhenAll(batch);
            }

            string todayFile = Directory.GetFiles(_tempDir, "tumlog_*.jsonl").Single();
            string[] allLines = File.ReadAllLines(todayFile);
            for (int d = 0; d < days - 1; d++)
            {
                string dayFile = Path.Combine(_tempDir, $"tumlog_202611{10 + d:D2}.jsonl");
                File.WriteAllLines(dayFile, allLines[(d * perDay)..((d + 1) * perDay)]);
            }
            File.WriteAllLines(todayFile, allLines[((days - 1) * perDay)..]);

            // Cold startup (no checkpoints yet -> full O(N) scan + writes checkpoints)
            var swCold = Stopwatch.StartNew();
            var coldChain = new TamperProofLogChain(options);
            swCold.Stop();
            Assert.False(coldChain.UsedFastSeekCheckpointOnStartup);
            Assert.Equal(totalEntries, coldChain.TotalEntryCount);

            // Warm-up + 20 fast-seek restarts
            _ = new TamperProofLogChain(options);
            var samplesMs = new List<double>(20);
            for (int run = 0; run < 20; run++)
            {
                var sw = Stopwatch.StartNew();
                var fast = new TamperProofLogChain(options);
                sw.Stop();
                Assert.True(fast.UsedFastSeekCheckpointOnStartup);
                Assert.Equal(totalEntries, fast.TotalEntryCount);
                samplesMs.Add(sw.Elapsed.TotalMilliseconds);
            }

            samplesMs.Sort();
            double p50 = samplesMs[samplesMs.Count / 2];
            double p90 = samplesMs[(int)(samplesMs.Count * 0.90)];
            double p99 = samplesMs[^1];
            _output.WriteLine(
                $"BENCHMARK_FAST_SEEK entries={totalEntries} days={days} coldScanMs={swCold.Elapsed.TotalMilliseconds:F2} fastSeekP50Ms={p50:F2} fastSeekP90Ms={p90:F2} fastSeekP99Ms={p99:F2}");
        }
    }
}
