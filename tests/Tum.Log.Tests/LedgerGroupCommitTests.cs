// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    /// <summary>Group commit: concurrent appends share fsyncs, but each receipt still means "durable and chained".</summary>
    public class LedgerGroupCommitTests : IDisposable
    {
        private readonly string _dir = Path.Combine(Path.GetTempPath(), "ledger_group_" + Guid.NewGuid().ToString("N"));

        public void Dispose()
        {
            GC.SuppressFinalize(this);
            if (Directory.Exists(_dir))
            {
                try { Directory.Delete(_dir, true); } catch { }
            }
        }

        private static TumLogEntry Entry(int i) => new() { LogId = $"log-{i}", EventName = "TEST.EVENT" };

        private static int LedgerLines(string dir)
            => Directory.GetFiles(dir, "tumlog_*.jsonl").Sum(f => File.ReadLines(f).Count(l => l.Length > 0));

        [Fact]
        public async Task Concurrent_Appends_Share_Fsyncs_And_Form_One_Verified_Chain()
        {
            const int n = 2000;
            var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });

            var receipts = await Task.WhenAll(Enumerable.Range(0, n).Select(i => Task.Run(() => chain.AppendEntryAsync(Entry(i)))));

            Assert.Equal(n, chain.TotalEntryCount);
            Assert.Equal(n, LedgerLines(_dir));                                   // every acknowledged entry is on disk
            Assert.True(chain.SealedBatchCount < n, $"{chain.SealedBatchCount} batches for {n} entries");
            Assert.True(await chain.VerifyChainIntegrityAsync());

            // Receipts describe one linear chain: n distinct hashes, each linked from exactly one successor.
            var hashes = receipts.Select(r => r.EntryHashSha256).ToHashSet();
            Assert.Equal(n, hashes.Count);
            Assert.Equal(n - 1, receipts.Count(r => hashes.Contains(r.PreviousEntryHashSha256)));

            var restarted = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
            Assert.Equal(n, restarted.TotalEntryCount);
            Assert.True(await restarted.VerifyChainIntegrityAsync());
        }

        [Fact]
        public async Task A_Failed_Batch_Acknowledges_Nothing_And_Leaves_The_Head_Unchanged()
        {
            var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
            await chain.AppendEntryAsync(Entry(0));

            // Make the day's ledger file unwritable by replacing the directory's contents with a same-named directory.
            string file = Directory.GetFiles(_dir, "tumlog_*.jsonl").Single();
            string moved = file + ".bak";
            File.Move(file, moved);
            Directory.CreateDirectory(file);

            await Assert.ThrowsAnyAsync<Exception>(() => chain.AppendEntryAsync(Entry(1)));
            Assert.Equal(1, chain.TotalEntryCount);

            Directory.Delete(file);
            File.Move(moved, file);
            await chain.AppendEntryAsync(Entry(2));

            Assert.Equal(2, chain.TotalEntryCount);
            Assert.Equal(2, LedgerLines(_dir));
            Assert.True(await chain.VerifyChainIntegrityAsync());
        }

        [Fact]
        public async Task More_Than_One_Batch_Of_Queued_Appends_All_Complete()
        {
            const int n = 5000;   // several times MaxGroupCommitEntries queued at once
            var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });

            var all = Task.WhenAll(Enumerable.Range(0, n).Select(i => chain.AppendEntryAsync(Entry(i))));
            Assert.Same(all, await Task.WhenAny(all, Task.Delay(TimeSpan.FromSeconds(60))));

            Assert.Equal(n, chain.TotalEntryCount);
            Assert.True(await chain.VerifyChainIntegrityAsync());
        }

        [Fact]
        public async Task A_Receipt_That_Cannot_Be_Built_Fails_The_Whole_Batch_Before_Anything_Is_Written()
        {
            var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
            await chain.AppendEntryAsync(Entry(0));

            // Retention expiry overflows DateTimeOffset.MaxValue for this entry.
            var poisoned = new TumLogEntry { LogId = "poisoned", EventName = "TEST.EVENT", TimestampUtc = DateTimeOffset.MaxValue.AddDays(-1) };
            var poisonedAppend = chain.AppendEntryAsync(poisoned);
            Assert.Same(poisonedAppend, await Task.WhenAny(poisonedAppend, Task.Delay(TimeSpan.FromSeconds(30))));   // not stranded
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => poisonedAppend);
            Assert.Equal(1, chain.TotalEntryCount);
            Assert.Equal(1, LedgerLines(_dir));

            await chain.AppendEntryAsync(Entry(2));
            Assert.Equal(2, chain.TotalEntryCount);
            Assert.True(await chain.VerifyChainIntegrityAsync());
        }

        /// <summary>Writes the batch, then fails before the fsync completes (once).</summary>
        private sealed class FlushFailsOnceChain(TumLogOptions options) : TamperProofLogChain(options)
        {
            public bool FailNext { get; set; }

            protected override async Task WriteAndSyncAsync(FileStream stream, ReadOnlyMemory<byte> lines)
            {
                await stream.WriteAsync(lines);
                await stream.FlushAsync();
                if (FailNext)
                {
                    FailNext = false;
                    throw new IOException("simulated fsync failure");
                }

                stream.Flush(flushToDisk: true);
            }
        }

        [Fact]
        public async Task A_Batch_Whose_Fsync_Fails_Leaves_No_Bytes_Behind_And_The_Chain_Continues_Linked()
        {
            var chain = new FlushFailsOnceChain(new TumLogOptions { StorageDirectory = _dir });
            await chain.AppendEntryAsync(Entry(0));
            long before = Directory.GetFiles(_dir, "tumlog_*.jsonl").Sum(f => new FileInfo(f).Length);

            chain.FailNext = true;
            await Assert.ThrowsAsync<IOException>(() => chain.AppendEntryAsync(Entry(1)));

            Assert.Equal(before, Directory.GetFiles(_dir, "tumlog_*.jsonl").Sum(f => new FileInfo(f).Length));   // rolled back
            await chain.AppendEntryAsync(Entry(2));
            Assert.Equal(2, LedgerLines(_dir));
            Assert.True(await chain.VerifyChainIntegrityAsync());
            Assert.True(await new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir }).VerifyChainIntegrityAsync());
        }

        [Fact]
        public async Task An_Append_Cancelled_While_Waiting_For_The_Lock_Is_Not_Written()
        {
            var chain = new SlowSyncChain(new TumLogOptions { StorageDirectory = _dir });
            var holder = chain.AppendEntryAsync(Entry(0));          // holds the lock while its fsync is slow
            await chain.Syncing.Task;

            using var cts = new CancellationTokenSource();
            var waiting = chain.AppendEntryAsync(Entry(1), cts.Token);
            cts.Cancel();                                           // cancelled while queued behind the holder
            chain.Release.SetResult();

            await holder;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
            await chain.AppendEntryAsync(Entry(2));

            Assert.Equal(2, chain.TotalEntryCount);
            Assert.DoesNotContain(Directory.GetFiles(_dir, "tumlog_*.jsonl").SelectMany(File.ReadLines), l => l.Contains("\"log-1\""));
            Assert.True(await chain.VerifyChainIntegrityAsync());
        }

        /// <summary>Signals when the first fsync starts and holds it until released.</summary>
        private sealed class SlowSyncChain(TumLogOptions options) : TamperProofLogChain(options)
        {
            public TaskCompletionSource Syncing { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

            protected override async Task WriteAndSyncAsync(FileStream stream, ReadOnlyMemory<byte> lines)
            {
                if (Syncing.TrySetResult())
                {
                    await Release.Task;
                }

                await base.WriteAndSyncAsync(stream, lines);
            }
        }

        [Fact]
        public async Task An_Append_Cancelled_Before_It_Is_Batched_Is_Not_Written()
        {
            var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => chain.AppendEntryAsync(Entry(0), cancelled.Token));
            await chain.AppendEntryAsync(Entry(1));

            Assert.Equal(1, chain.TotalEntryCount);
            Assert.DoesNotContain(Directory.GetFiles(_dir, "tumlog_*.jsonl").SelectMany(File.ReadLines), l => l.Contains("\"log-0\""));
            Assert.True(await chain.VerifyChainIntegrityAsync());
        }
    }
}
