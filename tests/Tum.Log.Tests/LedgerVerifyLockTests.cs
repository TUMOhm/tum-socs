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
    /// <summary>TS-141: a chain verify must not hold the append lock while it scans the ledger.</summary>
    public class LedgerVerifyLockTests : IDisposable
    {
        private readonly string _dir = Path.Combine(Path.GetTempPath(), "ledger_verify_lock_" + Guid.NewGuid().ToString("N"));

        public void Dispose()
        {
            if (Directory.Exists(_dir))
            {
                try { Directory.Delete(_dir, true); } catch { }
            }
            GC.SuppressFinalize(this);
        }

        /// <summary>Pauses one ledger read of a verify (by default the first) until the test releases it.</summary>
        private sealed class PausingChain(TumLogOptions options, Func<string, bool>? pauseOn = null) : TamperProofLogChain(options)
        {
            public readonly TaskCompletionSource ScanStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
            private int _paused;

            protected override Stream OpenLedgerForRead(string path, long offset)
            {
                var inner = base.OpenLedgerForRead(path, offset);
                bool pause = (pauseOn?.Invoke(path) ?? true) && Interlocked.Exchange(ref _paused, 1) == 0;
                return pause ? new PausedStream(inner, this) : inner;
            }

            private sealed class PausedStream(Stream inner, PausingChain chain) : Stream
            {
                public override bool CanRead => true;
                public override bool CanSeek => false;
                public override bool CanWrite => false;
                public override long Length => throw new NotSupportedException();
                public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
                public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer, offset, count).GetAwaiter().GetResult();

                public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
                {
                    chain.ScanStarted.TrySetResult();
                    await chain.Release.Task.ConfigureAwait(false);
                    return await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                }

                public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
                    => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

                public override void Flush() { }
                public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
                public override void SetLength(long value) => throw new NotSupportedException();
                public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

                protected override void Dispose(bool disposing)
                {
                    if (disposing)
                    {
                        inner.Dispose();
                    }

                    base.Dispose(disposing);
                }
            }
        }

        private async Task<PausingChain> SeededChainAsync()
        {
            var chain = new PausingChain(new TumLogOptions { StorageDirectory = _dir });
            for (int i = 0; i < 3; i++)
            {
                await chain.AppendEntryAsync(new TumLogEntry { LogId = $"seed-{i}", EventName = "TEST" });
            }

            return chain;
        }

        [Fact]
        public async Task An_Append_Completes_While_A_Verify_Is_Scanning()
        {
            var chain = await SeededChainAsync();
            var verify = Task.Run(() => chain.VerifyChainIntegrityAsync());
            await chain.ScanStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));

            // With the scan held mid-file, an append must still seal (before TS-141 it waited for the whole scan).
            var append = chain.AppendEntryAsync(new TumLogEntry { LogId = "during-verify", EventName = "TEST" });
            var receipt = await append.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(receipt.IsChainIntact);

            chain.Release.SetResult();
            Assert.True(await verify.WaitAsync(TimeSpan.FromSeconds(10)));   // the final pass picks up the new entry
            Assert.Equal(4, chain.TotalEntryCount);
        }

        [Fact]
        public async Task Junk_Written_Past_The_Head_During_A_Verify_Is_Still_Caught()
        {
            var chain = await SeededChainAsync();
            var verify = Task.Run(() => chain.VerifyChainIntegrityAsync());
            await chain.ScanStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));

            string file = Directory.GetFiles(_dir, "tumlog_*.jsonl").Single();
            File.AppendAllText(file, "{\"LogId\":\"forged\"}" + Environment.NewLine);

            chain.Release.SetResult();
            Assert.False(await verify.WaitAsync(TimeSpan.FromSeconds(10)));
        }

        [Fact]
        public async Task A_Bom_Written_Past_The_Head_During_A_Verify_Is_Still_Caught()
        {
            var chain = await SeededChainAsync();
            var verify = Task.Run(() => chain.VerifyChainIntegrityAsync());
            await chain.ScanStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));

            // The final pass resumes mid-file: a reader that treats these bytes as a preamble would skip them.
            string file = Directory.GetFiles(_dir, "tumlog_*.jsonl").Single();
            using (var fs = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
            {
                fs.Write([0xEF, 0xBB, 0xBF]);
            }

            chain.Release.SetResult();
            Assert.False(await verify.WaitAsync(TimeSpan.FromSeconds(10)));
        }

        [Fact]
        public async Task A_Snapshot_Taken_During_Appends_Reports_The_Verified_Count_And_Newest_Entry()
        {
            var chain = await SeededChainAsync();
            var snapshotTask = Task.Run(() => chain.VerifyChainWithRecentEntriesAsync(10));
            await chain.ScanStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await chain.AppendEntryAsync(new TumLogEntry { LogId = "during-snapshot", EventName = "TEST" }).WaitAsync(TimeSpan.FromSeconds(10));

            chain.Release.SetResult();
            var snapshot = await snapshotTask.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(snapshot.ChainIntact);
            Assert.Equal(4, snapshot.TotalEntryCount);
            Assert.Equal("during-snapshot", snapshot.RecentEntries[0].LogId);
        }

        [Fact]
        public async Task An_Earlier_File_Cut_Short_During_A_Verify_Is_Caught()
        {
            // Two ledger files: an older day with three entries, then today's with three more.
            var first = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
            for (int i = 0; i < 3; i++)
            {
                await first.AppendEntryAsync(new TumLogEntry { LogId = $"old-{i}", EventName = "TEST" });
            }

            string older = Path.Combine(_dir, "tumlog_20200101.jsonl");
            File.Move(Directory.GetFiles(_dir, "tumlog_*.jsonl").Single(), older);
            var chain = new PausingChain(new TumLogOptions { StorageDirectory = _dir }, path => !path.EndsWith("tumlog_20200101.jsonl", StringComparison.Ordinal));
            for (int i = 0; i < 3; i++)
            {
                await chain.AppendEntryAsync(new TumLogEntry { LogId = $"new-{i}", EventName = "TEST" });
            }

            var verify = Task.Run(() => chain.VerifyChainIntegrityAsync());
            await chain.ScanStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));   // the older file has been read

            var lines = File.ReadAllLines(older);
            File.WriteAllLines(older, lines.Take(lines.Length - 1));             // drop its last entry behind the cursor

            chain.Release.SetResult();
            Assert.False(await verify.WaitAsync(TimeSpan.FromSeconds(10)));
        }

        [Fact]
        public async Task A_Record_Missing_Its_Newline_Is_Not_Split_From_The_Next_Append()
        {
            var seed = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
            for (int i = 0; i < 3; i++)
            {
                await seed.AppendEntryAsync(new TumLogEntry { LogId = $"seed-{i}", EventName = "TEST" });
            }

            // A torn tail: the last record is complete JSON but lost its newline, so the next append runs into it.
            string file = Directory.GetFiles(_dir, "tumlog_*.jsonl").Single();
            File.WriteAllText(file, File.ReadAllText(file).TrimEnd('\r', '\n'));
            var chain = new PausingChain(new TumLogOptions { StorageDirectory = _dir });

            var verify = Task.Run(() => chain.VerifyChainIntegrityAsync());
            await chain.ScanStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await chain.AppendEntryAsync(new TumLogEntry { LogId = "joined", EventName = "TEST" }).WaitAsync(TimeSpan.FromSeconds(10));

            chain.Release.SetResult();
            Assert.False(await verify.WaitAsync(TimeSpan.FromSeconds(10)));   // "seed-2joined" is one malformed line
            Assert.False(await chain.VerifyChainIntegrityAsync());            // and a plain verify agrees
        }
    }
}
