// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Ingestion;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class TumRingBufferIngestorTests
    {
        [Fact]
        public async Task RingBuffer_ProcessesBatchesAsynchronously()
        {
            var processedBatches = new List<IReadOnlyList<TumLogEntry>>();
            var tcs = new TaskCompletionSource<bool>();
            int expectedCount = 50;

            await using var ingestor = new TumRingBufferIngestor(
                new TumRingBufferOptions
                {
                    Capacity = 1000,
                    BatchSize = 10,
                    FlushIntervalMs = 20
                },
                (batch, ct) =>
                {
                    lock (processedBatches)
                    {
                        var copy = new List<TumLogEntry>(batch);
                        processedBatches.Add(copy);
                        int total = 0;
                        foreach (var b in processedBatches) total += b.Count;
                        if (total >= expectedCount)
                        {
                            tcs.TrySetResult(true);
                        }
                    }
                    return Task.CompletedTask;
                });

            for (int i = 0; i < expectedCount; i++)
            {
                bool enqueued = ingestor.TryEnqueue(new TumLogEntry
                {
                    LogId = $"log-{i}",
                    EventName = "TEST.EVENT"
                });
                Assert.True(enqueued);
            }

            var timeoutTask = Task.Delay(3000);
            var completed = await Task.WhenAny(tcs.Task, timeoutTask);
            Assert.Same(tcs.Task, completed);

            await ingestor.FlushAsync();
            var stats = ingestor.GetStats();

            Assert.Equal(expectedCount, stats.TotalEnqueued);
            Assert.True(stats.TotalProcessed >= expectedCount);
            Assert.Equal(0, stats.TotalDropped);
        }

        [Fact]
        public void RingBuffer_DropOnOverflow_DropsWhenCapacityExceeded()
        {
            int smallCapacity = 5;
            using var ingestor = new TumRingBufferIngestor(
                new TumRingBufferOptions
                {
                    Capacity = smallCapacity,
                    BatchSize = 100,
                    DropOnOverflow = true
                },
                async (batch, ct) =>
                {
                    // Delay to allow queue to fill up
                    await Task.Delay(1000, ct);
                });

            int accepted = 0;
            int dropped = 0;

            for (int i = 0; i < 50; i++)
            {
                if (ingestor.TryEnqueue(new TumLogEntry { LogId = $"drop-test-{i}" }))
                {
                    accepted++;
                }
                else
                {
                    dropped++;
                }
            }

            var stats = ingestor.GetStats();
            Assert.True(dropped > 0, "Expected some items to be dropped when capacity is exceeded");
            Assert.Equal(dropped, stats.TotalDropped);
        }

        [Fact]
        public async Task RingBuffer_DisposeAsync_GivesUpOnAHandlerThatNeverCompletes()
        {
            var never = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var ingestor = new TumRingBufferIngestor(
                new TumRingBufferOptions { Capacity = 100, BatchSize = 5, FlushIntervalMs = 10, DrainTimeoutMs = 200 },
                (_, _) => never.Task);

            for (int i = 0; i < 20; i++)
            {
                Assert.True(ingestor.TryEnqueue(new TumLogEntry { LogId = $"stuck-{i}" }));
            }

            // The shutdown drain used to call the handler with CancellationToken.None and await it, so this never returned.
            await ingestor.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));
        }

        [Fact]
        public async Task RingBuffer_DisposeAsync_LeavesAStillRunningHandlerItsOwnBatch()
        {
            IReadOnlyList<TumLogEntry>? held = null;
            string[] seen = Array.Empty<string>();
            var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var ingestor = new TumRingBufferIngestor(
                new TumRingBufferOptions { Capacity = 100, BatchSize = 5, FlushIntervalMs = 10, DrainTimeoutMs = 200 },
                (batch, _) =>
                {
                    if (held != null) return Task.CompletedTask;
                    held = batch;
                    seen = batch.Select(e => e.LogId).ToArray();
                    started.TrySetResult();
                    return release.Task; // ignores the token, like a sink stuck in a non-cancellable call
                });

            for (int i = 0; i < 20; i++)
            {
                Assert.True(ingestor.TryEnqueue(new TumLogEntry { LogId = $"own-{i}" }));
            }
            await started.Task.WaitAsync(TimeSpan.FromSeconds(10));

            await ingestor.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));
            release.TrySetResult();

            // The worker gave up waiting, but the handler is still running: its list must not be cleared or refilled.
            Assert.Equal(seen, held!.Select(e => e.LogId).ToArray());
        }

        [Fact]
        public async Task RingBuffer_FlushAsync_CompletesWhenBatchHandlerThrows()
        {
            await using var ingestor = new TumRingBufferIngestor(
                new TumRingBufferOptions
                {
                    Capacity = 100,
                    BatchSize = 5,
                    FlushIntervalMs = 10
                },
                (batch, ct) => throw new InvalidOperationException("Simulated sink failure"));

            for (int i = 0; i < 10; i++)
            {
                Assert.True(ingestor.TryEnqueue(new TumLogEntry { LogId = $"fail-{i}" }));
            }

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await ingestor.FlushAsync(cts.Token);
            Assert.False(cts.IsCancellationRequested);
            Assert.Equal(0, ingestor.CurrentQueueDepth);
        }
    }
}
