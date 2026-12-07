// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>TS-143: a batch item that fails must leave its cause in the server log, not only a generic retry hint.</summary>
public class IngestBatchFailureLoggingTests
{
    private sealed class OneFailurePipeline : IEventIngestionPipeline
    {
        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<IngestBatchResult>>(entries
                .Select((e, i) => i == 1
                    ? new IngestBatchResult(null, new IOException("ledger write failed"))
                    : new IngestBatchResult(new IngestLogResponse { LogId = e.LogId }, null))
                .ToList());
    }

    private sealed class NoStore : ILogQueryStore
    {
        public Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
            => Task.FromResult(new EventQueryResult());
    }

    private sealed class ListLogger : ILogger<LogsController>
    {
        public readonly List<(LogLevel Level, Exception? Error, string Message)> Entries = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Entries.Add((logLevel, exception, formatter(state, exception)));
    }

    [Fact]
    public async Task An_Unsealed_Batch_Item_Is_Logged_With_Its_Exception()
    {
        var logger = new ListLogger();
        var storage = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Path.Combine(Path.GetTempPath(), "ts143_" + Guid.NewGuid().ToString("N")) });
        var controller = new LogsController(new OneFailurePipeline(), storage, new NoStore(), logger);

        var result = Assert.IsType<OkObjectResult>(await controller.IngestBatch(
            new List<TumLogEntry?> { new() { LogId = "a" }, new() { LogId = "b" }, new() { LogId = "c" } }, CancellationToken.None));

        var body = Assert.IsType<IngestBatchHttpResponse>(result.Value);
        Assert.Equal(2, body.Sealed);
        var entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains("Batch item 1 of 3", entry.Message);
        Assert.Contains("not sealed", entry.Message);
        Assert.Contains("System.IO.IOException", entry.Message);
        // The exception message may quote unmasked event data: it must not reach the log.
        Assert.Null(entry.Error);
        Assert.DoesNotContain("ledger write failed", entry.Message);
    }

    private sealed class SharedFailurePipeline : IEventIngestionPipeline
    {
        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
        {
            var halted = new InvalidOperationException("evaluation failed");   // deferred entries share the first failure
            return Task.FromResult<IReadOnlyList<IngestBatchResult>>(entries
                .Select(e => new IngestBatchResult(null, halted) { SealedEntry = e }).ToList());
        }
    }

    [Fact]
    public async Task A_Failure_Shared_By_Deferred_Items_Is_Logged_Once()
    {
        var logger = new ListLogger();
        var storage = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Path.Combine(Path.GetTempPath(), "ts143_" + Guid.NewGuid().ToString("N")) });
        var controller = new LogsController(new SharedFailurePipeline(), storage, new NoStore(), logger);

        await controller.IngestBatch(new List<TumLogEntry?> { new() { LogId = "a" }, new() { LogId = "b" }, new() { LogId = "c" } }, CancellationToken.None);

        Assert.Single(logger.Entries);
    }

    private sealed class ThrowingLogger : ILogger<LogsController>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => throw new InvalidOperationException("log sink down");
    }

    [Fact]
    public async Task A_Failing_Logger_Does_Not_Cost_The_Client_Its_Receipt()
    {
        var storage = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Path.Combine(Path.GetTempPath(), "ts143_" + Guid.NewGuid().ToString("N")) });
        var controller = new LogsController(new OneFailurePipeline(), storage, new NoStore(), new ThrowingLogger());

        var result = Assert.IsType<OkObjectResult>(await controller.IngestBatch(
            new List<TumLogEntry?> { new() { LogId = "a" }, new() { LogId = "b" } }, CancellationToken.None));

        Assert.Equal(1, Assert.IsType<IngestBatchHttpResponse>(result.Value).Sealed);
    }
}
