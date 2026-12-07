// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.DTOs.Requests;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Log queries are always time-bounded: the console sends a window, and the API defaults to the last 24h.</summary>
public class LogQueryTimeWindowTests
{
    private sealed class CapturingStore : ILogQueryStore
    {
        public EventQueryRequest? Last { get; private set; }

        public Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
        {
            Last = request;
            return Task.FromResult(new EventQueryResult());
        }
    }

    private static (LogsController Controller, CapturingStore Store) Create()
    {
        var store = new CapturingStore();
        var controller = new LogsController(new NoopPipeline(), new TamperProofLogChain(new Core.Models.Logging.TumLogOptions
        {
            StorageDirectory = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "logq_" + Guid.NewGuid().ToString("N"))
        }), store);
        return (controller, store);
    }

    private sealed class NoopPipeline : IEventIngestionPipeline
    {
        public Task<Tum.Siem.Application.Contracts.Ingestion.IngestLogResponse> IngestAsync(Core.Models.Logging.TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }

    [Fact]
    public async Task Query_Without_A_Window_Searches_The_Last_24_Hours()
    {
        var (controller, store) = Create();

        Assert.IsType<OkObjectResult>(await controller.Query(new QueryLogsRequest { Query = "*" }));

        var age = DateTimeOffset.UtcNow - store.Last!.FromUtc!.Value;
        Assert.InRange(age, TimeSpan.FromHours(24) - TimeSpan.FromMinutes(1), TimeSpan.FromHours(24) + TimeSpan.FromMinutes(1));
        // Default end: now, rounded up to the whole second (so the newest events stay in range and concurrent consoles share a query).
        Assert.InRange(DateTimeOffset.UtcNow - store.Last.ToUtc!.Value, TimeSpan.FromSeconds(-1), TimeSpan.FromMinutes(1));
        Assert.Equal(0, store.Last.ToUtc.Value.UtcTicks % TimeSpan.TicksPerSecond);
        Assert.Equal(TimeSpan.FromHours(24), store.Last.ToUtc.Value - store.Last.FromUtc.Value);
    }

    [Fact]
    public async Task Explicit_Window_Is_Passed_Through()
    {
        var (controller, store) = Create();
        var from = DateTimeOffset.UtcNow.AddDays(-7);
        var to = DateTimeOffset.UtcNow.AddDays(-6);

        await controller.Query(new QueryLogsRequest { FromUtc = from, ToUtc = to });

        Assert.Equal(from, store.Last!.FromUtc);
        Assert.Equal(to, store.Last.ToUtc);
    }

    [Fact]
    public async Task Only_An_End_Bound_Gives_A_24h_Window_Before_It()
    {
        var (controller, store) = Create();
        var to = DateTimeOffset.UtcNow.AddDays(-3);

        await controller.Query(new QueryLogsRequest { ToUtc = to });

        Assert.Equal(to - LogsController.DefaultQueryWindow, store.Last!.FromUtc);
    }

    [Fact]
    public async Task End_Too_Early_For_The_Default_Window_Is_A_Bad_Request_Not_A_Crash()
    {
        var (controller, store) = Create();

        var result = await controller.Query(new QueryLogsRequest { ToUtc = DateTimeOffset.MinValue });

        Assert.IsType<BadRequestObjectResult>(result);
        Assert.Null(store.Last);

        // Same instant basis for the check and the subtraction: 12:00-12:00 is 24h after MinValue in UTC, so the window
        // is representable (it used to throw, subtracting 24h from the 12:00 clock time).
        var offsetEnd = new DateTimeOffset(1, 1, 1, 12, 0, 0, TimeSpan.FromHours(-12));
        Assert.IsType<OkObjectResult>(await controller.Query(new QueryLogsRequest { ToUtc = offsetEnd }));
        Assert.Equal(DateTimeOffset.MinValue, store.Last!.FromUtc);
    }

    [Fact]
    public async Task Reversed_Window_Is_Rejected()
    {
        var (controller, store) = Create();

        var result = await controller.Query(new QueryLogsRequest { FromUtc = DateTimeOffset.UtcNow, ToUtc = DateTimeOffset.UtcNow.AddHours(-1) });

        Assert.IsType<BadRequestObjectResult>(result);
        Assert.Null(store.Last);
    }
}
