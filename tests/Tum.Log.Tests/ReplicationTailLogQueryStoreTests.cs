// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Query;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>A query right after an acknowledged ingest finds the event even before it reaches the columnar store.</summary>
public sealed class ReplicationTailLogQueryStoreTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 3, 9, 0, 0, TimeSpan.Zero);
    private static readonly EventQueryEngine Engine = new();

    /// <summary>The columnar store: only the replicated entries, newest first, like ClickHouse.</summary>
    private sealed class Columnar(List<TumLogEntry> replicated, bool down = false, List<TumLogEntry>? replicatedAfterPage = null) : ILogQueryStore
    {
        public int Calls => Requests.Count;

        public List<EventQueryRequest> Requests { get; } = [];

        public Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
        {
            Requests.Add(request);
            if (down)
            {
                throw new LogStoreUnavailableException("columnar store down");
            }

            // replicatedAfterPage: arrived after the page was computed (a shared result), so only the id lookup sees it.
            var visible = request.Query.StartsWith("logid:", StringComparison.Ordinal) ? replicated.Concat(replicatedAfterPage ?? []) : replicated;
            var ordered = visible.OrderByDescending(e => e.TimestampUtc).ThenByDescending(e => e.LogId, StringComparer.Ordinal).ToList();
            var result = Engine.ExecuteQuery(ordered, request);
            result.Backend = LogQueryBackends.ClickHouse;
            return Task.FromResult(result);
        }
    }

    /// <summary>The ledger: answers GetRecentEntriesAsync with fixed entries.</summary>
    public class Ledger : DispatchProxy
    {
        public IReadOnlyList<TumLogEntry> Entries { get; set; } = [];

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => targetMethod!.Name == nameof(ITamperProofLogStorage.GetRecentEntriesAsync)
                ? Task.FromResult(Entries.Take((int)args![0]!).ToList() as IReadOnlyList<TumLogEntry>)
                : throw new NotSupportedException(targetMethod.Name);
    }

    private static ITamperProofLogStorage LedgerOf(params TumLogEntry[] newestFirst)
    {
        var proxy = DispatchProxy.Create<ITamperProofLogStorage, Ledger>();
        ((Ledger)(object)proxy).Entries = newestFirst;
        return proxy;
    }

    private static TumLogEntry Event(string id, int secondsAgo, string name = "AUTH.FAILED")
        => new() { LogId = id, EventName = name, TimestampUtc = Now.AddSeconds(-secondsAgo) };

    private static EventQueryRequest Query(string q = "event:AUTH.FAILED", int limit = 100, int offset = 0)
        => new() { Query = q, FromUtc = Now.AddHours(-1), ToUtc = Now, Limit = limit, Offset = offset };

    [Fact]
    public async Task An_Event_Newer_Than_A_Stale_First_Page_Is_Still_On_It()
    {
        var old = Event("a-old", 60);
        var fresh = Event("b-fresh", 1);   // replicated after the (shared) page was computed
        var columnar = new Columnar([old], replicatedAfterPage: [fresh]);
        var store = new ReplicationTailLogQueryStore(columnar, LedgerOf(fresh, old), Engine);

        var result = await store.QueryAsync(Query());

        Assert.Equal(["b-fresh", "a-old"], result.Items.Select(e => e.LogId).ToArray());
        Assert.Equal(2, result.TotalMatched);
        Assert.Equal(1, columnar.Calls);   // no id lookup needed for entries that belong on the first page
    }

    [Fact]
    public async Task Sub_Millisecond_Ledger_Ticks_Do_Not_Put_An_Entry_Ahead_Of_The_Page()
    {
        // ClickHouse keeps milliseconds: "a" (ledger 10.0005 s) and "b" (10.000 s) tie there, and "b" sorts first by id.
        var b = Event("b", 10);
        var aInLedger = new TumLogEntry { LogId = "a", EventName = "AUTH.FAILED", TimestampUtc = b.TimestampUtc.AddTicks(5_000) };
        var aInClickHouse = new TumLogEntry { LogId = "a", EventName = "AUTH.FAILED", TimestampUtc = b.TimestampUtc };
        var columnar = new Columnar([b, aInClickHouse]);
        var store = new ReplicationTailLogQueryStore(columnar, LedgerOf(aInLedger, b), Engine);

        var result = await store.QueryAsync(Query(limit: 1));

        Assert.Equal(["b"], result.Items.Select(e => e.LogId).ToArray());   // "a" is on page 2, not pushed onto page 1
        Assert.Equal(2, result.TotalMatched);                               // and not counted twice
    }

    [Fact]
    public async Task The_Held_Check_Only_Spans_The_Candidates_Not_The_Whole_Window()
    {
        var onPage = Event("z-page", 1);
        var replicatedOffPage = Event("c-off-page", 30);
        var fresh = Event("b-fresh", 2);
        var columnar = new Columnar([onPage, replicatedOffPage]);
        var store = new ReplicationTailLogQueryStore(columnar, LedgerOf(onPage, fresh, replicatedOffPage), Engine);

        var result = await store.QueryAsync(Query(limit: 1));

        var held = columnar.Requests[1];
        Assert.Equal(Now.AddSeconds(-30).AddMilliseconds(-1), held.FromUtc);   // oldest candidate, not the 1 h window start
        Assert.Equal(Now.AddSeconds(-2).AddMilliseconds(1), held.ToUtc);       // newest candidate
        Assert.Equal(3, result.TotalMatched);                                  // b-fresh found missing, c-off-page found held
    }

    [Fact]
    public async Task A_Tail_Already_Found_Held_Is_Not_Looked_Up_Again()
    {
        var onPage = Event("z-page", 1);
        var replicatedOffPage = Event("c-off-page", 30);
        var fresh = Event("b-fresh", 2);
        var columnar = new Columnar([onPage, replicatedOffPage]);
        var store = new ReplicationTailLogQueryStore(columnar, LedgerOf(onPage, fresh, replicatedOffPage), Engine);

        var first = await store.QueryAsync(Query(limit: 1));
        var second = await store.QueryAsync(Query(limit: 1));

        Assert.Equal(3, first.TotalMatched);
        Assert.Equal(3, second.TotalMatched);                                            // the held and the missing one still count
        Assert.Equal(["logid:b-fresh"], columnar.Requests.Skip(3).Select(r => r.Query)); // only the not-yet-held id is asked again
    }

    /// <summary>Routes to the current tenant's store, like the tenant router in production.</summary>
    private sealed class PerTenant(Dictionary<string, ILogQueryStore> stores, Func<string> tenant) : ILogQueryStore
    {
        public Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
            => stores[tenant()].QueryAsync(request, cancellationToken);
    }

    [Fact]
    public async Task An_Id_Held_By_One_Tenant_Does_Not_Hide_Another_Tenants_Unreplicated_Event()
    {
        // Callers may supply log ids, so two tenants can use the same one (TS-142).
        string tenant = "a";
        var ledger = LedgerOf();
        var columnar = new PerTenant(new()
        {
            ["a"] = new Columnar([Event("z-page-a", 1), Event("x-shared", 30)]),
            ["b"] = new Columnar([Event("z-page-b", 1)])          // b's x-shared is not replicated yet
        }, () => tenant);
        var store = new ReplicationTailLogQueryStore(columnar, ledger, Engine, () => tenant);

        ((Ledger)(object)ledger).Entries = [Event("z-page-a", 1), Event("x-shared", 30)];
        var a = await store.QueryAsync(Query(limit: 1));          // a's x-shared is looked up and found held

        tenant = "b";
        ((Ledger)(object)ledger).Entries = [Event("z-page-b", 1), Event("x-shared", 30)];
        var b = await store.QueryAsync(Query(limit: 1));

        Assert.Equal(2, a.TotalMatched);
        Assert.Equal(2, b.TotalMatched);                            // b's own x-shared still counts
    }

    [Fact]
    public async Task An_Event_Sealed_But_Not_Yet_Replicated_Is_On_The_First_Page()
    {
        var old = Event("a-old", 60);
        var fresh = Event("b-fresh", 1);
        var store = new ReplicationTailLogQueryStore(new Columnar([old]), LedgerOf(fresh, old), Engine);

        var result = await store.QueryAsync(Query());

        Assert.Equal(["b-fresh", "a-old"], result.Items.Select(e => e.LogId).ToArray());   // newest first
        Assert.Equal(2, result.TotalMatched);
        Assert.Equal(LogQueryBackends.ClickHouse, result.Backend);
    }

    [Fact]
    public async Task A_Replicated_Event_On_Another_Page_Is_Not_Added_Twice()
    {
        var e1 = Event("e1", 3);
        var e2 = Event("e2", 2);
        var e3 = Event("e3", 1);
        var store = new ReplicationTailLogQueryStore(new Columnar([e1, e2, e3]), LedgerOf(e3, e2, e1), Engine);

        var result = await store.QueryAsync(Query(limit: 1));

        Assert.Equal(["e3"], result.Items.Select(e => e.LogId).ToArray());
        Assert.Equal(3, result.TotalMatched);
    }

    [Fact]
    public async Task Later_Pages_Keep_The_Columnar_Page_And_Count_The_Missing_Events()
    {
        var e1 = Event("e1", 3);
        var e2 = Event("e2", 2);
        var fresh = Event("e9-fresh", 1);
        var store = new ReplicationTailLogQueryStore(new Columnar([e1, e2]), LedgerOf(fresh, e2, e1), Engine);

        var result = await store.QueryAsync(Query(limit: 1, offset: 1));

        Assert.Equal(["e1"], result.Items.Select(e => e.LogId).ToArray());
        Assert.Equal(3, result.TotalMatched);
    }

    [Fact]
    public async Task Non_Matching_Fresh_Events_Are_Not_Added_And_Cost_No_Extra_Query()
    {
        var columnar = new Columnar([Event("a", 60)]);
        var store = new ReplicationTailLogQueryStore(columnar, LedgerOf(Event("b", 1, "HTTP.REQUEST"), Event("a", 60)), Engine);

        var result = await store.QueryAsync(Query());

        Assert.Equal(["a"], result.Items.Select(e => e.LogId).ToArray());
        Assert.Equal(1, columnar.Calls);
    }

    [Fact]
    public async Task An_Unreachable_Columnar_Store_Is_Still_Reported_Not_Hidden_By_The_Tail()
        => await Assert.ThrowsAsync<LogStoreUnavailableException>(() =>
            new ReplicationTailLogQueryStore(new Columnar([], down: true), LedgerOf(Event("b", 1)), Engine).QueryAsync(Query()));
}
