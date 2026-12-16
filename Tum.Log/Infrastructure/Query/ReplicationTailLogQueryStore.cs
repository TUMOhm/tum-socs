// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;

namespace Tum.Trust.Security.Infrastructure.Query
{
    /// <summary>
    /// Read-your-writes for a columnar store that is filled asynchronously from the WORM ledger: an event is
    /// acknowledged once it is sealed, but reaches the columnar store a moment later. This store runs the query in
    /// the columnar store, evaluates it over the newest ledger entries too, asks the columnar store which of those
    /// matches it already holds, and adds the ones it does not (not yet replicated) to the result.
    /// <para>
    /// The first page gets the missing entries merged in timestamp order; later pages keep the columnar page and only
    /// the total includes them. Only the newest <see cref="TailSize"/> ledger entries are checked: replication lag is
    /// normally a second or two, so that covers it.
    /// </para>
    /// </summary>
    public sealed class ReplicationTailLogQueryStore : ILogQueryStore
    {
        /// <summary>Newest ledger entries checked for not-yet-replicated matches.</summary>
        public const int TailSize = 200;

        private readonly ILogQueryStore _columnar;
        private readonly ITamperProofLogStorage _ledger;
        private readonly IEventQueryEngine _engine;

        // Log ids the columnar store already answered as held. Replication only adds rows, so a held id stays held and
        // needs no second lookup: once ingest pauses, the unchanged tail costs no ClickHouse query at all (TS-124).
        // Keyed by cache scope (the tenant) + log id: callers may supply their own log ids, so an id held in one tenant's
        // projection says nothing about another's (TS-142). Oldest keys are forgotten first.
        // ponytail: assumes the projection is never emptied while its rows are still in the ledger tail (nothing calls
        // ColumnarLedgerReplicator.ResetProjectionAsync since the purge was removed); if a reset path returns, clear this set.
        private const int KnownHeldCapacity = TailSize * 4;
        private readonly object _knownHeldLock = new();
        private readonly HashSet<string> _knownHeld = new(StringComparer.Ordinal);
        private readonly Queue<string> _knownHeldOrder = new();
        private readonly Func<string?> _cacheScope;

        /// <param name="columnar">The columnar store (already routed to the caller's tenant, if any).</param>
        /// <param name="ledger">The WORM ledger (already routed to the caller's tenant, if any).</param>
        /// <param name="engine">Evaluates the query over the ledger tail.</param>
        /// <param name="cacheScope">
        /// Names the projection the current call reads (the tenant); held ids are remembered per scope. Omit when there
        /// is a single projection.
        /// </param>
        public ReplicationTailLogQueryStore(ILogQueryStore columnar, ITamperProofLogStorage ledger, IEventQueryEngine engine, Func<string?>? cacheScope = null)
        {
            _cacheScope = cacheScope ?? (static () => null);
            _columnar = columnar ?? throw new ArgumentNullException(nameof(columnar));
            _ledger = ledger ?? throw new ArgumentNullException(nameof(ledger));
            _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        }

        /// <inheritdoc />
        public async Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);

            var result = await _columnar.QueryAsync(request, cancellationToken).ConfigureAwait(false);

            var tail = await _ledger.GetRecentEntriesAsync(TailSize, cancellationToken).ConfigureAwait(false);
            var tailMatches = _engine.ExecuteQuery(tail, new EventQueryRequest
            {
                Query = request.Query,
                FromUtc = request.FromUtc,
                ToUtc = request.ToUtc,
                Category = request.Category,
                Limit = TailSize,
                Offset = 0
            }).Items;

            var onPage = new HashSet<string>(result.Items.Select(e => e.LogId), StringComparer.Ordinal);
            var candidates = tailMatches.Where(e => !string.IsNullOrEmpty(e.LogId) && !onPage.Contains(e.LogId)).ToList();
            if (candidates.Count == 0)
            {
                return result;
            }

            int limit = Math.Clamp(request.Limit, 1, 10_000);
            var missing = new List<TumLogEntry>();
            if (request.Offset == 0)
            {
                // A matching tail entry that sorts ahead of the first page's last item belongs on that page. If the page lacks
                // it, the entry is not replicated yet or newer than the page (a shared ClickHouse result can be up to a second
                // old); either way it is added without asking the columnar store, so read-your-writes holds (TS-124).
                TumLogEntry? last = result.Items.Count >= limit ? result.Items[^1] : null;
                missing.AddRange(candidates.Where(e => last == null || SortsBefore(e, last)));
                candidates = candidates.Except(missing).ToList();
            }

            string scope = _cacheScope() ?? string.Empty;
            if (candidates.Count > 0)
            {
                lock (_knownHeldLock)
                {
                    candidates = candidates.Where(e => !_knownHeld.Contains(HeldKey(scope, e.LogId))).ToList();
                }
            }

            if (candidates.Count > 0)
            {
                // Which of the rest does the columnar store already hold (on another page)? Ask by id, within the candidates'
                // own time span (±1 ms for millisecond rounding) rather than the whole request range: ClickHouse then reads
                // only the granules of that span instead of scanning the full window again (TS-124).
                var oldest = candidates.Min(e => e.TimestampUtc).AddMilliseconds(-1);
                var newest = candidates.Max(e => e.TimestampUtc).AddMilliseconds(1);
                var candidateIds = candidates
                    .Select(e => e.LogId)
                    .Distinct(StringComparer.Ordinal)
                    .ToList();
                var held = await _columnar.QueryAsync(new EventQueryRequest
                {
                    Query = "*",
                    LogIds = candidateIds,
                    FromUtc = request.FromUtc is { } from && from > oldest ? from : oldest,
                    ToUtc = request.ToUtc is { } to && to < newest ? to : newest,
                    Limit = candidateIds.Count,
                    Offset = 0
                }, cancellationToken).ConfigureAwait(false);
                var heldIds = new HashSet<string>(held.Items.Select(e => e.LogId), StringComparer.Ordinal);
                missing.AddRange(candidates.Where(e => !heldIds.Contains(e.LogId)));
                RememberHeld(heldIds.Select(id => HeldKey(scope, id)));
            }

            if (missing.Count == 0)
            {
                return result;
            }

            result.TotalMatched += missing.Count;
            if (request.Offset == 0)
            {
                // Same order as the columnar store: newest first at millisecond precision (as stored), then log id descending.
                result.Items = result.Items.Concat(missing)
                    .OrderByDescending(e => ToMilliseconds(e.TimestampUtc))
                    .ThenByDescending(e => e.LogId, StringComparer.Ordinal)
                    .Take(limit)
                    .ToList();
            }

            return result;
        }

        /// <summary>
        /// True if <paramref name="entry"/> comes before <paramref name="other"/> in the columnar store's order (newest first,
        /// then log id descending). Compared at millisecond precision, as stored, so a ledger timestamp's extra ticks cannot
        /// put an entry ahead of a row it follows within the same millisecond.
        /// </summary>
        private static bool SortsBefore(TumLogEntry entry, TumLogEntry other)
        {
            long a = ToMilliseconds(entry.TimestampUtc), b = ToMilliseconds(other.TimestampUtc);
            return a > b || (a == b && string.CompareOrdinal(entry.LogId, other.LogId) > 0);
        }

        // Tenant ids are [a-z0-9-] (TenantIds), never '\n', so a key cannot be confused across scopes.
        private static string HeldKey(string scope, string logId) => scope + "\n" + logId;

        private void RememberHeld(IEnumerable<string> keys)
        {
            lock (_knownHeldLock)
            {
                foreach (var key in keys)
                {
                    if (!_knownHeld.Add(key))
                    {
                        continue;
                    }

                    _knownHeldOrder.Enqueue(key);
                    if (_knownHeldOrder.Count > KnownHeldCapacity)
                    {
                        _knownHeld.Remove(_knownHeldOrder.Dequeue());
                    }
                }
            }
        }

        private static long ToMilliseconds(DateTimeOffset value) => value.UtcTicks / TimeSpan.TicksPerMillisecond;
    }
}
