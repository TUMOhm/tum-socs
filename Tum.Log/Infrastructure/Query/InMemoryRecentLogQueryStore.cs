// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Query;

namespace Tum.Trust.Security.Infrastructure.Query
{
    /// <summary>
    /// Fallback query store used when no columnar store is configured: evaluates the query over the
    /// most recent entries held by the WORM ledger. Results are labelled
    /// <see cref="LogQueryBackends.InMemoryRecent"/> so callers know older history was not searched.
    /// </summary>
    public sealed class InMemoryRecentLogQueryStore : ILogQueryStore
    {
        /// <summary>Number of most recent ledger entries searched.</summary>
        public const int WindowSize = 500;

        private readonly ITamperProofLogStorage _storage;
        private readonly IEventQueryEngine _engine;

        public InMemoryRecentLogQueryStore(ITamperProofLogStorage storage, IEventQueryEngine engine)
        {
            _storage = storage ?? throw new ArgumentNullException(nameof(storage));
            _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        }

        /// <inheritdoc />
        public async Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);

            var entries = await _storage.GetRecentEntriesAsync(WindowSize, cancellationToken).ConfigureAwait(false);
            var result = _engine.ExecuteQuery(entries, request);
            result.Backend = LogQueryBackends.InMemoryRecent;
            return result;
        }
    }
}
