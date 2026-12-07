// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Core.Interfaces.Logging
{
    /// <summary>
    /// Multi-destination sink dispatcher routing sanitized log entries to configured enterprise targets
    /// (Local WORM, Syslog RFC 5424, OpenSearch, AWS S3, Azure Blob, Kafka).
    /// </summary>
    public interface ILogSinkDispatcher
    {
        /// <summary>
        /// Dispatches a log entry to all active configured destination sinks asynchronously.
        /// </summary>
        /// <param name="entry">The log entry to send.</param>
        /// <param name="cancellationToken">A cancellation token.</param>
        /// <returns>A list of destination sinks that successfully received the entry.</returns>
        Task<List<StorageSinkType>> DispatchAsync(TumLogEntry entry, CancellationToken cancellationToken = default);

        /// <summary>
        /// Starts dispatching a batch of prepared log entries in list order, returning one task per entry.
        /// Implementations backed by group-commit storage override this to enqueue the full batch before sealing.
        /// </summary>
        /// <param name="entries">The prepared log entries to dispatch in order.</param>
        /// <param name="cancellationToken">A cancellation token.</param>
        /// <returns>Dispatch tasks matching <paramref name="entries"/> by index.</returns>
        IReadOnlyList<Task<List<StorageSinkType>>> DispatchMany(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
        {
            System.ArgumentNullException.ThrowIfNull(entries);

            var tasks = new Task<List<StorageSinkType>>[entries.Count];
            for (int i = 0; i < entries.Count; i++)
            {
                tasks[i] = DispatchAsync(entries[i], cancellationToken);
            }

            return tasks;
        }
    }
}
