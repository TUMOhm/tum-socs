// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Continuous SIEM self-monitoring port exposing tenant-scoped health conditions and silent assets.
/// </summary>
public interface ISelfMonitoringService
{
    /// <summary>
    /// Executes one full evaluation pass across OS/pipeline/storage probes and silent-asset checks,
    /// raising or auto-resolving incidents and dispatching alert notifications as needed.
    /// </summary>
    Task<SelfMonitoringSnapshotDto> EvaluateAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Returns the most recently evaluated self-monitoring snapshot filtered strictly to the specified tenant.
    /// Platform-scoped infrastructure conditions are visible only to the platform (<c>default</c>) tenant.
    /// </summary>
    SelfMonitoringSnapshotDto GetSnapshot(string? tenantId = null);
}

/// <summary>
/// Reads authentic OS kernel UDP drop counters (<c>InErrors</c>, <c>RcvbufErrors</c>).
/// </summary>
public interface IUdpKernelDropProbe
{
    UdpKernelDropReading ReadCounters();
}

/// <summary>
/// Reads real queue depth, capacity, and drop counters from active ingestion pipelines and listeners.
/// </summary>
public interface IIngestionQueueProbe
{
    IReadOnlyList<IngestionQueueReading> ReadQueues();
}

/// <summary>
/// Reads authentic disk capacity watermarks for WORM storage and ClickHouse storage.
/// </summary>
public interface IStorageDiskProbe
{
    Task<DiskUsageReading> ReadWormDiskUsageAsync(CancellationToken cancellationToken = default);
    Task<DiskUsageReading> ReadClickHouseDiskUsageAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Lightweight, bounded, tenant-scoped tracker of recently observed log source identifiers during ingestion.
/// </summary>
public interface ILogSourceActivityTracker
{
    void RecordEntry(string tenantId, TumLogEntry entry);
    void RecordActivity(string tenantId, string sourceId, DateTimeOffset timestampUtc);
    IReadOnlyList<ObservedLogSourceRecord> GetObservedSources();
}
