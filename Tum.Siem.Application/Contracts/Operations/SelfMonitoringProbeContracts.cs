// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;

namespace Tum.Siem.Application.Contracts.Operations;

/// <summary>
/// Authentic OS-level UDP receive error counters read from the kernel (e.g. Linux <c>/proc/net/snmp</c>).
/// When unsupported on the current OS, <see cref="Supported"/> is false and counters are null (never fabricated).
/// </summary>
public sealed record UdpKernelDropReading(
    bool Supported,
    long? InErrors,
    long? RcvbufErrors,
    string? UnsupportedReason = null);

/// <summary>
/// Real-time depth, capacity, and cumulative drop counter of an ingestion queue or ring buffer.
/// </summary>
public sealed record IngestionQueueReading(
    string QueueName,
    int Depth,
    int Capacity,
    long TotalDropped);

/// <summary>
/// Storage volume capacity reading for WORM ledger disk or ClickHouse disk watermarks.
/// </summary>
public sealed record DiskUsageReading(
    bool Supported,
    bool Configured,
    double? UsedPercent,
    long? TotalBytes,
    long? FreeBytes,
    double? EstimatedDaysRemaining,
    string? MountOrDiskName = null,
    string? ErrorOrReason = null);

/// <summary>
/// Most recent ingestion timestamp observed for a log source within a tenant.
/// </summary>
public sealed record ObservedLogSourceRecord(
    string TenantId,
    string SourceId,
    DateTimeOffset LastSeenUtc);
