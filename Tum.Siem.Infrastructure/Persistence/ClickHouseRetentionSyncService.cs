// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Tenancy;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;

namespace Tum.Siem.Infrastructure.Persistence;

/// <summary>
/// Synchronizes runtime retention policy changes to ClickHouse table TTL via <see cref="ClickHouseSinkAdapter"/>.
/// </summary>
public sealed class ClickHouseRetentionSyncService : IClickHouseRetentionSyncPort
{
    private readonly ClickHouseStorageOptions _storageOptions;
    private readonly ClickHouseSinkAdapter? _sinkAdapter;
    private readonly TenantClickHouse? _tenantClickHouse;
    private readonly ILogger<ClickHouseRetentionSyncService> _logger;
    private volatile bool _hasPendingSync;
    private int _lastSyncedRetentionDays = -1;

    public bool HasPendingSync => _hasPendingSync;

    public int? LastSyncedRetentionDays
    {
        get
        {
            int v = Volatile.Read(ref _lastSyncedRetentionDays);
            return v >= 0 ? v : null;
        }
    }

    public ClickHouseRetentionSyncService(
        IOptions<ClickHouseStorageOptions> storageOptions,
        ClickHouseSinkAdapter? sinkAdapter = null,
        ILogger<ClickHouseRetentionSyncService>? logger = null,
        TenantClickHouse? tenantClickHouse = null)
    {
        _storageOptions = storageOptions?.Value ?? throw new ArgumentNullException(nameof(storageOptions));
        _sinkAdapter = sinkAdapter;
        _tenantClickHouse = tenantClickHouse;
        _logger = logger ?? NullLogger<ClickHouseRetentionSyncService>.Instance;
    }

    public async Task<ClickHouseRetentionSyncResult> ApplyRetentionDaysAsync(int retentionDays, CancellationToken cancellationToken = default)
    {
        if (retentionDays < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(retentionDays), "RetentionDays must be >= 0.");
        }

        int effectiveDays = retentionDays > 0 ? Math.Max(90, retentionDays) : 0;
        _storageOptions.RetentionDays = effectiveDays;

        if (!_storageOptions.IsConfigured || _sinkAdapter == null)
        {
            _hasPendingSync = false;
            return new ClickHouseRetentionSyncResult(
                Applied: false,
                Skipped: true,
                EffectiveRetentionDays: effectiveDays);
        }

        _hasPendingSync = true;
        try
        {
            await _sinkAdapter.UpdateRetentionDaysAsync(retentionDays, cancellationToken).ConfigureAwait(false);
            if (_tenantClickHouse != null)
            {
                await _tenantClickHouse.UpdateRetentionDaysAsync(retentionDays, cancellationToken).ConfigureAwait(false);
            }
            Volatile.Write(ref _lastSyncedRetentionDays, effectiveDays);
            _hasPendingSync = false;
            return new ClickHouseRetentionSyncResult(
                Applied: true,
                Skipped: false,
                EffectiveRetentionDays: effectiveDays);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(
                ex,
                "Failed to apply ClickHouse MODIFY TTL for retentionDays={RetentionDays} (effective={EffectiveDays}).",
                retentionDays,
                effectiveDays);
            return new ClickHouseRetentionSyncResult(
                Applied: false,
                Skipped: false,
                EffectiveRetentionDays: effectiveDays,
                ErrorMessage: ex.Message);
        }
    }
}
