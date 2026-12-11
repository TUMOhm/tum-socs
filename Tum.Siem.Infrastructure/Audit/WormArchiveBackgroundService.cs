// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;

namespace Tum.Siem.Infrastructure.Audit;

/// <summary>
/// Periodic background lifecycle worker that copies aged, sealed WORM segments to cold archive across all
/// configured tenants (and optionally evaluates retention purge when <see cref="WormArchiveOptions.AutoPurgeExpiredSegments"/>
/// is explicitly enabled). Live segments are never moved or deleted by archiving.
/// </summary>
public sealed class WormArchiveBackgroundService : BackgroundService
{
    private readonly WormArchiveService _archiveService;
    private readonly WormArchiveOptions _options;
    private readonly ILogger<WormArchiveBackgroundService> _logger;

    public WormArchiveBackgroundService(
        WormArchiveService archiveService,
        IOptions<WormArchiveOptions> options,
        ILogger<WormArchiveBackgroundService> logger)
    {
        _archiveService = archiveService ?? throw new ArgumentNullException(nameof(archiveService));
        _options = (options ?? throw new ArgumentNullException(nameof(options))).Value;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromMinutes(Math.Clamp(_options.CheckIntervalMinutes, 1, 1440));
        _logger.LogInformation(
            "WORM cold archive background worker started (interval={IntervalMinutes}m, archiveAfterDays={AfterDays}, requireArchiveBeforePurge={RequireArchive}, autoPurge={AutoPurge}).",
            interval.TotalMinutes, _options.ArchiveAfterDays, _options.RequireArchiveBeforePurge, _options.AutoPurgeExpiredSegments);

        // Initial small delay so server startup completes before scanning historical ledger segments.
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunSweepOnceAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }

            try
            {
                await Task.Delay(interval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    public async Task RunSweepOnceAsync(CancellationToken cancellationToken)
    {
        System.Collections.Generic.IReadOnlyList<string> tenantIds;
        try
        {
            tenantIds = _archiveService.DiscoverTenantIds();
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "WORM cold archive sweep failed during tenant directory discovery; will retry on next interval.");
            return;
        }

        foreach (string tenantId in tenantIds)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                break;
            }

            try
            {
                await _archiveService.ArchiveForTenantAsync(
                    tenantId,
                    _options.ArchiveAfterDays,
                    includeAlreadyArchived: false,
                    actor: "system:worm-archive-worker",
                    cancellationToken).ConfigureAwait(false);

                if (_options.AutoPurgeExpiredSegments)
                {
                    await _archiveService.PurgeForTenantAsync(
                        tenantId,
                        dryRun: false,
                        actor: "system:worm-archive-worker",
                        cancellationToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                // Includes an audit append that timed out on its own token: log it, never stop the host.
                _logger.LogError(ex, "WORM cold archive sweep failed for tenant '{TenantId}'.", tenantId);
            }
        }
    }
}
