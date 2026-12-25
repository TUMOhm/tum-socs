// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>Runs the due report schedules of every tenant, each inside that tenant's scope.</summary>
public sealed class ReportScheduleWorker : BackgroundService
{
    private readonly IReportsCenterService _reports;
    private readonly Func<IReadOnlyList<string>> _tenants;
    private readonly ILogger<ReportScheduleWorker> _logger;
    private readonly TimeSpan _interval;

    public ReportScheduleWorker(IReportsCenterService reports, Func<IReadOnlyList<string>> tenants, ILogger<ReportScheduleWorker> logger, TimeSpan? interval = null)
    {
        _reports = reports ?? throw new ArgumentNullException(nameof(reports));
        _tenants = tenants ?? throw new ArgumentNullException(nameof(tenants));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _interval = interval ?? TimeSpan.FromSeconds(30);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(_interval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                await RunOnceAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    internal async Task RunOnceAsync(CancellationToken stoppingToken)
    {
        IReadOnlyList<string> tenants;
        try
        {
            tenants = _tenants();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Report schedule tenant discovery failed; retrying at the next tick.");
            return;
        }

        foreach (string tenant in tenants)
        {
            try
            {
                using (TenantScope.Use(tenant))
                {
                    await _reports.RunDueSchedulesAsync(stoppingToken).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                _logger.LogWarning(ex, "Report schedules of tenant '{TenantId}' could not be checked; retrying at the next tick.", LogText.Sanitize(tenant));
            }
        }
    }
}
