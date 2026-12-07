// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Runs every built-in hunt on a schedule (<c>Siem:Hunting:Autonomous:IntervalMinutes</c>, default 15) over the last
/// interval plus the H1 egress allowance, so a pair straddling two runs is still seen. Disable with
/// <c>Siem:Hunting:Autonomous:Enabled=false</c>. A failing run is recorded and the schedule continues.
/// </summary>
public sealed class AutonomousHuntWorker : BackgroundService
{
    private readonly IAutonomousHuntService _hunts;
    private readonly TimeSpan _interval;
    private readonly TimeProvider _time;
    private readonly ILogger<AutonomousHuntWorker> _logger;
    private DateTimeOffset? _lastTo;

    public AutonomousHuntWorker(IAutonomousHuntService hunts, TimeSpan interval, ILogger<AutonomousHuntWorker> logger, TimeProvider? timeProvider = null)
    {
        _hunts = hunts ?? throw new ArgumentNullException(nameof(hunts));
        _interval = interval > TimeSpan.Zero ? interval : TimeSpan.FromMinutes(15);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(_interval, _time);
        do
        {
            await RunAllOnceAsync(stoppingToken).ConfigureAwait(false);
        }
        while (await WaitAsync(timer, stoppingToken).ConfigureAwait(false));
    }

    /// <summary>One scheduled pass over every template.</summary>
    public async Task RunAllOnceAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset to = _time.GetUtcNow();
        foreach (string template in HuntTemplates.All)
        {
            try
            {
                var run = await _hunts.RunAsync(template, WindowStart(template, to, _lastTo), to, "schedule", null, cancellationToken).ConfigureAwait(false);
                if (run.Findings.Count > 0)
                {
                    _logger.LogWarning("Hunt {Template} found {Count} lead(s) (run {RunId})", template, run.Findings.Count, run.Id);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Scheduled hunt {Template} failed", template);
            }
        }

        _lastTo = to;
    }

    /// <summary>
    /// Starts no later than the previous pass's end (a slow pass leaves no gap), minus the template's own correlation
    /// span, so consecutive windows overlap enough for H1's 10-minute pairs and H2's outage-to-burst window.
    /// </summary>
    public DateTimeOffset WindowStart(string template, DateTimeOffset to, DateTimeOffset? lastTo)
    {
        DateTimeOffset start = to - _interval;
        if (lastTo is { } previous && previous < start)
        {
            start = previous;
        }

        start -= AutonomousHuntService.OverlapFor(template);
        return to - start > AutonomousHuntService.MaxWindow ? to - AutonomousHuntService.MaxWindow : start;
    }

    private static async Task<bool> WaitAsync(PeriodicTimer timer, CancellationToken token)
    {
        try
        {
            return await timer.WaitForNextTickAsync(token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }
}
