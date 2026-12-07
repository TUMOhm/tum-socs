// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Ports.Operations;
using Tum.Trust.Security.Core.Interfaces;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Runs the residency pre-flight check on a timer, so a destination that turns cross-region at runtime (a channel
/// added, an AI endpoint changed) raises an alert and a WORM record instead of waiting for someone to open the page.
/// Each finding alerts once; it alerts again only after it has cleared and come back. Idle until HomeRegion is set.
/// </summary>
public sealed class ResidencyRuntimeMonitor : BackgroundService
{
    private readonly IResidencyGuardService _residency;
    private readonly ITamperProofLogStorage _ledger;
    private readonly IAlertDispatcher? _alerts;
    private readonly IConfiguration _configuration;
    private readonly ILogger<ResidencyRuntimeMonitor>? _logger;
    private readonly HashSet<string> _open = new(StringComparer.Ordinal);

    public ResidencyRuntimeMonitor(IResidencyGuardService residency, ITamperProofLogStorage ledger, IConfiguration configuration,
        IAlertDispatcher? alerts = null, ILogger<ResidencyRuntimeMonitor>? logger = null)
    {
        _residency = residency ?? throw new ArgumentNullException(nameof(residency));
        _ledger = ledger ?? throw new ArgumentNullException(nameof(ledger));
        _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        _alerts = alerts;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromSeconds(Math.Clamp(_configuration.GetValue("Siem:Residency:MonitorIntervalSeconds", 300), 30, 86_400));
        using var timer = new PeriodicTimer(interval);
        do
        {
            try
            {
                await ScanAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger?.LogWarning(ex, "Residency runtime scan failed; retrying next interval.");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    /// <summary>One pass: returns the findings that were new this pass (each alerted and recorded).</summary>
    public async Task<IReadOnlyList<string>> ScanAsync(CancellationToken cancellationToken = default)
    {
        var check = _residency.Check();
        if (check.HomeRegion == "UNSET")
        {
            return [];
        }

        var current = check.Destinations.Where(d => d.Status != "ok").ToDictionary(d => $"{d.Source}|{d.Host}|{d.Region}|{d.Status}", StringComparer.Ordinal);
        _open.IntersectWith(current.Keys);
        var fresh = new List<string>();
        foreach (var (key, d) in current)
        {
            if (!_open.Add(key))
            {
                continue;
            }

            bool crossRegion = d.Status == "cross-region";
            string summary = $"{d.Source} -> {d.Host} ({(string.IsNullOrEmpty(d.Region) ? "region unknown" : d.Region)}) is {d.Status} for home region {check.HomeRegion}";
            await _ledger.AppendEntryAsync(new TumLogEntry
            {
                EventName = "RESIDENCY.DESTINATION_" + (crossRegion ? "CROSS_REGION" : "UNCLASSIFIED"),
                Category = LogCategory.AuditTrail,
                Severity = crossRegion ? "Critical" : "High",
                UserId = "system",
                ClientIp = "internal",
                PayloadSanitized = $"{summary}. {d.Guidance}"
            }, cancellationToken).ConfigureAwait(false);

            if (_alerts != null)
            {
                await _alerts.DispatchAlertAsync(new AlertNotification
                {
                    Title = crossRegion ? "Data residency: cross-region destination" : "Data residency: unclassified destination",
                    Description = $"{summary}. {d.Guidance}",
                    RiskScore = crossRegion ? 90 : 70,
                    SeverityBand = crossRegion ? RiskSeverityBand.Critical : RiskSeverityBand.High,
                    ClientIp = "internal"
                }, cancellationToken).ConfigureAwait(false);
            }

            fresh.Add(key);
        }

        return fresh;
    }
}
