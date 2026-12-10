// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Globalization;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Domain.Configuration;

namespace Tum.Siem.Infrastructure.Operations.Diagnostics;

/// <summary>
/// Compares local UTC against configured NTP server(s) via a bounded SNTP v4 query.
/// Warns above <see cref="DiagnosticsOptions.ClockWarnSkewMs"/> (default 1 s) and fails above
/// <see cref="DiagnosticsOptions.ClockFailSkewMs"/> (default 5 s). Never fabricates synchronization
/// when no NTP server is configured.
/// </summary>
public sealed class ClockDiagnosticsChecker
{
    public const string CategoryName = "clock";

    private readonly SiemServerOptions _siemOptions;
    private readonly DiagnosticsOptions _diagnosticsOptions;
    private readonly bool _ntpCheckEnabled;
    private readonly TimeProvider _timeProvider;

    public ClockDiagnosticsChecker(
        SiemServerOptions siemOptions,
        DiagnosticsOptions diagnosticsOptions,
        bool ntpCheckEnabled = true,
        TimeProvider? timeProvider = null)
    {
        _siemOptions = siemOptions ?? throw new ArgumentNullException(nameof(siemOptions));
        _diagnosticsOptions = diagnosticsOptions ?? throw new ArgumentNullException(nameof(diagnosticsOptions));
        _ntpCheckEnabled = ntpCheckEnabled;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task<DiagnosticCheckResult> RunAsync(CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();

        string? configuredHosts = _siemOptions.NtpServerHost?.Trim();
        if (!_ntpCheckEnabled || string.IsNullOrWhiteSpace(configuredHosts))
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = "clock.ntp",
                Name = "NTP Clock Synchronization",
                Category = CategoryName,
                Status = DiagnosticStatus.Warn,
                Message = "NTP server is not configured; local UTC clock skew cannot be verified.",
                Remediation = "Set Siem:NtpServerHost (e.g. pool.ntp.org or an internal NTP server) and ensure Siem:NtpCheckEnabled=true.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = new Dictionary<string, string>
                {
                    ["configured"] = "false"
                }
            };
        }

        int warnMs = Math.Clamp(_diagnosticsOptions.ClockWarnSkewMs, 50, 3_600_000);
        int failMs = Math.Clamp(_diagnosticsOptions.ClockFailSkewMs, warnMs, 3_600_000);
        int timeoutMs = Math.Clamp(_diagnosticsOptions.NtpTimeoutMs, 200, 30_000);
        int port = Math.Clamp(_diagnosticsOptions.NtpPort, 1, 65_535);

        TimeSyncSnapshot snapshot;
        try
        {
            using var client = new NtpTimeSyncService(
                configuredHosts,
                port: port,
                maxDrift: TimeSpan.FromMilliseconds(warnMs),
                timeout: TimeSpan.FromMilliseconds(timeoutMs),
                timeProvider: _timeProvider);

            snapshot = await client.CheckOnceAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ArgumentException ex)
        {
            sw.Stop();
            return new DiagnosticCheckResult
            {
                Id = "clock.ntp",
                Name = "NTP Clock Synchronization",
                Category = CategoryName,
                Status = DiagnosticStatus.Warn,
                Message = $"NTP server is not configured ({ex.Message}).",
                Remediation = "Configure at least one valid NTP hostname or IP in Siem:NtpServerHost.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
            };
        }

        sw.Stop();

        var details = new Dictionary<string, string>
        {
            ["server"] = snapshot.Server,
            ["warnThresholdMs"] = warnMs.ToString(CultureInfo.InvariantCulture),
            ["failThresholdMs"] = failMs.ToString(CultureInfo.InvariantCulture)
        };

        if (snapshot.Stratum.HasValue)
        {
            details["stratum"] = snapshot.Stratum.Value.ToString(CultureInfo.InvariantCulture);
        }

        if (!snapshot.Offset.HasValue)
        {
            return new DiagnosticCheckResult
            {
                Id = "clock.ntp",
                Name = "NTP Clock Synchronization",
                Category = CategoryName,
                Status = DiagnosticStatus.Fail,
                Message = $"Unable to query NTP server '{snapshot.Server}': {snapshot.Error ?? "no response"}.",
                Remediation = "Verify outbound UDP/123 reachability or configure an internal NTP server in Siem:NtpServerHost.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }

        double offsetMs = snapshot.Offset.Value.TotalMilliseconds;
        double absOffsetMs = Math.Abs(offsetMs);
        details["offsetMs"] = offsetMs.ToString("F1", CultureInfo.InvariantCulture);

        if (snapshot.Stratum is 0 or > 15 ||
            (snapshot.Error != null && snapshot.Error.Contains("leap", StringComparison.OrdinalIgnoreCase)))
        {
            return new DiagnosticCheckResult
            {
                Id = "clock.ntp",
                Name = "NTP Clock Synchronization",
                Category = CategoryName,
                Status = DiagnosticStatus.Fail,
                Message = $"NTP server '{snapshot.Server}' reported unsynchronized status: {snapshot.Error}.",
                Remediation = "Point Siem:NtpServerHost to a synchronized Stratum 1–4 NTP server.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }

        if (absOffsetMs > failMs)
        {
            return new DiagnosticCheckResult
            {
                Id = "clock.ntp",
                Name = "NTP Clock Synchronization",
                Category = CategoryName,
                Status = DiagnosticStatus.Fail,
                Message = $"Clock skew {offsetMs.ToString("+0.0;-0.0;0.0", CultureInfo.InvariantCulture)} ms against '{snapshot.Server}' exceeds fail threshold ({failMs} ms).",
                Remediation = "Synchronize the host OS clock immediately (chrony / systemd-timesyncd / w32time) to protect WORM timestamp ordering.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }

        if (absOffsetMs > warnMs)
        {
            return new DiagnosticCheckResult
            {
                Id = "clock.ntp",
                Name = "NTP Clock Synchronization",
                Category = CategoryName,
                Status = DiagnosticStatus.Warn,
                Message = $"Clock skew {offsetMs.ToString("+0.0;-0.0;0.0", CultureInfo.InvariantCulture)} ms against '{snapshot.Server}' exceeds warning threshold ({warnMs} ms).",
                Remediation = "Check host NTP daemon synchronization so clock skew stays below 1 second.",
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                Details = details
            };
        }

        return new DiagnosticCheckResult
        {
            Id = "clock.ntp",
            Name = "NTP Clock Synchronization",
            Category = CategoryName,
            Status = DiagnosticStatus.Pass,
            Message = $"Clock synchronized with '{snapshot.Server}' (offset {offsetMs.ToString("+0.0;-0.0;0.0", CultureInfo.InvariantCulture)} ms, stratum {snapshot.Stratum}).",
            DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
            Details = details
        };
    }
}
