// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Risk;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Alert-storm clustering in front of the real dispatcher. Repeats of the same alert (title, source, action) beyond
/// <see cref="BurstPerWindow"/> within <see cref="Window"/> are held back and later reported as one summary, so a decoy
/// flood cannot bury a distinct low-volume high-severity alert: every distinct alert still goes straight through.
/// ponytail: in-memory per instance; summaries are flushed when the same alert recurs after its window or on
/// <see cref="FlushExpired"/> (called on every dispatch), so a storm that just stops is summarized on the next alert.
/// </summary>
public sealed class AlertStormShield : IAlertDispatcher
{
    public const int BurstPerWindow = 5;
    public static readonly TimeSpan Window = TimeSpan.FromSeconds(60);

    private sealed class Bucket
    {
        public DateTimeOffset WindowStart;
        public int Count;
        public int Suppressed;
        public AlertNotification? Sample;
    }

    private readonly IAlertDispatcher _inner;
    private readonly TimeProvider _time;
    private readonly Dictionary<string, Bucket> _buckets = new(StringComparer.Ordinal);

    // Buckets in creation (= window start) order, so expiry pops only what has ended instead of scanning every bucket.
    // ponytail: assumes a non-decreasing clock; if it steps back, later buckets just expire behind the head.
    private readonly Queue<(DateTimeOffset Start, string Key)> _expiry = new();
    private readonly object _lock = new();

    public AlertStormShield(IAlertDispatcher inner, TimeProvider? timeProvider = null)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Delivery attempts for a storm summary that reached no channel before it is dropped (and logged).</summary>
    public const int MaxSummaryAttempts = 3;

    // Summaries that reached no channel, retried on the next flush or dispatch.
    // ponytail: a 0 can't tell a failed channel from "no channel enabled", so retries are bounded instead.
    private readonly List<(AlertNotification Summary, int Attempts)> _retry = new();

    /// <summary>Alerts held back so far (for diagnostics and tests).</summary>
    public long TotalSuppressed { get; private set; }

    public void RegisterChannel(AlertChannelConfig channel) => _inner.RegisterChannel(channel);

    public async Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alert);
        string key = $"{alert.Title}|{alert.ClientIp}|{alert.StandardAction}";
        bool forward;
        List<(AlertNotification, int)> summaries;

        lock (_lock)
        {
            // Sampled inside the lock so buckets enter the expiry queue in time order.
            DateTimeOffset now = _time.GetUtcNow();
            summaries = CollectExpiredLocked(now);
            if (!_buckets.TryGetValue(key, out var bucket))
            {
                bucket = new Bucket { WindowStart = now };
                _buckets[key] = bucket;
                _expiry.Enqueue((now, key));
            }

            bucket.Count++;
            forward = bucket.Count <= BurstPerWindow;
            if (!forward)
            {
                bucket.Suppressed++;
                bucket.Sample = alert;
                TotalSuppressed++;
            }
        }

        await SendSummariesAsync(summaries, cancellationToken).ConfigureAwait(false);

        // The result is this alert's own delivery count (0 when held back), never the summaries'.
        return forward ? await _inner.DispatchAlertAsync(alert, cancellationToken).ConfigureAwait(false) : 0;
    }

    /// <summary>Sends the summaries of windows that have ended (also done on every dispatch).</summary>
    public async Task FlushExpired(CancellationToken cancellationToken = default)
    {
        List<(AlertNotification, int)> summaries;
        lock (_lock)
        {
            summaries = CollectExpiredLocked(_time.GetUtcNow());
        }

        await SendSummariesAsync(summaries, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Sends summaries; one that reached no channel is kept for another attempt (up to <see cref="MaxSummaryAttempts"/>).
    /// One that reached any channel is never replayed.
    /// </summary>
    private async Task SendSummariesAsync(List<(AlertNotification Summary, int Attempts)> summaries, CancellationToken cancellationToken)
    {
        for (int i = 0; i < summaries.Count; i++)
        {
            var (summary, attempts) = summaries[i];
            int delivered = 0;
            try
            {
                delivered = await _inner.DispatchAlertAsync(summary, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Put back what was never attempted (counts unchanged). The interrupted one may already have reached a
                // channel, so it is not replayed.
                lock (_lock)
                {
                    _retry.AddRange(summaries.Skip(i + 1));
                }

                throw;
            }
            catch (Exception)
            {
                // treated as not delivered
            }

            if (delivered == 0 && attempts + 1 < MaxSummaryAttempts)
            {
                lock (_lock)
                {
                    _retry.Add((summary, attempts + 1));
                }
            }
        }
    }

    private List<(AlertNotification, int)> CollectExpiredLocked(DateTimeOffset now)
    {
        var summaries = new List<(AlertNotification, int)>(_retry);
        _retry.Clear();
        while (_expiry.Count > 0 && now - _expiry.Peek().Start >= Window)
        {
            var (start, key) = _expiry.Dequeue();
            if (!_buckets.TryGetValue(key, out var bucket) || bucket.WindowStart != start)
            {
                continue;
            }

            if (bucket.Suppressed > 0 && bucket.Sample is { } sample)
            {
                summaries.Add((new AlertNotification
                {
                    Title = $"Alert storm collapsed: {bucket.Suppressed} more '{sample.Title}'",
                    Description = $"{bucket.Count} identical alerts ('{sample.Title}' from {sample.ClientIp}) in {Window.TotalSeconds:F0} s; the first {BurstPerWindow} were delivered and {bucket.Suppressed} collapsed into this summary. Distinct alerts were not affected.",
                    RiskScore = sample.RiskScore,
                    SeverityBand = sample.SeverityBand >= RiskSeverityBand.High ? sample.SeverityBand : RiskSeverityBand.Medium,
                    ClientIp = sample.ClientIp,
                    Environment = sample.Environment,
                    StandardAction = "ALERT_STORM_SUMMARY",
                    MitreTechniques = sample.MitreTechniques
                }, 0));
            }

            _buckets.Remove(key);
        }

        return summaries;
    }

    public void Dispose() => _inner.Dispose();

    public ValueTask DisposeAsync() => _inner.DisposeAsync();

}

/// <summary>
/// Sends storm summaries when windows end even if no further alert arrives (otherwise a flood that just stops
/// would never report how much it held back). Runs every half window.
/// </summary>
public sealed class AlertStormFlusher : BackgroundService
{
    private readonly IAlertDispatcher _dispatcher;
    private readonly TimeSpan _period;
    private readonly ILogger<AlertStormFlusher> _logger;

    public AlertStormFlusher(IAlertDispatcher dispatcher, ILogger<AlertStormFlusher> logger, TimeSpan? period = null)
    {
        _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _period = period ?? AlertStormShield.Window / 2;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (_dispatcher is not AlertStormShield shield)
        {
            return;
        }

        using var timer = new PeriodicTimer(_period);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                try
                {
                    await shield.FlushExpired(stoppingToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "Alert-storm summary flush failed; retrying at the next tick.");
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }
}
