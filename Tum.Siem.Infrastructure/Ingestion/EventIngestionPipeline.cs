// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Detection;

using Tum.Trust.Security.Infrastructure.Logging;
namespace Tum.Siem.Infrastructure.Ingestion;

/// <summary>
/// Production event ingestion pipeline executing multi-stage threat detection and alerting.
/// </summary>
public sealed class EventIngestionPipeline : IEventIngestionPipeline
{
    private readonly ITumLogEngine _engine;
    private readonly ISigmaRuleEngine _sigma;
    private readonly IDynamicRiskEngine _riskEngine;
    private readonly IThreatAnalyticsEngine _analytics;
    private readonly IAlertDispatcher _alertDispatcher;
    private readonly ISmartSamplingGovernor _governor;
    private readonly SiemServerOptions _options;
    private readonly ILogger<EventIngestionPipeline> _logger;
    private readonly IdentityRiskScorer? _identityRisk;
    private readonly IBehavioralAnalyzer? _behavior;
    private readonly ICanaryTokenService? _canaries;
    private readonly IOtDriftObserver? _otDrift;
    private readonly Tum.Siem.Application.Ports.Identity.ITenantContext? _tenants;
    private readonly IOtTelemetryStore? _otTelemetry;
    private readonly OtActuationLock? _otLock;
    private readonly Tum.Trust.Security.Core.Interfaces.Logging.ITumPiiSanitizer? _pii;
    private readonly ILogSourceActivityTracker? _sourceTracker;
    private readonly IIocMatcher? _ioc;

    public EventIngestionPipeline(
        ITumLogEngine engine,
        ISigmaRuleEngine sigma,
        IDynamicRiskEngine riskEngine,
        IThreatAnalyticsEngine analytics,
        IAlertDispatcher alertDispatcher,
        IOptions<SiemServerOptions> options,
        ILogger<EventIngestionPipeline> logger,
        ISmartSamplingGovernor? governor = null,
        IdentityRiskScorer? identityRisk = null,
        IBehavioralAnalyzer? behavior = null,
        ICanaryTokenService? canaries = null,
        IOtDriftObserver? otDrift = null,
        IOtTelemetryStore? otTelemetry = null,
        Tum.Trust.Security.Core.Interfaces.Logging.ITumPiiSanitizer? piiSanitizer = null,
        Tum.Siem.Application.Ports.Identity.ITenantContext? tenants = null,
        OtActuationLock? otLock = null,
        ILogSourceActivityTracker? sourceTracker = null,
        IIocMatcher? ioc = null)
    {
        _ioc = ioc;
        _tenants = tenants;
        _otLock = otLock;
        _sourceTracker = sourceTracker;
        _otDrift = otDrift;
        _otTelemetry = otTelemetry;
        _pii = piiSanitizer;
        _identityRisk = identityRisk;
        _behavior = behavior;
        _canaries = canaries;
        _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        _sigma = sigma ?? throw new ArgumentNullException(nameof(sigma));
        _riskEngine = riskEngine ?? throw new ArgumentNullException(nameof(riskEngine));
        _analytics = analytics ?? throw new ArgumentNullException(nameof(analytics));
        _alertDispatcher = alertDispatcher ?? throw new ArgumentNullException(nameof(alertDispatcher));
        _options = options?.Value ?? new SiemServerOptions();
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _governor = governor ?? new SmartSamplingGovernor();
    }

    public async Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);

        // 0. Canary check on the raw event: masking below may redact a canary secret, and sampling must never hide one.
        var canary = FindCanary(entry);
        ObserveOt(entry);   // every OT event, telemetry samples included, before routing
        if (canary == null && TryRouteTelemetry(entry) is { } routed)
        {
            return routed;
        }

        var otSnapshot = SnapshotOtIdentity(entry);
        // 1. Process log through TUMLog Core first (PII masking, Inbound threat detection, WORM Merkle chaining)
        // ISO-27001 guarantee: 100% of logs are committed to immutable WORM storage before downstream sampling.
        var processed = await _engine.LogAsync(entry, cancellationToken);
        _sourceTracker?.RecordEntry(_tenants?.TenantId ?? TenantIds.Default, processed);
        if (otSnapshot != null)
        {
            _otLock?.RecordRecentTelemetry(_tenants?.TenantId, otSnapshot);
        }
        if (canary != null)
        {
            await _canaries!.ReportTriggerAsync(canary, "telemetry", processed.ClientIp, $"event {processed.LogId} {processed.EventName}", cancellationToken);
        }

        ObserveIoc(processed);
        return WithBehavior(processed, EvaluateSealed(processed));
    }

    /// <summary>Maximum number of events accepted in a single <see cref="IngestBatchAsync"/> call.</summary>
    public const int MaxBatchSize = 100_000;

    /// <inheritdoc />
    public async Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entries);
        int count = entries.Count;
        if (count > MaxBatchSize)
        {
            throw new ArgumentOutOfRangeException(nameof(entries), count,
                $"Batch size {count} exceeds maximum allowed ({MaxBatchSize}).");
        }

        // Start every seal before awaiting any: the ledger then commits the whole batch with one fsync (group commit).
        // LogMany hands the entries to the ledger in list order, so the chain order is the list order; it masks and inspects
        // them in parallel first (TS-123). OT observation and routing run in list order before that, on the raw entries.
        var sealing = new Task<TumLogEntry>?[count];
        var canaries = entries.Select(e => e == null ? null : FindCanary(e)).ToList();   // raw, before masking
        var routed = new IngestLogResponse?[count];
        var toSeal = new List<int>(count);
        var otSnapshots = new TumLogEntry?[count];
        for (int i = 0; i < count; i++)
        {
            var entry = entries[i];
            if (entry == null)
            {
                sealing[i] = Task.FromException<TumLogEntry>(new ArgumentNullException(nameof(entries)));
                continue;
            }

            try
            {
                ObserveOt(entry);   // every OT event, in order, telemetry samples included, before routing
                routed[i] = canaries[i] == null ? TryRouteTelemetry(entry) : null;
                if (routed[i] == null)
                {
                    otSnapshots[i] = SnapshotOtIdentity(entry);
                }
            }
            catch (Exception ex)
            {
                // One bad record (e.g. a timestamp the OT site offset cannot convert) fails only itself; the rest seal (TS-142).
                sealing[i] = Task.FromException<TumLogEntry>(ex);
                continue;
            }

            if (routed[i] == null)
            {
                toSeal.Add(i);
            }
        }

        var started = _engine.LogMany(toSeal.Select(i => entries[i]).ToList(), cancellationToken);
        for (int k = 0; k < toSeal.Count; k++)
        {
            sealing[toSeal[k]] = started[k];
        }

        // Detection and analytics stay sequential and in list order (correlations depend on it).
        var results = new List<IngestBatchResult>(count);
        Exception? postSealHaltedBy = null;
        for (int i = 0; i < sealing.Length; i++)
        {
            if (routed[i] is { } telemetry)
            {
                results.Add(new IngestBatchResult(telemetry, null));
                continue;
            }

            TumLogEntry? sealedEntry = null;
            try
            {
                sealedEntry = await sealing[i]!.ConfigureAwait(false);
                _sourceTracker?.RecordEntry(_tenants?.TenantId ?? TenantIds.Default, sealedEntry);
                if (otSnapshots[i] is { } otSnapshot)
                {
                    _otLock?.RecordRecentTelemetry(_tenants?.TenantId, otSnapshot);
                }
                if (postSealHaltedBy != null)
                {
                    // An earlier sealed entry in this batch failed post-seal evaluation; defer later sealed entries
                    // too so callers resuming SealedEntry items preserve list-order correlation semantics.
                    results.Add(new IngestBatchResult(null, postSealHaltedBy) { SealedEntry = sealedEntry });
                    continue;
                }

                results.Add(new IngestBatchResult(await ProcessSealedAsync(canaries[i], sealedEntry, cancellationToken).ConfigureAwait(false), null));
            }
            catch (Exception ex)
            {
                if (sealedEntry != null)
                {
                    postSealHaltedBy ??= ex;
                }

                // Sealed but not processed: hand the sealed entry back, so a retry finishes it instead of appending it again.
                results.Add(new IngestBatchResult(null, ex) { SealedEntry = sealedEntry });
            }
        }

        return results;
    }

    /// <inheritdoc />
    public Task<IngestLogResponse> ResumeSealedAsync(TumLogEntry raw, TumLogEntry sealedEntry, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(raw);
        ArgumentNullException.ThrowIfNull(sealedEntry);
        return ProcessSealedAsync(FindCanary(raw), sealedEntry, cancellationToken);
    }

    /// <summary>Everything after the seal: canary report, then evaluation and behavioral scoring.</summary>
    private async Task<IngestLogResponse> ProcessSealedAsync(Tum.Siem.Domain.Entities.Detection.CanaryTokenDto? canary, TumLogEntry sealedEntry, CancellationToken cancellationToken)
    {
        if (canary != null)
        {
            await _canaries!.ReportTriggerAsync(canary, "telemetry", sealedEntry.ClientIp, $"event {sealedEntry.LogId} {sealedEntry.EventName}", cancellationToken).ConfigureAwait(false);
        }

        ObserveIoc(sealedEntry);
        return WithBehavior(sealedEntry, EvaluateSealed(sealedEntry));
    }

    /// <summary>
    /// Behavioral scoring on every sealed event (before sampling could hide the cadence), attached to the response and
    /// alerted with its features.
    /// </summary>
    private IngestLogResponse WithBehavior(TumLogEntry processed, IngestLogResponse response)
    {
        var findings = _behavior?.Observe(processed);
        if (findings is not { Count: > 0 })
        {
            return response;
        }

        foreach (var finding in findings)
        {
            var alert = new AlertNotification
            {
                Title = $"Behavioral anomaly: {finding.Kind} from {finding.Source}",
                Description = finding.Summary + " | " + string.Join(", ", finding.Features.Select(f => $"{f.Key}={f.Value}")),
                RiskScore = finding.Score,
                SeverityBand = finding.Score >= 70 ? RiskSeverityBand.High : RiskSeverityBand.Medium,
                ClientIp = processed.ClientIp,
                Environment = processed.Environment,
                StandardAction = "BEHAVIORAL_" + finding.Kind.ToUpperInvariant().Replace('-', '_'),
                TimestampUtc = processed.TimestampUtc,   // the event's time, so a backfilled event lands right on the timeline
                LogEntry = processed
            };
            _ = InCallerTenant(async () =>
            {
                try
                {
                    await _alertDispatcher.DispatchAlertAsync(alert);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to dispatch behavioral alert for EventId: {EventId}", LogText.Sanitize(processed.LogId));
                }
            });
        }

        return response with { BehavioralFindings = findings };
    }

    /// <summary>
    /// Threat-intelligence matching on every sealed event (before sampling could hide it): one alert per matched
    /// indicator, carrying the feed, indicator type and value, dispatched in the event's tenant.
    /// </summary>
    private void ObserveIoc(TumLogEntry entry)
    {
        var matches = _ioc?.Match(entry);
        if (matches is not { Count: > 0 })
        {
            return;
        }

        foreach (var match in matches)
        {
            string type = match.Type.ToString().ToLowerInvariant();
            var alert = new AlertNotification
            {
                Title = $"Threat intel match: {type} {match.Value} ({match.Feed})",
                Description = $"Event field {match.Field} matched {type} indicator {match.Value} from feed {match.Feed}.",
                RiskScore = 80,
                SeverityBand = RiskSeverityBand.High,
                ClientIp = entry.ClientIp,
                Environment = entry.Environment,
                StandardAction = "THREAT_INTEL_IOC_MATCH",
                TimestampUtc = entry.TimestampUtc,
                LogEntry = entry
            };
            _ = InCallerTenant(async () =>
            {
                try
                {
                    await _alertDispatcher.DispatchAlertAsync(alert);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to dispatch IOC alert for EventId: {EventId}", LogText.Sanitize(entry.LogId));
                }
            });
        }
    }

    /// <summary>OT drift and hygiene: alerts for unauthorized writes, off-shift setpoints and baseline drift.</summary>
    private void ObserveOt(TumLogEntry entry)
    {
        var alerts = _otDrift?.Observe(entry);
        if (alerts is not { Count: > 0 })
        {
            return;
        }

        foreach (var a in alerts)
        {
            bool critical = a.Severity == "Critical";
            var alert = new AlertNotification
            {
                Title = $"OT {a.Kind}: {a.DeviceId}",
                Description = a.Summary + " (deterministic statistical baseline, not machine learning)",
                RiskScore = critical ? 95 : 75,
                SeverityBand = critical ? RiskSeverityBand.Critical : RiskSeverityBand.High,
                ClientIp = entry.ClientIp,
                Environment = entry.Environment,
                StandardAction = "OT_" + a.Kind.ToUpperInvariant().Replace('-', '_'),
                TimestampUtc = a.AtUtc,
                LogEntry = entry
            };
            _ = InCallerTenant(async () =>
            {
                try
                {
                    await _alertDispatcher.DispatchAlertAsync(alert);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to dispatch OT alert for EventId: {EventId}", LogText.Sanitize(entry.LogId));
                }
            });
        }
    }

    /// <summary>
    /// An OT telemetry sample goes to the columnar OT store instead of the ledger when one is configured (writes,
    /// setpoints and door states are never routed). Only a sample this process decoded from a raw collector record
    /// qualifies: a caller-supplied event name on structured ingest is sealed as usual. Text fields are PII-masked
    /// first (the ledger path would have masked them). A full buffer drops the sample and says so, rather than pushing
    /// a 1-10 Hz stream onto the ledger's fsync. "Telemetry" means queued, not yet persisted. Null when not routed.
    /// </summary>
    private IngestLogResponse? TryRouteTelemetry(TumLogEntry entry)
    {
        if (_otTelemetry is not { IsEnabled: true } || _pii == null || !Tum.Log.Core.Models.OtSampleProvenance.IsDecodedSample(entry))
        {
            return null;
        }

        var masked = new TumLogEntry
        {
            LogId = entry.LogId,
            TimestampUtc = entry.TimestampUtc,
            EventName = entry.EventName,
            ClientIp = entry.ClientIp,
            // The value is already a validated number; masking applies to the free-text fields (topic, device, zone...).
            Attributes = entry.Attributes?.ToDictionary(
                a => a.Key,
                a => string.Equals(a.Key, Tum.Log.Infrastructure.Decoders.OtFields.MetricValue, StringComparison.OrdinalIgnoreCase) ? a.Value : _pii.SanitizeText(a.Value).SanitizedText,
                StringComparer.OrdinalIgnoreCase)
        };
        bool stored = _otTelemetry.TryAppend(masked);
        if (stored)
        {
            _otLock?.RecordRecentTelemetry(_tenants?.TenantId, entry);
            // A routed sample never reaches the ledger path, so its source is marked alive here (masked attributes).
            _sourceTracker?.RecordEntry(_tenants?.TenantId ?? TenantIds.Default,
                new TumLogEntry { ApplicationName = entry.ApplicationName, ClientIp = entry.ClientIp, Attributes = masked.Attributes });
        }

        return new IngestLogResponse
        {
            LogId = entry.LogId,
            TimestampUtc = entry.TimestampUtc,
            SeverityBand = stored ? "Telemetry" : "TelemetryDropped",
            SampledOut = !stored
        };
    }

    private static TumLogEntry? SnapshotOtIdentity(TumLogEntry entry)
    {
        if (entry.EventName == null || !entry.EventName.StartsWith("OT.", StringComparison.Ordinal) || entry.Attributes == null)
        {
            return null;
        }

        var attrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (entry.Attributes.TryGetValue("device_id", out var device))
        {
            attrs["device_id"] = device;
        }
        if (entry.Attributes.TryGetValue(TumLogAttributes.DestinationIp, out var dst))
        {
            attrs[TumLogAttributes.DestinationIp] = dst;
        }
        if (attrs.Count == 0)
        {
            return null;
        }

        return new TumLogEntry { EventName = entry.EventName, Attributes = attrs };
    }

    private Tum.Siem.Domain.Entities.Detection.CanaryTokenDto? FindCanary(TumLogEntry entry)
        => _canaries?.FindIn(string.Join("\n", entry.PayloadSanitized, entry.RequestPath, entry.UserId, entry.EventName));

    private IngestLogResponse EvaluateSealed(TumLogEntry processed)
    {
        // 2. Smart In-Line Sampling Check for live analytics/alerting (Protects compute/memory from flash crowd saturation)
        var sampling = _governor.Evaluate(processed);
        if (sampling.ShouldSampleOut)
        {
            return new IngestLogResponse
            {
                LogId = processed.LogId,
                SampledOut = true,
                SampleWeight = sampling.SampleWeight,
                TimestampUtc = processed.TimestampUtc,
                SeverityBand = "SampledOut",
                RiskScore = 0.0
            };
        }

        // 2. Evaluate against compiled in-memory Sigma rules
        var sigmaMatches = _sigma.Evaluate(processed);

        // 3. Calculate continuous dynamic risk score (0-100)
        var risk = _riskEngine.EvaluateRisk(processed, sigmaMatches);

        // 4. Record into threat analytics and attack graph
        _analytics.RecordEvent(processed, sigmaMatches);

        // 4b. Risk-based alerting per identity: many low signals about one account become one prioritized alert.
        if (_identityRisk?.Observe(processed, sigmaMatches, risk.Score) is { } identityRisk)
        {
            var rba = new AlertNotification
            {
                Title = $"Identity risk threshold crossed: {identityRisk.Identity} ({identityRisk.Kind})",
                Description = $"Risk {identityRisk.RiskScore:F0} from {identityRisk.Contributions} signal(s) in {IdentityRiskScorer.Window.TotalHours:F0} h (threshold {IdentityRiskScorer.Threshold:F0}). Top rules: {string.Join(", ", identityRisk.TopRules)}.",
                RiskScore = Math.Min(100, identityRisk.RiskScore / IdentityRiskScorer.Threshold * 80),
                SeverityBand = RiskSeverityBand.High,
                ClientIp = processed.ClientIp,
                Environment = processed.Environment,
                StandardAction = "IDENTITY_RBA",
                LogEntry = processed
            };
            _ = InCallerTenant(async () =>
            {
                int delivered = 0;
                try
                {
                    delivered = await _alertDispatcher.DispatchAlertAsync(rba);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to dispatch identity RBA alert for EventId: {EventId}", LogText.Sanitize(processed.LogId));
                }

                if (delivered == 0)
                {
                    // No channel took it: don't let the window's suppression swallow the identity's next alert.
                    _identityRisk.ReleaseAlert(identityRisk);
                }
            });
        }

        // 5. If risk exceeds alert threshold, dispatch real-time alerts asynchronously
        if (risk.ShouldAlert(_options.AlertRiskThreshold))
        {
            var alert = new AlertNotification
            {
                Title = sigmaMatches.Count > 0 ? sigmaMatches[0].RuleTitle : $"Threat Detected: {processed.EventName}",
                Description = $"High risk event with score {risk.Score:F1}/100 detected from {processed.ClientIp}",
                RiskScore = risk.Score,
                SeverityBand = risk.SeverityBand,
                ClientIp = processed.ClientIp,
                Environment = processed.Environment,
                StandardAction = processed.StandardAction,
                MitreTechniques = sigmaMatches.SelectMany(m => m.MitreTechniques).Distinct().ToList(),
                MatchedRules = sigmaMatches.ToList(),
                RiskFactors = risk.Factors,
                LogEntry = processed
            };

            _ = InCallerTenant(async () =>
            {
                try
                {
                    await _alertDispatcher.DispatchAlertAsync(alert);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to dispatch alert for EventId: {EventId}", LogText.Sanitize(processed.LogId));
                }
            });
        }

        return new IngestLogResponse
        {
            LogId = processed.LogId,
            TamperProofHash = processed.TamperProofHash,
            MerkleRoot = processed.MerkleRoot,
            PiiRedacted = processed.PiiRedactedCount,
            RiskScore = risk.Score,
            SeverityBand = risk.SeverityBand.ToString(),
            SigmaMatchesCount = sigmaMatches.Count,
            TimestampUtc = processed.TimestampUtc,
            SampledOut = false,
            SampleWeight = sampling.SampleWeight
        };
    }

    /// <summary>
    /// Runs a background alert dispatch in the tenant of the event that raised it. The tenant is read now: once the
    /// request has finished, its tenant claim is gone, and the alert would otherwise go to the default tenant's channels.
    /// </summary>
    private Task InCallerTenant(Func<Task> work)
    {
        string? tenant = _tenants?.TenantId;
        return Task.Run(async () =>
        {
            using var scope = tenant != null ? Tum.Siem.Domain.Entities.Identity.TenantScope.Use(tenant) : null;
            await work().ConfigureAwait(false);
        }, CancellationToken.None);
    }
}
