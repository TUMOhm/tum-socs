// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Tum.Log.Core.Interfaces;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Ports.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Off-hot-path Sigma 4-stage sandbox explain service and read-only configuration dry-run preview service.
/// Never writes to WORM storage, never mutates live engine snapshots, and never invokes hot-path ingestion evaluation.
/// </summary>
public sealed class SigmaExplainService : ISigmaExplainService
{
    public const int RecentEventLookupLimit = 800;
    public const int MaxIdentifierLength = 128;
    public const int MaxExtractedFieldsPreview = 64;
    public const int MaxFieldPreviewLength = 200;
    public const int MaxPayloadPreviewLength = 512;
    public const int MinTimeoutMs = 1;
    public const int MaxTimeoutMs = 5000;

    private readonly ISigmaRuleEngine _sigmaEngine;
    private readonly ILogDecoderPipeline _decoderPipeline;
    private readonly ITamperProofLogStorage _ledgerStorage;
    private readonly ITumPiiSanitizer _piiSanitizer;

    public SigmaExplainService(
        ISigmaRuleEngine sigmaEngine,
        ILogDecoderPipeline? decoderPipeline = null,
        ITamperProofLogStorage? ledgerStorage = null,
        ITumPiiSanitizer? piiSanitizer = null)
    {
        _sigmaEngine = sigmaEngine ?? throw new ArgumentNullException(nameof(sigmaEngine));
        _decoderPipeline = decoderPipeline ?? LogDecoderPipeline.CreateDefault();
        _ledgerStorage = ledgerStorage ?? throw new ArgumentNullException(nameof(ledgerStorage));
        _piiSanitizer = piiSanitizer ?? new TumPiiSanitizer();
    }

    /// <inheritdoc />
    public Task<SigmaExplainResponse> ExplainAsync(
        SigmaExplainRequest request,
        bool allowStoredEventLookup,
        CancellationToken cancellationToken = default)
        => ExplainInternalAsync(request, allowStoredEventLookup, timeoutOverride: null, cancellationToken);

    /// <summary>
    /// Internal overload allowing deterministic timeout testing (e.g., <see cref="TimeSpan.Zero"/>).
    /// </summary>
    internal async Task<SigmaExplainResponse> ExplainInternalAsync(
        SigmaExplainRequest request,
        bool allowStoredEventLookup,
        TimeSpan? timeoutOverride,
        CancellationToken cancellationToken = default)
    {
        if (request == null)
        {
            throw new ArgumentException("A trace request payload is required.", nameof(request));
        }

        bool hasRawLog = !string.IsNullOrWhiteSpace(request.RawLog);
        bool hasEventId = !string.IsNullOrWhiteSpace(request.EventId);
        if (hasRawLog == hasEventId)
        {
            throw new ArgumentException("Provide either 'rawLog' or 'eventId' (mutually exclusive).", nameof(request));
        }

        ValidateOptionalIdentifier(request.SourceHint, nameof(request.SourceHint));
        ValidateOptionalIdentifier(request.EventId, nameof(request.EventId));
        ValidateOptionalIdentifier(request.RuleId, nameof(request.RuleId));

        if (request.MaxRules.HasValue && request.MaxRules.Value < 1)
        {
            throw new ArgumentException("maxRules must be at least 1.", nameof(request));
        }

        if (request.TimeoutMs.HasValue && (request.TimeoutMs.Value < MinTimeoutMs || request.TimeoutMs.Value > MaxTimeoutMs))
        {
            throw new ArgumentException($"timeoutMs must be between {MinTimeoutMs} and {MaxTimeoutMs}.", nameof(request));
        }

        var (entry, decoderStage) = await ResolveTargetEventAsync(
            request.RawLog,
            request.SourceHint,
            request.EventId,
            allowStoredEventLookup,
            cancellationToken).ConfigureAwait(false);

        int maxRules = request.MaxRules.HasValue
            ? Math.Clamp(request.MaxRules.Value, 1, SigmaExplainTracer.HardMaxRules)
            : SigmaExplainTracer.DefaultMaxRules;

        TimeSpan timeout = timeoutOverride ??
            (request.TimeoutMs.HasValue
                ? TimeSpan.FromMilliseconds(request.TimeoutMs.Value)
                : SigmaExplainTracer.DefaultTimeout);

        // Rules, routing and mode come from one engine state, so a concurrent config change cannot mix them.
        var engineState = _sigmaEngine.GetDiagnosticSnapshot();
        var traceResult = SigmaExplainTracer.Trace(
            entry,
            engineState.Rules,
            engineState.Routing,
            engineState.RuntimeMode,
            _sigmaEngine.GetLogsourceRoutingLimits(),
            ruleIdFilter: request.RuleId,
            maxRules: maxRules,
            timeout: timeout,
            valueSanitizer: value => _piiSanitizer.SanitizeText(value).SanitizedText,
            cancellationToken: cancellationToken);

        return new SigmaExplainResponse
        {
            DecoderStage = decoderStage,
            LogsourceStage = traceResult.LogsourceStage,
            BitmaskStage = traceResult.BitmaskStage,
            RuleTraces = traceResult.RuleTraces,
            MatchedRuleCount = traceResult.MatchedRuleCount,
            EvaluatedRuleCount = traceResult.EvaluatedRuleCount,
            Truncated = traceResult.Truncated,
            TruncatedReason = traceResult.TruncatedReason,
            DurationMs = traceResult.DurationMs,
            Persisted = false
        };
    }

    /// <inheritdoc />
    public async Task<SigmaEngineDryRunResponse> DryRunConfigAsync(
        SigmaEngineDryRunRequest request,
        bool allowStoredEventLookup,
        CancellationToken cancellationToken = default)
    {
        if (request == null)
        {
            throw new ArgumentException("A dry-run preview request payload is required.", nameof(request));
        }

        ValidateOptionalIdentifier(request.SourceHint, nameof(request.SourceHint));
        ValidateOptionalIdentifier(request.EventId, nameof(request.EventId));

        bool hasRawLog = !string.IsNullOrWhiteSpace(request.RawLog);
        bool hasEventId = !string.IsNullOrWhiteSpace(request.EventId);
        if (hasRawLog && hasEventId)
        {
            throw new ArgumentException("Provide at most one of 'rawLog' or 'eventId' for event impact preview.", nameof(request));
        }

        // One engine state is the baseline for both sides of the preview.
        var engineState = _sigmaEngine.GetDiagnosticSnapshot();
        var currentRouting = engineState.Routing;
        var currentMode = engineState.RuntimeMode;
        var limits = _sigmaEngine.GetLogsourceRoutingLimits();

        var mergedAliases = request.LogsourceAliases != null
            ? new Dictionary<string, string>(request.LogsourceAliases, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(currentRouting.Aliases, StringComparer.OrdinalIgnoreCase);

        if (request.AddAlias != null)
        {
            if (string.IsNullOrWhiteSpace(request.AddAlias.From) || string.IsNullOrWhiteSpace(request.AddAlias.To))
            {
                throw new ArgumentException("addAlias requires non-empty 'from' and 'to' values.", nameof(request));
            }

            // Same key normalization as routing validation, so a padded key replaces its existing entry.
            mergedAliases[request.AddAlias.From.Trim().ToLowerInvariant()] = request.AddAlias.To;
        }

        IEnumerable<string> proposedGlobals = request.GlobalBucketProducts != null
            ? request.GlobalBucketProducts
            : currentRouting.GlobalBucketProducts;

        if (!SigmaLogsourceRoutingConfig.TryCreate(
                mergedAliases,
                proposedGlobals,
                limits,
                out var proposedRouting,
                out string? routingError))
        {
            throw new ArgumentException(routingError ?? "Invalid proposed Sigma logsource routing configuration.");
        }

        if (!SigmaEngineConfigService.TryResolveRuntimeMode(
                currentMode,
                request.Mode,
                request.ForceAuditLinear,
                request.HybridLinearThreshold,
                request.GlobalBucketWarningThreshold,
                out var proposedMode,
                out string? modeError))
        {
            throw new ArgumentException(modeError ?? "Invalid proposed Sigma evaluation mode configuration.");
        }

        TumLogEntry? sampleEntry = null;
        if (hasRawLog || hasEventId)
        {
            var resolved = await ResolveTargetEventAsync(
                request.RawLog,
                request.SourceHint,
                request.EventId,
                allowStoredEventLookup,
                cancellationToken).ConfigureAwait(false);
            sampleEntry = resolved.Entry;
        }

        var preview = SigmaExplainTracer.PreviewConfigImpact(
            engineState.Rules,
            currentRouting,
            currentMode,
            proposedRouting!,
            proposedMode!,
            sampleEntry: sampleEntry,
            timeout: SigmaExplainTracer.DefaultTimeout,
            cancellationToken: cancellationToken);

        return new SigmaEngineDryRunResponse
        {
            Before = preview.Before,
            After = preview.After,
            GlobalBucketDelta = preview.GlobalBucketDelta,
            BucketDeltas = preview.BucketDeltas,
            EventImpact = preview.EventImpact,
            EffectiveMode = proposedMode!.EffectiveMode.ToString(),
            EffectiveHybridLinearThreshold = proposedMode.HybridLinearThreshold,
            EffectiveGlobalBucketWarningThreshold = proposedMode.GlobalBucketWarningThreshold,
            EffectiveLogsourceAliases = new Dictionary<string, string>(proposedRouting!.Aliases, StringComparer.Ordinal),
            EffectiveGlobalBucketProducts = proposedRouting.GlobalBucketProducts.ToList(),
            Truncated = preview.Truncated,
            TruncatedReason = preview.TruncatedReason,
            Persisted = false
        };
    }

    private async Task<(TumLogEntry Entry, SigmaDecoderTraceStageDto DecoderStage)> ResolveTargetEventAsync(
        string? rawLog,
        string? sourceHint,
        string? eventId,
        bool allowStoredEventLookup,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(rawLog))
        {
            if (rawLog.Length > LogDecoderPipeline.MaxRawLogLength)
            {
                throw new ArgumentException(
                    $"Raw log exceeds maximum permitted length of {LogDecoderPipeline.MaxRawLogLength} characters.",
                    nameof(rawLog));
            }

            var decoded = _decoderPipeline.Decode(rawLog);
            var entry = decoded.ToTumLogEntry(sourceHint);

            int totalPii = 0;
            var (cleanPayload, payloadHits) = _piiSanitizer.SanitizeText(entry.PayloadSanitized ?? string.Empty);
            entry.PayloadSanitized = cleanPayload;
            totalPii += payloadHits.Count;

            if (!string.IsNullOrEmpty(entry.RequestPath))
            {
                var (cleanPath, pathHits) = _piiSanitizer.SanitizeText(entry.RequestPath);
                entry.RequestPath = cleanPath;
                totalPii += pathHits.Count;
            }

            if (!string.IsNullOrEmpty(entry.UserId))
            {
                var (cleanUser, userHits) = _piiSanitizer.SanitizeText(entry.UserId);
                entry.UserId = cleanUser;
                totalPii += userHits.Count;
            }

            if (entry.Attributes is { Count: > 0 })
            {
                var sanitizedAttrs = new Dictionary<string, string>(entry.Attributes.Count, StringComparer.OrdinalIgnoreCase);
                foreach (var kvp in entry.Attributes)
                {
                    var (cleanVal, attrHits) = _piiSanitizer.SanitizeText(kvp.Value);
                    sanitizedAttrs[kvp.Key] = cleanVal;
                    totalPii += attrHits.Count;
                }
                entry.Attributes = sanitizedAttrs;
            }

            entry.PiiRedactedCount = totalPii;

            var extractedPreview = BuildExtractedFieldsPreview(decoded.ExtractedFields, entry.Attributes);
            var applied = decoded.AppliedDecoders.Count > 0
                ? decoded.AppliedDecoders.ToList()
                : new List<string> { decoded.DecoderName };

            var stage1 = new SigmaDecoderTraceStageDto
            {
                InputKind = "raw_log",
                Success = decoded.Success,
                DecoderName = decoded.DecoderName,
                Format = decoded.Format,
                AppliedDecoders = applied,
                EventName = entry.EventName,
                Severity = entry.Severity,
                ApplicationName = entry.ApplicationName,
                ClientIp = entry.ClientIp,
                RequestPath = entry.RequestPath,
                HttpMethod = entry.HttpMethod,
                StatusCode = entry.StatusCode,
                UserId = entry.UserId,
                LogSource = new SigmaLogSourceTags
                {
                    Product = TumLogAttributes.Get(entry, TumLogAttributes.LogSourceProduct),
                    Service = TumLogAttributes.Get(entry, TumLogAttributes.LogSourceService),
                    Category = TumLogAttributes.Get(entry, TumLogAttributes.LogSourceCategory)
                },
                ExtractedFields = extractedPreview,
                PiiRedactedCount = totalPii,
                SanitizedPayloadPreview = TruncatePreview(entry.PayloadSanitized, MaxPayloadPreviewLength),
                FailureReason = decoded.FailureReason
            };

            return (entry, stage1);
        }

        if (!allowStoredEventLookup)
        {
            throw new UnauthorizedAccessException("The 'logs:read' permission is required to trace a stored event by ID.");
        }

        string trimmedId = eventId!.Trim();
        var recent = await _ledgerStorage.GetRecentEntriesAsync(RecentEventLookupLimit, cancellationToken).ConfigureAwait(false);
        var stored = recent.FirstOrDefault(e => string.Equals(e.LogId, trimmedId, StringComparison.OrdinalIgnoreCase));
        if (stored == null)
        {
            throw new KeyNotFoundException($"No recent stored event found with ID '{trimmedId}'.");
        }

        var (cleanStoredPayload, _) = _piiSanitizer.SanitizeText(stored.PayloadSanitized ?? string.Empty);
        var storedFields = BuildExtractedFieldsPreview(null, stored.Attributes);

        var storedStage1 = new SigmaDecoderTraceStageDto
        {
            InputKind = "stored_event",
            EventId = stored.LogId,
            Success = true,
            DecoderName = "StoredEvent",
            Format = "TamperProofLedger",
            AppliedDecoders = new List<string> { "StoredEvent" },
            EventName = stored.EventName,
            Severity = stored.Severity,
            ApplicationName = stored.ApplicationName,
            ClientIp = stored.ClientIp,
            RequestPath = stored.RequestPath,
            HttpMethod = stored.HttpMethod,
            StatusCode = stored.StatusCode,
            UserId = stored.UserId,
            LogSource = new SigmaLogSourceTags
            {
                Product = TumLogAttributes.Get(stored, TumLogAttributes.LogSourceProduct),
                Service = TumLogAttributes.Get(stored, TumLogAttributes.LogSourceService),
                Category = TumLogAttributes.Get(stored, TumLogAttributes.LogSourceCategory)
            },
            ExtractedFields = storedFields,
            PiiRedactedCount = stored.PiiRedactedCount,
            SanitizedPayloadPreview = TruncatePreview(cleanStoredPayload, MaxPayloadPreviewLength),
            FailureReason = null
        };

        return (stored, storedStage1);
    }

    private Dictionary<string, string> BuildExtractedFieldsPreview(
        Dictionary<string, string>? decodedFields,
        Dictionary<string, string>? entryAttributes)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        void AddRange(Dictionary<string, string>? source)
        {
            if (source == null) return;
            foreach (var kvp in source.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
            {
                if (result.Count >= MaxExtractedFieldsPreview)
                {
                    break;
                }
                if (result.ContainsKey(kvp.Key))
                {
                    continue;
                }

                var (clean, _) = _piiSanitizer.SanitizeText(kvp.Value ?? string.Empty);
                result[kvp.Key] = TruncatePreview(clean, MaxFieldPreviewLength);
            }
        }

        // Entry attributes hold the typed values the rules evaluate (e.g. Hostname taken from 'host'),
        // so they win over a same-named raw decoder field.
        AddRange(entryAttributes);
        AddRange(decodedFields);
        return result;
    }

    private static string TruncatePreview(string? value, int maxLen)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        return value.Length <= maxLen ? value : value[..maxLen] + "...";
    }

    private static void ValidateOptionalIdentifier(string? value, string paramName)
    {
        if (value != null && value.Length > MaxIdentifierLength)
        {
            throw new ArgumentException($"{paramName} exceeds maximum permitted length of {MaxIdentifierLength} characters.", paramName);
        }
    }
}
