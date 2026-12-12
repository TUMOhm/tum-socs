// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Log.Core.Models.Decoders;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Ingestion;

/// <summary>
/// Infrastructure implementation of <see cref="IDecoderPackService"/> backed by an atomic <see cref="DecoderPackStore"/>
/// and PII boundary sanitization for dry-run sample tests.
/// </summary>
public sealed class DecoderPackService : IDecoderPackService
{
    private readonly DecoderPackStore _store;
    private readonly ITumPiiSanitizer _piiSanitizer;

    public DecoderPackService(DecoderPackStore store, ITumPiiSanitizer? piiSanitizer = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _piiSanitizer = piiSanitizer ?? new TumPiiSanitizer();
    }

    public DecoderPackInventoryResult GetInventory() => ToInventory(_store.CurrentSnapshot);

    public DecoderPackInventoryResult Reload()
    {
        // A refused or deferred reload keeps the previous snapshot; report that instead of presenting it as a completed reload.
        DecoderPackSnapshot snapshot = _store.Reload(out DecoderPackReloadOutcome outcome);
        if (outcome == DecoderPackReloadOutcome.Blocked)
        {
            throw new DecoderStudioRecoveryRequiredException(
                "Decoder pack reloads are blocked after a failed Decoder Studio rollback; restore the pack directory and restart the service.");
        }

        if (outcome == DecoderPackReloadOutcome.Deferred)
        {
            throw new DecoderStudioConflictException(
                "A Decoder Studio change is in progress; this reload attempt was deferred behind it and may not take effect if that change rolls back. Check the pack inventory to confirm what is active.");
        }

        return ToInventory(snapshot);
    }

    public ValidateDecoderPackResult ValidateAndTest(string packText, string? sampleLine = null, string? sourceHint = null)
    {
        if (!CompiledDecoderPack.TryCompile(packText, "<inline>", out CompiledDecoderPack? compiled, out List<DecoderPackValidationError> errors) ||
            compiled is null)
        {
            return new ValidateDecoderPackResult
            {
                Valid = false,
                Errors = errors.AsReadOnly(),
                FailureReason = errors.Count > 0 ? errors[0].Message : "Decoder pack validation failed."
            };
        }

        DecoderPackSummary summary = compiled.ToSummary();

        if (string.IsNullOrWhiteSpace(sampleLine))
        {
            return new ValidateDecoderPackResult
            {
                Valid = true,
                Pack = summary,
                LogSource = compiled.LogSource,
                SampleTested = false
            };
        }

        if (sampleLine.Length > LogDecoderPipeline.MaxRawLogLength)
        {
            return new ValidateDecoderPackResult
            {
                Valid = true,
                Pack = summary,
                LogSource = compiled.LogSource,
                SampleTested = true,
                SampleMatched = false,
                SampleDecoded = false,
                FailureReason = $"Sample line exceeds maximum permitted length of {LogDecoderPipeline.MaxRawLogLength} characters."
            };
        }

        string trimmedSample = sampleLine.Trim();
        bool preMatched = compiled.MatchesPreCondition(trimmedSample.AsSpan());
        if (!preMatched)
        {
            return new ValidateDecoderPackResult
            {
                Valid = true,
                Pack = summary,
                LogSource = compiled.LogSource,
                SampleTested = true,
                SampleMatched = false,
                SampleDecoded = false,
                FailureReason = "Sample line did not satisfy the pack's match.literals / match.condition pre-match rule."
            };
        }

        if (!compiled.TryDecode(sampleLine, out var decoded) || decoded is null)
        {
            return new ValidateDecoderPackResult
            {
                Valid = true,
                Pack = summary,
                LogSource = compiled.LogSource,
                SampleTested = true,
                SampleMatched = true,
                SampleDecoded = false,
                FailureReason = $"Pre-match succeeded, but the '{compiled.PrimitiveName}' primitive could not parse the sample line."
            };
        }

        var entry = decoded.ToTumLogEntry(sourceHint);

        // PII-sanitize preview outputs without persisting to WORM storage.
        var piiTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int totalPiiCount = 0;

        string Sanitize(string text)
        {
            if (string.IsNullOrEmpty(text)) return text;
            var (clean, detections) = _piiSanitizer.SanitizeText(text);
            totalPiiCount += detections.Count;
            foreach (var det in detections)
            {
                piiTypes.Add(det.Type.ToString());
            }
            return clean;
        }

        string sanitizedPayload = Sanitize(entry.PayloadSanitized);
        string? sanitizedPath = string.IsNullOrEmpty(entry.RequestPath) ? entry.RequestPath : Sanitize(entry.RequestPath);
        string? sanitizedUser = string.IsNullOrEmpty(entry.UserId) ? entry.UserId : Sanitize(entry.UserId);
        string? sanitizedHostname = string.IsNullOrEmpty(decoded.Hostname) ? decoded.Hostname : Sanitize(decoded.Hostname);
        string? sanitizedApplication = string.IsNullOrEmpty(entry.ApplicationName) ? entry.ApplicationName : Sanitize(entry.ApplicationName);
        string? sanitizedAction = string.IsNullOrEmpty(decoded.Action) ? decoded.Action : Sanitize(decoded.Action);
        string sanitizedEventName = Sanitize(entry.EventName);
        string sanitizedStandardAction = Sanitize(entry.StandardAction);
        string? sanitizedProtocol = string.IsNullOrEmpty(decoded.Protocol) ? decoded.Protocol : Sanitize(decoded.Protocol);
        string? sanitizedHttpMethod = string.IsNullOrEmpty(entry.HttpMethod) ? entry.HttpMethod : Sanitize(entry.HttpMethod);

        var sanitizedExtracted = new Dictionary<string, string>(decoded.ExtractedFields.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in decoded.ExtractedFields)
        {
            sanitizedExtracted[kvp.Key] = Sanitize(kvp.Value);
        }

        var sanitizedAttributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (entry.Attributes is not null)
        {
            foreach (var kvp in entry.Attributes)
            {
                sanitizedAttributes[kvp.Key] = Sanitize(kvp.Value);
            }
        }

        return new ValidateDecoderPackResult
        {
            Valid = true,
            Pack = summary,
            SampleTested = true,
            SampleMatched = true,
            SampleDecoded = true,
            EventName = sanitizedEventName,
            StandardAction = sanitizedStandardAction,
            Category = entry.Category.ToString(),
            Severity = entry.Severity,
            TimestampUtc = entry.TimestampUtc,
            Hostname = sanitizedHostname,
            ApplicationName = sanitizedApplication,
            ClientIp = entry.ClientIp,
            DestinationIp = decoded.DestinationIp,
            SourcePort = decoded.SourcePort,
            DestinationPort = decoded.DestinationPort,
            Protocol = sanitizedProtocol,
            UserId = sanitizedUser,
            HttpMethod = sanitizedHttpMethod,
            RequestPath = sanitizedPath,
            StatusCode = entry.StatusCode,
            Action = sanitizedAction,
            LogSource = compiled.LogSource,
            SanitizedPayload = sanitizedPayload,
            PiiRedactedCount = totalPiiCount,
            RedactedPiiTypes = piiTypes.OrderBy(t => t, StringComparer.Ordinal).ToList(),
            ExtractedFields = sanitizedExtracted,
            Attributes = sanitizedAttributes
        };
    }

    private static DecoderPackInventoryResult ToInventory(DecoderPackSnapshot snapshot) => new()
    {
        Generation = snapshot.Generation,
        LoadedAtUtc = snapshot.LoadedAtUtc,
        DirectoryStatus = snapshot.DirectoryStatus,
        TotalLoaded = snapshot.Packs.Count,
        TotalErrors = snapshot.Errors.Count,
        MaxPackFileBytes = DecoderPackLimits.MaxPackFileBytes,
        Packs = snapshot.Packs.Select(p => p.ToSummary()).ToArray(),
        Errors = snapshot.Errors
    };
}
