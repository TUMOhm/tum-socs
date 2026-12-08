// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Sovereign logging and compliance engine coordinating AI PII sanitization, bidirectional threat and leak defense,
    /// endpoint discovery mapping, and multi-sink tamper-proof WORM persistence.
    /// </summary>
    public class TumLogEngine : ITumLogEngine
    {
        private readonly ITumPiiSanitizer _piiSanitizer;
        private readonly ITumThreatDetector _threatDetector;
        private readonly IOutboundLeakDetector _outboundLeakDetector;
        private readonly ITamperProofLogStorage _storage;
        private readonly ILogSinkDispatcher _sinkDispatcher;
        private readonly IEndpointRegistry _endpointRegistry;
        private readonly TumLogOptions _options;
        private readonly ILogger<TumLogEngine> _logger;

        /// <inheritdoc />
        public IEndpointRegistry EndpointRegistry => _endpointRegistry;

        /// <summary>
        /// Initializes a new instance of the <see cref="TumLogEngine"/> class.
        /// </summary>
        /// <param name="piiSanitizer">The PII sanitizer component.</param>
        /// <param name="threatDetector">The threat detector component.</param>
        /// <param name="outboundLeakDetector">The outbound leak detector component.</param>
        /// <param name="storage">The tamper-proof storage component.</param>
        /// <param name="sinkDispatcher">The multi-destination sink dispatcher.</param>
        /// <param name="endpointRegistry">The endpoint and PII registry.</param>
        /// <param name="options">Configuration options.</param>
        /// <param name="logger">Optional logger instance.</param>
        public TumLogEngine(
            ITumPiiSanitizer? piiSanitizer = null,
            ITumThreatDetector? threatDetector = null,
            IOutboundLeakDetector? outboundLeakDetector = null,
            ITamperProofLogStorage? storage = null,
            ILogSinkDispatcher? sinkDispatcher = null,
            IEndpointRegistry? endpointRegistry = null,
            TumLogOptions? options = null,
            ILogger<TumLogEngine>? logger = null)
        {
            _options = options ?? new TumLogOptions();
            _piiSanitizer = piiSanitizer ?? new TumPiiSanitizer();
            _threatDetector = threatDetector ?? new TumThreatDetector(_options);
            _outboundLeakDetector = outboundLeakDetector ?? new OutboundLeakDetector(_piiSanitizer, _options);
            _storage = storage ?? new TamperProofLogChain(_options);
            _sinkDispatcher = sinkDispatcher ?? new LogSinkDispatcher(_options, _storage);
            _endpointRegistry = endpointRegistry ?? new EndpointRegistry();
            _logger = logger ?? NullLogger<TumLogEngine>.Instance;
        }

        /// <inheritdoc />
        public async Task<TumLogEntry> LogAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(entry);

            Prepare(entry);
            return await DispatchPreparedAsync(entry, cancellationToken).ConfigureAwait(false);
        }

        // Below this, a batch is prepared on the calling thread: handing off costs more than it saves.
        private const int ParallelPrepareThreshold = 32;

        // ponytail: half the cores for masking and inspection, so a burst leaves room for queries and replication;
        // make it configurable if a dedicated ingest node wants all of them.
        private static readonly int PrepareParallelism = Math.Max(1, Environment.ProcessorCount / 2);

        /// <inheritdoc />
        /// <remarks>
        /// Masking, inspection and endpoint profiling are independent per entry and already run concurrently for concurrent
        /// requests, so a batch prepares them in parallel; only the hand-off to the sinks stays sequential, in list order
        /// (TS-123: the single syslog consumer spent most of each batch masking one entry after another).
        /// </remarks>
        public IReadOnlyList<Task<TumLogEntry>> LogMany(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(entries);

            var failures = new Exception?[entries.Count];
            void PrepareAt(int i)
            {
                try
                {
                    Prepare(entries[i] ?? throw new ArgumentNullException(nameof(entries), "A batch entry is null."));
                }
                catch (Exception ex)
                {
                    failures[i] = ex;   // fails that entry only, like LogAsync would
                }
            }

            if (entries.Count >= ParallelPrepareThreshold && PrepareParallelism > 1)
            {
                Parallel.For(0, entries.Count, new ParallelOptions { MaxDegreeOfParallelism = PrepareParallelism }, PrepareAt);
            }
            else
            {
                for (int i = 0; i < entries.Count; i++)
                {
                    PrepareAt(i);
                }
            }

            var prepared = new List<TumLogEntry>(entries.Count);
            var preparedIndexes = new List<int>(entries.Count);
            for (int i = 0; i < entries.Count; i++)
            {
                if (failures[i] == null)
                {
                    prepared.Add(entries[i]);
                    preparedIndexes.Add(i);
                }
            }

            var sealing = new Task<TumLogEntry>[entries.Count];
            for (int i = 0; i < entries.Count; i++)
            {
                if (failures[i] is { } failure)
                {
                    sealing[i] = Task.FromException<TumLogEntry>(failure);
                }
            }

            if (prepared.Count > 0)
            {
                var dispatchedTasks = _sinkDispatcher.DispatchMany(prepared, cancellationToken);
                for (int k = 0; k < prepared.Count; k++)
                {
                    sealing[preparedIndexes[k]] = CompletePreparedAsync(prepared[k], dispatchedTasks[k]);
                }
            }

            return sealing;
        }

        private async Task<TumLogEntry> DispatchPreparedAsync(TumLogEntry entry, CancellationToken cancellationToken)
        {
            // 7. Multi-Destination Dispatching (Local WORM, Syslog RFC 5424, OpenSearch, S3)
            var dispatched = await _sinkDispatcher.DispatchAsync(entry, cancellationToken).ConfigureAwait(false);
            entry.DispatchedSinks = dispatched;

            return entry;
        }

        private static async Task<TumLogEntry> CompletePreparedAsync(TumLogEntry entry, Task<List<StorageSinkType>> dispatchTask)
        {
            entry.DispatchedSinks = await dispatchTask.ConfigureAwait(false);
            return entry;
        }

        /// <summary>Steps 1-6 of <see cref="LogAsync"/>: everything before the hand-off to the sinks.</summary>
        private void Prepare(TumLogEntry entry)
        {
            // 1. Standardize Event Name & Action Taxonomy (ISO 27001 standard length limit)
            entry.EventName = StandardEventAction.Normalize(entry.EventName, _options.MaxEventNameLength);
            if (string.IsNullOrEmpty(entry.StandardAction) || entry.StandardAction == "GENERIC.EVENT")
            {
                entry.StandardAction = entry.EventName;
            }

            // 2. Correlation Tracking (Ensure Correlation ID is populated)
            if (string.IsNullOrEmpty(entry.CorrelationId))
            {
                entry.CorrelationId = Guid.NewGuid().ToString("N");
            }

            // Apply defense mode
            entry.DefenseModeApplied = _options.DefenseMode;

            // Structured attributes come from decoders and agents: bound them before anything else reads them.
            entry.Attributes = TumLogAttributes.Normalize(entry.Attributes);

            // 3. Auto Inbound PII Sanitization (Payload, RequestPath query/segments, and UserId)
            bool inboundPiiFound = false;
            // Threat inspection must see secret values the key-value mask hides from storage (an attack can sit inside
            // token=...). It gets the PII-sanitized payload from before that mask, as before the mask existed.
            string? payloadForInspection = entry.PayloadSanitized;
            if (_options.EnableAutoPiiMasking)
            {
                if (!string.IsNullOrEmpty(entry.PayloadSanitized))
                {
                    var (sanitized, detections) = _piiSanitizer.SanitizeText(entry.PayloadSanitized);
                    payloadForInspection = sanitized;
                    if (_options.MaskSecretsAndPasswords)
                    {
                        sanitized = RedactSensitiveKvInPayload(sanitized, out int kvRedacted);
                        if (kvRedacted > 0)
                        {
                            entry.PiiRedactedCount += kvRedacted;
                            inboundPiiFound = true;
                        }
                    }

                    entry.PayloadSanitized = sanitized;
                    entry.PiiRedactedCount += detections.Count;
                    entry.RedactedDetails.AddRange(detections);
                    if (detections.Count > 0) inboundPiiFound = true;
                }

                if (!string.IsNullOrEmpty(entry.RequestPath))
                {
                    int qIdx = entry.RequestPath.IndexOf('?');
                    if (qIdx >= 0)
                    {
                        string pathPart = entry.RequestPath.Substring(0, qIdx);
                        string queryPart = entry.RequestPath.Substring(qIdx);
                        var (sanitizedPath, pathDetections) = _piiSanitizer.SanitizeText(pathPart);
                        var (sanitizedQuery, queryDetections) = _piiSanitizer.SanitizeText(queryPart);
                        entry.RequestPath = sanitizedPath + sanitizedQuery;
                        entry.PiiRedactedCount += pathDetections.Count + queryDetections.Count;
                        entry.RedactedDetails.AddRange(pathDetections);
                        entry.RedactedDetails.AddRange(queryDetections);
                        if (pathDetections.Count > 0 || queryDetections.Count > 0) inboundPiiFound = true;
                    }
                    else
                    {
                        var (sanitizedPath, pathDetections) = _piiSanitizer.SanitizeText(entry.RequestPath);
                        entry.RequestPath = sanitizedPath;
                        entry.PiiRedactedCount += pathDetections.Count;
                        entry.RedactedDetails.AddRange(pathDetections);
                        if (pathDetections.Count > 0) inboundPiiFound = true;
                    }
                }

                if (!string.IsNullOrEmpty(entry.UserId))
                {
                    var (sanitizedUser, userDetections) = _piiSanitizer.SanitizeText(entry.UserId);
                    entry.UserId = sanitizedUser;
                    entry.PiiRedactedCount += userDetections.Count;
                    entry.RedactedDetails.AddRange(userDetections);
                    if (userDetections.Count > 0) inboundPiiFound = true;
                }

                if (entry.Attributes != null && entry.Attributes.Count > 0)
                {
                    List<(string Key, string Value)>? sanitizedUpdates = null;
                    foreach (var kvp in entry.Attributes)
                    {
                        if (_options.MaskSecretsAndPasswords && IsSensitiveAttributeKey(kvp.Key) && !string.IsNullOrEmpty(kvp.Value))
                        {
                            sanitizedUpdates ??= new List<(string Key, string Value)>();
                            sanitizedUpdates.Add((kvp.Key, "[REDACTED]"));
                            entry.PiiRedactedCount++;
                            inboundPiiFound = true;
                            continue;
                        }

                        var (sanitizedValue, attributeDetections) = _piiSanitizer.SanitizeText(kvp.Value);
                        if (attributeDetections.Count > 0 || !ReferenceEquals(sanitizedValue, kvp.Value))
                        {
                            sanitizedUpdates ??= new List<(string Key, string Value)>();
                            sanitizedUpdates.Add((kvp.Key, sanitizedValue));
                            if (attributeDetections.Count > 0)
                            {
                                entry.PiiRedactedCount += attributeDetections.Count;
                                entry.RedactedDetails.AddRange(attributeDetections);
                                inboundPiiFound = true;
                            }
                        }
                    }

                    if (sanitizedUpdates != null)
                    {
                        foreach (var (key, value) in sanitizedUpdates)
                        {
                            entry.Attributes[key] = value;
                        }
                    }
                }
            }

            // 4. Real-Time Inbound Threat Inspection
            bool threatFound = false;
            if (_options.EnableThreatDetection && _options.DefenseMode != ThreatDefenseMode.Disabled)
            {
                string? reqPath = entry.RequestPath;
                string? reqQuery = null;
                if (!string.IsNullOrEmpty(entry.RequestPath))
                {
                    int qIdx = entry.RequestPath.IndexOf('?');
                    if (qIdx >= 0)
                    {
                        reqPath = entry.RequestPath.Substring(0, qIdx);
                        reqQuery = entry.RequestPath.Substring(qIdx);
                    }
                }

                // The engine builds its own list and copies alerts: the detector's results are not ours to mutate.
                List<SecurityThreatAlert> threats;
                List<string> maskedValues = string.IsNullOrEmpty(payloadForInspection)
                    ? new List<string>()
                    : MaskedKvValues(payloadForInspection, entry.PayloadSanitized);
                if (maskedValues.Count == 0)
                {
                    // Nothing was masked: one call with the whole request, as custom detectors may correlate the parts.
                    threats = new List<SecurityThreatAlert>(
                        _threatDetector.InspectRequest(reqPath, entry.HttpMethod, reqQuery, payloadForInspection, entry.ClientIp));
                }
                else
                {
                    // Path/query and body are inspected separately so only body evidence is checked against the mask.
                    threats = new List<SecurityThreatAlert>(
                        _threatDetector.InspectRequest(reqPath, entry.HttpMethod, reqQuery, null, entry.ClientIp));
                    List<SecurityThreatAlert>? storedBodyAlerts = null; // lazily: safe evidence from the masked copy
                    foreach (var alert in _threatDetector.InspectRequest(null, entry.HttpMethod, null, payloadForInspection, entry.ClientIp))
                    {
                        string snippet = alert.SuspiciousSnippet;
                        if (OverlapsAny(snippet, maskedValues))
                        {
                            // The first match sat inside a secret. If the stored copy still shows this rule elsewhere,
                            // keep that safe example; otherwise say why the evidence is withheld.
                            storedBodyAlerts ??= InspectStoredBodyForEvidence(entry);
                            // Same rule (pattern), not just the same threat type: evidence must match the alert it backs.
                            snippet = storedBodyAlerts.FirstOrDefault(s =>
                                    s.ThreatType == alert.ThreatType &&
                                    string.Equals(s.MatchedPattern, alert.MatchedPattern, StringComparison.Ordinal) &&
                                    !OverlapsAny(s.SuspiciousSnippet, maskedValues))?.SuspiciousSnippet
                                ?? "[REDACTED: matched inside a masked secret value]";
                        }

                        threats.Add(new SecurityThreatAlert
                        {
                            ThreatType = alert.ThreatType,
                            Severity = alert.Severity,
                            MatchedPattern = alert.MatchedPattern,
                            SuspiciousSnippet = snippet,
                            MitigationAction = alert.MitigationAction,
                            SourceIp = alert.SourceIp,
                            TimestampUtc = alert.TimestampUtc
                        });
                    }
                }

                if (threats.Count > 0)
                {
                    if (_options.DefenseMode == ThreatDefenseMode.ActiveBlock)
                    {
                        foreach (var threat in threats)
                        {
                            threat.MitigationAction = "Blocked403";
                        }
                    }

                    threatFound = true;
                    entry.SecurityThreats.AddRange(threats);
                    entry.Category = LogCategory.SecurityThreat;
                    entry.Severity = "Critical";

                    _logger.LogWarning("Security Threat detected in request from IP {ClientIp}: {ThreatCount} vector(s)",
                        LogText.Sanitize(entry.ClientIp), threats.Count);
                }
            }

            // 4b. Outbound Response Leak Inspection when HTTP status code is present
            if (_options.ScanOutboundResponses && entry.StatusCode.HasValue && entry.OutboundLeaks.Count == 0 && !string.IsNullOrEmpty(entry.PayloadSanitized))
            {
                var (outboundSanitized, leaks) = _outboundLeakDetector.InspectAndSanitizeOutbound(entry.PayloadSanitized, entry.StatusCode.Value);
                if (leaks.Count > 0)
                {
                    entry.PayloadSanitized = outboundSanitized;
                    entry.OutboundLeaks.AddRange(leaks);
                }
            }

            // 5. Automatic Endpoint Discovery & PII Mapping
            if (_options.TrackEndpointProfiles && !string.IsNullOrEmpty(entry.RequestPath))
            {
                var observedTypes = entry.RedactedDetails.Select(r => r.Type).ToList();
                bool outboundPii = entry.OutboundLeaks.Any(l => l.LeakType == OutboundLeakType.PiiLeakagePrevented);

                _endpointRegistry.RecordEndpointAccess(
                    entry.RequestPath,
                    entry.HttpMethod ?? "GET",
                    inboundPiiFound,
                    outboundPii,
                    observedTypes,
                    threatFound);
            }

            // 6. Stamp Application Metadata
            if (string.IsNullOrEmpty(entry.ApplicationName))
            {
                entry.ApplicationName = _options.ApplicationName;
            }

            if (string.IsNullOrEmpty(entry.Environment))
            {
                entry.Environment = _options.Environment;
            }
        }

        /// <inheritdoc />
        public async Task<TumLogEntry> LogEventAsync(
            string eventName,
            LogCategory category,
            string payload,
            string? userId = null,
            string? clientIp = null,
            string severity = "Information",
            CancellationToken cancellationToken = default)
        {
            var entry = new TumLogEntry
            {
                EventName = eventName,
                Category = category,
                PayloadSanitized = payload ?? string.Empty,
                UserId = userId,
                ClientIp = clientIp ?? "127.0.0.1",
                Severity = severity,
                TimestampUtc = DateTimeOffset.UtcNow,
                StandardAction = StandardEventAction.Normalize(eventName, _options.MaxEventNameLength)
            };

            return await LogAsync(entry, cancellationToken).ConfigureAwait(false);
        }

        /// <inheritdoc />
        public Task<bool> VerifyIntegrityAsync(CancellationToken cancellationToken = default)
        {
            return _storage.VerifyChainIntegrityAsync(cancellationToken);
        }

        /// <inheritdoc />
        public async Task<IReadOnlyList<TumLogEntry>> GetLogsAsync(
            int count = 100,
            LogCategory? filterCategory = null,
            CancellationToken cancellationToken = default)
        {
            var list = await _storage.GetRecentEntriesAsync(count, cancellationToken).ConfigureAwait(false);
            if (!filterCategory.HasValue)
            {
                return list;
            }

            var filtered = new List<TumLogEntry>();
            foreach (var item in list)
            {
                if (item.Category == filterCategory.Value)
                {
                    filtered.Add(item);
                }
            }
            return filtered.AsReadOnly();
        }

        private static readonly System.Text.RegularExpressions.Regex SensitivePayloadKvRegex = new(
            // Value right after "=" (it may itself contain "=", e.g. base64), or after spaces unless the next token is
            // another key=value field (a name, "=", then a value character; "YWJjZA==" or "YWJjZA= " is padding, not a field).
            @"(?<=\b(?:password|passwd|secret|api_key|apikey|token|access_token|refresh_token|private_key|privatekey|client_secret|authorization)=)[^\s\t;|]+" +
            @"|(?<=\b(?:password|passwd|secret|api_key|apikey|token|access_token|refresh_token|private_key|privatekey|client_secret|authorization)=[ ]+)(?![\w.\-]+=[^\s=])[^\s\t;|]+",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(200));

        private static string RedactSensitiveKvInPayload(string text, out int count)
        {
            int hits = 0;
            string result = SensitivePayloadKvRegex.Replace(text, _ =>
            {
                hits++;
                return "[REDACTED]";
            });
            count = hits;
            return result;
        }

        // Evidence-only rescan of the stored (masked) body. The alert is already recorded, so a failing detector here must
        // not cost the whole entry: no replacement evidence is the safe fallback.
        private List<SecurityThreatAlert> InspectStoredBodyForEvidence(TumLogEntry entry)
        {
            if (string.IsNullOrEmpty(entry.PayloadSanitized))
            {
                return new List<SecurityThreatAlert>();
            }

            try
            {
                return _threatDetector.InspectRequest(null, entry.HttpMethod, null, entry.PayloadSanitized, entry.ClientIp)
                       ?? new List<SecurityThreatAlert>();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Evidence rescan of the masked payload failed; keeping the redaction notice.");
                return new List<SecurityThreatAlert>();
            }
        }

        // The secret values the key-value mask removed (none if the stored payload is the inspected one), with their
        // URL-decoded forms, since the detector also matches decoded text.
        private static List<string> MaskedKvValues(string inspected, string? stored)
        {
            var values = new List<string>();
            if (string.Equals(inspected, stored, StringComparison.Ordinal))
            {
                return values;
            }

            try
            {
                foreach (System.Text.RegularExpressions.Match m in SensitivePayloadKvRegex.Matches(inspected))
                {
                    values.Add(m.Value);
                    string decoded = Uri.UnescapeDataString(m.Value.Replace('+', ' '));
                    if (!string.Equals(decoded, m.Value, StringComparison.Ordinal))
                    {
                        values.Add(decoded);
                    }
                }
            }
            catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
            {
                values.Add(inspected); // cannot tell which part was masked: treat all body evidence as masked
            }

            return values;
        }

        // A snippet (possibly truncated with "...") that lies inside a masked value, or contains one, is masked evidence.
        private static bool OverlapsAny(string snippet, List<string> maskedValues)
        {
            string probe = snippet.EndsWith("...", StringComparison.Ordinal) ? snippet[..^3] : snippet;
            if (probe.Length == 0)
            {
                return false;
            }

            foreach (string value in maskedValues)
            {
                if (value.Contains(probe, StringComparison.Ordinal) ||
                    (value.Length >= 4 && probe.Contains(value, StringComparison.Ordinal)))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool IsSensitiveAttributeKey(string key)
        {
            if (string.IsNullOrWhiteSpace(key))
            {
                return false;
            }

            int lastDot = key.LastIndexOf('.');
            string leaf = (lastDot >= 0 ? key.Substring(lastDot + 1) : key).Trim().ToLowerInvariant();
            return leaf is "password" or "passwd" or "secret" or "apikey" or "api_key"
                or "token" or "access_token" or "refresh_token" or "private_key"
                or "privatekey" or "client_secret" or "authorization";
        }
    }
}
