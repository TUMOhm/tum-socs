// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Ordered, Native-AOT-compatible raw log decoder pipeline supporting ReDoS-bounded input checks,
    /// Syslog RFC 5424/3164 envelope cascading into specialized decoders, declarative YAML/JSON decoder packs
    /// routed via Aho-Corasick pre-matching, and normalization to <see cref="TumLogEntry"/>.
    /// </summary>
    public sealed class LogDecoderPipeline : ILogDecoderPipeline
    {
        /// <summary>
        /// Maximum raw log character length permitted across the pipeline (32 KB) to prevent ReDoS and memory exhaustion.
        /// </summary>
        public const int MaxRawLogLength = 32 * 1024;

        private readonly IReadOnlyList<ILogDecoder> _decoders;
        private readonly SyslogRfcDecoder? _syslogDecoder;
        private readonly IReadOnlyList<DecoderDescriptor> _descriptors;
        private readonly IDecoderPackSnapshotProvider? _packProvider;

        /// <summary>
        /// Initializes a new instance of the <see cref="LogDecoderPipeline"/> class with the specified decoders.
        /// </summary>
        /// <param name="decoders">The collection of decoders to register.</param>
        public LogDecoderPipeline(IEnumerable<ILogDecoder> decoders)
            : this(decoders, packProvider: null)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="LogDecoderPipeline"/> class with the specified built-in
        /// decoders and an optional atomic snapshot provider for declarative YAML/JSON decoder packs.
        /// </summary>
        /// <param name="decoders">The collection of built-in decoders to register.</param>
        /// <param name="packProvider">Optional atomic provider of compiled declarative decoder packs.</param>
        public LogDecoderPipeline(IEnumerable<ILogDecoder> decoders, IDecoderPackSnapshotProvider? packProvider)
        {
            ArgumentNullException.ThrowIfNull(decoders);

            var ordered = decoders
                .Where(d => d is not null)
                .OrderBy(d => d.Priority)
                .ThenBy(d => d.Name, StringComparer.Ordinal)
                .ToList();

            _decoders = ordered.AsReadOnly();
            _syslogDecoder = ordered.OfType<SyslogRfcDecoder>().FirstOrDefault();
            _descriptors = ordered
                .Select(d => new DecoderDescriptor(d.Name, d.Priority, d.Description, d.SupportedFormats))
                .ToList()
                .AsReadOnly();
            _packProvider = packProvider;
        }

        /// <summary>
        /// Creates the default production pipeline preloaded with all built-in decoders.
        /// </summary>
        public static LogDecoderPipeline CreateDefault() => CreateDefault(packProvider: null);

        /// <summary>
        /// Creates the default production pipeline preloaded with all built-in decoders plus an optional
        /// declarative decoder pack provider for hot-reloaded YAML/JSON packs.
        /// </summary>
        public static LogDecoderPipeline CreateDefault(IDecoderPackSnapshotProvider? packProvider) => new(
            [
                new WindowsEventXmlDecoder(),
                new KubernetesAuditDecoder(),
                new OtProtocolLogDecoder(),
                new OcsfAiTelemetryDecoder(),
                new NginxAccessLogDecoder(),
                new JavaSpringLogDecoder(),
                new PhpFpmErrorLogDecoder(),
                new AuditdExecDecoder(),
                new OpenSshAuthLogDecoder(),
                new CefLogDecoder(),
                new LeefLogDecoder(),
                new FirewallLogDecoder(),
                new GenericJsonDecoder(),
                new SyslogRfcDecoder()
            ],
            packProvider);

        /// <inheritdoc />
        public IReadOnlyList<DecoderDescriptor> RegisteredDecoders => _descriptors;

        /// <inheritdoc />
        public DecodedLogResult Decode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog))
            {
                return new DecodedLogResult
                {
                    Success = false,
                    DecoderName = "RawFallback",
                    Format = "Empty",
                    EventName = "RAW.LOG",
                    StandardAction = "RAW.LOG",
                    Category = LogCategory.AuditTrail,
                    Severity = "Information",
                    Message = string.Empty,
                    RawLog = string.Empty,
                    FailureReason = "Raw log input is empty or whitespace."
                };
            }

            if (rawLog.Length > MaxRawLogLength)
            {
                string truncated = rawLog.Substring(0, MaxRawLogLength);
                return new DecodedLogResult
                {
                    Success = false,
                    DecoderName = "RawFallback",
                    Format = "Oversized",
                    EventName = "RAW.OVERSIZED",
                    StandardAction = "RAW.OVERSIZED",
                    Category = LogCategory.SystemDiagnostic,
                    Severity = "Warning",
                    Message = truncated,
                    RawLog = truncated,
                    FailureReason = $"Raw log length ({rawLog.Length}) exceeds maximum allowed length of {MaxRawLogLength} characters."
                };
            }

            string trimmed = rawLog.Trim();

            // Capture one atomic pack snapshot for this entire decode call so concurrent reloads never split state.
            DecoderPackSnapshot? packSnapshot = _packProvider?.CurrentSnapshot;

            // 1. Syslog envelope cascading: unwrap RFC 5424 / RFC 3164 header and cascade inner message
            //    to specialized security decoders and candidate declarative packs while preserving
            //    syslog hostname, timestamp, facility, and severity metadata.
            bool syslogAttempted = false;
            if (_syslogDecoder is not null && _syslogDecoder.CanDecode(trimmed))
            {
                syslogAttempted = true;
                if (_syslogDecoder.TryDecode(trimmed, out var syslogResult) && syslogResult is not null)
                {
                    var cascaded = TryCascadeFromSyslog(trimmed, syslogResult, packSnapshot);
                    return cascaded ?? syslogResult;
                }
            }

            // 2. Standard ordered evaluation across built-in decoders and Aho-Corasick candidate packs
            var decodedResult = TryDecodeOrdered(rawLog, trimmed, skipSyslog: syslogAttempted, packSnapshot);
            if (decodedResult is not null)
            {
                return decodedResult;
            }

            // 3. Unmatched fallback
            return new DecodedLogResult
            {
                Success = false,
                DecoderName = "RawFallback",
                Format = "Raw",
                EventName = "RAW.LOG",
                StandardAction = "RAW.LOG",
                Category = LogCategory.AuditTrail,
                Severity = "Information",
                Message = trimmed,
                RawLog = trimmed,
                FailureReason = "No registered decoder matched the raw log format."
            };
        }

        /// <inheritdoc />
        public TumLogEntry DecodeToEntry(string rawLog, string? sourceHint = null)
        {
            var decoded = Decode(rawLog);
            return decoded.ToTumLogEntry(sourceHint);
        }

        private DecodedLogResult? TryDecodeOrdered(string rawLog, string trimmed, bool skipSyslog, DecoderPackSnapshot? packSnapshot)
        {
            IReadOnlyList<CompiledDecoderPack> candidates = packSnapshot is { Router.PackCount: > 0 }
                ? packSnapshot.Router.MatchCandidates(trimmed)
                : Array.Empty<CompiledDecoderPack>();

            if (candidates.Count == 0)
            {
                for (int i = 0; i < _decoders.Count; i++)
                {
                    var decoder = _decoders[i];
                    if (skipSyslog && ReferenceEquals(decoder, _syslogDecoder))
                    {
                        continue;
                    }

                    if (decoder.CanDecode(trimmed) && decoder.TryDecode(trimmed, out var decoded) && decoded is not null)
                    {
                        return decoded;
                    }
                }

                return null;
            }

            // Deterministic priority merge: lower priority runs first; on exact tie, built-in C# decoder runs before pack;
            // among packs, AhoCorasickRouter already orders ties by Id (Ordinal ascending).
            int decIdx = 0;
            int packIdx = 0;

            while (decIdx < _decoders.Count || packIdx < candidates.Count)
            {
                if (decIdx < _decoders.Count && skipSyslog && ReferenceEquals(_decoders[decIdx], _syslogDecoder))
                {
                    decIdx++;
                    continue;
                }

                bool pickBuiltIn = packIdx >= candidates.Count ||
                                   (decIdx < _decoders.Count && _decoders[decIdx].Priority <= candidates[packIdx].Priority);

                if (pickBuiltIn)
                {
                    var decoder = _decoders[decIdx++];
                    if (decoder.CanDecode(trimmed) && decoder.TryDecode(trimmed, out var decoded) && decoded is not null)
                    {
                        return decoded;
                    }
                }
                else
                {
                    var pack = candidates[packIdx++];
                    if (pack.TryDecode(rawLog, out var decoded) && decoded is not null)
                    {
                        return decoded;
                    }
                }
            }

            return null;
        }

        private DecodedLogResult? TryCascadeFromSyslog(
            string originalRawLog,
            DecodedLogResult syslogResult,
            DecoderPackSnapshot? packSnapshot)
        {
            string innerPayload = syslogResult.Message;
            if (string.IsNullOrWhiteSpace(innerPayload) &&
                syslogResult.ExtractedFields.TryGetValue("structured_data", out string? structuredData))
            {
                // Some exporters (Check Point Log Exporter) put the whole record in the RFC 5424 structured-data
                // element and leave MSG empty; cascade on that element so the vendor pack can still decode it.
                innerPayload = structuredData;
            }

            if (string.IsNullOrWhiteSpace(innerPayload))
            {
                return null;
            }

            string? taggedPayload = !string.IsNullOrWhiteSpace(syslogResult.ApplicationName)
                ? $"{syslogResult.ApplicationName}: {innerPayload}"
                : null;

            IReadOnlyList<CompiledDecoderPack> directPacks = packSnapshot is { Router.PackCount: > 0 }
                ? packSnapshot.Router.MatchCandidates(innerPayload)
                : Array.Empty<CompiledDecoderPack>();

            IReadOnlyList<CompiledDecoderPack> taggedPacks = taggedPayload is not null && packSnapshot is { Router.PackCount: > 0 }
                ? packSnapshot.Router.MatchCandidates(taggedPayload)
                : Array.Empty<CompiledDecoderPack>();

            List<(CompiledDecoderPack Pack, bool Direct, bool Tagged)>? mergedPacks = null;
            if (directPacks.Count > 0 || taggedPacks.Count > 0)
            {
                mergedPacks = MergeCascadePackCandidates(directPacks, taggedPacks);
            }

            int decIdx = 0;
            int packIdx = 0;
            int packCount = mergedPacks?.Count ?? 0;

            while (decIdx < _decoders.Count || packIdx < packCount)
            {
                if (decIdx < _decoders.Count && ReferenceEquals(_decoders[decIdx], _syslogDecoder))
                {
                    decIdx++;
                    continue;
                }

                bool pickBuiltIn = packIdx >= packCount ||
                                   (decIdx < _decoders.Count && _decoders[decIdx].Priority <= mergedPacks![packIdx].Pack.Priority);

                DecodedLogResult? innerResult = null;
                if (pickBuiltIn)
                {
                    var decoder = _decoders[decIdx++];
                    if (decoder.CanDecode(innerPayload) && decoder.TryDecode(innerPayload, out var directMatch))
                    {
                        innerResult = directMatch;
                    }
                    else if (taggedPayload is not null &&
                             decoder.CanDecode(taggedPayload) &&
                             decoder.TryDecode(taggedPayload, out var taggedMatch))
                    {
                        innerResult = taggedMatch;
                    }
                }
                else
                {
                    var (pack, canDirect, canTagged) = mergedPacks![packIdx++];
                    if (canDirect && pack.TryDecode(innerPayload, out var directPackMatch))
                    {
                        innerResult = directPackMatch;
                    }
                    else if (canTagged && taggedPayload is not null && pack.TryDecode(taggedPayload, out var taggedPackMatch))
                    {
                        innerResult = taggedPackMatch;
                    }
                }

                if (innerResult is not null)
                {
                    return MergeSyslogEnvelope(originalRawLog, syslogResult, innerResult);
                }
            }

            return null;
        }

        private static List<(CompiledDecoderPack Pack, bool Direct, bool Tagged)> MergeCascadePackCandidates(
            IReadOnlyList<CompiledDecoderPack> directPacks,
            IReadOnlyList<CompiledDecoderPack> taggedPacks)
        {
            var merged = new List<(CompiledDecoderPack Pack, bool Direct, bool Tagged)>(directPacks.Count + taggedPacks.Count);
            int i = 0;
            int j = 0;

            while (i < directPacks.Count || j < taggedPacks.Count)
            {
                if (j >= taggedPacks.Count)
                {
                    merged.Add((directPacks[i++], true, false));
                }
                else if (i >= directPacks.Count)
                {
                    merged.Add((taggedPacks[j++], false, true));
                }
                else
                {
                    var a = directPacks[i];
                    var b = taggedPacks[j];
                    int cmp = a.Priority.CompareTo(b.Priority);
                    if (cmp == 0)
                    {
                        cmp = string.Compare(a.Id, b.Id, StringComparison.Ordinal);
                    }

                    if (cmp == 0)
                    {
                        merged.Add((a, true, true));
                        i++;
                        j++;
                    }
                    else if (cmp < 0)
                    {
                        merged.Add((a, true, false));
                        i++;
                    }
                    else
                    {
                        merged.Add((b, false, true));
                        j++;
                    }
                }
            }

            return merged;
        }

        private static DecodedLogResult MergeSyslogEnvelope(
            string originalRawLog,
            DecodedLogResult syslogResult,
            DecodedLogResult innerResult)
        {
            innerResult.Hostname ??= syslogResult.Hostname;
            innerResult.TimestampUtc ??= syslogResult.TimestampUtc;

            if (string.IsNullOrWhiteSpace(innerResult.ApplicationName) &&
                !string.IsNullOrWhiteSpace(syslogResult.ApplicationName))
            {
                innerResult.ApplicationName = syslogResult.ApplicationName;
            }

            foreach (var kvp in syslogResult.ExtractedFields)
            {
                if (!innerResult.ExtractedFields.ContainsKey(kvp.Key))
                {
                    innerResult.ExtractedFields[kvp.Key] = kvp.Value;
                }
            }

            innerResult.ExtractedFields["envelope_decoder"] = syslogResult.DecoderName;
            innerResult.ExtractedFields["envelope_format"] = syslogResult.Format;
            innerResult.RawLog = originalRawLog;

            // Keep the structured summary of the XML and OCSF-AI decoders (rules match on it);
            // for CEF/LEEF/K8s, retain both the structured summary and original raw payload in Message
            // so PayloadSanitized-based Sigma rules can match either representation.
            if (string.Equals(innerResult.DecoderName, nameof(KubernetesAuditDecoder), StringComparison.Ordinal) ||
                string.Equals(innerResult.DecoderName, nameof(CefLogDecoder), StringComparison.Ordinal) ||
                string.Equals(innerResult.DecoderName, nameof(LeefLogDecoder), StringComparison.Ordinal))
            {
                innerResult.Message = string.IsNullOrWhiteSpace(innerResult.Message)
                    ? originalRawLog
                    : $"{innerResult.Message} {originalRawLog}";
            }
            else if (!string.Equals(innerResult.DecoderName, nameof(WindowsEventXmlDecoder), StringComparison.Ordinal) &&
                     !string.Equals(innerResult.DecoderName, nameof(OcsfAiTelemetryDecoder), StringComparison.Ordinal) &&
                     !string.Equals(innerResult.Format, "Auditd-Execve", StringComparison.Ordinal))
            {
                innerResult.Message = originalRawLog;
            }

            var applied = new List<string>(2) { syslogResult.DecoderName };
            foreach (var d in innerResult.AppliedDecoders)
            {
                if (!applied.Contains(d, StringComparer.Ordinal))
                {
                    applied.Add(d);
                }
            }
            innerResult.AppliedDecoders = applied;

            return innerResult;
        }
    }
}
