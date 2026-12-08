// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Ordered, Native-AOT-compatible raw log decoder pipeline supporting ReDoS-bounded input checks,
    /// Syslog RFC 5424/3164 envelope cascading into specialized decoders, and normalization to <see cref="TumLogEntry"/>.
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

        /// <summary>
        /// Initializes a new instance of the <see cref="LogDecoderPipeline"/> class with the specified decoders.
        /// </summary>
        /// <param name="decoders">The collection of decoders to register.</param>
        public LogDecoderPipeline(IEnumerable<ILogDecoder> decoders)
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
        }

        /// <summary>
        /// Creates the default production pipeline preloaded with all built-in decoders:
        /// Windows Event XML, Nginx/Apache Access, OpenSSH/Sudo, Firewall (UFW/iptables/pf), and Syslog (RFC 5424/3164).
        /// </summary>
        public static LogDecoderPipeline CreateDefault() => new(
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
            ]);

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

            // 1. Syslog envelope cascading: unwrap RFC 5424 / RFC 3164 header and cascade inner message
            //    to specialized security decoders (SSH, Firewall, Nginx, Windows Event XML) while preserving
            //    syslog hostname, timestamp, facility, and severity metadata.
            bool syslogAttempted = false;
            if (_syslogDecoder is not null && _syslogDecoder.CanDecode(trimmed))
            {
                syslogAttempted = true;
                if (_syslogDecoder.TryDecode(trimmed, out var syslogResult) && syslogResult is not null)
                {
                    var cascaded = TryCascadeFromSyslog(trimmed, syslogResult);
                    return cascaded ?? syslogResult;
                }
            }

            // 2. Standard ordered evaluation across registered decoders
            for (int i = 0; i < _decoders.Count; i++)
            {
                var decoder = _decoders[i];
                if (syslogAttempted && ReferenceEquals(decoder, _syslogDecoder))
                {
                    continue;
                }

                if (decoder.CanDecode(trimmed) && decoder.TryDecode(trimmed, out var decoded) && decoded is not null)
                {
                    return decoded;
                }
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

        private DecodedLogResult? TryCascadeFromSyslog(string originalRawLog, DecodedLogResult syslogResult)
        {
            string innerPayload = syslogResult.Message;
            if (string.IsNullOrWhiteSpace(innerPayload))
            {
                return null;
            }

            string? taggedPayload = !string.IsNullOrWhiteSpace(syslogResult.ApplicationName)
                ? $"{syslogResult.ApplicationName}: {innerPayload}"
                : null;

            for (int i = 0; i < _decoders.Count; i++)
            {
                var decoder = _decoders[i];
                if (ReferenceEquals(decoder, _syslogDecoder))
                {
                    continue;
                }

                DecodedLogResult? innerResult = null;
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

                if (innerResult is not null)
                {
                    return MergeSyslogEnvelope(originalRawLog, syslogResult, innerResult);
                }
            }

            return null;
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
