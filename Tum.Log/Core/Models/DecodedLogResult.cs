// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Core.Models
{
    /// <summary>
    /// Represents the normalized telemetry output of a raw log decoder, preserving both
    /// canonical SIEM fields and format-specific extracted key-value attributes.
    /// </summary>
    public sealed class DecodedLogResult
    {
        /// <summary>
        /// Gets or sets a value indicating whether a structured decoder successfully parsed the raw log.
        /// </summary>
        public bool Success { get; set; }

        /// <summary>
        /// Gets or sets the name of the primary decoder that produced this normalized result.
        /// </summary>
        public string DecoderName { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the detected wire or file format identifier (e.g. 'Nginx-Combined', 'OpenSSH-Auth', 'Windows-EventXml').
        /// </summary>
        public string Format { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the normalized event name (e.g. 'AUTH.FAILED', 'HTTP.REQUEST', 'FIREWALL.BLOCK').
        /// </summary>
        public string EventName { get; set; } = "GENERIC.EVENT";

        /// <summary>
        /// Gets or sets the ISO 27001 standardized action taxonomy identifier.
        /// </summary>
        public string StandardAction { get; set; } = "GENERIC.EVENT";

        /// <summary>
        /// Gets or sets the functional log category for SIEM routing and compliance classification.
        /// </summary>
        public LogCategory Category { get; set; } = LogCategory.AuditTrail;

        /// <summary>
        /// Gets or sets the normalized severity level ('Trace', 'Debug', 'Information', 'Warning', 'Error', 'Critical').
        /// </summary>
        public string Severity { get; set; } = "Information";

        /// <summary>
        /// Gets or sets the UTC timestamp parsed from the raw log, if present.
        /// </summary>
        public DateTimeOffset? TimestampUtc { get; set; }

        /// <summary>
        /// Gets or sets the originating hostname parsed from the raw log, if present.
        /// </summary>
        public string? Hostname { get; set; }

        /// <summary>
        /// Gets or sets the originating application or daemon name (e.g. 'sshd', 'nginx', 'ufw').
        /// </summary>
        public string? ApplicationName { get; set; }

        /// <summary>
        /// Gets or sets the client or source IP address (IPv4 or IPv6), if extracted.
        /// </summary>
        public string? ClientIp { get; set; }

        /// <summary>
        /// Gets or sets the destination IP address (IPv4 or IPv6), if extracted.
        /// </summary>
        public string? DestinationIp { get; set; }

        /// <summary>
        /// Gets or sets the source network port, if extracted.
        /// </summary>
        public int? SourcePort { get; set; }

        /// <summary>
        /// Gets or sets the destination network port, if extracted.
        /// </summary>
        public int? DestinationPort { get; set; }

        /// <summary>
        /// Gets or sets the transport or application protocol (e.g. 'TCP', 'UDP', 'SSH2', 'HTTP/1.1').
        /// </summary>
        public string? Protocol { get; set; }

        /// <summary>
        /// Gets or sets the extracted user or account identifier, if present.
        /// </summary>
        public string? UserId { get; set; }

        /// <summary>
        /// Gets or sets the HTTP request method (e.g. 'GET', 'POST'), if applicable.
        /// </summary>
        public string? HttpMethod { get; set; }

        /// <summary>
        /// Gets or sets the HTTP request path and query string, if applicable.
        /// </summary>
        public string? RequestPath { get; set; }

        /// <summary>
        /// Gets or sets the HTTP response status code or numeric outcome code, if applicable.
        /// </summary>
        public int? StatusCode { get; set; }

        /// <summary>
        /// Gets or sets the semantic security action extracted from the event (e.g. 'BLOCK', 'ALLOW', 'SSH_FAILED_PASSWORD').
        /// </summary>
        public string? Action { get; set; }

        /// <summary>
        /// Gets or sets the decoded message payload used for downstream Sigma evaluation and PII sanitization.
        /// </summary>
        public string Message { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the original bounded raw log line.
        /// </summary>
        public string RawLog { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the reason decoding failed or fell back to raw handling, if applicable.
        /// </summary>
        public string? FailureReason { get; set; }

        /// <summary>
        /// Gets or sets the dictionary of all format-specific fields extracted during decoding.
        /// </summary>
        public Dictionary<string, string> ExtractedFields { get; set; } = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Gets or sets the ordered list of decoders applied (captures cascading chains such as Syslog -> OpenSSH).
        /// </summary>
        public List<string> AppliedDecoders { get; set; } = new();

        /// <summary>Canonical lowercase Sigma logsource product (e.g. windows, linux, kubernetes, tumlog).</summary>
        public string? LogSourceProduct { get; set; }

        /// <summary>Canonical lowercase Sigma logsource service (e.g. sysmon, sshd, nginx, syslog).</summary>
        public string? LogSourceService { get; set; }

        /// <summary>Canonical lowercase Sigma logsource category (e.g. process_creation, webserver, firewall).</summary>
        public string? LogSourceCategory { get; set; }

        /// <summary>
        /// Converts this decoded telemetry result into a <see cref="TumLogEntry"/> suitable for ingestion
        /// into TUMLog WORM storage, PII redaction, Sigma evaluation, and Dynamic Risk scoring.
        /// </summary>
        /// <param name="sourceHint">Optional source hint applied when no application name was present in the raw log.</param>
        /// <returns>A normalized <see cref="TumLogEntry"/> instance.</returns>
        public TumLogEntry ToTumLogEntry(string? sourceHint = null)
        {
            string normalizedEventName = string.IsNullOrWhiteSpace(EventName)
                ? "GENERIC.EVENT"
                : StandardEventAction.Normalize(EventName);

            string normalizedAction = string.IsNullOrWhiteSpace(StandardAction) ||
                                      string.Equals(StandardAction, "GENERIC.EVENT", StringComparison.OrdinalIgnoreCase)
                ? normalizedEventName
                : StandardEventAction.Normalize(StandardAction);

            string applicationName = !string.IsNullOrWhiteSpace(ApplicationName)
                ? ApplicationName
                : (!string.IsNullOrWhiteSpace(sourceHint) ? sourceHint.Trim() : "TUM-LogDecoder");

            string payload = !string.IsNullOrWhiteSpace(Message) ? Message : RawLog;

            var entry = new TumLogEntry
            {
                TimestampUtc = TimestampUtc ?? DateTimeOffset.UtcNow,
                EventName = normalizedEventName,
                StandardAction = normalizedAction,
                Category = Category,
                Severity = string.IsNullOrWhiteSpace(Severity) ? "Information" : Severity,
                ApplicationName = applicationName,
                ClientIp = !string.IsNullOrWhiteSpace(ClientIp) ? ClientIp : "0.0.0.0",
                UserId = UserId,
                HttpMethod = HttpMethod,
                RequestPath = RequestPath,
                StatusCode = StatusCode,
                PayloadSanitized = payload,
                Attributes = BuildAttributes()
            };
            OtSampleProvenance.MarkIfSample(this, entry);
            return entry;
        }

        /// <summary>
        /// Decoder fields that <see cref="TumLogEntry"/> has no column for, so detection and storage can still use them.
        /// Typed values win over a same-named <see cref="ExtractedFields"/> entry.
        /// </summary>
        private Dictionary<string, string>? BuildAttributes()
        {
            var attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            void Put(string key, string? value)
            {
                if (!string.IsNullOrWhiteSpace(value))
                {
                    attributes[key] = value;
                }
            }

            foreach (var (key, value) in ExtractedFields)
            {
                Put(key, value);
            }

            Put(TumLogAttributes.DestinationIp, DestinationIp);
            Put(TumLogAttributes.DestinationPort, DestinationPort?.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Put(TumLogAttributes.SourcePort, SourcePort?.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Put(TumLogAttributes.Protocol, Protocol);
            Put(TumLogAttributes.Hostname, Hostname);

            // Preserve and normalize explicit logsource.* from ExtractedFields before applying decoder defaults.
            string? effectiveProduct = attributes.TryGetValue(TumLogAttributes.LogSourceProduct, out var extProd) && !string.IsNullOrWhiteSpace(extProd)
                ? extProd
                : LogSourceProduct;
            string? effectiveService = attributes.TryGetValue(TumLogAttributes.LogSourceService, out var extSvc) && !string.IsNullOrWhiteSpace(extSvc)
                ? extSvc
                : LogSourceService;
            string? effectiveCategory = attributes.TryGetValue(TumLogAttributes.LogSourceCategory, out var extCat) && !string.IsNullOrWhiteSpace(extCat)
                ? extCat
                : LogSourceCategory;
            TumLogAttributes.SetLogSource(attributes, effectiveProduct, effectiveService, effectiveCategory);
            return TumLogAttributes.Normalize(attributes);
        }
    }
}
