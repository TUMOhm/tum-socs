// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.Json;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Native-AOT-compatible decoder for Kubernetes API Server audit events (<c>audit.k8s.io/v1</c>).
    /// </summary>
    public sealed class KubernetesAuditDecoder : ILogDecoder
    {
        public const int MaxRawLogLength = 32 * 1024;
        private static readonly string[] Formats = ["Kubernetes-Audit-v1"];

        public string Name => nameof(KubernetesAuditDecoder);
        public int Priority => 14;
        public string Description => "Kubernetes API Server audit event decoder (audit.k8s.io/v1).";
        public IReadOnlyList<string> SupportedFormats => Formats;

        public bool CanDecode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > MaxRawLogLength)
            {
                return false;
            }

            ReadOnlySpan<char> span = rawLog.AsSpan().TrimStart();
            if (span.IsEmpty || span[0] != '{')
            {
                return false;
            }

            bool hasApiVersion = span.IndexOf("audit.k8s.io", StringComparison.OrdinalIgnoreCase) >= 0;
            bool hasEventShape = span.IndexOf("\"verb\"", StringComparison.Ordinal) >= 0 &&
                                 span.IndexOf("\"objectRef\"", StringComparison.Ordinal) >= 0;
            return hasApiVersion || hasEventShape;
        }

        public bool TryDecode(string rawLog, out DecodedLogResult? result)
        {
            result = null;
            if (!CanDecode(rawLog))
            {
                return false;
            }

            string trimmed = rawLog.Trim();
            try
            {
                using var doc = JsonDocument.Parse(trimmed, new JsonDocumentOptions { MaxDepth = 32 });
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return false;
                }

                JsonElement root = doc.RootElement;
                string apiVersion = GetString(root, "apiVersion") ?? string.Empty;
                string kind = GetString(root, "kind") ?? string.Empty;
                string verb = GetString(root, "verb") ?? string.Empty;
                if (string.IsNullOrWhiteSpace(verb))
                {
                    return false;
                }

                string stage = GetString(root, "stage") ?? string.Empty;
                string auditId = GetString(root, "auditID") ?? string.Empty;
                string requestUri = GetString(root, "requestURI") ?? string.Empty;
                bool hasAuditApiVersion = apiVersion.Contains("audit.k8s.io", StringComparison.OrdinalIgnoreCase);
                bool hasAuditMetadata = !string.IsNullOrEmpty(auditId) || !string.IsNullOrEmpty(stage) || !string.IsNullOrEmpty(requestUri);
                bool hasAuditObjectRef = root.TryGetProperty("objectRef", out JsonElement auditObjCheck) && auditObjCheck.ValueKind == JsonValueKind.Object;
                if (!hasAuditApiVersion && !(string.Equals(kind, "Event", StringComparison.Ordinal) && hasAuditObjectRef && hasAuditMetadata))
                {
                    return false;
                }
                string? username = null;
                if (root.TryGetProperty("user", out JsonElement userEl) && userEl.ValueKind == JsonValueKind.Object)
                {
                    username = GetString(userEl, "username");
                }

                string? sourceIp = null;
                if (root.TryGetProperty("sourceIPs", out JsonElement ipsEl) && ipsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement ipEl in ipsEl.EnumerateArray())
                    {
                        if (ipEl.ValueKind == JsonValueKind.String)
                        {
                            sourceIp = ipEl.GetString();
                            if (!string.IsNullOrWhiteSpace(sourceIp))
                            {
                                break;
                            }
                        }
                    }
                }

                string resource = string.Empty;
                string subresource = string.Empty;
                string ns = string.Empty;
                string objName = string.Empty;
                if (root.TryGetProperty("objectRef", out JsonElement objEl) && objEl.ValueKind == JsonValueKind.Object)
                {
                    resource = GetString(objEl, "resource") ?? string.Empty;
                    subresource = GetString(objEl, "subresource") ?? string.Empty;
                    ns = GetString(objEl, "namespace") ?? string.Empty;
                    objName = GetString(objEl, "name") ?? string.Empty;
                }

                int? statusCode = null;
                if (root.TryGetProperty("responseStatus", out JsonElement statusEl) && statusEl.ValueKind == JsonValueKind.Object &&
                    statusEl.TryGetProperty("code", out JsonElement codeEl) &&
                    codeEl.ValueKind == JsonValueKind.Number &&
                    codeEl.TryGetInt32(out int code))
                {
                    statusCode = code;
                }

                DateTimeOffset? timestampUtc = ParseTimestamp(GetString(root, "stageTimestamp") ?? GetString(root, "requestReceivedTimestamp"));

                var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["k8s_verb"] = verb,
                    ["k8s_resource"] = resource
                };
                if (!string.IsNullOrEmpty(subresource)) fields["k8s_subresource"] = subresource;
                if (!string.IsNullOrEmpty(ns)) fields["k8s_namespace"] = ns;
                if (!string.IsNullOrEmpty(objName)) fields["k8s_object"] = objName;
                if (!string.IsNullOrEmpty(stage)) fields["k8s_stage"] = stage;
                if (!string.IsNullOrEmpty(auditId)) fields["k8s_audit_id"] = auditId;
                if (!string.IsNullOrEmpty(requestUri)) fields["request_uri"] = requestUri;
                if (!string.IsNullOrEmpty(username)) fields["user"] = username;
                if (!string.IsNullOrEmpty(sourceIp)) fields["src_ip"] = sourceIp;
                if (statusCode.HasValue) fields["http_status"] = statusCode.Value.ToString(CultureInfo.InvariantCulture);

                (string eventName, LogCategory category, string severity) = ClassifyEvent(verb, resource, subresource, statusCode);
                string summary = $"k8s_verb={verb} resource={resource} subresource={(string.IsNullOrEmpty(subresource) ? "-" : subresource)} " +
                                 $"namespace={(string.IsNullOrEmpty(ns) ? "cluster" : ns)} name={(string.IsNullOrEmpty(objName) ? "-" : objName)} " +
                                 $"user={username ?? "unknown"} status={(statusCode?.ToString(CultureInfo.InvariantCulture) ?? "-")}";

                result = new DecodedLogResult
                {
                    Success = true,
                    DecoderName = Name,
                    Format = Formats[0],
                    LogSourceProduct = "kubernetes",
                    LogSourceService = "audit",
                    LogSourceCategory = "kubernetes_audit",
                    EventName = eventName,
                    StandardAction = eventName,
                    Category = category,
                    Severity = severity,
                    TimestampUtc = timestampUtc,
                    ApplicationName = "kube-apiserver",
                    ClientIp = sourceIp,
                    UserId = username,
                    Action = verb,
                    Message = summary,
                    RawLog = trimmed,
                    ExtractedFields = fields,
                    AppliedDecoders = [Name]
                };
                return true;
            }
            catch (JsonException)
            {
                return false;
            }
        }

        private static (string EventName, LogCategory Category, string Severity) ClassifyEvent(
            string verb, string resource, string subresource, int? statusCode)
        {
            if (string.Equals(resource, "pods", StringComparison.OrdinalIgnoreCase) &&
                (string.Equals(subresource, "exec", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(subresource, "attach", StringComparison.OrdinalIgnoreCase)))
            {
                return ("K8S.AUDIT.POD_EXEC", LogCategory.SecurityThreat, "Warning");
            }

            if (string.Equals(resource, "secrets", StringComparison.OrdinalIgnoreCase))
            {
                string sev = statusCode is 401 or 403 ? "Warning" : "Information";
                return ("K8S.AUDIT.SECRET_ACCESS", LogCategory.AuditTrail, sev);
            }

            if ((string.Equals(resource, "clusterrolebindings", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(resource, "rolebindings", StringComparison.OrdinalIgnoreCase)) &&
                (string.Equals(verb, "create", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(verb, "update", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(verb, "patch", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(verb, "delete", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(verb, "deletecollection", StringComparison.OrdinalIgnoreCase)))
            {
                return ("K8S.AUDIT.RBAC_CHANGE", LogCategory.SecurityThreat, "Warning");
            }

            if (statusCode is 401 or 403)
            {
                return ("K8S.AUDIT.AUTH_DENIED", LogCategory.SecurityThreat, "Warning");
            }

            string normalizedVerb = verb.ToUpperInvariant();
            return ($"K8S.AUDIT.{normalizedVerb}", LogCategory.AuditTrail, "Information");
        }

        private static string? GetString(JsonElement obj, string prop)
        {
            return obj.TryGetProperty(prop, out JsonElement el) && el.ValueKind == JsonValueKind.String
                ? el.GetString()
                : null;
        }

        private static DateTimeOffset? ParseTimestamp(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }

            return DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset dto)
                ? dto
                : null;
        }
    }
}
