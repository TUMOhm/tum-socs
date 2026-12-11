// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.Extensions.Logging;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Domain.Entities.Audit;

using Tum.Trust.Security.Infrastructure.Logging;
namespace Tum.Siem.Server.Middleware;

/// <summary>
/// Audit.NET-inspired ASP.NET Core middleware recording user/API web activity around endpoint execution.
/// Never captures Authorization headers, tokens, passwords, or client secrets.
/// </summary>
public sealed class WebAuditMiddleware
{
    public const string AuditActorUsernameKey = "AuditActorUsername";
    public const string AuditActorRoleKey = "AuditActorRole";

    /// <summary>Optional controller-supplied description (no secrets or raw telemetry) that replaces the generic one.</summary>
    public const string AuditDetailKey = "AuditDetail";

    private static readonly HashSet<string> SensitiveQueryKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "code",
        "code_verifier",
        "token",
        "access_token",
        "id_token",
        "refresh_token",
        "client_secret",
        "password",
        "secret",
        "api_key",
        "apikey"
    };

    private readonly RequestDelegate _next;
    private readonly ILogger<WebAuditMiddleware> _logger;

    public WebAuditMiddleware(RequestDelegate next, ILogger<WebAuditMiddleware> logger)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task InvokeAsync(HttpContext context, IWebAuditService auditService)
    {
        string path = context.Request.Path.Value ?? "/";
        if (!ShouldAuditPath(path))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        var sw = Stopwatch.StartNew();
        string? exceptionType = null;

        try
        {
            await _next(context).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            exceptionType = ex.GetType().Name;
            throw;
        }
        finally
        {
            sw.Stop();
            try
            {
                WebAuditEventRecord entry = BuildAuditRecord(context, path, sw.Elapsed.TotalMilliseconds, exceptionType);
                // Contract: the response waits until the record is durable in the audit file (the service's group commit
                // does not observe a token for that wait, so a timer here would bound nothing); the optional WORM mirror
                // is bounded inside the service. Deliberately not tied to the request's abort token, so a client that
                // disconnects never costs an audit record.
                await auditService.RecordAsync(entry, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "WebAuditMiddleware failed recording request '{Method} {Path}'.", LogText.Sanitize(context.Request.Method), LogText.Sanitize(path));
            }
        }
    }

    internal static bool ShouldAuditPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        if (path.Equals("/health", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return path.StartsWith("/api/", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWith("/oauth2/", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWith("/.well-known/", StringComparison.OrdinalIgnoreCase);
    }

    private static WebAuditEventRecord BuildAuditRecord(
        HttpContext context,
        string path,
        double durationMs,
        string? exceptionType)
    {
        var (username, userRole, authScheme) = ResolveActor(context, path);
        var descriptor = context.GetEndpoint()?.Metadata.GetMetadata<ControllerActionDescriptor>();
        string method = (context.Request.Method ?? "GET").ToUpperInvariant();
        int statusCode = context.Response?.StatusCode ?? 0;
        if (statusCode == 0 && exceptionType != null)
        {
            statusCode = StatusCodes.Status500InternalServerError;
        }

        string outcome = statusCode switch
        {
            401 or 403 => WebAuditOutcomes.Denied,
            >= 500 => WebAuditOutcomes.ServerError,
            >= 400 => WebAuditOutcomes.ClientError,
            _ => WebAuditOutcomes.Success
        };

        string category = ClassifyCategory(path);
        string eventType = ClassifyEventType(method, path, statusCode);
        string? maskedQuery = MaskQueryString(context.Request.QueryString);

        string clientIp = StripControlChars(context.Connection?.RemoteIpAddress?.ToString()) ?? "unknown";
        string? userAgent = StripControlChars(context.Request.Headers.UserAgent.FirstOrDefault());
        if (!string.IsNullOrEmpty(userAgent) && userAgent.Length > 200)
        {
            userAgent = userAgent[..200];
        }

        string safePath = StripControlChars(path) ?? "/";
        string safeUser = StripControlChars(username) ?? "anonymous";
        string? sessionId = ResolveSessionId(context);
        bool isPolling = IsBackgroundPolling(method, safePath, statusCode);
        var (description, targetResource) = DescribeAction(method, safePath, maskedQuery, statusCode);
        if (context.Items.TryGetValue(AuditDetailKey, out object? detail) && detail is string detailText && !string.IsNullOrWhiteSpace(detailText))
        {
            description = StripControlChars(detailText) ?? description;
        }
        string severity = ClassifySeverity(statusCode, eventType, method, category);
        string summary = $"{method} {safePath} -> HTTP {statusCode} ({durationMs:F1}ms)";

        return new WebAuditEventRecord
        {
            EventType = eventType,
            Username = safeUser,
            UserRole = StripControlChars(userRole),
            AuthScheme = authScheme,
            HttpMethod = method,
            RequestPath = safePath,
            QueryStringMasked = StripControlChars(maskedQuery),
            ControllerName = descriptor?.ControllerName,
            ActionName = descriptor?.ActionName,
            ActionCategory = category,
            ActionSummary = summary,
            ActionDescription = description,
            TargetResource = targetResource,
            EventSeverity = severity,
            SessionId = sessionId,
            IsNoisePolling = isPolling,
            StatusCode = statusCode,
            DurationMs = Math.Round(durationMs, 2),
            ClientIp = clientIp,
            UserAgent = userAgent,
            TraceId = context.TraceIdentifier ?? string.Empty,
            Outcome = outcome,
            ExceptionType = exceptionType
        };
    }

    private static string? ResolveSessionId(HttpContext context)
    {
        string? jti = context.User?.FindFirst("jti")?.Value
            ?? context.User?.FindFirst("sid")?.Value;
        if (string.IsNullOrWhiteSpace(jti))
        {
            return null;
        }

        string cleaned = StripControlChars(jti.Trim()) ?? string.Empty;
        return cleaned.Length > 24 ? cleaned[..24] : cleaned;
    }

    internal static string? StripControlChars(string? value)
        => AuditTextSanitizer.StripControlChars(value);

    private static (string Username, string? Role, string AuthScheme) ResolveActor(HttpContext context, string path)
    {
        if (context.Items.TryGetValue(AuditActorUsernameKey, out object? itemUser) &&
            itemUser is string actorName &&
            !string.IsNullOrWhiteSpace(actorName))
        {
            string? actorRole = context.Items.TryGetValue(AuditActorRoleKey, out object? itemRole)
                ? itemRole as string
                : null;
            string scheme = path.Contains("/oidc/", StringComparison.OrdinalIgnoreCase) ? "OIDC-SSO" : "LocalAuth";
            return (actorName, actorRole, scheme);
        }

        ClaimsPrincipal? user = context.User;
        if (user?.Identity?.IsAuthenticated == true)
        {
            string name = user.Identity.Name
                ?? user.FindFirst("preferred_username")?.Value
                ?? user.FindFirst(ClaimTypes.Name)?.Value
                ?? user.FindFirst("sub")?.Value
                ?? "authenticated-user";
            string? role = user.FindFirst(ClaimTypes.Role)?.Value ?? user.FindFirst("role")?.Value;
            string scheme = user.Identity.AuthenticationType ?? "Bearer";
            return (name, role, scheme);
        }

        if (!string.IsNullOrWhiteSpace(context.Request.Headers[AgentsController.AgentTokenHeaderName].FirstOrDefault()))
        {
            string? agentId = ExtractAgentIdFromPath(path);
            return (agentId ?? "endpoint-agent", "EndpointAgent", AgentsController.AgentTokenHeaderName);
        }

        return ("anonymous", null, "Anonymous");
    }

    private static string? ExtractAgentIdFromPath(string path)
    {
        const string prefix = "/api/agents/";
        if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string rest = path[prefix.Length..];
        int slash = rest.IndexOf('/');
        string segment = slash >= 0 ? rest[..slash] : rest;
        return string.IsNullOrWhiteSpace(segment) ? null : $"agent:{segment}";
    }

    private static string? MaskQueryString(QueryString qs)
    {
        if (!qs.HasValue || string.IsNullOrWhiteSpace(qs.Value))
        {
            return null;
        }

        string raw = qs.Value.TrimStart('?');
        string[] parts = raw.Split('&', StringSplitOptions.RemoveEmptyEntries);
        var masked = new List<string>(parts.Length);
        foreach (string part in parts)
        {
            int eq = part.IndexOf('=');
            if (eq < 0)
            {
                masked.Add(part);
                continue;
            }

            string key = part[..eq];
            string decodedKey = Uri.UnescapeDataString(key);
            if (SensitiveQueryKeys.Contains(decodedKey))
            {
                masked.Add($"{key}=[REDACTED]");
            }
            else
            {
                masked.Add(part);
            }
        }

        return "?" + string.Join("&", masked);
    }

    private static string ClassifyCategory(string path)
    {
        if (path.StartsWith("/api/auth/oidc", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/oauth2/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/.well-known/", StringComparison.OrdinalIgnoreCase))
        {
            return "OAuth2AndOidc";
        }

        if (path.StartsWith("/api/auth/", StringComparison.OrdinalIgnoreCase)) return "Authentication";
        if (path.StartsWith("/api/users", StringComparison.OrdinalIgnoreCase)) return "UsersAndRbac";
        if (path.StartsWith("/api/settings", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/alerts", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/ai", StringComparison.OrdinalIgnoreCase)) return "SettingsAndAi";
        if (path.StartsWith("/api/sigma", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/decoders", StringComparison.OrdinalIgnoreCase)) return "DetectionAndRules";
        if (path.StartsWith("/api/incidents", StringComparison.OrdinalIgnoreCase)) return "Incidents";
        if (path.StartsWith("/api/agents", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/agent-groups", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/fim", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/ebpf", StringComparison.OrdinalIgnoreCase)) return "EndpointsAndFim";
        if (path.StartsWith("/api/posture", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/vulnerabilities", StringComparison.OrdinalIgnoreCase)) return "PostureAndCve";
        if (path.StartsWith("/api/audit", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/compliance", StringComparison.OrdinalIgnoreCase) ||
            Tum.Siem.Infrastructure.Audit.WebAuditService.IsWormRoute(path)) return "ComplianceAndAudit";
        if (path.StartsWith("/api/integrations", StringComparison.OrdinalIgnoreCase)) return "Integrations";
        if (path.StartsWith("/api/threat-hunting", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/mitre", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/malware", StringComparison.OrdinalIgnoreCase)) return "ThreatHuntingAndMitre";
        if (path.StartsWith("/api/deployment", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/infra", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/governor", StringComparison.OrdinalIgnoreCase)) return "Infrastructure";
        return "LogsAndDashboard";
    }

    private static string ClassifyEventType(string method, string path, int statusCode)
    {
        if (statusCode is 401 or 403)
        {
            return "AUTH_DENIED";
        }

        if (path.Equals("/api/auth/login", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/oauth2/token", StringComparison.OrdinalIgnoreCase))
        {
            return statusCode is >= 200 and < 300 ? "AUTH_LOGIN" : "AUTH_LOGIN_FAILED";
        }

        if (path.Equals("/api/auth/logout", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/oauth2/revoke", StringComparison.OrdinalIgnoreCase))
        {
            return "AUTH_LOGOUT";
        }

        if (path.Equals("/api/auth/oidc/callback", StringComparison.OrdinalIgnoreCase))
        {
            return statusCode is >= 200 and < 400 ? "OIDC_SSO_CALLBACK" : "OIDC_SSO_FAILED";
        }

        if (path.StartsWith("/api/audit/web/export", StringComparison.OrdinalIgnoreCase))
        {
            return "AUDIT_LOG_EXPORTED";
        }

        if (path.StartsWith("/api/audit/web", StringComparison.OrdinalIgnoreCase))
        {
            return "AUDIT_LOG_VIEWED";
        }

        if (path.StartsWith("/api/integrations/connectors/", StringComparison.OrdinalIgnoreCase) &&
            path.EndsWith("/sync", StringComparison.OrdinalIgnoreCase))
        {
            return "INTEGRATION_SYNC";
        }

        return method is "POST" or "PUT" or "PATCH" or "DELETE"
            ? "WEB_API_MUTATION"
            : "WEB_API_READ";
    }

    private static bool IsBackgroundPolling(string method, string path, int statusCode)
    {
        if (!string.Equals(method, "GET", StringComparison.OrdinalIgnoreCase) || statusCode >= 400)
        {
            return false;
        }

        return path.Equals("/api/status", StringComparison.OrdinalIgnoreCase) ||
               path.Equals("/api/logs/live", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWith("/api/dashboard/", StringComparison.OrdinalIgnoreCase) ||
               path.Equals("/api/alerts/recent", StringComparison.OrdinalIgnoreCase);
    }

    private static string ClassifySeverity(int statusCode, string eventType, string method, string category)
    {
        if (statusCode >= 500 || eventType is "OIDC_SSO_FAILED")
        {
            return "High";
        }

        if (statusCode is 401 or 403 || eventType is "AUTH_DENIED" or "AUTH_LOGIN_FAILED" or "AUDIT_LOG_EXPORTED")
        {
            return "High";
        }

        if (method is "DELETE")
        {
            return "High";
        }

        if (method is "POST" or "PUT" or "PATCH" &&
            category is "UsersAndRbac" or "SettingsAndAi" or "DetectionAndRules" or "OAuth2AndOidc" or "ComplianceAndAudit" or "Integrations")
        {
            return "Medium";
        }

        if (eventType is "AUTH_LOGIN" or "AUTH_LOGOUT" or "OIDC_SSO_CALLBACK" || method is "POST" or "PUT" or "PATCH")
        {
            return "Low";
        }

        return "Informational";
    }

    internal static (string Description, string? TargetResource) DescribeAction(
        string method,
        string path,
        string? maskedQuery,
        int statusCode)
    {
        if (statusCode is 401 or 403)
        {
            return ($"Access denied ({statusCode}) for {method} {path}", ExtractSegmentResource(path));
        }

        if (path.Equals("/api/auth/login", StringComparison.OrdinalIgnoreCase))
        {
            return (statusCode < 400 ? "Operator signed in with local credentials" : "Operator local login failed", "auth:local");
        }

        if (path.Equals("/api/auth/logout", StringComparison.OrdinalIgnoreCase))
        {
            return ("Operator signed out", "auth:session");
        }

        if (path.Equals("/api/auth/oidc/callback", StringComparison.OrdinalIgnoreCase))
        {
            return ("OIDC/OAuth2 SSO callback exchange", "auth:oidc");
        }

        if (path.StartsWith("/api/audit/web/export", StringComparison.OrdinalIgnoreCase))
        {
            string fmt = maskedQuery != null && maskedQuery.Contains("json", StringComparison.OrdinalIgnoreCase) ? "json" : "csv";
            return ($"Exported Web Activity Audit Log ({fmt.ToUpperInvariant()})", $"audit-export:{fmt}");
        }

        if (path.StartsWith("/api/audit/web", StringComparison.OrdinalIgnoreCase))
        {
            return ("Viewed Web Activity Audit Log", "audit:web");
        }

        if (path.StartsWith("/api/integrations/connectors/", StringComparison.OrdinalIgnoreCase))
        {
            string? id = ExtractThirdSegment(path, "/api/integrations/connectors/");
            if (path.EndsWith("/sync", StringComparison.OrdinalIgnoreCase))
                return ($"Synced external connector '{id ?? "unknown"}' to WORM ledger", id != null ? $"connector:{id}" : null);
            if (path.EndsWith("/test", StringComparison.OrdinalIgnoreCase))
                return ($"Probed connectivity to connector '{id ?? "unknown"}'", id != null ? $"connector:{id}" : null);
            return ($"{method} connector configuration '{id ?? "list"}'", id != null ? $"connector:{id}" : "connectors");
        }

        if (path.StartsWith("/api/compliance/frameworks", StringComparison.OrdinalIgnoreCase))
        {
            return ("Evaluated multi-framework compliance posture (PCI/GDPR/HIPAA/NIST/SOC2)", "compliance:frameworks");
        }

        if (path.StartsWith("/api/compliance", StringComparison.OrdinalIgnoreCase))
        {
            return ($"{(method == "GET" ? "Viewed" : "Updated")} PDPA / CCA Sec.26 compliance policy", "compliance:policy");
        }

        if (path.StartsWith("/api/users/groups", StringComparison.OrdinalIgnoreCase))
        {
            string? gid = ExtractThirdSegment(path, "/api/users/groups/");
            return ($"{method} RBAC permission group {(gid ?? "directory")}", gid != null ? $"rbac-group:{gid}" : "rbac-groups");
        }

        if (path.StartsWith("/api/users", StringComparison.OrdinalIgnoreCase))
        {
            string? targetUser = ExtractThirdSegment(path, "/api/users/");
            return ($"{method} RBAC user account {(targetUser ?? "directory")}", targetUser != null ? $"user:{targetUser}" : "users");
        }

        // ASP.NET Core routes accept a trailing slash, so compare the diagnostic routes without it.
        string routePath = path.Length > 1 ? path.TrimEnd('/') : path;
        if (routePath.Equals("/api/sigma/engine/config/dry-run", StringComparison.OrdinalIgnoreCase))
        {
            return (statusCode < 400
                ? "Dry-run previewed Sigma engine configuration impact"
                : $"Sigma engine configuration dry-run failed (HTTP {statusCode})", "sigma:engine-config:dry-run");
        }

        if (routePath.StartsWith("/api/decoders/studio", StringComparison.OrdinalIgnoreCase))
        {
            // The pasted sample is never part of the path, query or description.
            if (routePath.EndsWith("/analyze", StringComparison.OrdinalIgnoreCase))
            {
                return (statusCode < 400 ? "Analyzed a pasted sample in the Decoder Studio (sample not stored)" : $"Decoder Studio sample analysis failed (HTTP {statusCode})", "decoder-studio:analyze");
            }

            if (routePath.EndsWith("/preview", StringComparison.OrdinalIgnoreCase))
            {
                return (statusCode < 400 ? "Previewed a draft decoder pack in the Decoder Studio (sample not stored)" : $"Decoder Studio preview failed (HTTP {statusCode})", "decoder-studio:preview");
            }

            string? studioPack = ExtractThirdSegment(routePath, "/api/decoders/studio/packs/");
            string verb = method switch
            {
                "GET" => "Inspected",
                "DELETE" => "Deleted",
                "PUT" => "Replaced",
                _ => "Modified"
            };
            return ($"{verb} Decoder Studio pack {(studioPack ?? "inventory")}", studioPack != null ? $"decoder-studio:pack:{studioPack}" : "decoder-studio:packs");
        }

        if (path.StartsWith("/api/sigma/engine/config", StringComparison.OrdinalIgnoreCase))
        {
            return ($"{(method == "GET" ? "Inspected" : "Updated")} Sigma engine logsource routing configuration", "sigma:engine-config");
        }

        if (routePath.Equals("/api/sigma/explain", StringComparison.OrdinalIgnoreCase))
        {
            return (statusCode < 400
                ? "Ran Sigma sandbox Test & Explain trace"
                : $"Sigma sandbox Test & Explain request failed (HTTP {statusCode})", "sigma:explain");
        }

        if (path.StartsWith("/api/sigma", StringComparison.OrdinalIgnoreCase))
        {
            return ($"{(method == "GET" ? "Inspected" : "Modified")} Sigma detection rules", "sigma:rules");
        }

        if (path.StartsWith("/api/agents", StringComparison.OrdinalIgnoreCase))
        {
            string? agent = ExtractThirdSegment(path, "/api/agents/");
            return ($"{(method == "GET" ? "Inspected" : "Updated")} endpoint agent {(agent ?? "fleet")}", agent != null ? $"agent:{agent}" : "agents");
        }

        if (path.StartsWith("/api/threat-hunting", StringComparison.OrdinalIgnoreCase))
        {
            return ("Queried Threat Hunting timeline & Sigma alerts", "hunting:summary");
        }

        if (path.StartsWith("/api/mitre", StringComparison.OrdinalIgnoreCase))
        {
            return ("Viewed MITRE ATT&CK 15-tactic coverage matrix", "mitre:matrix");
        }

        if (path.StartsWith("/api/malware", StringComparison.OrdinalIgnoreCase))
        {
            return ("Inspected Malware & Process anomaly telemetry", "malware:summary");
        }

        if (path.StartsWith("/api/status", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/logs/live", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/dashboard/", StringComparison.OrdinalIgnoreCase))
        {
            return ($"UI background telemetry refresh ({path})", "ui:polling");
        }

        return ($"{method} {path}", ExtractSegmentResource(path));
    }

    private static string? ExtractThirdSegment(string path, string prefix)
    {
        if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return null;
        string rest = path[prefix.Length..].Trim('/');
        if (string.IsNullOrEmpty(rest)) return null;
        int slash = rest.IndexOf('/');
        return slash >= 0 ? rest[..slash] : rest;
    }

    private static string? ExtractSegmentResource(string path)
    {
        string trimmed = path.Trim('/');
        if (!trimmed.StartsWith("api/", StringComparison.OrdinalIgnoreCase)) return null;
        string[] segs = trimmed.Split('/', StringSplitOptions.RemoveEmptyEntries);
        return segs.Length >= 3 ? $"{segs[1]}:{segs[2]}" : segs.Length == 2 ? segs[1] : null;
    }
}
