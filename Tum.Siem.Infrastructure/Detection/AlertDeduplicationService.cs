// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Per-tenant time-window alert deduplication, grouping, and scoped suppression/allowlist service
/// with durable control-plane persistence and WORM audit trail logging on all rule/policy mutations.
/// </summary>
public sealed class AlertDeduplicationService : IAlertDeduplicationService
{
    public const int MinWindowSeconds = 10;
    public const int MaxWindowSeconds = 86_400;
    public const int MinMaxOccurrences = 2;
    public const int MaxMaxOccurrences = 1_000_000;
    public const int MinActiveGroups = 100;
    public const int MaxActiveGroupsLimit = 100_000;
    public const int MaxSuppressionRulesPerTenant = 500;
    public const int MaxSuppressionDays = 365;
    private const string SettingKeyPrefix = "alert_dedup_state:";

    internal sealed class PersistedTenantState
    {
        public AlertDeduplicationPolicyDto Policy { get; set; } = new();
        public List<AlertSuppressionRuleDto> SuppressionRules { get; set; } = new();
    }

    private sealed class ActiveGroupState
    {
        public required string GroupId { get; init; }
        public required string GroupKey { get; init; }
        public required string TenantId { get; init; }
        public required string Title { get; init; }
        public string? RuleId { get; init; }
        public string? SourceIp { get; init; }
        public string? TargetHost { get; init; }
        public required string SeverityBand { get; set; }
        public double RiskScore { get; set; }
        public int OccurrenceCount { get; set; }
        public DateTimeOffset FirstSeenUtc { get; init; }
        public DateTimeOffset LastSeenUtc { get; set; }
        public DateTimeOffset WindowExpiresAtUtc { get; init; }

        public AlertGroupRecord ToRecord() => new()
        {
            GroupId = GroupId,
            GroupKey = GroupKey,
            TenantId = TenantId,
            Title = Title,
            RuleId = RuleId,
            SourceIp = SourceIp,
            TargetHost = TargetHost,
            SeverityBand = SeverityBand,
            RiskScore = RiskScore,
            OccurrenceCount = OccurrenceCount,
            FirstSeenUtc = FirstSeenUtc,
            LastSeenUtc = LastSeenUtc,
            WindowExpiresAtUtc = WindowExpiresAtUtc
        };
    }

    private sealed class TenantRuntimeState
    {
        public bool Loaded;
        public AlertDeduplicationPolicyDto Policy = new();
        public List<AlertSuppressionRuleDto> SuppressionRules = new();
        public Dictionary<string, ActiveGroupState> ActiveGroups = new(StringComparer.Ordinal);
    }

    private readonly IControlPlaneStore? _controlPlaneStore;
    private readonly ITamperProofLogStorage? _wormStorage;
    private readonly ILogger<AlertDeduplicationService> _logger;
    private readonly TimeProvider _time;
    private readonly string _storageDir;
    private readonly object _lock = new();
    private readonly Dictionary<string, TenantRuntimeState> _tenants = new(StringComparer.Ordinal);

    public AlertDeduplicationService(
        IOptions<SiemServerOptions>? options = null,
        IControlPlaneStore? controlPlaneStore = null,
        ITamperProofLogStorage? wormStorage = null,
        ILogger<AlertDeduplicationService>? logger = null,
        TimeProvider? timeProvider = null)
    {
        var opts = options?.Value ?? new SiemServerOptions();
        _storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);
        _controlPlaneStore = controlPlaneStore;
        _wormStorage = wormStorage;
        _logger = logger ?? NullLogger<AlertDeduplicationService>.Instance;
        _time = timeProvider ?? TimeProvider.System;
    }

    public AlertDeduplicationEvaluation Evaluate(string tenantId, AlertNotification alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        string tid = NormalizeTenant(tenantId);
        DateTimeOffset now = _time.GetUtcNow();

        lock (_lock)
        {
            var state = GetOrLoadTenantStateLocked(tid);

            // 1. Scoped suppression / allowlist check (enabled and not expired)
            foreach (var rule in state.SuppressionRules)
            {
                if (!rule.Enabled || rule.ExpiresAtUtc <= now)
                {
                    continue;
                }

                if (MatchesSuppressionRule(rule, alert))
                {
                    return new AlertDeduplicationEvaluation
                    {
                        ShouldDispatch = false,
                        IsSuppressed = true,
                        IsDuplicate = false,
                        SuppressionRuleId = rule.Id
                    };
                }
            }

            // 2. Time-window deduplication & grouping
            if (!state.Policy.Enabled)
            {
                return new AlertDeduplicationEvaluation { ShouldDispatch = true };
            }

            PruneExpiredGroupsLocked(state, now);

            string? primaryRuleId = alert.MatchedRules.Count > 0 ? alert.MatchedRules[0].RuleId : null;
            string? targetHost = ResolveTargetHost(alert);
            string groupKey = BuildGroupKey(state.Policy, alert, primaryRuleId, targetHost);

            if (state.ActiveGroups.TryGetValue(groupKey, out var existing))
            {
                if (existing.WindowExpiresAtUtc > now && existing.OccurrenceCount < state.Policy.MaxOccurrencesPerGroup)
                {
                    existing.OccurrenceCount++;
                    existing.LastSeenUtc = now;
                    if (alert.RiskScore > existing.RiskScore)
                    {
                        existing.RiskScore = alert.RiskScore;
                        existing.SeverityBand = alert.SeverityBand.ToString();
                    }

                    return new AlertDeduplicationEvaluation
                    {
                        ShouldDispatch = false,
                        IsSuppressed = false,
                        IsDuplicate = true,
                        Group = existing.ToRecord()
                    };
                }

                // Window expired or max occurrences reached -> start fresh window
                state.ActiveGroups.Remove(groupKey);
            }

            EnforceGroupCapacityLocked(state);

            var created = new ActiveGroupState
            {
                GroupId = Guid.NewGuid().ToString("N"),
                GroupKey = groupKey,
                TenantId = tid,
                Title = alert.Title,
                RuleId = primaryRuleId,
                SourceIp = string.IsNullOrWhiteSpace(alert.ClientIp) ? null : alert.ClientIp,
                TargetHost = string.IsNullOrWhiteSpace(targetHost) ? null : targetHost,
                SeverityBand = alert.SeverityBand.ToString(),
                RiskScore = alert.RiskScore,
                OccurrenceCount = 1,
                FirstSeenUtc = now,
                LastSeenUtc = now,
                WindowExpiresAtUtc = now.AddSeconds(state.Policy.WindowSeconds)
            };

            state.ActiveGroups[groupKey] = created;

            return new AlertDeduplicationEvaluation
            {
                ShouldDispatch = true,
                IsSuppressed = false,
                IsDuplicate = false,
                Group = created.ToRecord()
            };
        }
    }

    public AlertDeduplicationPolicyDto GetPolicy(string tenantId)
    {
        string tid = NormalizeTenant(tenantId);
        lock (_lock)
        {
            return GetOrLoadTenantStateLocked(tid).Policy;
        }
    }

    public async Task<(AlertDeduplicationPolicyDto? Policy, string? Error)> UpdatePolicyAsync(
        string tenantId,
        UpdateAlertDeduplicationPolicyRequest request,
        string actor,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.WindowSeconds is < MinWindowSeconds or > MaxWindowSeconds)
        {
            return (null, $"WindowSeconds must be between {MinWindowSeconds} and {MaxWindowSeconds}.");
        }

        if (request.MaxOccurrencesPerGroup is < MinMaxOccurrences or > MaxMaxOccurrences)
        {
            return (null, $"MaxOccurrencesPerGroup must be between {MinMaxOccurrences} and {MaxMaxOccurrences}.");
        }

        if (request.MaxActiveGroups is < MinActiveGroups or > MaxActiveGroupsLimit)
        {
            return (null, $"MaxActiveGroups must be between {MinActiveGroups} and {MaxActiveGroupsLimit}.");
        }

        string tid = NormalizeTenant(tenantId);
        string safeActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();
        DateTimeOffset now = _time.GetUtcNow();

        AlertDeduplicationPolicyDto updated;
        lock (_lock)
        {
            var state = GetOrLoadTenantStateLocked(tid);
            updated = new AlertDeduplicationPolicyDto
            {
                Enabled = request.Enabled,
                WindowSeconds = request.WindowSeconds,
                MaxOccurrencesPerGroup = request.MaxOccurrencesPerGroup,
                MaxActiveGroups = request.MaxActiveGroups,
                GroupByRule = request.GroupByRule,
                GroupBySourceIp = request.GroupBySourceIp,
                GroupByTargetHost = request.GroupByTargetHost,
                UpdatedAtUtc = now,
                UpdatedBy = safeActor
            };

            state.Policy = updated;
            PersistTenantStateLocked(tid, state, safeActor, now);
        }

        await AppendWormAuditAsync(
            tid,
            safeActor,
            "ALERT_DEDUP_POLICY_UPDATED",
            $"Updated alert deduplication policy (enabled={updated.Enabled}, window={updated.WindowSeconds}s, maxOcc={updated.MaxOccurrencesPerGroup}).",
            cancellationToken).ConfigureAwait(false);

        return (updated, null);
    }

    public IReadOnlyList<AlertGroupRecord> GetActiveGroups(string tenantId, int limit = 100)
    {
        string tid = NormalizeTenant(tenantId);
        int boundedLimit = Math.Clamp(limit, 1, 1000);
        DateTimeOffset now = _time.GetUtcNow();

        lock (_lock)
        {
            var state = GetOrLoadTenantStateLocked(tid);
            PruneExpiredGroupsLocked(state, now);
            return state.ActiveGroups.Values
                .OrderByDescending(g => g.LastSeenUtc)
                .Take(boundedLimit)
                .Select(g => g.ToRecord())
                .ToList();
        }
    }

    public IReadOnlyList<AlertSuppressionRuleDto> GetSuppressionRules(string tenantId, bool includeExpired = false)
    {
        string tid = NormalizeTenant(tenantId);
        DateTimeOffset now = _time.GetUtcNow();

        lock (_lock)
        {
            var state = GetOrLoadTenantStateLocked(tid);
            return state.SuppressionRules
                .Where(r => includeExpired || r.ExpiresAtUtc > now)
                .OrderByDescending(r => r.UpdatedAtUtc)
                .ToList();
        }
    }

    public async Task<(AlertSuppressionRuleDto? Rule, string? Error)> CreateSuppressionRuleAsync(
        string tenantId,
        CreateAlertSuppressionRuleRequest request,
        string actor,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        DateTimeOffset now = _time.GetUtcNow();

        string? validationError = ValidateSuppressionFields(
            request.Name,
            request.Reason,
            request.RuleId,
            request.TitlePattern,
            request.SourceIpCidr,
            request.TargetHost,
            request.ServiceName,
            request.ExpiresAtUtc,
            now);
        if (validationError != null)
        {
            return (null, validationError);
        }

        string tid = NormalizeTenant(tenantId);
        string safeActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();

        AlertSuppressionRuleDto created;
        lock (_lock)
        {
            var state = GetOrLoadTenantStateLocked(tid);
            if (state.SuppressionRules.Count >= MaxSuppressionRulesPerTenant)
            {
                return (null, $"Maximum suppression rule limit ({MaxSuppressionRulesPerTenant}) reached for tenant '{tid}'.");
            }

            created = new AlertSuppressionRuleDto
            {
                Id = $"sup_{Guid.NewGuid():N}",
                TenantId = tid,
                Name = request.Name.Trim(),
                Reason = request.Reason.Trim(),
                RuleId = TrimOrNull(request.RuleId),
                TitlePattern = TrimOrNull(request.TitlePattern),
                SourceIpCidr = TrimOrNull(request.SourceIpCidr),
                TargetHost = TrimOrNull(request.TargetHost),
                ServiceName = TrimOrNull(request.ServiceName),
                Enabled = request.Enabled,
                CreatedAtUtc = now,
                UpdatedAtUtc = now,
                ExpiresAtUtc = request.ExpiresAtUtc,
                CreatedBy = safeActor
            };

            state.SuppressionRules.Add(created);
            PersistTenantStateLocked(tid, state, safeActor, now);
        }

        await AppendWormAuditAsync(
            tid,
            safeActor,
            "ALERT_SUPPRESSION_CREATED",
            $"Created suppression rule '{created.Id}' ({created.Name}), expires {created.ExpiresAtUtc:O}, reason: {created.Reason}.",
            cancellationToken).ConfigureAwait(false);

        return (created, null);
    }

    public async Task<(AlertSuppressionRuleDto? Rule, string? Error)> UpdateSuppressionRuleAsync(
        string tenantId,
        string id,
        UpdateAlertSuppressionRuleRequest request,
        string actor,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(id))
        {
            return (null, "Suppression rule ID is required.");
        }

        string tid = NormalizeTenant(tenantId);
        string safeActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();
        DateTimeOffset now = _time.GetUtcNow();

        AlertSuppressionRuleDto updated;
        lock (_lock)
        {
            var state = GetOrLoadTenantStateLocked(tid);
            int idx = state.SuppressionRules.FindIndex(r => string.Equals(r.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                return (null, $"Suppression rule '{id}' not found.");
            }

            var existing = state.SuppressionRules[idx];
            string nextName = request.Name != null ? request.Name.Trim() : existing.Name;
            string nextReason = request.Reason != null ? request.Reason.Trim() : existing.Reason;
            string? nextRuleId = request.RuleId != null ? TrimOrNull(request.RuleId) : existing.RuleId;
            string? nextTitle = request.TitlePattern != null ? TrimOrNull(request.TitlePattern) : existing.TitlePattern;
            string? nextCidr = request.SourceIpCidr != null ? TrimOrNull(request.SourceIpCidr) : existing.SourceIpCidr;
            string? nextHost = request.TargetHost != null ? TrimOrNull(request.TargetHost) : existing.TargetHost;
            string? nextService = request.ServiceName != null ? TrimOrNull(request.ServiceName) : existing.ServiceName;
            DateTimeOffset nextExpiry = request.ExpiresAtUtc ?? existing.ExpiresAtUtc;

            string? validationError = ValidateSuppressionFields(
                nextName,
                nextReason,
                nextRuleId,
                nextTitle,
                nextCidr,
                nextHost,
                nextService,
                nextExpiry,
                now);
            if (validationError != null)
            {
                return (null, validationError);
            }

            updated = existing with
            {
                Name = nextName,
                Reason = nextReason,
                RuleId = nextRuleId,
                TitlePattern = nextTitle,
                SourceIpCidr = nextCidr,
                TargetHost = nextHost,
                ServiceName = nextService,
                Enabled = request.Enabled ?? existing.Enabled,
                UpdatedAtUtc = now,
                ExpiresAtUtc = nextExpiry
            };

            state.SuppressionRules[idx] = updated;
            PersistTenantStateLocked(tid, state, safeActor, now);
        }

        await AppendWormAuditAsync(
            tid,
            safeActor,
            "ALERT_SUPPRESSION_UPDATED",
            $"Updated suppression rule '{updated.Id}' ({updated.Name}), enabled={updated.Enabled}, expires {updated.ExpiresAtUtc:O}.",
            cancellationToken).ConfigureAwait(false);

        return (updated, null);
    }

    public async Task<(bool Deleted, string? Error)> DeleteSuppressionRuleAsync(
        string tenantId,
        string id,
        string actor,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return (false, "Suppression rule ID is required.");
        }

        string tid = NormalizeTenant(tenantId);
        string safeActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim();
        DateTimeOffset now = _time.GetUtcNow();

        AlertSuppressionRuleDto removed;
        lock (_lock)
        {
            var state = GetOrLoadTenantStateLocked(tid);
            int idx = state.SuppressionRules.FindIndex(r => string.Equals(r.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                return (false, $"Suppression rule '{id}' not found.");
            }

            removed = state.SuppressionRules[idx];
            state.SuppressionRules.RemoveAt(idx);
            PersistTenantStateLocked(tid, state, safeActor, now);
        }

        await AppendWormAuditAsync(
            tid,
            safeActor,
            "ALERT_SUPPRESSION_DELETED",
            $"Deleted suppression rule '{removed.Id}' ({removed.Name}).",
            cancellationToken).ConfigureAwait(false);

        return (true, null);
    }

    private static string? ValidateSuppressionFields(
        string name,
        string reason,
        string? ruleId,
        string? titlePattern,
        string? sourceIpCidr,
        string? targetHost,
        string? serviceName,
        DateTimeOffset expiresAtUtc,
        DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 160)
        {
            return "Suppression rule Name is required (max 160 characters).";
        }

        if (string.IsNullOrWhiteSpace(reason) || reason.Length > 500)
        {
            return "Suppression rule Reason is required (max 500 characters) for auditability.";
        }

        if (string.IsNullOrWhiteSpace(ruleId) &&
            string.IsNullOrWhiteSpace(titlePattern) &&
            string.IsNullOrWhiteSpace(sourceIpCidr) &&
            string.IsNullOrWhiteSpace(targetHost) &&
            string.IsNullOrWhiteSpace(serviceName))
        {
            return "At least one scope selector (RuleId, TitlePattern, SourceIpCidr, TargetHost, or ServiceName) is required.";
        }

        if (!string.IsNullOrWhiteSpace(sourceIpCidr) && !TryParseCidr(sourceIpCidr.Trim(), out _, out _))
        {
            return $"Invalid SourceIpCidr '{sourceIpCidr}'. Provide an IPv4/IPv6 address or CIDR block.";
        }

        if (expiresAtUtc <= now)
        {
            return "ExpiresAtUtc must be in the future.";
        }

        if (expiresAtUtc > now.AddDays(MaxSuppressionDays))
        {
            return $"ExpiresAtUtc cannot exceed {MaxSuppressionDays} days from now.";
        }

        return null;
    }

    private static bool MatchesSuppressionRule(AlertSuppressionRuleDto rule, AlertNotification alert)
    {
        if (!string.IsNullOrWhiteSpace(rule.RuleId))
        {
            bool ruleMatch = alert.MatchedRules.Any(m =>
                string.Equals(m.RuleId, rule.RuleId, StringComparison.OrdinalIgnoreCase))
                || string.Equals(alert.StandardAction, rule.RuleId, StringComparison.OrdinalIgnoreCase);
            if (!ruleMatch)
            {
                return false;
            }
        }

        if (!string.IsNullOrWhiteSpace(rule.TitlePattern))
        {
            if (string.IsNullOrEmpty(alert.Title) ||
                !alert.Title.Contains(rule.TitlePattern, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        if (!string.IsNullOrWhiteSpace(rule.SourceIpCidr))
        {
            if (!IPAddress.TryParse(alert.ClientIp, out var clientIp) ||
                !TryParseCidr(rule.SourceIpCidr, out var network, out int prefixLength) ||
                !IsIpInCidr(clientIp, network, prefixLength))
            {
                return false;
            }
        }

        if (!string.IsNullOrWhiteSpace(rule.TargetHost))
        {
            string host = ResolveTargetHost(alert) ?? string.Empty;
            if (!string.Equals(host, rule.TargetHost, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(alert.ApplicationName, rule.TargetHost, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        if (!string.IsNullOrWhiteSpace(rule.ServiceName))
        {
            if (!string.Equals(alert.ApplicationName, rule.ServiceName, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private static string BuildGroupKey(
        AlertDeduplicationPolicyDto policy,
        AlertNotification alert,
        string? ruleId,
        string? targetHost)
    {
        string titlePart = alert.Title ?? string.Empty;
        string rulePart = policy.GroupByRule ? (ruleId ?? alert.StandardAction ?? string.Empty) : string.Empty;
        string ipPart = policy.GroupBySourceIp ? (alert.ClientIp ?? string.Empty) : string.Empty;
        string hostPart = policy.GroupByTargetHost ? (targetHost ?? string.Empty) : string.Empty;
        return $"{titlePart}|{rulePart}|{ipPart}|{hostPart}";
    }

    private static void PruneExpiredGroupsLocked(TenantRuntimeState state, DateTimeOffset now)
    {
        if (state.ActiveGroups.Count == 0)
        {
            return;
        }

        var expiredKeys = new List<string>();
        foreach (var kvp in state.ActiveGroups)
        {
            if (kvp.Value.WindowExpiresAtUtc <= now)
            {
                expiredKeys.Add(kvp.Key);
            }
        }

        foreach (string key in expiredKeys)
        {
            state.ActiveGroups.Remove(key);
        }
    }

    private static void EnforceGroupCapacityLocked(TenantRuntimeState state)
    {
        int maxGroups = Math.Max(MinActiveGroups, state.Policy.MaxActiveGroups);
        if (state.ActiveGroups.Count < maxGroups)
        {
            return;
        }

        // Evict oldest LastSeenUtc entry to stay bounded
        string? oldestKey = null;
        DateTimeOffset oldestTime = DateTimeOffset.MaxValue;
        foreach (var kvp in state.ActiveGroups)
        {
            if (kvp.Value.LastSeenUtc < oldestTime)
            {
                oldestTime = kvp.Value.LastSeenUtc;
                oldestKey = kvp.Key;
            }
        }

        if (oldestKey != null)
        {
            state.ActiveGroups.Remove(oldestKey);
        }
    }

    private TenantRuntimeState GetOrLoadTenantStateLocked(string tenantId)
    {
        if (_tenants.TryGetValue(tenantId, out var existing) && existing.Loaded)
        {
            return existing;
        }

        var state = existing ?? new TenantRuntimeState();
        string? json = null;

        if (_controlPlaneStore != null)
        {
            var setting = _controlPlaneStore.LoadSettingJson(SettingKeyPrefix + tenantId);
            json = setting?.SettingValueJson;
        }
        else
        {
            string filePath = GetFallbackFilePath(tenantId);
            if (File.Exists(filePath))
            {
                json = File.ReadAllText(filePath, Encoding.UTF8);
            }
        }

        if (!string.IsNullOrWhiteSpace(json))
        {
            try
            {
                var persisted = AotJson.Deserialize<PersistedTenantState>(json);
                if (persisted != null)
                {
                    state.Policy = persisted.Policy ?? new AlertDeduplicationPolicyDto();
                    state.SuppressionRules = persisted.SuppressionRules ?? new List<AlertSuppressionRuleDto>();
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to deserialize alert deduplication state for tenant '{TenantId}'; starting with defaults.", tenantId);
            }
        }

        state.Loaded = true;
        _tenants[tenantId] = state;
        return state;
    }

    private void PersistTenantStateLocked(string tenantId, TenantRuntimeState state, string actor, DateTimeOffset now)
    {
        var persisted = new PersistedTenantState
        {
            Policy = state.Policy,
            SuppressionRules = state.SuppressionRules
        };

        string json = AotJson.Serialize(persisted);

        if (_controlPlaneStore != null)
        {
            _controlPlaneStore.UpsertSettingJson(SettingKeyPrefix + tenantId, json, actor, now);
            return;
        }

        Directory.CreateDirectory(_storageDir);
        string filePath = GetFallbackFilePath(tenantId);
        string tempPath = filePath + ".tmp";
        File.WriteAllText(tempPath, json, Encoding.UTF8);
        File.Move(tempPath, filePath, overwrite: true);
    }

    private string GetFallbackFilePath(string tenantId)
    {
        string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(tenantId)))[..12].ToLowerInvariant();
        return Path.Combine(_storageDir, $"alert_dedup_state_{hash}.json");
    }

    private async Task AppendWormAuditAsync(
        string tenantId,
        string actor,
        string action,
        string message,
        CancellationToken cancellationToken)
    {
        if (_wormStorage == null)
        {
            return;
        }

        var entry = new TumLogEntry
        {
            TimestampUtc = _time.GetUtcNow(),
            Category = LogCategory.AuditTrail,
            Severity = "Warning",
            EventName = action,
            ApplicationName = "TUM-OpenSIEM",
            Environment = "Production",
            UserId = actor,
            StandardAction = action,
            PayloadSanitized = $"tenant={tenantId} {message}"
        };

        await _wormStorage.AppendEntryAsync(entry, cancellationToken).ConfigureAwait(false);
    }

    private static bool TryParseCidr(string value, out IPAddress network, out int prefixLength)
    {
        network = IPAddress.None;
        prefixLength = 0;

        int slashIdx = value.IndexOf('/');
        if (slashIdx < 0)
        {
            if (!IPAddress.TryParse(value, out var singleIp))
            {
                return false;
            }

            network = singleIp;
            prefixLength = singleIp.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            return true;
        }

        string ipPart = value[..slashIdx];
        string prefixPart = value[(slashIdx + 1)..];
        if (!IPAddress.TryParse(ipPart, out var parsedIp) || !int.TryParse(prefixPart, out int parsedPrefix))
        {
            return false;
        }

        int maxPrefix = parsedIp.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (parsedPrefix < 0 || parsedPrefix > maxPrefix)
        {
            return false;
        }

        network = parsedIp;
        prefixLength = parsedPrefix;
        return true;
    }

    private static bool IsIpInCidr(IPAddress candidate, IPAddress network, int prefixLength)
    {
        if (candidate.IsIPv4MappedToIPv6)
        {
            candidate = candidate.MapToIPv4();
        }

        if (network.IsIPv4MappedToIPv6)
        {
            network = network.MapToIPv4();
        }

        if (candidate.AddressFamily != network.AddressFamily)
        {
            return false;
        }

        byte[] candidateBytes = candidate.GetAddressBytes();
        byte[] networkBytes = network.GetAddressBytes();

        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;

        for (int i = 0; i < fullBytes; i++)
        {
            if (candidateBytes[i] != networkBytes[i])
            {
                return false;
            }
        }

        if (remainingBits > 0)
        {
            int mask = 0xFF << (8 - remainingBits);
            if ((candidateBytes[fullBytes] & mask) != (networkBytes[fullBytes] & mask))
            {
                return false;
            }
        }

        return true;
    }

    private static string? ResolveTargetHost(AlertNotification alert)
    {
        if (alert.LogEntry?.ApplicationName is { } app &&
            app.StartsWith("agent:", StringComparison.OrdinalIgnoreCase) &&
            app.Length > 6)
        {
            return app[6..];
        }

        return string.IsNullOrWhiteSpace(alert.ApplicationName) ? null : alert.ApplicationName;
    }

    private static string NormalizeTenant(string? tenantId) =>
        string.IsNullOrWhiteSpace(tenantId) ? TenantIds.Default : tenantId.Trim();

    private static string? TrimOrNull(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
