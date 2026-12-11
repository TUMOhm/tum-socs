// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.RegularExpressions;

namespace Tum.Siem.Domain.Entities.Operations;

/// <summary>
/// Canonical SOC assignment tier / queue values.
/// </summary>
public static class IncidentTiers
{
    public const string L1 = "L1";
    public const string L2 = "L2";
    public const string L3 = "L3";

    public static readonly IReadOnlyList<string> All = [L1, L2, L3];

    public static bool TryNormalize(string? tier, out string normalized)
    {
        if (!string.IsNullOrWhiteSpace(tier))
        {
            string upper = tier.Trim().ToUpperInvariant();
            if (upper is L1 or L2 or L3)
            {
                normalized = upper;
                return true;
            }
        }

        normalized = string.Empty;
        return false;
    }
}

/// <summary>
/// Canonical SLA status strings exposed in API payloads and filter parameters.
/// </summary>
public static class IncidentSlaStatuses
{
    public const string Ok = "ok";
    public const string AtRisk = "at_risk";
    public const string Breached = "breached";
    public const string Met = "met";

    /// <summary>A closed case with no recorded completion time (closed before SLA tracking).</summary>
    public const string Unknown = "unknown";

    public static bool TryNormalizeFilter(string? value, out string normalized)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            string lower = value.Trim().ToLowerInvariant().Replace('-', '_');
            if (lower is Ok or AtRisk or Breached)
            {
                normalized = lower;
                return true;
            }
        }

        normalized = string.Empty;
        return false;
    }
}

/// <summary>
/// Active SLA clock phase for an incident case.
/// </summary>
public static class IncidentSlaPhases
{
    public const string Response = "response";
    public const string Resolution = "resolution";
    public const string Completed = "completed";
}

/// <summary>
/// Enforced incident lifecycle transition matrix and resolution reason code rules.
/// Lifecycle: open (New) -> investigating -> resolved | false_positive, with reopen resolved|false_positive -> investigating.
/// </summary>
public static partial class IncidentWorkflowRules
{
    public const int MaxTitleLength = 256;
    public const int MaxDescriptionLength = 16_384;
    public const int MaxAssigneeLength = 64;
    public const int MaxReasonNoteLength = 500;
    public const int MaxNoteLength = 4_000;
    public const int MaxNotesPerIncident = 1_000;
    public const int MaxResolutionReasonCodes = 50;
    public const int MinResponseMinutes = 1;
    public const int MaxResponseMinutes = 43_200;       // 30 days
    public const int MinResolutionMinutes = 1;
    public const int MaxResolutionMinutes = 129_600;    // 90 days
    public const int MinAtRiskThresholdPercent = 1;
    public const int MaxAtRiskThresholdPercent = 99;

    public static readonly IReadOnlyList<string> DefaultResolutionReasonCodes =
    [
        "remediated",
        "mitigated",
        "benign_true_positive",
        "false_positive_rule",
        "duplicate_case",
        "unable_to_reproduce"
    ];

    private static readonly IReadOnlyList<string> FromOpen = ["investigating"];
    private static readonly IReadOnlyList<string> FromInvestigating = ["resolved", "false_positive"];
    private static readonly IReadOnlyList<string> FromClosed = ["investigating"];
    private static readonly IReadOnlyList<string> FromLegacyContained = ["investigating", "resolved", "false_positive"];

    [GeneratedRegex("^[a-z0-9][a-z0-9_-]{1,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex ReasonCodePattern();

    public static bool IsClosingStatus(string? status)
        => string.Equals(status, "resolved", StringComparison.OrdinalIgnoreCase)
           || string.Equals(status, "false_positive", StringComparison.OrdinalIgnoreCase);

    public static IReadOnlyList<string> GetAllowedTransitions(string? currentStatus)
    {
        if (!IncidentTaxonomy.TryNormalizeStatus(currentStatus, out string normalized))
        {
            return Array.Empty<string>();
        }

        return normalized switch
        {
            "open" => FromOpen,
            "investigating" => FromInvestigating,
            "resolved" => FromClosed,
            "false_positive" => FromClosed,
            "contained" => FromLegacyContained,
            _ => Array.Empty<string>()
        };
    }

    public static bool CanTransition(string? fromStatus, string? toStatus)
    {
        if (!IncidentTaxonomy.TryNormalizeStatus(fromStatus, out string fromNormalized) ||
            !IncidentTaxonomy.TryNormalizeStatus(toStatus, out string toNormalized))
        {
            return false;
        }

        if (string.Equals(fromNormalized, toNormalized, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return GetAllowedTransitions(fromNormalized)
            .Contains(toNormalized, StringComparer.OrdinalIgnoreCase);
    }

    public static bool IsValidReasonCodeFormat(string? code)
        => !string.IsNullOrWhiteSpace(code) && ReasonCodePattern().IsMatch(code.Trim().ToLowerInvariant());
}

/// <summary>The caller's assignment authority does not cover the case as it stands at commit time.</summary>
public sealed class IncidentAssignmentDeniedException : Exception
{
    public IncidentAssignmentDeniedException(string message) : base(message) { }
}

/// <summary>Another writer changed the case's status or assignee since it was read; nothing was written.</summary>
public sealed class IncidentConcurrencyConflictException : Exception
{
    public IncidentConcurrencyConflictException(string message) : base(message) { }
}

/// <summary>
/// Append-only audit entry capturing every incident assignment or tier/queue change.
/// </summary>
public sealed record IncidentAssignmentAuditDto
{
    public string AuditId { get; set; } = string.Empty;
    public string Actor { get; set; } = string.Empty;
    public DateTimeOffset ChangedAtUtc { get; init; }
    public string? FromAssignee { get; init; }
    public string? ToAssignee { get; init; }
    public string? FromTier { get; init; }
    public string? ToTier { get; init; }
    public string? Reason { get; init; }
}

/// <summary>
/// Append-only audit entry capturing every incident lifecycle state transition.
/// </summary>
public sealed record IncidentTransitionAuditDto
{
    public string TransitionId { get; set; } = string.Empty;
    public string Actor { get; set; } = string.Empty;
    public DateTimeOffset ChangedAtUtc { get; init; }
    public string FromStatus { get; set; } = string.Empty;
    public string ToStatus { get; set; } = string.Empty;
    public string? ResolutionReasonCode { get; init; }
    public string? Note { get; init; }
}

/// <summary>
/// Per-severity response and resolution SLA targets in minutes.
/// </summary>
public sealed record IncidentSlaTargetDto
{
    public int ResponseMinutes { get; set; } = 60;
    public int ResolutionMinutes { get; set; } = 480;
}

/// <summary>
/// Tenant-scoped SLA policy and configurable resolution reason code catalog.
/// </summary>
public sealed record IncidentSlaConfigDto
{
    public int AtRiskThresholdPercent { get; set; } = 80;
    public Dictionary<string, IncidentSlaTargetDto> Targets { get; set; } = CreateDefaultTargets();
    public List<string> ResolutionReasonCodes { get; set; } = [.. IncidentWorkflowRules.DefaultResolutionReasonCodes];
    public string? UpdatedBy { get; set; }
    public DateTimeOffset? UpdatedAtUtc { get; set; }

    public static Dictionary<string, IncidentSlaTargetDto> CreateDefaultTargets() => new(StringComparer.OrdinalIgnoreCase)
    {
        ["Critical"] = new IncidentSlaTargetDto { ResponseMinutes = 15, ResolutionMinutes = 240 },
        ["High"] = new IncidentSlaTargetDto { ResponseMinutes = 60, ResolutionMinutes = 480 },
        ["Medium"] = new IncidentSlaTargetDto { ResponseMinutes = 240, ResolutionMinutes = 1440 },
        ["Low"] = new IncidentSlaTargetDto { ResponseMinutes = 1440, ResolutionMinutes = 4320 }
    };

    public static IncidentSlaConfigDto CreateDefault() => new()
    {
        AtRiskThresholdPercent = 80,
        Targets = CreateDefaultTargets(),
        ResolutionReasonCodes = [.. IncidentWorkflowRules.DefaultResolutionReasonCodes]
    };

    public IncidentSlaTargetDto ResolveTarget(string? severity)
    {
        if (IncidentTaxonomy.TryNormalizeSeverity(severity, out string canonical) &&
            Targets != null &&
            Targets.TryGetValue(canonical, out var configured) &&
            configured != null)
        {
            return configured;
        }

        if (Targets != null && Targets.TryGetValue("Medium", out var fallback) && fallback != null)
        {
            return fallback;
        }

        return new IncidentSlaTargetDto { ResponseMinutes = 240, ResolutionMinutes = 1440 };
    }

    public IncidentSlaConfigDto DeepCopy()
    {
        var copyTargets = new Dictionary<string, IncidentSlaTargetDto>(StringComparer.OrdinalIgnoreCase);
        foreach (string severity in IncidentTaxonomy.CanonicalSeverities.Values)
        {
            var t = ResolveTarget(severity);
            copyTargets[severity] = new IncidentSlaTargetDto
            {
                ResponseMinutes = t.ResponseMinutes,
                ResolutionMinutes = t.ResolutionMinutes
            };
        }

        var codes = ResolutionReasonCodes is { Count: > 0 }
            ? new List<string>(ResolutionReasonCodes)
            : [.. IncidentWorkflowRules.DefaultResolutionReasonCodes];

        return new IncidentSlaConfigDto
        {
            AtRiskThresholdPercent = AtRiskThresholdPercent,
            Targets = copyTargets,
            ResolutionReasonCodes = codes,
            UpdatedBy = UpdatedBy,
            UpdatedAtUtc = UpdatedAtUtc
        };
    }
}

/// <summary>
/// Computed server-UTC SLA state for an incident case.
/// </summary>
public sealed record IncidentSlaDto
{
    public string Status { get; set; } = IncidentSlaStatuses.Ok;
    public string ActivePhase { get; set; } = IncidentSlaPhases.Response;
    public int ResponseTargetMinutes { get; init; }
    public int ResolutionTargetMinutes { get; init; }
    public int AtRiskThresholdPercent { get; init; }
    public DateTimeOffset ResponseDueUtc { get; init; }
    public DateTimeOffset ResolutionDueUtc { get; init; }
    public DateTimeOffset? ResponseMetAtUtc { get; init; }
    public DateTimeOffset? ResolutionMetAtUtc { get; init; }
    public string ResponseStatus { get; set; } = IncidentSlaStatuses.Ok;
    public string ResolutionStatus { get; set; } = IncidentSlaStatuses.Ok;
    public long RemainingSeconds { get; init; }
    public bool ResponseBreached { get; init; }
    public bool ResolutionBreached { get; init; }
    public bool BreachEscalated { get; init; }
    public DateTimeOffset? BreachEscalatedAtUtc { get; init; }
}

/// <summary>
/// Pure deterministic server-UTC SLA calculation engine.
/// </summary>
public static class IncidentSlaCalculator
{
    public static IncidentSlaDto Evaluate(
        string severity,
        string status,
        DateTimeOffset createdAtUtc,
        DateTimeOffset? acknowledgedAtUtc,
        DateTimeOffset? resolvedAtUtc,
        bool breachEscalated,
        DateTimeOffset? breachEscalatedAtUtc,
        IncidentSlaConfigDto config,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(config);

        var target = config.ResolveTarget(severity);
        int responseMinutes = Math.Max(IncidentWorkflowRules.MinResponseMinutes, target.ResponseMinutes);
        int resolutionMinutes = Math.Max(responseMinutes, target.ResolutionMinutes);
        int atRiskPercent = Math.Clamp(
            config.AtRiskThresholdPercent,
            IncidentWorkflowRules.MinAtRiskThresholdPercent,
            IncidentWorkflowRules.MaxAtRiskThresholdPercent);

        DateTimeOffset createdUtc = createdAtUtc.ToUniversalTime();
        DateTimeOffset currentUtc = nowUtc.ToUniversalTime();
        DateTimeOffset responseDueUtc = createdUtc.AddMinutes(responseMinutes);
        DateTimeOffset resolutionDueUtc = createdUtc.AddMinutes(resolutionMinutes);

        bool isClosed = IncidentWorkflowRules.IsClosingStatus(status);
        // Never substitute another time (the read time, or the close time for a missing acknowledgement) for a
        // missing completion time: that outcome stays unknown.
        DateTimeOffset? effectiveResolvedUtc = isClosed ? resolvedAtUtc?.ToUniversalTime() : null;
        DateTimeOffset? effectiveAckUtc = acknowledgedAtUtc?.ToUniversalTime();

        // Every acknowledgement is recorded now, so a case already being worked without one predates that: when it
        // was acknowledged is unknown, not late.
        bool responseUnrecorded = !isClosed && effectiveAckUtc == null &&
            (string.Equals(status, "investigating", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(status, "contained", StringComparison.OrdinalIgnoreCase));

        (string responseStatus, bool responseBreached) = EvaluateClock(
            createdUtc, responseDueUtc, effectiveAckUtc, currentUtc, atRiskPercent, isClosed || responseUnrecorded);
        (string resolutionStatus, bool resolutionBreached) = EvaluateClock(
            createdUtc, resolutionDueUtc, effectiveResolvedUtc, currentUtc, atRiskPercent, isClosed);

        string activePhase;
        long remainingSeconds;
        if (isClosed)
        {
            activePhase = IncidentSlaPhases.Completed;
            remainingSeconds = 0;
        }
        else if (effectiveAckUtc == null && !responseUnrecorded)
        {
            activePhase = IncidentSlaPhases.Response;
            remainingSeconds = ComputeRemainingSeconds(responseDueUtc, currentUtc);
        }
        else
        {
            activePhase = IncidentSlaPhases.Resolution;
            remainingSeconds = ComputeRemainingSeconds(resolutionDueUtc, currentUtc);
        }

        string overallStatus;
        if (responseBreached || resolutionBreached)
        {
            overallStatus = IncidentSlaStatuses.Breached;
        }
        else if (responseStatus == IncidentSlaStatuses.Unknown || resolutionStatus == IncidentSlaStatuses.Unknown)
        {
            overallStatus = IncidentSlaStatuses.Unknown;
        }
        else if (!isClosed &&
                 (string.Equals(responseStatus, IncidentSlaStatuses.AtRisk, StringComparison.Ordinal) ||
                  string.Equals(resolutionStatus, IncidentSlaStatuses.AtRisk, StringComparison.Ordinal)))
        {
            overallStatus = IncidentSlaStatuses.AtRisk;
        }
        else
        {
            overallStatus = IncidentSlaStatuses.Ok;
        }

        return new IncidentSlaDto
        {
            Status = overallStatus,
            ActivePhase = activePhase,
            ResponseTargetMinutes = responseMinutes,
            ResolutionTargetMinutes = resolutionMinutes,
            AtRiskThresholdPercent = atRiskPercent,
            ResponseDueUtc = responseDueUtc,
            ResolutionDueUtc = resolutionDueUtc,
            ResponseMetAtUtc = effectiveAckUtc,
            ResolutionMetAtUtc = effectiveResolvedUtc,
            ResponseStatus = responseStatus,
            ResolutionStatus = resolutionStatus,
            RemainingSeconds = remainingSeconds,
            ResponseBreached = responseBreached,
            ResolutionBreached = resolutionBreached,
            BreachEscalated = breachEscalated,
            BreachEscalatedAtUtc = breachEscalatedAtUtc?.ToUniversalTime()
        };
    }

    private static (string Status, bool Breached) EvaluateClock(
        DateTimeOffset createdUtc,
        DateTimeOffset dueUtc,
        DateTimeOffset? metAtUtc,
        DateTimeOffset nowUtc,
        int atRiskPercent,
        bool missingIsUnknown)
    {
        if (metAtUtc.HasValue)
        {
            bool metLate = metAtUtc.Value > dueUtc;
            return (metLate ? IncidentSlaStatuses.Breached : IncidentSlaStatuses.Met, metLate);
        }

        if (missingIsUnknown)
        {
            return (IncidentSlaStatuses.Unknown, false);
        }

        if (nowUtc > dueUtc)
        {
            return (IncidentSlaStatuses.Breached, true);
        }

        long totalTicks = (dueUtc - createdUtc).Ticks;
        long elapsedTicks = Math.Max(0L, (nowUtc - createdUtc).Ticks);
        if (totalTicks > 0 && (Int128)elapsedTicks * 100 >= (Int128)totalTicks * atRiskPercent)
        {
            return (IncidentSlaStatuses.AtRisk, false);
        }

        return (IncidentSlaStatuses.Ok, false);
    }

    private static long ComputeRemainingSeconds(DateTimeOffset dueUtc, DateTimeOffset nowUtc)
    {
        long ticks = (dueUtc - nowUtc).Ticks;
        if (ticks == 0)
        {
            return 0;
        }

        if (ticks > 0)
        {
            long whole = ticks / TimeSpan.TicksPerSecond;
            return whole > 0 ? whole : 1;
        }

        long overdue = -ticks;
        return -((overdue + TimeSpan.TicksPerSecond - 1) / TimeSpan.TicksPerSecond);
    }
}

public sealed record AssignIncidentRequest
{
    public string? AssignedTo { get; init; }
    public string? AssignedTier { get; init; }
    public bool ClearAssignee { get; init; }
    public bool ClearTier { get; init; }
    public string? Reason { get; init; }
}

public sealed record TransitionIncidentRequest
{
    public string TargetStatus { get; set; } = string.Empty;
    public string? ResolutionReasonCode { get; init; }
    public string? Note { get; init; }
}

public sealed record AddIncidentNoteRequest
{
    public string Content { get; set; } = string.Empty;
}

public sealed record UpdateIncidentSlaConfigRequest
{
    public int AtRiskThresholdPercent { get; set; } = 80;
    public Dictionary<string, IncidentSlaTargetDto>? Targets { get; init; }
    public IReadOnlyList<string>? ResolutionReasonCodes { get; init; }
}
