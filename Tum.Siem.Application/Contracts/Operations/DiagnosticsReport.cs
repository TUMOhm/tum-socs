// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Operations;

/// <summary>Execution context for appliance self-diagnostics.</summary>
public enum DiagnosticsExecutionMode
{
    /// <summary>Running inside an active host process where listeners and ledger are live.</summary>
    LiveHost = 0,

    /// <summary>Running from the local CLI without starting the web/listener host.</summary>
    OfflineCli = 1
}

/// <summary>Canonical status values for individual appliance diagnostic checks.</summary>
public static class DiagnosticStatus
{
    public const string Pass = "pass";
    public const string Warn = "warn";
    public const string Fail = "fail";
    public const string Skipped = "skipped";
}

/// <summary>Outcome of a single appliance diagnostic check.</summary>
public sealed class DiagnosticCheckResult
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;   // no default verdict: an omitted status must not read as pass
    public string Message { get; set; } = string.Empty;
    public string? Remediation { get; set; }
    public double DurationMs { get; set; }
    public Dictionary<string, string>? Details { get; set; }
}

/// <summary>Aggregated check counts for a diagnostics run.</summary>
public sealed class DiagnosticsSummary
{
    public int TotalChecks { get; set; }
    public int PassedCount { get; set; }
    public int WarnCount { get; set; }
    public int FailCount { get; set; }
    public int SkippedCount { get; set; }
}

/// <summary>Full appliance self-diagnostics report returned by <c>GET /api/diagnostics</c> and <c>--diagnose</c>.</summary>
public sealed class DiagnosticsReport
{
    public string OverallStatus { get; set; } = string.Empty;
    public DateTimeOffset GeneratedAtUtc { get; set; }
    public double TotalDurationMs { get; set; }
    public string Engine { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public DiagnosticsSummary Summary { get; set; } = new();
    public List<DiagnosticCheckResult> Checks { get; set; } = new();
}
