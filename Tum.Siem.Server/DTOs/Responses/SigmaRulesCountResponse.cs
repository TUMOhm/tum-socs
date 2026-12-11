// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Server.DTOs.Responses;

/// <summary>
/// Serialized summary of an active compiled Sigma rule in memory.
/// </summary>
public sealed record SigmaRuleItemDto
{
    public string Id { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public string Level { get; init; } = string.Empty;
    public string? LogSourceCategory { get; init; }
    public string? LogSourceProduct { get; init; }
    public string? LogSourceService { get; init; }
    public IReadOnlyList<string> Tags { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> MitreTechniques { get; init; } = Array.Empty<string>();
    public string Condition { get; init; } = string.Empty;
    public Dictionary<string, Dictionary<string, List<string>>> Selections { get; init; } = new();
    public IReadOnlyList<string> FalsePositives { get; init; } = Array.Empty<string>();
    public string? Author { get; init; }
    public string? License { get; init; }
    public IReadOnlyList<string> References { get; init; } = Array.Empty<string>();
    public bool Enabled { get; init; } = true;
    public string Source { get; init; } = "standard";
}

/// <summary>
/// Overview and inventory of active SigmaHQ detection rules.
/// </summary>
public sealed record SigmaRulesCountResponse
{
    public int ActiveRuleCount { get; init; }
    public int TotalRuleCount { get; init; }
    public IReadOnlyList<SigmaRuleItemDto> Rules { get; init; } = Array.Empty<SigmaRuleItemDto>();
}

/// <summary>
/// Registration confirmation for a new community or custom Sigma rule.
/// </summary>
public sealed record RegisterSigmaRuleResponse
{
    public string Message { get; init; } = string.Empty;
    public string RuleId { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
}

/// <summary>
/// Deletion confirmation for a removed Sigma rule.
/// </summary>
public sealed record DeleteSigmaRuleResponse
{
    public string Message { get; init; } = string.Empty;
    public string RuleId { get; init; } = string.Empty;
    public int ActiveRuleCount { get; init; }
}
