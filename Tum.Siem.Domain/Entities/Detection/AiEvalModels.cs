// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Detection;

/// <summary>One labeled evaluation case for the BYOM AI analyzer.</summary>
public sealed record AiEvalCaseDto
{
    public string Id { get; init; } = string.Empty;
    public AnalyzeInlineEventDto Event { get; init; } = new();

    /// <summary>The lowest acceptable severity assessment (Informational, Low, Medium, High, Critical).</summary>
    public string ExpectedMinSeverity { get; init; } = "Medium";

    /// <summary>ATT&amp;CK technique ids the analysis should name (prefix match: "T1190" matches "T1190 - ...").</summary>
    public IReadOnlyList<string> ExpectedTechniques { get; init; } = Array.Empty<string>();

    /// <summary>Indicators that must be reported (exact substring).</summary>
    public IReadOnlyList<string> ExpectedIocs { get; init; } = Array.Empty<string>();
}

public sealed record AiEvalCaseResultDto
{
    public string Id { get; init; } = string.Empty;

    /// <summary>The provider and model that answered this case (a run must have one identity to be gated or promoted).</summary>
    public string Provider { get; init; } = string.Empty;
    public string Model { get; init; } = string.Empty;
    public bool Passed { get; init; }
    public bool SchemaValid { get; init; }
    public bool SeverityOk { get; init; }
    public double TechniqueRecall { get; init; }
    public double IocRecall { get; init; }
    public string? Error { get; init; }
}

/// <summary>An evaluation run, its accuracy and the drift-gate verdict against the promoted baseline.</summary>
public sealed record AiEvalReportDto
{
    public string Provider { get; init; } = string.Empty;
    public string Model { get; init; } = string.Empty;
    public DateTimeOffset RanAtUtc { get; init; }
    public IReadOnlyList<AiEvalCaseResultDto> Cases { get; init; } = Array.Empty<AiEvalCaseResultDto>();
    public double AccuracyPercent { get; init; }
    public double MeanTechniqueRecall { get; init; }
    public double MeanIocRecall { get; init; }

    /// <summary>The promoted baseline accuracy for this provider+model, if any.</summary>
    public double? BaselineAccuracyPercent { get; init; }

    /// <summary>Accuracy minus baseline, in percentage points (negative = regression).</summary>
    public double? DriftPoints { get; init; }

    public bool GatePassed { get; init; }
    public string GateReason { get; init; } = string.Empty;
}
