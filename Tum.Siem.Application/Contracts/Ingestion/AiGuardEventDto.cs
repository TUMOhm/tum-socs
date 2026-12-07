// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Ingestion;

/// <summary>
/// Telemetry an app-level AI guard SDK (any language) sends after its local pre-flight check of a prompt, response or
/// tool call. The SDK redacts locally first; the server sanitizes again before anything is stored. Schema: see
/// docs/features/AI_GUARD_TELEMETRY.md.
/// </summary>
public sealed record AiGuardEventDto
{
    /// <summary>The calling application (stable id, e.g. "billing-assistant").</summary>
    public string App { get; init; } = string.Empty;
    public string? SdkVersion { get; init; }

    /// <summary>prompt, response or tool_call.</summary>
    public string Direction { get; init; } = "prompt";

    /// <summary>The SDK's configured mode: monitor, redact or block.</summary>
    public string Mode { get; init; } = "monitor";

    /// <summary>What the SDK did: allowed, redacted or blocked.</summary>
    public string Decision { get; init; } = "allowed";

    public string? Model { get; init; }
    public string? Tool { get; init; }

    /// <summary>PII categories the local check found (TumPiiSanitizer names, e.g. ThaiNationalId, EmailAddress).</summary>
    public IReadOnlyList<string> PiiCategories { get; init; } = Array.Empty<string>();

    /// <summary>Prompt-injection signals the local check matched (short labels, e.g. "ignore-previous-instructions").</summary>
    public IReadOnlyList<string> InjectionSignals { get; init; } = Array.Empty<string>();

    /// <summary>SHA-256 (hex) of the original text, for correlation without content.</summary>
    public string? ContentSha256 { get; init; }

    /// <summary>A short, already-redacted excerpt (at most 2,000 characters) for detection; re-sanitized on the server.</summary>
    public string? Preview { get; init; }

    public double? LatencyMs { get; init; }
    public DateTimeOffset? TimestampUtc { get; init; }
}
