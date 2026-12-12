// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Tum.Log.Core.Models.Decoders;

namespace Tum.Siem.Application.Contracts.Ingestion;

/// <summary>
/// Raised when a studio mutation conflicts with existing state (duplicate id, shadowing a built-in pack, or the
/// local user-pack limit).
/// </summary>
public sealed class DecoderStudioConflictException : InvalidOperationException
{
    public DecoderStudioConflictException(string message) : base(message)
    {
    }
}

/// <summary>
/// Raised when a failed audit append could not be rolled back (or a previous rollback failed). Decoder Studio
/// mutations and reloads stay blocked until the operator restores the pack directory and restarts the service.
/// </summary>
public sealed class DecoderStudioRecoveryRequiredException : global::System.IO.IOException
{
    public DecoderStudioRecoveryRequiredException(string message) : base(message)
    {
    }
}

/// <summary>
/// Raised when a pack was written and its audit entry was recorded, but the reload did not activate it. The change
/// is stored on disk; retrying the same request would conflict with it.
/// </summary>
public sealed class DecoderStudioStoredNotActiveException : global::System.IO.IOException
{
    public DecoderStudioStoredNotActiveException(string message) : base(message)
    {
    }
}

/// <summary>Structured <c>logsource</c> block of a studio draft.</summary>
public sealed class DecoderStudioLogSourceDraft
{
    public string? Product { get; set; }
    public string? Service { get; set; }
    public string? Category { get; set; }
}

/// <summary>Structured <c>match</c> block of a studio draft.</summary>
public sealed class DecoderStudioMatchDraft
{
    public List<string> Literals { get; set; } = new();
    public string? Condition { get; set; }
    public bool IgnoreCase { get; set; }
    public List<string> ExcludeLiterals { get; set; } = new();
}

/// <summary>Structured <c>parse</c> block of a studio draft.</summary>
public sealed class DecoderStudioParseDraft
{
    public string Primitive { get; set; } = string.Empty;
    public string? Delimiter { get; set; }
    public string? KvSeparator { get; set; }
    public string? Quote { get; set; }
    public string? Prefix { get; set; }
    public List<string> Headers { get; set; } = new();
    public bool? TrimFields { get; set; }
    public int? MinColumns { get; set; }
    public bool? StrictColumns { get; set; }
    public string? ExpectColumn { get; set; }
    public string? ExpectValue { get; set; }
    public string? Variant { get; set; }
    public string? Pattern { get; set; }
    public bool? IgnoreCase { get; set; }
    public int? TimeoutMs { get; set; }
}

/// <summary>Structured <c>mappings</c> block of a studio draft.</summary>
public sealed class DecoderStudioMappingsDraft
{
    /// <summary>Normalized target (for example <c>client_ip</c>) to ordered source keys.</summary>
    public Dictionary<string, List<string>> Normalized { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Attribute name to ordered source keys.</summary>
    public Dictionary<string, List<string>> Attributes { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public bool KeepUnmapped { get; set; } = true;
}

/// <summary>
/// Structured form of a declarative decoder pack. It is converted to canonical YAML and then validated by the same
/// parser, compiler and limits as a pack file, so it is never trusted on its own.
/// </summary>
public sealed class DecoderStudioDraft
{
    public string Id { get; set; } = string.Empty;
    public string Version { get; set; } = "1.0.0";
    public string Vendor { get; set; } = string.Empty;
    public string? Name { get; set; }
    public string? Description { get; set; }
    public int? Priority { get; set; }
    public string? Format { get; set; }
    public string? EventName { get; set; }
    public string? Category { get; set; }
    public string? Severity { get; set; }

    /// <summary>Fixed UTC offset for zone-less BSD syslog header timestamps (<c>UTC</c> or <c>+07:00</c>); unset means UTC.</summary>
    public string? Timezone { get; set; }
    public DecoderStudioLogSourceDraft LogSource { get; set; } = new();
    public DecoderStudioMatchDraft Match { get; set; } = new();
    public DecoderStudioParseDraft Parse { get; set; } = new();
    public DecoderStudioMappingsDraft Mappings { get; set; } = new();
}

/// <summary>One extracted token of an analyzed sample (value is PII-sanitized and length-capped).</summary>
public sealed record DecoderStudioToken(string Key, string Value);

/// <summary>One primitive/option combination tried against the analyzed sample.</summary>
public sealed record DecoderStudioCandidate
{
    public string Primitive { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public bool Detected { get; init; }
    public DecoderStudioParseDraft Parse { get; init; } = new();
    public IReadOnlyList<DecoderStudioToken> Tokens { get; init; } = Array.Empty<DecoderStudioToken>();
    public string? Note { get; init; }
}

/// <summary>Request to analyze one pasted sample line. The sample is processed in memory only.</summary>
public sealed record DecoderStudioAnalyzeRequest
{
    public string Sample { get; init; } = string.Empty;

    /// <summary>
    /// Optional parser of a loaded pack. When set, the sample is analyzed with exactly this parser (one candidate) so the
    /// returned tokens use the keys the pack's mappings resolve against.
    /// </summary>
    public DecoderStudioParseDraft? Parse { get; init; }
}

/// <summary>Detected structure of a sample line.</summary>
public sealed record DecoderStudioAnalyzeResponse
{
    public string? RecommendedPrimitive { get; init; }
    public int RecommendedIndex { get; init; } = -1;
    public IReadOnlyList<DecoderStudioCandidate> Candidates { get; init; } = Array.Empty<DecoderStudioCandidate>();
    public int MaxSampleLength { get; init; }

    /// <summary>Always <c>false</c>: the sample is never written to disk, the ledger, or a log.</summary>
    public bool Persisted { get; init; }
}

/// <summary>
/// Draft pack (YAML/JSON <see cref="PackText"/> or structured <see cref="Draft"/>, exactly one) plus a sample line.
/// </summary>
public sealed record DecoderStudioPreviewRequest
{
    public string? PackText { get; init; }
    public DecoderStudioDraft? Draft { get; init; }
    public string Sample { get; init; } = string.Empty;
    public string? SourceHint { get; init; }
}

/// <summary>A bitmask-tracked event field that rules in the bucket require.</summary>
public sealed record DecoderStudioFieldHint
{
    public string Field { get; init; } = string.Empty;
    public int RequiredByRuleCount { get; init; }
    public int MissingForRuleCount { get; init; }

    /// <summary>Pack mapping target that can supply the field (for example <c>client_ip</c> or <c>attributes.Image</c>), if any.</summary>
    public string? SuggestedTarget { get; init; }
}

/// <summary>Count-only summary of the Sigma logsource bucket a draft's events land in.</summary>
public sealed record DecoderStudioBucketSummary
{
    public bool HasLogsourceTags { get; init; }
    public string? Product { get; init; }
    public string? Service { get; init; }
    public string? Category { get; init; }
    public int TotalRuleCount { get; init; }
    public int GlobalBucketRuleCount { get; init; }
    public int CandidateRuleCount { get; init; }
    public int ScopedCandidateRuleCount { get; init; }
    public int EnabledScopedRuleCount { get; init; }
    public int BlockedByMissingFieldsCount { get; init; }
    public IReadOnlyList<string> MatchedBuckets { get; init; } = Array.Empty<string>();
}

/// <summary>Normalized event, logsource, bucket summary, and missing-field hints for a draft pack.</summary>
public sealed record DecoderStudioPreviewResponse
{
    public bool Valid { get; init; }
    public IReadOnlyList<DecoderPackValidationError> Errors { get; init; } = Array.Empty<DecoderPackValidationError>();

    /// <summary>The shared pack validation and sample decode result (PII-sanitized).</summary>
    public ValidateDecoderPackResult? Result { get; init; }

    public DecoderPackLogSource? LogSource { get; init; }
    public DecoderStudioBucketSummary? Bucket { get; init; }
    public IReadOnlyList<DecoderStudioFieldHint> MissingFields { get; init; } = Array.Empty<DecoderStudioFieldHint>();

    /// <summary>Canonical YAML of the draft as it would be saved (never contains the sample).</summary>
    public string? CanonicalYaml { get; init; }

    /// <summary>Always <c>false</c>: nothing is persisted by a preview.</summary>
    public bool Persisted { get; init; }
}

/// <summary>Request to create, replace, override, or import a user pack (exactly one of text or draft).</summary>
public sealed record DecoderStudioSaveRequest
{
    public string? PackText { get; init; }
    public DecoderStudioDraft? Draft { get; init; }

    /// <summary>Must be <c>true</c> to store a pack whose id equals a built-in pack (a local override).</summary>
    public bool OverrideBuiltIn { get; init; }

    /// <summary>For import: replace an existing user pack with the same id.</summary>
    public bool ReplaceExisting { get; init; }
}

/// <summary>One pack in the studio inventory.</summary>
public sealed record DecoderStudioPackEntry
{
    public string Id { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public string Vendor { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Primitive { get; init; } = string.Empty;
    public int Priority { get; init; }
    public DecoderPackLogSource? LogSource { get; init; }

    /// <summary><c>builtin</c>, <c>user</c>, or <c>override</c> (a user pack replacing a built-in pack).</summary>
    public string Origin { get; init; } = "builtin";

    /// <summary>Whether the pack can be deleted (user packs and overrides only).</summary>
    public bool Deletable { get; init; }
}

/// <summary>Studio pack inventory.</summary>
public sealed record DecoderStudioInventory
{
    public bool Enabled { get; init; }
    public int MaxUserPacks { get; init; }
    public int UserPackCount { get; init; }
    public IReadOnlyList<DecoderStudioPackEntry> Packs { get; init; } = Array.Empty<DecoderStudioPackEntry>();
    public IReadOnlyList<DecoderPackValidationError> Errors { get; init; } = Array.Empty<DecoderPackValidationError>();
}

/// <summary>Structured and YAML form of an existing pack, used to clone or edit it.</summary>
public sealed record DecoderStudioPackDetail
{
    public DecoderStudioPackEntry Pack { get; init; } = new();
    public DecoderStudioDraft? Draft { get; init; }
    public string Yaml { get; init; } = string.Empty;
}

/// <summary>Outcome of a mutation (create, replace, override, import, delete).</summary>
public sealed record DecoderStudioMutationResult
{
    public bool Succeeded { get; init; }
    public string Action { get; init; } = string.Empty;
    public string? PackId { get; init; }
    public string? AuditEvent { get; init; }
    public string AuditSummary { get; init; } = string.Empty;
    public IReadOnlyList<DecoderPackValidationError> Errors { get; init; } = Array.Empty<DecoderPackValidationError>();
    public DecoderStudioPackEntry? Pack { get; init; }
}
