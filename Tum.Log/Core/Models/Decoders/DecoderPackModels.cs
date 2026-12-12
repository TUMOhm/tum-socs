// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Core.Models.Decoders
{
    /// <summary>
    /// Security and resource bounds enforced when loading, validating, and executing declarative decoder packs.
    /// </summary>
    public static class DecoderPackLimits
    {
        /// <summary>Maximum byte size of a single YAML or JSON pack definition (64 KB).</summary>
        public const int MaxPackFileBytes = 64 * 1024;

        /// <summary>Maximum number of YAML/JSON lines accepted in a single pack definition.</summary>
        public const int MaxPackLines = 1000;

        /// <summary>Maximum number of packs loaded from a directory snapshot.</summary>
        public const int MaxPacksPerDirectory = 256;

        /// <summary>Maximum literal pre-match strings permitted per pack (fits in a 32-bit bitmask).</summary>
        public const int MaxLiteralsPerPack = 16;

        /// <summary>Maximum exclude literal strings permitted per pack.</summary>
        public const int MaxExcludeLiteralsPerPack = 16;

        /// <summary>Maximum character length of a single pre-match or exclude literal.</summary>
        public const int MaxLiteralLength = 128;

        /// <summary>Maximum field mappings or delimited headers permitted per pack (aligns with TumLogAttributes.MaxCount).</summary>
        public const int MaxMappedFields = 64;

        /// <summary>Maximum extracted fields retained per decoded log line.</summary>
        public const int MaxExtractedFields = 64;

        /// <summary>Maximum character length of a regex pattern in the <c>regex</c> primitive.</summary>
        public const int MaxRegexPatternLength = 1024;

        /// <summary>Default regex match timeout in milliseconds.</summary>
        public const int DefaultRegexTimeoutMs = 100;

        /// <summary>Minimum configurable regex match timeout in milliseconds.</summary>
        public const int MinRegexTimeoutMs = 10;

        /// <summary>Maximum configurable regex match timeout in milliseconds.</summary>
        public const int MaxRegexTimeoutMs = 250;

        /// <summary>Maximum JSON nesting depth flattened by the <c>json</c> primitive.</summary>
        public const int MaxJsonFlattenDepth = 6;

        /// <summary>Minimum allowed pack evaluation priority.</summary>
        public const int MinPriority = 0;

        /// <summary>Maximum allowed pack evaluation priority.</summary>
        public const int MaxPriority = 1000;

        /// <summary>Default pack evaluation priority (runs before generic CEF/LEEF/Firewall/JSON fallbacks).</summary>
        public const int DefaultPriority = 34;

        /// <summary>Maximum length of pack identifiers and logsource tags.</summary>
        public const int MaxIdentifierLength = 64;

        /// <summary>Maximum length of pack version string.</summary>
        public const int MaxVersionLength = 32;

        /// <summary>Maximum length of pack description.</summary>
        public const int MaxDescriptionLength = 256;
    }

    /// <summary>
    /// Built-in parse primitives supported by declarative decoder packs.
    /// </summary>
    public enum DecoderPackPrimitive
    {
        Kv,
        CefLeef,
        Delimited,
        Json,
        Regex
    }

    /// <summary>
    /// Literal pre-match evaluation condition for a declarative decoder pack.
    /// </summary>
    public enum DecoderPackMatchCondition
    {
        Any,
        All,
        StartsWith
    }

    /// <summary>
    /// Canonical lowercase Sigma logsource triple emitted by a decoder pack.
    /// </summary>
    public sealed record DecoderPackLogSource(
        string Product,
        string Service,
        string? Category = null);

    /// <summary>
    /// Pre-match literal configuration indexed by the Aho-Corasick router.
    /// </summary>
    public sealed class DecoderPackMatchDefinition
    {
        public List<string> Literals { get; set; } = new();
        public string Condition { get; set; } = "any";
        public bool IgnoreCase { get; set; }
        public List<string> ExcludeLiterals { get; set; } = new();
    }

    /// <summary>
    /// Parse primitive configuration for a declarative decoder pack.
    /// </summary>
    public sealed class DecoderPackParseDefinition
    {
        public string Primitive { get; set; } = string.Empty;

        // kv & delimited options
        public string? Delimiter { get; set; }
        public string? KvSeparator { get; set; }
        public string? Quote { get; set; }
        public string? Prefix { get; set; }

        // delimited options
        public List<string> Headers { get; set; } = new();
        public bool TrimFields { get; set; } = true;
        public int? MinColumns { get; set; }
        public bool StrictColumns { get; set; }
        public string? ExpectColumn { get; set; }
        public string? ExpectValue { get; set; }

        // cef_leef options
        public string? Variant { get; set; }

        // regex options
        public string? Pattern { get; set; }
        public bool IgnoreCase { get; set; }
        public int? TimeoutMs { get; set; }
    }

    /// <summary>
    /// Field mappings from extracted primitive keys into canonical <see cref="DecodedLogResult"/> fields
    /// and <see cref="TumLogEntry.Attributes"/>.
    /// </summary>
    public sealed class DecoderPackMappingsDefinition
    {
        public Dictionary<string, List<string>> Normalized { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, List<string>> Attributes { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public bool KeepUnmapped { get; set; } = true;
    }

    /// <summary>
    /// Raw parsed representation of a declarative YAML or JSON decoder pack prior to compilation.
    /// </summary>
    public sealed class DecoderPackDefinition
    {
        public string Id { get; set; } = string.Empty;
        public string Version { get; set; } = string.Empty;
        public string Vendor { get; set; } = string.Empty;
        public string? Name { get; set; }
        public string? Description { get; set; }
        public int? Priority { get; set; }
        public string? Format { get; set; }
        public string? EventName { get; set; }
        public string? Category { get; set; }
        public string? Severity { get; set; }

        /// <summary>
        /// Optional fixed UTC offset (<c>UTC</c>, <c>Z</c>, <c>+07:00</c>) applied to zone-less BSD syslog header
        /// timestamps. Unset means UTC.
        /// </summary>
        public string? Timezone { get; set; }
        public string? LogSourceProduct { get; set; }
        public string? LogSourceService { get; set; }
        public string? LogSourceCategory { get; set; }
        public bool HasLogSourceBlock { get; set; }
        public DecoderPackMatchDefinition Match { get; set; } = new();
        public DecoderPackParseDefinition Parse { get; set; } = new();
        public DecoderPackMappingsDefinition Mappings { get; set; } = new();
    }

    /// <summary>
    /// Structured validation error produced when a declarative pack fails parsing or safety checks.
    /// </summary>
    /// <param name="Source">Relative pack filename (never an absolute host path) or <c>&lt;inline&gt;</c>.</param>
    /// <param name="PackId">Pack identifier if available prior to failure.</param>
    /// <param name="Code">Machine-readable validation error code.</param>
    /// <param name="Message">Human-readable diagnostic description.</param>
    public sealed record DecoderPackValidationError(
        string Source,
        string? PackId,
        string Code,
        string Message);

    /// <summary>
    /// Read-only summary of a loaded and compiled declarative decoder pack.
    /// </summary>
    public sealed record DecoderPackSummary(
        string Id,
        string Version,
        string Vendor,
        string Name,
        string Description,
        int Priority,
        string Format,
        string Primitive,
        DecoderPackLogSource LogSource,
        int LiteralsCount,
        string Source,
        string Status);
}
