// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Tum.Log.Core.Models;
using Tum.Log.Core.Models.Decoders;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders.Packs
{
    /// <summary>
    /// Immutable, validated, and pre-compiled declarative decoder pack ready for lock-free evaluation on ingestion threads.
    /// </summary>
    public sealed class CompiledDecoderPack
    {
        private readonly IDecoderPackPrimitive _primitive;
        private readonly IReadOnlyDictionary<string, string[]> _normalizedMappings;
        private readonly IReadOnlyDictionary<string, string[]> _attributeMappings;
        private readonly bool _keepUnmapped;
        private readonly string? _defaultEventName;
        private readonly LogCategory? _defaultCategory;
        private readonly string? _defaultSeverity;
        private readonly TimeSpan _headerOffset;
        private readonly uint _allLiteralsMask;

        private CompiledDecoderPack(
            string id,
            string version,
            string vendor,
            string name,
            string description,
            int priority,
            string format,
            string source,
            DecoderPackLogSource logSource,
            string[] literals,
            string[] excludeLiterals,
            DecoderPackMatchCondition matchCondition,
            bool matchIgnoreCase,
            IDecoderPackPrimitive primitive,
            IReadOnlyDictionary<string, string[]> normalizedMappings,
            IReadOnlyDictionary<string, string[]> attributeMappings,
            bool keepUnmapped,
            string? defaultEventName,
            LogCategory? defaultCategory,
            string? defaultSeverity,
            TimeSpan headerOffset)
        {
            Id = id;
            Version = version;
            Vendor = vendor;
            Name = name;
            Description = description;
            Priority = priority;
            Format = format;
            Source = source;
            LogSource = logSource;
            Literals = Array.AsReadOnly(literals);
            ExcludeLiterals = Array.AsReadOnly(excludeLiterals);
            MatchCondition = matchCondition;
            MatchIgnoreCase = matchIgnoreCase;
            _primitive = primitive;
            _normalizedMappings = normalizedMappings;
            _attributeMappings = attributeMappings;
            _keepUnmapped = keepUnmapped;
            _defaultEventName = defaultEventName;
            _defaultCategory = defaultCategory;
            _defaultSeverity = defaultSeverity;
            _headerOffset = headerOffset;
            _allLiteralsMask = literals.Length == 32 ? uint.MaxValue : ((1u << literals.Length) - 1u);
            DecoderName = $"Pack:{id}";
        }

        public string Id { get; }
        public string Version { get; }
        public string Vendor { get; }
        public string Name { get; }
        public string Description { get; }
        public int Priority { get; }
        public string Format { get; }
        public string Source { get; }
        public string DecoderName { get; }
        public DecoderPackLogSource LogSource { get; }
        public IReadOnlyList<string> Literals { get; }
        public IReadOnlyList<string> ExcludeLiterals { get; }
        public DecoderPackMatchCondition MatchCondition { get; }
        public bool MatchIgnoreCase { get; }
        public DecoderPackPrimitive PrimitiveKind => _primitive.Kind;

        public string PrimitiveName => _primitive.Kind switch
        {
            DecoderPackPrimitive.Kv => "kv",
            DecoderPackPrimitive.CefLeef => "cef_leef",
            DecoderPackPrimitive.Delimited => "delimited",
            DecoderPackPrimitive.Json => "json",
            DecoderPackPrimitive.Regex => "regex",
            _ => "unknown"
        };

        public DecoderPackSummary ToSummary() => new(
            Id,
            Version,
            Vendor,
            Name,
            Description,
            Priority,
            Format,
            PrimitiveName,
            LogSource,
            Literals.Count,
            Source,
            "loaded");

        /// <summary>
        /// Verifies the pack's literal pre-match condition and optional exclude literals against <paramref name="trimmedRawLog"/>.
        /// When called from the Aho-Corasick router, <paramref name="caseInsensitiveHitMask"/> supplies the already-matched literal bitmask.
        /// </summary>
        public bool MatchesPreCondition(ReadOnlySpan<char> trimmedRawLog, uint? caseInsensitiveHitMask = null)
        {
            if (trimmedRawLog.IsEmpty)
            {
                return false;
            }

            StringComparison comparison = MatchIgnoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

            // Fast reject on case-insensitive Aho-Corasick bitmask for "all" before verifying exact case.
            if (caseInsensitiveHitMask.HasValue)
            {
                uint mask = caseInsensitiveHitMask.Value;
                if (mask == 0)
                {
                    return false;
                }

                if (MatchCondition == DecoderPackMatchCondition.All && (mask & _allLiteralsMask) != _allLiteralsMask)
                {
                    return false;
                }
            }

            bool matched;
            switch (MatchCondition)
            {
                case DecoderPackMatchCondition.All:
                    if (MatchIgnoreCase && caseInsensitiveHitMask.HasValue)
                    {
                        matched = (caseInsensitiveHitMask.Value & _allLiteralsMask) == _allLiteralsMask;
                    }
                    else
                    {
                        matched = true;
                        for (int i = 0; i < Literals.Count; i++)
                        {
                            if (trimmedRawLog.IndexOf(Literals[i].AsSpan(), comparison) < 0)
                            {
                                matched = false;
                                break;
                            }
                        }
                    }
                    break;

                case DecoderPackMatchCondition.StartsWith:
                    matched = false;
                    for (int i = 0; i < Literals.Count; i++)
                    {
                        if (trimmedRawLog.StartsWith(Literals[i].AsSpan(), comparison))
                        {
                            matched = true;
                            break;
                        }
                    }
                    break;

                default: // Any
                    if (MatchIgnoreCase && caseInsensitiveHitMask.HasValue)
                    {
                        matched = caseInsensitiveHitMask.Value != 0;
                    }
                    else
                    {
                        matched = false;
                        for (int i = 0; i < Literals.Count; i++)
                        {
                            if (trimmedRawLog.IndexOf(Literals[i].AsSpan(), comparison) >= 0)
                            {
                                matched = true;
                                break;
                            }
                        }
                    }
                    break;
            }

            if (!matched)
            {
                return false;
            }

            for (int i = 0; i < ExcludeLiterals.Count; i++)
            {
                if (trimmedRawLog.IndexOf(ExcludeLiterals[i].AsSpan(), comparison) >= 0)
                {
                    return false;
                }
            }

            return true;
        }

        /// <summary>
        /// Attempts to decode <paramref name="rawLog"/> using this pack's compiled primitive and field mappings.
        /// Assumes pre-match condition has already been verified (or caller wants direct decode testing).
        /// </summary>
        public bool TryDecode(string rawLog, out DecodedLogResult? result)
        {
            result = null;
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > LogDecoderPipeline.MaxRawLogLength)
            {
                return false;
            }

            string trimmed = rawLog.Trim();
            if (trimmed.Length == 0)
            {
                return false;
            }

            string extractInput = _primitive.Kind == DecoderPackPrimitive.Delimited
                ? rawLog.Trim('\r', '\n')
                : trimmed;

            var rawFields = new Dictionary<string, string>(StringComparer.Ordinal);
            Dictionary<string, string>? resolved = null;
            DecodedLogResult? baseResult;
            bool extracted = _primitive is JsonPackPrimitive json
                ? json.TryExtract(extractInput, rawFields, resolved = new Dictionary<string, string>(StringComparer.Ordinal), out baseResult)
                : _primitive.TryExtract(extractInput, rawFields, out baseResult);
            if (!extracted)
            {
                return false;
            }

            string? clientIp = ResolveMapped(rawFields, resolved, "client_ip") ?? CapFallback(baseResult?.ClientIp);
            string? destinationIp = ResolveMapped(rawFields, resolved, "destination_ip") ?? CapFallback(baseResult?.DestinationIp);
            int? sourcePort = DecoderFieldHelpers.ParsePort(ResolveMapped(rawFields, resolved, "source_port")) ?? baseResult?.SourcePort;
            int? destinationPort = DecoderFieldHelpers.ParsePort(ResolveMapped(rawFields, resolved, "destination_port")) ?? baseResult?.DestinationPort;
            string? protocol = ResolveMapped(rawFields, resolved, "protocol") ?? CapFallback(baseResult?.Protocol);
            string? userId = ResolveMapped(rawFields, resolved, "user_id") ?? CapFallback(baseResult?.UserId);
            string? hostname = ResolveMapped(rawFields, resolved, "hostname") ?? CapFallback(baseResult?.Hostname);
            string? appName = ResolveMapped(rawFields, resolved, "application_name") ?? CapFallback(baseResult?.ApplicationName) ?? LogSource.Service;
            string? action = ResolveMapped(rawFields, resolved, "action") ?? CapFallback(baseResult?.Action);
            string? rawSeverity = ResolveMapped(rawFields, resolved, "severity") ?? CapFallback(baseResult?.Severity) ?? _defaultSeverity;
            string? httpMethod = ResolveMapped(rawFields, resolved, "http_method") ?? CapFallback(baseResult?.HttpMethod);
            string? requestPath = ResolveMapped(rawFields, resolved, "request_path") ?? CapFallback(baseResult?.RequestPath);
            int? statusCode = ParseStatusCode(ResolveMapped(rawFields, resolved, "status_code")) ?? baseResult?.StatusCode;
            DateTimeOffset? timestampUtc = ResolveTimestamp(rawFields, resolved) ?? baseResult?.TimestampUtc;
            string? mappedEventName = ResolveMapped(rawFields, resolved, "event_name");
            string? mappedCategory = ResolveMapped(rawFields, resolved, "category");
            string? mappedMessage = ResolveMapped(rawFields, resolved, "message");

            string severity = DecoderFieldHelpers.MapNumericOrTextSeverity(rawSeverity);

            string eventName;
            LogCategory category;
            if (!string.IsNullOrWhiteSpace(mappedEventName))
            {
                eventName = StandardEventAction.Normalize(mappedEventName);
                category = ParseCategory(mappedCategory) ?? _defaultCategory ?? baseResult?.Category ??
                    (severity is "Critical" or "Error" ? LogCategory.SecurityThreat : LogCategory.AuditTrail);
            }
            else if (!string.IsNullOrWhiteSpace(_defaultEventName))
            {
                eventName = StandardEventAction.Normalize(_defaultEventName);
                category = ParseCategory(mappedCategory) ?? _defaultCategory ?? baseResult?.Category ??
                    (severity is "Critical" or "Error" ? LogCategory.SecurityThreat : LogCategory.AuditTrail);
            }
            else
            {
                string prefix = (LogSource.Category ?? LogSource.Service).ToUpperInvariant().Replace('-', '_');
                (eventName, category) = DecoderFieldHelpers.ClassifyActionEvent(prefix, action, severity);
                if (ParseCategory(mappedCategory) is { } parsedCat)
                {
                    category = parsedCat;
                }
                else if (_defaultCategory.HasValue)
                {
                    category = _defaultCategory.Value;
                }
            }

            var outputFields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            // 1. Explicitly mapped attributes take highest priority
            foreach (var (attrKey, sourceKeys) in _attributeMappings)
            {
                string? val = GetFirstValue(rawFields, resolved, sourceKeys);
                if (!string.IsNullOrWhiteSpace(val))
                {
                    outputFields[attrKey] = val;
                }
            }

            // 2. Retain unmapped extracted fields if configured (bounded)
            if (_keepUnmapped)
            {
                foreach (var (k, v) in rawFields)
                {
                    if (outputFields.Count >= DecoderPackLimits.MaxExtractedFields)
                    {
                        break;
                    }

                    if (k.AsSpan().Trim().StartsWith("logsource.", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    // Trim now: a padded key would otherwise survive here and displace the typed value later.
                    string key = k.Trim();
                    if (key.Length > 0 && !string.IsNullOrWhiteSpace(v) && !outputFields.ContainsKey(key))
                    {
                        outputFields[key] = v;
                    }
                }
            }

            string message = !string.IsNullOrWhiteSpace(mappedMessage)
                ? mappedMessage
                : (!string.IsNullOrWhiteSpace(baseResult?.Message) ? baseResult!.Message : trimmed);

            result = new DecodedLogResult
            {
                Success = true,
                DecoderName = DecoderName,
                Format = Format,
                LogSourceProduct = LogSource.Product,
                LogSourceService = LogSource.Service,
                LogSourceCategory = LogSource.Category,
                EventName = eventName,
                StandardAction = eventName,
                Category = category,
                Severity = severity,
                TimestampUtc = timestampUtc,
                Hostname = hostname,
                ApplicationName = appName,
                ClientIp = clientIp,
                DestinationIp = destinationIp,
                SourcePort = sourcePort,
                DestinationPort = destinationPort,
                Protocol = protocol,
                UserId = userId,
                HttpMethod = httpMethod,
                RequestPath = requestPath,
                StatusCode = statusCode,
                Action = action,
                Message = message,
                RawLog = trimmed,
                ExtractedFields = outputFields,
                AppliedDecoders = [DecoderName]
            };

            return true;
        }

        /// <summary>
        /// Parses, validates, and compiles a declarative YAML or JSON decoder pack definition.
        /// </summary>
        public static bool TryCompile(
            string content,
            string source,
            out CompiledDecoderPack? pack,
            out List<DecoderPackValidationError> errors)
        {
            pack = null;
            if (!DecoderPackParser.TryParse(content, source, out DecoderPackDefinition? def, out errors) || def is null)
            {
                return false;
            }

            return TryCompileDefinition(def, source, out pack, errors);
        }

        internal static bool TryCompileDefinition(
            DecoderPackDefinition def,
            string source,
            out CompiledDecoderPack? pack,
            List<DecoderPackValidationError> errors)
        {
            pack = null;
            string? packId = string.IsNullOrWhiteSpace(def.Id) ? null : def.Id.Trim();

            // 1. Metadata validation
            if (string.IsNullOrWhiteSpace(def.Id))
            {
                errors.Add(new DecoderPackValidationError(source, null, "MISSING_ID", "Pack 'id' is required."));
            }
            else if (def.Id.Trim().Length > DecoderPackLimits.MaxIdentifierLength || !IsValidPackId(def.Id.Trim()))
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "INVALID_ID",
                    $"Pack 'id' ('{def.Id.Trim()}') must be 1..{DecoderPackLimits.MaxIdentifierLength} characters matching [A-Za-z0-9][A-Za-z0-9._-]*. "));
            }

            if (string.IsNullOrWhiteSpace(def.Version))
            {
                errors.Add(new DecoderPackValidationError(source, packId, "MISSING_VERSION", "Pack 'version' is required."));
            }
            else if (def.Version.Trim().Length > DecoderPackLimits.MaxVersionLength)
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "INVALID_VERSION",
                    $"Pack 'version' exceeds maximum allowed {DecoderPackLimits.MaxVersionLength} characters."));
            }

            if (string.IsNullOrWhiteSpace(def.Vendor))
            {
                errors.Add(new DecoderPackValidationError(source, packId, "MISSING_VENDOR", "Pack 'vendor' is required."));
            }
            else if (def.Vendor.Trim().Length > DecoderPackLimits.MaxIdentifierLength)
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "INVALID_VENDOR",
                    $"Pack 'vendor' exceeds maximum allowed {DecoderPackLimits.MaxIdentifierLength} characters."));
            }

            int priority = def.Priority ?? DecoderPackLimits.DefaultPriority;
            if (priority < DecoderPackLimits.MinPriority || priority > DecoderPackLimits.MaxPriority)
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "INVALID_PRIORITY",
                    $"Pack 'priority' ({priority}) must be between {DecoderPackLimits.MinPriority} and {DecoderPackLimits.MaxPriority}."));
            }

            string description = string.IsNullOrWhiteSpace(def.Description)
                ? $"Declarative decoder pack by {def.Vendor.Trim()}"
                : def.Description.Trim();
            if (description.Length > DecoderPackLimits.MaxDescriptionLength)
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "INVALID_DESCRIPTION",
                    $"Pack 'description' exceeds maximum allowed {DecoderPackLimits.MaxDescriptionLength} characters."));
            }

            LogCategory? defaultCategory = null;
            if (!string.IsNullOrWhiteSpace(def.Category))
            {
                defaultCategory = ParseCategory(def.Category);
                if (!defaultCategory.HasValue)
                {
                    errors.Add(new DecoderPackValidationError(
                        source,
                        packId,
                        "INVALID_CATEGORY",
                        $"Unknown default category '{def.Category}'."));
                }
            }

            TimeSpan headerOffset = TimeSpan.Zero;
            if (!string.IsNullOrWhiteSpace(def.Timezone) && !TryParseUtcOffset(def.Timezone.Trim(), out headerOffset))
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "INVALID_TIMEZONE",
                    $"Pack 'timezone' '{def.Timezone}' must be UTC, GMT, Z or a fixed offset between -14:00 and +14:00 such as '+07:00'."));
            }

            // 2. LogSource validation (mandatory, canonical lowercase)
            DecoderPackLogSource? logSource = ValidateLogSource(def, source, packId, errors);

            // 3. Match pre-conditions validation
            var literals = new List<string>();
            if (def.Match.Literals.Count == 0)
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "MISSING_MATCH_LITERALS",
                    "Pack 'match.literals' must contain at least one non-empty pre-match literal string."));
            }
            else if (def.Match.Literals.Count > DecoderPackLimits.MaxLiteralsPerPack)
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "TOO_MANY_LITERALS",
                    $"Pack defines {def.Match.Literals.Count} match literals, exceeding maximum allowed {DecoderPackLimits.MaxLiteralsPerPack}."));
            }
            else
            {
                foreach (string rawLit in def.Match.Literals)
                {
                    if (string.IsNullOrWhiteSpace(rawLit))
                    {
                        errors.Add(new DecoderPackValidationError(source, packId, "INVALID_LITERAL", "Pre-match literal cannot be empty or whitespace."));
                    }
                    else if (rawLit.Length > DecoderPackLimits.MaxLiteralLength)
                    {
                        errors.Add(new DecoderPackValidationError(
                            source,
                            packId,
                            "LITERAL_TOO_LONG",
                            $"Pre-match literal exceeds maximum allowed {DecoderPackLimits.MaxLiteralLength} characters."));
                    }
                    else
                    {
                        literals.Add(rawLit);
                    }
                }
            }

            var excludeLiterals = new List<string>();
            if (def.Match.ExcludeLiterals.Count > DecoderPackLimits.MaxExcludeLiteralsPerPack)
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "TOO_MANY_LITERALS",
                    $"Pack defines {def.Match.ExcludeLiterals.Count} exclude literals, exceeding maximum allowed {DecoderPackLimits.MaxExcludeLiteralsPerPack}."));
            }
            else
            {
                foreach (string exLit in def.Match.ExcludeLiterals)
                {
                    if (string.IsNullOrWhiteSpace(exLit))
                    {
                        errors.Add(new DecoderPackValidationError(source, packId, "INVALID_LITERAL", "Exclude literal cannot be empty or whitespace."));
                    }
                    else if (exLit.Length > DecoderPackLimits.MaxLiteralLength)
                    {
                        errors.Add(new DecoderPackValidationError(
                            source,
                            packId,
                            "LITERAL_TOO_LONG",
                            $"Exclude literal exceeds maximum allowed {DecoderPackLimits.MaxLiteralLength} characters."));
                    }
                    else
                    {
                        excludeLiterals.Add(exLit);
                    }
                }
            }

            string condRaw = string.IsNullOrWhiteSpace(def.Match.Condition) ? "any" : def.Match.Condition.Trim().ToLowerInvariant();
            DecoderPackMatchCondition matchCondition;
            switch (condRaw)
            {
                case "any": matchCondition = DecoderPackMatchCondition.Any; break;
                case "all": matchCondition = DecoderPackMatchCondition.All; break;
                case "starts_with": matchCondition = DecoderPackMatchCondition.StartsWith; break;
                default:
                    matchCondition = DecoderPackMatchCondition.Any;
                    errors.Add(new DecoderPackValidationError(
                        source,
                        packId,
                        "INVALID_MATCH_CONDITION",
                        $"Unknown match condition '{def.Match.Condition}'. Supported values: any, all, starts_with."));
                    break;
            }

            // 4. Mappings validation & cap enforcement
            int totalMappedFields = def.Mappings.Normalized.Count + def.Mappings.Attributes.Count;
            if (totalMappedFields > DecoderPackLimits.MaxMappedFields)
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "TOO_MANY_FIELDS",
                    $"Pack defines {totalMappedFields} field mappings, exceeding maximum allowed {DecoderPackLimits.MaxMappedFields}."));
            }

            var normalizedMap = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
            var priorityJsonPathGroups = new List<string[]>();
            var timestampComponentGroups = new List<string[]>();
            foreach (var (targetKey, sources) in def.Mappings.Normalized)
            {
                var cleanSources = new List<string>();
                foreach (string s in sources)
                {
                    string st = s.Trim();
                    if (!string.IsNullOrEmpty(st))
                    {
                        cleanSources.Add(st);
                    }
                }

                if (cleanSources.Count > 0)
                {
                    string[] group = cleanSources.ToArray();
                    normalizedMap[targetKey.ToLowerInvariant()] = group;
                    priorityJsonPathGroups.Add(group);

                    // A composite timestamp source (date+time+timezone) is joined from its component fields; they are
                    // queued here and extracted after every real mapping so an unused fallback never takes a budget slot.
                    if (targetKey.Equals("timestamp", StringComparison.OrdinalIgnoreCase))
                    {
                        foreach (string composite in cleanSources.Where(c => c.Contains('+', StringComparison.Ordinal)))
                        {
                            foreach (string part in composite.Split('+', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Take(3))
                            {
                                timestampComponentGroups.Add(new[] { part });
                            }
                        }
                    }
                }
            }

            var attributeMap = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
            foreach (var (attrKey, sources) in def.Mappings.Attributes)
            {
                string trimmedAttr = attrKey.Trim();
                if (trimmedAttr.Length == 0 || trimmedAttr.Length > TumLogAttributes.MaxKeyLength || !IsValidAttributeKey(trimmedAttr))
                {
                    errors.Add(new DecoderPackValidationError(
                        source,
                        packId,
                        "INVALID_ATTRIBUTE_KEY",
                        $"Attribute mapping key '{attrKey}' must be 1..{TumLogAttributes.MaxKeyLength} characters matching [A-Za-z0-9_.-]."));
                    continue;
                }

                if (trimmedAttr.StartsWith("logsource.", StringComparison.OrdinalIgnoreCase))
                {
                    errors.Add(new DecoderPackValidationError(
                        source,
                        packId,
                        "RESERVED_ATTRIBUTE_KEY",
                        $"Attribute key '{attrKey}' is reserved; declare logsource tags under the top-level 'logsource' section."));
                    continue;
                }

                var cleanSources = new List<string>();
                foreach (string s in sources)
                {
                    string st = s.Trim();
                    if (!string.IsNullOrEmpty(st))
                    {
                        cleanSources.Add(st);
                    }
                }

                if (attributeMap.ContainsKey(trimmedAttr))
                {
                    errors.Add(new DecoderPackValidationError(
                        source,
                        packId,
                        "DUPLICATE_KEY",
                        $"Attribute mapping key '{attrKey}' duplicates destination '{trimmedAttr}'."));
                    continue;
                }

                if (cleanSources.Count > 0)
                {
                    string[] group = cleanSources.ToArray();
                    attributeMap[trimmedAttr] = group;
                    priorityJsonPathGroups.Add(group);
                }
            }

            // Components only fill whatever budget the real mappings left over.
            priorityJsonPathGroups.AddRange(timestampComponentGroups);

            // 5. Primitive compilation & validation
            IDecoderPackPrimitive? primitive = CompilePrimitive(def.Parse, priorityJsonPathGroups.ToArray(), source, packId, errors);

            if (errors.Count > 0 || logSource is null || primitive is null || packId is null)
            {
                return false;
            }

            string cleanName = string.IsNullOrWhiteSpace(def.Name) ? packId : def.Name.Trim();
            string cleanFormat = string.IsNullOrWhiteSpace(def.Format) ? $"Pack-{packId}" : def.Format.Trim();

            pack = new CompiledDecoderPack(
                id: packId,
                version: def.Version.Trim(),
                vendor: def.Vendor.Trim(),
                name: cleanName,
                description: description,
                priority: priority,
                format: cleanFormat,
                source: source,
                logSource: logSource,
                literals: literals.ToArray(),
                excludeLiterals: excludeLiterals.ToArray(),
                matchCondition: matchCondition,
                matchIgnoreCase: def.Match.IgnoreCase,
                primitive: primitive,
                normalizedMappings: normalizedMap,
                attributeMappings: attributeMap,
                keepUnmapped: def.Mappings.KeepUnmapped,
                defaultEventName: string.IsNullOrWhiteSpace(def.EventName) ? null : def.EventName.Trim(),
                defaultCategory: defaultCategory,
                defaultSeverity: string.IsNullOrWhiteSpace(def.Severity) ? null : def.Severity.Trim(),
                headerOffset: headerOffset);

            return true;
        }

        private static DecoderPackLogSource? ValidateLogSource(
            DecoderPackDefinition def,
            string source,
            string? packId,
            List<DecoderPackValidationError> errors)
        {
            if (!def.HasLogSourceBlock &&
                string.IsNullOrWhiteSpace(def.LogSourceProduct) &&
                string.IsNullOrWhiteSpace(def.LogSourceService))
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "MISSING_LOGSOURCE",
                    "Pack 'logsource' section with 'product' and 'service' is required."));
                return null;
            }

            string? product = ValidateLogSourceTag("product", def.LogSourceProduct, required: true, source, packId, errors);
            string? service = ValidateLogSourceTag("service", def.LogSourceService, required: true, source, packId, errors);
            string? category = ValidateLogSourceTag("category", def.LogSourceCategory, required: false, source, packId, errors);

            if (product is null || service is null)
            {
                return null;
            }

            return new DecoderPackLogSource(product, service, category);
        }

        private static string? ValidateLogSourceTag(
            string fieldName,
            string? rawValue,
            bool required,
            string source,
            string? packId,
            List<DecoderPackValidationError> errors)
        {
            if (string.IsNullOrWhiteSpace(rawValue))
            {
                if (required)
                {
                    errors.Add(new DecoderPackValidationError(
                        source,
                        packId,
                        "MISSING_LOGSOURCE",
                        $"Pack 'logsource.{fieldName}' is required and cannot be empty."));
                }
                return null;
            }

            string canonical = rawValue.Trim().ToLowerInvariant();
            if (canonical == "*" || canonical.Length > DecoderPackLimits.MaxIdentifierLength || !IsValidLogSourceTag(canonical))
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "INVALID_LOGSOURCE",
                    $"Pack 'logsource.{fieldName}' ('{rawValue}') must be a canonical lowercase identifier [a-z0-9._/-] up to {DecoderPackLimits.MaxIdentifierLength} characters (wildcards are prohibited)."));
                return null;
            }

            return canonical;
        }

        private static IDecoderPackPrimitive? CompilePrimitive(
            DecoderPackParseDefinition parse,
            string[][] priorityJsonPathGroups,
            string source,
            string? packId,
            List<DecoderPackValidationError> errors)
        {
            if (string.IsNullOrWhiteSpace(parse.Primitive))
            {
                errors.Add(new DecoderPackValidationError(
                    source,
                    packId,
                    "MISSING_PRIMITIVE",
                    "Pack 'parse.primitive' is required (supported: kv, cef_leef, delimited, json, regex)."));
                return null;
            }

            string prim = parse.Primitive.Trim().ToLowerInvariant();
            switch (prim)
            {
                case "kv":
                {
                    char? pairDelim = null;
                    if (!string.IsNullOrEmpty(parse.Delimiter))
                    {
                        if (parse.Delimiter.Length != 1 || parse.Delimiter[0] is '\r' or '\n')
                        {
                            errors.Add(new DecoderPackValidationError(source, packId, "INVALID_PRIMITIVE_OPTION", "'parse.delimiter' for 'kv' must be a single non-newline character."));
                            return null;
                        }
                        pairDelim = parse.Delimiter[0] == ' ' ? null : parse.Delimiter[0];
                    }

                    char kvSep = '=';
                    if (!string.IsNullOrEmpty(parse.KvSeparator))
                    {
                        if (parse.KvSeparator.Length != 1 || char.IsWhiteSpace(parse.KvSeparator[0]))
                        {
                            errors.Add(new DecoderPackValidationError(source, packId, "INVALID_PRIMITIVE_OPTION", "'parse.kv_separator' must be a single non-whitespace character."));
                            return null;
                        }
                        kvSep = parse.KvSeparator[0];
                    }

                    char quoteChar = '"';
                    if (!string.IsNullOrEmpty(parse.Quote))
                    {
                        if (parse.Quote.Length != 1 || char.IsWhiteSpace(parse.Quote[0]))
                        {
                            errors.Add(new DecoderPackValidationError(source, packId, "INVALID_PRIMITIVE_OPTION", "'parse.quote' must be a single non-whitespace character."));
                            return null;
                        }
                        quoteChar = parse.Quote[0];
                    }

                    // The scanner also accepts single-quoted values when the quote is the default double quote.
                    if (pairDelim is char d && (d == quoteChar || (quoteChar == '"' && d == '\'')))
                    {
                        errors.Add(new DecoderPackValidationError(source, packId, "INVALID_PRIMITIVE_OPTION", "'parse.delimiter' for 'kv' must differ from every value quote character."));
                        return null;
                    }

                    return new KvPackPrimitive(pairDelim, kvSep, quoteChar, parse.Prefix);
                }

                case "cef_leef":
                {
                    string variant = string.IsNullOrWhiteSpace(parse.Variant) ? "auto" : parse.Variant.Trim().ToLowerInvariant();
                    if (variant is not ("auto" or "cef" or "leef"))
                    {
                        errors.Add(new DecoderPackValidationError(source, packId, "INVALID_PRIMITIVE_OPTION", "'parse.variant' for 'cef_leef' must be 'auto', 'cef', or 'leef'."));
                        return null;
                    }
                    return new CefLeefPackPrimitive(variant);
                }

                case "delimited":
                {
                    if (parse.Headers.Count == 0)
                    {
                        errors.Add(new DecoderPackValidationError(source, packId, "MISSING_HEADERS", "The 'delimited' primitive requires a non-empty 'parse.headers' list."));
                        return null;
                    }

                    if (parse.Headers.Count > DecoderPackLimits.MaxMappedFields)
                    {
                        errors.Add(new DecoderPackValidationError(
                            source,
                            packId,
                            "TOO_MANY_FIELDS",
                            $"The 'delimited' primitive defines {parse.Headers.Count} headers, exceeding maximum allowed {DecoderPackLimits.MaxMappedFields}."));
                        return null;
                    }

                    var seenHeaders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var cleanHeaders = new string[parse.Headers.Count];
                    for (int i = 0; i < parse.Headers.Count; i++)
                    {
                        string h = parse.Headers[i].Trim();
                        if (h.Length == 0 || h.Length > TumLogAttributes.MaxKeyLength || !IsValidAttributeKey(h))
                        {
                            errors.Add(new DecoderPackValidationError(source, packId, "INVALID_HEADER", $"Invalid delimited header '{parse.Headers[i]}'."));
                            return null;
                        }
                        if (!seenHeaders.Add(h))
                        {
                            errors.Add(new DecoderPackValidationError(source, packId, "DUPLICATE_HEADER", $"Duplicate delimited header '{h}'."));
                            return null;
                        }
                        cleanHeaders[i] = h;
                    }

                    char delim = ',';
                    if (!string.IsNullOrEmpty(parse.Delimiter))
                    {
                        if (parse.Delimiter.Length != 1 || parse.Delimiter[0] is '\r' or '\n')
                        {
                            errors.Add(new DecoderPackValidationError(source, packId, "INVALID_PRIMITIVE_OPTION", "'parse.delimiter' for 'delimited' must be a single non-newline character."));
                            return null;
                        }
                        delim = parse.Delimiter[0];
                    }

                    char quote = '"';
                    if (!string.IsNullOrEmpty(parse.Quote))
                    {
                        if (parse.Quote.Length != 1 || parse.Quote[0] is '\r' or '\n')
                        {
                            errors.Add(new DecoderPackValidationError(source, packId, "INVALID_PRIMITIVE_OPTION", "'parse.quote' for 'delimited' must be a single character distinct from delimiter."));
                            return null;
                        }
                        quote = parse.Quote[0];
                    }

                    // Checked after defaults: an omitted quote is '"' and can collide with the delimiter too.
                    if (quote == delim)
                    {
                        errors.Add(new DecoderPackValidationError(source, packId, "INVALID_PRIMITIVE_OPTION", "'parse.quote' for 'delimited' must be a single character distinct from delimiter."));
                        return null;
                    }

                    int minCols = parse.MinColumns ?? Math.Min(2, cleanHeaders.Length);
                    if (minCols < 1 || minCols > cleanHeaders.Length)
                    {
                        errors.Add(new DecoderPackValidationError(
                            source,
                            packId,
                            "INVALID_PRIMITIVE_OPTION",
                            $"'parse.min_columns' ({minCols}) must be between 1 and {cleanHeaders.Length}."));
                        return null;
                    }

                    string? expectColumn = null;
                    string? expectValue = null;
                    if (parse.ExpectColumn is not null || parse.ExpectValue is not null)
                    {
                        expectColumn = parse.ExpectColumn?.Trim();
                        expectValue = parse.ExpectValue?.Trim();
                        if (string.IsNullOrEmpty(expectColumn) || string.IsNullOrEmpty(expectValue) ||
                            !seenHeaders.Contains(expectColumn))
                        {
                            errors.Add(new DecoderPackValidationError(
                                source,
                                packId,
                                "INVALID_PRIMITIVE_OPTION",
                                "'parse.expect_column' must name one of the headers and be paired with a non-empty 'parse.expect_value'."));
                            return null;
                        }

                        // Resolve to the canonical header spelling (headers are case-insensitively unique).
                        expectColumn = Array.Find(cleanHeaders, h => string.Equals(h, expectColumn, StringComparison.OrdinalIgnoreCase))!;
                    }

                    return new DelimitedPackPrimitive(delim, quote, cleanHeaders, parse.TrimFields, minCols, parse.StrictColumns, expectColumn, expectValue);
                }

                case "json":
                    return new JsonPackPrimitive(priorityJsonPathGroups);

                case "regex":
                {
                    int timeoutMs = parse.TimeoutMs ?? DecoderPackLimits.DefaultRegexTimeoutMs;
                    if (!RegexPackPrimitive.TryCompile(
                        parse.Pattern ?? string.Empty,
                        parse.IgnoreCase,
                        timeoutMs,
                        out RegexPackPrimitive? regexPrim,
                        out string? code,
                        out string? msg))
                    {
                        errors.Add(new DecoderPackValidationError(source, packId, code ?? "INVALID_REGEX", msg ?? "Invalid regex primitive."));
                        return null;
                    }
                    return regexPrim;
                }

                default:
                    errors.Add(new DecoderPackValidationError(
                        source,
                        packId,
                        "UNKNOWN_PRIMITIVE",
                        $"Unknown parse primitive '{parse.Primitive}'. Supported primitives: kv, cef_leef, delimited, json, regex."));
                    return null;
            }
        }

        private string? ResolveMapped(Dictionary<string, string> rawFields, Dictionary<string, string>? resolved, string normalizedField)
        {
            if (!_normalizedMappings.TryGetValue(normalizedField, out string[]? sourceKeys))
            {
                return null;
            }

            return GetFirstValue(rawFields, resolved, sourceKeys);
        }

        /// <summary>
        /// Resolves the event time. A mapping source written <c>date+time</c> or <c>date+time+timezone</c> joins those
        /// separate fields; the timezone must be UTC/GMT/Z or a numeric offset, otherwise that source is skipped
        /// (fail closed) rather than guessing an offset.
        /// </summary>
        private DateTimeOffset? ResolveTimestamp(Dictionary<string, string> rawFields, Dictionary<string, string>? resolved)
        {
            if (!_normalizedMappings.TryGetValue("timestamp", out string[]? sourceKeys))
            {
                return null;
            }

            foreach (string key in sourceKeys)
            {
                DateTimeOffset? parsed;
                string? literal = GetFirstValue(rawFields, resolved, new[] { key });
                if (literal is null && key.Contains('+', StringComparison.Ordinal))
                {
                    // No field is literally named like the source (for example "event+time"): join its components.
                    parsed = ResolveCompositeTimestamp(rawFields, resolved, key);
                }
                else
                {
                    parsed = ParseTimestamp(literal, _headerOffset);
                }

                if (parsed.HasValue)
                {
                    return parsed;
                }
            }

            return null;
        }

        private static DateTimeOffset? ResolveCompositeTimestamp(Dictionary<string, string> rawFields, Dictionary<string, string>? resolved, string key)
        {
            string[] parts = key.Split('+', StringSplitOptions.TrimEntries);
            if (parts.Length is < 2 or > 3 || Array.Exists(parts, p => p.Length == 0))
            {
                return null;
            }

            string? date = GetFirstValue(rawFields, resolved, new[] { parts[0] })?.Trim();
            string? time = GetFirstValue(rawFields, resolved, new[] { parts[1] })?.Trim();
            if (string.IsNullOrEmpty(date) || string.IsNullOrEmpty(time))
            {
                return null;
            }

            TimeSpan offset = TimeSpan.Zero;
            if (parts.Length == 3)
            {
                string? zone = GetFirstValue(rawFields, resolved, new[] { parts[2] })?.Trim();
                if (!TryParseUtcOffset(zone, out offset))
                {
                    return null;
                }
            }

            if (DateTime.TryParse(
                    date + " " + time,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.None,
                    out DateTime local) && local.Kind == DateTimeKind.Unspecified)
            {
                try
                {
                    return new DateTimeOffset(local, offset).ToUniversalTime();
                }
                catch (ArgumentOutOfRangeException)
                {
                    // Offset or UTC conversion outside the DateTimeOffset range: fall back to the other sources.
                    return null;
                }
            }

            return null;
        }

        private static bool TryParseUtcOffset(string? zone, out TimeSpan offset)
        {
            offset = TimeSpan.Zero;
            if (string.IsNullOrEmpty(zone))
            {
                return false;
            }

            if (zone.Equals("UTC", StringComparison.OrdinalIgnoreCase) ||
                zone.Equals("GMT", StringComparison.OrdinalIgnoreCase) ||
                zone.Equals("Z", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (zone[0] is not ('+' or '-'))
            {
                return false;
            }

            string digits = zone[1..].Replace(":", string.Empty, StringComparison.Ordinal);
            if (digits.Length is not (2 or 4) || !digits.All(char.IsAsciiDigit))
            {
                return false;
            }

            int hours = int.Parse(digits.AsSpan(0, 2), CultureInfo.InvariantCulture);
            int minutes = digits.Length == 4 ? int.Parse(digits.AsSpan(2, 2), CultureInfo.InvariantCulture) : 0;
            if (hours > 14 || minutes > 59 || (hours == 14 && minutes > 0))
            {
                return false;
            }

            offset = new TimeSpan(hours, minutes, 0);
            if (zone[0] == '-')
            {
                offset = -offset;
            }

            return true;
        }

        private static string? GetFirstValue(Dictionary<string, string> rawFields, Dictionary<string, string>? resolved, string[] sourceKeys)
        {
            for (int i = 0; i < sourceKeys.Length; i++)
            {
                string sourceKey = sourceKeys[i];
                if (resolved is not null && resolved.TryGetValue(sourceKey, out string? selected))
                {
                    return selected;
                }

                if (rawFields.TryGetValue(sourceKey, out string? exactValue) && !string.IsNullOrWhiteSpace(exactValue))
                {
                    return exactValue;
                }

                foreach (var kvp in rawFields)
                {
                    if (kvp.Key.Equals(sourceKey, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(kvp.Value))
                    {
                        return kvp.Value;
                    }
                }
            }
            return null;
        }

        // Typed values a built-in primitive parsed (for example cef_leef) bypass the
        // per-field cap applied to extracted fields, so cap them here too.
        private static string? CapFallback(string? value) =>
            value is null ? null : GenericJsonDecoder.TruncateValue(value, TumLogAttributes.MaxValueLength);

        private static int? ParseStatusCode(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            return int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int code) && code is >= 0 and <= 9999
                ? code
                : null;
        }

        private static DateTimeOffset? ParseTimestamp(string? raw, TimeSpan headerOffset)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            string trimmed = raw.Trim();

            // BSD syslog header time ("Apr 15 10:15:20"): try first so yearless timestamps get rollover correction.
            string[] bsd = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (bsd.Length == 3 && bsd[0].Length == 3 && char.IsAsciiLetter(bsd[0][0]))
            {
                DateTimeOffset? bsdParsed = OpenSshAuthLogDecoder.ParseBsdTimestamp(bsd[0], bsd[1], bsd[2], headerOffset);
                if (bsdParsed.HasValue)
                {
                    return bsdParsed;
                }
            }

            if (DateTimeOffset.TryParse(
                trimmed,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out DateTimeOffset dto))
            {
                return dto;
            }

            // Unix epoch seconds, milliseconds, or nanoseconds fallback
            if (long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out long epoch))
            {
                try
                {
                    if (epoch is >= 946_684_800 and <= 4_102_444_800)
                    {
                        return DateTimeOffset.FromUnixTimeSeconds(epoch);
                    }
                    if (epoch is >= 946_684_800_000 and <= 4_102_444_800_000)
                    {
                        return DateTimeOffset.FromUnixTimeMilliseconds(epoch);
                    }
                    if (epoch is >= 946_684_800_000_000_000L and <= 4_102_444_800_000_000_000L)
                    {
                        return DateTimeOffset.FromUnixTimeMilliseconds(epoch / 1_000_000L);
                    }
                }
                catch (ArgumentOutOfRangeException)
                {
                    return null;
                }
            }

            return null;
        }

        private static LogCategory? ParseCategory(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            return Enum.TryParse<LogCategory>(raw.Trim(), ignoreCase: true, out LogCategory cat) && Enum.IsDefined(cat) ? cat : null;
        }

        private static bool IsValidPackId(string id)
        {
            if (id.Length == 0 || !char.IsAsciiLetterOrDigit(id[0]))
            {
                return false;
            }

            for (int i = 1; i < id.Length; i++)
            {
                char c = id[i];
                if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))
                {
                    return false;
                }
            }
            return true;
        }

        private static bool IsValidLogSourceTag(string tag)
        {
            for (int i = 0; i < tag.Length; i++)
            {
                char c = tag[i];
                if (!((c is >= 'a' and <= 'z') || (c is >= '0' and <= '9') || c is '.' or '_' or '-' or '/'))
                {
                    return false;
                }
            }
            return true;
        }

        private static bool IsValidAttributeKey(string key)
        {
            for (int i = 0; i < key.Length; i++)
            {
                char c = key[i];
                if (!(char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'))
                {
                    return false;
                }
            }
            return true;
        }
    }
}
