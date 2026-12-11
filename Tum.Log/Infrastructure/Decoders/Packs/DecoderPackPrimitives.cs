// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using Tum.Log.Core.Models;
using Tum.Log.Core.Models.Decoders;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders.Packs
{
    /// <summary>
    /// Compiled, allocation-conscious, AOT-safe parse primitive executed by a <see cref="CompiledDecoderPack"/>.
    /// </summary>
    internal interface IDecoderPackPrimitive
    {
        DecoderPackPrimitive Kind { get; }

        /// <summary>
        /// Attempts to extract structured key-value fields from <paramref name="trimmedRawLog"/>.
        /// Fails closed (returns <c>false</c>) on malformed input, unclosed quotes, invalid JSON, or regex timeout.
        /// </summary>
        bool TryExtract(
            string trimmedRawLog,
            Dictionary<string, string> fields,
            out DecodedLogResult? baseDecodedResult);
    }

    /// <summary>
    /// Span-based <c>key=value</c> parser supporting quoted values, escaped quotes, optional prefix skipping,
    /// and custom pair/KV delimiters.
    /// </summary>
    internal sealed class KvPackPrimitive : IDecoderPackPrimitive
    {
        private readonly char? _pairDelimiter;
        private readonly char _kvSeparator;
        private readonly char _quoteChar;
        private readonly string? _prefix;

        public KvPackPrimitive(char? pairDelimiter, char kvSeparator, char quoteChar, string? prefix)
        {
            _pairDelimiter = pairDelimiter;
            _kvSeparator = kvSeparator;
            _quoteChar = quoteChar;
            _prefix = string.IsNullOrEmpty(prefix) ? null : prefix;
        }

        public DecoderPackPrimitive Kind => DecoderPackPrimitive.Kv;

        public bool TryExtract(string trimmedRawLog, Dictionary<string, string> fields, out DecodedLogResult? baseDecodedResult)
        {
            baseDecodedResult = null;
            ReadOnlySpan<char> span = trimmedRawLog.AsSpan();

            if (_prefix is not null)
            {
                int idx = span.IndexOf(_prefix.AsSpan(), StringComparison.Ordinal);
                if (idx < 0)
                {
                    return false;
                }

                span = span.Slice(idx + _prefix.Length);
            }
            else if (span.Length >= 3 && span[0] == '<')
            {
                // Skip leading RFC syslog <PRI> header (1..3 ASCII digits) when directly attached to the first KV key.
                int closeIdx = span.Slice(1, Math.Min(4, span.Length - 1)).IndexOf('>');
                if (closeIdx >= 1)
                {
                    bool allDigits = true;
                    for (int i = 1; i <= closeIdx; i++)
                    {
                        if (!char.IsAsciiDigit(span[i]))
                        {
                            allDigits = false;
                            break;
                        }
                    }

                    if (allDigits)
                    {
                        span = span.Slice(closeIdx + 2);
                    }
                }
            }

            int pos = 0;
            int len = span.Length;
            int extractedCount = 0;

            // Past the field cap nothing more is stored, but the rest of the record is still syntax-checked.
            while (pos < len)
            {
                // Skip pair separators / whitespace
                while (pos < len && IsPairSeparator(span[pos]))
                {
                    pos++;
                }

                if (pos >= len)
                {
                    break;
                }

                // Scan key until kvSeparator or pair separator
                int keyStart = pos;
                while (pos < len && span[pos] != _kvSeparator && !IsPairSeparator(span[pos]))
                {
                    pos++;
                }

                if (pos >= len || span[pos] != _kvSeparator)
                {
                    // Standalone non-KV token (e.g. timestamp or syslog tag prefix): skip it and continue
                    while (pos < len && !IsPairSeparator(span[pos]))
                    {
                        pos++;
                    }
                    continue;
                }

                ReadOnlySpan<char> keySpan = span.Slice(keyStart, pos - keyStart).Trim();
                pos++; // consume kvSeparator

                if (keySpan.IsEmpty || keySpan.Length > TumLogAttributes.MaxKeyLength || !IsValidKvKey(keySpan))
                {
                    // Skip malformed key's value token
                    if (!TrySkipValue(span, ref pos))
                    {
                        return false;
                    }
                    continue;
                }

                // Scan value (quoted or unquoted)
                if (!TryReadValue(span, ref pos, out string value))
                {
                    // Unterminated quote -> fail closed
                    return false;
                }

                if (!string.IsNullOrEmpty(value) && extractedCount < DecoderPackLimits.MaxExtractedFields)
                {
                    fields[keySpan.ToString()] = GenericJsonDecoder.TruncateValue(value, TumLogAttributes.MaxValueLength);
                    extractedCount++;
                }
            }

            return fields.Count > 0;
        }

        private bool IsPairSeparator(char c) =>
            _pairDelimiter.HasValue
                ? (c == _pairDelimiter.Value || c == '\r' || c == '\n')
                : char.IsWhiteSpace(c);

        private bool TryReadValue(ReadOnlySpan<char> span, ref int pos, out string value)
        {
            value = string.Empty;
            int len = span.Length;
            if (pos >= len || IsPairSeparator(span[pos]))
            {
                return true;
            }

            char first = span[pos];
            if (first == _quoteChar || (_quoteChar == '"' && first == '\''))
            {
                char activeQuote = first;
                pos++; // opening quote
                int start = pos;
                bool hasEscapes = false;

                while (pos < len)
                {
                    char c = span[pos];
                    if (activeQuote == '"' && c == '\\')
                    {
                        if (pos + 1 >= len)
                        {
                            return false; // trailing escape / unterminated quote
                        }
                        hasEscapes = true;
                        pos += 2;
                        continue;
                    }

                    if (c == activeQuote)
                    {
                        ReadOnlySpan<char> rawVal = span.Slice(start, pos - start);
                        pos++; // closing quote
                        value = hasEscapes ? UnescapeDoubleQuoted(rawVal) : rawVal.ToString();
                        return true;
                    }

                    pos++;
                }

                // Reached end without closing quote -> malformed/truncated
                return false;
            }

            int valStart = pos;
            while (pos < len && !IsPairSeparator(span[pos]))
            {
                pos++;
            }

            value = span.Slice(valStart, pos - valStart).Trim().ToString();
            return true;
        }

        private bool TrySkipValue(ReadOnlySpan<char> span, ref int pos) =>
            TryReadValue(span, ref pos, out _);

        private static string UnescapeDoubleQuoted(ReadOnlySpan<char> raw)
        {
            var sb = new StringBuilder(raw.Length);
            for (int i = 0; i < raw.Length; i++)
            {
                if (raw[i] == '\\' && i + 1 < raw.Length)
                {
                    char next = raw[++i];
                    sb.Append(next switch
                    {
                        '"' => '"',
                        '\\' => '\\',
                        't' => '\t',
                        'n' => ' ',
                        'r' => ' ',
                        _ => next
                    });
                }
                else
                {
                    sb.Append(raw[i]);
                }
            }
            return sb.ToString();
        }

        private static bool IsValidKvKey(ReadOnlySpan<char> key)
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

    /// <summary>
    /// Reuses <see cref="CefLogDecoder"/> and <see cref="LeefLogDecoder"/> for declarative <c>cef_leef</c> packs.
    /// </summary>
    internal sealed class CefLeefPackPrimitive : IDecoderPackPrimitive
    {
        private static readonly CefLogDecoder SharedCef = new();
        private static readonly LeefLogDecoder SharedLeef = new();
        private readonly string _variant; // "auto", "cef", "leef"

        public CefLeefPackPrimitive(string variant)
        {
            _variant = variant;
        }

        public DecoderPackPrimitive Kind => DecoderPackPrimitive.CefLeef;

        public bool TryExtract(string trimmedRawLog, Dictionary<string, string> fields, out DecodedLogResult? baseDecodedResult)
        {
            baseDecodedResult = null;
            bool allowCef = _variant is "auto" or "cef";
            bool allowLeef = _variant is "auto" or "leef";

            if (allowCef && SharedCef.CanDecode(trimmedRawLog) && SharedCef.TryDecode(trimmedRawLog, out var cefRes) && cefRes is not null)
            {
                CopyFields(cefRes.ExtractedFields, fields);
                baseDecodedResult = cefRes;
                return true;
            }

            if (allowLeef && SharedLeef.CanDecode(trimmedRawLog) && SharedLeef.TryDecode(trimmedRawLog, out var leefRes) && leefRes is not null)
            {
                CopyFields(leefRes.ExtractedFields, fields);
                baseDecodedResult = leefRes;
                return true;
            }

            return false;
        }

        private static void CopyFields(Dictionary<string, string> source, Dictionary<string, string> target)
        {
            int count = 0;
            foreach (var kvp in source)
            {
                if (count >= DecoderPackLimits.MaxExtractedFields)
                {
                    break;
                }

                if (!string.IsNullOrEmpty(kvp.Value))
                {
                    target[kvp.Key] = GenericJsonDecoder.TruncateValue(kvp.Value, TumLogAttributes.MaxValueLength);
                    count++;
                }
            }
        }
    }

    /// <summary>
    /// Span-based RFC 4180-compatible delimited (CSV/TSV/custom delimiter) parser mapped to an ordered header list.
    /// </summary>
    internal sealed class DelimitedPackPrimitive : IDecoderPackPrimitive
    {
        private readonly char _delimiter;
        private readonly char _quote;
        private readonly string[] _headers;
        private readonly bool _trimFields;
        private readonly int _minColumns;
        private readonly bool _strictColumns;
        private readonly string? _expectColumn;
        private readonly string? _expectValue;

        public DelimitedPackPrimitive(
            char delimiter,
            char quote,
            string[] headers,
            bool trimFields,
            int minColumns,
            bool strictColumns,
            string? expectColumn = null,
            string? expectValue = null)
        {
            _expectColumn = expectColumn;
            _expectValue = expectValue;
            _delimiter = delimiter;
            _quote = quote;
            _headers = headers;
            _trimFields = trimFields;
            _minColumns = minColumns;
            _strictColumns = strictColumns;
        }

        public DecoderPackPrimitive Kind => DecoderPackPrimitive.Delimited;

        public bool TryExtract(string trimmedRawLog, Dictionary<string, string> fields, out DecodedLogResult? baseDecodedResult)
        {
            baseDecodedResult = null;
            ReadOnlySpan<char> span = trimmedRawLog.AsSpan();
            if (span.IsEmpty)
            {
                return false;
            }

            int pos = 0;
            int len = span.Length;
            int colIndex = 0;

            while (true)
            {
                bool captureValue = colIndex < _headers.Length;
                if (!TryReadDelimitedField(span, ref pos, captureValue, out string fieldValue))
                {
                    fields.Clear();
                    return false;
                }

                if (captureValue)
                {
                    string val = _trimFields ? fieldValue.Trim() : fieldValue;
                    if (!string.IsNullOrEmpty(val))
                    {
                        fields[_headers[colIndex]] = GenericJsonDecoder.TruncateValue(val, TumLogAttributes.MaxValueLength);
                    }
                }

                colIndex++;

                if (pos >= len)
                {
                    break;
                }

                if (span[pos] != _delimiter)
                {
                    fields.Clear();
                    return false;
                }

                pos++; // consume delimiter; if trailing delimiter at EOL, loop emits final empty column
            }

            if (colIndex < _minColumns)
            {
                fields.Clear();
                return false;
            }

            if (_strictColumns && colIndex != _headers.Length)
            {
                fields.Clear();
                return false;
            }

            // The literal pre-filter is only a hint: the parsed record type must really be the one this pack decodes.
            if (_expectColumn is not null &&
                (!fields.TryGetValue(_expectColumn, out string? actual) ||
                 !string.Equals(actual, _expectValue, StringComparison.OrdinalIgnoreCase)))
            {
                fields.Clear();
                return false;
            }

            return fields.Count > 0;
        }

        private bool TryReadDelimitedField(ReadOnlySpan<char> span, ref int pos, bool captureValue, out string value)
        {
            value = string.Empty;
            int len = span.Length;
            if (pos >= len)
            {
                return true;
            }

            if (_trimFields && _delimiter != ' ')
            {
                int peek = pos;
                while (peek < len && span[peek] == ' ')
                {
                    peek++;
                }
                if (peek < len && span[peek] == _quote)
                {
                    pos = peek;
                }
            }

            if (span[pos] == _quote)
            {
                pos++; // opening quote
                int start = pos;
                bool hasDoubledQuote = false;

                while (pos < len)
                {
                    char c = span[pos];
                    if (c == _quote)
                    {
                        if (pos + 1 < len && span[pos + 1] == _quote)
                        {
                            hasDoubledQuote = true;
                            pos += 2;
                            continue;
                        }

                        ReadOnlySpan<char> inner = span.Slice(start, pos - start);
                        pos++; // closing quote

                        // After closing quote, only optional spaces (if trimFields) followed by delimiter or EOL are valid
                        if (_trimFields)
                        {
                            while (pos < len && span[pos] == ' ' && _delimiter != ' ')
                            {
                                pos++;
                            }
                        }

                        if (pos < len && span[pos] != _delimiter)
                        {
                            return false; // malformed trailing characters after closing quote
                        }

                        if (captureValue)
                        {
                            value = hasDoubledQuote ? UnescapeDoubledQuote(inner, _quote) : inner.ToString();
                        }
                        return true;
                    }

                    pos++;
                }

                // Unterminated quote -> fail closed
                return false;
            }

            int fieldStart = pos;
            while (pos < len && span[pos] != _delimiter)
            {
                if (span[pos] == _quote)
                {
                    // Bare quote inside unquoted field is malformed RFC 4180
                    return false;
                }
                pos++;
            }

            if (captureValue)
            {
                value = span.Slice(fieldStart, pos - fieldStart).ToString();
            }
            return true;
        }

        private static string UnescapeDoubledQuote(ReadOnlySpan<char> inner, char quote)
        {
            var sb = new StringBuilder(inner.Length);
            for (int i = 0; i < inner.Length; i++)
            {
                sb.Append(inner[i]);
                if (inner[i] == quote && i + 1 < inner.Length && inner[i + 1] == quote)
                {
                    i++;
                }
            }
            return sb.ToString();
        }
    }

    /// <summary>
    /// Reuses <see cref="GenericJsonDecoder.TryFlattenJsonObject"/> for declarative <c>json</c> packs with dotted path mapping.
    /// </summary>
    internal sealed class JsonPackPrimitive : IDecoderPackPrimitive
    {
        private readonly string[][] _priorityPathGroups;

        public JsonPackPrimitive(string[][] priorityPathGroups)
        {
            _priorityPathGroups = priorityPathGroups;
        }

        public DecoderPackPrimitive Kind => DecoderPackPrimitive.Json;

        public bool TryExtract(string trimmedRawLog, Dictionary<string, string> fields, out DecodedLogResult? baseDecodedResult) =>
            TryExtract(trimmedRawLog, fields, resolvedSources: null, out baseDecodedResult);

        /// <summary>Also reports the value each priority source path resolved to, in <paramref name="resolvedSources"/>.</summary>
        public bool TryExtract(
            string trimmedRawLog,
            Dictionary<string, string> fields,
            Dictionary<string, string>? resolvedSources,
            out DecodedLogResult? baseDecodedResult)
        {
            baseDecodedResult = null;
            if (!GenericJsonDecoder.TryFlattenJsonObject(
                trimmedRawLog,
                fields,
                DecoderPackLimits.MaxExtractedFields,
                DecoderPackLimits.MaxJsonFlattenDepth,
                _priorityPathGroups,
                TumLogAttributes.MaxValueLength,
                resolvedSources))
            {
                return false;
            }

            return fields.Count > 0;
        }
    }

    /// <summary>
    /// Named-group regular expression parser compiled strictly with <see cref="RegexOptions.NonBacktracking"/>
    /// and a bounded match timeout to guarantee linear-time execution without ReDoS backtracking.
    /// </summary>
    internal sealed class RegexPackPrimitive : IDecoderPackPrimitive
    {
        private readonly Regex _regex;
        private readonly (string Name, int Number)[] _namedGroups;

        private RegexPackPrimitive(Regex regex, (string Name, int Number)[] namedGroups)
        {
            _regex = regex;
            _namedGroups = namedGroups;
        }

        public DecoderPackPrimitive Kind => DecoderPackPrimitive.Regex;

        public static bool TryCompile(
            string pattern,
            bool ignoreCase,
            int timeoutMs,
            out RegexPackPrimitive? primitive,
            out string? errorCode,
            out string? errorMessage)
        {
            primitive = null;
            errorCode = null;
            errorMessage = null;

            if (string.IsNullOrWhiteSpace(pattern))
            {
                errorCode = "MISSING_REGEX_PATTERN";
                errorMessage = "The 'regex' primitive requires a non-empty 'parse.pattern'.";
                return false;
            }

            if (pattern.Length > DecoderPackLimits.MaxRegexPatternLength)
            {
                errorCode = "REGEX_TOO_LONG";
                errorMessage = $"Regex pattern length ({pattern.Length}) exceeds maximum allowed {DecoderPackLimits.MaxRegexPatternLength} characters.";
                return false;
            }

            if (timeoutMs < DecoderPackLimits.MinRegexTimeoutMs || timeoutMs > DecoderPackLimits.MaxRegexTimeoutMs)
            {
                errorCode = "INVALID_REGEX_TIMEOUT";
                errorMessage = $"Regex timeout_ms ({timeoutMs}) must be between {DecoderPackLimits.MinRegexTimeoutMs} and {DecoderPackLimits.MaxRegexTimeoutMs}.";
                return false;
            }

            RegexOptions options = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
            if (ignoreCase)
            {
                options |= RegexOptions.IgnoreCase;
            }

            Regex compiled;
            try
            {
                compiled = new Regex(pattern, options, TimeSpan.FromMilliseconds(timeoutMs));
            }
            catch (NotSupportedException ex)
            {
                errorCode = "UNSAFE_REGEX";
                errorMessage = $"Regex pattern is rejected by NonBacktracking engine (backreferences, lookarounds, or unsupported constructs are prohibited): {ex.Message}";
                return false;
            }
            catch (ArgumentException ex)
            {
                errorCode = "INVALID_REGEX";
                errorMessage = $"Invalid regex pattern: {ex.Message}";
                return false;
            }

            string[] groupNames = compiled.GetGroupNames();
            var named = new List<(string Name, int Number)>();
            for (int i = 0; i < groupNames.Length; i++)
            {
                string gName = groupNames[i];
                if (int.TryParse(gName, out _))
                {
                    continue; // skip group 0 and unnamed numeric capture groups
                }

                named.Add((gName, compiled.GroupNumberFromName(gName)));
            }

            if (named.Count == 0)
            {
                errorCode = "NO_NAMED_GROUPS";
                errorMessage = "The 'regex' primitive requires at least one named capture group (e.g. '(?<src>[^\\s]+)').";
                return false;
            }

            if (named.Count > DecoderPackLimits.MaxMappedFields)
            {
                errorCode = "TOO_MANY_FIELDS";
                errorMessage = $"Regex defines {named.Count} named groups, exceeding maximum allowed {DecoderPackLimits.MaxMappedFields}.";
                return false;
            }

            primitive = new RegexPackPrimitive(compiled, named.ToArray());
            return true;
        }

        public bool TryExtract(string trimmedRawLog, Dictionary<string, string> fields, out DecodedLogResult? baseDecodedResult)
        {
            baseDecodedResult = null;
            try
            {
                Match match = _regex.Match(trimmedRawLog);
                if (!match.Success)
                {
                    return false;
                }

                for (int i = 0; i < _namedGroups.Length; i++)
                {
                    var (name, number) = _namedGroups[i];
                    Group group = match.Groups[number];
                    if (group.Success && !string.IsNullOrEmpty(group.Value))
                    {
                        fields[name] = GenericJsonDecoder.TruncateValue(group.Value, TumLogAttributes.MaxValueLength);
                    }
                }

                return fields.Count > 0;
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }
        }
    }
}
