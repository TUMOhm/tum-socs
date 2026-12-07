// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Canonical form for evasion-resistant <c>contains</c> matching: a rule matches the raw text OR this form, so
    /// normalization can only add detections. Undoes the cheap obfuscations an attacker uses to dodge a signature:
    /// HTML entities, URL encoding (<c>%20</c>, <c>+</c>), fullwidth/compatibility forms (NFKC), zero-width and other
    /// format characters, SQL inline comments as spaces, whitespace runs, and common Cyrillic/Greek look-alike letters.
    /// ponytail: base64-wrapped payloads are left to the Sigma base64 modifiers.
    /// </summary>
    public static class SigmaEvasionNormalizer
    {
        internal static readonly MethodInfo NormalizeMethod = typeof(SigmaEvasionNormalizer).GetMethod(nameof(Normalize))!;

        private static readonly Regex SqlComment = new(@"/\*.*?\*/", RegexOptions.Singleline | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
        private static readonly Regex Whitespace = new(@"\s+", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

        private static readonly Dictionary<char, char> Confusables = new()
        {
            // Cyrillic
            ['\u0430'] = 'a', ['\u0435'] = 'e', ['\u043E'] = 'o', ['\u0441'] = 'c', ['\u0440'] = 'p', ['\u0445'] = 'x',
            ['\u0443'] = 'y', ['\u0456'] = 'i', ['\u0455'] = 's', ['\u0458'] = 'j', ['\u0410'] = 'A', ['\u0412'] = 'B',
            ['\u0415'] = 'E', ['\u041A'] = 'K', ['\u041C'] = 'M', ['\u041D'] = 'H', ['\u041E'] = 'O', ['\u0420'] = 'P',
            ['\u0421'] = 'C', ['\u0422'] = 'T', ['\u0425'] = 'X', ['\u0405'] = 'S', ['\u0406'] = 'I', ['\u0408'] = 'J',
            // Greek
            ['\u03BF'] = 'o', ['\u03B1'] = 'a', ['\u03B5'] = 'e', ['\u03B9'] = 'i', ['\u039F'] = 'O', ['\u0391'] = 'A',
            ['\u0395'] = 'E', ['\u0399'] = 'I', ['\u039A'] = 'K', ['\u039C'] = 'M', ['\u039D'] = 'N', ['\u03A4'] = 'T',
        };

        // One entry has several fields (PayloadSanitized, EventName, RequestPath, attributes) evaluated across many
        // rules in a row: keep a small per-thread ring cache so switching fields does not constantly evict the payload.
        private const int CacheSlots = 4;
        [ThreadStatic] private static (string? Input, string? Output)[]? _cache;
        [ThreadStatic] private static int _cacheCursor;

        /// <summary>The canonical form of <paramref name="input"/> (the same instance when nothing needs undoing).</summary>
        public static string Normalize(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return input;
            }

            var cache = _cache ??= new (string?, string?)[CacheSlots];
            for (int i = 0; i < CacheSlots; i++)
            {
                if (ReferenceEquals(input, cache[i].Input))
                {
                    return cache[i].Output!;
                }
            }

            string result = NeedsWork(input) ? Canonicalize(input) : input;
            int slot = _cacheCursor;
            _cacheCursor = (slot + 1) & (CacheSlots - 1);
            cache[slot] = (input, result);
            return result;
        }

        private static bool NeedsWork(string s)
        {
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c > '~' || c is '%' or '+' or '&' or '\t' or '\r' or '\n' || (c == '/' && i + 1 < s.Length && s[i + 1] == '*') ||
                    (c == ' ' && i + 1 < s.Length && s[i + 1] == ' '))
                {
                    return true;
                }
            }

            return false;
        }

        private static string Canonicalize(string s)
        {
            try
            {
                if (s.Contains('&'))
                {
                    s = WebUtility.HtmlDecode(s);
                }

                if (s.Contains('%') || s.Contains('+'))
                {
                    s = WebUtility.UrlDecode(s);
                }

                s = s.Normalize(NormalizationForm.FormKC);
                var sb = new StringBuilder(s.Length);
                foreach (char c in s)
                {
                    if (char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format)
                    {
                        continue;   // zero-width space/joiners, BOM, bidi controls
                    }

                    sb.Append(Confusables.TryGetValue(c, out char latin) ? latin : c);
                }

                s = SqlComment.Replace(sb.ToString(), " ");
                return Whitespace.Replace(s, " ");
            }
            catch (Exception ex) when (ex is RegexMatchTimeoutException or ArgumentException)
            {
                return s;   // canonicalization is best effort: the raw match still applies
            }
        }
    }
}
