// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.RegularExpressions;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Mandatory redaction profile for everything sent to an AI provider. Unlike ingestion masking it cannot be switched
/// off: the PDPA masking toggles (<c>EnableAutoPiiMasking</c>, <c>Mask*</c>) do not apply here, every PII category
/// is on, and credential formats the ingestion sanitizer does not know are scrubbed as well.
/// </summary>
internal static class AiEgressRedactor
{
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(100);

    // No options: every category enabled regardless of runtime policy.
    private static readonly TumPiiSanitizer AllCategories = new(options: null);

    // Header-form Authorization: the rest of the line, quoted parameters included. Redaction exempts the marker only
    // when it is the whole value up to a real line end (or the end of the text), so raw text such as a custom question
    // cannot pass "[REDACTED_CREDENTIAL]\"Digest ..." through.
    private static readonly Regex HeaderAuthorization = new(
        @"(?i)\b((?:Proxy-)?Authorization\s*[:=]\s*)(?!\[REDACTED_CREDENTIAL\][ \t]*(?:\r?\n|$))[^\r\n]+",
        RegexOptions.Compiled, Timeout);

    // The pre-send guard reads the assembled prompt, where event fields are JSON strings: a redacted value there also
    // ends at the field's closing quote or an escaped line break. Quotes from the input arrive escaped (\"), so a forged
    // marker followed by more text still trips it. Never used for redaction.
    private static readonly Regex HeaderAuthorizationInJson = new(
        @"(?i)\b((?:Proxy-)?Authorization\s*[:=]\s*)(?!\[REDACTED_CREDENTIAL\][ \t]*(?:[\r\n""]|\\[rn]|$))(?:""(?:\\.|[^""\\\r\n])*""|[^""\r\n])+",
        RegexOptions.Compiled, Timeout);

    private static readonly (Regex Pattern, string Replacement)[] SecretPatterns =
    [
        (new Regex(@"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", RegexOptions.Compiled, Timeout), "[REDACTED_PRIVATE_KEY]"),
        // The complete value of an Authorization header, whatever its scheme or length ("Basic dTpw", Digest with quoted
        // comma-separated parameters). JSON form first: the value ends at the unescaped closing quote. Only a value that
        // is exactly the marker counts as already redacted; "[REDACTED_CREDENTIAL] Digest ..." from input is redacted.
        (new Regex(@"(?i)(""(?:Proxy-)?Authorization""\s*:\s*"")(?!\[REDACTED_CREDENTIAL\]"")(?:\\.|[^""\\\r\n])+", RegexOptions.Compiled, Timeout), "$1[REDACTED_CREDENTIAL]"),
        (HeaderAuthorization, "$1[REDACTED_CREDENTIAL]"),
        // Outside headers, long enough not to swallow prose such as "Basic auth".
        (new Regex(@"(?i)\b(Bearer|Basic)\s+(?!\[REDACTED)[A-Za-z0-9._~+/=-]{8,}", RegexOptions.Compiled, Timeout), "$1 [REDACTED_CREDENTIAL]"),
        // key=value, key: value, quoted JSON keys ("access-key": "...") and single-quoted dict keys ({'password': '...'}).
        // Exempt only a value that is exactly the marker.
        (new Regex(@"(?i)\b(password|passwd|pwd|secret|client_secret|token|access_token|refresh_token|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key)([""']?\s*[=:]\s*)(?!""\[REDACTED_SECRET\]""|'\[REDACTED_SECRET\]'|\[REDACTED_SECRET\](?![^\s&,;""']))(""(?:\\.|[^""\\])*""|'(?:\\.|[^'\\])*'|[^\s&,;""']+)", RegexOptions.Compiled, Timeout), "$1$2[REDACTED_SECRET]"),
        (new Regex(@"\bsk-[A-Za-z0-9_-]{16,}", RegexOptions.Compiled, Timeout), "[REDACTED_API_KEY]"),
        (new Regex(@"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", RegexOptions.Compiled, Timeout), "[REDACTED_API_KEY]"),
        (new Regex(@"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}", RegexOptions.Compiled, Timeout), "[REDACTED_API_KEY]"),
        (new Regex(@"\bAIza[0-9A-Za-z_-]{35}", RegexOptions.Compiled, Timeout), "[REDACTED_API_KEY]"),
        (new Regex(@"\bxox[abprs]-[A-Za-z0-9-]{10,}", RegexOptions.Compiled, Timeout), "[REDACTED_API_KEY]"),
    ];

    /// <summary>Redacts PII and credentials. Input that cannot be scanned in time is withheld entirely (fail closed).</summary>
    public static string Redact(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        try
        {
            return RedactOnce(input);
        }
        catch (RegexMatchTimeoutException)
        {
            // The timeout is wall-clock, so a GC pause or a busy CPU can push an ordinary field past it.
            // Retry once, as TumPiiSanitizer does; input that really backtracks times out again and is withheld.
            try
            {
                return RedactOnce(input);
            }
            catch (RegexMatchTimeoutException)
            {
                return "[REDACTED_UNSCANNABLE]";
            }
        }
    }

    private static string RedactOnce(string input)
    {
        // Credential patterns first: they understand escaped JSON values, which the PII sanitizer's secret rule
        // would otherwise cut short and leave the tail of behind.
        string text = input;
        foreach (var (pattern, replacement) in SecretPatterns)
        {
            text = pattern.Replace(text, replacement);
        }

        return AllCategories.SanitizeText(text).SanitizedText;
    }

    /// <summary>
    /// True if any credential pattern is still present in an assembled prompt (or the text cannot be scanned in time).
    /// Same patterns as <see cref="Redact"/>, except that a redacted header value may also end a JSON string field.
    /// </summary>
    public static bool ContainsSecret(string text) =>
        ContainsSecret(text, SecretPatterns.Select(p => p.Pattern == HeaderAuthorization ? HeaderAuthorizationInJson : p.Pattern).ToArray());

    /// <summary>Same check against the given patterns (tests use one that always times out).</summary>
    internal static bool ContainsSecret(string text, IReadOnlyList<Regex> patterns)
    {
        foreach (Regex pattern in patterns)
        {
            // The timeout is wall-clock, so a GC pause or a busy CPU can push an ordinary prompt past it and refuse the
            // analysis with 400. Retry once, as Redact does; text that really backtracks times out again (fail closed).
            bool? found = TryIsMatch(pattern, text) ?? TryIsMatch(pattern, text);
            if (found != false)
            {
                return true;
            }
        }

        return false;
    }

    private static bool? TryIsMatch(Regex pattern, string text)
    {
        try
        {
            return pattern.IsMatch(text);
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }
    }
}
