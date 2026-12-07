// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// AI-powered PII detection and redaction engine for Thai and international compliance.
    /// Recognizes Thai National IDs via Modulo-11, Credit Cards via Luhn, Passports, Phones, Emails, and Secrets.
    /// </summary>
    public partial class TumPiiSanitizer : ITumPiiSanitizer
    {
        private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);
        // A whole run of digit groups joined by single separators. IDs and cards are searched inside it group by group
        // (MaskInDigitRuns), so a checksum-rejected window never hides a valid number that overlaps it.
        private static readonly Regex DigitRunRegex = new(@"(?<![0-9])[0-9](?:[ .-]?[0-9])*", RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex PassportRegex = new(@"\b[A-Z]{1,2}\d{7,8}\b", RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex ThaiPhoneRegex = new(@"(?:(?<!\d)0[689](?:[ .-]?\d){8}|(?<!\w)\+66[ .-]?[689](?:[ .-]?\d){8})(?!\d)", RegexOptions.Compiled, RegexTimeout);   // separators anywhere after the 0/+66 prefix digit
        private static readonly Regex PhoneSeparatorRegex = new(@"[ .+-]", RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex EmailRegex = new(@"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex BearerJwtRegex = new(@"Bearer\s+(eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+)", RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex SecretJsonRegex = new(@"(""(?i)(?:password|secret|apiKey|api_key|token|access_token|private_key|pin)""\s*:\s*"")((?:[^""]|""(?!\s*(?:[,}\]]|$)))+)("")", RegexOptions.Compiled, RegexTimeout);

        private readonly TumLogOptions? _options;

        /// <summary>
        /// Initializes a new instance of <see cref="TumPiiSanitizer"/> with optional live PDPA policy options.
        /// </summary>
        public TumPiiSanitizer(TumLogOptions? options = null)
        {
            _options = options;
        }

        private bool IsCategoryEnabled(PiiType type)
        {
            if (_options == null) return true;
            if (!_options.EnableAutoPiiMasking) return false;

            return type switch
            {
                PiiType.ThaiNationalId => _options.MaskThaiNationalId,
                PiiType.CreditCardNumber => _options.MaskCreditCard,
                PiiType.PhoneNumber => _options.MaskPhoneNumber,
                PiiType.EmailAddress => _options.MaskEmailAddress,
                PiiType.PassportNumber => _options.MaskPassportNumber,
                PiiType.BearerToken => _options.MaskBearerToken,
                PiiType.SecretOrPassword => _options.MaskSecretsAndPasswords,
                _ => true
            };
        }

        /// <inheritdoc />
        public (string SanitizedText, List<PiiDetectionResult> Detections) SanitizeText(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return (string.Empty, new List<PiiDetectionResult>());
            }

            if (_options != null && !_options.EnableAutoPiiMasking)
            {
                return (input, new List<PiiDetectionResult>());
            }

            try
            {
                return SanitizeOnce(input);
            }
            catch (RegexMatchTimeoutException)
            {
                // The timeout is wall-clock: a GC pause or a busy CPU can push an ordinary match past it (TS-143,
                // about 1 in 1.5M under load). Retry once; input that really backtracks times out again and fails closed.
                return SanitizeOnce(input);
            }
        }

        private (string SanitizedText, List<PiiDetectionResult> Detections) SanitizeOnce(string input)
        {
            var detections = new List<PiiDetectionResult>();
            List<string>? emailMasks = null;
            // Pass 1 on the original text (secret boundaries intact), pass 2 on its canonical form for
            // obfuscated values (fullwidth, zero-width). Pass 1 masks first, so nothing is reported twice.
            string sanitized = SanitizeCore(input, detections, ref emailMasks, canonicalPass: false, out bool hasNonAscii);
            if (hasNonAscii)
            {
                string canonical = Canonicalize(sanitized);
                if (!ReferenceEquals(canonical, sanitized))
                {
                    sanitized = SanitizeCore(canonical, detections, ref emailMasks, canonicalPass: true, out _);
                }
            }

            return (sanitized, detections);
        }

        /// <param name="canonicalPass">
        /// True for the second pass, whose input already went through the first: only there are this call's own masks
        /// recognized and skipped. In the first pass nothing the caller supplied is trusted as a mask.
        /// </param>
        /// <param name="input">Text to mask.</param>
        /// <param name="detections">Receives one entry per masked value.</param>
        /// <param name="emailMasks">Email masks the first pass wrote; the second pass skips exactly these, once each.</param>
        /// <param name="hasNonAscii">True when <paramref name="input"/> contains any non-ASCII character (requiring canonicalization).</param>
        private string SanitizeCore(string input, List<PiiDetectionResult> detections, ref List<string>? emailMasks, bool canonicalPass, out bool hasNonAscii)
        {
            string sanitized = input;

            // Single-pass character inventory so rules that cannot possibly match skip regex execution.
            int asciiDigits = 0;
            int totalDigits = 0;
            bool hasAsciiUpper = false;
            bool hasAt = false;
            bool hasDot = false;
            bool hasQuote = false;
            bool hasColon = false;
            hasNonAscii = false;

            for (int i = 0; i < input.Length; i++)
            {
                char c = input[i];
                if (c < 0x80)
                {
                    if (c is >= '0' and <= '9')
                    {
                        asciiDigits++;
                        totalDigits++;
                    }
                    else if (c is >= 'A' and <= 'Z')
                    {
                        hasAsciiUpper = true;
                    }
                    else if (c == '@')
                    {
                        hasAt = true;
                    }
                    else if (c == '.')
                    {
                        hasDot = true;
                    }
                    else if (c == '"')
                    {
                        hasQuote = true;
                    }
                    else if (c == ':')
                    {
                        hasColon = true;
                    }
                }
                else
                {
                    hasNonAscii = true;
                    if (char.IsDigit(c))
                    {
                        totalDigits++;
                    }
                }
            }

            // 1. Bearer JWT Tokens
            if (hasAsciiUpper && hasDot && IsCategoryEnabled(PiiType.BearerToken) &&
                sanitized.Contains("Bearer", StringComparison.Ordinal))
            sanitized = BearerJwtRegex.Replace(sanitized, match =>
            {
                string raw = match.Groups[1].Value;
                string masked = "eyJ***[REDACTED_JWT]***";
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.BearerToken,
                    MaskedSnippet = masked,
                    ConfidenceScore = 1.0,
                    CharacterOffset = match.Index
                });
                return $"Bearer {masked}";
            });

            // 2. Sensitive JSON / Key-Value Secrets & Passwords (preserve JSON key cleanly)
            if (hasQuote && hasColon && IsCategoryEnabled(PiiType.SecretOrPassword))
            sanitized = SecretJsonRegex.Replace(sanitized, match =>
            {
                if (canonicalPass && match.Groups[2].Value == "[REDACTED_SECRET]")
                {
                    return match.Value;   // the first pass's own mask: not a second secret
                }

                string masked = "[REDACTED_SECRET]";
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.SecretOrPassword,
                    MaskedSnippet = masked,
                    ConfidenceScore = 1.0,
                    CharacterOffset = match.Index
                });
                return $"{match.Groups[1].Value}{masked}{match.Groups[3].Value}";
            });

            // 3. Thai National ID (13 Digits with Modulo-11 Checksum Validation)
            if (asciiDigits >= 13 && IsCategoryEnabled(PiiType.ThaiNationalId))
            sanitized = MaskInDigitRuns(sanitized, 13, 13, (digits, offset) =>
            {
                if (!IsValidThaiNationalId(digits))
                {
                    return null;
                }

                string masked = $"{digits[0]}-XXXX-XXXXX-XX-{digits[12]}";
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.ThaiNationalId,
                    MaskedSnippet = masked,
                    ConfidenceScore = 0.99,
                    CharacterOffset = offset
                });
                return masked;
            });

            // 4. Credit / Debit Cards (with Luhn Validation)
            if (asciiDigits >= 15 && IsCategoryEnabled(PiiType.CreditCardNumber))
            sanitized = MaskInDigitRuns(sanitized, 15, 16, (digits, offset) =>
            {
                if (!IsValidCreditCard(digits))
                {
                    return null;
                }

                string masked = $"{digits.Substring(0, 4)}-XXXX-XXXX-{digits.Substring(digits.Length - 4)}";
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.CreditCardNumber,
                    MaskedSnippet = masked,
                    ConfidenceScore = 0.98,
                    CharacterOffset = offset
                });
                return masked;
            });

            // 5. Thai Mobile Phone Numbers
            if (totalDigits >= 10 && IsCategoryEnabled(PiiType.PhoneNumber))
            sanitized = ThaiPhoneRegex.Replace(sanitized, match =>
            {
                string raw = match.Value;
                string digits = PhoneSeparatorRegex.Replace(raw, string.Empty);
                string masked;
                if (digits.Length >= 10)
                {
                    masked = $"{digits.Substring(0, 3)}-XXX-{digits.Substring(digits.Length - 4)}";
                }
                else
                {
                    masked = "08X-XXX-XXXX";
                }

                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.PhoneNumber,
                    MaskedSnippet = masked,
                    ConfidenceScore = 0.95,
                    CharacterOffset = match.Index
                });
                return masked;
            });

            // 6. Passport Numbers
            if (hasAsciiUpper && totalDigits >= 7 && sanitized.Length >= 8 && IsCategoryEnabled(PiiType.PassportNumber))
            sanitized = PassportRegex.Replace(sanitized, match =>
            {
                string raw = match.Value;
                string masked = raw.Length >= 4 ? $"{raw.Substring(0, 2)}***{raw.Substring(raw.Length - 2)}" : "[REDACTED_PASSPORT]";
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.PassportNumber,
                    MaskedSnippet = masked,
                    ConfidenceScore = 0.85,
                    CharacterOffset = match.Index
                });
                return masked;
            });

            // 7. Emails
            if (hasAt && hasDot && IsCategoryEnabled(PiiType.EmailAddress))
            {
                string beforeEmails = sanitized;
                var localEmailMasks = emailMasks;
                sanitized = EmailRegex.Replace(sanitized, match =>
                {
                    string raw = match.Value;
                    if (canonicalPass && match.Index >= 4 && localEmailMasks != null)
                    {
                        // The tail of an address the first pass masked (a***z@...) matches again here. Skip it only if this
                        // call wrote that exact mask; a '*' the caller wrote proves nothing.
                        int own = localEmailMasks.IndexOf(beforeEmails.Substring(match.Index - 4, match.Length + 4));
                        if (own >= 0)
                        {
                            localEmailMasks.RemoveAt(own);
                            return raw;
                        }
                    }

                    int atIdx = raw.IndexOf('@');
                    if (atIdx > 0)
                    {
                        string name = raw.Substring(0, atIdx);
                        string domain = raw.Substring(atIdx);
                        string maskedName = name.Length > 2 ? $"{name[0]}***{name[name.Length - 1]}" : "***";
                        string masked = $"{maskedName}{domain}";
                        if (!canonicalPass)
                        {
                            localEmailMasks ??= new List<string>();
                            localEmailMasks.Add(masked);
                        }

                        detections.Add(new PiiDetectionResult
                        {
                            Type = PiiType.EmailAddress,
                            MaskedSnippet = masked,
                            ConfidenceScore = 0.95,
                            CharacterOffset = match.Index
                        });
                        return masked;
                    }
                    return raw;
                });
                emailMasks = localEmailMasks;
            }

            return sanitized;
        }

        /// <summary>
        /// Undoes cheap obfuscation before matching: format characters (zero-width space/joiners, BOM) are removed and
        /// fullwidth ASCII (e.g. fullwidth digits) becomes plain ASCII, so a value can't slip past the patterns that way.
        /// </summary>
        private static string Canonicalize(string input)
        {
            StringBuilder? sb = null;
            for (int i = 0; i < input.Length;)
            {
                // Whole scalar values, so a supplementary format character (e.g. U+E0001) is removed too.
                Rune.DecodeFromUtf16(input.AsSpan(i), out Rune rune, out int width);
                bool format = Rune.GetUnicodeCategory(rune) == System.Globalization.UnicodeCategory.Format;
                bool fullwidth = rune.Value is >= 0xFF01 and <= 0xFF5E;
                if (sb != null || format || fullwidth)
                {
                    sb ??= new StringBuilder(input, 0, i, input.Length);
                    if (fullwidth)
                    {
                        sb.Append((char)(rune.Value - 0xFF01 + '!'));
                    }
                    else if (!format)
                    {
                        sb.Append(input, i, width);
                    }
                }

                i += width;
            }

            return sb?.ToString() ?? input;
        }

        /// <summary>
        /// Masks numbers of <paramref name="minDigits"/>..<paramref name="maxDigits"/> digits inside each digit run. A
        /// candidate starts and ends on a digit-group boundary, the longest valid one from each start wins, and a start
        /// whose candidates all fail validation moves on to the next group, so overlapping numbers are still found.
        /// </summary>
        /// <param name="text">Text to mask.</param>
        /// <param name="minDigits">Fewest digits in a candidate.</param>
        /// <param name="maxDigits">Most digits in a candidate.</param>
        /// <param name="tryMask">Gets the digits and their offset; returns the mask, or null when validation fails.</param>
        private static string MaskInDigitRuns(string text, int minDigits, int maxDigits, Func<string, int, string?> tryMask)
            => DigitRunRegex.Replace(text, run =>
            {
                if (run.Length < minDigits)
                {
                    return run.Value;
                }

                string raw = run.Value;
                var output = new StringBuilder(raw.Length);
                var digits = new StringBuilder(maxDigits);
                var ends = new List<(int End, string Digits)>();
                int copied = 0;
                for (int start = 0; start < raw.Length; start++)
                {
                    if (start < copied || !char.IsAsciiDigit(raw[start]) || (start > 0 && char.IsAsciiDigit(raw[start - 1])))
                    {
                        continue;
                    }

                    digits.Clear();
                    ends.Clear();
                    for (int j = start; j < raw.Length && digits.Length <= maxDigits; j++)
                    {
                        if (!char.IsAsciiDigit(raw[j]))
                        {
                            continue;
                        }

                        digits.Append(raw[j]);
                        bool groupEnd = j + 1 == raw.Length || !char.IsAsciiDigit(raw[j + 1]);
                        if (groupEnd && digits.Length >= minDigits && digits.Length <= maxDigits)
                        {
                            ends.Add((j + 1, digits.ToString()));
                        }
                    }

                    for (int k = ends.Count - 1; k >= 0; k--)
                    {
                        string? masked = tryMask(ends[k].Digits, run.Index + start);
                        if (masked != null)
                        {
                            output.Append(raw, copied, start - copied).Append(masked);
                            copied = ends[k].End;
                            break;
                        }
                    }
                }

                return output.Append(raw, copied, raw.Length - copied).ToString();
            });

        /// <inheritdoc />
        public List<PiiDetectionResult> DetectPii(string input)
        {
            var (_, detections) = SanitizeText(input);
            return detections;
        }

        /// <inheritdoc />
        public bool IsValidThaiNationalId(string nationalId)
        {
            if (string.IsNullOrWhiteSpace(nationalId))
            {
                return false;
            }

            string digits = nationalId.Replace("-", string.Empty).Trim();
            if (digits.Length != 13 || !long.TryParse(digits, out _))
            {
                return false;
            }

            int sum = 0;
            for (int i = 0; i < 12; i++)
            {
                sum += (digits[i] - '0') * (13 - i);
            }

            int remainder = sum % 11;
            int checkDigit = (11 - remainder) % 10;

            return checkDigit == (digits[12] - '0');
        }

        [GeneratedRegex(@"[ -]")]
        private static partial Regex CardSeparatorRegex();

        /// <inheritdoc />
        public bool IsValidCreditCard(string cardNumber)
        {
            if (string.IsNullOrWhiteSpace(cardNumber))
            {
                return false;
            }

            string digits = CardSeparatorRegex().Replace(cardNumber, string.Empty);
            if (digits.Length < 13 || digits.Length > 19)
            {
                return false;
            }

            int sum = 0;
            bool alternate = false;

            for (int i = digits.Length - 1; i >= 0; i--)
            {
                if (!char.IsDigit(digits[i]))
                {
                    return false;
                }

                int n = digits[i] - '0';
                if (alternate)
                {
                    n *= 2;
                    if (n > 9)
                    {
                        n = (n % 10) + 1;
                    }
                }

                sum += n;
                alternate = !alternate;
            }

            return sum % 10 == 0;
        }
    }
}
