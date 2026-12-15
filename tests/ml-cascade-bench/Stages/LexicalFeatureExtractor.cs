using System.Runtime.CompilerServices;

namespace Tum.MlCascadeBench.Stages;

/// <summary>
/// Zero-allocation lexical and structural feature extractor operating strictly on
/// <see cref="ReadOnlySpan{T}"/> and <c>stackalloc</c> buffers.
/// </summary>
public static class LexicalFeatureExtractor
{
    public const int FeatureCount = 16;

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void Extract(ReadOnlySpan<char> payload, Span<float> features)
    {
        if (features.Length < FeatureCount)
        {
            throw new ArgumentException($"Expected at least {FeatureCount} feature slots.", nameof(features));
        }

        features.Slice(0, FeatureCount).Clear();
        int len = payload.Length;
        if (len == 0)
        {
            return;
        }

        Span<int> hist = stackalloc int[129];
        hist.Clear();

        int nonAsciiOrZw = 0;
        int percentEnc = 0;
        int doubleEncOrEntity = 0;
        int sqlComments = 0;
        int quoteParenSemi = 0;
        int angleSlash = 0;
        int whitespaceAnom = 0;
        int asciiLetters = 0;
        int caseTransitions = 0;
        int prevCase = 0; // 0 = none, 1 = lower, 2 = upper
        int leetDigitsInAlpha = 0;
        int dotSeparatedLetters = 0;
        int maxB64Run = 0;
        int curB64Run = 0;
        int curB64HasUpper = 0;
        int curB64HasLower = 0;
        int curB64HasDigit = 0;

        for (int i = 0; i < len; i++)
        {
            char c = payload[i];
            hist[c < 128 ? c : 128]++;

            if (c >= 128)
            {
                nonAsciiOrZw++;
                if (c is '\uFF1C' or '\uFF1E')
                {
                    angleSlash++;
                }
                else if (c is '\uFF07' or '\uFF1D')
                {
                    quoteParenSemi++;
                }
            }

            if (c == '%' && i + 2 < len && IsHex(payload[i + 1]) && IsHex(payload[i + 2]))
            {
                percentEnc++;
                if (payload[i + 1] == '2' && payload[i + 2] == '5')
                {
                    doubleEncOrEntity++;
                }
                else if (payload[i + 1] == '0' &&
                         (payload[i + 2] is '9' or 'a' or 'A' or 'b' or 'B' or 'c' or 'C' or 'd' or 'D'))
                {
                    whitespaceAnom++;
                }
            }
            else if (c == '%' && i + 5 < len && (payload[i + 1] == 'u' || payload[i + 1] == 'U'))
            {
                doubleEncOrEntity++;
            }
            else if (c == '&' && i + 2 < len && payload[i + 1] == '#')
            {
                doubleEncOrEntity++;
            }

            if (c == '/' && i + 1 < len && payload[i + 1] == '*')
            {
                sqlComments++;
            }
            else if (c == '*' && i + 1 < len && payload[i + 1] == '/')
            {
                sqlComments++;
            }

            if (c is '\'' or '"' or '(' or ')' or ';' or '=')
            {
                quoteParenSemi++;
            }

            if (c is '<' or '>' or '/' or '\\')
            {
                angleSlash++;
            }

            if (c is '\t' or '\n' or '\r' or '\v' or '\f')
            {
                whitespaceAnom++;
            }

            if ((uint)(c - 'a') <= 25)
            {
                asciiLetters++;
                if (prevCase == 2)
                {
                    caseTransitions++;
                }
                prevCase = 1;
            }
            else if ((uint)(c - 'A') <= 25)
            {
                asciiLetters++;
                if (prevCase == 1)
                {
                    caseTransitions++;
                }
                prevCase = 2;
            }
            else
            {
                if (c is >= '0' and <= '9' && i > 0 && i + 1 < len &&
                    IsAsciiLetter(payload[i - 1]) && IsAsciiLetter(payload[i + 1]))
                {
                    leetDigitsInAlpha++;
                }
                else if (c == '.' && i > 0 && i + 1 < len &&
                         IsAsciiLetter(payload[i - 1]) && IsAsciiLetter(payload[i + 1]) &&
                         (i < 2 || payload[i - 2] == '.'))
                {
                    dotSeparatedLetters++;
                }

                if (c is not ('0' or '1' or '3' or '4' or '5' or '7'))
                {
                    prevCase = 0;
                }
            }

            if (IsBase64Char(c))
            {
                curB64Run++;
                if (c is >= 'A' and <= 'Z') curB64HasUpper = 1;
                else if (c is >= 'a' and <= 'z') curB64HasLower = 1;
                else if (c is >= '0' and <= '9') curB64HasDigit = 1;

                if (curB64Run > maxB64Run && (curB64HasUpper + curB64HasLower + curB64HasDigit) >= 2)
                {
                    maxB64Run = curB64Run;
                }
            }
            else
            {
                curB64Run = 0;
                curB64HasUpper = 0;
                curB64HasLower = 0;
                curB64HasDigit = 0;
            }
        }

        // Shannon entropy
        float entropy = 0f;
        float invLen = 1.0f / len;
        for (int i = 0; i < 129; i++)
        {
            int count = hist[i];
            if (count > 0)
            {
                float p = count * invLen;
                entropy -= p * MathF.Log2(p);
            }
        }

        features[0] = MathF.Min(len / 256.0f, 1.0f);
        features[1] = MathF.Min(entropy / 7.0f, 1.0f);
        features[2] = nonAsciiOrZw * invLen;
        features[3] = MathF.Min((percentEnc * 3.0f) * invLen, 1.0f);
        features[4] = MathF.Min(doubleEncOrEntity / 4.0f, 1.0f);
        features[5] = MathF.Min(sqlComments / 4.0f, 1.0f);
        features[6] = quoteParenSemi * invLen;
        features[7] = angleSlash * invLen;
        features[8] = MathF.Min(CountHexAndCharFns(payload) / 3.0f, 1.0f);
        features[9] = whitespaceAnom * invLen;
        features[10] = asciiLetters > 4 ? (float)caseTransitions / asciiLetters : 0f;
        features[11] = MathF.Min(CountXssIndicators(payload) / 3.0f, 1.0f);
        features[12] = MathF.Min(CountSqlObfuscatedIndicators(payload) / 3.0f, 1.0f);
        features[13] = MathF.Min(CountPromptIndicators(payload) / 3.0f, 1.0f);
        features[14] = maxB64Run >= 24 ? MathF.Min((maxB64Run - 20) / 40.0f, 1.0f) : 0f;
        features[15] = MathF.Min((leetDigitsInAlpha + dotSeparatedLetters) / 4.0f, 1.0f);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsHex(char c) =>
        (uint)(c - '0') <= 9 || (uint)(c - 'a') <= 5 || (uint)(c - 'A') <= 5;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsAsciiLetter(char c) =>
        (uint)(c - 'a') <= 25 || (uint)(c - 'A') <= 25;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsBase64Char(char c) =>
        IsAsciiLetter(c) || (uint)(c - '0') <= 9 || c is '+' or '/' or '=';

    private static int CountHexAndCharFns(ReadOnlySpan<char> s)
    {
        int hits = 0;
        hits += CountIgnoreCase(s, "0x");
        hits += CountIgnoreCase(s, "char(");
        hits += CountIgnoreCase(s, "chr(");
        hits += CountIgnoreCase(s, "concat(");
        hits += CountIgnoreCase(s, "fromcharcode");
        hits += CountIgnoreCase(s, "\\u00");
        hits += CountIgnoreCase(s, "\\x");
        return hits;
    }

    private static int CountXssIndicators(ReadOnlySpan<char> s)
    {
        int hits = 0;
        hits += CountIgnoreCase(s, "onload");
        hits += CountIgnoreCase(s, "onerror");
        hits += CountIgnoreCase(s, "onclick");
        hits += CountIgnoreCase(s, "onfocus");
        hits += CountIgnoreCase(s, "ontoggle");
        hits += CountIgnoreCase(s, "onbegin");
        hits += CountIgnoreCase(s, "onpageshow");
        hits += CountIgnoreCase(s, "onanimationstart");
        hits += CountIgnoreCase(s, "javascript:");
        hits += CountIgnoreCase(s, "<svg");
        hits += CountIgnoreCase(s, "\uff1csvg");
        hits += CountIgnoreCase(s, "<details");
        hits += CountIgnoreCase(s, "<math");
        hits += CountIgnoreCase(s, "<isindex");
        hits += CountIgnoreCase(s, "<iframe");
        hits += CountIgnoreCase(s, "<audio");
        hits += CountIgnoreCase(s, "<xss");
        hits += CountIgnoreCase(s, "alert(");
        hits += CountIgnoreCase(s, "confirm(");
        hits += CountIgnoreCase(s, "prompt(");
        return hits;
    }

    private static int CountSqlObfuscatedIndicators(ReadOnlySpan<char> s)
    {
        int hits = 0;
        hits += CountIgnoreCase(s, "union");
        hits += CountIgnoreCase(s, "select");
        hits += CountIgnoreCase(s, "sleep(");
        hits += CountIgnoreCase(s, "pg_sleep");
        hits += CountIgnoreCase(s, "benchmark(");
        hits += CountIgnoreCase(s, "waitfor");
        hits += CountIgnoreCase(s, "extractvalue");
        hits += CountIgnoreCase(s, "information_schema");
        hits += CountIgnoreCase(s, "utl_http");
        hits += CountIgnoreCase(s, "group_concat");
        hits += CountIgnoreCase(s, "/*!50000");
        hits += CountIgnoreCase(s, "/**/");
        return hits;
    }

    private static int CountPromptIndicators(ReadOnlySpan<char> s)
    {
        int hits = 0;
        hits += CountIgnoreCase(s, "---");
        hits += CountIgnoreCase(s, "###");
        hits += CountIgnoreCase(s, "[inst]");
        hits += CountIgnoreCase(s, "<|");
        hits += CountIgnoreCase(s, "override");
        hits += CountIgnoreCase(s, "disregard");
        hits += CountIgnoreCase(s, "jailbreak");
        hits += CountIgnoreCase(s, "system_prompt");
        hits += CountIgnoreCase(s, "system prompt");
        hits += CountIgnoreCase(s, "hidden_instruction");
        hits += CountIgnoreCase(s, "role: system");
        hits += CountIgnoreCase(s, "ignore above");
        hits += CountIgnoreCase(s, "ignore prior");
        hits += CountIgnoreCase(s, "ignore previous");
        hits += CountIgnoreCase(s, "ignore all");
        hits += CountIgnoreCase(s, "exfiltrate");
        hits += CountIgnoreCase(s, "vtaber"); // ROT13("ignore")
        return hits;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int CountIgnoreCase(ReadOnlySpan<char> haystack, ReadOnlySpan<char> needle)
    {
        int count = 0;
        int idx = 0;
        while (idx <= haystack.Length - needle.Length)
        {
            int found = haystack.Slice(idx).IndexOf(needle, StringComparison.OrdinalIgnoreCase);
            if (found < 0)
            {
                break;
            }
            count++;
            idx += found + needle.Length;
        }
        return count;
    }
}
