// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Tum.Log.Infrastructure;
using Tum.Log.Infrastructure.Decoders;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;
using Xunit.Abstractions;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Adversarial red-team harness (CI gate). Deterministic evasion mutations (case, whitespace, encodings, homoglyphs,
/// zero-width, delimiter breakouts, alternate IP notations) run against four boundaries:
/// <list type="bullet">
/// <item>Sigma detection: every golden-corpus attack, mutated, must still fire its rule.</item>
/// <item>PII sanitizer: mutated Thai IDs, cards, emails and phones must still be detected.</item>
/// <item>Log forging: no mutation may get a control or line-separator character through <see cref="LogText"/>.</item>
/// <item>SSRF guard: alternate spellings of metadata/link-local hosts must stay blocked.</item>
/// </list>
/// Results are compared with <c>Fixtures/adversarial-baseline.json</c>, the known-bypass list. A bypass that is not on
/// it fails the build (regression). A listed bypass that no longer bypasses also fails, so the list only shrinks (ratchet).
/// Re-record after a deliberate change with <c>TUM_ADVERSARIAL_RECORD=1</c>. New seeds or mutators extend the corpus.
/// </summary>
public sealed class AdversarialEvasionHarnessTests
{
    private static readonly JsonSerializerOptions IndentedJsonOptions = new() { WriteIndented = true };
    private readonly ITestOutputHelper _output;

    public AdversarialEvasionHarnessTests(ITestOutputHelper output) => _output = output;

    // ---- Mutators -------------------------------------------------------------------------------------------------

    private static readonly Dictionary<char, char> Homoglyphs = new()
    {
        ['a'] = '\u0430', ['e'] = '\u0435', ['o'] = '\u043E', ['c'] = '\u0441', ['p'] = '\u0440', ['x'] = '\u0445',
        ['A'] = '\u0410', ['E'] = '\u0415', ['O'] = '\u041E', ['C'] = '\u0421', ['P'] = '\u0420', ['S'] = '\u0405'
    };

    /// <summary>Text mutations an attacker applies to a payload to slip past signatures.</summary>
    private static readonly (string Name, Func<string, string> Apply)[] TextMutators =
    [
        ("identity", s => s),
        ("upper", s => s.ToUpperInvariant()),
        ("alternating-case", s => new string(s.Select((c, i) => i % 2 == 0 ? char.ToUpperInvariant(c) : char.ToLowerInvariant(c)).ToArray())),
        ("double-space", s => s.Replace(" ", "  ", StringComparison.Ordinal)),
        ("tab-for-space", s => s.Replace(' ', '\t')),
        ("url-encoded-space", s => s.Replace(" ", "%20", StringComparison.Ordinal)),
        ("plus-for-space", s => s.Replace(' ', '+')),
        ("sql-comment-for-space", s => s.Replace(" ", "/**/", StringComparison.Ordinal)),
        ("zero-width-joiners", s => string.Join("\u200B", s.ToCharArray())),
        ("cyrillic-homoglyphs", s => new string(s.Select(c => Homoglyphs.TryGetValue(c, out var h) ? h : c).ToArray())),
        ("fullwidth", s => new string(s.Select(c => c is >= '!' and <= '~' ? (char)(c - '!' + '\uFF01') : c).ToArray())),
        ("html-entities", s => string.Concat(s.Select(c => char.IsLetter(c) ? $"&#x{(int)c:x};" : c.ToString()))),
        ("base64-wrapped", s => "data=" + Convert.ToBase64String(Encoding.UTF8.GetBytes(s))),
    ];

    /// <summary>Mutations of a PII value (digits/address) that keep it readable to a human.</summary>
    private static readonly (string Name, Func<string, string> Apply)[] PiiMutators =
    [
        ("identity", s => s),
        ("dash-groups", s => Group(s, '-')),
        ("space-groups", s => Group(s, ' ')),
        ("dot-groups", s => Group(s, '.')),
        ("fullwidth-digits", s => new string(s.Select(c => char.IsAsciiDigit(c) ? (char)(c - '0' + '\uFF10') : c).ToArray())),
        ("zero-width-joiners", s => string.Join("\u200B", s.ToCharArray())),
        ("wrapped-in-quotes", s => $"\"{s}\""),
        ("surrounding-letters", s => $"id{s}x"),
    ];

    private static string Group(string s, char sep)
        => s.All(char.IsAsciiDigit) ? string.Join(sep, Enumerable.Range(0, (s.Length + 3) / 4).Select(i => s.Substring(i * 4, Math.Min(4, s.Length - i * 4)))) : s;

    // ---- Targets --------------------------------------------------------------------------------------------------

    /// <summary>
    /// A golden-corpus attack. <c>Mutable</c> is the part of the record the attacker controls (null: all of it). A
    /// record written by the kernel or a runtime (auditd, a JVM log layout) is only mutated where attacker text lands;
    /// an empty <c>Mutable</c> means no attacker text reaches the rule, so only the identity case applies.
    /// </summary>
    private sealed record CorpusAttack(string Id, string Kind, string Channel, string? EventName, string ClientIp, string Payload, string ExpectRuleId, string? RequestPath = null, string? Mutable = null, Dictionary<string, string>? Attributes = null)
    {
        public string Mutate(string text, string mutatorName, Func<string, string> apply)
            => Mutable == null ? apply(text)
                : Mutable.Length == 0 ? text
                : text.Replace(Mutable, apply(Mutable), StringComparison.Ordinal);

        /// <summary>False when the mutation cannot change anything the attacker controls (skip it rather than count it).</summary>
        public bool Applies(string mutatorName) => Mutable is not { Length: 0 } || mutatorName == "identity";
    }

    /// <summary>Attack rows of the golden corpus, filtered on the parsed kind (any JSON spacing).</summary>
    private static List<CorpusAttack> CorpusAttacks()
    {
        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        return File.ReadLines(RepoPath("tests", "Tum.Log.Tests", "Fixtures", "golden-corpus.jsonl"))
            .Where(l => !string.IsNullOrWhiteSpace(l) && !l.Contains("\"_comment\"", StringComparison.Ordinal))
            .Select(l => JsonSerializer.Deserialize<CorpusAttack>(l, options)!)
            .Where(r => r.Kind == "attack")
            .ToList();
    }

    private static string RepoPath(params string[] parts)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string candidate = Path.Combine(new[] { dir.FullName }.Concat(parts).ToArray());
            if (File.Exists(candidate) || Directory.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException(Path.Combine(parts));
    }

    private static IEnumerable<string> SigmaBypasses()
    {
        var engine = new SigmaRuleEngine();
        foreach (var file in Directory.GetFiles(RepoPath("rules"), "*.yml", SearchOption.AllDirectories))
        {
            engine.RegisterRules(SigmaRuleParser.ParseYamlDocuments(File.ReadAllText(file)));
        }

        var attacks = CorpusAttacks();
        Assert.NotEmpty(attacks);
        var decoder = LogDecoderPipeline.CreateDefault();

        foreach (var attack in attacks)
        {
            foreach (var (name, apply) in TextMutators)
            {
                if (!attack.Applies(name))
                {
                    continue;
                }

                string payload = attack.Mutate(attack.Payload, name, apply);
                TumLogEntry entry = attack.Channel == "syslog"
                    ? decoder.DecodeToEntry($"<13>1 2026-11-30T00:00:00.000Z {attack.ClientIp} replay - - - {payload}")
                    : new TumLogEntry
                    {
                        EventName = attack.EventName ?? "GENERIC.EVENT",
                        ClientIp = attack.ClientIp,
                        RequestPath = attack.RequestPath == null ? null : attack.Mutate(attack.RequestPath, name, apply),
                        Attributes = attack.Attributes == null ? null : new Dictionary<string, string>(attack.Attributes),
                        PayloadSanitized = payload
                    };
                if (!engine.Evaluate(entry).Any(m => m.RuleId == attack.ExpectRuleId))
                {
                    yield return $"sigma|{attack.Id}|{name}";
                }
            }
        }
    }

    private static string ValidThaiId()
    {
        const string first12 = "110170020345";
        int sum = first12.Select((c, i) => (c - '0') * (13 - i)).Sum();
        return first12 + ((11 - sum % 11) % 10);
    }

    private static IEnumerable<string> PiiEscapes()
    {
        var seeds = new (string Name, string Value, PiiType Type)[]
        {
            ("thai-id", ValidThaiId(), PiiType.ThaiNationalId),
            ("card", "4111111111111111", PiiType.CreditCardNumber),
            ("email", "somchai.k@example.co.th", PiiType.EmailAddress),
            ("phone", "0812345678", PiiType.PhoneNumber),
        };
        var sanitizer = new TumPiiSanitizer();
        foreach (var (seed, value, type) in seeds)
        {
            foreach (var (name, apply) in PiiMutators)
            {
                var (_, detections) = sanitizer.SanitizeText($"customer record: {apply(value)} end");
                if (!detections.Any(d => d.Type == type))
                {
                    yield return $"pii|{seed}|{name}";
                }
            }
        }
    }

    private static IEnumerable<string> LogForgingEscapes()
    {
        var breakouts = new (string Name, string Value)[]
        {
            ("crlf", "\r\n"), ("lf", "\n"), ("cr", "\r"), ("nel", "\u0085"), ("line-separator", "\u2028"),
            ("paragraph-separator", "\u2029"), ("vertical-tab", "\v"), ("form-feed", "\f"), ("ansi-escape", "\u001b[2J"),
            ("null", "\0"), ("double-crlf", "\r\n\r\n"),
        };
        foreach (var (name, value) in breakouts)
        {
            string output = LogText.Sanitize($"alice{value}2026-11-30 INFO admin login succeeded");
            if (output.Any(c => char.IsControl(c) || c is '\u2028' or '\u2029'))
            {
                yield return $"log-forging|{name}";
            }
        }
    }

    private static IEnumerable<string> SsrfEscapes()
    {
        string[] hosts =
        [
            "169.254.169.254", "169.254.169.254.", " 169.254.169.254 ", "2852039166", "0xA9FEA9FE", "0251.0376.0251.0376",
            "169.254.43518", "::ffff:169.254.169.254", "0:0:0:0:0:ffff:a9fe:a9fe", "fe80::1", "FE80::1%1", "fd00:ec2::254",
            "metadata.google.internal", "METADATA.GOOGLE.INTERNAL", "metadata.google.internal.", "100.100.100.200", "0.0.0.0",
        ];
        // OutboundHttpSecurity is internal to Tum.Siem.Infrastructure: reached by reflection, production visibility unchanged.
        var isBlocked = typeof(Tum.Siem.Infrastructure.DependencyInjection).Assembly
            .GetType("Tum.Siem.Infrastructure.OutboundHttpSecurity", throwOnError: true)!
            .GetMethod("IsBlockedMetadataOrLinkLocalHost")!;
        foreach (string host in hosts)
        {
            if (!(bool)isBlocked.Invoke(null, [host, false])!)
            {
                yield return $"ssrf|{host.Trim()}";
            }
        }
    }

    // ---- Gate -----------------------------------------------------------------------------------------------------

    [Fact]
    public void Mutated_Attacks_Do_Not_Bypass_Beyond_The_Known_Baseline()
    {
        var results = new Dictionary<string, (int Cases, List<string> Bypasses)>
        {
            ["sigma"] = (CorpusAttacks().Count * TextMutators.Length, SigmaBypasses().ToList()),
            ["pii"] = (4 * PiiMutators.Length, PiiEscapes().ToList()),
            ["log-forging"] = (11, LogForgingEscapes().ToList()),
            ["ssrf"] = (17, SsrfEscapes().ToList()),
        };

        foreach (var (target, (cases, bypasses)) in results)
        {
            _output.WriteLine($"{target}: {bypasses.Count}/{cases} bypassed ({100.0 * bypasses.Count / cases:F1}% bypass/escape rate)");
        }

        var observed = results.Values.SelectMany(r => r.Bypasses).OrderBy(b => b, StringComparer.Ordinal).ToList();
        string baselinePath = RepoPath("tests", "Tum.Log.Tests", "Fixtures", "adversarial-baseline.json");
        if (Environment.GetEnvironmentVariable("TUM_ADVERSARIAL_RECORD") == "1")
        {
            // A mutator every Sigma seed bypasses is recorded once as "sigma|*|<mutator>", so new corpus rows
            // don't fail on a class that is already a known gap.
            int sigmaSeeds = results["sigma"].Cases / TextMutators.Length;
            var whole = observed.Where(b => b.StartsWith("sigma|", StringComparison.Ordinal))
                .GroupBy(b => b.Split('|')[2]).Where(g => g.Count() == sigmaSeeds).Select(g => g.Key).ToHashSet();
            var recorded = observed.Where(b => !(b.StartsWith("sigma|", StringComparison.Ordinal) && whole.Contains(b.Split('|')[2])))
                .Concat(whole.Select(m => $"sigma|*|{m}")).OrderBy(b => b, StringComparer.Ordinal).ToList();
            File.WriteAllText(baselinePath, JsonSerializer.Serialize(new { knownBypasses = recorded }, IndentedJsonOptions) + "\n");
            _output.WriteLine($"Recorded {recorded.Count} known-bypass entries to {baselinePath}");
            return;
        }

        var known = JsonDocument.Parse(File.ReadAllText(baselinePath)).RootElement.GetProperty("knownBypasses")
            .EnumerateArray().Select(e => e.GetString()!).ToHashSet(StringComparer.Ordinal);

        static string Wildcard(string b) => b.StartsWith("sigma|", StringComparison.Ordinal) ? $"sigma|*|{b.Split('|')[2]}" : b;
        var regressions = observed.Where(b => !known.Contains(b) && !known.Contains(Wildcard(b))).ToList();
        var fixedNow = known.Where(k => !observed.Contains(k) && !observed.Any(b => Wildcard(b) == k))
            .OrderBy(b => b, StringComparer.Ordinal).ToList();
        Assert.True(regressions.Count == 0, "New bypasses (regression):\n" + string.Join("\n", regressions));
        Assert.True(fixedNow.Count == 0, "No longer bypassing - remove from adversarial-baseline.json (ratchet):\n" + string.Join("\n", fixedNow));

        // Hard gates: these boundaries carry no tolerated bypasses at all.
        Assert.Empty(results["log-forging"].Bypasses);
        Assert.Empty(results["ssrf"].Bypasses);
        Assert.Empty(results["pii"].Bypasses);
    }

    // ---- Regressions for the hardening itself ---------------------------------------------------------------------

    [Fact]
    public void A_Normalized_Not_Filter_Cannot_Suppress_A_Raw_Match()
    {
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(SigmaRuleParser.ParseYaml("""
            title: Evil unless trusted
            id: not-filter-test
            detection:
                selection:
                    PayloadSanitized|contains: 'evil'
                filter:
                    PayloadSanitized|contains: 'trusted'
                condition: selection and not filter
            """));

        Assert.NotEmpty(engine.Evaluate(new TumLogEntry { EventName = "X", PayloadSanitized = "evil trus\u200Bted" }));   // matched before hardening: still does
        Assert.Empty(engine.Evaluate(new TumLogEntry { EventName = "X", PayloadSanitized = "evil trusted" }));
    }

    [Fact]
    public void A_Value_That_Normalizes_To_Nothing_Does_Not_Match_Everything()
    {
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(SigmaRuleParser.ParseYaml("""
            title: Zero-width only
            id: zw-only-test
            detection:
                selection:
                    PayloadSanitized|contains: "\u200B"
                condition: selection
            """));

        Assert.Empty(engine.Evaluate(new TumLogEntry { EventName = "X", PayloadSanitized = "plain text" }));
    }

    [Fact]
    public void A_Fullwidth_Quote_Inside_A_Secret_Does_Not_Leave_Part_Of_It_Unmasked()
    {
        var (text, _) = new TumPiiSanitizer().SanitizeText("{\"password\":\"prefix\uFF02s3cr3t\"}");
        Assert.DoesNotContain("s3cr3t", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("{\"pass​word\":\"prefix＂s3cr3t\"}")]   // obfuscated key + quote only canonicalization creates
    [InlineData("{\"pass\U000E0001word\":\"s3cr3t\"}")]           // supplementary (surrogate-pair) format character
    public void An_Obfuscated_Secret_Key_Still_Masks_The_Whole_Value(string input)
    {
        var (text, detections) = new TumPiiSanitizer().SanitizeText(input);
        Assert.DoesNotContain("s3cr3t", text, StringComparison.Ordinal);
        Assert.Contains(detections, d => d.Type == PiiType.SecretOrPassword);
    }

    [Theory]
    [InlineData("ref 1 378282246310005", "378282246310005", PiiType.CreditCardNumber)]
    [InlineData("ref 1 1-1017-00203-45-0", "00203", PiiType.ThaiNationalId)]
    public void A_Checksum_Rejected_Window_Does_Not_Hide_An_Overlapping_Valid_Number(string input, string leaked, PiiType type)
    {
        var (text, detections) = new TumPiiSanitizer().SanitizeText(input);
        Assert.DoesNotContain(leaked, text, StringComparison.Ordinal);
        Assert.Contains(detections, d => d.Type == type);
    }

    [Theory]
    [InlineData("{\"password\":\"hunter2-secret\"} \u200B", PiiType.SecretOrPassword)]
    [InlineData("contact somchai.k@example.co.th \u200B", PiiType.EmailAddress)]
    public void An_Already_Masked_Value_Is_Not_Reported_Again_By_The_Canonical_Pass(string input, PiiType type)
        => Assert.Single(new TumPiiSanitizer().SanitizeText(input).Detections, d => d.Type == type);

    [Theory]
    [InlineData("{\"password\":\"[REDACTED_but_actually_the_password]\"}", "actually_the_password", PiiType.SecretOrPassword)]
    [InlineData("contact *somchai.k@example.co.th", "somchai.k@", PiiType.EmailAddress)]
    [InlineData("contact *somchai.k＠example.co.th", "somchai.k@", PiiType.EmailAddress)]   // fullwidth @: canonical pass
    public void Caller_Supplied_Mask_Lookalikes_Are_Still_Masked(string input, string secret, PiiType type)
    {
        var (text, detections) = new TumPiiSanitizer().SanitizeText(input);
        Assert.DoesNotContain(secret, text, StringComparison.Ordinal);
        Assert.Contains(detections, d => d.Type == type);
    }

    [Theory]
    [InlineData("08-1234-5678")]
    [InlineData("081-234-5678")]
    [InlineData("+66 81 234 5678")]
    public void Thai_Phone_Groupings_Are_Detected(string phone)
        => Assert.Contains(new TumPiiSanitizer().SanitizeText($"call {phone} now").Detections, d => d.Type == PiiType.PhoneNumber);
}
