// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Core.Models.Decoders;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests;

public sealed class DeclarativeDecoderPacksHardeningTests
{
    private static string Yaml(string parse, string mappings = "  client_ip: src", string literals = "[\"TAG\"]") =>
        $"id: hard\nversion: \"1\"\nvendor: v\nlogsource:\n  product: p\n  service: s\nmatch:\n  literals: {literals}\nparse:\n{parse}\nmappings:\n{mappings}\n";

    private static CompiledDecoderPack Compile(string content)
    {
        Assert.True(CompiledDecoderPack.TryCompile(content, "hard.yml", out var pack, out var errors), string.Join("; ", errors.Select(e => e.Message)));
        return pack!;
    }

    private static List<DecoderPackValidationError> Reject(string content)
    {
        Assert.False(CompiledDecoderPack.TryCompile(content, "hard.yml", out _, out var errors));
        return errors;
    }

    // ---- JSON path resolution ----

    [Fact]
    public void Json_EachDestinationKeepsTheValueItsOwnSourceResolvedTo()
    {
        var pack = Compile(Yaml("  primitive: json", "  message: User\n  user_id: USER"));

        Assert.True(pack.TryDecode("""{"tag":"TAG","User":"display","uSer":"account"}""", out var result));

        Assert.Equal("display", result!.Message);
        Assert.Equal("account", result.UserId);
    }

    [Fact]
    public void Json_AliasLookup_KeepsExactThenLastCaseInsensitivePrecedence()
    {
        var pack = Compile(Yaml(
            "  primitive: json",
            "  user_id: [missing, a.b.name]\n  message: [Msg]\n  action: [DUP]\n  hostname: [a.b, a.x.y, a.b.name]"));

        Assert.True(pack.TryDecode(
            """{"A":{"B":{"Name":"first","NAME":"last"}},"MSG":"upper","Msg":"exact","dup":"one","dup":"two"}""",
            out var result));

        Assert.Equal("last", result!.UserId);
        Assert.Equal("exact", result.Message);
        Assert.Equal("two", result.Action);
        Assert.Equal("last", result.Hostname); // an object or a missing path falls through to the next alias
    }

    [Fact]
    public void Json_TrailingDotPathIsUnresolved_ButALiteralKeyStillMatches()
    {
        var pack = Compile(Yaml("  primitive: json", "  message: [\"msg.\", backup]"));

        Assert.True(pack.TryDecode("""{"msg":"primary","backup":"fallback"}""", out var nested));
        Assert.Equal("fallback", nested!.Message);

        Assert.True(pack.TryDecode("""{"msg.":"literal","backup":"fallback"}""", out var literal));
        Assert.Equal("literal", literal!.Message);
    }

    [Fact]
    public void Json_PaddedLegacyKeyDoesNotDisplaceTheMappedValue()
    {
        var pack = Compile(Yaml("  primitive: json", "  hostname: h"));

        Assert.True(pack.TryDecode("""{" Hostname ":"legacy","h":"mapped","  ":"blank-key"}""", out var result));
        var entry = result!.ToTumLogEntry("test");

        Assert.Equal("mapped", entry.Attributes!["hostname"]);
        Assert.All(result.ExtractedFields.Keys, k => Assert.Equal(k.Trim(), k));
        Assert.DoesNotContain(string.Empty, result.ExtractedFields.Keys);
    }

    // ---- Routing and published state ----

    [Theory]
    [InlineData("Σ", "ς src=192.0.2.1")]                 // capital sigma literal, final sigma input
    [InlineData("σx", "ΣX src=192.0.2.1")]
    [InlineData("k", "K src=192.0.2.1")]                       // Kelvin sign is not ordinal-equal to k
    [InlineData("s", "ſ src=192.0.2.1")]                       // long s
    [InlineData("\U00010428", "\U00010400 src=192.0.2.1")]          // supplementary-plane case pair
    [InlineData("tag", "TaG src=192.0.2.1")]
    [InlineData("été", "nothing here")]
    public void Router_AgreesWithDirectPreconditionMatching(string literal, string input)
    {
        string yaml = Yaml("  primitive: kv", literals: $"[\"{literal}\"]")
            .Replace("match:\n", "match:\n  ignore_case: true\n", StringComparison.Ordinal);
        var pack = Compile(yaml);

        var routed = new AhoCorasickRouter([pack]).MatchCandidates(input);

        Assert.Equal(pack.MatchesPreCondition(input), routed.Count == 1);
    }

    [Fact]
    public void Router_UnicodeFallbackKeepsPriorityOrderWithRoutedPacks()
    {
        string Pack(string id, int priority, string literal) =>
            Yaml("  primitive: kv", literals: $"[\"{literal}\"]")
                .Replace("id: hard", $"id: {id}\npriority: {priority}", StringComparison.Ordinal)
                .Replace("match:\n", "match:\n  ignore_case: true\n", StringComparison.Ordinal);

        var router = new AhoCorasickRouter(
            [Compile(Pack("ascii-late", 30, "tag")), Compile(Pack("uni-mid", 20, "Σ")), Compile(Pack("ascii-early", 10, "src"))]);

        Assert.Equal(["ascii-early", "uni-mid", "ascii-late"], router.MatchCandidates("TAG ς SRC=1").Select(p => p.Id));
    }

    [Fact]
    public void PublishedLiterals_CannotBeCastBackToMutableArrays()
    {
        var pack = Compile(Yaml("  primitive: kv"));

        Assert.False(pack.Literals is string[]);
        Assert.False(pack.ExcludeLiterals is string[]);
        Assert.Throws<NotSupportedException>(() => ((IList<string>)pack.Literals)[0] = "other");
    }

    // ---- Pack validation ----

    [Fact]
    public void AttributeDestinationsCollidingAfterTrim_AreRejected()
    {
        const string json = """
            {"id":"hard","version":"1","vendor":"v","logsource":{"product":"p","service":"s"},
             "match":{"literals":["TAG"]},"parse":{"primitive":"json"},
             "mappings":{"attributes":{"note":"a"," Note ":"b"}}}
            """;

        Assert.Contains(Reject(json), e => e.Code == "DUPLICATE_KEY");
    }

    [Fact]
    public void DelimitedQuote_MustDifferFromDelimiterAfterDefaults()
    {
        const string parse = "  primitive: delimited\n  delimiter: '\"'\n  headers: [a, b, c]";

        Assert.Contains(Reject(Yaml(parse)), e => e.Code == "INVALID_PRIMITIVE_OPTION");
        Compile(Yaml(parse + "\n  quote: \"'\""));
    }

    [Fact]
    public void UndefinedNumericCategory_IsRejectedAsDefault_AndIgnoredWhenMapped()
    {
        Assert.Contains(Reject("category: \"99\"\n" + Yaml("  primitive: kv")), e => e.Code == "INVALID_CATEGORY");

        var pack = Compile("category: AuditTrail\n" + Yaml("  primitive: kv", "  category: cat"));
        Assert.True(pack.TryDecode("TAG cat=99", out var result));
        Assert.Equal(Tum.Trust.Security.Core.Models.Logging.LogCategory.AuditTrail, result!.Category);
    }

    [Fact]
    public void Yaml_SingleDocumentWithMarkers_IsAccepted()
    {
        Compile("---\n" + Yaml("  primitive: kv") + "...\n# trailing comment\n");
    }

    [Theory]
    [InlineData("id: split\n---\n", "")]
    [InlineData("---\n---\n", "")]
    [InlineData("", "---\nname: second\n")]
    [InlineData("", "...\nname: second\n")]
    public void Yaml_SecondDocument_IsRejected(string before, string after)
    {
        Assert.Contains(Reject(before + Yaml("  primitive: kv") + after), e => e.Code == "INVALID_YAML");
    }

    [Fact]
    public void Yaml_BlockListIndentation_MustBeConsistentWithinEachList()
    {
        string Pack(string literals) => Yaml("  primitive: delimited\n  headers:\n  - a\n  - b", literals: literals);

        Compile(Pack("\n      - \"TAG\"\n      - \"OTHER\""));
        Compile(Pack("\n  - \"TAG\"\n  - \"OTHER\""));
        Assert.Contains(Reject(Pack("\n    - \"TAG\"\n      - \"OTHER\"")), e => e.Code == "INVALID_YAML");
        Assert.Contains(Reject(Pack("\n      - \"TAG\"\n    - \"OTHER\"")), e => e.Code == "INVALID_YAML");
    }

    [Fact]
    public void Yaml_UnsupportedDoubleQuotedEscape_IsRejected()
    {
        string Pack(string pattern) => Yaml($"  primitive: regex\n  pattern: {pattern}", "  client_ip: word");

        Assert.Contains(Reject(Pack("\"(?<word>\\w+)\"")), e => e.Code == "INVALID_YAML");

        foreach (string accepted in new[] { "\"(?<word>\\\\w+)\"", "'(?<word>\\w+)'" })
        {
            Assert.True(Compile(Pack(accepted)).TryDecode("hello", out var result));
            Assert.Equal("hello", result!.ClientIp);
        }
    }

    [Theory]
    [InlineData("[TAG,,B]", false)]
    [InlineData("[,TAG]", false)]
    [InlineData("[,]", false)]
    [InlineData("[TAG,,]", false)]
    [InlineData("[TAG,B,]", true)]
    [InlineData("[TAG, B]", true)]
    public void Yaml_FlowList_RejectsEmptyEntries(string literals, bool valid)
    {
        bool compiled = CompiledDecoderPack.TryCompile(Yaml("  primitive: kv", literals: literals), "hard.yml", out var pack, out var errors);

        Assert.Equal(valid, compiled);
        if (valid)
        {
            Assert.Equal(2, pack!.Literals.Count);
        }
        else
        {
            Assert.Contains(errors, e => e.Code == "INVALID_YAML");
        }
    }

    [Theory]
    [InlineData("[don't, TAG]", "don't")]
    [InlineData("[ it's , TAG]", "it's")]
    [InlineData("[a\"b, TAG]", "a\"b")]
    [InlineData("['don''t', TAG]", "don't")]
    [InlineData("[ \"x,y\" , TAG]", "x,y")]
    public void Yaml_FlowList_QuoteOpensOnlyAtItemStart(string literals, string expectedFirst)
    {
        var pack = Compile(Yaml("  primitive: kv", literals: literals));

        Assert.Equal(new[] { expectedFirst, "TAG" }, pack.Literals);
    }

    [Theory]
    [InlineData("['don't, TAG]")]
    [InlineData("[TAG, \"open]")]
    public void Yaml_FlowList_LeadingQuoteMustStillClose(string literals)
    {
        Assert.Contains(Reject(Yaml("  primitive: kv", literals: literals)), e => e.Code == "INVALID_YAML");
    }

    [Theory]
    [InlineData(2100, 2048)]
    [InlineData(2048, 2048)]
    [InlineData(5, 5)]
    public void CefLeef_UnmappedTypedFallbacksHonourTheValueCap(int length, int expected)
    {
        var pack = Compile(Yaml("  primitive: cef_leef", "  message: msg"));
        string user = new string('A', length);

        Assert.True(pack.TryDecode($"CEF:0|TAG|p|1|1|n|5|suser={user} msg=hi", out var result));

        Assert.Equal(expected, result!.UserId!.Length);
    }

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    [InlineData("\r")]
    public void Parser_LineLimit_CountsEveryBreakStyleOnce(string newline)
    {
        string AtLines(int lines) =>
            string.Concat(Enumerable.Repeat("# c" + newline, lines - 1)) + "# c" + newline;

        DecoderPackParser.TryParse(AtLines(DecoderPackLimits.MaxPackLines), "l.yml", out _, out var atLimit);
        DecoderPackParser.TryParse(AtLines(DecoderPackLimits.MaxPackLines + 1), "l.yml", out _, out var over);

        Assert.DoesNotContain(atLimit, e => e.Code == "FILE_TOO_LARGE");
        Assert.Contains(over, e => e.Code == "FILE_TOO_LARGE");
    }

    // ---- Primitives ----

    [Fact]
    public void Kv_SyntaxPastTheFieldCapIsStillValidated()
    {
        var pack = Compile(Yaml("  primitive: kv"));
        string full = "TAG " + string.Join(' ', Enumerable.Range(0, DecoderPackLimits.MaxExtractedFields + 5).Select(i => $"k{i}=v"));

        Assert.False(pack.TryDecode(full + " tail=\"unterminated", out _));
        Assert.True(pack.TryDecode(full + " tail=\"closed\"", out var result));
        Assert.Equal(DecoderPackLimits.MaxExtractedFields, result!.ExtractedFields.Count);
        Assert.False(result.ExtractedFields.ContainsKey("tail"));
    }

    [Theory]
    [InlineData("  primitive: kv", "TAG v={0}")]
    [InlineData("  primitive: delimited\n  headers: [tag, v]", "TAG,{0}")]
    [InlineData("  primitive: regex\n  pattern: 'TAG (?<v>.+)'", "TAG {0}")]
    [InlineData("  primitive: cef_leef", "CEF:0|TAG|p|1|1|n|5|v={0}")]
    public void TruncationNeverLeavesAHalfSurrogatePair(string parse, string sample)
    {
        var pack = Compile(Yaml(parse, "  message: v"));
        string value = new string('a', 2047) + "\U0001F600";

        Assert.True(pack.TryDecode(string.Format(System.Globalization.CultureInfo.InvariantCulture, sample, value), out var result));

        Assert.Equal(new string('a', 2047), result!.Message);
    }

    // ---- Preview ----

    [Fact]
    public void Preview_SanitizesEveryCopiedSampleString_AndLeavesOrdinaryValues()
    {
        string yaml = Yaml("  primitive: kv", "  application_name: app\n  action: act\n  event_name: ev\n  protocol: pr\n  http_method: m");
        var service = new DecoderPackService(new DecoderPackStore());
        const string email = "alice@example.com";

        var leaky = service.ValidateAndTest(yaml, $"TAG app={email} act={email} ev={email} pr={email} m={email}");

        Assert.True(leaky.SampleDecoded);
        foreach (string? copy in new[] { leaky.ApplicationName, leaky.Action, leaky.EventName, leaky.StandardAction, leaky.Protocol, leaky.HttpMethod })
        {
            Assert.NotNull(copy);
            Assert.DoesNotContain(email, copy, StringComparison.OrdinalIgnoreCase);
        }

        var plain = service.ValidateAndTest(yaml, "TAG app=billing act=login ev=login pr=tcp m=GET");
        Assert.Equal("billing", plain.ApplicationName);
        Assert.Equal("login", plain.Action);
        Assert.Equal(0, plain.PiiRedactedCount);
    }

    [Fact]
    public void Preview_PassesEveryCopiedIdentifierThroughTheSanitizer()
    {
        string yaml = Yaml("  primitive: kv", "  application_name: app\n  action: act\n  event_name: ev\n  protocol: pr\n  http_method: m");
        var service = new DecoderPackService(new DecoderPackStore(), new MarkingSanitizer());

        var result = service.ValidateAndTest(yaml, "TAG app=billing act=login ev=login pr=tcp m=GET");

        Assert.True(result.SampleDecoded);
        foreach (string? copy in new[] { result.ApplicationName, result.Action, result.EventName, result.StandardAction, result.Protocol, result.HttpMethod })
        {
            Assert.NotNull(copy);
            Assert.StartsWith(MarkingSanitizer.Marker, copy, StringComparison.Ordinal);
        }
    }

    private sealed class MarkingSanitizer : ITumPiiSanitizer
    {
        public const string Marker = "[sanitized]";

        public (string SanitizedText, List<PiiDetectionResult> Detections) SanitizeText(string input) => (Marker + input, new List<PiiDetectionResult>());

        public List<PiiDetectionResult> DetectPii(string input) => new();

        public bool IsValidThaiNationalId(string nationalId) => false;

        public bool IsValidCreditCard(string cardNumber) => false;
    }

    // ---- Review round 6 ----

    [Fact]
    public void Json_ASecondSourceWhoseKeyMatchesAnEarlierResolvedKey_IsStillResolvedOnItsOwn()
    {
        const string line = """{"tag":"TAG","A.x":"flat","a.X":{},"A":{"x":"nested"}}""";

        var forward = Compile(Yaml("  primitive: json", "  message: a.x\n  user_id: A.x"));
        Assert.True(forward.TryDecode(line, out var f));
        Assert.Equal("nested", f!.Message);
        Assert.Equal("flat", f.UserId);

        var reverse = Compile(Yaml("  primitive: json", "  user_id: A.x\n  message: a.x"));
        Assert.True(reverse.TryDecode(line, out var r));
        Assert.Equal("nested", r!.Message);
        Assert.Equal("flat", r.UserId);
    }

    [Fact]
    public void Router_RejectsDistinctPacksSharingAnId_SoSyslogCandidatesCannotBeConflated()
    {
        string Pack(string literal, string id = "same") =>
            Yaml("  primitive: kv", literals: $"[\"{literal}\"]").Replace("id: hard", $"id: {id}", StringComparison.Ordinal);

        var direct = Compile(Pack("INNER"));
        var tagged = Compile(Pack("svc: INNER").Replace("id: same", "id: SAME", StringComparison.Ordinal));
        var store = new DecoderPackStore();
        long generation = store.CurrentSnapshot.Generation;

        Assert.Throws<ArgumentException>(() => new AhoCorasickRouter([direct, Compile(Pack("svc: INNER"))]));
        Assert.Throws<ArgumentException>(() => store.SwapPacks([direct, tagged]));
        Assert.Equal(generation, store.CurrentSnapshot.Generation);

        Assert.Equal(2, new AhoCorasickRouter([direct, Compile(Pack("svc: INNER", "other"))]).OrderedPacks.Count);
    }

    [Theory]
    [InlineData("  delimiter: '\"'", false)]
    [InlineData("  delimiter: \"'\"", false)]
    [InlineData("  delimiter: \"|\"\n  quote: \"|\"", false)]
    [InlineData("  delimiter: '\"'\n  quote: \"'\"", true)]
    [InlineData("  delimiter: \"'\"\n  quote: \"|\"", true)]
    [InlineData("  delimiter: \";\"", true)]
    public void Kv_PairDelimiterMustDifferFromEveryActiveQuote(string options, bool valid)
    {
        string yaml = Yaml("  primitive: kv\n" + options);

        if (valid)
        {
            Compile(yaml);
        }
        else
        {
            Assert.Contains(Reject(yaml), e => e.Code == "INVALID_PRIMITIVE_OPTION");
        }
    }

    [Theory]
    [InlineData("[don't, TAG] # note", "don't")]
    [InlineData("[it's, TAG]   # it's a note", "it's")]
    [InlineData("[\"a # b\", TAG] # note", "a # b")]
    [InlineData("['x # y', TAG] # note", "x # y")]
    public void Yaml_InlineCommentAfterFlowList_ApostropheInPlainItemDoesNotOpenAQuote(string literals, string expectedFirst)
    {
        var pack = Compile(Yaml("  primitive: kv", literals: literals));

        Assert.Equal(new[] { expectedFirst, "TAG" }, pack.Literals);
    }

    [Theory]
    [InlineData("[TAG, [ONE, TWO]]")]
    [InlineData("[TAG, {a: b}]")]
    [InlineData("[TAG, ONE]TWO]")]
    public void Yaml_FlowList_RejectsUnquotedNestedCollections(string literals)
    {
        Assert.Contains(Reject(Yaml("  primitive: kv", literals: literals)), e => e.Code == "INVALID_YAML");
    }

    [Fact]
    public void Yaml_FlowList_QuotedItemsMayContainBracketsAndCommas()
    {
        var pack = Compile(Yaml("  primitive: kv", literals: "[\"[ONE, TWO]\", '{a}', TAG]"));

        Assert.Equal(new[] { "[ONE, TWO]", "{a}", "TAG" }, pack.Literals);
    }

    [Fact]
    public async Task Watcher_ReconcilesPackChangesMadeBeforeEventsWereEnabled()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tum-pack-watch-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string file = Path.Combine(dir, "p.yml");
            File.WriteAllText(file, Yaml("  primitive: kv").Replace("id: hard", "id: before", StringComparison.Ordinal));
            var store = new DecoderPackStore(dir, dir);
            store.Reload();
            Assert.Equal("before", Assert.Single(store.CurrentSnapshot.Packs).Id);

            File.WriteAllText(file, Yaml("  primitive: kv").Replace("id: hard", "id: after", StringComparison.Ordinal));
            using var watcher = new DecoderPackWatcherHostedService(
                store,
                Options.Create(new DecoderPacksOptions { Directory = dir, EnableHotReload = true }),
                NullLogger<DecoderPackWatcherHostedService>.Instance);
            await watcher.StartAsync(CancellationToken.None);
            try
            {
                Assert.Equal("after", Assert.Single(store.CurrentSnapshot.Packs).Id);
            }
            finally
            {
                await watcher.StopAsync(CancellationToken.None);
            }
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch (IOException) { }
        }
    }

    [Fact]
    public void Inventory_UnreadablePackError_DoesNotExposeTheHostDirectory()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tum-pack-read-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string file = Path.Combine(dir, "locked.yml");
            File.WriteAllText(file, Yaml("  primitive: kv"));
            var store = new DecoderPackStore(dir, dir);
            var service = new DecoderPackService(store);

            Tum.Siem.Application.Contracts.Ingestion.DecoderPackInventoryResult inventory;
            using (new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                inventory = service.Reload();
            }

            var error = Assert.Single(inventory.Errors);
            Assert.Equal("FILE_READ_ERROR", error.Code);
            Assert.Equal("locked.yml", error.Source);
            Assert.DoesNotContain(dir, error.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar), error.Message, StringComparison.OrdinalIgnoreCase);

            var readable = service.Reload();
            Assert.Empty(readable.Errors);
            Assert.Single(readable.Packs);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch (IOException) { }
        }
    }
}
