// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models.Decoders;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>
/// Decoder Studio engine, store, and service coverage: sample analysis per primitive, YAML round trips, previews against
/// the Sigma logsource index, local overrides that never touch built-in files, audited fail-closed mutations, and
/// rejection of unsafe imports. HTTP-level RBAC and audit coverage lives in <c>DecoderStudioApiTests</c>.
/// </summary>
public sealed class DecoderStudioTests : IDisposable
{
    private const string KvSample = "ACME action=allow src=10.0.0.5 dst=10.0.0.9 policy=Allow-Web";
    private const string CefSample = "CEF:0|Acme|Gateway|1.0|100|Blocked|5|src=10.0.0.5 dst=10.0.0.9 act=block";
    private const string CsvSample = "2026-04-15,10.0.0.5,10.0.0.9,443,allow";
    private const string JsonSample = "{\"src\":\"10.0.0.5\",\"user\":\"bob\",\"nested\":{\"a\":1}}";

    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "decoder_studio_" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, true); } catch { }
    }

    // =========================================================================
    // Sample analysis
    // =========================================================================

    [Fact]
    public void Analyze_KvLine_DetectsKvAndExtractsTokens()
    {
        DecoderSampleAnalysis analysis = DecoderSampleAnalyzer.Analyze(KvSample);

        Assert.Equal("kv", analysis.RecommendedPrimitive);
        DecoderSampleCandidate best = analysis.Candidates[analysis.RecommendedIndex];
        Assert.True(best.Detected);
        Assert.Contains(best.Fields, f => f.Key == "src" && f.Value == "10.0.0.5");
        Assert.Contains(best.Fields, f => f.Key == "policy" && f.Value == "Allow-Web");
    }

    [Fact]
    public void Analyze_CefLine_RecommendsCefLeefOverPositionalGuesses()
    {
        DecoderSampleAnalysis analysis = DecoderSampleAnalyzer.Analyze(CefSample);

        Assert.Equal("cef_leef", analysis.RecommendedPrimitive);
        Assert.Contains(analysis.Candidates, c => c.Primitive == "delimited" && c.Detected);
        Assert.Contains(analysis.Candidates[analysis.RecommendedIndex].Fields, f => f.Key == "src");
    }

    [Fact]
    public void Analyze_CsvLine_GeneratesColumnHeadersForDelimited()
    {
        DecoderSampleAnalysis analysis = DecoderSampleAnalyzer.Analyze(CsvSample);

        Assert.Equal("delimited", analysis.RecommendedPrimitive);
        DecoderSampleCandidate best = analysis.Candidates[analysis.RecommendedIndex];
        Assert.Equal(",", best.Parse.Delimiter);
        Assert.Equal(["col_1", "col_2", "col_3", "col_4", "col_5"], best.Parse.Headers);
        Assert.Contains(best.Fields, f => f.Key == "col_3" && f.Value == "10.0.0.9");
    }

    [Fact]
    public void Analyze_JsonLine_DetectsJson()
    {
        DecoderSampleAnalysis analysis = DecoderSampleAnalyzer.Analyze(JsonSample);

        Assert.Equal("json", analysis.RecommendedPrimitive);
        Assert.Contains(analysis.Candidates[analysis.RecommendedIndex].Fields, f => f.Key == "user" && f.Value == "bob");
    }

    [Fact]
    public void Analyze_KvWithCommaDelimiter_PicksTheRicherParse()
    {
        DecoderSampleAnalysis analysis = DecoderSampleAnalyzer.Analyze("a=1,b=2,c=3,d=4");

        DecoderSampleCandidate best = analysis.Candidates[analysis.RecommendedIndex];
        Assert.Equal("kv", best.Primitive);
        Assert.Equal(",", best.Parse.Delimiter);
        Assert.Equal(4, best.Fields.Count);
    }

    [Fact]
    public void Analyze_UnstructuredText_RecommendsNothingAndRegexNeedsAuthoring()
    {
        DecoderSampleAnalysis analysis = DecoderSampleAnalyzer.Analyze("just a sentence with no structure at all");

        Assert.Null(analysis.RecommendedPrimitive);
        Assert.Equal(-1, analysis.RecommendedIndex);
        DecoderSampleCandidate regex = Assert.Single(analysis.Candidates, c => c.Primitive == "regex");
        Assert.False(regex.Detected);
        Assert.Contains("named groups", regex.Note);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Analyze_EmptySample_IsRejected(string sample)
        => Assert.Throws<ArgumentException>(() => DecoderSampleAnalyzer.Analyze(sample));

    [Fact]
    public void Analyze_SampleLengthBoundary_AcceptsMaxAndRejectsOneOver()
    {
        string atLimit = "a=" + new string('x', LogDecoderPipeline.MaxRawLogLength - 2);
        Assert.NotNull(DecoderSampleAnalyzer.Analyze(atLimit));
        Assert.Throws<ArgumentException>(() => DecoderSampleAnalyzer.Analyze(atLimit + "x"));
    }

    [Fact]
    public void Analyze_Service_RejectsMultiLineAndSanitizesAndCapsTokens()
    {
        StudioFixture fx = new(_tempDir);

        Assert.Throws<ArgumentException>(() => fx.Service.Analyze(new DecoderStudioAnalyzeRequest { Sample = "a=1\nb=2" }));
        Assert.Throws<ArgumentException>(() => fx.Service.Analyze(new DecoderStudioAnalyzeRequest { Sample = new string('a', LogDecoderPipeline.MaxRawLogLength + 1) }));

        string longValue = new('v', 5000);
        DecoderStudioAnalyzeResponse response = fx.Service.Analyze(new DecoderStudioAnalyzeRequest { Sample = $"k1={longValue} k2=2" });
        DecoderStudioCandidate kv = response.Candidates[response.RecommendedIndex];
        Assert.All(kv.Tokens, t => Assert.True(t.Value.Length <= DecoderStudioService.MaxTokenValueLength));
        Assert.False(response.Persisted);
    }

    // =========================================================================
    // YAML writer: canonical, injection-safe, round-trips every built-in pack
    // =========================================================================

    [Fact]
    public void YamlWriter_RoundTripsEveryBuiltInPackToTheSameCompiledPack()
    {
        string root = Path.Combine(AppContext.BaseDirectory, DecoderPacksOptions.DefaultDirectory);
        string[] files = Directory.GetFiles(root, "*.yml", SearchOption.AllDirectories);
        Assert.Equal(SeaDecoderPacksTests.ExpectedBuiltInPackCount, files.Length);

        foreach (string file in files)
        {
            string original = File.ReadAllText(file);
            Assert.True(DecoderPackParser.TryParse(original, file, out DecoderPackDefinition? def, out _), file);

            string yaml = DecoderPackYamlWriter.Write(def!);
            Assert.True(DecoderPackParser.TryParse(yaml, file, out DecoderPackDefinition? reparsed, out _), file);
            Assert.Equal(yaml, DecoderPackYamlWriter.Write(reparsed!));

            Assert.True(CompiledDecoderPack.TryCompile(original, "a", out CompiledDecoderPack? a, out _));
            Assert.True(CompiledDecoderPack.TryCompile(yaml, "a", out CompiledDecoderPack? b, out _), file);
            Assert.Equal(a!.ToSummary(), b!.ToSummary());
            Assert.Equal(a.Literals, b.Literals);
        }
    }

    [Fact]
    public void YamlWriter_RewrittenFortigatePackDecodesLikeTheOriginal()
    {
        string root = Path.Combine(AppContext.BaseDirectory, DecoderPacksOptions.DefaultDirectory, "firewall", "fortigate-syslog.yml");
        string original = File.ReadAllText(root);
        Assert.True(DecoderPackParser.TryParse(original, "f", out DecoderPackDefinition? def, out _));
        string rewritten = DecoderPackYamlWriter.Write(def!);

        const string line = "<189>date=2026-04-15 time=10:00:15 devname=\"FGT-01\" logid=\"0000000013\" type=\"traffic\" srcip=192.0.2.45 srcport=54321 dstip=198.51.100.80 dstport=443 proto=6 action=\"accept\"";
        Assert.True(CompiledDecoderPack.TryCompile(original, "o", out CompiledDecoderPack? a, out _));
        Assert.True(CompiledDecoderPack.TryCompile(rewritten, "r", out CompiledDecoderPack? b, out _));
        Assert.True(a!.TryDecode(line, out var da));
        Assert.True(b!.TryDecode(line, out var db));
        Assert.Equal(da!.ClientIp, db!.ClientIp);
        Assert.Equal(da.DestinationIp, db.DestinationIp);
        Assert.Equal(da.Action, db.Action);
        Assert.Equal(da.EventName, db.EventName);
        Assert.Equal(da.TimestampUtc, db.TimestampUtc);
    }

    [Fact]
    public void YamlWriter_QuotesHostileValuesSoTheyCannotInjectStructure()
    {
        var def = new DecoderPackDefinition
        {
            Id = "hostile",
            Version = "1.0.0",
            Vendor = "it's # a: \"vendor\" [x, y] \\ end",
            Name = "name\nvendor: injected",
            Description = "tab\there",
            HasLogSourceBlock = true,
            LogSourceProduct = "p",
            LogSourceService = "s",
            Match = new DecoderPackMatchDefinition { Literals = new List<string> { "a, b", "# not a comment", "- dash", "it's" } },
            Parse = new DecoderPackParseDefinition { Primitive = "kv", Prefix = "' # \"" }
        };
        def.Mappings.Normalized["client_ip"] = new List<string> { "a b", "c:d" };

        string yaml = DecoderPackYamlWriter.Write(def);
        Assert.True(DecoderPackParser.TryParse(yaml, "h", out DecoderPackDefinition? back, out List<DecoderPackValidationError> errors), string.Join(";", errors.Select(e => e.Message)));
        Assert.Equal(def.Vendor, back!.Vendor);
        Assert.Equal(def.Name, back.Name);
        Assert.Equal(def.Description, back.Description);
        Assert.Equal(def.Match.Literals, back.Match.Literals);
        Assert.Equal(def.Parse.Prefix, back.Parse.Prefix);
        Assert.Equal(["a b", "c:d"], back.Mappings.Normalized["client_ip"]);
        Assert.Equal("hostile", back.Id);
    }

    [Fact]
    public void YamlWriter_RejectsControlCharacters()
    {
        var def = new DecoderPackDefinition { Id = "x", Version = "1", Vendor = "v\u0001" };
        Assert.Throws<ArgumentException>(() => DecoderPackYamlWriter.Write(def));
    }

    // =========================================================================
    // Store: local user packs override built-ins without modifying them
    // =========================================================================

    [Fact]
    public void Store_UserPackOverridesBuiltInById_AndBuiltInFilesAreUntouched()
    {
        string builtInRoot = Path.Combine(AppContext.BaseDirectory, DecoderPacksOptions.DefaultDirectory);
        string before = HashTree(builtInRoot);

        string userDir = Path.Combine(_tempDir, "user");
        Directory.CreateDirectory(userDir);
        File.WriteAllText(Path.Combine(userDir, "fortigate-syslog.yml"), KvPackYaml("fortigate-syslog", "ACME"));
        File.WriteAllText(Path.Combine(userDir, "extra.yml"), KvPackYaml("extra-pack", "EXTRA"));

        var store = new DecoderPackStore(DecoderPacksOptions.DefaultDirectory, AppContext.BaseDirectory, userDir);
        DecoderPackSnapshot snapshot = store.Reload();

        CompiledDecoderPack effective = Assert.Single(snapshot.Packs, p => p.Id == "fortigate-syslog");
        Assert.StartsWith(DecoderPackStore.UserSourcePrefix, effective.Source);
        Assert.Contains(snapshot.Packs, p => p.Id == "extra-pack");
        Assert.Equal(SeaDecoderPacksTests.ExpectedBuiltInPackCount + 1, snapshot.Packs.Count);

        CompiledDecoderPack original = Assert.Single(store.BuiltInPacks, p => p.Id == "fortigate-syslog");
        Assert.DoesNotContain(DecoderPackStore.UserSourcePrefix, original.Source);
        Assert.Equal(SeaDecoderPacksTests.ExpectedBuiltInPackCount, store.BuiltInPacks.Count);
        Assert.Equal(before, HashTree(builtInRoot));
    }

    [Fact]
    public void Store_InvalidUserPackIsReportedAndBuiltInStaysActive()
    {
        string userDir = Path.Combine(_tempDir, "user");
        Directory.CreateDirectory(userDir);
        File.WriteAllText(Path.Combine(userDir, "fortigate-syslog.yml"), "id: fortigate-syslog\nnot valid");

        var store = new DecoderPackStore(DecoderPacksOptions.DefaultDirectory, AppContext.BaseDirectory, userDir);
        DecoderPackSnapshot snapshot = store.Reload();

        Assert.DoesNotContain(snapshot.Packs, p => p.Source.StartsWith(DecoderPackStore.UserSourcePrefix, StringComparison.Ordinal));
        Assert.Contains(snapshot.Errors, e => e.Source.StartsWith(DecoderPackStore.UserSourcePrefix, StringComparison.Ordinal));
        Assert.Equal(SeaDecoderPacksTests.ExpectedBuiltInPackCount, snapshot.Packs.Count);
    }

    [Fact]
    public void Store_WithoutUserDirectory_BehavesLikeBefore()
    {
        var store = new DecoderPackStore(DecoderPacksOptions.DefaultDirectory, AppContext.BaseDirectory);
        DecoderPackSnapshot snapshot = store.Reload();

        Assert.Equal(SeaDecoderPacksTests.ExpectedBuiltInPackCount, snapshot.Packs.Count);
        Assert.Null(store.ResolvedUserDirectory);
        Assert.Empty(snapshot.Errors);
    }

    [Fact]
    public void Store_DisabledBuiltInDirectoryStillLoadsUserPacks()
    {
        string userDir = Path.Combine(_tempDir, "user");
        Directory.CreateDirectory(userDir);
        File.WriteAllText(Path.Combine(userDir, "only.yml"), KvPackYaml("only-pack", "ONLY"));

        var store = new DecoderPackStore(string.Empty, AppContext.BaseDirectory, userDir);
        DecoderPackSnapshot snapshot = store.Reload();

        Assert.Equal("loaded", snapshot.DirectoryStatus);
        Assert.Equal("only-pack", Assert.Single(snapshot.Packs).Id);
    }

    // =========================================================================
    // Sigma bucket summary + missing-field hints
    // =========================================================================

    [Fact]
    public void BucketSummary_CountsScopedRulesAndMissingRequiredFields()
    {
        var engine = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 });
        engine.RegisterRules(
        [
            Rule("needs-user", "studiotest", "edgefw", ("ClientIp", "10.0.0.5"), ("UserId", "bob")),
            Rule("needs-image", "studiotest", null, ("Image", "cmd.exe")),
            Rule("other-product", "elsewhere", null, ("UserId", "bob")),
            Rule("global", null, null, ("UserId", "bob")),
            DisabledRule(Rule("disabled", "studiotest", null, ("Hostname", "h"))),
        ]);

        var entry = new TumLogEntry
        {
            ClientIp = "10.0.0.5",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "studiotest",
                [TumLogAttributes.LogSourceService] = "edgefw"
            }
        };

        SigmaBucketFieldSummary summary = SigmaExplainTracer.SummarizeBucketFieldRequirements(entry, engine.GetRules(), engine.GetLogsourceRouting());

        Assert.True(summary.HasLogsourceTags);
        Assert.Equal(5, summary.TotalRuleCount);
        Assert.Equal(1, summary.GlobalBucketRuleCount);
        Assert.Equal(4, summary.CandidateRuleCount);
        Assert.Equal(3, summary.ScopedCandidateRuleCount);
        Assert.Equal(2, summary.EnabledScopedRuleCount);
        Assert.Equal(2, summary.BlockedByMissingFieldsCount);
        Assert.Contains(summary.Fields, f => f.FieldName == "UserId" && f.RequiredByRuleCount == 1 && f.MissingForRuleCount == 1);
        Assert.Contains(summary.Fields, f => f.FieldName == "Image" && f.MissingForRuleCount == 1);
        Assert.Contains(summary.Fields, f => f.FieldName == "ClientIp" && f.MissingForRuleCount == 0);
        Assert.DoesNotContain(summary.Fields, f => f.FieldName == "Hostname");
    }

    [Fact]
    public void BucketSummary_UntaggedEventReportsNoBucket()
    {
        var engine = new SigmaRuleEngine(new SigmaEngineOptions());
        engine.RegisterRules([Rule("r", "studiotest", null, ("UserId", "bob"))]);

        SigmaBucketFieldSummary summary = SigmaExplainTracer.SummarizeBucketFieldRequirements(
            new TumLogEntry { Attributes = new Dictionary<string, string>() }, engine.GetRules(), engine.GetLogsourceRouting());

        Assert.False(summary.HasLogsourceTags);
        Assert.Equal(0, summary.CandidateRuleCount);
        Assert.Empty(summary.Fields);
    }

    // =========================================================================
    // Preview
    // =========================================================================

    [Fact]
    public void Preview_ReturnsNormalizedEventLogsourceBucketAndMissingFieldHints()
    {
        StudioFixture fx = new(_tempDir, rules:
        [
            Rule("needs-user", "studiotest", "edgefw", ("ClientIp", "10.0.0.5"), ("UserId", "bob")),
            Rule("needs-image", "studiotest", null, ("Image", "cmd.exe")),
            Rule("elsewhere", "elsewhere", null, ("UserId", "bob"))
        ]);

        DecoderStudioPreviewResponse preview = fx.Service.Preview(new DecoderStudioPreviewRequest { Draft = KvDraft(), Sample = KvSample });

        Assert.True(preview.Valid);
        Assert.False(preview.Persisted);
        Assert.NotNull(preview.Result);
        Assert.True(preview.Result!.SampleDecoded);
        Assert.Equal("10.0.0.5", preview.Result.ClientIp);
        Assert.Equal("10.0.0.9", preview.Result.DestinationIp);
        Assert.Equal(new DecoderPackLogSource("studiotest", "edgefw", "firewall"), preview.LogSource);

        DecoderStudioBucketSummary bucket = preview.Bucket!;
        Assert.Equal("studiotest", bucket.Product);
        Assert.Equal(2, bucket.EnabledScopedRuleCount);
        Assert.Equal(2, bucket.BlockedByMissingFieldsCount);
        Assert.Contains("product:studiotest (2)", bucket.MatchedBuckets);

        DecoderStudioFieldHint user = Assert.Single(preview.MissingFields, h => h.Field == "UserId");
        Assert.Equal(("user_id", 1, 1), (user.SuggestedTarget, user.RequiredByRuleCount, user.MissingForRuleCount));
        Assert.Equal("attributes.Image", Assert.Single(preview.MissingFields, h => h.Field == "Image").SuggestedTarget);
        Assert.DoesNotContain(preview.MissingFields, h => h.Field == "ClientIp");

        // Mapping the missing field in the draft clears its hint.
        DecoderStudioDraft fixedDraft = KvDraft();
        fixedDraft.Mappings.Normalized["user_id"] = ["user"];
        DecoderStudioPreviewResponse fixedPreview = fx.Service.Preview(new DecoderStudioPreviewRequest
        {
            Draft = fixedDraft,
            Sample = KvSample + " user=bob"
        });
        Assert.DoesNotContain(fixedPreview.MissingFields, h => h.Field == "UserId");
        Assert.Contains(fixedPreview.MissingFields, h => h.Field == "Image");
    }

    [Fact]
    public void Preview_AcceptsYamlAndJsonText_AndNeverWrites()
    {
        StudioFixture fx = new(_tempDir);
        string yaml = DecoderPackYamlWriter.Write(DecoderStudioService.ToDefinition(KvDraft()));

        DecoderStudioPreviewResponse fromYaml = fx.Service.Preview(new DecoderStudioPreviewRequest { PackText = yaml, Sample = KvSample });
        Assert.True(fromYaml.Valid);
        Assert.True(fromYaml.Result!.SampleDecoded);

        string json = """
            {"id":"studio-json","version":"1","vendor":"v","logsource":{"product":"studiotest","service":"edgefw"},
             "match":{"literals":["ACME"]},"parse":{"primitive":"kv"},"mappings":{"client_ip":"src"}}
            """;
        DecoderStudioPreviewResponse fromJson = fx.Service.Preview(new DecoderStudioPreviewRequest { PackText = json, Sample = KvSample });
        Assert.True(fromJson.Valid);
        Assert.Equal("10.0.0.5", fromJson.Result!.ClientIp);

        Assert.Empty(fx.Ledger.Entries);
        Assert.False(Directory.Exists(fx.UserDir) && Directory.GetFiles(fx.UserDir).Length > 0);
    }

    [Fact]
    public void Preview_NonMatchingSampleReportsNoBucket_AndInvalidDraftsReportErrors()
    {
        StudioFixture fx = new(_tempDir, rules: [Rule("r", "studiotest", null, ("UserId", "bob"))]);

        DecoderStudioPreviewResponse noMatch = fx.Service.Preview(new DecoderStudioPreviewRequest { Draft = KvDraft(), Sample = "nothing relevant here" });
        Assert.True(noMatch.Valid);
        Assert.False(noMatch.Result!.SampleMatched);
        Assert.Null(noMatch.Bucket);
        Assert.Empty(noMatch.MissingFields);

        DecoderStudioPreviewResponse bothInputs = fx.Service.Preview(new DecoderStudioPreviewRequest { Draft = KvDraft(), PackText = "id: x", Sample = KvSample });
        Assert.False(bothInputs.Valid);
        Assert.Equal("INVALID_REQUEST", bothInputs.Errors[0].Code);

        DecoderStudioPreviewResponse neither = fx.Service.Preview(new DecoderStudioPreviewRequest { Sample = KvSample });
        Assert.Equal("INVALID_REQUEST", neither.Errors[0].Code);

        DecoderStudioDraft badRegex = RegexDraft("(?<a>x)\\k<a>");
        DecoderStudioPreviewResponse unsafeRegex = fx.Service.Preview(new DecoderStudioPreviewRequest { Draft = badRegex, Sample = "xx" });
        Assert.False(unsafeRegex.Valid);
        Assert.Contains(unsafeRegex.Errors, e => e.Code == "UNSAFE_REGEX");

        Assert.Throws<ArgumentException>(() => fx.Service.Preview(new DecoderStudioPreviewRequest { Draft = KvDraft(), Sample = "" }));
    }

    // =========================================================================
    // Mutations: create / replace / override / delete
    // =========================================================================

    [Fact]
    public async Task Create_StoresPackAuditsAndLoadsIt()
    {
        StudioFixture fx = new(_tempDir);

        DecoderStudioMutationResult created = await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice");

        Assert.True(created.Succeeded);
        Assert.Equal(DecoderStudioService.AuditEventCreated, created.AuditEvent);
        Assert.Equal("user", created.Pack!.Origin);
        Assert.True(File.Exists(Path.Combine(fx.UserDir, "studio-test-kv.yml")));
        Assert.Contains(fx.Store.CurrentSnapshot.Packs, p => p.Id == "studio-test-kv" && p.Source.StartsWith("user/", StringComparison.Ordinal));

        TumLogEntry audit = Assert.Single(fx.Ledger.Entries);
        Assert.Equal(DecoderStudioService.AuditEventCreated, audit.EventName);
        Assert.Equal("alice", audit.UserId);
        Assert.Contains("studio-test-kv", audit.PayloadSanitized);
        Assert.Contains("sha256=", audit.PayloadSanitized);

        // The stored pack decodes through the live pipeline.
        ILogDecoderPipeline pipeline = LogDecoderPipeline.CreateDefault(fx.Store);
        var decoded = pipeline.Decode(KvSample);
        Assert.Equal("Pack:studio-test-kv", decoded.DecoderName);
    }

    [Fact]
    public async Task Create_RejectsDuplicatesAndBuiltInShadowingWithoutExplicitOverride()
    {
        StudioFixture fx = new(_tempDir);
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice");

        await Assert.ThrowsAsync<DecoderStudioConflictException>(() =>
            fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice"));

        DecoderStudioDraft shadow = KvDraft("fortigate-syslog");
        await Assert.ThrowsAsync<DecoderStudioConflictException>(() =>
            fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = shadow }, "alice"));
        Assert.Single(fx.Ledger.Entries);
    }

    [Fact]
    public async Task Override_ReplacesBuiltInInSnapshotOnly_AndDeleteRestoresIt()
    {
        string builtInRoot = Path.Combine(AppContext.BaseDirectory, DecoderPacksOptions.DefaultDirectory);
        string before = HashTree(builtInRoot);
        StudioFixture fx = new(_tempDir);

        DecoderStudioMutationResult overridden = await fx.Service.CreateAsync(
            new DecoderStudioSaveRequest { Draft = KvDraft("fortigate-syslog"), OverrideBuiltIn = true }, "alice");

        Assert.True(overridden.Succeeded);
        Assert.Equal(DecoderStudioService.AuditEventOverridden, overridden.AuditEvent);
        Assert.Equal("override", overridden.Pack!.Origin);
        Assert.StartsWith("user/", Assert.Single(fx.Store.CurrentSnapshot.Packs, p => p.Id == "fortigate-syslog").Source);
        Assert.Equal(before, HashTree(builtInRoot));
        Assert.Equal("fortigate", Assert.Single(fx.Store.BuiltInPacks, p => p.Id == "fortigate-syslog").LogSource.Product);

        // The original built-in text stays reachable for cloning.
        DecoderStudioPackDetail original = fx.Service.Get("fortigate-syslog", builtInOriginal: true);
        Assert.Equal("builtin", original.Pack.Origin);
        Assert.Contains("devname=", original.Yaml);
        Assert.Equal("studiotest", fx.Service.Get("fortigate-syslog", builtInOriginal: false).Draft!.LogSource.Product);

        DecoderStudioMutationResult deleted = await fx.Service.DeleteAsync("fortigate-syslog", "alice");
        Assert.True(deleted.Succeeded);
        Assert.Contains("built-in pack restored", deleted.AuditSummary);
        Assert.DoesNotContain("user/", Assert.Single(fx.Store.CurrentSnapshot.Packs, p => p.Id == "fortigate-syslog").Source);
        Assert.Equal(before, HashTree(builtInRoot));
        Assert.Equal(["DECODER.STUDIO.PACK_OVERRIDDEN", "DECODER.STUDIO.PACK_DELETED"], fx.Ledger.Entries.Select(e => e.EventName).ToArray());
    }

    [Fact]
    public async Task OverrideBuiltIn_CopiesBuiltInVerbatimAndRefusesUnknownOrDuplicate()
    {
        StudioFixture fx = new(_tempDir);

        DecoderStudioMutationResult result = await fx.Service.OverrideBuiltInAsync("cisco-asa-deny", "alice");

        Assert.True(result.Succeeded);
        Assert.Equal("override", result.Pack!.Origin);
        string builtInText = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, DecoderPacksOptions.DefaultDirectory, "firewall", "cisco-asa-deny.yml"));
        Assert.Equal(builtInText, File.ReadAllText(Path.Combine(fx.UserDir, "cisco-asa-deny.yml")));

        await Assert.ThrowsAsync<DecoderStudioConflictException>(() => fx.Service.OverrideBuiltInAsync("cisco-asa-deny", "alice"));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => fx.Service.OverrideBuiltInAsync("no-such-pack", "alice"));
    }

    [Fact]
    public async Task Replace_UpdatesOnlyExistingUserPackAndRequiresMatchingId()
    {
        StudioFixture fx = new(_tempDir);
        await Assert.ThrowsAsync<KeyNotFoundException>(() =>
            fx.Service.ReplaceAsync("studio-test-kv", new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice"));

        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice");

        DecoderStudioDraft changed = KvDraft();
        changed.Version = "2.0.0";
        DecoderStudioMutationResult replaced = await fx.Service.ReplaceAsync("studio-test-kv", new DecoderStudioSaveRequest { Draft = changed }, "alice");
        Assert.True(replaced.Succeeded);
        Assert.Equal(DecoderStudioService.AuditEventUpdated, replaced.AuditEvent);
        Assert.Equal("2.0.0", fx.Store.CurrentSnapshot.Packs.Single(p => p.Id == "studio-test-kv").Version);

        DecoderStudioMutationResult mismatch = await fx.Service.ReplaceAsync("studio-test-kv", new DecoderStudioSaveRequest { Draft = KvDraft("other-id") }, "alice");
        Assert.False(mismatch.Succeeded);
        Assert.Equal("ID_MISMATCH", mismatch.Errors[0].Code);
    }

    [Fact]
    public async Task Delete_BuiltInUnknownAndTraversalIdsAreRefused()
    {
        StudioFixture fx = new(_tempDir);
        string sentinel = Path.Combine(_tempDir, "sentinel.yml");
        Directory.CreateDirectory(_tempDir);
        File.WriteAllText(sentinel, "keep");

        await Assert.ThrowsAsync<DecoderStudioConflictException>(() => fx.Service.DeleteAsync("fortigate-syslog", "alice"));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => fx.Service.DeleteAsync("nope", "alice"));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => fx.Service.DeleteAsync("../sentinel", "alice"));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => fx.Service.DeleteAsync("..\\sentinel", "alice"));
        Assert.True(File.Exists(sentinel));
        Assert.Empty(fx.Ledger.Entries);
    }

    [Theory]
    [InlineData("../evil", false)]
    [InlineData("..\\evil", false)]
    [InlineData("a/b", false)]
    [InlineData("a..b", false)]
    [InlineData("ends-with-dot.", false)]
    [InlineData("CON", false)]
    [InlineData("nul.backup", false)]
    [InlineData("com1", false)]
    [InlineData("", false)]
    [InlineData("ok-pack_1.2", true)]
    [InlineData("a", true)]
    public void IsSafeFileId_BlocksTraversalAndReservedNames(string id, bool expected)
        => Assert.Equal(expected, DecoderStudioService.IsSafeFileId(id));

    [Fact]
    public void IsSafeFileId_EnforcesLengthBoundary()
    {
        Assert.True(DecoderStudioService.IsSafeFileId(new string('a', 64)));
        Assert.False(DecoderStudioService.IsSafeFileId(new string('a', 65)));
    }

    [Fact]
    public async Task Create_RejectsUnsafeFileIdThatThePackValidatorAccepts()
    {
        StudioFixture fx = new(_tempDir);
        DecoderStudioDraft draft = KvDraft("con");

        DecoderStudioMutationResult result = await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = draft }, "alice");

        Assert.False(result.Succeeded);
        Assert.Equal("INVALID_ID", result.Errors[0].Code);
        Assert.False(Directory.Exists(fx.UserDir) && Directory.GetFiles(fx.UserDir).Length > 0);
    }

    // =========================================================================
    // Audit fail-closed
    // =========================================================================

    [Fact]
    public async Task Create_FailsClosedAndLeavesNoFileWhenAuditAppendFails()
    {
        StudioFixture fx = new(_tempDir, failAudit: true);
        long generation = fx.Store.CurrentSnapshot.Generation;

        await Assert.ThrowsAsync<IOException>(() => fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice"));

        Assert.False(Directory.Exists(fx.UserDir) && Directory.GetFiles(fx.UserDir).Length > 0);
        Assert.Equal(generation, fx.Store.CurrentSnapshot.Generation);
        Assert.DoesNotContain(fx.Store.CurrentSnapshot.Packs, p => p.Id == "studio-test-kv");
    }

    [Fact]
    public async Task Replace_AndDelete_RestorePreviousBytesWhenAuditAppendFails()
    {
        StudioFixture fx = new(_tempDir);
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice");
        string path = Path.Combine(fx.UserDir, "studio-test-kv.yml");
        byte[] original = File.ReadAllBytes(path);

        fx.Ledger.FailAppends = true;
        DecoderStudioDraft changed = KvDraft();
        changed.Version = "9.9.9";
        await Assert.ThrowsAsync<IOException>(() => fx.Service.ReplaceAsync("studio-test-kv", new DecoderStudioSaveRequest { Draft = changed }, "alice"));
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Equal("1.0.0", fx.Store.CurrentSnapshot.Packs.Single(p => p.Id == "studio-test-kv").Version);

        await Assert.ThrowsAsync<IOException>(() => fx.Service.DeleteAsync("studio-test-kv", "alice"));
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Contains(fx.Store.CurrentSnapshot.Packs, p => p.Id == "studio-test-kv");
    }

    [Fact]
    public async Task Mutation_FailsClosedWhenNoAuditLedgerIsConfigured()
    {
        StudioFixture fx = new(_tempDir, withLedger: false);

        await Assert.ThrowsAsync<IOException>(() => fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice"));
        Assert.False(Directory.Exists(fx.UserDir) && Directory.GetFiles(fx.UserDir).Length > 0);
    }

    [Fact]
    public async Task Mutation_CancellationBeforeAuditRollsBackTheFile()
    {
        StudioFixture fx = new(_tempDir);
        using var cts = new CancellationTokenSource();
        fx.Ledger.OnAppend = () => cts.Cancel();
        fx.Ledger.ThrowCanceledAfterOnAppend = true;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice", cts.Token));

        Assert.False(Directory.Exists(fx.UserDir) && Directory.GetFiles(fx.UserDir).Length > 0);
    }

    // =========================================================================
    // Review hardening: reload coordination, rollback quarantine, directory overlap, file/id collisions
    // =========================================================================

    [Fact]
    public void Analyze_TsvWithLeadingEmptyColumn_PreservesColumnPositions()
    {
        DecoderSampleAnalysis analysis = DecoderSampleAnalyzer.Analyze("\ta\tb\tc");

        DecoderSampleCandidate tsv = Assert.Single(analysis.Candidates, c => c.Primitive == "delimited" && c.Parse.Delimiter == "\t");
        Assert.Equal(4, tsv.Parse.Headers!.Count);
        Assert.Contains(tsv.Fields, f => f.Key == "col_2" && f.Value == "a");
    }

    [Fact]
    public async Task Reload_DuringPendingAudit_DoesNotPublishUnauditedPackWhenAuditFails()
    {
        StudioFixture fx = new(_tempDir, failAudit: true);
        fx.Ledger.OnAppend = () => fx.Store.Reload();

        await Assert.ThrowsAsync<IOException>(() => fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice"));

        Assert.DoesNotContain(fx.Store.CurrentSnapshot.Packs, p => p.Id == "studio-test-kv");
        Assert.False(File.Exists(Path.Combine(fx.UserDir, "studio-test-kv.yml")));
    }

    [Fact]
    public async Task Reload_DuringPendingAudit_IsDeferredAndAppliedAfterSuccessfulCommit()
    {
        StudioFixture fx = new(_tempDir);
        long during = -1;
        fx.Ledger.OnAppend = () => during = fx.Store.Reload().Generation;
        long before = fx.Store.CurrentSnapshot.Generation;

        DecoderStudioMutationResult result = await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice");

        Assert.True(result.Succeeded);
        Assert.Equal(before, during);
        Assert.Contains(fx.Store.CurrentSnapshot.Packs, p => p.Id == "studio-test-kv");
    }

    [Fact]
    public async Task FailedRollback_BlocksReloadsAndFurtherMutationsWithRecoveryRequired()
    {
        StudioFixture fx = new(_tempDir);
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice");
        string path = Path.Combine(fx.UserDir, "studio-test-kv.yml");
        long generation = fx.Store.CurrentSnapshot.Generation;

        // Make the rollback impossible: the pack file is replaced by a directory while the audit append is pending.
        fx.Ledger.FailAppends = true;
        fx.Ledger.OnAppend = () =>
        {
            File.Delete(path);
            Directory.CreateDirectory(path);
        };
        DecoderStudioDraft changed = KvDraft();
        changed.Version = "9.9.9";

        await Assert.ThrowsAsync<DecoderStudioRecoveryRequiredException>(
            () => fx.Service.ReplaceAsync("studio-test-kv", new DecoderStudioSaveRequest { Draft = changed }, "alice"));

        Assert.True(fx.Store.ReloadsBlocked);
        Assert.Equal(generation, fx.Store.Reload().Generation);
        Assert.Equal("1.0.0", fx.Store.CurrentSnapshot.Packs.Single(p => p.Id == "studio-test-kv").Version);
        await Assert.ThrowsAsync<DecoderStudioRecoveryRequiredException>(
            () => fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft("other-pack") }, "alice"));
        await Assert.ThrowsAsync<DecoderStudioRecoveryRequiredException>(() => fx.Service.DeleteAsync("studio-test-kv", "alice"));
    }

    [Theory]
    [InlineData("builtin", "builtin")]
    [InlineData("builtin", "builtin/../builtin")]
    [InlineData("builtin", "builtin/nested")]
    [InlineData("builtin/nested", "builtin")]
    public async Task OverlappingBuiltInAndUserDirectories_DisableStudioWrites(string builtIn, string user)
    {
        string builtInDir = Path.Combine(_tempDir, builtIn);
        string userDir = Path.GetFullPath(Path.Combine(_tempDir, user));
        Directory.CreateDirectory(builtInDir);
        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, userDir);
        store.Reload();
        var service = new DecoderStudioService(
            store,
            new DecoderPackService(store),
            new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 }),
            new RecordingAuditLedger());

        Assert.Null(store.ResolvedUserDirectory);
        Assert.Contains(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
        await Assert.ThrowsAsync<IOException>(() => service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice"));
        Assert.Empty(Directory.GetFiles(builtInDir, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public void UserDirectoryAtVolumeRoot_OverlapsBuiltInDirectoryAndIsDisabled()
    {
        string builtInDir = Path.Combine(_tempDir, "builtin");
        Directory.CreateDirectory(builtInDir);
        string root = Path.GetPathRoot(Path.GetFullPath(builtInDir))!;
        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, root);
        store.Reload();

        Assert.Null(store.ResolvedUserDirectory);
        Assert.Contains(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
    }

    [Fact]
    public async Task SymlinkedUserDirectory_OverlapsBuiltInDirectory_AndDisablesStudioWrites()
    {
        string builtInDir = Path.Combine(_tempDir, "builtin-real");
        string linkUserDir = Path.Combine(_tempDir, "user-link");
        Directory.CreateDirectory(builtInDir);
        try
        {
            Directory.CreateSymbolicLink(linkUserDir, builtInDir);
        }
        catch (UnauthorizedAccessException)
        {
            return;
        }
        catch (IOException)
        {
            return;
        }

        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, linkUserDir);
        store.Reload();
        var service = new DecoderStudioService(
            store,
            new DecoderPackService(store),
            new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 }));

        Assert.Null(store.ResolvedUserDirectory);
        Assert.Contains(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
        await Assert.ThrowsAsync<IOException>(() =>
            service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice"));
    }

    [Fact]
    public async Task SymlinkedAncestorUserDirectory_OverlapsBuiltInDirectory_EvenWhenLeafAbsent()
    {
        string builtInDir = Path.Combine(_tempDir, "builtin-ancestor-real");
        string linkParent = Path.Combine(_tempDir, "ancestor-link");
        string absentChild = Path.Combine(linkParent, "nested-user");
        Directory.CreateDirectory(builtInDir);
        try
        {
            Directory.CreateSymbolicLink(linkParent, builtInDir);
        }
        catch (UnauthorizedAccessException)
        {
            return;
        }
        catch (IOException)
        {
            return;
        }

        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, absentChild);
        store.Reload();
        var service = new DecoderStudioService(
            store,
            new DecoderPackService(store),
            new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 }));

        Assert.Null(store.ResolvedUserDirectory);
        Assert.Contains(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
        await Assert.ThrowsAsync<IOException>(() =>
            service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice"));
    }

    [Fact]
    public void DisjointBuiltInAndUserDirectories_AllowUserDirectoryResolution()
    {
        string builtInDir = Path.Combine(_tempDir, "builtin-disjoint");
        string userDir = Path.Combine(_tempDir, "user-disjoint");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(userDir);

        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, userDir);
        store.Reload();

        Assert.NotNull(store.ResolvedUserDirectory);
        Assert.DoesNotContain(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
    }

    [Fact]
    public void Analyze_WithRetainedDelimitedParser_UsesTheLoadedHeaderNames()
    {
        StudioFixture fx = new(_tempDir);
        var retained = new DecoderStudioParseDraft
        {
            Primitive = "delimited",
            Delimiter = ",",
            Headers = ["receive_time", "src", "dst", "port", "action"]
        };

        DecoderStudioAnalyzeResponse generated = fx.Service.Analyze(new DecoderStudioAnalyzeRequest { Sample = CsvSample });
        DecoderStudioAnalyzeResponse response = fx.Service.Analyze(new DecoderStudioAnalyzeRequest { Sample = CsvSample, Parse = retained });

        Assert.Contains(generated.Candidates[generated.RecommendedIndex].Tokens, t => t.Key == "col_3");
        DecoderStudioCandidate only = Assert.Single(response.Candidates);
        Assert.Equal(0, response.RecommendedIndex);
        Assert.Equal(retained.Headers, only.Parse.Headers);
        Assert.Contains(only.Tokens, t => t.Key == "dst" && t.Value == "10.0.0.9");
        Assert.DoesNotContain(only.Tokens, t => t.Key.StartsWith("col_", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Export_DuringPendingAudit_WaitsAndServesRolledBackBytes()
    {
        StudioFixture fx = new(_tempDir);
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice");

        Task<string>? export = null;
        bool completedWhilePending = false;
        fx.Ledger.FailAppends = true;
        fx.Ledger.OnAppend = () =>
        {
            export = Task.Run(() => fx.Service.ExportYaml("studio-test-kv", false));
            completedWhilePending = export.Wait(TimeSpan.FromMilliseconds(500));
        };
        DecoderStudioDraft changed = KvDraft();
        changed.Version = "9.9.9";

        await Assert.ThrowsAsync<IOException>(
            () => fx.Service.ReplaceAsync("studio-test-kv", new DecoderStudioSaveRequest { Draft = changed }, "alice"));

        Assert.False(completedWhilePending);
        string yaml = await export!.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Contains("1.0.0", yaml);
        Assert.DoesNotContain("9.9.9", yaml);
    }

    [Fact]
    public async Task Get_AfterFailedRollback_IsRefusedAsRecoveryRequired()
    {
        StudioFixture fx = new(_tempDir);
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice");
        string path = Path.Combine(fx.UserDir, "studio-test-kv.yml");
        fx.Ledger.FailAppends = true;
        fx.Ledger.OnAppend = () =>
        {
            File.Delete(path);
            Directory.CreateDirectory(path);
        };
        DecoderStudioDraft changed = KvDraft();
        changed.Version = "9.9.9";
        await Assert.ThrowsAsync<DecoderStudioRecoveryRequiredException>(
            () => fx.Service.ReplaceAsync("studio-test-kv", new DecoderStudioSaveRequest { Draft = changed }, "alice"));

        Assert.Throws<DecoderStudioRecoveryRequiredException>(() => fx.Service.Get("studio-test-kv", false));
        Assert.Throws<DecoderStudioRecoveryRequiredException>(() => fx.Service.ExportYaml("studio-test-kv", false));
    }

    [Fact]
    public async Task Delete_RefusesWhenOnDiskFileBelongsToADifferentPackId()
    {
        StudioFixture fx = new(_tempDir);
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft("other-pack") }, "alice");
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice");
        string path = Path.Combine(fx.UserDir, "studio-test-kv.yml");
        byte[] foreign = File.ReadAllBytes(Path.Combine(fx.UserDir, "other-pack.yml"));
        File.WriteAllBytes(path, foreign);
        int auditsBefore = fx.Ledger.Entries.Count;

        await Assert.ThrowsAsync<DecoderStudioConflictException>(() => fx.Service.DeleteAsync("studio-test-kv", "alice"));

        Assert.True(File.Exists(path));
        Assert.Equal(foreign, File.ReadAllBytes(path));
        Assert.Equal(auditsBefore, fx.Ledger.Entries.Count);
    }

    [Fact]
    public void IsConfirmedAbsent_OnlyAcceptsExplicitNotFound()
    {
        Directory.CreateDirectory(_tempDir);
        string present = Path.Combine(_tempDir, "present.yml");
        File.WriteAllText(present, "x");

        Assert.True(DecoderStudioService.IsConfirmedAbsent(Path.Combine(_tempDir, "absent.yml")));
        Assert.True(DecoderStudioService.IsConfirmedAbsent(Path.Combine(_tempDir, "no-such-dir", "absent.yml")));
        Assert.False(DecoderStudioService.IsConfirmedAbsent(present));
    }

    [Fact]
    public async Task Create_DoesNotOverwriteFileThatBelongsToADifferentPackId()
    {
        StudioFixture fx = new(_tempDir);
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft("bar") }, "alice");
        string misnamed = Path.Combine(fx.UserDir, "foo.yml");
        File.Move(Path.Combine(fx.UserDir, "bar.yml"), misnamed);
        fx.Store.Reload();
        byte[] original = File.ReadAllBytes(misnamed);
        Assert.Contains(fx.Store.CurrentSnapshot.Packs, p => p.Id == "bar");

        await Assert.ThrowsAsync<DecoderStudioConflictException>(
            () => fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft("foo") }, "alice"));

        Assert.Equal(original, File.ReadAllBytes(misnamed));
        Assert.Contains(fx.Store.CurrentSnapshot.Packs, p => p.Id == "bar");
    }

    [Fact]
    public async Task Replace_RejectsWhenStoredFileNoLongerBelongsToTheRequestedId()
    {
        StudioFixture fx = new(_tempDir);
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft("bar") }, "alice");
        string path = Path.Combine(fx.UserDir, "bar.yml");
        string foreign = File.ReadAllText(path).Replace("bar", "baz", StringComparison.Ordinal);
        File.WriteAllText(path, foreign);

        await Assert.ThrowsAsync<DecoderStudioConflictException>(
            () => fx.Service.ReplaceAsync("bar", new DecoderStudioSaveRequest { Draft = KvDraft("bar") }, "alice"));

        Assert.Equal(foreign, File.ReadAllText(path));
    }

    // =========================================================================
    // Import
    // =========================================================================

    [Fact]
    public async Task Import_AcceptsYamlAndJsonAndStoresCanonicalYaml()
    {
        StudioFixture fx = new(_tempDir);
        string yaml = KvPackYaml("imported-yaml", "ACME");
        DecoderStudioMutationResult fromYaml = await fx.Service.ImportAsync(new DecoderStudioSaveRequest { PackText = yaml }, "alice");
        Assert.True(fromYaml.Succeeded);
        Assert.Equal(DecoderStudioService.AuditEventImported, fromYaml.AuditEvent);
        Assert.Equal(yaml, File.ReadAllText(Path.Combine(fx.UserDir, "imported-yaml.yml")));

        string json = """
            {"id":"imported-json","version":"1","vendor":"v","logsource":{"product":"studiotest","service":"edgefw"},
             "match":{"literals":["ACME"]},"parse":{"primitive":"kv"},"mappings":{"client_ip":"src"}}
            """;
        DecoderStudioMutationResult fromJson = await fx.Service.ImportAsync(new DecoderStudioSaveRequest { PackText = json }, "alice");
        Assert.True(fromJson.Succeeded);
        string stored = File.ReadAllText(Path.Combine(fx.UserDir, "imported-json.yml"));
        Assert.True(!stored.Contains('{'), stored);
        Assert.Contains("id: 'imported-json'", stored);
        Assert.False(File.Exists(Path.Combine(fx.UserDir, "imported-json.json")));

        // Re-importing needs an explicit replace.
        await Assert.ThrowsAsync<DecoderStudioConflictException>(() =>
            fx.Service.ImportAsync(new DecoderStudioSaveRequest { PackText = yaml }, "alice"));
        DecoderStudioMutationResult replaced = await fx.Service.ImportAsync(
            new DecoderStudioSaveRequest { PackText = yaml, ReplaceExisting = true }, "alice");
        Assert.True(replaced.Succeeded);
    }

    [Theory]
    [InlineData("backreference", "pattern: '(?<a>x)\\k<a>'", "UNSAFE_REGEX")]
    [InlineData("lookahead", "pattern: '(?<a>x)(?=y)'", "UNSAFE_REGEX")]
    [InlineData("nogroup", "pattern: 'abc'", null)]
    [InlineData("slowtimeout", "pattern: '(?<a>x)'\n  timeout_ms: 5000", null)]
    public async Task Import_RejectsUnsafeOrInvalidRegexPacks(string name, string parseLines, string? expectedCode)
    {
        StudioFixture fx = new(_tempDir);
        string text = $"""
            id: imp-{name}
            version: "1"
            vendor: v
            logsource:
              product: studiotest
              service: edgefw
            match:
              literals:
                - "x"
            parse:
              primitive: regex
              {parseLines}
            """;

        DecoderStudioMutationResult result = await fx.Service.ImportAsync(new DecoderStudioSaveRequest { PackText = text }, "alice");

        Assert.False(result.Succeeded);
        Assert.NotEmpty(result.Errors);
        if (expectedCode is not null)
        {
            Assert.Contains(result.Errors, e => e.Code == expectedCode);
        }

        Assert.Empty(fx.Ledger.Entries);
        Assert.False(Directory.Exists(fx.UserDir) && Directory.GetFiles(fx.UserDir).Length > 0);
    }

    [Fact]
    public async Task Import_RejectsOversizeBadYamlAndUnknownFields()
    {
        StudioFixture fx = new(_tempDir);

        string oversize = KvPackYaml("big", "ACME") + "\n# " + new string('x', DecoderPackLimits.MaxPackFileBytes);
        DecoderStudioMutationResult big = await fx.Service.ImportAsync(new DecoderStudioSaveRequest { PackText = oversize }, "alice");
        Assert.False(big.Succeeded);
        Assert.Equal("FILE_TOO_LARGE", big.Errors[0].Code);

        string exactlyAtLimit = KvPackYaml("limit", "ACME");
        exactlyAtLimit += "\n# " + new string('x', DecoderPackLimits.MaxPackFileBytes - Encoding.UTF8.GetByteCount(exactlyAtLimit) - 3);
        Assert.Equal(DecoderPackLimits.MaxPackFileBytes, Encoding.UTF8.GetByteCount(exactlyAtLimit));
        Assert.True((await fx.Service.ImportAsync(new DecoderStudioSaveRequest { PackText = exactlyAtLimit }, "alice")).Succeeded);

        DecoderStudioMutationResult tab = await fx.Service.ImportAsync(
            new DecoderStudioSaveRequest { PackText = "id: x\nlogsource:\n\tproduct: p" }, "alice");
        Assert.False(tab.Succeeded);
        Assert.Equal("INVALID_YAML", tab.Errors[0].Code);

        DecoderStudioMutationResult unknown = await fx.Service.ImportAsync(
            new DecoderStudioSaveRequest { PackText = KvPackYaml("unk", "ACME") + "\nexec: calc.exe" }, "alice");
        Assert.False(unknown.Succeeded);
        Assert.Contains(unknown.Errors, e => e.Code == "UNKNOWN_FIELD");

        DecoderStudioMutationResult badJson = await fx.Service.ImportAsync(new DecoderStudioSaveRequest { PackText = "{\"id\": " }, "alice");
        Assert.False(badJson.Succeeded);

        DecoderStudioMutationResult neither = await fx.Service.ImportAsync(new DecoderStudioSaveRequest(), "alice");
        Assert.Equal("INVALID_REQUEST", neither.Errors[0].Code);

        Assert.Single(fx.Ledger.Entries); // only the at-limit import
    }


    // =========================================================================
    // Follow-ups: directory aliases, analyzer parity, read ordering, rollback, reload outcome
    // =========================================================================

    [DirectoryLinkFact]
    public void UserDirectoryThatIsALinkToTheBuiltInDirectory_OverlapsAndIsDisabled()
    {
        string builtInDir = Path.Combine(_tempDir, "builtin");
        string alias = Path.Combine(_tempDir, "alias");
        Directory.CreateDirectory(builtInDir);
        StudioDirectoryLinks.Create(alias, builtInDir);

        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, alias);
        store.Reload();

        Assert.Null(store.ResolvedUserDirectory);
        Assert.Contains(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
    }

    [DirectoryLinkFact]
    public void UserDirectoryInsideTheBuiltInDirectoryThroughALink_Overlaps()
    {
        string builtInDir = Path.Combine(_tempDir, "builtin");
        string inside = Path.Combine(builtInDir, "inside");
        string alias = Path.Combine(_tempDir, "alias");
        Directory.CreateDirectory(inside);
        StudioDirectoryLinks.Create(alias, inside);

        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, Path.Combine(alias, "packs"));
        store.Reload();

        Assert.Null(store.ResolvedUserDirectory);
        Assert.Contains(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
    }

    [DirectoryLinkFact]
    public void BuiltInDirectoryReachedThroughALink_OverlapsTheRealUserDirectory()
    {
        string real = Path.Combine(_tempDir, "real");
        string alias = Path.Combine(_tempDir, "alias");
        Directory.CreateDirectory(real);
        StudioDirectoryLinks.Create(alias, real);

        // The built-in side is the alias, the user side is the real directory: the string paths share no prefix.
        var store = new DecoderPackStore(alias, AppContext.BaseDirectory, real);
        store.Reload();

        Assert.Null(store.ResolvedUserDirectory);
        Assert.Contains(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
    }

    [DirectoryLinkFact]
    public void UserDirectoryLinkedToAnUnrelatedDirectory_StaysEnabled()
    {
        string builtInDir = Path.Combine(_tempDir, "builtin");
        string elsewhere = Path.Combine(_tempDir, "elsewhere");
        string alias = Path.Combine(_tempDir, "alias");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(elsewhere);
        StudioDirectoryLinks.Create(alias, elsewhere);

        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, alias);
        store.Reload();

        Assert.NotNull(store.ResolvedUserDirectory);
        Assert.DoesNotContain(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
    }

    [DirectorySymlinkFact]
    public void UserDirectoryWhoseLinksCannotBeResolved_FailsClosed()
    {
        string builtInDir = Path.Combine(_tempDir, "builtin");
        Directory.CreateDirectory(builtInDir);
        string a = Path.Combine(_tempDir, "loop-a");
        string b = Path.Combine(_tempDir, "loop-b");
        Directory.CreateSymbolicLink(a, b);
        Directory.CreateSymbolicLink(b, a);

        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, a);
        store.Reload();

        Assert.Null(store.ResolvedUserDirectory);
        Assert.Contains(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
    }

    [DirectorySymlinkFact]
    public void RelativeLinkTargetWithDotDotThroughAnotherLink_ResolvesAgainstTheRealDirectory_AndOverlaps()
    {
        // L -> S/../builtin and S -> elsewhere/deep: the OS resolves L to elsewhere/builtin, not to <root>/builtin.
        string root = Path.Combine(_tempDir, "r");
        string builtInDir = Path.Combine(root, "elsewhere", "builtin");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(Path.Combine(root, "elsewhere", "deep"));
        Directory.CreateSymbolicLink(Path.Combine(root, "S"), Path.Combine(root, "elsewhere", "deep"));
        Directory.CreateSymbolicLink(Path.Combine(root, "L"), Path.Combine("S", "..", "builtin"));

        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, Path.Combine(root, "L", "child"));
        store.Reload();

        Assert.Null(store.ResolvedUserDirectory);
        Assert.Contains(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
    }

    private static Func<string, string?> FakeLinks(Dictionary<string, string> links, Action? onLookup = null) =>
        path =>
        {
            onLookup?.Invoke();
            return links.TryGetValue(path, out string? target) ? target : null;
        };

    [Fact]
    public void ResolveLinkedPath_RootRelativeTargetOnExtendedUncParent_KeepsTheSeparatorAfterTheShare()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // Extended UNC volumes only exist on Windows.
        }

        // The share root has no trailing separator, so a plain concatenation would yield "...\\sharebuiltin".
        var links = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"\\?\UNC\server\share\L"] = @"\builtin",
        };

        string resolved = DecoderPackStore.ResolveLinkedPath(@"\\?\UNC\server\share\L\child", FakeLinks(links), 16);

        Assert.Equal(@"\\?\UNC\server\share\builtin\child", resolved, ignoreCase: true);
    }

    private static string StudioSeamRoot => OperatingSystem.IsWindows() ? @"C:\" : "/";

    [Fact]
    public void ExpandShortNames_RewritesExistingShortComponentsAndKeepsTheRest()
    {
        string root = Path.Combine(StudioSeamRoot, "x");
        var longNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [Path.Combine(root, "DECODE~1")] = "decoder-packs",
            [Path.Combine(root, "decoder-packs", "SUB~1")] = "sub-directory",
        };
        var seen = new List<string>();

        string expanded = DecoderPackStore.ExpandShortNames(
            Path.Combine(root, "DECODE~1", "SUB~1", "NEW~1", "plain", "TAIL~1"),
            (parent, name) =>
            {
                seen.Add(name);
                return longNames.TryGetValue(Path.Combine(parent, name), out string? longName) ? longName : null;
            });

        // NEW~1 does not exist, so it and everything after it stay as written and are not looked up again.
        Assert.Equal(Path.Combine(root, "decoder-packs", "sub-directory", "NEW~1", "plain", "TAIL~1"), expanded);
        Assert.Equal(ExpectedShortNameLookups, seen);
    }

    private static readonly string[] ExpectedShortNameLookups = { "DECODE~1", "SUB~1", "NEW~1" };

    private static DecoderPackStore.LongPathLookup ScriptedLookup(Func<int, (uint Length, int Error, string Text)> step, List<int>? bufferSizes = null)
    {
        int call = 0;
        return (string path, char[] buffer, out int error) =>
        {
            bufferSizes?.Add(buffer.Length);
            (uint length, int err, string text) = step(call++);
            error = err;
            if (length != 0 && length < buffer.Length)
            {
                text.CopyTo(0, buffer, 0, text.Length);
            }

            return length;
        };
    }

    [Fact]
    public void FindLongName_ResultFitsTheBuffer_ReturnsTheLastComponentOfTheLongPath()
    {
        string longPath = Path.Combine(StudioSeamRoot, "x", "decoder-packs");

        string? name = DecoderPackStore.FindLongName(
            Path.Combine(StudioSeamRoot, "x"),
            "DECODE~1",
            ScriptedLookup(_ => ((uint)longPath.Length, 0, longPath)));

        Assert.Equal("decoder-packs", name);
    }

    [Fact]
    public void FindLongName_ResultLargerThanTheBuffer_RetriesWithTheReportedLength()
    {
        string longPath = Path.Combine(StudioSeamRoot, "x", new string('d', 200));
        var sizes = new List<int>();

        string? name = DecoderPackStore.FindLongName(
            Path.Combine(StudioSeamRoot, "x"),
            "DECODE~1",
            ScriptedLookup(call => call == 0 ? ((uint)longPath.Length + 1, 0, string.Empty) : ((uint)longPath.Length, 0, longPath), sizes));

        Assert.Equal(new string('d', 200), name);
        Assert.Equal(2, sizes.Count);
        Assert.True(sizes[1] > sizes[0]);
        Assert.Equal(longPath.Length + 2, sizes[1]);
    }

    [Fact]
    public void FindLongName_ResultExactlyFillingTheBuffer_IsTreatedAsTooSmallAndRetried()
    {
        // A length equal to the buffer size means "required size including the terminator", not "written".
        string parent = Path.Combine(StudioSeamRoot, "x");
        int firstSize = Path.Join(parent, "DECODE~1").Length + 32;
        string longPath = Path.Combine(parent, "abc");
        var sizes = new List<int>();

        string? name = DecoderPackStore.FindLongName(
            parent,
            "DECODE~1",
            ScriptedLookup(call => call == 0 ? ((uint)firstSize, 0, string.Empty) : ((uint)longPath.Length, 0, longPath), sizes));

        Assert.Equal("abc", name);
        Assert.Equal(new[] { firstSize, firstSize + 1 }, sizes);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    public void FindLongName_FileOrPathNotFound_ReturnsNull(int error)
    {
        Assert.Null(DecoderPackStore.FindLongName(
            Path.Combine(StudioSeamRoot, "x"),
            "GONE~1",
            ScriptedLookup(_ => (0u, error, string.Empty))));
    }

    [Theory]
    [InlineData(5)]
    [InlineData(1)]
    [InlineData(123)]
    public void FindLongName_AnyOtherFailure_Throws(int error)
    {
        var ex = Assert.Throws<IOException>(() => DecoderPackStore.FindLongName(
            Path.Combine(StudioSeamRoot, "x"),
            "LOCKED~1",
            ScriptedLookup(_ => (0u, error, string.Empty))));

        Assert.Equal(error, ex.HResult);
    }

    [Fact]
    public void CheckLinkTarget_ReadableTarget_IsReturnedOnEveryPlatform()
    {
        Assert.Equal("t", DecoderPackStore.CheckLinkTarget("t", isWindows: false));
        Assert.Equal("t", DecoderPackStore.CheckLinkTarget("t", isWindows: true));
    }

    [Fact]
    public void CheckLinkTarget_MissingTarget_IsNotALinkOnWindowsButFailsClosedOnUnix()
    {
        Assert.Null(DecoderPackStore.CheckLinkTarget(null, isWindows: true));
        Assert.Throws<IOException>(() => DecoderPackStore.CheckLinkTarget(null, isWindows: false));
    }

    [Fact]
    public void QualifyLinkTarget_RelativeTarget_IsCombinedWithTheResolvedParent()
    {
        string parent = Path.Combine(StudioSeamRoot, "r");

        Assert.Equal(Path.Combine(parent, "sub", "x"), DecoderPackStore.QualifyLinkTarget(parent, Path.Combine("sub", "x")));
    }

    [Fact]
    public void QualifyLinkTarget_AbsoluteTarget_IsKeptOnTheSameRoot()
    {
        string parent = Path.Combine(StudioSeamRoot, "r");
        string target = Path.Combine(StudioSeamRoot, "elsewhere", "builtin");

        Assert.Equal(target, DecoderPackStore.QualifyLinkTarget(parent, target));
    }

    [Fact]
    public void QualifyLinkTarget_SingleSeparatorTarget_TakesTheVolumeOfTheParent()
    {
        string root = StudioSeamRoot;

        Assert.Equal(Path.Combine(root, "builtin"), DecoderPackStore.QualifyLinkTarget(Path.Combine(root, "r"), Path.DirectorySeparatorChar + "builtin"));
        Assert.Equal(root, DecoderPackStore.QualifyLinkTarget(Path.Combine(root, "r"), Path.DirectorySeparatorChar.ToString()));
    }

    [Fact]
    public void QualifyLinkTarget_DoubleSeparatorTarget_IsLeftAsWritten()
    {
        string target = new string(Path.DirectorySeparatorChar, 2) + "server" + Path.DirectorySeparatorChar + "share";

        Assert.Equal(target, DecoderPackStore.QualifyLinkTarget(Path.Combine(StudioSeamRoot, "r"), target));
    }

    [Fact]
    public void ResolveLinkedPath_DotDotAtTheRoot_StaysAtTheRoot()
    {
        string resolved = DecoderPackStore.ResolveLinkedPath(
            Path.Combine(StudioSeamRoot, "..", "..", "x", ".", "y"),
            _ => null,
            16);

        Assert.Equal(Path.Combine(StudioSeamRoot, "x", "y"), resolved);
    }

    [Fact]
    public void ResolveLinkedPath_LinkWithAbsoluteTarget_JumpsToThatTarget()
    {
        string root = StudioSeamRoot;
        var links = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [Path.Combine(root, "r", "L")] = Path.Combine(root, "elsewhere"),
        };

        string resolved = DecoderPackStore.ResolveLinkedPath(Path.Combine(root, "r", "L", "child"), FakeLinks(links), 16);

        Assert.Equal(Path.Combine(root, "elsewhere", "child"), resolved);
    }

    [Fact]
    public void ResolveLinkedPath_ExactlyAsManyLinksAsTheBudget_ResolvesAndOneMoreThrows()
    {
        string root = Path.Combine(StudioSeamRoot, "b");
        var links = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [Path.Combine(root, "A")] = "B",
            [Path.Combine(root, "B")] = "C",
        };

        Assert.Equal(Path.Combine(root, "C"), DecoderPackStore.ResolveLinkedPath(Path.Combine(root, "A"), FakeLinks(links), 2));
        Assert.Throws<IOException>(() => DecoderPackStore.ResolveLinkedPath(Path.Combine(root, "A"), FakeLinks(links), 1));
    }

    [Fact]
    public void ExpandShortNames_PathWithoutShortNames_IsNeverLookedUp()
    {
        string path = Path.Combine(StudioSeamRoot, "x", "decoder-packs");

        string expanded = DecoderPackStore.ExpandShortNames(path, (_, _) => throw new InvalidOperationException("must not be called"));

        Assert.Equal(path, expanded);
    }

    [Fact]
    public void ExpandShortNames_ExistingComponentThatCannotBeInspected_Propagates()
    {
        Assert.Throws<UnauthorizedAccessException>(() => DecoderPackStore.ExpandShortNames(
            Path.Combine(StudioSeamRoot, "x", "DECODE~1"),
            (_, _) => throw new UnauthorizedAccessException()));
    }

    [ShortNameLinkFact]
    public void LinkTargetWrittenAs83ShortName_OverlapsTheBuiltInDirectory()
    {
        string root = Path.Combine(_tempDir, "r83");
        string builtInDir = Path.Combine(root, "decoder-packs-long-name");
        Directory.CreateDirectory(builtInDir);
        string shortName = Path.GetFileName(ShortNameLinkFactAttribute.GetShortPath(builtInDir));
        Assert.Contains('~', shortName);

        // alias -> <8.3 short name of the built-in directory> (a junction keeps the target as written): the raw target is joined as written, so only expanding it
        // to the long name lets the overlap check see that alias\child is inside the built-in directory.
        StudioDirectoryLinks.Create(Path.Combine(root, "alias"), Path.Combine(root, shortName));

        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, Path.Combine(root, "alias", "child"));
        store.Reload();

        Assert.Null(store.ResolvedUserDirectory);
        Assert.Contains(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
    }

    [Fact]
    public void ResolveLinkedPath_DotDotAtAVolumeRoot_StaysOnThatVolume()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // Drive letters only exist on Windows; a single-rooted filesystem cannot show the wrong-volume fallback.
        }

        // L -> S\..\builtin and S -> D:\ : '..' at D:\ is D:\ itself, so L\child is D:\builtin\child, not C:\builtin\child.
        var links = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"C:\r\L"] = @"S\..\builtin",
            [@"C:\r\S"] = @"D:\",
        };

        string resolved = DecoderPackStore.ResolveLinkedPath(@"C:\r\L\child", FakeLinks(links), 16);

        Assert.Equal(@"D:\builtin\child", resolved, ignoreCase: true);
    }

    [Fact]
    public void ResolveLinkedPath_RootRelativeTarget_ResolvesOnTheVolumeOfTheLinkParent()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // A rooted path without a volume only exists on Windows.
        }

        // The link lives on D:\ and names \builtin: that is D:\builtin, not a path on whichever volume the process started on.
        var links = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"D:\r\L"] = @"\builtin",
        };

        string resolved = DecoderPackStore.ResolveLinkedPath(@"D:\r\L\child", FakeLinks(links), 16);

        Assert.Equal(@"D:\builtin\child", resolved, ignoreCase: true);
    }

    [Fact]
    public void ResolveLinkedPath_RootRelativeTargetThroughDotDot_StaysOnTheParentVolume()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var links = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"D:\r\L"] = @"\a\..\builtin",
        };

        string resolved = DecoderPackStore.ResolveLinkedPath(@"D:\r\L\child", FakeLinks(links), 16);

        Assert.Equal(@"D:\builtin\child", resolved, ignoreCase: true);
    }

    [Fact]
    public void ResolveLinkedPath_DoublingLinkChain_StopsWithinTheHopBudget()
    {
        // A0 -> real and Ai -> A(i-1)/../A(i-1): every level resolves the previous one twice, so unbounded work is 2^n.
        string root = Path.Combine(Path.GetTempPath(), "chain-root");
        var links = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [Path.Combine(root, "A0")] = "real",
        };
        for (int i = 1; i <= 14; i++)
        {
            links[Path.Combine(root, "A" + i)] = Path.Combine("A" + (i - 1), "..", "A" + (i - 1));
        }

        int lookups = 0;
        Func<string, string?> lookup = FakeLinks(links, () => lookups++);

        Assert.Throws<IOException>(() => DecoderPackStore.ResolveLinkedPath(Path.Combine(root, "A14"), lookup, 64));
        Assert.True(lookups < 1000, $"link resolution did {lookups} lookups; the budget must bound the work");
    }

    [Fact]
    public void ResolveLinkedPath_ShortChainWithinTheHopBudget_Resolves()
    {
        string root = Path.Combine(Path.GetTempPath(), "chain-root");
        var links = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [Path.Combine(root, "A0")] = "real",
            [Path.Combine(root, "A1")] = Path.Combine("A0", "..", "A0"),
            [Path.Combine(root, "A2")] = Path.Combine("A1", "..", "A1"),
        };

        string resolved = DecoderPackStore.ResolveLinkedPath(Path.Combine(root, "A2"), FakeLinks(links), 64);

        Assert.Equal(Path.Combine(root, "real"), resolved);
    }

    [Fact]
    public void ResolveLinkedPath_ComponentThatCannotBeInspected_PropagatesInsteadOfBeingTreatedAsNotALink()
    {
        string root = Path.Combine(Path.GetTempPath(), "chain-root");
        string locked = Path.Combine(root, "locked");
        Func<string, string?> lookup = path =>
            path == locked ? throw new UnauthorizedAccessException("denied") : null;

        Assert.Throws<UnauthorizedAccessException>(() =>
            DecoderPackStore.ResolveLinkedPath(Path.Combine(locked, "alias"), lookup, 16));
    }

    [Fact]
    public void ReadLinkTarget_MissingDirectoryAndPlainDirectoryAndFile_AreNotLinks()
    {
        string dir = Path.Combine(_tempDir, "plain");
        Directory.CreateDirectory(dir);
        string file = Path.Combine(dir, "f.txt");
        File.WriteAllText(file, "x");

        Assert.Null(DecoderPackStore.ReadLinkTarget(Path.Combine(_tempDir, "missing", "deeper")));
        Assert.Null(DecoderPackStore.ReadLinkTarget(dir));
        Assert.Null(DecoderPackStore.ReadLinkTarget(file));
    }

    [Fact]
    public void ReadLinkTarget_UnreadableParentOnUnix_FailsInsteadOfReportingNotALink()
    {
        if (OperatingSystem.IsWindows() || Environment.UserName == "root")
        {
            return; // Needs POSIX permissions and a non-root user.
        }

        string locked = Path.Combine(_tempDir, "locked");
        Directory.CreateDirectory(Path.Combine(locked, "inner"));
        File.SetUnixFileMode(locked, UnixFileMode.None);
        try
        {
            Assert.ThrowsAny<Exception>(() => DecoderPackStore.ReadLinkTarget(Path.Combine(locked, "inner")));
        }
        finally
        {
            File.SetUnixFileMode(locked, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    [DirectorySymlinkFact]
    public void UserDirectoryBehindADoublingLinkChain_FailsClosedQuickly()
    {
        string builtInDir = Path.Combine(_tempDir, "builtin");
        string root = Path.Combine(_tempDir, "chain");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(Path.Combine(root, "real"));
        Directory.CreateSymbolicLink(Path.Combine(root, "A0"), "real");
        for (int i = 1; i <= 14; i++)
        {
            Directory.CreateSymbolicLink(Path.Combine(root, "A" + i), Path.Combine("A" + (i - 1), "..", "A" + (i - 1)));
        }

        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, Path.Combine(root, "A14"));
        var watch = System.Diagnostics.Stopwatch.StartNew();
        store.Reload();
        string? resolved = store.ResolvedUserDirectory;
        watch.Stop();

        Assert.Null(resolved);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), $"resolution took {watch.Elapsed}");
    }

    [Fact]
    public void SiblingDirectoriesSharingANamePrefix_DoNotOverlap()
    {
        string builtInDir = Path.Combine(_tempDir, "builtin");
        string sibling = Path.Combine(_tempDir, "builtin-extra");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(sibling);

        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, sibling);
        store.Reload();

        Assert.NotNull(store.ResolvedUserDirectory);
        Assert.DoesNotContain(store.CurrentSnapshot.Errors, e => e.Code == "DIRECTORY_OVERLAP");
    }

    [Fact]
    public void Analyze_RetainedParserWithControlCharacterDelimiter_MatchesProductionDecoding()
    {
        // U+001F (unit separator) is accepted by the production compiler but cannot be written to pack YAML.
        var parse = new DecoderPackParseDefinition
        {
            Primitive = "delimited",
            Delimiter = "\u001f",
            Headers = ["first", "second", "third"]
        };

        DecoderSampleAnalysis analysis = DecoderSampleAnalyzer.AnalyzeWithParser("a\u001fb\u001fc", parse);

        DecoderSampleCandidate only = Assert.Single(analysis.Candidates);
        Assert.True(only.Detected);
        Assert.Equal(0, analysis.RecommendedIndex);
        Assert.Contains(only.Fields, f => f.Key == "second" && f.Value == "b");
        Assert.Equal(3, only.Fields.Count);

        // Same parser through the comma delimiter still works (control).
        var comma = new DecoderPackParseDefinition { Primitive = "delimited", Delimiter = ",", Headers = ["first", "second", "third"] };
        Assert.True(Assert.Single(DecoderSampleAnalyzer.AnalyzeWithParser("a,b,c", comma).Candidates).Detected);
    }

    [Fact]
    public void Analyze_RetainedParserTheCompilerRejects_IsReportedUndetectedNotThrown()
    {
        var parse = new DecoderPackParseDefinition { Primitive = "delimited", Delimiter = "\n", Headers = ["a", "b", "c"] };

        DecoderSampleCandidate only = Assert.Single(DecoderSampleAnalyzer.AnalyzeWithParser("a,b,c", parse).Candidates);

        Assert.False(only.Detected);
        Assert.Equal(-1, DecoderSampleAnalyzer.AnalyzeWithParser("a,b,c", parse).RecommendedIndex);
    }

    [Fact]
    public async Task Get_WaitingBehindADeleteOfAnOverride_ReturnsTheRestoredBuiltInPack()
    {
        StudioFixture fx = new(_tempDir);
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft("fortigate-syslog"), OverrideBuiltIn = true }, "alice");

        Task<DecoderStudioPackDetail>? read = null;
        fx.Ledger.OnAppend = () =>
        {
            read = Task.Run(() => fx.Service.Get("fortigate-syslog", false));
            Thread.Sleep(300);
        };

        await fx.Service.DeleteAsync("fortigate-syslog", "alice");

        DecoderStudioPackDetail detail = await read!.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal("builtin", detail.Pack.Origin);
        Assert.Contains("product: fortigate", detail.Yaml);
    }

    [Fact]
    public async Task Get_WaitingBehindAReplace_ReturnsMetadataAndDraftOfTheSameVersion()
    {
        StudioFixture fx = new(_tempDir);
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice");

        Task<DecoderStudioPackDetail>? read = null;
        fx.Ledger.OnAppend = () =>
        {
            read = Task.Run(() => fx.Service.Get("studio-test-kv", false));
            Thread.Sleep(300);
        };
        DecoderStudioDraft changed = KvDraft();
        changed.Version = "9.9.9";

        await fx.Service.ReplaceAsync("studio-test-kv", new DecoderStudioSaveRequest { Draft = changed }, "alice");

        DecoderStudioPackDetail detail = await read!.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal("9.9.9", detail.Pack.Version);
        Assert.Equal("9.9.9", detail.Draft!.Version);
    }

    [Fact]
    public async Task BuiltInPackUnderADirectoryNamedUser_IsStillBuiltInAndNeverReadsOrDeletesUserFiles()
    {
        string builtInDir = Path.Combine(_tempDir, "builtin");
        string userDir = Path.Combine(_tempDir, "userpacks");
        Directory.CreateDirectory(Path.Combine(builtInDir, "user"));
        Directory.CreateDirectory(userDir);
        File.WriteAllText(Path.Combine(builtInDir, "user", "nested.yml"), KvPackYaml("nested-builtin", "BUILTIN="));
        File.WriteAllText(Path.Combine(userDir, "nested.yml"), KvPackYaml("same-path-user", "USER="));
        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, userDir);
        store.Reload();
        var ledger = new RecordingAuditLedger();
        var service = new DecoderStudioService(
            store,
            new DecoderPackService(store),
            new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 }),
            ledger);

        CompiledDecoderPack builtIn = Assert.Single(store.BuiltInPacks);
        Assert.StartsWith("user/", builtIn.Source);
        Assert.False(store.IsUserPack(builtIn));
        Assert.True(store.IsUserPack(Assert.Single(store.CurrentSnapshot.Packs, p => p.Id == "same-path-user")));

        DecoderStudioPackEntry entry = Assert.Single(service.List().Packs, p => p.Id == "nested-builtin");
        Assert.Equal("builtin", entry.Origin);
        Assert.False(entry.Deletable);
        Assert.Contains("nested-builtin", service.ExportYaml("nested-builtin", builtInOriginal: true));
        Assert.DoesNotContain("same-path-user", service.ExportYaml("nested-builtin", builtInOriginal: true));
        Assert.Contains("nested-builtin", service.ExportYaml("nested-builtin", builtInOriginal: false));

        await Assert.ThrowsAsync<DecoderStudioConflictException>(() => service.DeleteAsync("nested-builtin", "alice"));
        Assert.True(File.Exists(Path.Combine(userDir, "nested.yml")));
        Assert.True(File.Exists(Path.Combine(builtInDir, "user", "nested.yml")));
        Assert.Empty(ledger.Entries);
    }

    [Fact]
    public async Task Create_WhenAuditFailsAndRollbackCannotConfirmRemoval_EntersRecoveryRequiredAndRefusesNextCalls()
    {
        StudioFixture fx = new(_tempDir, failAudit: true);
        string probed = string.Empty;
        fx.Service.ConfirmedAbsentProbe = path =>
        {
            probed = path;
            throw new UnauthorizedAccessException("Simulated access denied while checking the rolled-back file.");
        };
        long generation = fx.Store.CurrentSnapshot.Generation;

        await Assert.ThrowsAsync<DecoderStudioRecoveryRequiredException>(
            () => fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice"));

        Assert.EndsWith("studio-test-kv.yml", probed);
        Assert.True(fx.Store.ReloadsBlocked);
        Assert.Equal(generation, fx.Store.Reload().Generation);
        Assert.DoesNotContain(fx.Store.CurrentSnapshot.Packs, p => p.Id == "studio-test-kv");
        await Assert.ThrowsAsync<DecoderStudioRecoveryRequiredException>(
            () => fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft("other-pack") }, "alice"));
        await Assert.ThrowsAsync<DecoderStudioRecoveryRequiredException>(() => fx.Service.DeleteAsync("studio-test-kv", "alice"));
        Assert.Throws<DecoderStudioRecoveryRequiredException>(() => fx.Service.Get("fortigate-syslog", false));
        Assert.Throws<DecoderStudioRecoveryRequiredException>(() => fx.Service.ExportYaml("fortigate-syslog", false));
    }

    [Fact]
    public async Task Create_WhenRollbackProbeReportsTheFileStillPresentOrFailsUnexpectedly_AlsoQuarantines()
    {
        foreach (Func<string, bool> probe in new Func<string, bool>[]
                 {
                     _ => false,
                     _ => throw new IOException("Simulated I/O failure."),
                     _ => throw new InvalidOperationException("Simulated unexpected failure.")
                 })
        {
            StudioFixture fx = new(Path.Combine(_tempDir, Guid.NewGuid().ToString("N")), failAudit: true);
            fx.Service.ConfirmedAbsentProbe = probe;

            await Assert.ThrowsAsync<DecoderStudioRecoveryRequiredException>(
                () => fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice"));
            Assert.True(fx.Store.ReloadsBlocked);
        }
    }

    [Fact]
    public async Task Create_WhenAuditFailsAndRemovalIsConfirmed_DoesNotQuarantine()
    {
        StudioFixture fx = new(_tempDir, failAudit: true);
        fx.Service.ConfirmedAbsentProbe = _ => true;

        await Assert.ThrowsAsync<IOException>(() => fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice"));

        Assert.False(fx.Store.ReloadsBlocked);
        fx.Ledger.FailAppends = false;
        Assert.True((await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft() }, "alice")).Succeeded);
    }

    [Fact]
    public async Task Controller_MapsAnUnconfirmedRollbackTo503OnMutationsAndReads()
    {
        StudioFixture fx = new(_tempDir, failAudit: true);
        fx.Service.ConfirmedAbsentProbe = _ => throw new UnauthorizedAccessException("Simulated access denied.");
        var controller = new DecoderStudioController(fx.Service);

        var first = Assert.IsType<ObjectResult>(await controller.Create(new DecoderStudioSaveRequest { Draft = KvDraft() }, CancellationToken.None));
        var second = Assert.IsType<ObjectResult>(await controller.Create(new DecoderStudioSaveRequest { Draft = KvDraft("other-pack") }, CancellationToken.None));
        var read = Assert.IsType<ObjectResult>(controller.Get("fortigate-syslog"));

        Assert.Equal(503, first.StatusCode);
        Assert.Equal("Recovery Required", Assert.IsType<ProblemDetails>(first.Value).Title);
        Assert.Equal(503, second.StatusCode);
        Assert.Equal(503, read.StatusCode);
        Assert.DoesNotContain(Assert.IsType<ProblemDetails>(first.Value).Detail!, _tempDir);
    }

    [Fact]
    public async Task Controller_StoredButNotActive_IsReportedDistinctlyFromNothingChanged()
    {
        StudioFixture fx = new(_tempDir);
        // The audit append succeeds, but the file is damaged before the reload, so the stored pack never activates.
        fx.Ledger.OnAppend = () => File.WriteAllText(Path.Combine(fx.UserDir, "studio-test-kv.yml"), "not: [valid");
        var controller = new DecoderStudioController(fx.Service);

        var result = Assert.IsType<ObjectResult>(await controller.Create(new DecoderStudioSaveRequest { Draft = KvDraft() }, CancellationToken.None));

        Assert.Equal(503, result.StatusCode);
        ProblemDetails problem = Assert.IsType<ProblemDetails>(result.Value);
        Assert.Equal("Stored But Not Active", problem.Title);
        Assert.DoesNotContain("nothing was changed", problem.Detail!, StringComparison.OrdinalIgnoreCase);
        Assert.Single(fx.Ledger.Entries);
    }

    [Fact]
    public async Task Reload_DuringPendingAudit_IsReportedAsDeferredNotAsCompleted()
    {
        StudioFixture fx = new(_tempDir);
        var service = new DecoderPackService(fx.Store);
        var controller = new DecodersController(new NullIngestionPipeline(), decoderPackService: service);

        using (fx.Store.BeginMutation())
        {
            Assert.Throws<DecoderStudioConflictException>(() => service.Reload());
            var deferred = Assert.IsType<ObjectResult>(controller.ReloadPacks());
            Assert.Equal(409, deferred.StatusCode);
            Assert.Equal("Reload Deferred", Assert.IsType<ProblemDetails>(deferred.Value).Title);
        }

        // The scope end ran the deferred reload; a fresh reload now completes normally.
        Assert.IsType<OkObjectResult>(controller.ReloadPacks());
        Assert.False(fx.Store.ReloadDeferred);
    }

    [Fact]
    public void Reload_ReportsItsOwnOutcomeTogetherWithTheSnapshot()
    {
        StudioFixture fx = new(_tempDir);

        DecoderPackSnapshot completed = fx.Store.Reload(out DecoderPackReloadOutcome first);
        Assert.Equal(DecoderPackReloadOutcome.Completed, first);

        using (fx.Store.BeginMutation())
        {
            DecoderPackSnapshot deferred = fx.Store.Reload(out DecoderPackReloadOutcome second);
            Assert.Equal(DecoderPackReloadOutcome.Deferred, second);
            Assert.Equal(completed.Generation, deferred.Generation);
        }

        // The scope end ran the deferred reload; this attempt is Completed even though no flag is set any more.
        DecoderPackSnapshot after = fx.Store.Reload(out DecoderPackReloadOutcome third);
        Assert.Equal(DecoderPackReloadOutcome.Completed, third);
        Assert.True(after.Generation > completed.Generation);

        fx.Store.BlockReloads();
        DecoderPackSnapshot blocked = fx.Store.Reload(out DecoderPackReloadOutcome fourth);
        Assert.Equal(DecoderPackReloadOutcome.Blocked, fourth);
        Assert.Equal(after.Generation, blocked.Generation);
    }

    [Fact]
    public void IsUserPack_KeepsTheOriginOfARetainedInstanceAcrossReload()
    {
        string builtInDir = Path.Combine(_tempDir, "builtin-retain");
        string userDir = Path.Combine(_tempDir, "userpacks-retain");
        Directory.CreateDirectory(Path.Combine(builtInDir, "user"));
        Directory.CreateDirectory(userDir);
        File.WriteAllText(Path.Combine(builtInDir, "user", "nested.yml"), KvPackYaml("nested-retained", "BUILTIN="));
        File.WriteAllText(Path.Combine(userDir, "mine.yml"), KvPackYaml("mine-retained", "USER="));
        var store = new DecoderPackStore(builtInDir, AppContext.BaseDirectory, userDir);
        store.Reload();

        CompiledDecoderPack builtIn = Assert.Single(store.BuiltInPacks);
        CompiledDecoderPack user = Assert.Single(store.CurrentSnapshot.Packs, p => p.Id == "mine-retained");
        Assert.StartsWith("user/", builtIn.Source);
        Assert.False(store.IsUserPack(builtIn));
        Assert.True(store.IsUserPack(user));

        store.Reload();

        Assert.False(store.IsUserPack(builtIn));
        Assert.True(store.IsUserPack(user));
    }

    [Fact]
    public async Task Reload_AfterQuarantine_IsReportedAsRecoveryRequired()
    {
        StudioFixture fx = new(_tempDir);
        var service = new DecoderPackService(fx.Store);
        var controller = new DecodersController(new NullIngestionPipeline(), decoderPackService: service);
        Assert.IsType<OkObjectResult>(controller.ReloadPacks());

        fx.Store.BlockReloads();

        Assert.Throws<DecoderStudioRecoveryRequiredException>(() => service.Reload());
        var blocked = Assert.IsType<ObjectResult>(controller.ReloadPacks());
        Assert.Equal(503, blocked.StatusCode);
        Assert.Equal("Recovery Required", Assert.IsType<ProblemDetails>(blocked.Value).Title);
        await Task.CompletedTask;
    }

    // =========================================================================
    // Export
    // =========================================================================

    [Fact]
    public async Task Export_ReturnsBuiltInOriginalAndLocalPackYaml()
    {
        StudioFixture fx = new(_tempDir);
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { Draft = KvDraft("fortigate-syslog"), OverrideBuiltIn = true }, "alice");

        string effective = fx.Service.ExportYaml("fortigate-syslog", builtInOriginal: false);
        string original = fx.Service.ExportYaml("fortigate-syslog", builtInOriginal: true);

        Assert.Contains("product: 'studiotest'", effective);
        Assert.Contains("product: fortigate", original);
        Assert.True(CompiledDecoderPack.TryCompile(effective, "e", out _, out _));
        Assert.Throws<KeyNotFoundException>(() => fx.Service.ExportYaml("no-such", false));
    }

    // =========================================================================
    // The sample is never persisted or logged
    // =========================================================================

    [Fact]
    public async Task Sample_NeverReachesDiskLedgerOrLogs()
    {
        const string marker = "ZXQ-SAMPLE-MARKER-7f3a91";
        var logger = new CapturingLogger<DecoderStudioService>();
        StudioFixture fx = new(_tempDir, logger: logger);
        string sample = $"ACME action=allow src=10.0.0.5 dst=10.0.0.9 note={marker}";

        fx.Service.Analyze(new DecoderStudioAnalyzeRequest { Sample = sample });
        DecoderStudioPreviewResponse preview = fx.Service.Preview(new DecoderStudioPreviewRequest { Draft = KvDraft(), Sample = sample });
        Assert.DoesNotContain(marker, preview.CanonicalYaml);
        await fx.Service.CreateAsync(new DecoderStudioSaveRequest { PackText = preview.CanonicalYaml }, "alice");
        await fx.Service.DeleteAsync("studio-test-kv", "alice");

        foreach (string file in Directory.GetFiles(_tempDir, "*", SearchOption.AllDirectories))
        {
            Assert.DoesNotContain(marker, File.ReadAllText(file));
        }

        Assert.All(fx.Ledger.Entries, e => Assert.DoesNotContain(marker, e.PayloadSanitized));
        Assert.DoesNotContain(logger.Messages, m => m.Contains(marker, StringComparison.Ordinal));
        Assert.NotEmpty(logger.Messages);
    }

    // =========================================================================
    // Helpers (test-only)
    // =========================================================================

    private static SigmaRule Rule(string id, string? product, string? service, params (string Field, string Value)[] fields)
    {
        var selection = new Dictionary<string, List<string>>();
        foreach (var (field, value) in fields)
        {
            selection[field] = new List<string> { value };
        }

        return new SigmaRule
        {
            Id = id,
            Title = $"Rule {id}",
            LogSource = new SigmaLogSource { Product = product, Service = service },
            Selections = new() { ["selection"] = selection },
            Condition = "selection"
        };
    }

    private static SigmaRule DisabledRule(SigmaRule rule)
    {
        rule.Enabled = false;
        return rule;
    }

    private static DecoderStudioDraft KvDraft(string id = "studio-test-kv") => new()
    {
        Id = id,
        Version = "1.0.0",
        Vendor = "Acme",
        Name = "Acme KV",
        LogSource = new DecoderStudioLogSourceDraft { Product = "studiotest", Service = "edgefw", Category = "firewall" },
        Match = new DecoderStudioMatchDraft { Literals = ["ACME"], Condition = "any" },
        Parse = new DecoderStudioParseDraft { Primitive = "kv" },
        Mappings = new DecoderStudioMappingsDraft
        {
            Normalized = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
            {
                ["client_ip"] = ["src"],
                ["destination_ip"] = ["dst"],
                ["action"] = ["action"]
            },
            Attributes = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
            {
                ["rule_name"] = ["policy"]
            }
        }
    };

    private static DecoderStudioDraft RegexDraft(string pattern) => new()
    {
        Id = "studio-test-regex",
        Version = "1",
        Vendor = "Acme",
        LogSource = new DecoderStudioLogSourceDraft { Product = "studiotest", Service = "edgefw" },
        Match = new DecoderStudioMatchDraft { Literals = ["x"] },
        Parse = new DecoderStudioParseDraft { Primitive = "regex", Pattern = pattern }
    };

    private static string KvPackYaml(string id, string literal) => $"""
        id: {id}
        version: "1.0.0"
        vendor: Acme
        logsource:
          product: studiotest
          service: edgefw
        match:
          literals:
            - "{literal}"
        parse:
          primitive: kv
        mappings:
          client_ip: src
        """;

    private static string HashTree(string root)
    {
        using var sha = SHA256.Create();
        var sb = new StringBuilder();
        foreach (string file in Directory.GetFiles(root, "*", SearchOption.AllDirectories).OrderBy(f => f, StringComparer.Ordinal))
        {
            sb.Append(Path.GetRelativePath(root, file)).Append(':').Append(Convert.ToHexString(sha.ComputeHash(File.ReadAllBytes(file)))).Append('\n');
        }

        return sb.ToString();
    }

    private sealed class StudioFixture
    {
        public StudioFixture(
            string tempDir,
            SigmaRule[]? rules = null,
            bool failAudit = false,
            bool withLedger = true,
            ILogger<DecoderStudioService>? logger = null)
        {
            UserDir = Path.Combine(tempDir, "user-packs");
            Store = new DecoderPackStore(DecoderPacksOptions.DefaultDirectory, AppContext.BaseDirectory, UserDir);
            Store.Reload();

            var engine = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 });
            if (rules is not null)
            {
                engine.RegisterRules(rules);
            }

            Ledger = new RecordingAuditLedger { FailAppends = failAudit };
            Service = new DecoderStudioService(
                Store,
                new DecoderPackService(Store),
                engine,
                withLedger ? Ledger : null,
                logger: logger);
        }

        public string UserDir { get; }
        public DecoderPackStore Store { get; }
        public RecordingAuditLedger Ledger { get; }
        public DecoderStudioService Service { get; }
    }

    private sealed class RecordingAuditLedger : ITamperProofLogStorage
    {
        private readonly List<TumLogEntry> _entries = new();

        public IReadOnlyList<TumLogEntry> Entries => _entries;
        public bool FailAppends { get; set; }
        public Action? OnAppend { get; set; }
        public bool ThrowCanceledAfterOnAppend { get; set; }

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        {
            OnAppend?.Invoke();
            if (ThrowCanceledAfterOnAppend)
            {
                throw new OperationCanceledException(cancellationToken);
            }

            if (FailAppends)
            {
                throw new IOException("Simulated WORM disk failure.");
            }

            _entries.Add(entry);
            return Task.FromResult(new TamperProofReceipt { LogId = entry.LogId });
        }

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(_entries.ToArray());

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult("[]");

        public IEnumerable<TumLogEntry> ReadSealedEntries() => _entries.ToArray();
    }

    private sealed class NullIngestionPipeline : IEventIngestionPipeline
    {
        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => Task.FromResult(new IngestLogResponse());
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        private readonly List<string> _messages = new();

        public IReadOnlyList<string> Messages => _messages;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => _messages.Add(formatter(state, exception) + (exception?.ToString() ?? string.Empty));
    }
}


/// <summary>Creates directory links for the alias tests: a symbolic link, or an NTFS junction where symlinks need a privilege.</summary>
internal static class StudioDirectoryLinks
{
    public static bool TryCreate(string link, string target, bool symlinkOnly = false)
    {
        try
        {
            Directory.CreateSymbolicLink(link, target);
            return true;
        }
        catch (Exception) when (!symlinkOnly && OperatingSystem.IsWindows())
        {
            using var mklink = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            mklink?.WaitForExit();
            return mklink is { ExitCode: 0 };
        }
        catch (Exception)
        {
            return false;
        }
    }

    public static void Create(string link, string target)
    {
        if (!TryCreate(link, target))
        {
            throw new InvalidOperationException("Directory link creation failed after the capability probe succeeded.");
        }
    }

    /// <summary>Probes once whether this machine can create the requested kind of directory link; returns a skip reason when it cannot.</summary>
    public static string? ProbeSkipReason(bool symlinkOnly)
    {
        string root = Path.Combine(Path.GetTempPath(), "decoder_studio_probe_" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "target"));
            string link = Path.Combine(root, "link");
            if (!TryCreate(link, Path.Combine(root, "target"), symlinkOnly))
            {
                return symlinkOnly
                    ? "This machine cannot create directory symbolic links (privilege or filesystem support missing)."
                    : "This machine cannot create directory symbolic links or junctions.";
            }

            Directory.Delete(link);
            return null;
        }
        catch (Exception ex)
        {
            return "Directory link probe failed: " + ex.GetType().Name;
        }
        finally
        {
            try { Directory.Delete(root, true); } catch { }
        }
    }
}

/// <summary>A fact that runs only where directory links (symbolic link or junction) can be created; otherwise it is skipped with the reason.</summary>
public sealed class DirectoryLinkFactAttribute : FactAttribute
{
    public DirectoryLinkFactAttribute()
    {
        Skip = StudioDirectoryLinks.ProbeSkipReason(symlinkOnly: false);
    }
}

/// <summary>A fact that needs real directory symbolic links (for example a link cycle); skipped with the reason where they are unavailable.</summary>
public sealed class DirectorySymlinkFactAttribute : FactAttribute
{
    public DirectorySymlinkFactAttribute()
    {
        Skip = StudioDirectoryLinks.ProbeSkipReason(symlinkOnly: true);
    }
}

/// <summary>A fact that needs directory links (symbolic link or junction) and a volume that generates 8.3 short names; skipped with the reason otherwise.</summary>
public sealed class ShortNameLinkFactAttribute : FactAttribute
{
    public ShortNameLinkFactAttribute()
    {
        Skip = ProbeSkipReason();
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, EntryPoint = "GetShortPathNameW", SetLastError = true)]
    private static extern uint GetShortPathName(string longPath, System.Text.StringBuilder shortPath, uint bufferLength);

    public static string GetShortPath(string longPath)
    {
        var buffer = new System.Text.StringBuilder(1024);
        uint length = GetShortPathName(longPath, buffer, (uint)buffer.Capacity);
        return length == 0 || length > buffer.Capacity ? longPath : buffer.ToString();
    }

    private static string? ProbeSkipReason()
    {
        if (!OperatingSystem.IsWindows())
        {
            return "8.3 short names exist only on Windows.";
        }

        string? linkSkip = StudioDirectoryLinks.ProbeSkipReason(symlinkOnly: false);
        if (linkSkip is not null)
        {
            return linkSkip;
        }

        string dir = Path.Combine(Path.GetTempPath(), "decoder_studio_short_probe_" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(dir);
            return Path.GetFileName(GetShortPath(dir)).Contains('~')
                ? null
                : "The temp volume does not generate 8.3 short names.";
        }
        catch (Exception ex)
        {
            return "Short-name probe failed: " + ex.GetType().Name;
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
