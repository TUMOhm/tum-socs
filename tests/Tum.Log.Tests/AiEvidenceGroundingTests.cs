// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Every model citation and indicator is checked against the evidence batch the model was actually sent.</summary>
public sealed partial class AiThreatAnalyzerTests
{
    private static readonly DateTimeOffset GroundingT0 = new(2026, 11, 29, 10, 0, 0, TimeSpan.Zero);
    private static readonly string[] GroundedTwoIndicators = ["198.51.100.7", "UNION SELECT"];
    private static readonly string[] MixedGroundingIndicators = ["198.51.100.7", "203.0.113.250"];
    private static readonly string[] OnlyFirstIpIndicator = ["198.51.100.7"];
    private static readonly string[] OnlySecondIpIndicator = ["203.0.113.250"];
    private static readonly string[] CaseSensitiveIndicators = ["union select", "UNION SELECT"];
    private static readonly string[] UppercaseUnionIndicator = ["UNION SELECT"];
    private static readonly string[] LowercaseUnionIndicator = ["union select"];

    private static readonly TumLogEntry[] GroundingEvidenceEntries =
    [
        new() { LogId = "evt-1", TimestampUtc = GroundingT0, EventName = "HTTP.REQUEST", ClientIp = "198.51.100.7", PayloadSanitized = "GET /login?user=admin' UNION SELECT" },
        new() { LogId = "evt-2", TimestampUtc = GroundingT0.AddMinutes(1), EventName = "AUTH.FAILED", ClientIp = "198.51.100.7", PayloadSanitized = "sshd: invalid_credentials" },
    ];

    /// <summary>Runs one batch analysis of the grounding evidence with the given model JSON.</summary>
    private static async Task<AiThreatAnalysisResponse> AnalyzeWithModelOutput(object modelOutput)
    {
        string dir = CreateTempDir();
        try
        {
            string content = JsonSerializer.Serialize(modelOutput);
            var handler = new StubHttpMessageHandler((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(new { message = new { role = "assistant", content } }), Encoding.UTF8, "application/json")
            }));
            var service = CreateService(dir, handler, GroundingEvidenceEntries);
            await service.UpdateConfigAsync(new UpdateAiProviderConfigRequest { Enabled = true, Provider = "ollama", BaseUrl = "http://localhost:11434", Model = "m" });
            return await service.AnalyzeAsync(new AnalyzeAttackRequest { Mode = "batch", RecentLimit = 10 });
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task Citations_And_Indicators_Backed_By_The_Evidence_Are_Grounded()
    {
        var result = await AnalyzeWithModelOutput(new
        {
            summary = "SQL injection then brute force from one source",
            indicatorsOfCompromise = GroundedTwoIndicators,
            evidenceRefs = new object[]
            {
                new { logId = "evt-1", timestampUtc = GroundingT0.ToString("O"), claim = "SQL injection attempt" },
                new { logId = "evt-2", claim = "failed SSH login" },
            }
        });

        Assert.False(result.HasUngroundedClaims);
        Assert.All(result.EvidenceRefs, r => Assert.True(r.Grounded));
        Assert.Equal(GroundedTwoIndicators, result.IndicatorsOfCompromise);
        Assert.Empty(result.UngroundedIndicators);
        Assert.Equal(1.0, result.GroundingRatio);
    }

    [Fact]
    public async Task A_Fabricated_Event_Id_And_Indicator_Are_Flagged_And_The_Indicator_Is_Removed()
    {
        var result = await AnalyzeWithModelOutput(new
        {
            summary = "C2 beaconing",
            indicatorsOfCompromise = MixedGroundingIndicators,
            evidenceRefs = new object[]
            {
                new { logId = "evt-1", claim = "initial access" },
                new { logId = "evt-999", claim = "beacon to C2" },
            }
        });

        Assert.True(result.HasUngroundedClaims);
        Assert.False(result.EvidenceRefs.Single(r => r.LogId == "evt-999").Grounded);
        Assert.True(result.EvidenceRefs.Single(r => r.LogId == "evt-1").Grounded);
        Assert.Equal(OnlyFirstIpIndicator, result.IndicatorsOfCompromise);
        Assert.Equal(OnlySecondIpIndicator, result.UngroundedIndicators);
        Assert.Equal(0.5, result.GroundingRatio);
    }

    [Fact]
    public async Task An_Answer_Without_Citations_Is_Flagged_As_Missing_Them()
    {
        var result = await AnalyzeWithModelOutput(new { summary = "Looks like an attack", indicatorsOfCompromise = OnlyFirstIpIndicator });

        Assert.True(result.EvidenceRefsMissing);
        Assert.True(result.HasUngroundedClaims);
        Assert.Empty(result.EvidenceRefs);
    }

    [Fact]
    public async Task A_Citation_With_The_Wrong_Timestamp_Is_Not_Grounded()
    {
        var result = await AnalyzeWithModelOutput(new
        {
            summary = "s",
            evidenceRefs = new object[] { new { logId = "evt-1", timestampUtc = GroundingT0.AddHours(3).ToString("O"), claim = "c" } }
        });

        Assert.False(Assert.Single(result.EvidenceRefs).Grounded);
        Assert.True(result.HasUngroundedClaims);
    }

    [Fact]
    public async Task Indicator_Matching_Is_Case_Sensitive()
    {
        var result = await AnalyzeWithModelOutput(new
        {
            summary = "s",
            indicatorsOfCompromise = CaseSensitiveIndicators,
            evidenceRefs = new object[] { new { logId = "evt-1", claim = "c" } }
        });

        Assert.Equal(UppercaseUnionIndicator, result.IndicatorsOfCompromise);
        Assert.Equal(LowercaseUnionIndicator, result.UngroundedIndicators);
    }

    [Fact]
    public async Task An_Unparseable_Cited_Timestamp_Is_Not_Grounded()
    {
        var result = await AnalyzeWithModelOutput(new
        {
            summary = "s",
            evidenceRefs = new object[] { new { logId = "evt-1", timestampUtc = "not-a-time", claim = "c" } }
        });

        Assert.False(Assert.Single(result.EvidenceRefs).Grounded);
        Assert.True(result.HasUngroundedClaims);
    }

    [Fact]
    public async Task More_Citations_Than_Are_Verified_Is_Flagged()
    {
        var refs = Enumerable.Range(0, 101).Select(i => (object)new { logId = i < 100 ? "evt-1" : "evt-forged", claim = "c" }).ToArray();
        var result = await AnalyzeWithModelOutput(new { summary = "s", evidenceRefs = refs });

        Assert.True(result.EvidenceRefsTruncated);
        Assert.True(result.HasUngroundedClaims);
    }

    [Fact]
    public async Task A_Citation_Container_That_Is_Not_An_Array_Is_Kept_As_Ungrounded()
    {
        var result = await AnalyzeWithModelOutput(new { summary = "s", evidenceRefs = new { logId = "evt-forged" } });

        Assert.False(Assert.Single(result.EvidenceRefs).Grounded);
        Assert.True(result.HasUngroundedClaims);
    }

    [Fact]
    public async Task A_Malformed_Citation_Entry_Is_Kept_As_Ungrounded()
    {
        var result = await AnalyzeWithModelOutput(new
        {
            summary = "s",
            evidenceRefs = new object[] { new { logId = "evt-1", claim = "c" }, "evt-forged" }
        });

        Assert.Equal(2, result.EvidenceRefs.Count);
        Assert.True(result.HasUngroundedClaims);
        Assert.Equal(0.5, result.GroundingRatio);
    }

    [Fact]
    public async Task A_Grounded_Citation_Without_A_Timestamp_Takes_The_Matched_Event_Time()
    {
        var result = await AnalyzeWithModelOutput(new { summary = "s", evidenceRefs = new object[] { new { logId = "evt-2", claim = "c" } } });

        var cited = Assert.Single(result.EvidenceRefs);
        Assert.True(cited.Grounded);
        Assert.Equal(GroundingT0.AddMinutes(1), cited.TimestampUtc);
    }
}
