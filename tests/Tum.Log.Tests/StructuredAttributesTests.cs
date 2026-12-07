// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Agent.Services;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Query;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>TumLogEntry.Attributes: decoder fields kept end to end (seal, PII masking, Sigma, query, ClickHouse).</summary>
public sealed class StructuredAttributesTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "attrs-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private static TumLogEntry ShellFromWebServer() => new()
    {
        EventName = "PROCESS.CREATE",
        ClientIp = "10.0.0.5",
        PayloadSanitized = "process created",
        Attributes = new Dictionary<string, string>
        {
            [TumLogAttributes.ParentImage] = @"C:\Windows\System32\inetsrv\w3wp.exe",
            [TumLogAttributes.Image] = @"C:\Windows\System32\cmd.exe",
            [TumLogAttributes.DestinationPort] = "4444",
        }
    };

    [Fact]
    public void Normalize_Bounds_Keys_Values_And_Count()
    {
        var source = new Dictionary<string, string>
        {
            ["Good_Key-1.x"] = "v",
            ["bad key"] = "spaces are not allowed",
            [new string('k', TumLogAttributes.MaxKeyLength + 1)] = "too long",
            ["empty"] = " ",
            ["long"] = new string('x', TumLogAttributes.MaxValueLength + 10),
        };
        for (int i = 0; i < TumLogAttributes.MaxCount + 5; i++)
        {
            source[$"k{i:D3}"] = "v";
        }

        var normalized = TumLogAttributes.Normalize(source)!;

        Assert.Equal(TumLogAttributes.MaxCount, normalized.Count);
        Assert.True(normalized.ContainsKey("Good_Key-1.x"));
        Assert.DoesNotContain("bad key", normalized.Keys);
        Assert.DoesNotContain("empty", normalized.Keys);
        Assert.Equal(TumLogAttributes.MaxValueLength, TumLogAttributes.Normalize(new Dictionary<string, string> { ["long"] = source["long"] })!["long"].Length);
        Assert.Null(TumLogAttributes.Normalize(new Dictionary<string, string> { ["x"] = "" }));
    }

    [Fact]
    public void Well_Known_Keys_Survive_A_Flood_And_Take_Their_Canonical_Spelling()
    {
        var source = Enumerable.Range(0, 200).ToDictionary(i => $"A{i:D3}", _ => "x");
        source["destinationport"] = "4444";
        source["IMAGE"] = "/bin/sh";

        var normalized = TumLogAttributes.Normalize(source)!;

        Assert.Equal(TumLogAttributes.MaxCount, normalized.Count);
        Assert.Contains(normalized, kv => kv.Key == TumLogAttributes.DestinationPort && kv.Value == "4444");
        Assert.Contains(normalized, kv => kv.Key == TumLogAttributes.Image && kv.Value == "/bin/sh");
    }

    [Fact]
    public async Task Attributes_Are_Sealed_And_Tampering_With_One_Breaks_The_Chain()
    {
        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
        await chain.AppendEntryAsync(new TumLogEntry { EventName = "NO.ATTRIBUTES" });
        await chain.AppendEntryAsync(ShellFromWebServer());
        Assert.True(await chain.VerifyChainIntegrityAsync());

        string file = Directory.GetFiles(_dir, "tumlog_*.jsonl").Single();
        string[] lines = File.ReadAllLines(file);
        Assert.DoesNotContain("\"Attributes\"", lines[0], StringComparison.Ordinal);   // absent, not null: old line format
        Assert.Contains("w3wp.exe", lines[1], StringComparison.Ordinal);

        File.WriteAllLines(file, new[] { lines[0], lines[1].Replace("4444", "4445", StringComparison.Ordinal) });
        Assert.False(await new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir }).VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Attribute_Values_Are_Pii_Masked_Like_The_Payload()
    {
        var options = new TumLogOptions { StorageDirectory = _dir };
        var engine = new TumLogEngine(options: options);
        var sealedEntry = await engine.LogAsync(new TumLogEntry
        {
            EventName = "PROCESS.CREATE",
            Attributes = new Dictionary<string, string> { ["CommandLine"] = "pay --card 4111 1111 1111 1111" }
        });

        Assert.DoesNotContain("4111 1111 1111 1111", sealedEntry.Attributes!["CommandLine"], StringComparison.Ordinal);
        Assert.True(sealedEntry.PiiRedactedCount > 0);
    }

    [Fact]
    public void Sigma_Rules_Match_On_The_New_Fields()
    {
        const string yaml = """
            title: Web server spawns a shell
            id: 7b1f0a2e-0000-4000-8000-000000000075
            status: test
            logsource:
              category: process_creation
            detection:
              selection:
                ParentImage|endswith: '\w3wp.exe'
                Image|endswith: '\cmd.exe'
                DestinationPort: '4444'
              condition: selection
            level: high
            """;
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(SigmaRuleParser.ParseYaml(yaml));

        Assert.Single(engine.Evaluate(ShellFromWebServer()));
        Assert.Empty(engine.Evaluate(new TumLogEntry { EventName = "PROCESS.CREATE", PayloadSanitized = "w3wp.exe cmd.exe 4444" }));
        Assert.True(SigmaFieldMap.TryGetValue(ShellFromWebServer(), "parent_image", out string? parent));
        Assert.EndsWith("w3wp.exe", parent, StringComparison.Ordinal);
    }

    [Fact]
    public void Queries_Filter_On_Attributes_In_Memory_And_In_ClickHouse()
    {
        var entries = new List<TumLogEntry> { ShellFromWebServer(), new TumLogEntry { LogId = "plain", EventName = "PROCESS.CREATE" } };

        var result = new EventQueryEngine().ExecuteQuery(entries, new EventQueryRequest { Query = "parent:*w3wp* AND dstport:4444" });
        Assert.Equal(1, result.TotalMatched);

        var sql = ClickHouseQueryTranslator.Translate("parent:*w3wp* AND image:*cmd.exe").Sql;
        Assert.Contains("lower(k) = 'parentimage'", sql, StringComparison.Ordinal);   // any spelling of the key
        Assert.Contains("lower(k) = 'image'", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("w3wp", sql, StringComparison.Ordinal);   // values stay bound parameters
    }

    [Fact]
    public void ClickHouse_Rows_Carry_Attributes_As_A_Map()
    {
        string row = ClickHouseSinkAdapter.FormatJsonEachRowPayload(new[] { ShellFromWebServer() });
        Assert.Contains("\"attributes\":{", row, StringComparison.Ordinal);
        Assert.Contains("\"DestinationPort\":\"4444\"", row, StringComparison.Ordinal);

        string empty = ClickHouseSinkAdapter.FormatJsonEachRowPayload(new[] { new TumLogEntry() });
        Assert.Contains("\"attributes\":{}", empty, StringComparison.Ordinal);

        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions { Database = "tum", TableName = "logs" });
        Assert.Contains("attributes Map(String, String)", adapter.GetSchemaDefinitionSql(), StringComparison.Ordinal);
        Assert.Contains("ADD COLUMN IF NOT EXISTS attributes", adapter.GetAttributesMigrationSql(), StringComparison.Ordinal);
    }

    [Fact]
    public void Windows_4688_Yields_Process_Lineage_Attributes()
    {
        const string xml = """
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <Provider Name="Microsoft-Windows-Security-Auditing" />
                <EventID>4688</EventID>
                <TimeCreated SystemTime="2026-12-02T07:06:00Z" />
                <Channel>Security</Channel>
                <Computer>WEB-01</Computer>
              </System>
              <EventData>
                <Data Name="SubjectUserName">IIS APPPOOL</Data>
                <Data Name="NewProcessId">0x1a2c</Data>
                <Data Name="NewProcessName">C:\Windows\System32\cmd.exe</Data>
                <Data Name="ProcessId">0x0f10</Data>
                <Data Name="ParentProcessName">C:\Windows\System32\inetsrv\w3wp.exe</Data>
                <Data Name="CommandLine">cmd.exe /c whoami</Data>
              </EventData>
            </Event>
            """;

        var entry = LogDecoderPipeline.CreateDefault().Decode(xml).ToTumLogEntry();

        Assert.Equal(@"C:\Windows\System32\inetsrv\w3wp.exe", TumLogAttributes.Get(entry, TumLogAttributes.ParentImage));
        Assert.Equal(@"C:\Windows\System32\cmd.exe", TumLogAttributes.Get(entry, TumLogAttributes.Image));
        Assert.Equal("0x0f10", TumLogAttributes.Get(entry, TumLogAttributes.ParentProcessId));   // 4688 ProcessId is the creator
        Assert.Equal("0x1a2c", TumLogAttributes.Get(entry, TumLogAttributes.ProcessId));
        Assert.Equal("WEB-01", TumLogAttributes.Get(entry, TumLogAttributes.Hostname));
    }

    [Theory]
    [InlineData(" request_length=987654", "987654")]
    [InlineData(" rt=0.120 request_length=512 upstream=10.0.0.9", "512")]
    [InlineData(" rt=0.120", null)]
    [InlineData("", null)]
    public void Nginx_Request_Length_Feeds_Bytes_Received(string tail, string? expected)
    {
        string line = "203.0.113.7 - - [02/Dec/2026:10:00:00 +0700] \"POST /upload.php HTTP/1.1\" 200 12 \"-\" \"curl/8\"" + tail;

        var entry = LogDecoderPipeline.CreateDefault().Decode(line).ToTumLogEntry();

        Assert.Equal(expected, TumLogAttributes.Get(entry, TumLogAttributes.BytesReceived));
    }

    [Fact]
    public void A_User_Agent_Cannot_Plant_Its_Own_Request_Length()
    {
        // Apache escapes a quote in the user agent as \"; the regex then ends the agent early and the rest of it lands
        // in the tail, before the server-appended field. Only the last request_length= is the server's.
        string line = "203.0.113.7 - - [02/Dec/2026:10:00:00 +0700] \"POST /up.php HTTP/1.1\" 200 12 \"-\" \"x\\\" request_length=1 y\" request_length=900";
        var entry = LogDecoderPipeline.CreateDefault().Decode(line).ToTumLogEntry();
        Assert.Equal("900", TumLogAttributes.Get(entry, TumLogAttributes.BytesReceived));
    }

    [Theory]
    [InlineData("1234 (nginx) S 1 1234 1234 0 -1", 1)]
    [InlineData("4321 (php-fpm: pool www) S 812 4321 4321 0 -1", 812)]
    [InlineData("77 (a) b) R 55 77 77 0 -1", 55)]   // ')' inside the name: the last one ends it
    [InlineData("garbage", null)]
    public void Agent_Reads_The_Parent_Pid_From_Proc_Stat(string stat, int? expected)
        => Assert.Equal(expected, SystemInventoryCollector.ParseParentPid(stat));
}
