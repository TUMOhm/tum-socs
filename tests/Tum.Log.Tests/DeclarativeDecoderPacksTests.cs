// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Core.Models.Decoders;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests;

public sealed class DeclarativeDecoderPacksTests
{
    private const string SampleFirewallKvYaml = """
        id: acme-edge-fw-kv
        version: "1.0.0"
        vendor: Acme Security
        name: Acme Edge Firewall KV
        description: Generic key=value firewall traffic decoder
        priority: 34
        format: Acme-FW-KV
        logsource:
          product: Acme
          service: Edge_Firewall
          category: Firewall
        match:
          literals:
            - "ACMEFW"
            - "src="
          condition: all
        parse:
          primitive: kv
          prefix: "ACMEFW "
        mappings:
          client_ip: src
          destination_ip: dst
          source_port: spt
          destination_port: dpt
          protocol: proto
          user_id: user
          hostname: host
          action: act
          severity: sev
          timestamp: ts
          message: msg
          attributes:
            rule_id: policy
            BytesReceived: rcvd
        """;

    // =========================================================================
    // 1. Primitive tests: positive, negative, malformed
    // =========================================================================

    [Fact]
    public void KvPrimitive_Positive_Negative_And_Malformed()
    {
        Assert.True(CompiledDecoderPack.TryCompile(SampleFirewallKvYaml, "fw.yml", out var pack, out var errors), string.Join("; ", errors));
        Assert.NotNull(pack);

        // Positive: quoted values with spaces & escaped quotes
        string goodLine = "ACMEFW ts=2026-12-10T09:30:00Z host=fw-01 src=203.0.113.5 dst=10.10.0.8 spt=51234 dpt=443 proto=TCP act=deny sev=high user=\"alice \\\"ops\\\"\" policy=RULE-42 rcvd=8192 msg=\"Blocked outbound C2\"";
        Assert.True(pack!.MatchesPreCondition(goodLine.AsSpan()));
        Assert.True(pack.TryDecode(goodLine, out var decoded));
        Assert.NotNull(decoded);
        Assert.True(decoded!.Success);
        Assert.Equal("Pack:acme-edge-fw-kv", decoded.DecoderName);
        Assert.Equal("203.0.113.5", decoded.ClientIp);
        Assert.Equal("10.10.0.8", decoded.DestinationIp);
        Assert.Equal(51234, decoded.SourcePort);
        Assert.Equal(443, decoded.DestinationPort);
        Assert.Equal("TCP", decoded.Protocol);
        Assert.Equal("alice \"ops\"", decoded.UserId);
        Assert.Equal("deny", decoded.Action);
        Assert.Equal("Error", decoded.Severity);
        Assert.Equal("Blocked outbound C2", decoded.Message);
        Assert.Equal("RULE-42", decoded.ExtractedFields["rule_id"]);
        Assert.Equal("8192", decoded.ExtractedFields["BytesReceived"]);

        // Canonical lowercase logsource emitted into TumLogEntry.Attributes
        var entry = decoded.ToTumLogEntry();
        Assert.Equal("acme", TumLogAttributes.Get(entry, TumLogAttributes.LogSourceProduct));
        Assert.Equal("edge_firewall", TumLogAttributes.Get(entry, TumLogAttributes.LogSourceService));
        Assert.Equal("firewall", TumLogAttributes.Get(entry, TumLogAttributes.LogSourceCategory));
        Assert.Equal("8192", TumLogAttributes.Get(entry, TumLogAttributes.BytesReceived));

        // Negative: missing kv pairs after prefix
        Assert.False(pack.TryDecode("ACMEFW plain text without key values", out _));
        Assert.False(pack.MatchesPreCondition("OTHERFW src=1.1.1.1 dst=2.2.2.2".AsSpan()));

        // Malformed: unterminated quote fails closed
        Assert.False(pack.TryDecode("ACMEFW src=10.0.0.1 msg=\"unclosed quote", out _));
    }

    [Fact]
    public void CefLeefPrimitive_Positive_Negative_And_Malformed()
    {
        const string cefPackYaml = """
            id: vendor-cef-ids
            version: "1.0.0"
            vendor: NetShield
            priority: 30
            logsource:
              product: netshield
              service: ids
              category: ids
            match:
              literals: ["CEF:0|NetShield|"]
              condition: starts_with
            parse:
              primitive: cef_leef
              variant: cef
            mappings:
              client_ip: src
              destination_ip: dst
              action: act
              attributes:
                signature_id: cef_signature_id
            """;

        Assert.True(CompiledDecoderPack.TryCompile(cefPackYaml, "cef.yml", out var cefPack, out var errs), string.Join("; ", errs));
        Assert.NotNull(cefPack);

        // Positive CEF
        string cefLine = "CEF:0|NetShield|IDS|2.0|SIG-900|SQLi Attempt|8|src=198.51.100.4 dst=10.0.0.9 spt=4444 dpt=80 act=block suser=bob";
        Assert.True(cefPack!.TryDecode(cefLine, out var cefDecoded));
        Assert.NotNull(cefDecoded);
        Assert.Equal("198.51.100.4", cefDecoded!.ClientIp);
        Assert.Equal("10.0.0.9", cefDecoded.DestinationIp);
        Assert.Equal("block", cefDecoded.Action);
        Assert.Equal("SIG-900", cefDecoded.ExtractedFields["signature_id"]);
        Assert.Equal("netshield", cefDecoded.LogSourceProduct);
        Assert.Equal("ids", cefDecoded.LogSourceService);
        Assert.Equal("ids", cefDecoded.LogSourceCategory);

        // Negative: LEEF line rejected when variant is cef
        string leefLine = "LEEF:2.0|IBM|QRadar|7.5|443|src=10.0.0.1\tdst=10.0.0.2\taction=block";
        Assert.False(cefPack.TryDecode(leefLine, out _));

        // Malformed CEF: too few header pipes
        Assert.False(cefPack.TryDecode("CEF:0|NetShield|IDS|only-four-parts", out _));

        // Positive LEEF via auto variant
        const string leefPackYaml = """
            id: vendor-leef-gw
            version: "1.0.0"
            vendor: QVendor
            priority: 30
            logsource:
              product: qvendor
              service: gateway
              category: firewall
            match:
              literals: ["LEEF:2.0|QVendor|"]
            parse:
              primitive: cef_leef
              variant: auto
            mappings:
              client_ip: src
              destination_ip: dst
              action: action
            """;

        Assert.True(CompiledDecoderPack.TryCompile(leefPackYaml, "leef.yml", out var leefPack, out var leefErrs), string.Join("; ", leefErrs));
        string validLeef = "LEEF:2.0|QVendor|Gateway|1.0|100|src=10.1.1.1\tdst=10.2.2.2\taction=drop";
        Assert.True(leefPack!.TryDecode(validLeef, out var leefDecoded));
        Assert.Equal("10.1.1.1", leefDecoded!.ClientIp);
        Assert.Equal("drop", leefDecoded.Action);
    }

    [Fact]
    public void DelimitedPrimitive_CsvAndTsv_Positive_Negative_And_Malformed()
    {
        const string csvPackYaml = """
            id: proxy-csv-pack
            version: "1.2.0"
            vendor: ProxyCorp
            logsource:
              product: proxycorp
              service: web_proxy
              category: proxy
            match:
              literals: ["PROXYCSV,"]
              condition: starts_with
            parse:
              primitive: delimited
              delimiter: ","
              headers: [tag, ts, src_ip, method, path, status, user, note]
              min_columns: 6
            mappings:
              timestamp: ts
              client_ip: src_ip
              http_method: method
              request_path: path
              status_code: status
              user_id: user
              message: note
            """;

        Assert.True(CompiledDecoderPack.TryCompile(csvPackYaml, "csv.yml", out var csvPack, out var errs), string.Join("; ", errs));
        Assert.NotNull(csvPack);

        // Positive CSV with quoted comma and doubled quote ""
        string csvLine = "PROXYCSV,2026-12-10T10:00:00Z,192.0.2.55,GET,\"/search?q=a,b\",403,carol,\"Blocked \"\"admin\"\" probe\"";
        Assert.True(csvPack!.TryDecode(csvLine, out var decoded));
        Assert.Equal("192.0.2.55", decoded!.ClientIp);
        Assert.Equal("GET", decoded.HttpMethod);
        Assert.Equal("/search?q=a,b", decoded.RequestPath);
        Assert.Equal(403, decoded.StatusCode);
        Assert.Equal("carol", decoded.UserId);
        Assert.Equal("Blocked \"admin\" probe", decoded.Message);

        // Negative: truncated fewer than min_columns
        Assert.False(csvPack.TryDecode("PROXYCSV,2026-12-10T10:00:00Z,192.0.2.55", out _));

        // Malformed: unclosed quote & trailing junk after closing quote
        Assert.False(csvPack.TryDecode("PROXYCSV,2026-12-10T10:00:00Z,192.0.2.55,GET,\"/unclosed,200,carol,ok", out _));
        Assert.False(csvPack.TryDecode("PROXYCSV,2026-12-10T10:00:00Z,192.0.2.55,GET,\"/ok\"junk,200,carol,ok", out _));

        // Positive TSV with double-quoted "\t" delimiter
        const string tsvPackYaml = """
            id: dns-tsv-pack
            version: "1.0.0"
            vendor: DnsCorp
            logsource:
              product: dnscorp
              service: resolver
              category: dns
            match:
              literals: ["DNSTSV\t"]
              condition: starts_with
            parse:
              primitive: delimited
              delimiter: "\t"
              headers: [tag, client, qname, qtype]
            mappings:
              client_ip: client
              attributes:
                dns_query: qname
                dns_type: qtype
            """;

        Assert.True(CompiledDecoderPack.TryCompile(tsvPackYaml, "tsv.yml", out var tsvPack, out var tsvErrs), string.Join("; ", tsvErrs));
        Assert.True(tsvPack!.TryDecode("DNSTSV\t10.5.5.5\tevil.example.org\tTXT", out var tsvDecoded));
        Assert.Equal("10.5.5.5", tsvDecoded!.ClientIp);
        Assert.Equal("evil.example.org", tsvDecoded.ExtractedFields["dns_query"]);
        Assert.Equal("TXT", tsvDecoded.ExtractedFields["dns_type"]);
    }

    [Fact]
    public void JsonPrimitive_DottedPaths_Positive_Negative_And_Malformed()
    {
        const string jsonPackJson = """
            {
              "id": "cloud-iam-json",
              "version": "2.0.0",
              "vendor": "CloudCorp",
              "priority": 60,
              "logsource": {
                "product": "CloudCorp",
                "service": "IAM",
                "category": "Authentication"
              },
              "match": {
                "literals": ["\"schema\":\"cloudcorp.iam.v2\""],
                "condition": "any"
              },
              "parse": {
                "primitive": "json"
              },
              "mappings": {
                "client_ip": "network.source.ip",
                "user_id": ["actor.email", "actor.username"],
                "action": "event.action",
                "severity": "event.severity",
                "timestamp": "meta.time",
                "attributes": {
                  "iam_role": "actor.role.name",
                  "target_resource": "target.arn"
                }
              }
            }
            """;

        Assert.True(CompiledDecoderPack.TryCompile(jsonPackJson, "iam.json", out var pack, out var errs), string.Join("; ", errs));
        Assert.NotNull(pack);

        // Positive: nested dotted paths + wide object (>70 noise keys) still resolves priority mapped paths
        var extraKeys = string.Join(",", Enumerable.Range(0, 70).Select(i => $"\"z_pad_{i:D2}\":\"v{i}\""));
        string log = $"{{\"schema\":\"cloudcorp.iam.v2\",{extraKeys},\"meta\":{{\"time\":\"2026-12-10T11:00:00Z\"}},\"network\":{{\"source\":{{\"ip\":\"198.51.100.99\"}}}},\"actor\":{{\"username\":\"svc-deploy\",\"role\":{{\"name\":\"AdminRole\"}}}},\"event\":{{\"action\":\"AssumeRole\",\"severity\":\"high\"}},\"target\":{{\"arn\":\"arn:cloud:iam::1:role/prod\"}}}}";

        Assert.True(pack!.TryDecode(log, out var decoded));
        Assert.Equal("198.51.100.99", decoded!.ClientIp);
        Assert.Equal("svc-deploy", decoded.UserId);
        Assert.Equal("AssumeRole", decoded.Action);
        Assert.Equal("Error", decoded.Severity);
        Assert.Equal("AdminRole", decoded.ExtractedFields["iam_role"]);
        Assert.Equal("arn:cloud:iam::1:role/prod", decoded.ExtractedFields["target_resource"]);
        Assert.Equal("cloudcorp", decoded.LogSourceProduct);
        Assert.Equal("iam", decoded.LogSourceService);
        Assert.Equal("authentication", decoded.LogSourceCategory);

        // Negative: empty JSON object or JSON array
        Assert.False(pack.TryDecode("{}", out _));
        Assert.False(pack.TryDecode("[{\"schema\":\"cloudcorp.iam.v2\"}]", out _));

        // Malformed: truncated JSON
        Assert.False(pack.TryDecode("{\"schema\":\"cloudcorp.iam.v2\",\"network\":{\"source\":", out _));
    }

    [Fact]
    public void RegexPrimitive_Positive_Negative_And_ReDoS_Protection()
    {
        const string regexPackYaml = """
            id: vpn-auth-regex
            version: "1.0.0"
            vendor: TunnelCorp
            logsource:
              product: tunnelcorp
              service: vpn
              category: authentication
            match:
              literals: ["VPN-AUTH:"]
            parse:
              primitive: regex
              pattern: '^VPN-AUTH:\s+user=(?<user>[A-Za-z0-9._-]+)\s+ip=(?<ip>[0-9a-fA-F:.]+)\s+result=(?<act>ALLOW|DENY)'
              timeout_ms: 100
            mappings:
              user_id: user
              client_ip: ip
              action: act
            """;

        Assert.True(CompiledDecoderPack.TryCompile(regexPackYaml, "vpn.yml", out var pack, out var errs), string.Join("; ", errs));
        Assert.NotNull(pack);

        // Positive
        Assert.True(pack!.TryDecode("VPN-AUTH: user=dave.ops ip=203.0.113.88 result=DENY", out var decoded));
        Assert.Equal("dave.ops", decoded!.UserId);
        Assert.Equal("203.0.113.88", decoded.ClientIp);
        Assert.Equal("DENY", decoded.Action);

        // Negative: does not match pattern
        Assert.False(pack.TryDecode("VPN-AUTH: malformed entry missing fields", out _));

        // Unsafe regex: backreference rejected by NonBacktracking
        string backrefYaml = regexPackYaml.Replace(
            "pattern: '^VPN-AUTH:\\s+user=(?<user>[A-Za-z0-9._-]+)\\s+ip=(?<ip>[0-9a-fA-F:.]+)\\s+result=(?<act>ALLOW|DENY)'",
            "pattern: '^VPN-AUTH:\\s+(?<user>[a-z]+)\\s+\\1'");
        Assert.False(CompiledDecoderPack.TryCompile(backrefYaml, "backref.yml", out _, out var backrefErrors));
        Assert.Contains(backrefErrors, e => e.Code == "UNSAFE_REGEX");

        // Unsafe regex: lookahead rejected by NonBacktracking
        string lookaheadYaml = regexPackYaml.Replace(
            "pattern: '^VPN-AUTH:\\s+user=(?<user>[A-Za-z0-9._-]+)\\s+ip=(?<ip>[0-9a-fA-F:.]+)\\s+result=(?<act>ALLOW|DENY)'",
            "pattern: '^VPN-AUTH:(?=.*DENY)\\s+(?<user>[a-z]+)'");
        Assert.False(CompiledDecoderPack.TryCompile(lookaheadYaml, "lookahead.yml", out _, out var lookaheadErrors));
        Assert.Contains(lookaheadErrors, e => e.Code == "UNSAFE_REGEX");

        // Unsafe regex: lookbehind rejected by NonBacktracking
        string lookbehindYaml = regexPackYaml.Replace(
            "pattern: '^VPN-AUTH:\\s+user=(?<user>[A-Za-z0-9._-]+)\\s+ip=(?<ip>[0-9a-fA-F:.]+)\\s+result=(?<act>ALLOW|DENY)'",
            "pattern: '(?<=VPN-AUTH:\\s)(?<user>[a-z]+)'");
        Assert.False(CompiledDecoderPack.TryCompile(lookbehindYaml, "lookbehind.yml", out _, out var lookbehindErrors));
        Assert.Contains(lookbehindErrors, e => e.Code == "UNSAFE_REGEX");

        // Classic catastrophic-backtracking ReDoS pattern ((a+)+$) executes in linear time under NonBacktracking
        const string redosPatternYaml = """
            id: redos-linear-check
            version: "1.0.0"
            vendor: SecurityTest
            logsource:
              product: test
              service: redos
            match:
              literals: ["PROBE:"]
            parse:
              primitive: regex
              pattern: '^PROBE:(?<payload>(a+)+)$'
              timeout_ms: 100
            mappings:
              message: payload
            """;

        Assert.True(CompiledDecoderPack.TryCompile(redosPatternYaml, "redos.yml", out var redosPack, out var redosErrs), string.Join("; ", redosErrs));
        string evilInput = "PROBE:" + new string('a', 20_000) + "!";
        var sw = Stopwatch.StartNew();
        bool matched = redosPack!.TryDecode(evilInput, out _);
        sw.Stop();
        Assert.False(matched);
        Assert.True(sw.ElapsedMilliseconds < 1000, $"Expected linear NonBacktracking execution, took {sw.ElapsedMilliseconds}ms.");
    }

    // =========================================================================
    // 2. Validation caps & error reporting
    // =========================================================================

    [Fact]
    public void Validation_Rejects_BadYaml_UnknownPrimitive_MissingLogSource_And_Caps()
    {
        // Bad YAML (tab indentation)
        Assert.False(CompiledDecoderPack.TryCompile("id: bad\n\tversion: 1.0", "tab.yml", out _, out var tabErrs));
        Assert.Contains(tabErrs, e => e.Code == "INVALID_YAML");

        // Unknown primitive
        const string unknownPrim = """
            id: bad-prim
            version: "1.0"
            vendor: Test
            logsource:
              product: test
              service: svc
            match:
              literals: ["ABC"]
            parse:
              primitive: grok
            """;
        Assert.False(CompiledDecoderPack.TryCompile(unknownPrim, "prim.yml", out _, out var primErrs));
        Assert.Contains(primErrs, e => e.Code == "UNKNOWN_PRIMITIVE");

        // Missing logsource
        const string missingLogSource = """
            id: no-logsource
            version: "1.0"
            vendor: Test
            match:
              literals: ["ABC"]
            parse:
              primitive: kv
            """;
        Assert.False(CompiledDecoderPack.TryCompile(missingLogSource, "nols.yml", out _, out var lsErrs));
        Assert.Contains(lsErrs, e => e.Code == "MISSING_LOGSOURCE");

        // Wildcard logsource rejected
        const string wildcardLogSource = """
            id: wild-logsource
            version: "1.0"
            vendor: Test
            logsource:
              product: "*"
              service: svc
            match:
              literals: ["ABC"]
            parse:
              primitive: kv
            """;
        Assert.False(CompiledDecoderPack.TryCompile(wildcardLogSource, "wild.yml", out _, out var wildErrs));
        Assert.Contains(wildErrs, e => e.Code == "INVALID_LOGSOURCE");

        // Too many fields (> 64 attributes)
        var sb = new StringBuilder();
        sb.AppendLine("id: too-many-fields");
        sb.AppendLine("version: \"1.0\"");
        sb.AppendLine("vendor: Test");
        sb.AppendLine("logsource:");
        sb.AppendLine("  product: test");
        sb.AppendLine("  service: svc");
        sb.AppendLine("match:");
        sb.AppendLine("  literals: [\"ABC\"]");
        sb.AppendLine("parse:");
        sb.AppendLine("  primitive: kv");
        sb.AppendLine("mappings:");
        sb.AppendLine("  attributes:");
        for (int i = 0; i < DecoderPackLimits.MaxMappedFields + 1; i++)
        {
            sb.AppendLine($"    field_{i}: src_{i}");
        }
        Assert.False(CompiledDecoderPack.TryCompile(sb.ToString(), "fields.yml", out _, out var fieldsErrs));
        Assert.Contains(fieldsErrs, e => e.Code == "TOO_MANY_FIELDS");

        // Oversized pack (> 64 KB)
        string oversized = "id: huge\ndescription: \"" + new string('x', DecoderPackLimits.MaxPackFileBytes + 100) + "\"\n";
        Assert.False(CompiledDecoderPack.TryCompile(oversized, "huge.yml", out _, out var sizeErrs));
        Assert.Contains(sizeErrs, e => e.Code == "FILE_TOO_LARGE");

        // Path traversal on relative directory
        Assert.False(DecoderPackStore.TryResolveSafeDirectory("../outside_packs", AppContext.BaseDirectory, out _, out var pathErr));
        Assert.NotNull(pathErr);
        Assert.Equal("PATH_TRAVERSAL", pathErr!.Code);
    }

    // =========================================================================
    // 3. Router candidate selection & deterministic tie ordering
    // =========================================================================

    [Fact]
    public void AhoCorasickRouter_SelectsOnlyCandidates_AndOrdersDeterministicallyByPriorityThenId()
    {
        CompiledDecoderPack MakePack(string id, int priority, string literalsYaml, string condition = "any", string extraMatch = "")
        {
            string yaml = $"""
                id: {id}
                version: "1.0.0"
                vendor: TestVendor
                priority: {priority}
                logsource:
                  product: test
                  service: {id}
                match:
                  literals: {literalsYaml}
                  condition: {condition}
                {extraMatch}
                parse:
                  primitive: kv
                """;
            Assert.True(CompiledDecoderPack.TryCompile(yaml, $"{id}.yml", out var pack, out var errs), string.Join("; ", errs));
            return pack!;
        }

        // Deliberately supply packs out of order to verify deterministic (Priority, Id) sorting
        var packZ = MakePack("pack-z", 30, "[\"SHARED\"]");
        var packA = MakePack("pack-a", 30, "[\"SHARED\"]");
        var packHigh = MakePack("pack-high", 20, "[\"SHARED\"]");
        var packOther = MakePack("pack-other", 10, "[\"UNRELATED_TOKEN\"]");
        var packAll = MakePack("pack-all", 25, "[\"SHARED\", \"MUST_HAVE\"]", condition: "all");
        var packExclude = MakePack("pack-excl", 22, "[\"SHARED\"]", condition: "any", extraMatch: "  exclude_literals: [\"NOISE\"]");

        var router = new AhoCorasickRouter([packZ, packA, packHigh, packOther, packAll, packExclude]);

        // Line matching SHARED + NOISE -> pack-other excluded (no literal), pack-all excluded (missing MUST_HAVE), pack-excl excluded (NOISE)
        var candidates1 = router.MatchCandidates("SHARED NOISE src=1.1.1.1");
        Assert.Equal(["pack-high", "pack-a", "pack-z"], candidates1.Select(p => p.Id).ToArray());

        // Line matching SHARED + MUST_HAVE (no NOISE) -> ordered by priority (20, 22, 25, 30-a, 30-z)
        var candidates2 = router.MatchCandidates("SHARED MUST_HAVE src=1.1.1.1");
        Assert.Equal(["pack-high", "pack-excl", "pack-all", "pack-a", "pack-z"], candidates2.Select(p => p.Id).ToArray());

        // Non-matching line -> 0 candidates
        Assert.Empty(router.MatchCandidates("completely unrelated log message"));
    }

    // =========================================================================
    // 4. Truncated lines & bad encodings
    // =========================================================================

    [Fact]
    public void Pipeline_HandlesTruncatedLines_AndBadEncodings_Safely()
    {
        Assert.True(CompiledDecoderPack.TryCompile(SampleFirewallKvYaml, "fw.yml", out var pack, out _));
        var store = new DecoderPackStore();
        store.SwapPacks([pack!]);
        var pipeline = LogDecoderPipeline.CreateDefault(store);

        // Oversized line (> 32 KB) -> RAW.OVERSIZED fallback
        var oversized = pipeline.Decode("ACMEFW src=10.0.0.1 msg=" + new string('A', LogDecoderPipeline.MaxRawLogLength + 50));
        Assert.False(oversized.Success);
        Assert.Equal("RAW.OVERSIZED", oversized.EventName);

        // NUL byte & Unicode replacement char & lone UTF-16 surrogate must not throw
        var badEncodingLine = "ACMEFW src=10.0.0.1 dst=10.0.0.2 msg=\"bad\0\uFFFD\uD800ok\"";
        var encodedResult = pipeline.Decode(badEncodingLine);
        Assert.True(encodedResult.Success);
        Assert.Equal("10.0.0.1", encodedResult.ClientIp);

        // Truncated KV line with unclosed quote falls back safely to RawFallback without throwing
        var truncated = pipeline.Decode("ACMEFW src=10.0.0.1 msg=\"truncated_without_end");
        Assert.False(truncated.Success);
        Assert.Equal("RawFallback", truncated.DecoderName);
    }

    // =========================================================================
    // 5. Directory loading (skip invalid, load valid) & atomic hot reload
    // =========================================================================

    [Fact]
    public async Task DirectoryLoading_SkipsInvalidPacks_AndHotReloadIsAtomicUnderConcurrency()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "decoder_packs_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            // 1. Valid pack + invalid YAML + invalid UTF-8 bytes + duplicate pack ID
            File.WriteAllText(Path.Combine(tempDir, "01-valid.yml"), SampleFirewallKvYaml, Encoding.UTF8);
            File.WriteAllText(Path.Combine(tempDir, "02-invalid.yml"), "id: broken\nparse:\n  primitive: unknown_prim\n", Encoding.UTF8);
            File.WriteAllBytes(Path.Combine(tempDir, "03-badutf8.yml"), [0xFF, 0xFE, 0x80, 0x81]);
            File.WriteAllText(Path.Combine(tempDir, "04-dup.yml"), SampleFirewallKvYaml, Encoding.UTF8);

            var store = new DecoderPackStore(tempDir);
            var snap = store.Reload();

            Assert.Equal("loaded", snap.DirectoryStatus);
            Assert.Single(snap.Packs);
            Assert.Equal("acme-edge-fw-kv", snap.Packs[0].Id);
            Assert.True(snap.Errors.Count >= 3);
            Assert.Contains(snap.Errors, e => e.Source == "02-invalid.yml" && e.Code == "UNKNOWN_PRIMITIVE");
            Assert.Contains(snap.Errors, e => e.Source == "03-badutf8.yml" && e.Code == "INVALID_ENCODING");
            Assert.Contains(snap.Errors, e => e.Source == "04-dup.yml" && e.Code == "DUPLICATE_PACK_ID");

            // Ensure no absolute host paths leaked in error sources
            Assert.All(snap.Errors, e => Assert.DoesNotContain(tempDir, e.Source, StringComparison.OrdinalIgnoreCase));

            // 2. Atomic hot reload under concurrent reader threads:
            // Snapshot A has (genA-1, genA-2); Snapshot B has (genB-1, genB-2).
            // Concurrent readers must NEVER see a mix of genA and genB in the same snapshot!
            CompiledDecoderPack CompileSimple(string id, string token)
            {
                string y = $"""
                    id: {id}
                    version: "1.0.0"
                    vendor: HotReloadTest
                    logsource:
                      product: test
                      service: {id}
                    match:
                      literals: ["{token}"]
                    parse:
                      primitive: kv
                    mappings:
                      client_ip: src
                    """;
                Assert.True(CompiledDecoderPack.TryCompile(y, $"{id}.yml", out var p, out _));
                return p!;
            }

            var setA = new[] { CompileSimple("gena-1", "GENA_ONE"), CompileSimple("gena-2", "GENA_TWO") };
            var setB = new[] { CompileSimple("genb-1", "GENB_ONE"), CompileSimple("genb-2", "GENB_TWO") };
            store.SwapPacks(setA);

            var pipeline = LogDecoderPipeline.CreateDefault(store);
            using var cts = new CancellationTokenSource();
            const int readerCount = 4;
            const int readsPerReader = 200;
            int partialStateObserved = 0;
            int totalReads = 0;

            Task[] readers = Enumerable.Range(0, readerCount).Select(_ => Task.Run(() =>
            {
                for (int read = 0; read < readsPerReader && !cts.IsCancellationRequested; read++)
                {
                    var current = store.CurrentSnapshot;
                    var ids = current.Packs.Select(p => p.Id).ToArray();
                    bool isA = ids.Length == 2 && ids[0] == "gena-1" && ids[1] == "gena-2";
                    bool isB = ids.Length == 2 && ids[0] == "genb-1" && ids[1] == "genb-2";
                    if (!isA && !isB)
                    {
                        Interlocked.Increment(ref partialStateObserved);
                    }

                    // Also exercise live pipeline decoding concurrently
                    var res = pipeline.Decode("GENA_ONE src=10.0.0.1");
                    if (res.Success && res.DecoderName == "Pack:gena-1")
                    {
                        Assert.Equal("10.0.0.1", res.ClientIp);
                    }

                    Interlocked.Increment(ref totalReads);
                }
            })).ToArray();

            Task allReaders = Task.WhenAll(readers);
            try
            {
                // Keep swapping for as long as any reader is still reading.
                for (int i = 0; i < 60 || !allReaders.IsCompleted; i++)
                {
                    store.SwapPacks(i % 2 == 0 ? setB : setA);
                    await Task.Yield();
                }
            }
            finally
            {
                cts.Cancel();
                await allReaders;
            }

            Assert.Equal(0, partialStateObserved);
            Assert.Equal(readerCount * readsPerReader, totalReads);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }
    }

    // =========================================================================
    // 6. End-to-end sample pack through LogDecoderPipeline (direct + syslog)
    // =========================================================================

    [Fact]
    public void SampleFirewallPack_EndToEnd_DirectAndSyslogCascade_PreservesBuiltIns()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "e2e_pack_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            File.WriteAllText(Path.Combine(tempDir, "acme-fw.yml"), SampleFirewallKvYaml, Encoding.UTF8);
            var store = new DecoderPackStore(tempDir);
            store.Reload();
            var pipeline = LogDecoderPipeline.CreateDefault(store);

            // Built-in decoder inventory count unchanged
            Assert.Equal(14, pipeline.RegisteredDecoders.Count);

            // 1. Direct sample pack log
            var entry = pipeline.DecodeToEntry("ACMEFW src=198.51.100.7 dst=10.0.1.5 spt=55123 dpt=22 proto=TCP act=block sev=7 user=root policy=POL-1 rcvd=512");
            Assert.Equal("198.51.100.7", entry.ClientIp);
            Assert.Equal("root", entry.UserId);
            Assert.Equal("Error", entry.Severity);
            Assert.Equal(LogCategory.SecurityThreat, entry.Category);
            Assert.Equal("acme", TumLogAttributes.Get(entry, TumLogAttributes.LogSourceProduct));
            Assert.Equal("edge_firewall", TumLogAttributes.Get(entry, TumLogAttributes.LogSourceService));
            Assert.Equal("firewall", TumLogAttributes.Get(entry, TumLogAttributes.LogSourceCategory));
            Assert.Equal("10.0.1.5", TumLogAttributes.Get(entry, TumLogAttributes.DestinationIp));
            Assert.Equal("22", TumLogAttributes.Get(entry, TumLogAttributes.DestinationPort));
            Assert.Equal("POL-1", TumLogAttributes.Get(entry, "rule_id"));

            // 2. Syslog-wrapped sample pack log cascades cleanly and preserves syslog hostname & timestamp
            string syslogWrapped = "<134>1 2026-12-10T12:00:00Z fw-gateway-01 acmefw 42 - - ACMEFW src=203.0.113.42 dst=10.0.0.50 spt=40000 dpt=443 proto=TCP act=allow";
            var cascaded = pipeline.Decode(syslogWrapped);
            Assert.True(cascaded.Success);
            Assert.Equal("Pack:acme-edge-fw-kv", cascaded.DecoderName);
            Assert.Equal(["SyslogRfcDecoder", "Pack:acme-edge-fw-kv"], cascaded.AppliedDecoders);
            Assert.Equal("fw-gateway-01", cascaded.Hostname);
            Assert.NotNull(cascaded.TimestampUtc);
            Assert.Equal("203.0.113.42", cascaded.ClientIp);

            // 3. Built-in decoders still work identically
            var nginx = pipeline.Decode("203.0.113.10 - - [10/Dec/2026:10:00:00 +0000] \"GET /health HTTP/1.1\" 200 12 \"-\" \"curl/8.0\"");
            Assert.True(nginx.Success);
            Assert.Equal(nameof(NginxAccessLogDecoder), nginx.DecoderName);

            var ufw = pipeline.Decode("Dec 10 10:00:00 fw-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.10 DST=10.0.0.1 PROTO=TCP SPT=5555 DPT=22");
            Assert.True(ufw.Success);
            Assert.Equal(nameof(FirewallLogDecoder), ufw.DecoderName);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }
    }

    // =========================================================================
    // 7. In-process API & RBAC tests for DecodersController pack endpoints
    // =========================================================================

    [Fact]
    public async Task DecodersController_PackEndpoints_EnforceRbac_SizeCaps_ValidateAndReload()
    {
        string testDir = Path.Combine(Path.GetTempPath(), "decoders_pack_api_" + Guid.NewGuid().ToString("N"));
        string packsDir = Path.Combine(testDir, "packs");
        Directory.CreateDirectory(packsDir);
        File.WriteAllText(Path.Combine(packsDir, "acme-fw.yml"), SampleFirewallKvYaml, Encoding.UTF8);
        File.WriteAllText(Path.Combine(packsDir, "broken.yml"), "id: bad\nparse:\n  primitive: nonexistent\n", Encoding.UTF8);

        WebApplication? app = null;
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = testDir,
                ["Siem:RulesDirectory"] = "rules",
                ["Siem:DecoderPacks:Directory"] = packsDir,
                ["Siem:DecoderPacks:EnableHotReload"] = "false",
                ["Auth:SigningKey"] = "decoders-packs-api-signing-key-32-bytes-minimum",
                ["Auth:AdminPassword"] = "PackAdmin!2026",
                ["Auth:AnalystPassword"] = "PackAnalyst!2026"
            });

            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.AddMvcCore().AddApplicationPart(typeof(DecodersController).Assembly);

            app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();

            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

            // 1. Unauthenticated -> 401
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/decoders/packs")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("/api/decoders/packs/validate", new ValidateDecoderPackRequest { PackText = SampleFirewallKvYaml })).StatusCode);

            // 2. Analyst token -> can GET /api/decoders/packs (200), but FORBIDDEN on /packs/validate & /packs/reload (403)
            var analystLogin = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "analyst", Password = "PackAnalyst!2026" });
            Assert.Equal(HttpStatusCode.OK, analystLogin.StatusCode);
            string analystToken = (await analystLogin.Content.ReadFromJsonAsync<LoginResponse>())!.Token;
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", analystToken);

            var packsResp = await client.GetAsync("/api/decoders/packs");
            Assert.Equal(HttpStatusCode.OK, packsResp.StatusCode);
            var inv = await packsResp.Content.ReadFromJsonAsync<DecoderPackInventoryResult>();
            Assert.NotNull(inv);
            Assert.Equal("loaded", inv!.DirectoryStatus);
            Assert.Equal(1, inv.TotalLoaded);
            Assert.Equal("acme-edge-fw-kv", inv.Packs[0].Id);
            Assert.True(inv.TotalErrors >= 1);
            Assert.Contains(inv.Errors, e => e.Source == "broken.yml" && e.Code == "UNKNOWN_PRIMITIVE");

            Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/decoders/packs/validate", new ValidateDecoderPackRequest { PackText = SampleFirewallKvYaml })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync("/api/decoders/packs/reload", null)).StatusCode);

            // 3. Admin token -> can validate/test pack with PII masking + reload
            var adminLogin = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "PackAdmin!2026" });
            Assert.Equal(HttpStatusCode.OK, adminLogin.StatusCode);
            string adminToken = (await adminLogin.Content.ReadFromJsonAsync<LoginResponse>())!.Token;
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

            var validResp = await client.PostAsJsonAsync("/api/decoders/packs/validate", new ValidateDecoderPackRequest
            {
                PackText = SampleFirewallKvYaml,
                SampleLine = "ACMEFW src=198.51.100.12 dst=10.0.0.1 spt=12345 dpt=443 proto=TCP act=block user=alice@example.com msg=\"Blocked alice@example.com\""
            });
            Assert.Equal(HttpStatusCode.OK, validResp.StatusCode);
            var valResult = await validResp.Content.ReadFromJsonAsync<ValidateDecoderPackResult>();
            Assert.NotNull(valResult);
            Assert.True(valResult!.Valid);
            Assert.True(valResult.SampleTested);
            Assert.True(valResult.SampleMatched);
            Assert.True(valResult.SampleDecoded);
            Assert.Equal("198.51.100.12", valResult.ClientIp);
            Assert.Equal("acme", valResult.LogSource!.Product);
            Assert.True(valResult.PiiRedactedCount > 0);
            Assert.DoesNotContain("alice@example.com", valResult.SanitizedPayload ?? string.Empty, StringComparison.Ordinal);

            // Invalid pack returns structured errors (Valid=false)
            var invalidResp = await client.PostAsJsonAsync("/api/decoders/packs/validate", new ValidateDecoderPackRequest
            {
                PackText = "id: bad\nparse:\n  primitive: regex\n  pattern: '(?<=foo)(?<x>bar)'\n"
            });
            Assert.Equal(HttpStatusCode.OK, invalidResp.StatusCode);
            var invalidResult = await invalidResp.Content.ReadFromJsonAsync<ValidateDecoderPackResult>();
            Assert.False(invalidResult!.Valid);
            Assert.Contains(invalidResult.Errors, e => e.Code == "UNSAFE_REGEX");

            // Oversized packText (> 64 KB) rejected with 400
            var oversizedResp = await client.PostAsJsonAsync("/api/decoders/packs/validate", new ValidateDecoderPackRequest
            {
                PackText = "id: big\ndescription: \"" + new string('a', DecoderPackLimits.MaxPackFileBytes + 50) + "\""
            });
            Assert.Equal(HttpStatusCode.BadRequest, oversizedResp.StatusCode);

            // Drop a second valid pack and POST /api/decoders/packs/reload -> atomically picks it up
            File.WriteAllText(Path.Combine(packsDir, "second.json"), """
                {
                  "id": "second-json-pack",
                  "version": "1.0.0",
                  "vendor": "SecondVendor",
                  "logsource": { "product": "second", "service": "api" },
                  "match": { "literals": ["\"app\":\"second\""] },
                  "parse": { "primitive": "json" },
                  "mappings": { "client_ip": "ip" }
                }
                """, Encoding.UTF8);

            var reloadResp = await client.PostAsync("/api/decoders/packs/reload", null);
            Assert.Equal(HttpStatusCode.OK, reloadResp.StatusCode);
            var reloaded = await reloadResp.Content.ReadFromJsonAsync<DecoderPackInventoryResult>();
            Assert.Equal(2, reloaded!.TotalLoaded);
            Assert.True(reloaded.Generation > inv.Generation);
        }
        finally
        {
            if (app is not null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }
            if (Directory.Exists(testDir))
            {
                try { Directory.Delete(testDir, true); } catch { }
            }
        }
    }

    // =========================================================================
    // 8. CodeRabbit Review Finding Regression Tests
    // =========================================================================

    [Fact]
    public void ReviewFix_JsonFallbackAliases_DoNotExhaustFieldBudget()
    {
        var aliasList = string.Join(", ", Enumerable.Range(0, 64).Select(i => $"\"m{i}\""));
        string packJson = $$"""
            {
              "id": "json-fallback-budget",
              "version": "1.0.0",
              "vendor": "BudgetVendor",
              "logsource": { "product": "budget", "service": "api" },
              "match": { "literals": ["\"m0\""] },
              "parse": { "primitive": "json" },
              "mappings": {
                "keep_unmapped": true,
                "message": [{{aliasList}}],
                "client_ip": "client.ip"
              }
            }
            """;

        Assert.True(CompiledDecoderPack.TryCompile(packJson, "budget.json", out var pack, out var errors), string.Join("; ", errors));
        Assert.NotNull(pack);

        var payloadParts = Enumerable.Range(0, 64).Select(i => $"\"m{i}\":\"val{i}\"").ToList();
        payloadParts.Add("\"client\":{\"ip\":\"198.51.100.42\"}");
        payloadParts.Add("\"extra\":\"kept\"");
        string logLine = "{" + string.Join(",", payloadParts) + "}";

        Assert.True(pack!.TryDecode(logLine, out var decoded));
        Assert.NotNull(decoded);
        Assert.Equal("val0", decoded!.Message);
        Assert.Equal("198.51.100.42", decoded.ClientIp);
    }

    [Fact]
    public void ReviewFix_JsonUnpairedSurrogate_ReturnsDecodeMissAndPipelineFallsThrough()
    {
        const string packJson = """
            {
              "id": "json-surrogate-test",
              "version": "1.0.0",
              "vendor": "UnicodeVendor",
              "logsource": { "product": "uni", "service": "app" },
              "match": { "literals": ["\"tag\":\"surv\""] },
              "parse": { "primitive": "json" },
              "mappings": {
                "message": "msg"
              }
            }
            """;

        Assert.True(CompiledDecoderPack.TryCompile(packJson, "uni.json", out var pack, out var errors), string.Join("; ", errors));
        var store = new DecoderPackStore();
        store.SwapPacks([pack!]);
        var pipeline = LogDecoderPipeline.CreateDefault(store);
        var genericJson = new GenericJsonDecoder();

        string badMapped = "{\"tag\":\"surv\",\"msg\":\"\\uD800\"}";
        string badUnmapped = "{\"tag\":\"surv\",\"msg\":\"ok\",\"other\":\"\\uDC00\"}";
        string badKey = "{\"tag\":\"surv\",\"\\uD800\":\"x\"}";
        string validSurrogatePair = "{\"tag\":\"surv\",\"msg\":\"hi \\uD83D\\uDE00\"}";

        Assert.False(pack!.TryDecode(badMapped, out _));
        Assert.False(pack.TryDecode(badUnmapped, out _));
        Assert.False(pack.TryDecode(badKey, out _));

        Assert.False(genericJson.TryDecode(badMapped, out _));
        Assert.False(genericJson.TryDecode(badUnmapped, out _));
        Assert.False(genericJson.TryDecode(badKey, out _));

        var fallback = pipeline.Decode(badMapped);
        Assert.False(fallback.Success);
        Assert.Equal("RawFallback", fallback.DecoderName);

        // Valid surrogate pair must still decode cleanly
        Assert.True(pack.TryDecode(validSurrogatePair, out var good));
        Assert.NotNull(good);
        Assert.Equal("hi \U0001F600", good!.Message);
    }

    [Fact]
    public void ReviewFix_AhoCorasickRouter_RepeatedStateHits_ProcessesEachStateAtMostOnce()
    {
        // Build 256 packs each with 16 overlapping literals ("a", "aa", ..., "a"*16)
        var packs = new List<CompiledDecoderPack>(DecoderPackLimits.MaxPacksPerDirectory);
        string literalsYaml = string.Join("\n", Enumerable.Range(1, DecoderPackLimits.MaxLiteralsPerPack).Select(len => $"    - \"{new string('a', len)}\""));
        for (int i = 0; i < DecoderPackLimits.MaxPacksPerDirectory; i++)
        {
            string yaml = $$"""
                id: overlap-{{i:D3}}
                version: "1.0.0"
                vendor: PerfVendor
                priority: {{50 + (i % 10)}}
                logsource:
                  product: perf
                  service: svc
                match:
                  literals:
                {{literalsYaml}}
                  condition: all
                parse:
                  primitive: kv
                """;
            Assert.True(CompiledDecoderPack.TryCompile(yaml, $"p{i}.yml", out var p, out var errs), string.Join("; ", errs));
            packs.Add(p!);
        }

        var router = new AhoCorasickRouter(packs);
        Assert.Equal(DecoderPackLimits.MaxLiteralsPerPack, router.OutputNodeCount);
        string repeatedLine = new string('a', LogDecoderPipeline.MaxRawLogLength);

        // Each unique output state must be visited at most once per scan regardless of repeated 32KB hits,
        // while strictly preserving candidate count and (Priority, Id) order.
        for (int run = 0; run < 5; run++)
        {
            var hits = router.MatchCandidates(repeatedLine, out int outputStateVisits);
            Assert.Equal(DecoderPackLimits.MaxPacksPerDirectory, hits.Count);
            Assert.Equal(router.OutputNodeCount, outputStateVisits);

            for (int i = 1; i < hits.Count; i++)
            {
                int cmp = hits[i - 1].Priority.CompareTo(hits[i].Priority);
                if (cmp == 0) cmp = string.Compare(hits[i - 1].Id, hits[i].Id, StringComparison.Ordinal);
                Assert.True(cmp < 0, "Candidate order must strictly preserve (Priority, Id).");
            }
        }
    }

    [Fact]
    public void ReviewFix_DelimitedTsv_PreservesLeadingAndTrailingEmptyColumns()
    {
        const string tsvPackYaml = """
            id: strict-tsv-pack
            version: "1.0.0"
            vendor: TsvVendor
            priority: 30
            logsource:
              product: tsvvendor
              service: exporter
            match:
              literals:
                - "TSVREC"
            parse:
              primitive: delimited
              delimiter: "\t"
              strict_columns: true
              headers:
                - col1
                - col2
                - col3
            mappings:
              keep_unmapped: true
              client_ip: col2
            """;

        Assert.True(CompiledDecoderPack.TryCompile(tsvPackYaml, "tsv.yml", out var pack, out var errors), string.Join("; ", errors));
        var store = new DecoderPackStore();
        store.SwapPacks([pack!]);
        var pipeline = LogDecoderPipeline.CreateDefault(store);
        var service = new DecoderPackService(store);

        // 1. Trailing empty column: 2 populated + 1 empty final column -> valid 3-column TSV
        string trailingEmpty = "TSVREC\t198.51.100.7\t";
        Assert.True(pack!.TryDecode(trailingEmpty, out var d1));
        Assert.Equal("198.51.100.7", d1!.ClientIp);

        var p1 = pipeline.Decode(trailingEmpty);
        Assert.True(p1.Success);
        Assert.Equal("Pack:strict-tsv-pack", p1.DecoderName);
        Assert.Equal("198.51.100.7", p1.ClientIp);

        var v1 = service.ValidateAndTest(tsvPackYaml, trailingEmpty);
        Assert.True(v1.Valid && v1.SampleMatched && v1.SampleDecoded, v1.FailureReason ?? string.Empty);
        Assert.Equal("198.51.100.7", v1.ClientIp);

        // 2. Leading empty column: empty col1 + populated col2 + col3 -> valid 3-column TSV
        string leadingEmpty = "\t198.51.100.8\tTSVREC";
        Assert.True(pack.TryDecode(leadingEmpty, out var d2));
        Assert.Equal("198.51.100.8", d2!.ClientIp);

        var p2 = pipeline.Decode(leadingEmpty);
        Assert.True(p2.Success);
        Assert.Equal("198.51.100.8", p2.ClientIp);

        var v2 = service.ValidateAndTest(tsvPackYaml, leadingEmpty);
        Assert.True(v2.Valid && v2.SampleMatched && v2.SampleDecoded, v2.FailureReason ?? string.Empty);

        // 3. Trailing CRLF after trailing empty column still works
        string trailingCrlf = "TSVREC\t198.51.100.9\t\r\n";
        Assert.True(pack.TryDecode(trailingCrlf, out var d3));
        Assert.Equal("198.51.100.9", d3!.ClientIp);

        // 4. Strictly 2 columns (missing second tab) must still fail closed
        Assert.False(pack.TryDecode("TSVREC\t198.51.100.7", out _));
    }

    [Fact]
    public void ReviewFix_KeepUnmapped_CannotOverrideValidatedLogSourceTags()
    {
        const string jsonPack = """
            {
              "id": "logsource-protected-json",
              "version": "1.0.0",
              "vendor": "SecVendor",
              "logsource": {
                "product": "trusted_prod",
                "service": "trusted_svc",
                "category": "trusted_cat"
              },
              "match": { "literals": ["\"tag\":\"sec\""] },
              "parse": { "primitive": "json" },
              "mappings": {
                "keep_unmapped": true,
                "client_ip": "ip"
              }
            }
            """;

        Assert.True(CompiledDecoderPack.TryCompile(jsonPack, "ls.json", out var pack, out var errors), string.Join("; ", errors));
        string malicious = """{"tag":"sec","ip":"10.0.0.5","logsource.product":"evil","logsource.service":"spoof","logsource.category":"bypass"," logsource.product ":"evil2","benign":"ok"}""";

        Assert.True(pack!.TryDecode(malicious, out var decoded));
        Assert.NotNull(decoded);
        Assert.Equal("ok", decoded!.ExtractedFields["benign"]);
        Assert.DoesNotContain(decoded.ExtractedFields.Keys, k => k.Trim().StartsWith("logsource.", StringComparison.OrdinalIgnoreCase));

        var entry = decoded.ToTumLogEntry();
        Assert.Equal("trusted_prod", TumLogAttributes.Get(entry, TumLogAttributes.LogSourceProduct));
        Assert.Equal("trusted_svc", TumLogAttributes.Get(entry, TumLogAttributes.LogSourceService));
        Assert.Equal("trusted_cat", TumLogAttributes.Get(entry, TumLogAttributes.LogSourceCategory));
        Assert.Equal("ok", TumLogAttributes.Get(entry, "benign"));
    }

    [Fact]
    public void ReviewFix_JsonPackUnpairedSurrogate_ReturnsInvalidJsonAndDoesNotAbortReload()
    {
        string badJsonPack = """
            {
              "id": "bad-unicode-pack",
              "version": "1.0.0",
              "vendor": "UniVendor",
              "description": "\uD800",
              "logsource": { "product": "uni", "service": "svc" },
              "match": { "literals": ["HELLO"] },
              "parse": { "primitive": "kv" }
            }
            """;

        Assert.False(CompiledDecoderPack.TryCompile(badJsonPack, "bad-uni.json", out var badPack, out var badErrors));
        Assert.Null(badPack);
        Assert.Contains(badErrors, e => e.Code == "INVALID_JSON");

        // Valid surrogate pair must still be accepted
        string goodJsonPack = """
            {
              "id": "good-unicode-pack",
              "version": "1.0.0",
              "vendor": "UniVendor",
              "description": "Emoji \uD83D\uDE00 pack",
              "logsource": { "product": "uni", "service": "svc" },
              "match": { "literals": ["HELLO"] },
              "parse": { "primitive": "kv" }
            }
            """;
        Assert.True(CompiledDecoderPack.TryCompile(goodJsonPack, "good-uni.json", out var goodPack, out var goodErrors), string.Join("; ", goodErrors));
        Assert.Equal("Emoji \U0001F600 pack", goodPack!.Description);

        // Reload must NOT abort on bad-uni.json and must still load valid packs
        string tempDir = Path.Combine(Path.GetTempPath(), "packs_unicode_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            File.WriteAllText(Path.Combine(tempDir, "01-bad.json"), badJsonPack, Encoding.UTF8);
            File.WriteAllText(Path.Combine(tempDir, "02-good.yml"), SampleFirewallKvYaml, Encoding.UTF8);

            var store = new DecoderPackStore(tempDir, tempDir);
            var snap = store.Reload();
            Assert.Equal("loaded", snap.DirectoryStatus);
            Assert.Single(snap.Packs);
            Assert.Equal("acme-edge-fw-kv", snap.Packs[0].Id);
            Assert.Contains(snap.Errors, e => e.Source == "01-bad.json" && e.Code == "INVALID_JSON");
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }
    }

    [Fact]
    public async Task ReviewFix_WatcherHostedService_ReloadsWhenPopulatedSubdirectoryIsMovedOut()
    {
        string rootDir = Path.Combine(Path.GetTempPath(), "packs_watch_move_" + Guid.NewGuid().ToString("N"));
        string packsDir = Path.Combine(rootDir, "packs");
        string subDir = Path.Combine(packsDir, "vendor_sub");
        string outsideDir = Path.Combine(rootDir, "outside_sub");
        Directory.CreateDirectory(subDir);
        File.WriteAllText(Path.Combine(subDir, "acme.yml"), SampleFirewallKvYaml, Encoding.UTF8);

        var store = new DecoderPackStore(packsDir, rootDir);
        var initial = store.Reload();
        Assert.Single(initial.Packs);

        var options = Options.Create(new DecoderPacksOptions
        {
            Directory = packsDir,
            EnableHotReload = true,
            ReloadDebounceMs = 50
        });

        using var watcher = new DecoderPackWatcherHostedService(store, options, NullLogger<DecoderPackWatcherHostedService>.Instance);
        try
        {
            await watcher.StartAsync(CancellationToken.None);

            // Move populated subdirectory out of watched tree
            Directory.Move(subDir, outsideDir);

            bool unloaded = await WaitUntilAsync(() => store.CurrentSnapshot.Packs.Count == 0 && store.CurrentSnapshot.Generation > initial.Generation, TimeSpan.FromSeconds(5));
            Assert.True(unloaded, $"Expected watcher to unload packs after subdirectory move-out; still loaded: {store.CurrentSnapshot.Packs.Count}, gen={store.CurrentSnapshot.Generation}");

            long afterRemoveGen = store.CurrentSnapshot.Generation;

            // Move populated subdirectory back into watched tree
            Directory.Move(outsideDir, subDir);

            bool reloaded = await WaitUntilAsync(() => store.CurrentSnapshot.Packs.Count == 1 && store.CurrentSnapshot.Generation > afterRemoveGen, TimeSpan.FromSeconds(5));
            Assert.True(reloaded, $"Expected watcher to reload packs after subdirectory move-in; loaded: {store.CurrentSnapshot.Packs.Count}, gen={store.CurrentSnapshot.Generation}");
        }
        finally
        {
            await watcher.StopAsync(CancellationToken.None);
            if (Directory.Exists(rootDir))
            {
                try { Directory.Delete(rootDir, true); } catch { }
            }
        }
    }

    [Fact]
    public void ReviewR3_JsonPack_ExactCaseTakesPrecedenceBeforeCaseInsensitiveFallback()
    {
        const string yaml = """
            id: json-case-precedence
            version: "1.0.0"
            vendor: CaseVendor
            logsource:
              product: casevendor
              service: json
            match:
              literals:
                - '"tag":"case"'
            parse:
              primitive: json
            mappings:
              keep_unmapped: true
              message: msg
              user_id: MSG
              hostname: a.b
              action: A.B
            """;

        Assert.True(CompiledDecoderPack.TryCompile(yaml, "case.yml", out var pack, out var errors), string.Join("; ", errors));

        // 1. Both exact spellings present with distinct values -> each destination gets its exact property
        string bothExact = """{"tag":"case","msg":"hello world","MSG":"alice","a":{"b":"lower-host"},"A":{"B":"upper-act"}}""";
        Assert.True(pack!.TryDecode(bothExact, out var d1));
        Assert.NotNull(d1);
        Assert.Equal("hello world", d1!.Message);
        Assert.Equal("alice", d1.UserId);
        Assert.Equal("lower-host", d1.Hostname);
        Assert.Equal("upper-act", d1.Action);

        // 2. Single spelling (lowercase only) -> case-insensitive fallback still resolves MSG / A.B
        string onlyLower = """{"tag":"case","msg":"only-lower","a":{"b":"only-lower-host"}}""";
        Assert.True(pack.TryDecode(onlyLower, out var d2));
        Assert.NotNull(d2);
        Assert.Equal("only-lower", d2!.Message);
        Assert.Equal("only-lower", d2.UserId);
        Assert.Equal("only-lower-host", d2.Hostname);
        Assert.Equal("only-lower-host", d2.Action);

        // 3. Single spelling (uppercase only) -> case-insensitive fallback still resolves msg / a.b
        string onlyUpper = """{"tag":"case","MSG":"only-upper","A":{"B":"only-upper-act"}}""";
        Assert.True(pack.TryDecode(onlyUpper, out var d3));
        Assert.NotNull(d3);
        Assert.Equal("only-upper", d3!.Message);
        Assert.Equal("only-upper", d3.UserId);
        Assert.Equal("only-upper-act", d3.Hostname);
        Assert.Equal("only-upper-act", d3.Action);
    }

    [Fact]
    public void ReviewR3_JsonDecode_RawLoneUtf16Surrogate_ReturnsFalseWithoutThrowing()
    {
        const string yaml = """
            id: json-utf16-boundary
            version: "1.0.0"
            vendor: UtfVendor
            logsource:
              product: utfvendor
              service: json
            match:
              literals:
                - '"tag":"utf"'
            parse:
              primitive: json
            mappings:
              message: msg
            """;

        Assert.True(CompiledDecoderPack.TryCompile(yaml, "utf.yml", out var pack, out var errors), string.Join("; ", errors));
        var builtIn = new GenericJsonDecoder();

        string loneHigh = $"{{\"tag\":\"utf\",\"msg\":\"bad{(char)0xD800}char\"}}";
        string loneLow = $"{{\"tag\":\"utf\",\"msg\":\"bad{(char)0xDC00}char\"}}";
        string validPair = "{\"tag\":\"utf\",\"msg\":\"hi \U0001F600\"}";

        Assert.False(builtIn.TryDecode(loneHigh, out var bHigh));
        Assert.Null(bHigh);
        Assert.False(builtIn.TryDecode(loneLow, out var bLow));
        Assert.Null(bLow);

        Assert.False(pack!.TryDecode(loneHigh, out var pHigh));
        Assert.Null(pHigh);
        Assert.False(pack.TryDecode(loneLow, out var pLow));
        Assert.Null(pLow);

        Assert.True(builtIn.TryDecode(validPair, out var bGood));
        Assert.Equal("hi \U0001F600", bGood!.Message);
        Assert.True(pack.TryDecode(validPair, out var pGood));
        Assert.Equal("hi \U0001F600", pGood!.Message);
    }

    [Fact]
    public void ReviewR3_GenericJsonDecoder_DuplicateFields_PreservesLastWinsPrecedence()
    {
        var builtIn = new GenericJsonDecoder();

        Assert.True(builtIn.TryDecode("""{"message":"first","message":"last"}""", out var dupExact));
        Assert.Equal("last", dupExact!.Message);

        Assert.True(builtIn.TryDecode("""{"Message":"first","message":"last"}""", out var dupCase));
        Assert.Equal("last", dupCase!.Message);

        Assert.True(builtIn.TryDecode("""{"a.b":"first","a":{"b":"last"}}""", out var dupDotted));
        Assert.Equal("last", dupDotted!.ExtractedFields["a.b"]);

        Assert.True(builtIn.TryDecode("""{"code":1,"code":2,"message":"ok"}""", out var dupNum));
        Assert.Equal("2", dupNum!.ExtractedFields["code"]);
    }

    [Fact]
    public void ReviewR3_JsonPackParser_ExceedsMaxPackLines_RejectedWithFileTooLarge()
    {
        const string compactJson = """{"id":"json-lines-cap","version":"1.0.0","vendor":"LineVendor","logsource":{"product":"line","service":"svc"},"match":{"literals":["LINE"]},"parse":{"primitive":"kv"}}""";

        // 1,000 blank lines + 1 JSON line = 1,001 lines (> MaxPackLines = 1,000) while well below 64 KiB
        string overLimit = new string('\n', DecoderPackLimits.MaxPackLines) + compactJson;
        Assert.True(Encoding.UTF8.GetByteCount(overLimit) < DecoderPackLimits.MaxPackFileBytes);
        Assert.False(CompiledDecoderPack.TryCompile(overLimit, "over.json", out var badPack, out var badErrors));
        Assert.Null(badPack);
        Assert.Contains(badErrors, e => e.Code == "FILE_TOO_LARGE");

        // Boundary: exactly MaxPackLines (999 blank lines + 1 JSON line = 1,000 lines) must succeed
        string atLimit = new string('\n', DecoderPackLimits.MaxPackLines - 1) + compactJson;
        Assert.True(CompiledDecoderPack.TryCompile(atLimit, "at.json", out var okPack, out var okErrors), string.Join("; ", okErrors));
        Assert.NotNull(okPack);
    }

    [Fact]
    public void ReviewR3_PackParser_RawLoneUtf16Surrogate_ReturnsValidationErrorWithoutThrowing()
    {
        string jsonLoneHigh = $"{{\"id\":\"utf-bad\",\"version\":\"1.0.0\",\"vendor\":\"Utf\",\"description\":\"bad{(char)0xD800}\",\"logsource\":{{\"product\":\"u\",\"service\":\"s\"}},\"match\":{{\"literals\":[\"X\"]}},\"parse\":{{\"primitive\":\"kv\"}}}}";
        string jsonLoneLow = $"{{\"id\":\"utf-bad\",\"version\":\"1.0.0\",\"vendor\":\"Utf\",\"description\":\"bad{(char)0xDC00}\",\"logsource\":{{\"product\":\"u\",\"service\":\"s\"}},\"match\":{{\"literals\":[\"X\"]}},\"parse\":{{\"primitive\":\"kv\"}}}}";
        string jsonValidPair = "{\"id\":\"utf-ok\",\"version\":\"1.0.0\",\"vendor\":\"Utf\",\"description\":\"ok \U0001F600\",\"logsource\":{\"product\":\"u\",\"service\":\"s\"},\"match\":{\"literals\":[\"X\"]},\"parse\":{\"primitive\":\"kv\"}}";
        string yamlLoneHigh = $"id: utf-yaml-bad\nversion: \"1.0.0\"\nvendor: Utf\ndescription: \"bad{(char)0xD800}\"\nlogsource:\n  product: u\n  service: s\nmatch:\n  literals:\n    - \"X\"\nparse:\n  primitive: kv\n";

        Assert.False(CompiledDecoderPack.TryCompile(jsonLoneHigh, "lone-high.json", out var p1, out var e1));
        Assert.Null(p1);
        Assert.Contains(e1, e => e.Code == "INVALID_ENCODING");

        Assert.False(CompiledDecoderPack.TryCompile(jsonLoneLow, "lone-low.json", out var p2, out var e2));
        Assert.Null(p2);
        Assert.Contains(e2, e => e.Code == "INVALID_ENCODING");

        Assert.False(CompiledDecoderPack.TryCompile(yamlLoneHigh, "lone-high.yml", out var p3, out var e3));
        Assert.Null(p3);
        Assert.Contains(e3, e => e.Code == "INVALID_ENCODING");

        Assert.True(CompiledDecoderPack.TryCompile(jsonValidPair, "valid-pair.json", out var pGood, out var eGood), string.Join("; ", eGood));
        Assert.Equal("ok \U0001F600", pGood!.Description);
    }

    [Fact]
    public void ReviewR3_PackParser_DuplicateNormalizedDestinationAcrossShorthandAndBlock_RejectedInJsonAndYaml()
    {
        const string jsonShorthandFirst = """
            {
              "id": "dup-norm-json-1",
              "version": "1.0.0",
              "vendor": "DupVendor",
              "logsource": { "product": "dup", "service": "svc" },
              "match": { "literals": ["DUP"] },
              "parse": { "primitive": "kv" },
              "mappings": {
                "message": "a",
                "normalized": { "message": "b" }
              }
            }
            """;

        const string jsonBlockFirst = """
            {
              "id": "dup-norm-json-2",
              "version": "1.0.0",
              "vendor": "DupVendor",
              "logsource": { "product": "dup", "service": "svc" },
              "match": { "literals": ["DUP"] },
              "parse": { "primitive": "kv" },
              "mappings": {
                "normalized": { "message": "b" },
                "message": "a"
              }
            }
            """;

        const string yamlShorthandFirst = """
            id: dup-norm-yaml-1
            version: "1.0.0"
            vendor: DupVendor
            logsource:
              product: dup
              service: svc
            match:
              literals:
                - "DUP"
            parse:
              primitive: kv
            mappings:
              message: a
              normalized:
                message: b
            """;

        const string yamlBlockFirst = """
            id: dup-norm-yaml-2
            version: "1.0.0"
            vendor: DupVendor
            logsource:
              product: dup
              service: svc
            match:
              literals:
                - "DUP"
            parse:
              primitive: kv
            mappings:
              normalized:
                message: b
              message: a
            """;

        foreach (var (text, file) in new[]
        {
            (jsonShorthandFirst, "j1.json"),
            (jsonBlockFirst, "j2.json"),
            (yamlShorthandFirst, "y1.yml"),
            (yamlBlockFirst, "y2.yml")
        })
        {
            Assert.False(CompiledDecoderPack.TryCompile(text, file, out var pack, out var errs), $"Expected {file} to be rejected.");
            Assert.Null(pack);
            Assert.Contains(errs, e => e.Code == "DUPLICATE_KEY");
        }

        // Intentional fallback via a single list must still compile and work in both formats
        const string validFallbackYaml = """
            id: fallback-list-yaml
            version: "1.0.0"
            vendor: DupVendor
            logsource:
              product: dup
              service: svc
            match:
              literals:
                - "DUP"
            parse:
              primitive: kv
            mappings:
              message: [a, b]
            """;
        Assert.True(CompiledDecoderPack.TryCompile(validFallbackYaml, "fb.yml", out var fbPack, out var fbErrs), string.Join("; ", fbErrs));
        Assert.True(fbPack!.TryDecode("DUP b=from_b", out var fbDecoded));
        Assert.Equal("from_b", fbDecoded!.Message);
    }

    [Fact]
    public void ReviewR3_DelimitedPack_NonStrictExceeding129Columns_StillValidatesTrailingQuotes()
    {
        const string csvPackYaml = """
            id: non-strict-wide-csv
            version: "1.0.0"
            vendor: WideVendor
            logsource:
              product: widevendor
              service: csv
            match:
              literals:
                - "WIDEREC"
            parse:
              primitive: delimited
              delimiter: ","
              strict_columns: false
              headers:
                - tag
                - src
            mappings:
              client_ip: src
            """;

        Assert.True(CompiledDecoderPack.TryCompile(csvPackYaml, "wide.yml", out var pack, out var errors), string.Join("; ", errors));

        string prefix135Cols = "WIDEREC,198.51.100.42" + string.Concat(Enumerable.Repeat(",x", 133));
        string badSuffix = prefix135Cols + ",\"unclosed_quote_beyond_129";
        string goodSuffix = prefix135Cols + ",\"properly_closed\"";

        Assert.False(pack!.TryDecode(badSuffix, out var badResult));
        Assert.Null(badResult);

        Assert.True(pack.TryDecode(goodSuffix, out var goodResult));
        Assert.NotNull(goodResult);
        Assert.Equal("198.51.100.42", goodResult!.ClientIp);
    }

    [Fact]
    public void ReviewR3_JsonPack_TruncatesExtractedValuesToMaxValueLength()
    {
        const string yaml = """
            id: json-value-cap
            version: "1.0.0"
            vendor: CapVendor
            logsource:
              product: capvendor
              service: json
            match:
              literals:
                - '"tag":"cap"'
            parse:
              primitive: json
            mappings:
              keep_unmapped: true
              message: msg
            """;

        Assert.True(CompiledDecoderPack.TryCompile(yaml, "cap.yml", out var pack, out var errors), string.Join("; ", errors));

        string oversized = new string('z', TumLogAttributes.MaxValueLength + 1);
        string rawJson = $"{{\"tag\":\"cap\",\"msg\":\"{oversized}\",\"extra\":\"{oversized}\"}}";

        Assert.True(pack!.TryDecode(rawJson, out var packDecoded));
        Assert.NotNull(packDecoded);
        Assert.Equal(TumLogAttributes.MaxValueLength, packDecoded!.Message.Length);
        Assert.Equal(TumLogAttributes.MaxValueLength, packDecoded.ExtractedFields["extra"].Length);

        // Surrogate pair straddling the 2,048-char boundary must not leave a dangling high surrogate
        string straddlingEmoji = new string('z', TumLogAttributes.MaxValueLength - 1) + "\U0001F600";
        string emojiJson = $"{{\"tag\":\"cap\",\"msg\":\"{straddlingEmoji}\"}}";
        Assert.True(pack.TryDecode(emojiJson, out var emojiDecoded));
        Assert.Equal(TumLogAttributes.MaxValueLength - 1, emojiDecoded!.Message.Length);

        // Built-in GenericJsonDecoder remains unchanged
        var builtIn = new GenericJsonDecoder();
        Assert.True(builtIn.TryDecode(rawJson, out var builtInDecoded));
        Assert.Equal(oversized.Length, builtInDecoded!.Message.Length);
    }

    [Fact]
    public void ReviewR3_DecoderPackService_SanitizesMappedHostnameInPreview()
    {
        const string tsvPackYaml = """
            id: strict-tsv-hostname-pii
            version: "1.0.0"
            vendor: TsvVendor
            priority: 30
            logsource:
              product: tsvvendor
              service: exporter
            match:
              literals:
                - "TSVREC"
            parse:
              primitive: delimited
              delimiter: "\t"
              strict_columns: true
              headers:
                - col1
                - col2
                - col3
            mappings:
              keep_unmapped: true
              hostname: col2
            """;

        var service = new DecoderPackService(new DecoderPackStore());
        var preview = service.ValidateAndTest(tsvPackYaml, "TSVREC\talice@example.com\t");

        Assert.True(preview.Valid && preview.SampleMatched && preview.SampleDecoded, preview.FailureReason ?? string.Empty);
        Assert.NotNull(preview.Hostname);
        Assert.DoesNotContain("alice@example.com", preview.Hostname!, StringComparison.OrdinalIgnoreCase);
        Assert.True(preview.PiiRedactedCount > 0);
        Assert.Contains("EmailAddress", preview.RedactedPiiTypes);
    }

    private static async Task<bool> WaitUntilAsync(Func<bool> predicate, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (predicate())
            {
                return true;
            }
            await Task.Delay(50);
        }
        return predicate();
    }
}
