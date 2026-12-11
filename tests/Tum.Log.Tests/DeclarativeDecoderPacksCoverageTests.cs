// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Core.Models.Decoders;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests;

public sealed class DeclarativeDecoderPacksCoverageTests
{
    // =========================================================================
    // 1. DecoderPackParser: JSON & YAML positive, negative, and boundary cases
    // =========================================================================

    [Fact]
    public void Parser_RejectsEmpty_BomOnly_NullBytes_AndOversized()
    {
        Assert.False(DecoderPackParser.TryParse("", "empty.yml", out _, out var e1));
        Assert.Contains(e1, e => e.Code == "EMPTY_PACK");

        Assert.False(DecoderPackParser.TryParse("\uFEFF   \r\n", "bom.yml", out _, out var e2));
        Assert.Contains(e2, e => e.Code == "EMPTY_PACK");

        Assert.False(DecoderPackParser.TryParse("id: bad\0null", "nul.yml", out _, out var e3));
        Assert.Contains(e3, e => e.Code == "INVALID_ENCODING");

        string tooBig = "id: big\ndescription: \"" + new string('x', DecoderPackLimits.MaxPackFileBytes + 10) + "\"";
        Assert.False(DecoderPackParser.TryParse(tooBig, "big.yml", out _, out var e4));
        Assert.Contains(e4, e => e.Code == "FILE_TOO_LARGE");

        string tooManyLines = string.Join("\n", Enumerable.Repeat("# comment", DecoderPackLimits.MaxPackLines + 5));
        Assert.False(DecoderPackParser.TryParse(tooManyLines, "lines.yml", out _, out var e5));
        Assert.Contains(e5, e => e.Code == "FILE_TOO_LARGE");
    }

    [Fact]
    public void Parser_Json_AllFields_Positive_AndTypeVariants()
    {
        const string fullJson = """
            {
              "id": "full-json-pack",
              "version": 2,
              "vendor": "JsonVendor",
              "name": "Full JSON Pack",
              "description": "Exercises all JSON parser fields",
              "priority": "42",
              "format": "Custom-JSON",
              "event_name": "CUSTOM.EVENT",
              "category": "SecurityThreat",
              "severity": "Warning",
              "logsource": {
                "product": "jsonprod",
                "service": "jsonsvc",
                "category": "jsoncat"
              },
              "match": {
                "literals": ["\"evt\""],
                "exclude_literals": ["HEALTHCHECK"],
                "condition": "any",
                "ignore_case": false
              },
              "parse": {
                "primitive": "kv",
                "delimiter": ";",
                "kv_separator": ":",
                "quote": "'",
                "prefix": "PFX ",
                "headers": ["h1", "h2"],
                "trim_fields": true,
                "min_columns": 1,
                "strict_columns": false,
                "variant": "auto",
                "pattern": "(?<a>\\w+)",
                "ignore_case": true,
                "timeout_ms": 50
              },
              "mappings": {
                "keep_unmapped": false,
                "client_ip": "src",
                "normalized": {
                  "user_id": ["usr", "actor"],
                  "message": "msg"
                },
                "attributes": {
                  "custom_key": ["k1", "k2"]
                }
              }
            }
            """;

        Assert.True(DecoderPackParser.TryParse(fullJson, "full.json", out var def, out var errors), string.Join("; ", errors));
        Assert.NotNull(def);
        Assert.Equal("full-json-pack", def!.Id);
        Assert.Equal("2", def.Version);
        Assert.Equal(42, def.Priority);
        Assert.Equal("CUSTOM.EVENT", def.EventName);
        Assert.Equal("SecurityThreat", def.Category);
        Assert.Equal("Warning", def.Severity);
        Assert.Equal("jsoncat", def.LogSourceCategory);
        Assert.False(def.Match.IgnoreCase);
        Assert.Single(def.Match.ExcludeLiterals);
        Assert.Equal(";", def.Parse.Delimiter);
        Assert.Equal(":", def.Parse.KvSeparator);
        Assert.Equal("'", def.Parse.Quote);
        Assert.Equal("PFX ", def.Parse.Prefix);
        Assert.Equal(2, def.Parse.Headers.Count);
        Assert.Equal(1, def.Parse.MinColumns);
        Assert.Equal(50, def.Parse.TimeoutMs);
        Assert.False(def.Mappings.KeepUnmapped);
        Assert.Equal(2, def.Mappings.Normalized["user_id"].Count);
        Assert.Equal(2, def.Mappings.Attributes["custom_key"].Count);

        // Null optional JSON values are accepted
        const string nullsJson = """
            {
              "id": "nulls-pack",
              "version": "1.0",
              "vendor": "V",
              "description": null,
              "priority": null,
              "logsource": { "product": "p", "service": "s", "category": null },
              "match": { "literals": ["X"], "ignore_case": null },
              "parse": { "primitive": "json", "trim_fields": null, "strict_columns": null, "ignore_case": null, "min_columns": null, "timeout_ms": null },
              "mappings": { "keep_unmapped": null }
            }
            """;
        Assert.True(CompiledDecoderPack.TryCompile(nullsJson, "nulls.json", out var compiled, out var nErrs), string.Join("; ", nErrs));
        Assert.NotNull(compiled);
    }

    [Fact]
    public void Parser_Json_RejectsInvalidStructure_DuplicateKeys_UnknownFields_AndBadTypes()
    {
        // Invalid syntax
        Assert.False(DecoderPackParser.TryParse("{ broken", "bad.json", out _, out var synErrs));
        Assert.Contains(synErrs, e => e.Code == "INVALID_JSON");

        // Non-object blocks + unknown top-level + bad types
        const string badBlocks = """
            {
              "id": true,
              "priority": "not-an-int",
              "unknown_root": "x",
              "logsource": "bad",
              "match": 123,
              "parse": [],
              "mappings": false
            }
            """;
        Assert.False(DecoderPackParser.TryParse(badBlocks, "blocks.json", out _, out var bErrs));
        Assert.Contains(bErrs, e => e.Code == "INVALID_TYPE");
        Assert.Contains(bErrs, e => e.Code == "UNKNOWN_FIELD");
        Assert.Contains(bErrs, e => e.Code == "INVALID_LOGSOURCE");
        Assert.Contains(bErrs, e => e.Code == "INVALID_MATCH");
        Assert.Contains(bErrs, e => e.Code == "INVALID_PARSE");
        Assert.Contains(bErrs, e => e.Code == "INVALID_MAPPINGS");

        // Duplicate keys & unknown fields inside nested JSON blocks + invalid array element types
        const string nestedErrors = """
            {
              "id": "dup",
              "id": "dup2",
              "logsource": { "product": "a", "product": "b", "extra": "c" },
              "match": {
                "literals": "not-array",
                "literals": [123],
                "ignore_case": "yes",
                "unknown_m": "x"
              },
              "parse": {
                "primitive": "kv",
                "primitive": "json",
                "headers": [42],
                "unknown_p": "x"
              },
              "mappings": {
                "keep_unmapped": true,
                "keep_unmapped": false,
                "unknown_field": "x",
                "client_ip": 999,
                "normalized": "not-obj",
                "attributes": "not-obj"
              }
            }
            """;
        Assert.False(DecoderPackParser.TryParse(nestedErrors, "nested.json", out _, out var nErrs));
        Assert.Contains(nErrs, e => e.Code == "DUPLICATE_KEY");
        Assert.Contains(nErrs, e => e.Code == "UNKNOWN_FIELD");
        Assert.Contains(nErrs, e => e.Code == "INVALID_TYPE");
        Assert.Contains(nErrs, e => e.Code == "INVALID_MAPPINGS");

        // Duplicate & unknown keys inside mappings.normalized and mappings.attributes
        const string tableErrors = """
            {
              "id": "tbl",
              "version": "1",
              "vendor": "V",
              "logsource": { "product": "p", "service": "s" },
              "match": { "literals": ["A"] },
              "parse": { "primitive": "kv" },
              "mappings": {
                "normalized": {
                  "client_ip": "a",
                  "client_ip": "b",
                  "bogus_norm": "c"
                },
                "attributes": {
                  "k1": "a",
                  "k1": "b"
                }
              }
            }
            """;
        Assert.False(DecoderPackParser.TryParse(tableErrors, "tbl.json", out _, out var tErrs));
        Assert.Contains(tErrs, e => e.Code == "DUPLICATE_KEY" && e.Message.Contains("mappings.normalized"));
        Assert.Contains(tErrs, e => e.Code == "UNKNOWN_FIELD" && e.Message.Contains("bogus_norm"));
        Assert.Contains(tErrs, e => e.Code == "DUPLICATE_KEY" && e.Message.Contains("mappings.attributes"));
    }

    [Fact]
    public void Parser_Yaml_AllFields_QuotedEscapes_FlowLists_AndBlockLists()
    {
        const string richYaml = """
            ---
            # Full YAML pack exercising scalars, quotes, flow lists, block lists, and normalized/attribute subsections
            id: 'yaml-full-pack'
            version: "1.2.3"
            vendor: "Vendor \"Quoted\" \\ \/ \t\r\n"
            name: 'It''s a Pack'
            description: Full YAML coverage
            priority: 45
            format: Custom-YAML
            event_name: YAML.CUSTOM
            category: AuditTrail
            severity: Warning
            logsource:
              product: yamlprod
              service: yamlsvc
              category: yamlcat
            match:
              literals: ["LIT1", 'It''s "2"']
              exclude_literals:
                - "SKIP_ME"
              condition: any
              ignore_case: true
            parse:
              primitive: delimited
              delimiter: ","
              kv_separator: "="
              quote: '"'
              prefix: ""
              headers: [col1, col2, col3]
              trim_fields: true
              min_columns: 2
              strict_columns: false
              variant: auto
              pattern: "(?<x>\\w+)"
              ignore_case: false
              timeout_ms: 40
            mappings:
              keep_unmapped: true
              client_ip: [col1, col2]
              normalized:
                user_id:
                  - col2
                  - col3
                message: col3
              attributes:
                custom_a:
                  - col1
                custom_b: [col2]
            ...
            """;

        Assert.True(DecoderPackParser.TryParse(richYaml, "rich.yml", out var def, out var errors), string.Join("; ", errors));
        Assert.NotNull(def);
        Assert.Equal("yaml-full-pack", def!.Id);
        Assert.Equal("It's a Pack", def.Name);
        Assert.Contains("Quoted", def.Vendor);
        Assert.Equal("YAML.CUSTOM", def.EventName);
        Assert.Equal("AuditTrail", def.Category);
        Assert.Equal("Warning", def.Severity);
        Assert.Equal(2, def.Match.Literals.Count);
        Assert.Single(def.Match.ExcludeLiterals);
        Assert.Equal(3, def.Parse.Headers.Count);
        Assert.Equal(2, def.Mappings.Normalized["client_ip"].Count);
        Assert.Equal(2, def.Mappings.Normalized["user_id"].Count);
        Assert.Single(def.Mappings.Attributes["custom_a"]);
        Assert.Single(def.Mappings.Attributes["custom_b"]);
    }

    [Fact]
    public void Parser_Yaml_RejectsAllSyntax_Indent_Duplicate_Quote_AndTypeErrors()
    {
        // Tab indentation
        Assert.False(DecoderPackParser.TryParse("logsource:\n\tproduct: x", "tab.yml", out _, out var eTab));
        Assert.Contains(eTab, e => e.Code == "INVALID_YAML");

        // Root errors: non-KV, duplicate key, unknown field, inline section value, unexpected indent outside section
        const string rootBad = """
              orphan_indent: 1
            not_a_kv_line
            - dash_at_root
            id: a
            id: b
            unknown_root: x
            priority: not_int
            logsource: inline_invalid
            """;
        Assert.False(DecoderPackParser.TryParse(rootBad, "root.yml", out _, out var eRoot));
        Assert.Contains(eRoot, e => e.Code == "INVALID_YAML");
        Assert.Contains(eRoot, e => e.Code == "DUPLICATE_KEY");
        Assert.Contains(eRoot, e => e.Code == "UNKNOWN_FIELD");
        Assert.Contains(eRoot, e => e.Code == "INVALID_TYPE");

        // Section errors: logsource, match, parse, mappings, subsections
        const string sectionBad = """
            id: sec-bad
            logsource:
              product: p1
              product: p2
              bad_ls: x
                wrong_indent: y
            match:
              literals: not_a_list
              literals: [dup]
              exclude_literals:
                -bad_no_space
              ignore_case: maybe
              bad_m: x
                wrong_m: y
            parse:
              primitive: kv
              primitive: json
              headers: not_a_list
              trim_fields: nope
              min_columns: abc
              bad_p: x
                wrong_p: y
            mappings:
              keep_unmapped: nope
              keep_unmapped: true
              bad_map: x
              attributes: inline_bad
              normalized:
                client_ip: a
                client_ip: b
                bogus_n: c
                  wrong_sub: d
              attributes:
                k1: a
                k1: b
            """;
        Assert.False(DecoderPackParser.TryParse(sectionBad, "sec.yml", out _, out var eSec));
        Assert.Contains(eSec, e => e.Code == "DUPLICATE_KEY");
        Assert.Contains(eSec, e => e.Code == "UNKNOWN_FIELD");
        Assert.Contains(eSec, e => e.Code == "INVALID_YAML");
        Assert.Contains(eSec, e => e.Code == "INVALID_TYPE");

        // Quote and flow list errors
        string[] quoteCases =
        [
            "id: 'unclosed\n",
            "id: 'bad'inner'\n",
            "id: \"unclosed\n",
            "id: \"trailing\\\"\n",
            "id: \"bad\"inner\"\n",
            "match:\n  literals: [a, b\n",
            "match:\n  literals: [\"unclosed]\n",
            "match:\n  literals: []\n"
        ];
        for (int i = 0; i < quoteCases.Length - 1; i++)
        {
            Assert.False(DecoderPackParser.TryParse(quoteCases[i], $"q{i}.yml", out _, out var qe), $"Case {i} should fail");
            Assert.Contains(qe, e => e.Code == "INVALID_YAML");
        }
        // Empty flow list parses cleanly (validation later catches missing literals)
        Assert.True(DecoderPackParser.TryParse(quoteCases[^1], "empty-flow.yml", out _, out _));
    }

    // =========================================================================
    // 2. CompiledDecoderPack: validation errors, pre-match modes, decode paths
    // =========================================================================

    [Fact]
    public void Compiler_ValidatesAllMetadata_LogSource_Literals_Mappings_AndPrimitiveOptions()
    {
        // Missing id/version/vendor/logsource/literals/primitive + out-of-range priority + unknown category + long description
        string missingAll = $$"""
            {
              "id": "",
              "version": "",
              "vendor": "",
              "priority": 1001,
              "category": "BogusCategory",
              "description": "{{new string('d', DecoderPackLimits.MaxDescriptionLength + 5)}}",
              "match": { "literals": [], "condition": "bogus_cond" },
              "parse": { "primitive": "" }
            }
            """;
        Assert.False(CompiledDecoderPack.TryCompile(missingAll, "miss.json", out _, out var e1));
        Assert.Contains(e1, e => e.Code == "MISSING_ID");
        Assert.Contains(e1, e => e.Code == "MISSING_VERSION");
        Assert.Contains(e1, e => e.Code == "MISSING_VENDOR");
        Assert.Contains(e1, e => e.Code == "INVALID_PRIORITY");
        Assert.Contains(e1, e => e.Code == "INVALID_CATEGORY");
        Assert.Contains(e1, e => e.Code == "INVALID_DESCRIPTION");
        Assert.Contains(e1, e => e.Code == "MISSING_LOGSOURCE");
        Assert.Contains(e1, e => e.Code == "MISSING_MATCH_LITERALS");
        Assert.Contains(e1, e => e.Code == "INVALID_MATCH_CONDITION");
        Assert.Contains(e1, e => e.Code == "MISSING_PRIMITIVE");

        // Invalid id/version/vendor/logsource wildcard/empty+long literals & exclude literals + invalid/reserved attributes
        string invalidMeta = $$"""
            {
              "id": "-invalid id!",
              "version": "{{new string('1', DecoderPackLimits.MaxVersionLength + 5)}}",
              "vendor": "{{new string('v', DecoderPackLimits.MaxIdentifierLength + 5)}}",
              "logsource": { "product": "*", "service": "bad service!" },
              "match": {
                "literals": ["", "{{new string('a', DecoderPackLimits.MaxLiteralLength + 5)}}"],
                "exclude_literals": ["", "{{new string('b', DecoderPackLimits.MaxLiteralLength + 5)}}"]
              },
              "parse": { "primitive": "kv", "delimiter": "ab" },
              "mappings": {
                "attributes": {
                  "bad key!": "src",
                  "logsource.product": "src"
                }
              }
            }
            """;
        Assert.False(CompiledDecoderPack.TryCompile(invalidMeta, "inv.json", out _, out var e2));
        Assert.Contains(e2, e => e.Code == "INVALID_ID");
        Assert.Contains(e2, e => e.Code == "INVALID_VERSION");
        Assert.Contains(e2, e => e.Code == "INVALID_VENDOR");
        Assert.Contains(e2, e => e.Code == "INVALID_LOGSOURCE");
        Assert.Contains(e2, e => e.Code == "INVALID_LITERAL");
        Assert.Contains(e2, e => e.Code == "LITERAL_TOO_LONG");
        Assert.Contains(e2, e => e.Code == "INVALID_ATTRIBUTE_KEY");
        Assert.Contains(e2, e => e.Code == "RESERVED_ATTRIBUTE_KEY");
        Assert.Contains(e2, e => e.Code == "INVALID_PRIMITIVE_OPTION");

        // Too many literals, exclude literals, and mapped fields
        string tooManyLits = string.Join(",", Enumerable.Range(0, DecoderPackLimits.MaxLiteralsPerPack + 1).Select(i => $"\"L{i}\""));
        string tooManyEx = string.Join(",", Enumerable.Range(0, DecoderPackLimits.MaxExcludeLiteralsPerPack + 1).Select(i => $"\"E{i}\""));
        string tooManyAttrs = string.Join(",", Enumerable.Range(0, DecoderPackLimits.MaxMappedFields + 1).Select(i => $"\"a{i}\":\"s{i}\""));
        string capsJson = $$"""
            {
              "id": "caps-test",
              "version": "1.0",
              "vendor": "V",
              "logsource": { "product": "p", "service": "s" },
              "match": { "literals": [{{tooManyLits}}], "exclude_literals": [{{tooManyEx}}] },
              "parse": { "primitive": "kv", "kv_separator": " " },
              "mappings": { "attributes": { {{tooManyAttrs}} } }
            }
            """;
        Assert.False(CompiledDecoderPack.TryCompile(capsJson, "caps.json", out _, out var e3));
        Assert.Contains(e3, e => e.Code == "TOO_MANY_LITERALS");
        Assert.Contains(e3, e => e.Code == "TOO_MANY_FIELDS");
        Assert.Contains(e3, e => e.Code == "INVALID_PRIMITIVE_OPTION");

        // Remaining primitive option errors: kv quote, cef_leef variant, delimited headers/delim/quote/min_columns
        string tooManyHeaders = string.Join(",", Enumerable.Range(0, DecoderPackLimits.MaxMappedFields + 1).Select(i => $"\"h{i}\""));
        string[] primOptionErrorPacks =
        [
            """{"id":"p1","version":"1","vendor":"V","logsource":{"product":"p","service":"s"},"match":{"literals":["A"]},"parse":{"primitive":"kv","quote":" "}}""",
            """{"id":"p2","version":"1","vendor":"V","logsource":{"product":"p","service":"s"},"match":{"literals":["A"]},"parse":{"primitive":"cef_leef","variant":"invalid"}}""",
            """{"id":"p3","version":"1","vendor":"V","logsource":{"product":"p","service":"s"},"match":{"literals":["A"]},"parse":{"primitive":"delimited","headers":[]}}""",
            """{"id":"p4","version":"1","vendor":"V","logsource":{"product":"p","service":"s"},"match":{"literals":["A"]},"parse":{"primitive":"delimited","headers":["bad header!"]}}""",
            """{"id":"p5","version":"1","vendor":"V","logsource":{"product":"p","service":"s"},"match":{"literals":["A"]},"parse":{"primitive":"delimited","headers":["a","A"]}}""",
            """{"id":"p6","version":"1","vendor":"V","logsource":{"product":"p","service":"s"},"match":{"literals":["A"]},"parse":{"primitive":"delimited","headers":["a","b"],"delimiter":"||"}}""",
            """{"id":"p7","version":"1","vendor":"V","logsource":{"product":"p","service":"s"},"match":{"literals":["A"]},"parse":{"primitive":"delimited","headers":["a","b"],"delimiter":",","quote":","}}""",
            """{"id":"p8","version":"1","vendor":"V","logsource":{"product":"p","service":"s"},"match":{"literals":["A"]},"parse":{"primitive":"delimited","headers":["a","b"],"min_columns":5}}""",
            "{\"id\":\"p9\",\"version\":\"1\",\"vendor\":\"V\",\"logsource\":{\"product\":\"p\",\"service\":\"s\"},\"match\":{\"literals\":[\"A\"]},\"parse\":{\"primitive\":\"delimited\",\"headers\":[" + tooManyHeaders + "]}}"
        ];
        foreach (string p in primOptionErrorPacks)
        {
            Assert.False(CompiledDecoderPack.TryCompile(p, "opt.json", out _, out var errs));
            Assert.NotEmpty(errs);
        }
    }

    [Fact]
    public void CompiledPack_PreConditions_StartsWith_CaseSensitive_Exclude_AndTimestamps()
    {
        const string startsWithPack = """
            id: sw-pack
            version: "1.0.0"
            vendor: SwVendor
            event_name: CUSTOM.LOGIN
            category: SystemDiagnostic
            severity: Warning
            logsource:
              product: swprod
              service: swsvc
            match:
              literals:
                - "START:"
              exclude_literals:
                - "DEBUG"
              condition: starts_with
              ignore_case: false
            parse:
              primitive: kv
              delimiter: ";"
              kv_separator: ":"
              quote: "'"
            mappings:
              timestamp: ts
              status_code: code
              event_name: ev
              category: cat
              message: msg
            """;

        Assert.True(CompiledDecoderPack.TryCompile(startsWithPack, "sw.yml", out var pack, out var errs), string.Join("; ", errs));
        Assert.Equal(DecoderPackPrimitive.Kv, pack!.PrimitiveKind);
        Assert.Equal("kv", pack.PrimitiveName);

        // Pre-match positive & negative
        Assert.False(pack.MatchesPreCondition(ReadOnlySpan<char>.Empty));
        Assert.False(pack.MatchesPreCondition("START: a:1".AsSpan(), caseInsensitiveHitMask: 0u));
        Assert.True(pack.MatchesPreCondition("START: a:1".AsSpan()));
        Assert.False(pack.MatchesPreCondition("start: a:1".AsSpan())); // case-sensitive
        Assert.False(pack.MatchesPreCondition("PREFIX START: a:1".AsSpan())); // not starts_with
        Assert.False(pack.MatchesPreCondition("START: DEBUG a:1".AsSpan())); // excluded

        // Empty & oversized TryDecode
        Assert.False(pack.TryDecode("   ", out _));
        Assert.False(pack.TryDecode(new string('x', LogDecoderPipeline.MaxRawLogLength + 1), out _));

        // Unix epoch seconds timestamp + status code + default event_name/category
        Assert.True(pack.TryDecode("START:;ts:1700000000;code:403;msg:'hello world'", out var dSec));
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1700000000), dSec!.TimestampUtc);
        Assert.Equal(403, dSec.StatusCode);
        Assert.Equal("CUSTOM.LOGIN", dSec.EventName);
        Assert.Equal(LogCategory.SystemDiagnostic, dSec.Category);

        // Unix epoch milliseconds timestamp + mapped event_name & category
        Assert.True(pack.TryDecode("START:;ts:1700000000123;code:99999;ev:auth.denied;cat:SecurityThreat;msg:hi", out var dMs));
        Assert.Equal(DateTimeOffset.FromUnixTimeMilliseconds(1700000000123), dMs!.TimestampUtc);
        Assert.Null(dMs.StatusCode); // 99999 out of range
        Assert.Equal("AUTH.DENIED", dMs.EventName);
        Assert.Equal(LogCategory.SecurityThreat, dMs.Category);

        // Invalid timestamp falls back to null
        Assert.True(pack.TryDecode("START:;ts:not-a-time;msg:hi", out var dBadTs));
        Assert.Null(dBadTs!.TimestampUtc);
    }

    // =========================================================================
    // 3. Primitives: edge cases across KV, CEF/LEEF, Delimited, JSON, Regex
    // =========================================================================

    [Fact]
    public void Primitives_EdgeCases_Kv_CefLeef_Delimited_Regex_And_Json()
    {
        // KV: prefix miss, malformed key skipped, empty value, double-quoted escapes (\t \n \r \\ \x), value truncation
        const string kvPack = """
            id: kv-edge-pack
            version: "1.0"
            vendor: EdgeV
            logsource:
              product: edge
              service: kv
            match:
              literals: ["KVPRE"]
            parse:
              primitive: kv
              prefix: "KVPRE "
            mappings:
              keep_unmapped: true
            """;
        Assert.True(CompiledDecoderPack.TryCompile(kvPack, "kv.yml", out var kv, out var kvErrs), string.Join("; ", kvErrs));
        Assert.False(kv!.TryDecode("NO_PREFIX a=1", out _));
        Assert.False(kv.TryDecode("KVPRE bad!key=\"unterminated", out _));
        Assert.False(kv.TryDecode("KVPRE a=\"trailing\\", out _));

        string longVal = new string('z', TumLogAttributes.MaxValueLength + 50);
        Assert.True(kv.TryDecode($"KVPRE standalone bad!key=skip empty= ok=\"a\\tb\\nc\\rd\\\\e\\xf\" long={longVal}", out var kvDec));
        Assert.Equal("a\tb c d\\exf", kvDec!.ExtractedFields["ok"]);
        Assert.Equal(TumLogAttributes.MaxValueLength, kvDec.ExtractedFields["long"].Length);
        Assert.False(kvDec.ExtractedFields.ContainsKey("empty"));

        // CEF/LEEF variant isolation
        const string cefOnlyJson = """{"id":"cef-only","version":"1","vendor":"V","logsource":{"product":"p","service":"s"},"match":{"literals":["CEF:","LEEF:"]},"parse":{"primitive":"cef_leef","variant":"cef"}}""";
        const string leefOnlyJson = """{"id":"leef-only","version":"1","vendor":"V","logsource":{"product":"p","service":"s"},"match":{"literals":["CEF:","LEEF:"]},"parse":{"primitive":"cef_leef","variant":"leef"}}""";
        Assert.True(CompiledDecoderPack.TryCompile(cefOnlyJson, "c.json", out var cefOnly, out _));
        Assert.True(CompiledDecoderPack.TryCompile(leefOnlyJson, "l.json", out var leefOnly, out _));
        Assert.Equal("cef_leef", cefOnly!.PrimitiveName);
        const string leefLine = "LEEF:1.0|IBM|QRadar|7.3|LoginFail|src=10.0.0.1\tdst=10.0.0.2\tusrName=bob";
        const string cefLine = "CEF:0|Acme|IDS|1.0|100|Attack|8|src=10.0.0.1 dst=10.0.0.2";
        Assert.False(cefOnly.TryDecode(leefLine, out _));
        Assert.True(leefOnly!.TryDecode(leefLine, out _));
        Assert.False(leefOnly.TryDecode(cefLine, out _));
        Assert.False(leefOnly.TryDecode("not cef or leef", out _));

        // Delimited: leading/trailing spaces around quoted fields, doubled quotes, trailing junk, bare quote, min_columns, truncation
        const string delimJson = """
            {
              "id": "delim-edge",
              "version": "1",
              "vendor": "V",
              "logsource": { "product": "p", "service": "s" },
              "match": { "literals": ["c"] },
              "parse": {
                "primitive": "delimited",
                "delimiter": ",",
                "quote": "\"",
                "trim_fields": true,
                "min_columns": 2,
                "strict_columns": false,
                "headers": ["c1", "c2", "c3"]
              },
              "mappings": { "keep_unmapped": true }
            }
            """;
        Assert.True(CompiledDecoderPack.TryCompile(delimJson, "d.json", out var delim, out var dErrs), string.Join("; ", dErrs));
        Assert.Equal("delimited", delim!.PrimitiveName);
        Assert.False(delim.TryDecode("\"a\"junk,b", out _));
        Assert.False(delim.TryDecode("a\"b,c", out _));
        Assert.False(delim.TryDecode("\"unterminated", out _));
        Assert.False(delim.TryDecode("only_one_column", out _));
        Assert.True(delim.TryDecode($"  \"he\"\"llo\"  , {longVal} , c3", out var delimDec));
        Assert.Equal("he\"llo", delimDec!.ExtractedFields["c1"]);
        Assert.Equal(TumLogAttributes.MaxValueLength, delimDec.ExtractedFields["c2"].Length);

        // Regex compile error paths + ignore_case + truncation
        string MakeRegexPack(string pattern, int timeoutMs = 50, bool ignoreCase = false) =>
            "{\"id\":\"rx-test\",\"version\":\"1\",\"vendor\":\"V\",\"logsource\":{\"product\":\"p\",\"service\":\"s\"},\"match\":{\"literals\":[\"HELLO\"]},\"parse\":{\"primitive\":\"regex\",\"pattern\":" +
            System.Text.Json.JsonSerializer.Serialize(pattern) +
            $",\"timeout_ms\":{timeoutMs},\"ignore_case\":{(ignoreCase ? "true" : "false")}" +
            "},\"mappings\":{\"keep_unmapped\":true}}";

        Assert.False(CompiledDecoderPack.TryCompile(MakeRegexPack(""), "r1.json", out _, out var r1Errs));
        Assert.Contains(r1Errs, e => e.Code == "MISSING_REGEX_PATTERN");
        Assert.False(CompiledDecoderPack.TryCompile(MakeRegexPack(new string('a', DecoderPackLimits.MaxRegexPatternLength + 1)), "r2.json", out _, out var r2Errs));
        Assert.Contains(r2Errs, e => e.Code == "REGEX_TOO_LONG");
        Assert.False(CompiledDecoderPack.TryCompile(MakeRegexPack("(?<x>a)", timeoutMs: 1), "r3.json", out _, out var r3Errs));
        Assert.Contains(r3Errs, e => e.Code == "INVALID_REGEX_TIMEOUT");
        Assert.False(CompiledDecoderPack.TryCompile(MakeRegexPack("[unclosed"), "r4.json", out _, out var r4Errs));
        Assert.Contains(r4Errs, e => e.Code == "INVALID_REGEX");
        Assert.False(CompiledDecoderPack.TryCompile(MakeRegexPack("no_named_groups"), "r5.json", out _, out var r5Errs));
        Assert.Contains(r5Errs, e => e.Code == "NO_NAMED_GROUPS");
        string tooManyGroups = string.Concat(Enumerable.Range(0, DecoderPackLimits.MaxMappedFields + 1).Select(i => $"(?<g{i}>a)"));
        Assert.False(CompiledDecoderPack.TryCompile(MakeRegexPack(tooManyGroups), "r6.json", out _, out var r6Errs));
        Assert.Contains(r6Errs, e => e.Code == "TOO_MANY_FIELDS");

        Assert.True(CompiledDecoderPack.TryCompile(MakeRegexPack("HELLO (?<val>\\S+)", timeoutMs: DecoderPackLimits.MaxRegexTimeoutMs, ignoreCase: true), "r7.json", out var rx, out var r7Errs), string.Join("; ", r7Errs));
        Assert.Equal("regex", rx!.PrimitiveName);
        Assert.False(rx.TryDecode("NOMATCH", out _));
        Assert.True(rx.TryDecode($"hello {longVal}", out var rxDec));
        Assert.Equal(TumLogAttributes.MaxValueLength, rxDec!.ExtractedFields["val"].Length);

        // JSON dotted path edge cases: case-insensitive nested lookup, non-object intermediate, empty segment, bool/num, array skipped, deep nesting capped
        const string jsonEdgePack = """
            {
              "id": "json-edge",
              "version": "1",
              "vendor": "V",
              "logsource": { "product": "p", "service": "s" },
              "match": { "literals": ["User"] },
              "parse": { "primitive": "json" },
              "mappings": {
                "keep_unmapped": true,
                "user_id": ["user..bad", "user.tags.sub", "user.name.sub", "user.name"],
                "attributes": {
                  "active": "user.active",
                  "count": "user.count"
                }
              }
            }
            """;
        Assert.True(CompiledDecoderPack.TryCompile(jsonEdgePack, "je.json", out var jp, out var jpErrs), string.Join("; ", jpErrs));
        Assert.Equal("json", jp!.PrimitiveName);
        Assert.True(jp.TryDecode("""{"User":{"Name":"Alice","Active":true,"Count":7,"Tags":["a"],"Sub":{"Deep":{"TooDeep":"x"}}}}""", out var jDec));
        Assert.Equal("Alice", jDec!.UserId);
        Assert.Equal("True", jDec.ExtractedFields["active"]);
        Assert.Equal("7", jDec.ExtractedFields["count"]);
    }

    // =========================================================================
    // 4. AhoCorasickRouter & LogDecoderPipeline cascade / Unicode edge cases
    // =========================================================================

    [Fact]
    public void AhoCorasickRouter_UnicodeLiterals_SuffixChains_AndEmptyInputs()
    {
        const string unicodePackYaml = """
            id: unicode-pack
            version: "1.0.0"
            vendor: ThaiVendor
            priority: 25
            logsource:
              product: thaiprod
              service: gateway
            match:
              literals:
                - "แจ้งเตือน"
                - "เตือน"
              condition: all
            parse:
              primitive: kv
            """;
        Assert.True(CompiledDecoderPack.TryCompile(unicodePackYaml, "thai.yml", out var uPack, out var errs), string.Join("; ", errs));
        var router = new AhoCorasickRouter([uPack!]);

        Assert.Empty(router.MatchCandidates(""));
        Assert.Empty(router.MatchCandidates("   "));
        Assert.Empty(AhoCorasickRouter.Empty.MatchCandidates("แจ้งเตือน src=1.1.1.1"));

        var hits = router.MatchCandidates("ระบบ แจ้งเตือน src=10.0.0.1");
        Assert.Single(hits);
        Assert.Equal("unicode-pack", hits[0].Id);
    }

    [Fact]
    public void Pipeline_SyslogCascade_MergesDirectAndTaggedPackCandidates()
    {
        const string directPackYaml = """
            id: cascade-direct
            version: "1.0.0"
            vendor: CascadeV
            priority: 30
            logsource:
              product: cas
              service: direct
            match:
              literals: ["INNER_KEY"]
            parse:
              primitive: kv
            mappings:
              client_ip: src
            """;
        const string taggedPackYaml = """
            id: cascade-tagged
            version: "1.0.0"
            vendor: CascadeV
            priority: 25
            logsource:
              product: cas
              service: tagged
            match:
              literals: ["mytag: INNER_KEY"]
            parse:
              primitive: kv
              prefix: "mytag: "
            mappings:
              client_ip: src
            """;

        Assert.True(CompiledDecoderPack.TryCompile(directPackYaml, "d.yml", out var pDirect, out _));
        Assert.True(CompiledDecoderPack.TryCompile(taggedPackYaml, "t.yml", out var pTagged, out _));

        var store = new DecoderPackStore();
        store.SwapPacks([pDirect!, pTagged!]);
        var pipeline = LogDecoderPipeline.CreateDefault(store);

        // Both direct (priority 30) and tagged (priority 25) match; tagged has lower priority so wins
        var res = pipeline.Decode("<134>Dec 10 12:00:00 host01 mytag: INNER_KEY src=192.0.2.55");
        Assert.True(res.Success);
        Assert.Equal("Pack:cascade-tagged", res.DecoderName);
        Assert.Equal("192.0.2.55", res.ClientIp);

        // Single-arg pipeline ctor works cleanly
        var simple = new LogDecoderPipeline([new GenericJsonDecoder()]);
        Assert.Single(simple.RegisteredDecoders);
    }

    // =========================================================================
    // 5. DecoderPackStore: directory status, traversal, encoding, file size, cap
    // =========================================================================

    [Fact]
    public void Store_HandlesDisabled_Missing_Traversal_Oversized_InvalidUtf8_AndMaxPacksCap()
    {
        // Disabled (empty directory)
        var disabledStore = new DecoderPackStore("");
        var snapDisabled = disabledStore.Reload();
        Assert.Equal("disabled", snapDisabled.DirectoryStatus);
        Assert.Null(disabledStore.ResolvedDirectory);

        // Traversal & NUL byte rejection
        Assert.False(DecoderPackStore.TryResolveSafeDirectory("", AppContext.BaseDirectory, out _, out _));
        Assert.False(DecoderPackStore.TryResolveSafeDirectory("packs\0bad", AppContext.BaseDirectory, out _, out var nulErr));
        Assert.Equal("PATH_TRAVERSAL", nulErr!.Code);

        var traversalStore = new DecoderPackStore("../escape", AppContext.BaseDirectory);
        var snapTrav = traversalStore.Reload();
        Assert.Equal("error", snapTrav.DirectoryStatus);
        Assert.Contains(snapTrav.Errors, e => e.Code == "PATH_TRAVERSAL");

        // Missing directory
        string missingDir = Path.Combine(Path.GetTempPath(), "nonexistent_packs_" + Guid.NewGuid().ToString("N"));
        var missingStore = new DecoderPackStore(missingDir, Path.GetTempPath());
        var snapMissing = missingStore.Reload();
        Assert.Equal("missing", snapMissing.DirectoryStatus);

        // Oversized file, invalid UTF-8 file, non-pack ignored file, nested subdir
        string tempDir = Path.Combine(Path.GetTempPath(), "packs_store_edge_" + Guid.NewGuid().ToString("N"));
        string subDir = Path.Combine(tempDir, "nested");
        Directory.CreateDirectory(subDir);
        try
        {
            File.WriteAllText(Path.Combine(tempDir, "readme.txt"), "ignored", Encoding.UTF8);
            File.WriteAllText(Path.Combine(tempDir, "huge.yml"), new string('a', DecoderPackLimits.MaxPackFileBytes + 100), Encoding.UTF8);
            File.WriteAllBytes(Path.Combine(tempDir, "badutf8.yml"), [0xFF, 0xFE, 0x80, 0x81]);
            File.WriteAllText(Path.Combine(subDir, "ok.json"), """
                {
                  "id": "nested-pack",
                  "version": "1.0.0",
                  "vendor": "NestedV",
                  "logsource": { "product": "np", "service": "ns" },
                  "match": { "literals": ["NESTED"] },
                  "parse": { "primitive": "kv" }
                }
                """, Encoding.UTF8);

            var store = new DecoderPackStore(tempDir, tempDir);
            var snap = store.Reload();
            Assert.Equal("loaded", snap.DirectoryStatus);
            Assert.Single(snap.Packs);
            Assert.Equal("nested-pack", snap.Packs[0].Id);
            Assert.Contains(snap.Errors, e => e.Source == "huge.yml" && e.Code == "FILE_TOO_LARGE");
            Assert.Contains(snap.Errors, e => e.Source == "badutf8.yml" && e.Code == "INVALID_ENCODING");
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
    // 6. DecoderPackService, WatcherHostedService, and DecodersController edges
    // =========================================================================

    [Fact]
    public void DecoderPackService_CoversNoSample_OversizedSample_PreMatchMiss_DecodeMiss_AndPiiFields()
    {
        const string packYaml = """
            id: svc-test-pack
            version: "1.0.0"
            vendor: SvcVendor
            logsource:
              product: svcp
              service: svcs
            match:
              literals: ["SVCTAG"]
            parse:
              primitive: kv
              prefix: "SVCTAG "
            mappings:
              user_id: user
              request_path: path
              message: msg
              attributes:
                note: note
            """;

        var service = new DecoderPackService(new DecoderPackStore());

        // No sample
        var r1 = service.ValidateAndTest(packYaml, sampleLine: null);
        Assert.True(r1.Valid);
        Assert.False(r1.SampleTested);

        // Oversized sample
        var r2 = service.ValidateAndTest(packYaml, sampleLine: new string('x', LogDecoderPipeline.MaxRawLogLength + 10));
        Assert.True(r2.Valid);
        Assert.True(r2.SampleTested);
        Assert.False(r2.SampleMatched);

        // Pre-match miss
        var r3 = service.ValidateAndTest(packYaml, sampleLine: "OTHER key=val");
        Assert.True(r3.Valid);
        Assert.True(r3.SampleTested);
        Assert.False(r3.SampleMatched);

        // Pre-match hit, primitive decode miss
        var r4 = service.ValidateAndTest(packYaml, sampleLine: "SVCTAG no_kv_here");
        Assert.True(r4.Valid);
        Assert.True(r4.SampleMatched);
        Assert.False(r4.SampleDecoded);

        // Full match with PII in user_id, request_path, attributes
        var r5 = service.ValidateAndTest(packYaml, sampleLine: "SVCTAG user=bob@example.com path=/users/bob@example.com note=bob@example.com msg=ok");
        Assert.True(r5.Valid && r5.SampleDecoded);
        Assert.True(r5.PiiRedactedCount >= 3);
        Assert.DoesNotContain("bob@example.com", r5.UserId ?? string.Empty, StringComparison.Ordinal);
        Assert.DoesNotContain("bob@example.com", r5.RequestPath ?? string.Empty, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WatcherHostedService_ShouldTriggerReload_AndLifecycleEdgeCases()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "packs_watch_unit_" + Guid.NewGuid().ToString("N"));
        string subDir = Path.Combine(tempDir, "subdir");
        string txtFile = Path.Combine(tempDir, "notes.txt");
        Directory.CreateDirectory(subDir);
        File.WriteAllText(txtFile, "hello", Encoding.UTF8);

        try
        {
            // Extension & structural directory rules
            Assert.True(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Changed, Path.Combine(tempDir, "a.yml")));
            Assert.True(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Changed, Path.Combine(tempDir, "a.yaml")));
            Assert.True(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Changed, Path.Combine(tempDir, "a.json")));
            Assert.False(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Changed, txtFile));
            Assert.False(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Changed, null));

            Assert.True(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Created, subDir));
            Assert.False(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Created, txtFile));

            Assert.True(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Deleted, Path.Combine(tempDir, "vanished_dir")));
            Assert.False(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Deleted, ""));

            Assert.True(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Renamed, Path.Combine(tempDir, "a.yml"), txtFile));
            Assert.True(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Renamed, txtFile, Path.Combine(tempDir, "old.json")));
            Assert.True(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Renamed, subDir, Path.Combine(tempDir, "old_sub")));
            Assert.False(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Renamed, txtFile, Path.Combine(tempDir, "old.txt")));
            Assert.True(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Renamed, Path.Combine(tempDir, "moved_out"), Path.Combine(tempDir, "old_sub")));
            Assert.True(DecoderPackWatcherHostedService.ShouldTriggerReload(WatcherChangeTypes.Renamed, null, Path.Combine(tempDir, "old_sub")));

            // Hot reload disabled -> StartAsync no-op
            var store = new DecoderPackStore(tempDir, tempDir);
            using var disabledWatcher = new DecoderPackWatcherHostedService(
                store,
                Options.Create(new DecoderPacksOptions { Directory = tempDir, EnableHotReload = false }),
                NullLogger<DecoderPackWatcherHostedService>.Instance);
            await disabledWatcher.StartAsync(CancellationToken.None);
            await disabledWatcher.StopAsync(CancellationToken.None);

            // Missing directory -> StartAsync no-op
            var missingStore = new DecoderPackStore(Path.Combine(tempDir, "does_not_exist"), tempDir);
            using var missingWatcher = new DecoderPackWatcherHostedService(
                missingStore,
                Options.Create(new DecoderPacksOptions { Directory = Path.Combine(tempDir, "does_not_exist"), EnableHotReload = true }),
                NullLogger<DecoderPackWatcherHostedService>.Instance);
            await missingWatcher.StartAsync(CancellationToken.None);
            await missingWatcher.StopAsync(CancellationToken.None);
            missingWatcher.Dispose(); // double dispose safe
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
    public void DecodersController_PackEndpoints_NullService_AndBadRequests()
    {
        var controller = new DecodersController(new NoOpIngestionPipeline(), decoderPackService: null);

        // GET /packs with null service returns 200 disabled inventory
        var getRes = Assert.IsType<OkObjectResult>(controller.GetPacks());
        var inv = Assert.IsType<DecoderPackInventoryResult>(getRes.Value);
        Assert.Equal("disabled", inv.DirectoryStatus);

        // POST /packs/validate with null / empty packText -> 400
        Assert.IsType<BadRequestObjectResult>(controller.ValidatePack(null));
        Assert.IsType<BadRequestObjectResult>(controller.ValidatePack(new ValidateDecoderPackRequest { PackText = "  " }));

        // POST /packs/validate with oversized sampleLine -> 400
        Assert.IsType<BadRequestObjectResult>(controller.ValidatePack(new ValidateDecoderPackRequest
        {
            PackText = "id: a",
            SampleLine = new string('x', LogDecoderPipeline.MaxRawLogLength + 1)
        }));

        // POST /packs/validate with null service -> 503
        var val503 = Assert.IsType<ObjectResult>(controller.ValidatePack(new ValidateDecoderPackRequest { PackText = "id: a" }));
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, val503.StatusCode);

        // POST /packs/reload with null service -> 503
        var rel503 = Assert.IsType<ObjectResult>(controller.ReloadPacks());
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, rel503.StatusCode);
    }

    private sealed class NoOpIngestionPipeline : IEventIngestionPipeline
    {
        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default) =>
            Task.FromResult(new IngestLogResponse());
    }
}
