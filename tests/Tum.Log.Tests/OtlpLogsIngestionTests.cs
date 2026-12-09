// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>End-to-end and parser tests for OpenTelemetry OTLP/HTTP POST /v1/logs.</summary>
public sealed class OtlpLogsIngestionTests : IAsyncLifetime
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "otlp_ingest_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private HttpClient? _admin;
    private HttpClient? _anon;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_otlp",
            ["Auth:SigningKey"] = "otlp-ingest-test-signing-key-32-bytes-min!!!!",
            ["Auth:AdminPassword"] = "OtlpAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(OtlpLogsController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        var baseUri = new Uri(_app.Urls.First());
        _anon = new HttpClient { BaseAddress = baseUri };
        _admin = new HttpClient { BaseAddress = baseUri };

        var login = await _admin.PostAsJsonAsync("/api/auth/login", new LoginRequest
        {
            Username = "admin",
            Password = "OtlpAdmin!2026"
        });
        login.EnsureSuccessStatusCode();
        var auth = await login.Content.ReadFromJsonAsync<LoginResponse>();
        _admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth!.Token);
    }

    public async Task DisposeAsync()
    {
        _admin?.Dispose();
        _anon?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    [Fact]
    public async Task Unauthenticated_Request_Is_Rejected_And_Controller_Requires_LogsIngest_Policy()
    {
        var authorizeAttr = typeof(OtlpLogsController).GetCustomAttribute<AuthorizeAttribute>();
        Assert.NotNull(authorizeAttr);
        Assert.Equal(SiemPermissions.LogsIngest, authorizeAttr!.Policy);

        using var content = new StringContent("{\"resourceLogs\":[]}", Encoding.UTF8, "application/json");
        var resp = await _anon!.PostAsync("/v1/logs", content);
        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }

    [Fact]
    public async Task Valid_Otlp_Json_Payload_Is_Parsed_PiiRedacted_And_Sealed_To_Worm_Ledger()
    {
        string json = """
        {
          "resourceLogs": [
            {
              "resource": {
                "attributes": [
                  { "key": "service.name", "value": { "stringValue": "checkout-api" } },
                  { "key": "host.name", "value": { "stringValue": "prod-node-01" } }
                ]
              },
              "scopeLogs": [
                {
                  "scope": { "name": "otlp.test" },
                  "logRecords": [
                    {
                      "timeUnixNano": "1733700000000000000",
                      "severityNumber": 17,
                      "severityText": "ERROR",
                      "body": { "stringValue": "OTLP-JSON-MARKER failed login for citizen 1101700203450" },
                      "attributes": [
                        { "key": "event.name", "value": { "stringValue": "OTLP.JSON.AUTH_FAIL" } },
                        { "key": "client.address", "value": { "stringValue": "10.55.12.34" } }
                      ]
                    }
                  ]
                }
              ]
            }
          ]
        }
        """;

        using var content = new StringContent(json, Encoding.UTF8, "application/json");
        var resp = await _admin!.PostAsync("/v1/logs", content);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        Assert.Equal(1, doc.RootElement.GetProperty("receivedRecords").GetInt32());
        Assert.Equal(1, doc.RootElement.GetProperty("sealedRecords").GetInt32());
        Assert.Equal(0, doc.RootElement.GetProperty("partialSuccess").GetProperty("rejectedLogRecords").GetInt32());

        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(20);
        var entry = Assert.Single(ledger, e => e.PayloadSanitized != null && e.PayloadSanitized.Contains("OTLP-JSON-MARKER"));
        Assert.Equal("OTLP.JSON.AUTH_FAIL", entry.EventName);
        Assert.DoesNotContain("1101700203450", entry.PayloadSanitized);
    }

    [Fact]
    public async Task Valid_Otlp_Protobuf_Payload_Is_Parsed_And_Sealed_To_Worm_Ledger()
    {
        byte[] proto = BuildMinimalOtlpProtobuf(
            serviceName: "pb-auth-service",
            severityText: "WARN",
            bodyText: "OTLP-PROTO-MARKER token refresh denied",
            eventName: "OTLP.PROTO.DENIED");

        using var content = new ByteArrayContent(proto);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/x-protobuf");
        var resp = await _admin!.PostAsync("/v1/logs", content);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Equal("application/x-protobuf", resp.Content.Headers.ContentType?.MediaType);

        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(20);
        var entry = Assert.Single(ledger, e => e.PayloadSanitized != null && e.PayloadSanitized.Contains("OTLP-PROTO-MARKER"));
        Assert.Equal("OTLP.PROTO.DENIED", entry.EventName);
    }

    [Fact]
    public async Task Gzip_Encoded_Otlp_Json_Is_Decompressed_And_Wrong_Type_ResourceLogs_Returns_400()
    {
        string json = """
        {
          "resourceLogs": [
            {
              "scopeLogs": [
                {
                  "logRecords": [
                    {
                      "body": { "stringValue": "OTLP-GZIP-MARKER compressed batch" },
                      "attributes": [
                        { "key": "event.name", "value": { "stringValue": "OTLP.GZIP.OK" } }
                      ]
                    }
                  ]
                }
              ]
            }
          ]
        }
        """;

        byte[] gzBytes;
        using (var ms = new MemoryStream())
        {
            using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            {
                byte[] raw = Encoding.UTF8.GetBytes(json);
                gz.Write(raw, 0, raw.Length);
            }
            gzBytes = ms.ToArray();
        }

        using var gzContent = new ByteArrayContent(gzBytes);
        gzContent.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        gzContent.Headers.ContentEncoding.Add("gzip");
        var gzResp = await _admin!.PostAsync("/v1/logs", gzContent);
        Assert.Equal(HttpStatusCode.OK, gzResp.StatusCode);

        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(20);
        Assert.Contains(ledger, e => e.EventName == "OTLP.GZIP.OK");

        using var wrongType = new StringContent("{\"resourceLogs\":{}}", Encoding.UTF8, "application/json");
        var wrongResp = await _admin!.PostAsync("/v1/logs", wrongType);
        Assert.Equal(HttpStatusCode.BadRequest, wrongResp.StatusCode);

        using var wrongWrapper = new StringContent("{\"resourceLogs\":[{\"scopeLogs\":[{\"logRecords\":[{\"body\":{\"arrayValue\":5}}]}]}]}", Encoding.UTF8, "application/json");
        var wrongWrapperResp = await _admin!.PostAsync("/v1/logs", wrongWrapper);
        Assert.Equal(HttpStatusCode.BadRequest, wrongWrapperResp.StatusCode);
    }

    [Fact]
    public async Task Malformed_Json_And_Truncated_Protobuf_Return_BadRequest()
    {
        using var badJson = new StringContent("{not valid json", Encoding.UTF8, "application/json");
        var jsonResp = await _admin!.PostAsync("/v1/logs", badJson);
        Assert.Equal(HttpStatusCode.BadRequest, jsonResp.StatusCode);

        byte[] truncatedProto = [0x0A, 0x20, 0x0A, 0x05];
        using var badProto = new ByteArrayContent(truncatedProto);
        badProto.Headers.ContentType = new MediaTypeHeaderValue("application/x-protobuf");
        var protoResp = await _admin!.PostAsync("/v1/logs", badProto);
        Assert.Equal(HttpStatusCode.BadRequest, protoResp.StatusCode);
    }

    [Fact]
    public async Task Unsupported_ContentType_Returns_415_And_Oversized_Payload_Returns_413()
    {
        using var plain = new StringContent("hello", Encoding.UTF8, "text/plain");
        var resp415 = await _admin!.PostAsync("/v1/logs", plain);
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, resp415.StatusCode);

        using var scope = _app!.Services.CreateScope();
        var svc = scope.ServiceProvider.GetRequiredService<Tum.Siem.Application.Ports.Ingestion.IOtlpLogsIngestionService>();
        byte[] oversized = new byte[OtlpLogsParser.MaxPayloadBytes + 16];
        var serviceResult = await svc.IngestAsync(oversized, "application/json", "127.0.0.1");
        Assert.Equal(Tum.Siem.Application.Contracts.Ingestion.OtlpIngestOutcome.PayloadTooLarge, serviceResult.Outcome);

        var controller = new OtlpLogsController(svc)
        {
            ControllerContext = new Microsoft.AspNetCore.Mvc.ControllerContext
            {
                HttpContext = new Microsoft.AspNetCore.Http.DefaultHttpContext()
            }
        };
        controller.HttpContext.Request.ContentLength = OtlpLogsParser.MaxPayloadBytes + 16;
        var actionResult = await controller.IngestLogs(default) as Microsoft.AspNetCore.Mvc.ObjectResult;
        Assert.NotNull(actionResult);
        Assert.Equal((int)HttpStatusCode.RequestEntityTooLarge, actionResult!.StatusCode);
    }

    private static byte[] BuildMinimalOtlpProtobuf(
        string serviceName,
        string severityText,
        string bodyText,
        string eventName)
    {
        // KeyValue (service.name)
        byte[] serviceKv = Concat(
            WriteStringField(1, "service.name"),
            WriteBytesField(2, WriteStringField(1, serviceName)));
        // Resource (field 1: attributes)
        byte[] resource = WriteBytesField(1, serviceKv);

        // LogRecord attributes: event.name
        byte[] eventKv = Concat(
            WriteStringField(1, "event.name"),
            WriteBytesField(2, WriteStringField(1, eventName)));

        // LogRecord:
        //   field 1 (fixed64): time_unix_nano
        //   field 2 (varint): severity_number = 13 (WARN)
        //   field 3 (string): severity_text
        //   field 5 (AnyValue): body { string_value }
        //   field 6 (KeyValue): attributes
        byte[] logRecord = Concat(
            WriteFixed64Field(1, 1733700000000000000UL),
            WriteVarintField(2, 13),
            WriteStringField(3, severityText),
            WriteBytesField(5, WriteStringField(1, bodyText)),
            WriteBytesField(6, eventKv));

        // ScopeLogs (field 2: log_records)
        byte[] scopeLogs = WriteBytesField(2, logRecord);

        // ResourceLogs (field 1: resource, field 2: scope_logs)
        byte[] resourceLogs = Concat(
            WriteBytesField(1, resource),
            WriteBytesField(2, scopeLogs));

        // ExportLogsServiceRequest (field 1: resource_logs)
        return WriteBytesField(1, resourceLogs);
    }

    private static byte[] WriteVarintField(int fieldNumber, ulong value)
    {
        using var ms = new MemoryStream();
        WriteVarint(ms, (ulong)((fieldNumber << 3) | 0));
        WriteVarint(ms, value);
        return ms.ToArray();
    }

    private static byte[] WriteFixed64Field(int fieldNumber, ulong value)
    {
        using var ms = new MemoryStream();
        WriteVarint(ms, (ulong)((fieldNumber << 3) | 1));
        Span<byte> buf = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(buf, value);
        ms.Write(buf);
        return ms.ToArray();
    }

    private static byte[] WriteStringField(int fieldNumber, string value)
        => WriteBytesField(fieldNumber, Encoding.UTF8.GetBytes(value));

    private static byte[] WriteBytesField(int fieldNumber, byte[] data)
    {
        using var ms = new MemoryStream();
        WriteVarint(ms, (ulong)((fieldNumber << 3) | 2));
        WriteVarint(ms, (ulong)data.Length);
        ms.Write(data, 0, data.Length);
        return ms.ToArray();
    }

    private static void WriteVarint(MemoryStream ms, ulong value)
    {
        while (value >= 0x80)
        {
            ms.WriteByte((byte)((value & 0x7F) | 0x80));
            value >>= 7;
        }
        ms.WriteByte((byte)value);
    }

    private static byte[] Concat(params byte[][] parts)
    {
        using var ms = new MemoryStream();
        foreach (byte[] p in parts)
            ms.Write(p, 0, p.Length);
        return ms.ToArray();
    }

    [Fact]
    public async Task Parser_Covers_All_Json_And_Protobuf_AnyValue_Types_And_Budgets()
    {
        string richJson = """
        {
          "resourceLogs": [
            {
              "resource": {
                "attributes": [
                  { "key": "service.name", "value": { "stringValue": "edge-gw" } }
                ]
              },
              "scopeLogs": [
                {
                  "scope": { "name": "scope.v1" },
                  "logRecords": [
                    {
                      "observedTimeUnixNano": 1733700000000000000,
                      "severityNumber": 21,
                      "traceId": "01020304",
                      "spanId": "0506",
                      "body": {
                        "kvlistValue": {
                          "values": [
                            { "key": "code", "value": { "intValue": 500 } },
                            { "key": "ratio", "value": { "doubleValue": 0.95 } },
                            { "key": "ok", "value": { "boolValue": false } },
                            { "key": "raw", "value": { "bytesValue": "AQID" } },
                            { "key": "tags", "value": { "arrayValue": { "values": [ { "stringValue": "a" }, { "intValue": 2 } ] } } }
                          ]
                        }
                      }
                    }
                  ]
                }
              ]
            }
          ]
        }
        """;

        var jsonEntries = OtlpLogsParser.ParseJson(Encoding.UTF8.GetBytes(richJson), "10.0.0.5");
        Assert.Single(jsonEntries);
        Assert.Equal("Critical", jsonEntries[0].Severity);

        // Protobuf with InstrumentationScope, observed_time_unix_nano, trace_id, span_id, array_value, kvlist_value, bool, int, double, bytes, unknown field
        byte[] kvBool = Concat(WriteStringField(1, "b"), WriteBytesField(2, WriteVarintField(2, 1)));
        byte[] kvInt = Concat(WriteStringField(1, "i"), WriteBytesField(2, WriteVarintField(3, 42)));
        byte[] kvDbl = Concat(WriteStringField(1, "d"), WriteBytesField(2, WriteFixed64Field(4, (ulong)BitConverter.DoubleToInt64Bits(3.5))));
        byte[] kvBytes = Concat(WriteStringField(1, "raw"), WriteBytesField(2, WriteBytesField(7, [1, 2, 3])));
        byte[] arrBody = WriteBytesField(5, WriteBytesField(1, WriteStringField(1, "item1")));
        byte[] kvListAttr = Concat(WriteStringField(1, "meta"), WriteBytesField(2, WriteBytesField(6, WriteBytesField(1, kvBool))));
        byte[] pbRec = Concat(
            WriteFixed64Field(11, 1733700000000000000UL), // observed_time_unix_nano
            WriteVarintField(2, 9),                        // severity_number = INFO
            WriteBytesField(5, arrBody),
            WriteBytesField(6, kvInt),
            WriteBytesField(6, kvDbl),
            WriteBytesField(6, kvBytes),
            WriteBytesField(6, kvListAttr),
            WriteBytesField(9, [1, 2]),                    // trace_id
            WriteBytesField(10, [3, 4]),                   // span_id
            WriteVarintField(99, 1));                      // unknown field (SkipField)
        byte[] pbScope = WriteBytesField(1, WriteStringField(1, "pb.scope"));
        byte[] pbScopeLogs = Concat(pbScope, WriteBytesField(2, pbRec));
        byte[] pbReq = WriteBytesField(1, WriteBytesField(2, pbScopeLogs));

        var pbEntries = OtlpLogsParser.ParseProtobuf(pbReq, null);
        Assert.Single(pbEntries);
        Assert.Equal("[item1]", pbEntries[0].PayloadSanitized);

        // Exceeded expanded metadata budget (60 resource attrs * 900 records > 50,000)
        var resAttrsJson = string.Join(",", Enumerable.Range(0, 60).Select(i => $"{{\"key\":\"k{i}\",\"value\":{{\"stringValue\":\"v\"}}}}"));
        var recsJson = string.Join(",", Enumerable.Range(0, 900).Select(_ => "{\"body\":{\"stringValue\":\"x\"}}"));
        string bombJson = $"{{\"resourceLogs\":[{{\"resource\":{{\"attributes\":[{resAttrsJson}]}},\"scopeLogs\":[{{\"logRecords\":[{recsJson}]}}]}}]}}";
        Assert.Throws<ArgumentException>(() => OtlpLogsParser.ParseJson(Encoding.UTF8.GetBytes(bombJson), null));

        // Service empty payload & Controller invalid gzip & PartialSuccess protobuf
        using var scope = _app!.Services.CreateScope();
        var svc = scope.ServiceProvider.GetRequiredService<Tum.Siem.Application.Ports.Ingestion.IOtlpLogsIngestionService>();
        var emptyRes = await svc.IngestAsync(Array.Empty<byte>(), "application/json", null);
        Assert.Equal(Tum.Siem.Application.Contracts.Ingestion.OtlpIngestOutcome.InvalidPayload, emptyRes.Outcome);

        using var badGz = new ByteArrayContent([0x01, 0x02, 0x03]);
        badGz.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        badGz.Headers.ContentEncoding.Add("gzip");
        var badGzResp = await _admin!.PostAsync("/v1/logs", badGz);
        Assert.Equal(HttpStatusCode.BadRequest, badGzResp.StatusCode);

        var partialCtrl = new OtlpLogsController(new StubPartialOtlpService())
        {
            ControllerContext = new Microsoft.AspNetCore.Mvc.ControllerContext
            {
                HttpContext = new Microsoft.AspNetCore.Http.DefaultHttpContext()
            }
        };
        partialCtrl.HttpContext.Request.ContentType = "application/x-protobuf";
        partialCtrl.HttpContext.Request.Body = new MemoryStream([1, 2]);
        var partialProtoRes = await partialCtrl.IngestLogs(default) as Microsoft.AspNetCore.Mvc.FileContentResult;
        Assert.NotNull(partialProtoRes);
        Assert.Equal("application/x-protobuf", partialProtoRes!.ContentType);
        Assert.True(partialProtoRes.FileContents.Length > 0);
    }

    private sealed class StubPartialOtlpService : Tum.Siem.Application.Ports.Ingestion.IOtlpLogsIngestionService
    {
        public Task<Tum.Siem.Application.Contracts.Ingestion.OtlpIngestResult> IngestAsync(
            ReadOnlyMemory<byte> payload, string? contentType, string? clientIp, CancellationToken cancellationToken = default)
            => Task.FromResult(new Tum.Siem.Application.Contracts.Ingestion.OtlpIngestResult(
                Tum.Siem.Application.Contracts.Ingestion.OtlpIngestOutcome.PartialSuccess, 2, 1, 1, "one failed"));
    }

    [Fact]
    public void ParseProtobuf_KvListBody_PreservesCaseDistinctKeys_NestedTypes_And_RejectsOversizedSerializedValue()
    {
        byte[] kvUpper = Concat(WriteStringField(1, "User"), WriteBytesField(2, WriteStringField(1, "Alice")));
        byte[] kvLower = Concat(WriteStringField(1, "user"), WriteBytesField(2, WriteStringField(1, "bob")));
        byte[] kvBool = Concat(WriteStringField(1, "ok"), WriteBytesField(2, WriteVarintField(2, 1)));
        byte[] kvInt = Concat(WriteStringField(1, "code"), WriteBytesField(2, WriteVarintField(3, 200)));
        byte[] kvDbl = Concat(WriteStringField(1, "score"), WriteBytesField(2, WriteFixed64Field(4, (ulong)BitConverter.DoubleToInt64Bits(1.5))));
        byte[] kvBytes = Concat(WriteStringField(1, "bin"), WriteBytesField(2, WriteBytesField(7, [1, 2])));
        byte[] nestedArr = WriteBytesField(5, Concat(WriteBytesField(1, WriteStringField(1, "x")), WriteBytesField(1, WriteVarintField(3, 9))));
        byte[] kvArr = Concat(WriteStringField(1, "arr"), WriteBytesField(2, nestedArr));
        byte[] innerKvList = WriteBytesField(6, WriteBytesField(1, Concat(WriteStringField(1, "inner"), WriteBytesField(2, WriteStringField(1, "v")))));
        byte[] kvNested = Concat(WriteStringField(1, "obj"), WriteBytesField(2, innerKvList));

        byte[] topKvList = Concat(
            WriteBytesField(1, kvUpper),
            WriteBytesField(1, kvLower),
            WriteBytesField(1, kvBool),
            WriteBytesField(1, kvInt),
            WriteBytesField(1, kvDbl),
            WriteBytesField(1, kvBytes),
            WriteBytesField(1, kvArr),
            WriteBytesField(1, kvNested));

        byte[] rec = WriteBytesField(5, WriteBytesField(6, topKvList));
        byte[] req = WriteBytesField(1, WriteBytesField(2, WriteBytesField(2, rec)));

        var entries = OtlpLogsParser.ParseProtobuf(req, "10.1.1.1");
        Assert.Single(entries);
        string body = entries[0].PayloadSanitized!;
        Assert.Contains("\"User\":\"Alice\"", body);
        Assert.Contains("\"user\":\"bob\"", body);
        Assert.Contains("\"ok\":true", body);
        Assert.Contains("\"code\":200", body);
        Assert.Contains("\"arr\":[\"x\",9]", body);
        Assert.Contains("\"obj\":{\"inner\":\"v\"}", body);

        // Exceeds MaxSerializedValueBytes (512 KB) via single >600 KB string inside kvlist
        string big = new string('\\', 300_000);
        byte[] bigKv = Concat(WriteStringField(1, "big"), WriteBytesField(2, WriteStringField(1, big)));
        byte[] bigReq = WriteBytesField(1, WriteBytesField(2, WriteBytesField(2, WriteBytesField(5, WriteBytesField(6, WriteBytesField(1, bigKv))))));
        Assert.Throws<ArgumentException>(() => OtlpLogsParser.ParseProtobuf(bigReq, null));
    }
}
