// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Agent.Services;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Query;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class SecurityDosBoundsAndParamTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"ts274_tests_{Guid.NewGuid():N}");

    public SecurityDosBoundsAndParamTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch
        {
            // best-effort temp cleanup
        }
    }

    private sealed class CapturingHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<(Uri? Uri, string? Body)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string? body = request.Content != null
                ? await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
                : null;
            Requests.Add((request.RequestUri, body));
            return respond(request);
        }
    }

    [Fact]
    public async Task ClickHouse_ListTablesAsync_UsesBoundParametersAndFixedSql()
    {
        var handler = new CapturingHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("t_one\nt_two\n")
        });
        using var http = new HttpClient(handler);
        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
        {
            EndpointUri = "https://ch.internal:8443",
            Database = "tum_logs",
            TableName = "security_logs",
            IsEnabled = true
        }, http);

        string injectedDb = "tum_logs\\' OR 1=1 --";
        string injectedPrefix = "ot_'\\n; DROP TABLE x";
        var tables = await adapter.ListTablesAsync(injectedDb, injectedPrefix);

        Assert.Equal(["t_one", "t_two"], tables);
        var req = Assert.Single(handler.Requests);
        Assert.Equal(
            "SELECT name FROM system.tables WHERE database = {database:String} AND startsWith(name, {prefix:String}) FORMAT TabSeparatedRaw",
            req.Body);
        string query = req.Uri!.Query;
        Assert.Contains("param_database=", query);
        Assert.Contains("param_prefix=", query);
        Assert.DoesNotContain("DROP TABLE", req.Body);
    }

    [Fact]
    public async Task ClickHouse_QueryAsync_BindsLogIdsWithoutDslParsing()
    {
        var handler = new CapturingHttpHandler(req =>
        {
            string reqBody = req.Content?.ReadAsStringAsync().GetAwaiter().GetResult() ?? string.Empty;
            string body = reqBody.Contains("SELECT count()", StringComparison.Ordinal) ? "0\n" : string.Empty;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body)
            };
        });
        using var http = new HttpClient(handler);
        var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
        {
            EndpointUri = "https://ch.internal:8443",
            Database = "tum_logs",
            TableName = "security_logs",
            IsEnabled = true
        }, http);

        await adapter.QueryAsync(new EventQueryRequest
        {
            Query = "*",
            LogIds = ["id-1 OR event:OTHER", "id-2\\')"]
        });

        var countReq = Assert.Single(handler.Requests, r => r.Body != null && r.Body.Contains("SELECT count()", StringComparison.Ordinal));
        Assert.Contains("log_id IN ({r_id_0:String}, {r_id_1:String})", countReq.Body);
        Assert.DoesNotContain("OTHER", countReq.Body);
        Assert.Contains("param_r_id_0=", countReq.Uri!.Query);
        Assert.Contains("param_r_id_1=", countReq.Uri!.Query);
    }

    [Fact]
    public void ClickHouse_BuildSharedQueryKey_DistinguishesNullEmptyAndDistinctLogIds()
    {
        var reqNull = new EventQueryRequest { Query = "*", LogIds = null };
        var reqEmpty = new EventQueryRequest { Query = "*", LogIds = Array.Empty<string>() };
        var reqSingleEmpty = new EventQueryRequest { Query = "*", LogIds = new[] { string.Empty } };
        var reqPair = new EventQueryRequest { Query = "*", LogIds = new[] { "a", "b" } };
        var reqJoined = new EventQueryRequest { Query = "*", LogIds = new[] { "a\u001eb" } };

        string kNull = ClickHouseSinkAdapter.BuildSharedQueryKey(reqNull);
        string kEmpty = ClickHouseSinkAdapter.BuildSharedQueryKey(reqEmpty);
        string kSingleEmpty = ClickHouseSinkAdapter.BuildSharedQueryKey(reqSingleEmpty);
        string kPair = ClickHouseSinkAdapter.BuildSharedQueryKey(reqPair);
        string kJoined = ClickHouseSinkAdapter.BuildSharedQueryKey(reqJoined);

        var distinct = new HashSet<string>(StringComparer.Ordinal)
        {
            kNull, kEmpty, kSingleEmpty, kPair, kJoined
        };
        Assert.Equal(5, distinct.Count);
    }

    [Fact]
    public void EventQuery_DeepParenNesting_ThrowsArgumentException()
    {
        var engine = new EventQueryEngine();
        string deep = new string('(', 70) + "event:AUTH" + new string(')', 70);

        Assert.Throws<ArgumentException>(() => engine.CompilePredicate(deep));
        Assert.Throws<ArgumentException>(() => ClickHouseQueryTranslator.Translate(deep));
    }

    [Fact]
    public void EventQuery_DeepNotNesting_ThrowsArgumentException()
    {
        var engine = new EventQueryEngine();
        string deepNot = string.Concat(Enumerable.Repeat("NOT ", 70)) + "event:AUTH";

        Assert.Throws<ArgumentException>(() => engine.CompilePredicate(deepNot));
        Assert.Throws<ArgumentException>(() => ClickHouseQueryTranslator.Translate(deepNot));
    }

    [Fact]
    public void EventQuery_ExcessiveLengthAndNodeCount_ThrowsArgumentException()
    {
        var engine = new EventQueryEngine();
        string tooLong = new string('a', EventQueryParser.MaxQueryLength + 1);
        Assert.Throws<ArgumentException>(() => engine.CompilePredicate(tooLong));

        string tooManyNodes = string.Join(" AND ", Enumerable.Range(0, 300).Select(i => $"t{i}"));
        Assert.Throws<ArgumentException>(() => engine.CompilePredicate(tooManyNodes));
        Assert.Throws<ArgumentException>(() => ClickHouseQueryTranslator.Translate(tooManyNodes));
    }

    [Fact]
    public void EventQuery_LargeFlatConjunction_CompilesEvaluatesAndTranslatesWithoutStackOverflow()
    {
        var engine = new EventQueryEngine();
        string flat = string.Join(" AND ", Enumerable.Range(0, 200).Select(i => $"term{i}"));

        var pred = engine.CompilePredicate(flat);
        var entry = new TumLogEntry
        {
            LogId = "1",
            PayloadSanitized = string.Join(" ", Enumerable.Range(0, 200).Select(i => $"term{i}"))
        };
        Assert.True(pred(entry));

        var filter = ClickHouseQueryTranslator.Translate(flat);
        Assert.Equal(200, filter.Parameters.Count);
        Assert.Contains("AND", filter.Sql);
    }

    private sealed class StubColumnarStore : ILogQueryStore
    {
        public List<EventQueryRequest> Requests { get; } = [];

        public Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
        {
            Requests.Add(request);
            return Task.FromResult(new EventQueryResult
            {
                Items = [],
                TotalMatched = 0,
                Backend = LogQueryBackends.ClickHouse
            });
        }
    }

    public class StubTailLedger : DispatchProxy
    {
        public IReadOnlyList<TumLogEntry> Entries { get; set; } = [];

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => targetMethod!.Name == nameof(ITamperProofLogStorage.GetRecentEntriesAsync)
                ? Task.FromResult(Entries)
                : throw new NotSupportedException(targetMethod.Name);
    }

    private static ITamperProofLogStorage LedgerOf(params TumLogEntry[] entries)
    {
        var proxy = DispatchProxy.Create<ITamperProofLogStorage, StubTailLedger>();
        ((StubTailLedger)(object)proxy).Entries = entries;
        return proxy;
    }

    [Fact]
    public async Task ReplicationTailLogQueryStore_PassesLiteralLogIdsInsteadOfDsl()
    {
        string maliciousId = "id-1 OR event:OTHER ( )";
        var now = DateTimeOffset.UtcNow;
        var entry = new TumLogEntry
        {
            LogId = maliciousId,
            EventName = "AUTH.FAILED",
            TimestampUtc = now
        };
        var columnar = new StubColumnarStore();
        var store = new ReplicationTailLogQueryStore(columnar, LedgerOf(entry), new EventQueryEngine());

        // offset: 1 forces the held-id lookup against _columnar
        await store.QueryAsync(new EventQueryRequest
        {
            Query = "event:AUTH.FAILED",
            FromUtc = now.AddMinutes(-5),
            ToUtc = now.AddMinutes(5),
            Limit = 10,
            Offset = 1
        });

        Assert.Equal(2, columnar.Requests.Count);
        var lookup = columnar.Requests[1];
        Assert.Equal("*", lookup.Query);
        Assert.Equal([maliciousId], lookup.LogIds);
    }

    [Fact]
    public void SigmaImportFromFiles_RejectedOversizedZipEntriesCountAgainstArchiveBudget()
    {
        var engine = new SigmaRuleEngine(NullLogger<SigmaRuleEngine>.Instance);
        var opts = new SiemServerOptions
        {
            StorageDirectory = _tempRoot,
            RulesDirectory = _tempRoot
        };
        var loader = new SigmaRuleLoaderService(engine, Options.Create(opts), NullLogger<SigmaRuleLoaderService>.Instance);

        using var zipStream = new MemoryStream();
        using (var archive = new ZipArchive(zipStream, ZipArchiveMode.Create, leaveOpen: true))
        {
            // 12 entries x 520 KiB = ~6.24 MiB > 5 MiB archive budget, each exceeding 512 KiB per-entry limit
            string oversizedPayload = "title: Test\ndescription: " + new string('A', 520 * 1024) + "\n";
            for (int i = 0; i < 12; i++)
            {
                var entry = archive.CreateEntry($"rule_{i}.yml", CompressionLevel.SmallestSize);
                using var writer = new StreamWriter(entry.Open(), Encoding.UTF8);
                writer.Write(oversizedPayload);
            }
        }

        zipStream.Position = 0;
        var response = loader.ImportFromFiles([("bomb.zip", zipStream)]);

        // First 9 entries consume ~4.68 MiB and fail per-entry limit; the 10th crosses 5 MiB and aborts the archive.
        Assert.Contains(response.Errors, e => e.SourceFile == "bomb.zip" && e.Error.Contains("maximum decompressed size limit", StringComparison.OrdinalIgnoreCase));
        Assert.True(response.Errors.Count < 12, $"Expected archive budget to abort before all 12 entries, got {response.Errors.Count} errors.");
    }

    [Fact]
    public void FileIntegrityMonitor_SkipsDirectoryReparsePointsAndEnforcesScanBudget()
    {
        string realDir = Path.Combine(_tempRoot, "real");
        Directory.CreateDirectory(realDir);
        for (int i = 0; i < 5; i++)
        {
            File.WriteAllText(Path.Combine(realDir, $"f{i}.txt"), $"content-{i}");
        }

        string linkDir = Path.Combine(_tempRoot, "link_to_real");
        bool linkCreated = false;
        if (OperatingSystem.IsWindows())
        {
            using var proc = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{linkDir}\" \"{realDir}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false
            });
            proc?.WaitForExit(5000);
            linkCreated = proc?.ExitCode == 0 && Directory.Exists(linkDir);
        }
        else
        {
            Directory.CreateSymbolicLink(linkDir, realDir);
            linkCreated = true;
        }

        // 1. Directory link is skipped so files inside realDir are only baselined once
        using var fim = new FileIntegrityMonitor([_tempRoot], debounceMilliseconds: 0);
        int count = fim.BuildBaseline();
        Assert.Equal(5, count);
        if (linkCreated)
        {
            Assert.False(fim.TryGetBaseline(Path.Combine(linkDir, "f0.txt"), out _));
        }

        // 2. Scan budget caps total files indexed
        using var cappedFim = new FileIntegrityMonitor([_tempRoot], debounceMilliseconds: 0, maxFilesPerScan: 3);
        int cappedCount = cappedFim.BuildBaseline();
        Assert.Equal(3, cappedCount);
    }
}
