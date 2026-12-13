// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class AgentYaraScannerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "tum_yara_" + Guid.NewGuid().ToString("N"));
    private readonly string _rules;
    private readonly List<string> _logs = new();

    public AgentYaraScannerTests()
    {
        Directory.CreateDirectory(_dir);
        _rules = Path.Combine(_dir, "rules.yar");
        File.WriteAllText(_rules, "rule Dummy { condition: false }");
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private sealed class FakeRunner : IYaraProcessRunner
    {
        public Func<IReadOnlyList<string>, CancellationToken, Task<YaraRunResult>> Handler { get; set; } =
            (_, _) => Task.FromResult(new YaraRunResult(true, 0, string.Empty, string.Empty, false));
        public List<IReadOnlyList<string>> Calls { get; } = new();
        public int Concurrent;
        public int MaxConcurrent;

        public async Task<YaraRunResult> RunAsync(string binaryPath, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
        {
            lock (Calls)
            {
                Calls.Add(arguments);
            }

            int now = Interlocked.Increment(ref Concurrent);
            int seen;
            while ((seen = MaxConcurrent) < now && Interlocked.CompareExchange(ref MaxConcurrent, now, seen) != seen)
            {
            }

            try
            {
                return await Handler(arguments, cancellationToken);
            }
            finally
            {
                Interlocked.Decrement(ref Concurrent);
            }
        }
    }

    private YaraFimScanner NewScanner(FakeRunner runner, long maxSize = 1024, string? rules = null) =>
        new("yara", rules ?? _rules, maxSize, TimeSpan.FromSeconds(5), runner, _logs.Add);

    private static FimChangeEvent Change(string path, string sha = "aa", long size = 10, FimChangeType type = FimChangeType.Created) =>
        new() { ChangeType = type, FilePath = path, NewHash = sha, SizeBytes = size };

    private static YaraRunResult Out(string stdout) => new(true, 0, stdout, string.Empty, false);

    // ---- parser ----

    [Fact]
    public void Parser_SingleMatchWithTags()
    {
        var m = Assert.Single(YaraOutputParser.Parse("WebShell_PHP [webshell,php] /var/www/up/a.php\n"));
        Assert.Equal("WebShell_PHP", m.Rule);
        Assert.Equal(["webshell", "php"], m.Tags);
        Assert.Equal("/var/www/up/a.php", m.Path);
    }

    [Fact]
    public void Parser_MultipleMatchesAndCrLf()
    {
        var matches = YaraOutputParser.Parse("RuleA [] C:\\x\\a.bin\r\nRuleB [t1] C:\\x\\a.bin\r\n");
        Assert.Equal(["RuleA", "RuleB"], matches.Select(m => m.Rule));
        Assert.Empty(matches[0].Tags);
        Assert.Equal(["t1"], matches[1].Tags);
    }

    [Fact]
    public void Parser_NoMatchAndEmptyInput()
    {
        Assert.Empty(YaraOutputParser.Parse(""));
        Assert.Empty(YaraOutputParser.Parse(null));
        Assert.Empty(YaraOutputParser.Parse("\n\n"));
    }

    [Fact]
    public void Parser_IgnoresErrorLinesAndDetailLines()
    {
        const string stdout = "error: could not open file /x\n0x10:$a: abc\n  indented\nRuleA [] /tmp/f\nRuleB [broken /tmp/f\n";
        var m = Assert.Single(YaraOutputParser.Parse(stdout));
        Assert.Equal("RuleA", m.Rule);
    }

    [Fact]
    public void Parser_KeepsPathsWithSpaces()
    {
        var m = Assert.Single(YaraOutputParser.Parse("Evil [x] C:\\Program Files\\My App\\bad file.exe\n"));
        Assert.Equal("C:\\Program Files\\My App\\bad file.exe", m.Path);
    }

    // ---- scanner ----

    [Fact]
    public async Task Match_ProducesFimYaraEventWithRulesTagsAndHash()
    {
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(Out("R1 [a,b] /srv/up/x.php\nR2 [b] /srv/up/x.php\n")) };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change("/srv/up/x.php", "deadbeef"), CancellationToken.None);

        AgentEventDto ev = Assert.Single(scanner.DrainEvents());
        Assert.Equal("FIM.YARA_MATCH", ev.EventName);
        Assert.Equal("/srv/up/x.php", ev.SourcePath);
        Assert.Equal("deadbeef", ev.FileHashAfter);
        Assert.Equal(["R1", "R2"], ev.YaraRules);
        Assert.Equal(["a", "b"], ev.YaraTags);
        Assert.Contains("'/srv/up/x.php'", ev.Message);
        Assert.Contains("sha256=deadbeef", ev.Message);

        // yara is invoked with an argument list: -w -g <rules> <file>
        Assert.Equal(["-w", "-g", _rules, "/srv/up/x.php"], runner.Calls.Single());
    }

    [Fact]
    public async Task PrecompiledRules_AddCompiledFlag()
    {
        string compiled = Path.Combine(_dir, "rules.yarc");
        File.WriteAllText(compiled, "x");
        var runner = new FakeRunner();
        using var scanner = NewScanner(runner, rules: compiled);
        await scanner.ScanAsync(Change("/a"), CancellationToken.None);
        Assert.Equal(["-w", "-g", "-C", compiled, "/a"], runner.Calls.Single());
    }

    [Fact]
    public async Task NoMatch_ProducesNoEvent()
    {
        using var scanner = NewScanner(new FakeRunner());
        await scanner.ScanAsync(Change("/a"), CancellationToken.None);
        Assert.Empty(scanner.DrainEvents());
        Assert.Equal(0, scanner.MatchedFiles);
    }

    [Fact]
    public async Task StderrErrorWithNonZeroExit_IsCountedAndLoggedOnce()
    {
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(new YaraRunResult(true, 1, "R [] /a\n", "error scanning /a: could not open file\n", false)) };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change("/a"), CancellationToken.None);
        await scanner.ScanAsync(Change("/b"), CancellationToken.None);

        Assert.Empty(scanner.DrainEvents());
        Assert.Equal(2, scanner.Errors);
        Assert.Single(_logs);
        Assert.Contains("could not open file", _logs[0]);
        Assert.False(scanner.IsDisabled);
    }

    [Fact]
    public async Task Offer_SkipsFilesOverTheSizeCap_AndAcceptsTheBoundary()
    {
        var runner = new FakeRunner();
        using var scanner = NewScanner(runner, maxSize: 100);
        scanner.Start();
        Assert.False(scanner.Offer(Change("/big", "h1", size: 101)));
        Assert.True(scanner.Offer(Change("/edge", "h2", size: 100)));
        await scanner.DrainAndStopAsync();

        Assert.Equal(1, scanner.SkippedTooLarge);
        Assert.Equal(["-w", "-g", _rules, "/edge"], runner.Calls.Single());
    }

    [Fact]
    public async Task Offer_IgnoresDeletedRenamedAndHashlessChanges()
    {
        using var scanner = NewScanner(new FakeRunner());
        Assert.False(scanner.Offer(Change("/a", type: FimChangeType.Deleted)));
        Assert.False(scanner.Offer(Change("/a", type: FimChangeType.Renamed)));
        Assert.False(scanner.Offer(new FimChangeEvent { ChangeType = FimChangeType.Created, FilePath = "/a", SizeBytes = 1 }));
        Assert.True(scanner.Offer(Change("/a", type: FimChangeType.Modified)));
        await Task.CompletedTask;
    }

    [Fact]
    public async Task Offer_SkipsSamePathAndHash_ButRescansWhenHashChanges()
    {
        var runner = new FakeRunner();
        using var scanner = NewScanner(runner);
        scanner.Start();
        Assert.True(scanner.Offer(Change("/a", "h1")));
        Assert.False(scanner.Offer(Change("/a", "h1", type: FimChangeType.Modified)));
        Assert.True(scanner.Offer(Change("/a", "h2", type: FimChangeType.Modified)));
        await scanner.DrainAndStopAsync();

        Assert.Equal(2, runner.Calls.Count);
        Assert.Equal(1, scanner.SkippedDuplicate);
    }

    [Fact]
    public async Task Timeout_IsCountedWithoutEventOrDisabling()
    {
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(new YaraRunResult(true, -1, string.Empty, string.Empty, true)) };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change("/a"), CancellationToken.None);
        Assert.Equal(1, scanner.Timeouts);
        Assert.Empty(scanner.DrainEvents());
        Assert.False(scanner.IsDisabled);
    }

    [Fact]
    public async Task MissingBinary_LogsOnceAndStopsScanning()
    {
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(new YaraRunResult(false, -1, string.Empty, "not found", false)) };
        using var scanner = NewScanner(runner);
        scanner.Start();
        Assert.True(scanner.Offer(Change("/a", "h1")));
        await scanner.DrainAndStopAsync();

        Assert.True(scanner.IsDisabled);
        Assert.Single(_logs);
        Assert.Contains("could not be started", _logs[0]);
        Assert.False(scanner.Offer(Change("/b", "h2")));   // FIM keeps working, nothing more is queued
        Assert.Single(runner.Calls);
    }

    [Fact]
    public async Task MissingRulesFile_LogsOnceAndNeverRunsYara()
    {
        var runner = new FakeRunner();
        using var scanner = NewScanner(runner, rules: Path.Combine(_dir, "nope.yar"));
        await scanner.ScanAsync(Change("/a"), CancellationToken.None);
        await scanner.ScanAsync(Change("/b"), CancellationToken.None);

        Assert.Single(_logs);
        Assert.Contains("rules file not found", _logs[0]);
        Assert.Empty(runner.Calls);
        Assert.True(scanner.IsDisabled);
    }

    [Fact]
    public async Task FullQueue_DropsAndCounts_AndRunsOneScanAtATime()
    {
        var gate = new TaskCompletionSource();
        var started = new TaskCompletionSource();
        var runner = new FakeRunner
        {
            Handler = async (_, _) =>
            {
                started.TrySetResult();
                await gate.Task;
                return Out(string.Empty);
            }
        };
        using var scanner = NewScanner(runner);
        scanner.Start();
        Assert.True(scanner.Offer(Change("/first", "h0")));
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10));   // the loop holds /first, the queue is empty

        int accepted = 0;
        for (int i = 0; i < YaraFimScanner.QueueCapacity + 5; i++)
        {
            if (scanner.Offer(Change("/f" + i, "h" + (i + 1))))
            {
                accepted++;
            }
        }

        Assert.Equal(YaraFimScanner.QueueCapacity, accepted);
        Assert.Equal(5, scanner.Dropped);

        gate.SetResult();
        await scanner.DrainAndStopAsync();
        Assert.Equal(1, runner.MaxConcurrent);
        Assert.Equal(YaraFimScanner.QueueCapacity + 1, runner.Calls.Count);
    }

    [Fact]
    public async Task DroppedFile_CanBeOfferedAgainLater()
    {
        var gate = new TaskCompletionSource();
        var started = new TaskCompletionSource();
        var runner = new FakeRunner { Handler = async (_, _) => { started.TrySetResult(); await gate.Task; return Out(string.Empty); } };
        using var scanner = NewScanner(runner);
        scanner.Start();
        scanner.Offer(Change("/first", "h0"));
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        for (int i = 0; i < YaraFimScanner.QueueCapacity; i++)
        {
            scanner.Offer(Change("/f" + i, "h" + i));
        }

        Assert.False(scanner.Offer(Change("/late", "hx")));
        Assert.Equal(1, scanner.Dropped);
        gate.SetResult();
        await scanner.DrainAndStopAsync();
    }

    [Fact]
    public void Create_IsNullWhenDisabled_AndBuiltFromOptionsWhenEnabled()
    {
        Assert.Null(YaraFimScanner.Create(new AgentOptions(), _logs.Add));
        using var scanner = YaraFimScanner.Create(new AgentOptions { YaraEnabled = true, YaraRulesPath = _rules }, _logs.Add);
        Assert.NotNull(scanner);
    }

    [Fact]
    public void Options_DefaultOffAndNormalizeBounds()
    {
        var defaults = new AgentOptions();
        Assert.False(defaults.YaraEnabled);
        Assert.Equal("yara", defaults.YaraBinaryPath);

        AgentOptions parsed = AgentOptions.DeserializeFromJson(
            """{"yaraEnabled":true,"yaraBinaryPath":"  ","yaraRulesPath":" /r.yar ","yaraMaxFileSizeBytes":-1,"yaraScanTimeoutSeconds":9999}""");
        Assert.True(parsed.YaraEnabled);
        Assert.Equal("yara", parsed.YaraBinaryPath);
        Assert.Equal("/r.yar", parsed.YaraRulesPath);
        Assert.Equal(AgentOptions.DefaultYaraMaxFileSizeBytes, parsed.YaraMaxFileSizeBytes);
        Assert.Equal(600, parsed.YaraScanTimeoutSeconds);
    }

    [Fact]
    public async Task ProcessRunner_ReportsMissingBinaryAsNotStarted()
    {
        var result = await new YaraProcessRunner().RunAsync(
            Path.Combine(_dir, "no-such-yara-binary"), ["-w"], TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.False(result.Started);
    }

    [Fact]
    public void EventDto_SerializesYaraFieldsAndOmitsThemOtherwise()
    {
        string plain = System.Text.Json.JsonSerializer.Serialize(new AgentEventDto { Message = "m" }, AgentJsonContext.Default.AgentEventDto);
        Assert.DoesNotContain("yara", plain, StringComparison.OrdinalIgnoreCase);

        string json = System.Text.Json.JsonSerializer.Serialize(
            new AgentEventDto { YaraRules = ["R1"], YaraTags = ["t"] }, AgentJsonContext.Default.AgentEventDto);
        Assert.Contains("\"yaraRules\":[\"R1\"]", json);
        Assert.Contains("\"yaraTags\":[\"t\"]", json);
    }

    [Fact]
    public void ServerDto_RoundTripsAgentEvent_SoMatchIsNotDropped()
    {
        var ev = new AgentEventDto
        {
            EventName = "FIM.YARA_MATCH",
            Message = "m",
            SourcePath = "/a",
            FileHashAfter = "ab",
            YaraRules = ["R1", "R2"],
            YaraTags = ["t"]
        };
        string json = System.Text.Json.JsonSerializer.Serialize(ev, AgentJsonContext.Default.AgentEventDto);
        var server = System.Text.Json.JsonSerializer.Deserialize<AgentSubmittedEventDto>(
            json, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web))!;
        Assert.Equal(["R1", "R2"], server.YaraRules);
        Assert.Equal(["t"], server.YaraTags);
    }

    private sealed class Fleet : IAgentFleetService
    {
        public AgentFleetSummaryResponse GetFleetSummary() => throw new NotSupportedException();
        public EnrollAgentResponse EnrollAgent(EnrollAgentRequest request, string? baseUrl = null) => throw new NotSupportedException();
        public bool DeleteAgent(string agentId) => throw new NotSupportedException();
        public AgentSummaryDto? RecordHeartbeat(string agentId, string? agentToken, AgentHeartbeatRequest request)
            => new AgentSummaryDto { AgentId = agentId, Hostname = "web-01", IpAddress = "10.0.0.5" };
    }

    private sealed class Capture : IEventIngestionPipeline
    {
        public List<TumLogEntry> Entries { get; } = new();
        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
        {
            Entries.AddRange(entries);
            return Task.FromResult<IReadOnlyList<IngestBatchResult>>(entries.Select(e => new IngestBatchResult(new IngestLogResponse { LogId = e.LogId }, null)).ToList());
        }
    }

    [Fact]
    public async Task Server_StoresYaraMatchAsFimEventWithRulesTagsPathAndHash()
    {
        var capture = new Capture();
        var http = new DefaultHttpContext();
        http.Request.Headers[AgentsController.AgentTokenHeaderName] = "token";
        var controller = new AgentIngestController(new Fleet(), capture, null) { ControllerContext = new ControllerContext { HttpContext = http } };
        var request = new AgentEventBatchRequest
        {
            Events =
            [
                new AgentSubmittedEventDto
                {
                    EventId = "e1",
                    EventName = "FIM.YARA_MATCH",
                    Severity = "Critical",
                    Category = "SecurityThreat",
                    Message = "YARA matched rule(s) R1, R2 in '/srv/up/x.php' (sha256=abc123, tags=webshell).",
                    SourcePath = "/srv/up/x.php",
                    FileHashAfter = "abc123",
                    YaraRules = ["R1", "R2"],
                    YaraTags = ["webshell"]
                }
            ]
        };
        Assert.IsType<OkObjectResult>(await controller.IngestEvents("agt-" + Guid.NewGuid().ToString("N"), request, agentToken: "token"));

        TumLogEntry entry = Assert.Single(capture.Entries);
        Assert.Equal("FIM.YARA_MATCH", entry.EventName);
        Assert.Equal("FILE.INTEGRITY", entry.StandardAction);
        Assert.Equal("/srv/up/x.php", entry.RequestPath);
        Assert.Contains("yaraRules=R1,R2", entry.PayloadSanitized, StringComparison.Ordinal);
        Assert.Contains("yaraTags=webshell", entry.PayloadSanitized, StringComparison.Ordinal);
        Assert.Contains("fileHashAfter=abc123", entry.PayloadSanitized, StringComparison.Ordinal);
    }
}
