// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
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
                YaraRunResult result = await Handler(arguments, cancellationToken);
                return result with { Stdout = result.Stdout.Replace("$SNAP", arguments[^1], StringComparison.Ordinal) };   // yara prints the path it was given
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

    /// <summary>Creates a real file in the test dir (the scanner snapshots the file before running yara).</summary>
    private string Real(string name, string content = "payload")
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    private static string Sha256Hex(string content) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(content))).ToLowerInvariant();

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
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(Out("R1 [a,b] $SNAP\nR2 [b] $SNAP\n")) };
        using var scanner = NewScanner(runner);
        string file = Real("x.php", "evil");
        string hash = Sha256Hex("evil");
        await scanner.ScanAsync(Change(file, hash), CancellationToken.None);

        AgentEventDto ev = Assert.Single(scanner.DrainEvents());
        Assert.Equal("FIM.YARA_MATCH", ev.EventName);
        Assert.Equal(file, ev.SourcePath);
        Assert.Equal(hash, ev.FileHashAfter);
        Assert.Equal(["R1", "R2"], ev.YaraRules);
        Assert.Equal(["a", "b"], ev.YaraTags);
        Assert.Contains($"'{file}'", ev.Message);
        Assert.Contains($"sha256={hash}", ev.Message);

        // yara is invoked with an argument list: -w -g <rules> <private snapshot of the file>
        IReadOnlyList<string> args = runner.Calls.Single();
        Assert.Equal(["-w", "-g", _rules], args.Take(3));
        Assert.Equal(4, args.Count);
        Assert.NotEqual(file, args[3]);
    }

    [Fact]
    public async Task ConsoleModuleOutput_IsNotReportedAsAMatch()
    {
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(Out("Checking file\nR1 [a] $SNAP\nChecking [x] done\n")) };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change(Real("c.bin")), CancellationToken.None);

        AgentEventDto ev = Assert.Single(scanner.DrainEvents());
        Assert.Equal(["R1"], ev.YaraRules);
        Assert.Equal(["a"], ev.YaraTags);
    }

    [Fact]
    public async Task AMatchIsKept_WhenTheDirectoryIsGarbledByTheConsoleCodePage()
    {
        var runner = new FakeRunner { Handler = (args, _) => Task.FromResult(Out("R1 [a] C:\\Users\\????\\Temp\\" + Path.GetFileName(args[^1]))) };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change(Real("g.bin")), CancellationToken.None);

        Assert.Equal(["R1"], Assert.Single(scanner.DrainEvents()).YaraRules);
    }

    [Fact]
    public async Task RulesAndTags_AreBoundedInTheEventAndItsMessage()
    {
        string stdout = string.Concat(Enumerable.Range(0, 70).Select(i => $"Rule{i} [tag{i}] $SNAP\n"));
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(Out(stdout)) };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change(Real("many.bin")), CancellationToken.None);

        AgentEventDto ev = Assert.Single(scanner.DrainEvents());
        Assert.Equal(Tum.Siem.Server.Controllers.AgentIngestController.MaxYaraRules, ev.YaraRules!.Count);
        Assert.Equal(Tum.Siem.Server.Controllers.AgentIngestController.MaxYaraTags, ev.YaraTags!.Count);
        Assert.Contains("Rule31", ev.Message);
        Assert.DoesNotContain("Rule32", ev.Message);
        Assert.DoesNotContain("tag64", ev.Message);
    }

    [Fact]
    public async Task PrecompiledRules_AddCompiledFlag()
    {
        string compiled = Path.Combine(_dir, "rules.yarc");
        File.WriteAllText(compiled, "x");
        var runner = new FakeRunner();
        using var scanner = NewScanner(runner, rules: compiled);
        await scanner.ScanAsync(Change(Real("a")), CancellationToken.None);
        Assert.Equal(["-w", "-g", "-C", compiled], runner.Calls.Single().Take(4));
    }

    [Fact]
    public async Task NoMatch_ProducesNoEvent()
    {
        using var scanner = NewScanner(new FakeRunner());
        await scanner.ScanAsync(Change(Real("a")), CancellationToken.None);
        Assert.Empty(scanner.DrainEvents());
        Assert.Equal(0, scanner.MatchedFiles);
    }

    [Fact]
    public async Task StderrErrorWithNonZeroExit_IsCountedAndLoggedOnce()
    {
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(new YaraRunResult(true, 1, "R [] /a\n", "error scanning /a: could not open file\n", false)) };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change(Real("a")), CancellationToken.None);
        await scanner.ScanAsync(Change(Real("b", "other")), CancellationToken.None);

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
        Assert.False(scanner.Offer(Change(Real("big"), "h1", size: 101)));
        Assert.True(scanner.Offer(Change(Real("edge"), "h2", size: 100)));
        await scanner.DrainAndStopAsync();

        Assert.Equal(1, scanner.SkippedTooLarge);
        Assert.Single(runner.Calls);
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
    public async Task Offer_SkipsSamePathAndHash_ButRescansWhenContentChanges()
    {
        var runner = new FakeRunner();
        using var scanner = NewScanner(runner);
        string a = Real("a");
        Assert.True(scanner.Offer(Change(a, "h1")));
        Assert.False(scanner.Offer(Change(a, "h1", type: FimChangeType.Modified)));
        scanner.Start();
        await scanner.DrainAndStopAsync();
        Assert.Single(runner.Calls);
        Assert.Equal(1, scanner.SkippedDuplicate);

        File.WriteAllText(a, "changed content");
        await scanner.ScanAsync(Change(a, "h2", type: FimChangeType.Modified), CancellationToken.None);
        Assert.Equal(2, runner.Calls.Count);
    }

    [Fact]
    public async Task Timeout_IsCountedWithoutEventOrDisabling()
    {
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(new YaraRunResult(true, -1, string.Empty, string.Empty, true)) };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change(Real("a")), CancellationToken.None);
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
        Assert.True(scanner.Offer(Change(Real("a"), "h1")));
        await scanner.DrainAndStopAsync();

        Assert.True(scanner.IsDisabled);
        Assert.Single(_logs);
        Assert.Contains("could not be started", _logs[0]);
        Assert.False(scanner.Offer(Change(Real("b"), "h2")));   // FIM keeps working, nothing more is queued
        Assert.Single(runner.Calls);
    }

    [Fact]
    public async Task MissingRulesFile_LogsOnceAndNeverRunsYara()
    {
        var runner = new FakeRunner();
        using var scanner = NewScanner(runner, rules: Path.Combine(_dir, "nope.yar"));
        await scanner.ScanAsync(Change(Real("a")), CancellationToken.None);
        await scanner.ScanAsync(Change(Real("b")), CancellationToken.None);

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
        Assert.True(scanner.Offer(Change(Real("first"), "h0")));
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10));   // the loop holds /first, the queue is empty

        int accepted = 0;
        for (int i = 0; i < YaraFimScanner.QueueCapacity + 5; i++)
        {
            if (scanner.Offer(Change(Real("f" + i, "c" + i), "h" + (i + 1))))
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
        scanner.Offer(Change(Real("first"), "h0"));
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        for (int i = 0; i < YaraFimScanner.QueueCapacity; i++)
        {
            scanner.Offer(Change(Real("f" + i, "c" + i), "h" + i));
        }

        Assert.False(scanner.Offer(Change(Real("late", "cl"), "hx")));
        Assert.Equal(1, scanner.Dropped);
        gate.SetResult();
        await scanner.DrainAndStopAsync();
    }

    // ---- review fixes: shutdown order, retained events, snapshot hash ----

    private sealed class CaptureHandler : HttpMessageHandler
    {
        public List<string> Bodies { get; } = new();
        public Queue<HttpStatusCode> Statuses { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
            lock (Bodies)
            {
                Bodies.Add(body);
            }

            HttpStatusCode status = Statuses.Count > 0 ? Statuses.Dequeue() : HttpStatusCode.OK;
            return new HttpResponseMessage(status)
            {
                Content = new StringContent("{\"agentId\":\"a\",\"hostname\":\"h\",\"ingestedCount\":1,\"logIds\":[\"1\"]}", System.Text.Encoding.UTF8, "application/json")
            };
        }
    }

    private static AgentOptions Options() => new()
    {
        ServerUrl = "http://127.0.0.1:59999",
        AgentId = "agent-test",
        AgentToken = "tok-test",
        AllowInsecureTransport = true,
        MaxRetryAttempts = 0,
        HttpTimeoutSeconds = 5
    };

    private static string[] EventIds(string body) =>
        System.Text.RegularExpressions.Regex.Matches(body, "\"eventId\"\\s*:\\s*\"([^\"]+)\"").Select(m => m.Groups[1].Value).ToArray();

    [Fact]
    public async Task Shutdown_WaitsForInFlightScan_ThenSendsItsMatchInTheFinalFlush()
    {
        var gate = new TaskCompletionSource();
        var started = new TaskCompletionSource();
        var runner = new FakeRunner
        {
            Handler = async (_, _) =>
            {
                started.TrySetResult();
                await gate.Task;
                return Out("R1 [t] $SNAP");
            }
        };
        using var scanner = NewScanner(runner);
        scanner.Start();
        string file = Real("late.bin", "late");
        Assert.True(scanner.Offer(Change(file, Sha256Hex("late"))));
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10));

        var handler = new CaptureHandler();
        AgentOptions opts = Options();
        using var fim = new FileIntegrityMonitor([], 1024, 50, false);
        using var client = new SiemServerClient(opts, handler);

        Task shutdown = Tum.Siem.Agent.Program.ShutdownAsync(fim, new LogFileTailer([]), null, null, client, opts, scanner);
        await Task.Delay(300);        // the scan is still running while shutdown is in progress
        gate.SetResult();             // it finishes inside the shutdown window
        await shutdown.WaitAsync(TimeSpan.FromSeconds(20));

        string body = Assert.Single(handler.Bodies);
        Assert.Contains("FIM.YARA_MATCH", body);
    }

    [Fact]
    public async Task Shutdown_IsBounded_WhenAScanNeverFinishes()
    {
        var runner = new FakeRunner { Handler = async (_, ct) => { await Task.Delay(Timeout.Infinite, ct); return Out(string.Empty); } };
        var started = new TaskCompletionSource();
        var inner = runner.Handler;
        runner.Handler = (a, ct) => { started.TrySetResult(); return inner(a, ct); };
        using var scanner = NewScanner(runner);
        scanner.Start();
        Assert.True(scanner.Offer(Change(Real("hang"), "h")));
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10));

        AgentOptions opts = Options();
        opts.YaraScanTimeoutSeconds = 1;
        using var fim = new FileIntegrityMonitor([], 1024, 50, false);
        using var client = new SiemServerClient(opts, new CaptureHandler());
        await Tum.Siem.Agent.Program.ShutdownAsync(fim, new LogFileTailer([]), null, null, client, opts, scanner)
            .WaitAsync(TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task Shutdown_FinalFlushSendsEveryBufferedMatch_NotOnlyOneBatch()
    {
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(Out("R1 [t] $SNAP")) };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change(Real("m1.bin", "m1"), Sha256Hex("m1")), CancellationToken.None);
        await scanner.ScanAsync(Change(Real("m2.bin", "m2"), Sha256Hex("m2")), CancellationToken.None);

        var handler = new CaptureHandler();
        AgentOptions opts = Options();
        opts.MaxBatchSize = 1;
        using var fim = new FileIntegrityMonitor([], 1024, 50, false);
        using var client = new SiemServerClient(opts, handler);

        await Tum.Siem.Agent.Program.ShutdownAsync(fim, new LogFileTailer([]), null, null, client, opts, scanner);

        string[] ids = handler.Bodies.SelectMany(EventIds).ToArray();
        Assert.Equal(2, ids.Length);
        Assert.Equal(2, ids.Distinct().Count());
        Assert.Empty(scanner.DrainEvents());
    }

    [Fact]
    public async Task Shutdown_PollsTheOtherSourcesOnce_HoweverManyYaraBatchesRemain()
    {
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(Out("R1 [t] $SNAP")) };
        using var scanner = NewScanner(runner);
        foreach (string n in new[] { "p1", "p2", "p3" })
        {
            await scanner.ScanAsync(Change(Real(n, n), Sha256Hex(n)), CancellationToken.None);
        }

        string log = Real("app.log", "line-1\nline-2\nline-3\n");
        var handler = new CaptureHandler();
        AgentOptions opts = Options();
        opts.MaxBatchSize = 1;
        opts.LogTailMaxLinesPerPoll = 1;
        using var fim = new FileIntegrityMonitor([], 1024, 50, false);
        using var client = new SiemServerClient(opts, handler);

        await Tum.Siem.Agent.Program.ShutdownAsync(fim, new LogFileTailer([log]), null, null, client, opts, scanner);

        Assert.Equal(3, handler.Bodies.Count(b => b.Contains("FIM.YARA_MATCH", StringComparison.Ordinal)));
        Assert.Single(handler.Bodies, b => b.Contains("line-", StringComparison.Ordinal));   // one poll, one line
    }

    [Fact]
    public async Task Shutdown_SendsEveryQueuedFimChange_NotOnlyOneBatch()
    {
        string watched = Path.Combine(_dir, "watched");
        Directory.CreateDirectory(watched);
        var handler = new CaptureHandler();
        AgentOptions opts = Options();
        opts.MaxBatchSize = 1;
        using var fim = new FileIntegrityMonitor([watched], 1024, 50, false);
        fim.BuildBaseline();
        foreach (string n in new[] { "a.txt", "b.txt", "c.txt" })
        {
            File.WriteAllText(Path.Combine(watched, n), n);
        }

        Assert.Equal(3, fim.ScanForChanges().Count);   // also queues them
        using var client = new SiemServerClient(opts, handler);

        await Tum.Siem.Agent.Program.ShutdownAsync(fim, new LogFileTailer([]), null, null, client, opts, null);

        foreach (string n in new[] { "a.txt", "b.txt", "c.txt" })
        {
            Assert.Contains(handler.Bodies, b => b.Contains(n, StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task Shutdown_StopsDrainingWhenDeliveryFails_AndKeepsTheRest()
    {
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(Out("R1 [t] $SNAP")) };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change(Real("f1.bin", "f1"), Sha256Hex("f1")), CancellationToken.None);
        await scanner.ScanAsync(Change(Real("f2.bin", "f2"), Sha256Hex("f2")), CancellationToken.None);

        var handler = new CaptureHandler();
        handler.Statuses.Enqueue(HttpStatusCode.ServiceUnavailable);
        AgentOptions opts = Options();
        opts.MaxBatchSize = 1;
        using var fim = new FileIntegrityMonitor([], 1024, 50, false);
        using var client = new SiemServerClient(opts, handler);

        await Tum.Siem.Agent.Program.ShutdownAsync(fim, new LogFileTailer([]), null, null, client, opts, scanner);

        Assert.Single(handler.Bodies);                       // one failed attempt, no retry storm
        Assert.Equal(2, scanner.DrainEvents().Count);        // both matches are still buffered (lost only when the process exits)
    }

    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public async Task Snapshot_IsRestrictedToTheCurrentUserOnWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            await Task.CompletedTask;
            return;
        }

        bool? protectedAcl = null;
        int allowRules = -1;
        bool onlyCurrentUser = false;
        var runner = new FakeRunner
        {
            Handler = (args, _) =>
            {
                var security = new FileInfo(args[^1]).GetAccessControl();
                protectedAcl = security.AreAccessRulesProtected;
                var rules = security.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier))
                    .Cast<System.Security.AccessControl.FileSystemAccessRule>().ToList();
                allowRules = rules.Count;
                onlyCurrentUser = rules.All(r => r.IdentityReference.Equals(System.Security.Principal.WindowsIdentity.GetCurrent().User));
                return Task.FromResult(Out(string.Empty));
            }
        };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change(Real("acl.bin", "acl"), Sha256Hex("acl")), CancellationToken.None);

        Assert.True(protectedAcl);          // no inherited entries from the temp directory
        Assert.Equal(1, allowRules);
        Assert.True(onlyCurrentUser);
    }

    [Fact]
    public async Task Flush_KeepsYaraEventsWhenDeliveryFails_AndResendsThemWithTheSameEventId()
    {
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(Out("R1 [t] $SNAP")) };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change(Real("m.bin", "m"), Sha256Hex("m")), CancellationToken.None);

        var handler = new CaptureHandler();
        handler.Statuses.Enqueue(HttpStatusCode.ServiceUnavailable);
        AgentOptions opts = Options();
        using var fim = new FileIntegrityMonitor([], 1024, 50, false);
        using var client = new SiemServerClient(opts, handler);
        var tailer = new LogFileTailer([]);

        await Tum.Siem.Agent.Program.FlushPendingEventsAsync(fim, tailer, null, null, client, opts, CancellationToken.None, scanner);
        await Tum.Siem.Agent.Program.FlushPendingEventsAsync(fim, tailer, null, null, client, opts, CancellationToken.None, scanner);
        await Tum.Siem.Agent.Program.FlushPendingEventsAsync(fim, tailer, null, null, client, opts, CancellationToken.None, scanner);

        Assert.Equal(2, handler.Bodies.Count);   // failed send, retried send; nothing left for the third flush
        string first = Assert.Single(EventIds(handler.Bodies[0]));
        string second = Assert.Single(EventIds(handler.Bodies[1]));
        Assert.Equal(first, second);
        Assert.Contains("FIM.YARA_MATCH", handler.Bodies[1]);
    }

    [Fact]
    public async Task RestoredEvents_AreBounded_DroppingTheOldest()
    {
        using var scanner = NewScanner(new FakeRunner());
        var events = Enumerable.Range(0, 1_005).Select(i => new AgentEventDto { EventId = "e" + i, EventName = "FIM.YARA_MATCH" }).ToList();
        scanner.RestoreEvents(events);

        Assert.Equal(5, scanner.EventsDropped);
        IReadOnlyList<AgentEventDto> all = scanner.DrainEvents(5_000);
        Assert.Equal(1_000, all.Count);
        Assert.Equal("e5", all[0].EventId);       // oldest were dropped, order kept
        Assert.Equal("e1004", all[^1].EventId);
        await Task.CompletedTask;
    }

    [Fact]
    public async Task RestoredEvents_GoBeforeNewerOnes()
    {
        var runner = new FakeRunner { Handler = (_, _) => Task.FromResult(Out("R1 [] $SNAP")) };
        using var scanner = NewScanner(runner);
        scanner.RestoreEvents([new AgentEventDto { EventId = "old" }]);
        await scanner.ScanAsync(Change(Real("n.bin", "n"), Sha256Hex("n")), CancellationToken.None);

        IReadOnlyList<AgentEventDto> all = scanner.DrainEvents();
        Assert.Equal(2, all.Count);
        Assert.Equal("old", all[0].EventId);
    }

    [Fact]
    public async Task Scan_ReportsTheHashOfTheBytesYaraScanned_NotTheEarlierFimHash()
    {
        string file = Real("swap.bin", "content A");
        string? seenArg = null;
        string? seenContent = null;
        var runner = new FakeRunner
        {
            Handler = (args, _) =>
            {
                seenArg = args[^1];
                seenContent = File.ReadAllText(seenArg);
                File.WriteAllText(file, "content B");   // the live file changes while yara runs
                return Task.FromResult(Out("R1 [] $SNAP"));
            }
        };
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change(file, "stale-fim-hash"), CancellationToken.None);

        AgentEventDto ev = Assert.Single(scanner.DrainEvents());
        Assert.Equal("content A", seenContent);                  // yara read a private snapshot of A
        Assert.NotEqual(file, seenArg);
        Assert.False(File.Exists(seenArg));                      // snapshot removed afterwards
        Assert.Equal(Sha256Hex("content A"), ev.FileHashAfter);  // hash of the scanned bytes, not "stale-fim-hash"
        Assert.Contains($"sha256={Sha256Hex("content A")}", ev.Message);
        Assert.Equal(file, ev.SourcePath);                       // reported path stays the original
    }

    [Fact]
    public async Task Scan_DedupesOnTheSnapshotHash()
    {
        string file = Real("same.bin", "same bytes");
        var runner = new FakeRunner();
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change(file, "stale-1"), CancellationToken.None);
        await scanner.ScanAsync(Change(file, "stale-2"), CancellationToken.None);

        Assert.Single(runner.Calls);
        Assert.Equal(1, scanner.SkippedDuplicate);
    }

    [Fact]
    public async Task Scan_QueuedReservationsDoNotSuppressSnapshotsYaraNeverScanned()
    {
        string file = Real("flip.bin", "bytes B");
        string hashA = Sha256Hex("bytes A");
        string hashB = Sha256Hex("bytes B");
        var seen = new List<string>();
        var runner = new FakeRunner { Handler = (args, _) => { seen.Add(File.ReadAllText(args[^1])); return Task.FromResult(Out(string.Empty)); } };
        using var scanner = NewScanner(runner);

        // FIM queued the path with hash A and then hash B (both reserved), but the file is B now and later reverts to A.
        Assert.True(scanner.Offer(Change(file, hashA)));
        Assert.True(scanner.Offer(Change(file, hashB, type: FimChangeType.Modified)));
        await scanner.ScanAsync(Change(file, hashA), CancellationToken.None);   // request A snapshots B
        File.WriteAllText(file, "bytes A");
        await scanner.ScanAsync(Change(file, hashB), CancellationToken.None);   // request B snapshots A

        Assert.Equal(["bytes B", "bytes A"], seen);
        Assert.Equal(0, scanner.SkippedDuplicate);
    }

    [Fact]
    public async Task Offer_AfterAMismatchedScan_AcceptsTheFimHashThatWasNeverScanned()
    {
        string file = Real("mismatch.bin", "bytes B");
        string hashA = Sha256Hex("bytes A");
        var runner = new FakeRunner();
        using var scanner = NewScanner(runner);

        await scanner.ScanAsync(Change(file, hashA), CancellationToken.None);   // FIM said A, the snapshot is B
        Assert.True(scanner.Offer(Change(file, hashA)));                          // A itself was never scanned
        Assert.False(scanner.Offer(Change(file, hashA)));                         // but a queued request is still deduplicated
    }

    [Fact]
    public async Task Scan_SkipsAFileThatGrewPastTheCapAfterFimMeasuredIt()
    {
        string file = Real("grown.bin", new string('x', 200));
        var runner = new FakeRunner();
        using var scanner = NewScanner(runner, maxSize: 100);
        await scanner.ScanAsync(Change(file, "h", size: 10), CancellationToken.None);

        Assert.Empty(runner.Calls);
        Assert.Equal(1, scanner.SkippedTooLarge);
    }

    [Fact]
    public async Task Scan_CountsAFileThatVanishedBeforeTheSnapshot()
    {
        var runner = new FakeRunner();
        using var scanner = NewScanner(runner);
        await scanner.ScanAsync(Change(Path.Combine(_dir, "gone.bin"), "h"), CancellationToken.None);

        Assert.Empty(runner.Calls);
        Assert.Equal(1, scanner.Errors);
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
