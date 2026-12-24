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

namespace Tum.Log.Tests;

/// <summary>The agent ingests Falco's JSON alerts; Falco does the eBPF.</summary>
public sealed class FalcoAlertReaderTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "tum_falco_" + Guid.NewGuid().ToString("N"));
    private readonly string _file;

    public FalcoAlertReaderTests()
    {
        Directory.CreateDirectory(_dir);
        _file = Path.Combine(_dir, "events.json");
        File.WriteAllText(_file, string.Empty);
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static string Alert(string priority = "Warning", string rule = "Terminal shell in container", string extra = "") =>
        "{\"hostname\":\"node-1\",\"output\":\"10:00:00.1: " + priority + " A shell was spawned (user=root)\",\"priority\":\"" + priority +
        "\",\"rule\":\"" + rule + "\",\"source\":\"syscall\",\"tags\":[\"container\",\"shell\",\"mitre_execution\",\"T1059\"]," +
        "\"time\":\"2026-12-13T10:00:00.123456789Z\",\"output_fields\":{\"proc.name\":\"bash\",\"proc.cmdline\":\"bash -i\"," +
        "\"user.name\":\"root\",\"container.id\":\"3f2a1b\",\"container.image.repository\":\"docker.io/library/nginx\"," +
        "\"fd.name\":null,\"k8s.ns.name\":\"prod\",\"k8s.pod.name\":\"web-7d\",\"evt.type\":\"execve\"}" + extra + "}";

    private FalcoAlertReader NewReader(string minimum = "Debug", int maxLine = 16 * 1024, int perSecond = 100, Func<DateTimeOffset>? clock = null)
    {
        var reader = new FalcoAlertReader(_file, minimum, maxLine, perSecond, clock);
        reader.SeedAtEnd();
        return reader;
    }

    private void Append(params string[] lines) => File.AppendAllText(_file, string.Join("\n", lines) + "\n");

    [Theory]
    [InlineData("Emergency", "Critical")]
    [InlineData("Alert", "Critical")]
    [InlineData("Critical", "Critical")]
    [InlineData("Error", "Error")]
    [InlineData("Warning", "Warning")]
    [InlineData("Notice", "Information")]
    [InlineData("Informational", "Information")]
    [InlineData("Info", "Information")]
    [InlineData("Debug", "Debug")]
    [InlineData("critical", "Critical")]
    public void EveryFalcoPriority_MapsToTheAgentSeverityScale(string priority, string severity)
    {
        FalcoAlertReader reader = NewReader();
        Append(Alert(priority));

        AgentEventDto dto = Assert.Single(reader.PollNewEvents());

        Assert.Equal(severity, dto.Severity);
        Assert.Equal("FALCO.ALERT", dto.EventName);
        Assert.Equal("SecurityThreat", dto.Category);
        Assert.Equal(Path.GetFullPath(_file), dto.SourcePath);
    }

    [Fact]
    public void MitreTagsPassThrough_AndTimeAndRuleAreKept()
    {
        FalcoAlertReader reader = NewReader();
        Append(Alert());

        AgentEventDto dto = Assert.Single(reader.PollNewEvents());

        Assert.Contains("tags=container,shell,mitre_execution,T1059", dto.Message, StringComparison.Ordinal);
        Assert.Contains("[falco] Terminal shell in container (Warning)", dto.Message, StringComparison.Ordinal);
        Assert.Contains("source=syscall", dto.Message, StringComparison.Ordinal);
        Assert.Contains("hostname=node-1", dto.Message, StringComparison.Ordinal);
        // Falco stamps nanoseconds; .NET keeps 100 ns ticks, so the time is within one tick.
        Assert.True((dto.TimestampUtc - new DateTimeOffset(2026, 12, 13, 10, 0, 0, 123, TimeSpan.Zero).AddTicks(4567)).Duration() <= TimeSpan.FromTicks(1));
    }

    [Fact]
    public void OutputFields_AreFlattenedForTheSelectedKeysOnly()
    {
        FalcoAlertReader reader = NewReader();
        Append(Alert());

        string message = Assert.Single(reader.PollNewEvents()).Message;

        Assert.Contains("proc.name=bash", message, StringComparison.Ordinal);
        Assert.Contains("proc.cmdline=bash -i", message, StringComparison.Ordinal);
        Assert.Contains("user.name=root", message, StringComparison.Ordinal);
        Assert.Contains("container.id=3f2a1b", message, StringComparison.Ordinal);
        Assert.Contains("container.image.repository=docker.io/library/nginx", message, StringComparison.Ordinal);
        Assert.Contains("k8s.ns.name=prod", message, StringComparison.Ordinal);
        Assert.Contains("k8s.pod.name=web-7d", message, StringComparison.Ordinal);
        Assert.DoesNotContain("fd.name=", message, StringComparison.Ordinal);   // null value
        Assert.DoesNotContain("evt.type", message, StringComparison.Ordinal);   // not a selected key
    }

    [Fact]
    public void MissingOptionalParts_StillProduceAnEvent()
    {
        FalcoAlertReader reader = NewReader();
        Append("{\"rule\":\"Bare\",\"priority\":\"Error\"}");

        AgentEventDto dto = Assert.Single(reader.PollNewEvents());

        Assert.Equal("[falco] Bare (Error)", dto.Message);
        Assert.Equal("Error", dto.Severity);
    }

    [Theory]
    [InlineData("not json at all")]
    [InlineData("[1,2,3]")]
    [InlineData("null")]
    [InlineData("{\"priority\":\"Warning\"}")]
    [InlineData("{\"rule\":\"x\"}")]
    [InlineData("{\"rule\":\"x\",\"priority\":\"Loud\"}")]
    [InlineData("{\"rule\":\"x\",\"priority\":\"Warning\",\"tags\":\"T1059\"}")]
    [InlineData("{\"rule\":\"x\",\"priority\":\"Warning\"")]
    [InlineData("{\"rule\":\"x\",\"priority\":\"Warning\",\"output_fields\":{\"proc.name\":\"\\uD800\"}}")]
    public void MalformedLines_AreSkippedAndCounted_AndTheNextAlertStillArrives(string bad)
    {
        FalcoAlertReader reader = NewReader();
        Append(bad, Alert());

        Assert.Single(reader.PollNewEvents());
        Assert.Equal(1, reader.MalformedLines);
        Assert.Equal(0, reader.OversizedLines);
    }

    [Fact]
    public void OversizedLines_AreSkippedAndCounted_AtTheByteBoundary()
    {
        string fits = Alert();
        int bytes = System.Text.Encoding.UTF8.GetByteCount(fits);
        FalcoAlertReader reader = NewReader(maxLine: bytes);   // exactly at the limit still passes
        Append(fits, Alert(extra: ",\"pad\":\"x\""));          // one byte-run longer does not

        Assert.Single(reader.PollNewEvents());
        Assert.Equal(1, reader.OversizedLines);
        Assert.Equal(0, reader.MalformedLines);
    }

    [Fact]
    public void ALineOverTheTailerLimit_IsSkippedWholeAndCountedOnce_AcrossPolls()
    {
        const int limit = 64 * 1024;
        FalcoAlertReader reader = NewReader(maxLine: limit);
        string exact = Alert() + new string(' ', limit - System.Text.Encoding.UTF8.GetByteCount(Alert()));
        File.AppendAllText(_file, exact + "\r\n");                               // exactly the limit, CR LF
        Append(Alert(rule: "too long") + new string(' ', limit));                 // a valid alert, then padding
        Assert.Single(reader.PollNewEvents());
        Assert.Equal(1, reader.OversizedLines);

        File.AppendAllText(_file, new string('x', 3 * limit));                    // no LF yet
        Assert.Empty(reader.PollNewEvents());
        File.AppendAllText(_file, new string('x', limit) + Alert(rule: "suffix"));
        Assert.Empty(reader.PollNewEvents());
        Append("", Alert(rule: "next"));

        Assert.Contains("next", Assert.Single(reader.PollNewEvents()).Message, StringComparison.Ordinal);
        Assert.Equal(2, reader.OversizedLines);
        Assert.Equal(0, reader.MalformedLines);
    }

    [Fact]
    public void ALineOneByteOverTheTailerLimit_IsDiscardedByTheTailer()
    {
        var tailer = new LogFileTailer([_file], discardOversizedLines: true);
        Append(new string('x', (64 * 1024) + 1), "next");

        Assert.Equal("next", Assert.Single(tailer.PollNewLines()).Line);
        Assert.Equal(1, tailer.OversizedLinesDiscarded);
    }

    [Theory]
    [InlineData(20 * 1024 * 1024, 1)]   // one huge line
    [InlineData(70 * 1024, 200)]        // many lines, each just over the limit
    public void APollOverAnOversizedBacklog_IsBounded_AndTheNextPollsResume(int lineLength, int lines)
    {
        var tailer = new LogFileTailer([_file], discardOversizedLines: true);
        string line = new('x', lineLength);
        for (int i = 0; i < lines; i++)
        {
            Append(line);
        }

        Append("next");

        Assert.Empty(tailer.PollNewLines());
        Assert.InRange(tailer.GetTrackedOffset(_file), 1, 4 * 1024 * 1024);

        TailedLogLine? found = null;
        for (int poll = 0; poll < 20 && found is null; poll++)
        {
            found = tailer.PollNewLines().SingleOrDefault();
        }

        Assert.Equal("next", found?.Line);
        Assert.Equal(lines, tailer.OversizedLinesDiscarded);
    }

    [Fact]
    public void AFileReplacedWhileALineIsBeingDiscarded_IsReadFromItsStart()
    {
        var tailer = new LogFileTailer([_file], discardOversizedLines: true);
        File.WriteAllText(_file, new string('x', 70 * 1024));   // still being written: no LF yet
        Assert.Empty(tailer.PollNewLines());
        Assert.Equal(1, tailer.OversizedLinesDiscarded);

        // Same first 256 bytes and longer than the tracked offset, so only the bytes before the offset differ.
        string[] lines = [new string('x', 300), .. Enumerable.Range(0, 100).Select(i => new string('y', 1000) + i)];
        File.WriteAllText(_file, string.Join("\n", lines) + "\n");

        Assert.Equal(lines, tailer.PollNewLines().Select(l => l.Line));
    }

    [Fact]
    public void LongTags_UseTheSpaceBeforeTheOutput_AndKeepSourceAndHostname()
    {
        AgentEventDto? dto = FalcoAlertReader.ParseAlert(
            "{\"rule\":\"r\",\"priority\":\"Warning\",\"output\":\"" + new string('o', 5000) + "\",\"tags\":[\"" + new string('t', 2050) +
            "\",\"T1059\"],\"source\":\"syscall\",\"hostname\":\"node-1\"}", _file);

        Assert.Equal(4096, dto!.Message.Length);
        Assert.StartsWith("[falco] r (Warning)", dto.Message, StringComparison.Ordinal);
        Assert.EndsWith(",T1059 | source=syscall | hostname=node-1", dto.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ALongOutput_DoesNotCutOffTheTagsSourceOrHostname()
    {
        AgentEventDto? dto = FalcoAlertReader.ParseAlert(
            "{\"rule\":\"r\",\"priority\":\"Warning\",\"output\":\"" + new string('o', 5000) +
            "\",\"tags\":[\"T1059\"],\"source\":\"syscall\",\"hostname\":\"node-1\"}", _file);

        Assert.Equal(4096, dto!.Message.Length);
        Assert.EndsWith(" | tags=T1059 | source=syscall | hostname=node-1", dto.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AlertsBelowTheMinimumPriority_AreDropped()
    {
        FalcoAlertReader reader = NewReader(minimum: "Warning");
        Append(Alert("Debug"), Alert("Informational"), Alert("Notice"), Alert("Warning"), Alert("Error"), Alert("Emergency"));

        IReadOnlyList<AgentEventDto> events = reader.PollNewEvents();

        Assert.Equal(["Warning", "Error", "Critical"], events.Select(e => e.Severity));
        Assert.Equal(3, reader.BelowPriorityDropped);
    }

    [Fact]
    public void RateLimit_DropsTheExcessInASecond_AndResetsTheNextSecond()
    {
        DateTimeOffset now = new(2026, 12, 13, 10, 0, 0, TimeSpan.Zero);
        FalcoAlertReader reader = NewReader(perSecond: 2, clock: () => now);
        Append(Alert(), Alert(), Alert(), Alert(), Alert());

        Assert.Equal(2, reader.PollNewEvents().Count);
        Assert.Equal(3, reader.RateLimitedDropped);

        now = now.AddSeconds(1);
        Append(Alert(), Alert(), Alert());
        Assert.Equal(2, reader.PollNewEvents().Count);
        Assert.Equal(4, reader.RateLimitedDropped);
        Assert.Contains("rateLimited=4", reader.TakeDropReport(), StringComparison.Ordinal);
        Assert.Null(reader.TakeDropReport());
    }

    [Fact]
    public void AlertsWrittenBeforeTheAgentStarted_AreNotReplayed()
    {
        Append(Alert(), Alert());
        FalcoAlertReader reader = NewReader();
        Append(Alert("Error"));

        AgentEventDto dto = Assert.Single(reader.PollNewEvents());
        Assert.Equal("Error", dto.Severity);
    }

    [Fact]
    public void ARotatedOrTruncatedFile_IsReadFromItsStart()
    {
        FalcoAlertReader reader = NewReader();
        Append(Alert(), Alert());
        Assert.Equal(2, reader.PollNewEvents().Count);

        File.WriteAllText(_file, Alert("Critical") + "\n");   // copytruncate: the file is now shorter

        Assert.Equal("Critical", Assert.Single(reader.PollNewEvents()).Severity);
    }

    [Fact]
    public void Options_AreOffByDefault_ValidatedAndClamped_AndOnlyBuildAReaderOnLinux()
    {
        var defaults = new AgentOptions();
        Assert.False(defaults.FalcoEnabled);
        Assert.Null(FalcoAlertReader.TryCreate(defaults));

        var on = new AgentOptions { FalcoEnabled = true };
        Assert.Contains(on.Validate(false), e => e.Contains("FalcoAlertFilePath", StringComparison.Ordinal));
        on.FalcoAlertFilePath = _file;
        on.FalcoMinimumPriority = "Loud";
        Assert.Contains(on.Validate(false), e => e.Contains("FalcoMinimumPriority", StringComparison.Ordinal));
        on.FalcoMinimumPriority = "warning";
        Assert.Empty(on.Validate(false));
        Assert.Equal(OperatingSystem.IsLinux(), FalcoAlertReader.TryCreate(on) is not null);

        AgentOptions parsed = AgentOptions.DeserializeFromJson(
            "{\"falcoEnabled\":true,\"falcoAlertFilePath\":\"/var/log/falco/events.json\",\"falcoMinimumPriority\":\"Error\",\"falcoMaxLineBytes\":99999999,\"falcoMaxEventsPerSecond\":0}");
        Assert.True(parsed.FalcoEnabled);
        Assert.Equal("Error", parsed.FalcoMinimumPriority);
        Assert.Equal(AgentOptions.MaxFalcoLineBytes, parsed.FalcoMaxLineBytes);
        Assert.Equal(AgentOptions.DefaultFalcoMaxEventsPerSecond, parsed.FalcoMaxEventsPerSecond);
    }

    [Fact]
    public void TheConstructor_RejectsAMissingPathOrUnknownPriority()
    {
        Assert.Throws<ArgumentException>(() => new FalcoAlertReader(" ", "Notice", 1024, 10));
        Assert.Throws<ArgumentException>(() => new FalcoAlertReader(_file, "Loud", 1024, 10));
    }

    private sealed class Fleet : IAgentFleetService
    {
        public AgentFleetSummaryResponse GetFleetSummary() => throw new NotSupportedException();
        public EnrollAgentResponse EnrollAgent(EnrollAgentRequest request, string? baseUrl = null) => throw new NotSupportedException();
        public bool DeleteAgent(string agentId) => throw new NotSupportedException();
        public AgentSummaryDto? RecordHeartbeat(string agentId, string? agentToken, AgentHeartbeatRequest request)
            => new AgentSummaryDto { AgentId = agentId, Hostname = "node-1", IpAddress = "10.0.0.5" };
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
    public async Task AFalcoAlert_IsIngestedByTheServerAsAStoredSecurityEvent()
    {
        FalcoAlertReader reader = NewReader();
        Append(Alert("Critical"));
        AgentEventDto sent = Assert.Single(reader.PollNewEvents());

        var capture = new Capture();
        var http = new DefaultHttpContext();
        http.Request.Headers[AgentsController.AgentTokenHeaderName] = "token";
        var controller = new AgentIngestController(new Fleet(), capture, null)
        {
            ControllerContext = new ControllerContext { HttpContext = http }
        };
        var request = new AgentEventBatchRequest
        {
            Events = [new AgentSubmittedEventDto
            {
                EventId = sent.EventId, EventName = sent.EventName, Severity = sent.Severity, Message = sent.Message,
                SourcePath = sent.SourcePath, Category = sent.Category, TimestampUtc = sent.TimestampUtc,
            }]
        };

        Assert.IsType<OkObjectResult>(await controller.IngestEvents("agt-" + Guid.NewGuid().ToString("N"), request, agentToken: "token"));

        TumLogEntry entry = Assert.Single(capture.Entries);
        Assert.Equal("FALCO.ALERT", entry.EventName);
        Assert.Equal("Critical", entry.Severity);
        Assert.Equal(LogCategory.SecurityThreat, entry.Category);
        Assert.Contains("T1059", entry.PayloadSanitized, StringComparison.Ordinal);
        Assert.Contains("proc.name=bash", entry.PayloadSanitized, StringComparison.Ordinal);
        Assert.Equal(sent.TimestampUtc, entry.TimestampUtc);
    }
}
