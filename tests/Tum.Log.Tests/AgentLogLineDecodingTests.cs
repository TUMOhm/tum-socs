// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Lines the agent tails from host log files are decoded like syslog, keeping the agent's identity.</summary>
public sealed class AgentLogLineDecodingTests
{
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

    private static async Task<List<TumLogEntry>> Ingest(bool withDecoders, params string[] lines)
    {
        var capture = new Capture();
        var http = new DefaultHttpContext();
        http.Request.Headers[AgentsController.AgentTokenHeaderName] = "token";
        var controller = new AgentIngestController(new Fleet(), capture, withDecoders ? LogDecoderPipeline.CreateDefault() : null)
        {
            ControllerContext = new ControllerContext { HttpContext = http }
        };
        var request = new AgentEventBatchRequest
        {
            Events = lines.Select((l, i) => new AgentSubmittedEventDto { EventId = $"e{i}", EventName = "AGENT.LOG_LINE", Message = l, SourcePath = "/var/log/nginx/access.log" }).ToArray()
        };
        Assert.IsType<OkObjectResult>(await controller.IngestEvents("agt-" + Guid.NewGuid().ToString("N"), request, agentToken: "token"));
        return capture.Entries;
    }

    private const string NginxSqli = "203.0.113.9 - - [02/Dec/2026:10:00:00 +0700] \"GET /item?id=1%20UNION%20SELECT%20password HTTP/1.1\" 200 512 \"-\" \"sqlmap/1.8\"";

    [Fact]
    public async Task A_Recognised_Line_Is_Decoded_And_Keeps_The_Agent()
    {
        var entry = Assert.Single(await Ingest(true, NginxSqli));

        Assert.Equal("HTTP.REQUEST", entry.EventName);
        Assert.Equal("203.0.113.9", entry.ClientIp);   // the remote client from the line, not the agent host
        Assert.Equal("/item?id=1%20UNION%20SELECT%20password", entry.RequestPath);
        Assert.Equal("web-01", TumLogAttributes.Get(entry, TumLogAttributes.Hostname));
        Assert.Equal("/var/log/nginx/access.log", TumLogAttributes.Get(entry, "source_path"));
        Assert.NotNull(TumLogAttributes.Get(entry, "agent_id"));
        Assert.Contains("sourcePath=/var/log/nginx/access.log", entry.PayloadSanitized, StringComparison.Ordinal);
        Assert.Equal("agent:web-01", entry.ApplicationName);
        Assert.Equal("nginx", TumLogAttributes.Get(entry, "source_app"));
    }

    [Fact]
    public async Task Hostname_Is_The_Enrolled_Agent_And_A_Host_In_The_Line_Is_Kept_Apart()
    {
        var entry = Assert.Single(await Ingest(true, "<38>1 2026-12-02T03:00:00Z db-07 sshd 2101 - - Failed password for root from 203.0.113.9 port 50522 ssh2"));

        Assert.Equal("web-01", TumLogAttributes.Get(entry, TumLogAttributes.Hostname));
        Assert.Equal("db-07", TumLogAttributes.Get(entry, "log_hostname"));
    }

    [Fact]
    public async Task An_Unrecognised_Line_Or_No_Decoder_Keeps_The_Old_Mapping()
    {
        var unknown = Assert.Single(await Ingest(true, "just some text the app printed"));
        Assert.Equal("AGENT.LOG_LINE", unknown.EventName);
        Assert.Equal("10.0.0.5", unknown.ClientIp);

        var undecoded = Assert.Single(await Ingest(false, NginxSqli));
        Assert.Equal("AGENT.LOG_LINE", undecoded.EventName);
    }
}
