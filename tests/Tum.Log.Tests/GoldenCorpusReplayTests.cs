// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Infrastructure.Operations.Syslog;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Detection accuracy through the real server: the versioned golden corpus (Fixtures/golden-corpus.jsonl) is replayed
/// over POST /api/logs/ingest and Syslog TCP against the shipped rules/ directory. Every attack must match its rule,
/// no benign entry may match anything, and the WORM chain must stay intact. Verdicts are the ones the ingestion pipeline
/// computed (recorded by a pass-through engine), never a re-evaluation of what was stored.
/// </summary>
public sealed class GoldenCorpusReplayTests : IAsyncLifetime
{
    private sealed record CorpusEntry(string Id, string Kind, string Channel, string? EventName, string ClientIp, string Payload, string? ExpectRuleId, string? ExpectRule, string? RequestPath = null, Dictionary<string, string>? Attributes = null);

    private const string AuthFailureRuleId = "f6a7b8c9-d0e1-2345-fabc-456789012345";
    private const string BurstCorrelationRuleId = "02b4861b-318c-45f2-aafb-ed5e2796e45f";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "golden_corpus_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private HttpClient? _client;
    private IPEndPoint? _syslogEndpoint;
    private RecordingSigmaEngine? _verdicts;

    /// <summary>Delegates to the real engine and records every verdict the ingestion pipeline computes.</summary>
    private sealed class RecordingSigmaEngine(SigmaRuleEngine inner) : ISigmaRuleEngine
    {
        private readonly ConcurrentQueue<(TumLogEntry Entry, IReadOnlyList<SigmaMatchResult> Matches)> _verdicts = new();

        public int ActiveRuleCount => inner.ActiveRuleCount;
        public IReadOnlyList<SigmaRule> GetRules() => inner.GetRules();
        public bool RemoveRule(string ruleId) => inner.RemoveRule(ruleId);
        public bool SetRuleEnabled(string ruleId, bool enabled) => inner.SetRuleEnabled(ruleId, enabled);
        public void RegisterRule(SigmaRule rule) => inner.RegisterRule(rule);
        public void RegisterRules(IEnumerable<SigmaRule> rules) => inner.RegisterRules(rules);
        public void ReplaceRules(IEnumerable<SigmaRule> rules) => inner.ReplaceRules(rules);
        public int WarmUpCorrelations(IEnumerable<TumLogEntry> history, DateTimeOffset nowUtc) => inner.WarmUpCorrelations(history, nowUtc);
        public void ClearRules() => inner.ClearRules();

        public IReadOnlyList<SigmaMatchResult> Evaluate(TumLogEntry entry)
        {
            var matches = inner.Evaluate(entry);
            _verdicts.Enqueue((entry, matches));
            return matches;
        }

        /// <summary>Rule IDs of the last ingestion-time verdict for the entry, or null if it was never evaluated.</summary>
        public List<string>? RulesFor(Func<TumLogEntry, bool> pick)
            => _verdicts.LastOrDefault(v => pick(v.Entry)).Matches?.Select(m => m.RuleId).ToList();
    }

    private static string FindRepoPath(string relative)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string candidate = Path.Combine(dir.FullName, relative);
            if (File.Exists(candidate) || Directory.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException(relative);
    }

    private static List<CorpusEntry> LoadCorpus()
    {
        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        return File.ReadLines(FindRepoPath(Path.Combine("tests", "Tum.Log.Tests", "Fixtures", "golden-corpus.jsonl")))
            .Where(l => !string.IsNullOrWhiteSpace(l) && !l.Contains("\"_comment\"", StringComparison.Ordinal))
            .Select(l => JsonSerializer.Deserialize<CorpusEntry>(l, options)!)
            .ToList();
    }

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = FindRepoPath("rules"),
            ["Siem:Syslog:TcpPort"] = "0", // the listener binds an ephemeral port and keeps it; read back after start
            ["Siem:Syslog:BindAddress"] = "127.0.0.1",
            ["Auth:SigningKey"] = "golden-corpus-test-signing-key-32-bytes-minimum!!",
            ["Auth:AdminPassword"] = "GoldenCorpusAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddSingleton<SigmaRuleEngine>();
        builder.Services.AddSingleton(sp => new RecordingSigmaEngine(sp.GetRequiredService<SigmaRuleEngine>()));
        builder.Services.Replace(ServiceDescriptor.Singleton<ISigmaRuleEngine>(sp => sp.GetRequiredService<RecordingSigmaEngine>()));
        builder.Services.AddMvcCore().AddApplicationPart(typeof(LogsController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        _verdicts = _app.Services.GetRequiredService<RecordingSigmaEngine>();
        _syslogEndpoint = _app.Services.GetServices<IHostedService>().OfType<SyslogListenerService>().Single().TcpEndpoint
            ?? throw new InvalidOperationException("Syslog TCP listener did not bind");

        _client = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var login = await _client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "GoldenCorpusAdmin!2026" });
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (await login.Content.ReadFromJsonAsync<LoginResponse>())!.Token);
    }

    public async Task DisposeAsync()
    {
        _client?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    private static bool Carries(TumLogEntry entry, string id)
        => (entry.PayloadSanitized ?? string.Empty).Contains($"cid={id}", StringComparison.Ordinal);

    [Fact]
    public async Task Golden_Corpus_Attacks_Match_Their_Rules_And_Benign_Traffic_Raises_Nothing()
    {
        var corpus = LoadCorpus();
        Assert.True(corpus.Count(e => e.Kind == "benign") >= 20);

        // Every loaded detection rule has a replay case, so deleting a row cannot silently drop a rule.
        var detectionRules = _verdicts!.GetRules().Where(r => r.Correlation == null).Select(r => r.Id).OrderBy(id => id).ToList();
        var covered = corpus.Where(e => e.Kind == "attack").Select(e => e.ExpectRuleId!).Distinct().OrderBy(id => id).ToList();
        Assert.Equal(detectionRules, covered);
        var failures = new List<string>();

        // 1. HTTP ingestion: the response count and the rule IDs the pipeline evaluated for that entry.
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var httpItems = corpus.Where(e => e.Channel == "http").ToList();
        foreach (var item in httpItems)
        {
            var response = await _client!.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry
            {
                LogId = item.Id,
                EventName = item.EventName ?? "GENERIC.EVENT",
                ClientIp = item.ClientIp,
                RequestPath = item.RequestPath,
                Attributes = item.Attributes,
                PayloadSanitized = item.Payload
            });
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var result = (await response.Content.ReadFromJsonAsync<IngestLogResponse>())!;
            var rules = _verdicts.RulesFor(e => e.LogId == item.Id);

            if (rules == null)
            {
                failures.Add($"{item.Id}: the pipeline never evaluated it");
            }
            else if (item.Kind == "benign" && (result.SigmaMatchesCount != 0 || rules.Count != 0))
            {
                failures.Add($"{item.Id}: benign entry matched {string.Join(", ", rules)}");
            }
            else if (item.Kind == "attack" && (result.SigmaMatchesCount == 0 || !rules.Contains(item.ExpectRuleId!)))
            {
                failures.Add($"{item.Id} ({item.ExpectRule}): expected rule {item.ExpectRuleId} did not fire");
            }
        }

        // Benign entries too: an OK response with no match must still mean the entry was sealed.
        var sealedIds = (await storage.GetRecentEntriesAsync(1000)).Select(e => e.LogId).ToHashSet();
        failures.AddRange(httpItems.Where(i => !sealedIds.Contains(i.Id)).Select(i => $"{i.Id}: not sealed"));

        // 2. Syslog TCP (newline framing): the verdict the pipeline computed for each decoded message, plus its sealing.
        var syslogItems = corpus.Where(e => e.Channel == "syslog").ToList();
        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(_syslogEndpoint!);
            var stream = tcp.GetStream();
            foreach (var item in syslogItems)
            {
                string line = $"<13>1 {DateTimeOffset.UtcNow:yyyy-MM-ddTHH:mm:ss.fffZ} {item.ClientIp} replay - - - {item.Payload} cid={item.Id}\n";
                await stream.WriteAsync(Encoding.UTF8.GetBytes(line));
            }

            await stream.FlushAsync();
        }

        var deadline = DateTime.UtcNow.AddSeconds(20);
        var syslogVerdicts = new Dictionary<string, IReadOnlyList<string>>();
        var sealedSyslog = new HashSet<string>();
        while (DateTime.UtcNow < deadline)
        {
            var recent = await storage.GetRecentEntriesAsync(1000);
            foreach (var item in syslogItems)
            {
                if (_verdicts.RulesFor(e => Carries(e, item.Id)) is { } verdict)
                {
                    syslogVerdicts[item.Id] = verdict;
                }

                if (recent.Any(e => Carries(e, item.Id)))
                {
                    sealedSyslog.Add(item.Id);
                }
            }

            if (syslogVerdicts.Count == syslogItems.Count && sealedSyslog.Count == syslogItems.Count)
            {
                break;
            }

            await Task.Delay(100);
        }

        Assert.Equal(syslogItems.Count, sealedSyslog.Count);
        Assert.Equal(syslogItems.Count, syslogVerdicts.Count);
        foreach (var item in syslogItems)
        {
            var matched = syslogVerdicts[item.Id];
            if (item.Kind == "benign" && matched.Count > 0)
            {
                failures.Add($"{item.Id}: benign syslog entry matched {string.Join(", ", matched)}");
            }

            if (item.Kind == "attack" && !matched.Contains(item.ExpectRuleId!))
            {
                failures.Add($"{item.Id} ({item.ExpectRule}): expected rule {item.ExpectRuleId} did not fire over syslog");
            }
        }

        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures));

        // 3. Every corpus entry was sealed into an intact WORM chain.
        var status = await _client!.GetFromJsonAsync<JsonElement>("/api/status");
        Assert.True(status.GetProperty("chainIntact").GetBoolean());
    }

    [Fact]
    public async Task An_Authentication_Failure_Burst_Triggers_The_Correlation_Rule_On_The_Tenth_Failure()
    {
        for (int i = 0; i < 10; i++)
        {
            var response = await _client!.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry
            {
                LogId = $"burst-{i}",
                EventName = "AUTH.FAILED",
                ClientIp = "198.51.100.77",
                UserId = "root",
                PayloadSanitized = "sshd: invalid_credentials for root from 198.51.100.77"
            });
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);

            var rules = _verdicts!.RulesFor(e => e.LogId == $"burst-{i}");
            Assert.NotNull(rules);
            Assert.Contains(AuthFailureRuleId, rules);
            if (i < 9)
            {
                Assert.DoesNotContain(BurstCorrelationRuleId, rules);  // below the threshold
            }
            else
            {
                Assert.Contains(BurstCorrelationRuleId, rules);        // the tenth failure crosses it
            }
        }
    }
}
