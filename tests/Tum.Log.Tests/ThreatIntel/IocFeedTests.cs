// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.ThreatIntel;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class IocFeedTests
{
    private static string Fixture(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "ThreatIntel", name));

    private static IocParseResult Parse(IocFeedFormat format, string fixture) => IocFeedParser.Parse(format, Fixture(fixture));

    // ----- parsers -----

    [Fact]
    public void Misp_Maps_Attribute_Types_And_Counts_Bad_Records()
    {
        var r = Parse(IocFeedFormat.MispJson, "misp-restsearch.json");

        Assert.Null(r.Error);
        Assert.Equal(4, r.Snapshot.Count(IocType.Ip));
        Assert.True(r.Snapshot.Contains(IocType.Ip, "2001:db8::1"));        // normalised IPv6
        Assert.True(r.Snapshot.Contains(IocType.Ip, "198.51.100.9"));       // ip-dst|port keeps the address
        Assert.True(r.Snapshot.Contains(IocType.Ip, "192.0.2.50"));         // domain|ip carries both
        Assert.Equal(3, r.Snapshot.Count(IocType.Domain));
        Assert.True(r.Snapshot.Contains(IocType.Domain, "evil.example.com")); // lowercase, trailing dot stripped
        Assert.Equal(1, r.Snapshot.Count(IocType.Md5));
        Assert.True(r.Snapshot.Contains(IocType.Md5, "d41d8cd98f00b204e9800998ecf8427e"));
        Assert.Equal(1, r.Snapshot.Count(IocType.Sha1));
        Assert.Equal(2, r.Snapshot.Count(IocType.Sha256));                   // sha256 and filename|sha256
        Assert.Equal(4, r.Malformed);
        Assert.Equal(1, r.Unsupported);                                      // url
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("{\"response\":{}}")]
    [InlineData("{\"response\":{\"Attribute\":{}}}")]
    public void Misp_Unusable_Bodies_Report_An_Error_Without_Throwing(string body)
    {
        var r = IocFeedParser.Parse(IocFeedFormat.MispJson, body);

        Assert.NotNull(r.Error);
        Assert.True(r.Snapshot.IsEmpty);
    }

    [Fact]
    public void Feodo_Reads_Ips_And_Skips_Comments()
    {
        var r = Parse(IocFeedFormat.FeodoIpBlocklist, "feodo-ipblocklist.txt");

        Assert.Equal(3, r.Snapshot.Count(IocType.Ip));
        Assert.True(r.Snapshot.Contains(IocType.Ip, "2001:db8::2"));
        Assert.Equal(2, r.Malformed);                                        // 999.1.1.1 and "hello"
    }

    [Fact]
    public void Urlhaus_Hostfile_Reads_Hosts_And_Addresses()
    {
        var r = Parse(IocFeedFormat.UrlhausHostfile, "urlhaus-hostfile.txt");

        Assert.Equal(2, r.Snapshot.Count(IocType.Domain));
        Assert.True(r.Snapshot.Contains(IocType.Domain, "evil.example.com"));
        Assert.True(r.Snapshot.Contains(IocType.Domain, "malware.test"));
        Assert.True(r.Snapshot.Contains(IocType.Ip, "198.51.100.77"));
        Assert.Equal(2, r.Malformed);
    }

    [Fact]
    public void ThreatFox_Csv_Uses_The_Ioc_Type_Column()
    {
        var r = Parse(IocFeedFormat.ThreatFoxCsv, "threatfox.csv");

        Assert.Equal(2, r.Snapshot.Count(IocType.Ip));
        Assert.True(r.Snapshot.Contains(IocType.Ip, "203.0.113.7"));         // ip:port without the port
        Assert.True(r.Snapshot.Contains(IocType.Ip, "2001:db8::3"));         // [v6]:port
        Assert.Equal(1, r.Snapshot.Count(IocType.Domain));
        Assert.Equal(1, r.Snapshot.Count(IocType.Sha256));
        Assert.Equal(1, r.Snapshot.Count(IocType.Md5));
        Assert.Equal(1, r.Unsupported);                                      // url
        Assert.Equal(3, r.Malformed);                                        // bad ip, unterminated quote, short row
    }

    [Fact]
    public void ThreatFox_Csv_Follows_The_Header_Column_Order()
    {
        const string csv = "# \"ioc_type\", \"ioc_value\"\n\"domain\", \"swapped.test\"\n";

        var r = IocFeedParser.Parse(IocFeedFormat.ThreatFoxCsv, csv);

        Assert.True(r.Snapshot.Contains(IocType.Domain, "swapped.test"));
        Assert.Equal(0, r.Malformed);
    }

    [Fact]
    public void MalwareBazaar_Accepts_Only_Sha256()
    {
        var r = Parse(IocFeedFormat.MalwareBazaarSha256, "malwarebazaar-sha256.txt");

        Assert.Equal(2, r.Snapshot.Count(IocType.Sha256));
        Assert.True(r.Snapshot.Contains(IocType.Sha256, "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"));
        Assert.Equal(0, r.Snapshot.Count(IocType.Md5));
        Assert.Equal(2, r.Malformed);                                        // an md5 and junk
    }

    [Theory]
    [InlineData(IocFeedFormat.FeodoIpBlocklist)]
    [InlineData(IocFeedFormat.UrlhausHostfile)]
    [InlineData(IocFeedFormat.ThreatFoxCsv)]
    [InlineData(IocFeedFormat.MalwareBazaarSha256)]
    public void Binary_Garbage_Never_Throws(IocFeedFormat format)
    {
        string garbage = new string(Enumerable.Range(0, 5000).Select(i => (char)((i * 31) % 256)).ToArray());

        var r = IocFeedParser.Parse(format, garbage);

        Assert.NotNull(r.Error);   // garbage with no valid record is an unusable body, not an empty export
        Assert.True(r.Snapshot.IsEmpty);
    }

    // ----- store -----

    [Theory]
    [InlineData("1", false)]
    [InlineData("1.2", false)]
    [InlineData("1.2.3.4/24", false)]
    [InlineData("1.2.3.4:80", false)]
    [InlineData("256.1.1.1", false)]
    [InlineData("::ffff:203.0.113.7", true)]
    [InlineData("2001:DB8::1%eth0", true)]
    [InlineData("192.0.2.1%eth0", false)]
    [InlineData("192.0.2.1%a:b", false)]
    public void Ip_Normalisation_Is_Strict(string raw, bool valid)
        => Assert.Equal(valid, IocNormalizer.TryNormalizeIp(raw, out _));

    [Fact]
    public void Mapped_Ipv6_Is_Stored_As_Ipv4()
    {
        Assert.True(IocNormalizer.TryNormalizeIp("::ffff:203.0.113.7", out string ip));
        Assert.Equal("203.0.113.7", ip);
    }

    [Theory]
    [InlineData("Evil.COM.", "evil.com")]
    [InlineData("  a-b_c.example.org ", "a-b_c.example.org")]
    public void Domains_Are_Lowercased_And_Trailing_Dot_Stripped(string raw, string expected)
    {
        Assert.True(IocNormalizer.TryNormalizeDomain(raw, out string d));
        Assert.Equal(expected, d);
    }

    [Theory]
    [InlineData("")]
    [InlineData("a..b")]
    [InlineData(".evil.com")]
    [InlineData("evil com")]
    [InlineData("evil.com/path")]
    [InlineData("1.2.3.4")]
    public void Bad_Domains_Are_Rejected(string raw) => Assert.False(IocNormalizer.TryNormalizeDomain(raw, out _));

    [Theory]
    [InlineData(31, false)]
    [InlineData(32, true)]
    [InlineData(40, true)]
    [InlineData(63, false)]
    [InlineData(64, true)]
    [InlineData(65, false)]
    public void Hashes_Are_Length_Validated(int length, bool valid)
        => Assert.Equal(valid, IocNormalizer.TryNormalizeHash(new string('A', length), out string h, out _) && h == new string('a', length));

    [Fact]
    public void Hash_With_Non_Hex_Characters_Is_Rejected()
        => Assert.False(IocNormalizer.TryNormalizeHash(new string('g', 32), out _, out _));

    [Fact]
    public void Domain_Matches_Itself_And_Its_Subdomains_But_Not_Lookalikes_Or_Tlds()
    {
        var b = new IocSnapshot.Builder();
        b.AddDomain("evil.com");
        b.AddDomain("org");   // a bare TLD indicator is stored but never matched as a parent
        var s = b.Build();

        Assert.Equal("evil.com", s.MatchDomain("evil.com"));
        Assert.Equal("evil.com", s.MatchDomain("a.b.evil.com"));
        Assert.Null(s.MatchDomain("notevil.com"));
        Assert.Null(s.MatchDomain("evil.com.attacker.net"));
        Assert.Null(s.MatchDomain("example.org"));
    }

    // ----- sync service -----

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = new();
        public List<string?> Bodies { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            Bodies.Add(request.Content == null ? null : await request.Content.ReadAsStringAsync(cancellationToken));
            return respond(request);
        }
    }

    private sealed class StubFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private static IocFeedService Service(StubHandler handler, params IocFeedOptions[] feeds)
        => new(new StubFactory(handler), Options.Create(new IocOptions { Enabled = true, Feeds = feeds.ToList() }), NullLogger<IocFeedService>.Instance);

    private static IocFeedOptions Feed(string name, IocFeedFormat format, string? apiKey = null) => new()
    {
        Name = name, Format = format, Url = "https://feeds.example.test/" + name, Enabled = true, ApiKey = apiKey
    };

    private static HttpResponseMessage Ok(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8) };

    [Fact]
    public void Everything_Is_Disabled_By_Default()
    {
        var options = new IocOptions();
        Assert.False(options.Enabled);
        Assert.Empty(options.Feeds);
        Assert.False(new IocFeedOptions().Enabled);

        var handler = new StubHandler(_ => Ok(""));
        var enabledFeedButFeatureOff = new IocFeedService(new StubFactory(handler),
            Options.Create(new IocOptions { Enabled = false, Feeds = [Feed("f", IocFeedFormat.FeodoIpBlocklist)] }), NullLogger<IocFeedService>.Instance);
        Assert.Empty(enabledFeedButFeatureOff.ActiveFeeds);
        Assert.False(Assert.Single(enabledFeedButFeatureOff.GetStatus()).Enabled);

        var featureOnFeedOff = new IocFeedService(new StubFactory(handler),
            Options.Create(new IocOptions { Enabled = true, Feeds = [new IocFeedOptions { Name = "f", Format = IocFeedFormat.FeodoIpBlocklist, Url = "https://x.test/f" }] }),
            NullLogger<IocFeedService>.Instance);
        Assert.Empty(featureOnFeedOff.ActiveFeeds);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public void Invalid_Feed_Definitions_Are_Ignored()
    {
        var handler = new StubHandler(_ => Ok(""));
        var svc = Service(handler,
            new IocFeedOptions { Name = "", Url = "https://x.test/a", Enabled = true },
            new IocFeedOptions { Name = "no-url", Url = "not a url", Enabled = true },
            new IocFeedOptions { Name = "ftp", Url = "ftp://x.test/a", Enabled = true },
            Feed("ok", IocFeedFormat.FeodoIpBlocklist),
            Feed("OK", IocFeedFormat.FeodoIpBlocklist));   // duplicate name

        Assert.Equal("ok", Assert.Single(svc.GetStatus()).Name);
    }

    [Fact]
    public void An_Invalid_Feed_Does_Not_Reserve_Its_Name()
    {
        var svc = Service(new StubHandler(_ => Ok("")),
            new IocFeedOptions { Name = "feed-a", Url = "not a url", Enabled = true },
            Feed("FEED-A", IocFeedFormat.FeodoIpBlocklist));

        Assert.Equal("FEED-A", Assert.Single(svc.GetStatus()).Name);
    }

    [Fact]
    public void A_Misp_String_That_Cannot_Be_Decoded_Is_One_Malformed_Record()
    {
        var r = IocFeedParser.Parse(IocFeedFormat.MispJson,
            "{\"response\":{\"Attribute\":[{\"type\":\"domain\",\"value\":\"\\uD800\"},{\"type\":\"ip-dst\",\"value\":\"203.0.113.7\"}]}}");

        Assert.Null(r.Error);
        Assert.Equal(1, r.Malformed);
        Assert.True(r.Snapshot.Contains(IocType.Ip, "203.0.113.7"));
    }

    [Fact]
    public async Task Sync_Loads_The_Snapshot_And_Reports_Status()
    {
        var handler = new StubHandler(_ => Ok(Fixture("feodo-ipblocklist.txt")));
        var feed = Feed("feodo", IocFeedFormat.FeodoIpBlocklist);
        var svc = Service(handler, feed);

        Assert.True(await svc.SyncAsync(feed));

        var status = Assert.Single(svc.GetStatus());
        Assert.Equal("feodo", status.Name);
        Assert.True(status.Enabled);
        Assert.Equal(3, status.IndicatorCounts["ip"]);
        Assert.Equal(0, status.IndicatorCounts["domain"]);
        Assert.NotNull(status.LastSyncUtc);
        Assert.Null(status.LastError);
        Assert.Equal(HttpMethod.Get, handler.Requests[0].Method);
        Assert.False(handler.Requests[0].Headers.Contains("Authorization"));
    }

    [Fact]
    public async Task Misp_Sync_Posts_A_Query_With_The_Key_In_The_Authorization_Header()
    {
        var handler = new StubHandler(_ => Ok(Fixture("misp-restsearch.json")));
        var feed = Feed("misp", IocFeedFormat.MispJson, apiKey: "secret-misp-key");
        var svc = Service(handler, feed);

        Assert.True(await svc.SyncAsync(feed));

        Assert.Equal(HttpMethod.Post, handler.Requests[0].Method);
        Assert.Equal("secret-misp-key", Assert.Single(handler.Requests[0].Headers.GetValues("Authorization")));
        Assert.Contains("\"returnFormat\":\"json\"", handler.Bodies[0]);
        // The key never reaches status output.
        Assert.DoesNotContain("secret-misp-key", System.Text.Json.JsonSerializer.Serialize(svc.GetStatus()));
    }

    [Fact]
    public async Task A_Failed_Sync_Keeps_The_Last_Good_Snapshot_And_Records_The_Error()
    {
        bool fail = false;
        var handler = new StubHandler(_ => fail ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) : Ok(Fixture("feodo-ipblocklist.txt")));
        var feed = Feed("feodo", IocFeedFormat.FeodoIpBlocklist, apiKey: "k-123");
        var svc = Service(handler, feed);
        Assert.True(await svc.SyncAsync(feed));
        var goodSync = svc.GetStatus()[0].LastSyncUtc;

        fail = true;
        Assert.False(await svc.SyncAsync(feed));

        var status = svc.GetStatus()[0];
        Assert.Equal(3, status.IndicatorCounts["ip"]);                       // snapshot unchanged
        Assert.Equal(goodSync, status.LastSyncUtc);
        Assert.Contains("503", status.LastError);
        Assert.DoesNotContain("k-123", status.LastError);
        Assert.Single(svc.Match(new TumLogEntry { ClientIp = "203.0.113.7" }));   // still matching

        fail = false;
        Assert.True(await svc.SyncAsync(feed));
        Assert.Null(svc.GetStatus()[0].LastError);                           // a good sync clears the error
    }

    [Fact]
    public async Task A_Network_Error_Is_Recorded_Not_Thrown()
    {
        var handler = new StubHandler(_ => throw new HttpRequestException("connection refused"));
        var feed = Feed("feodo", IocFeedFormat.FeodoIpBlocklist);
        var svc = Service(handler, feed);

        Assert.False(await svc.SyncAsync(feed));

        Assert.Equal("connection refused", svc.GetStatus()[0].LastError);
        Assert.Null(svc.GetStatus()[0].LastSyncUtc);
    }

    [Fact]
    public async Task An_Unusable_Body_Is_A_Failure_And_Keeps_The_Old_Snapshot()
    {
        string body = Fixture("misp-restsearch.json");
        var handler = new StubHandler(_ => Ok(body));
        var feed = Feed("misp", IocFeedFormat.MispJson);
        var svc = Service(handler, feed);
        Assert.True(await svc.SyncAsync(feed));

        body = "<html>login</html>";
        Assert.False(await svc.SyncAsync(feed));

        Assert.Equal(4, svc.GetStatus()[0].IndicatorCounts["ip"]);
        Assert.Contains("JSON", svc.GetStatus()[0].LastError);
    }

    [Theory]
    [InlineData(IocFeedFormat.FeodoIpBlocklist)]
    [InlineData(IocFeedFormat.UrlhausHostfile)]
    [InlineData(IocFeedFormat.MalwareBazaarSha256)]
    [InlineData(IocFeedFormat.ThreatFoxCsv)]
    public async Task A_Login_Page_Is_A_Failed_Sync_For_Every_Text_Format(IocFeedFormat format)
    {
        string body = format switch
        {
            IocFeedFormat.FeodoIpBlocklist => Fixture("feodo-ipblocklist.txt"),
            IocFeedFormat.UrlhausHostfile => Fixture("urlhaus-hostfile.txt"),
            IocFeedFormat.MalwareBazaarSha256 => Fixture("malwarebazaar-sha256.txt"),
            _ => "\"2026-01-01\", \"1\", \"203.0.113.7:443\", \"ip:port\", \"botnet_cc\"\n"
        };
        var handler = new StubHandler(_ => Ok(body));
        var feed = Feed("f", format);
        var svc = Service(handler, feed);
        Assert.True(await svc.SyncAsync(feed));
        var goodSync = svc.GetStatus()[0].LastSyncUtc;
        int before = svc.GetStatus()[0].IndicatorCounts.Values.Sum();
        Assert.True(before > 0);

        body = "<html>login</html>";
        Assert.False(await svc.SyncAsync(feed));

        var status = svc.GetStatus()[0];
        Assert.Equal(before, status.IndicatorCounts.Values.Sum());
        Assert.Equal(goodSync, status.LastSyncUtc);
        Assert.NotNull(status.LastError);
    }

    [Theory]
    [InlineData(IocFeedFormat.FeodoIpBlocklist, "# header only\n\n")]
    [InlineData(IocFeedFormat.ThreatFoxCsv, "# \"first_seen_utc\", \"ioc_id\", \"ioc_value\", \"ioc_type\"\n")]
    [InlineData(IocFeedFormat.ThreatFoxCsv, "\"2026-01-01\", \"1\", \"http://x.test/a\", \"url\"\n")]
    [InlineData(IocFeedFormat.MispJson, "{\"response\":{\"Attribute\":[]}}")]
    [InlineData(IocFeedFormat.MispJson, "{\"response\":{\"Attribute\":[{\"type\":\"url\",\"value\":\"http://x.test/a\"}]}}")]
    public async Task A_Valid_Export_With_No_Usable_Indicators_Still_Succeeds(IocFeedFormat format, string body)
    {
        var feed = Feed("f", format);
        var svc = Service(new StubHandler(_ => Ok(body)), feed);

        Assert.True(await svc.SyncAsync(feed));

        Assert.Null(svc.GetStatus()[0].LastError);
        Assert.NotNull(svc.GetStatus()[0].LastSyncUtc);
    }

    [Fact]
    public async Task A_Misp_Response_Of_Only_Malformed_Attributes_Is_A_Failed_Sync()
    {
        var feed = Feed("misp", IocFeedFormat.MispJson);
        var svc = Service(new StubHandler(_ => Ok("{\"response\":{\"Attribute\":[{\"type\":\"ip-dst\",\"value\":\"not an ip\"}]}}")), feed);

        Assert.False(await svc.SyncAsync(feed));

        Assert.NotNull(svc.GetStatus()[0].LastError);
        Assert.Null(svc.GetStatus()[0].LastSyncUtc);
    }

    [Theory]
    [InlineData("http://misp.internal.test/events/restSearch", false)]
    [InlineData("https://misp.internal.test/events/restSearch", true)]
    [InlineData(" HTTPS://misp.internal.test/events/restSearch", true)]
    [InlineData(" http://misp.internal.test/events/restSearch", false)]
    public async Task A_Misp_Api_Key_Is_Only_Sent_Over_Https(string url, bool sent)
    {
        var handler = new StubHandler(_ => Ok(Fixture("misp-restsearch.json")));
        var feed = new IocFeedOptions { Name = "misp", Format = IocFeedFormat.MispJson, Url = url, Enabled = true, ApiKey = "secret-misp-key" };
        var svc = Service(handler, feed);

        Assert.Equal(sent, await svc.SyncAsync(feed));

        Assert.Equal(sent ? 1 : 0, handler.Requests.Count);
        if (!sent)
        {
            Assert.Contains("https", svc.GetStatus()[0].LastError);
            Assert.DoesNotContain("secret-misp-key", svc.GetStatus()[0].LastError);
        }
    }

    [Fact]
    public async Task A_Non_Misp_Feed_Never_Sends_The_Api_Key()
    {
        var handler = new StubHandler(_ => Ok(Fixture("feodo-ipblocklist.txt")));
        var feed = Feed("feodo", IocFeedFormat.FeodoIpBlocklist, apiKey: "k-123");
        var svc = Service(handler, feed);

        Assert.True(await svc.SyncAsync(feed));

        Assert.False(handler.Requests[0].Headers.Contains("Authorization"));
    }

    [Fact]
    public void Ioc_Http_Client_Request_Uris_And_Headers_Are_Not_Logged()
    {
        var sink = new CapturingLoggerProvider();
        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
        services.AddLogging(b => b.SetMinimumLevel(Microsoft.Extensions.Logging.LogLevel.Trace).AddProvider(sink));
        int requests = 0;
        Tum.Siem.Infrastructure.DependencyInjection.AddIocFeedHttpClient(services)
            .ConfigurePrimaryHttpMessageHandler(() => new StubHandler(_ =>
            {
                Interlocked.Increment(ref requests);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }));
        using var provider = Microsoft.Extensions.DependencyInjection.ServiceCollectionContainerBuilderExtensions.BuildServiceProvider(services);

        using var client = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<IHttpClientFactory>(provider)
            .CreateClient(IocFeedService.HttpClientName);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://feeds.example.test/f?Auth-Key=SECRET");
        request.Headers.TryAddWithoutValidation("Authorization", "SECRETHEADER");
        client.SendAsync(request).GetAwaiter().GetResult().Dispose();

        Assert.Equal(1, requests);
        Assert.DoesNotContain(sink.Messages, m => m.Contains("SECRET", StringComparison.Ordinal));
    }

    private sealed class CapturingLoggerProvider : Microsoft.Extensions.Logging.ILoggerProvider
    {
        public System.Collections.Concurrent.ConcurrentBag<string> Messages { get; } = new();
        public Microsoft.Extensions.Logging.ILogger CreateLogger(string categoryName) => new Capture(Messages);
        public void Dispose() { }

        private sealed class Capture(System.Collections.Concurrent.ConcurrentBag<string> sink) : Microsoft.Extensions.Logging.ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
            public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => sink.Add(formatter(state, exception));
        }
    }

    [Fact]
    public async Task A_Response_Over_The_Size_Cap_Is_Rejected_By_Header_And_While_Streaming()
    {
        var feed = Feed("big", IocFeedFormat.FeodoIpBlocklist);

        var declared = new StubHandler(_ =>
        {
            var content = new StringContent("1.2.3.4\n");
            content.Headers.ContentLength = IocFeedService.MaxResponseBytes + 1;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        });
        var svc1 = Service(declared, feed);
        Assert.False(await svc1.SyncAsync(feed));
        Assert.Contains("larger than", svc1.GetStatus()[0].LastError);

        // No Content-Length (chunked): the cap is enforced as the body is read.
        var body = new EndlessStream();
        var streamed = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(body) });
        var svc2 = Service(streamed, feed);
        Assert.False(await svc2.SyncAsync(feed));
        Assert.Contains("larger than", svc2.GetStatus()[0].LastError);
        Assert.True(svc2.GetStatus()[0].IndicatorCounts.Values.All(c => c == 0));
        Assert.InRange(body.BytesRead, IocFeedService.MaxResponseBytes + 1, IocFeedService.MaxResponseBytes + (1 << 20));   // stopped within one buffer
    }

    /// <summary>A never-ending body that counts what was read; StreamContent hands it to the service unbuffered.</summary>
    private sealed class EndlessStream : Stream
    {
        public long BytesRead { get; private set; }

        public override int Read(byte[] buffer, int offset, int count)
        {
            Assert.True(BytesRead < 2 * IocFeedService.MaxResponseBytes, "The service kept reading past the size cap.");
            buffer.AsSpan(offset, count).Fill((byte)'\n');
            BytesRead += count;
            return count;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    // ----- matching -----

    private static async Task<IocFeedService> LoadedAsync()
    {
        var bodies = new Dictionary<string, string>
        {
            ["/feodo"] = Fixture("feodo-ipblocklist.txt"),
            ["/urlhaus"] = Fixture("urlhaus-hostfile.txt"),
            ["/misp"] = Fixture("misp-restsearch.json"),
            ["/bazaar"] = Fixture("malwarebazaar-sha256.txt")
        };
        var handler = new StubHandler(r => Ok(bodies[r.RequestUri!.AbsolutePath]));
        var feeds = new[]
        {
            Feed("feodo", IocFeedFormat.FeodoIpBlocklist), Feed("urlhaus", IocFeedFormat.UrlhausHostfile),
            Feed("misp", IocFeedFormat.MispJson), Feed("bazaar", IocFeedFormat.MalwareBazaarSha256)
        };
        var svc = Service(handler, feeds);
        foreach (var f in feeds)
        {
            Assert.True(await svc.SyncAsync(f));
        }

        return svc;
    }

    private static TumLogEntry Event(string ip = "10.0.0.1", string? path = null, params (string Key, string Value)[] attributes) => new()
    {
        ClientIp = ip,
        RequestPath = path,
        Attributes = attributes.ToDictionary(a => a.Key, a => a.Value, StringComparer.OrdinalIgnoreCase)
    };

    [Fact]
    public async Task Source_And_Destination_Ips_Match_With_Feed_Type_And_Value()
    {
        var svc = await LoadedAsync();

        var src = Assert.Single(svc.Match(Event(ip: "198.51.100.77")));
        Assert.Equal(new IocMatch("urlhaus", IocType.Ip, "198.51.100.77", nameof(TumLogEntry.ClientIp)), src);

        var dst = svc.Match(Event(attributes: (TumLogAttributes.DestinationIp, "203.0.113.7")));
        Assert.Equal(new[] { "feodo", "misp" }, dst.Select(m => m.Feed).OrderBy(f => f));   // both feeds carry it
        Assert.All(dst, m => Assert.Equal((IocType.Ip, "203.0.113.7", TumLogAttributes.DestinationIp), (m.Type, m.Value, m.Field)));

        Assert.Single(svc.Match(Event(attributes: ("DestinationIp", "2001:0DB8:0:0:0:0:0:2"))), m => m.Feed == "feodo");   // IPv6 spelling normalised
    }

    [Fact]
    public async Task Domains_And_Url_Hosts_Match_Exactly_And_Via_Parent_Domain()
    {
        var svc = await LoadedAsync();

        var host = Assert.Single(svc.Match(Event(attributes: (TumLogAttributes.Hostname, "A.B.Evil.Example.com."))), m => m.Feed == "urlhaus");
        Assert.Equal((IocType.Domain, "evil.example.com"), (host.Type, host.Value));

        Assert.Contains(svc.Match(Event(path: "https://c2.bad.test:8443/gate.php?x=1")), m => m is { Feed: "misp", Value: "c2.bad.test" });
        Assert.Contains(svc.Match(Event(attributes: ("Url", "malware.test/dropper"))), m => m.Feed == "urlhaus");
        Assert.Contains(svc.Match(Event(attributes: ("QueryName", "x.malware.test"))), m => m.Feed == "urlhaus");
    }

    [Fact]
    public async Task File_Hashes_Match_By_Length_Including_A_Sysmon_Hashes_List()
    {
        var svc = await LoadedAsync();
        const string sha = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";

        Assert.Contains(svc.Match(Event(attributes: ("SHA256", sha))), m => m is { Feed: "misp", Type: IocType.Sha256 });
        var sysmon = svc.Match(Event(attributes: ("Hashes", "SHA1=DA39A3EE5E6B4B0D3255BFEF95601890AFD80709,MD5=D41D8CD98F00B204E9800998ECF8427E,SHA256=" + sha)));
        Assert.Contains(sysmon, m => m.Type == IocType.Sha1);
        Assert.Contains(sysmon, m => m.Type == IocType.Md5);
        Assert.Contains(sysmon, m => m.Type == IocType.Sha256 && m.Feed == "misp");
        Assert.Contains(svc.Match(Event(attributes: ("FileHash", "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"))), m => m.Feed == "bazaar");
    }

    [Fact]
    public async Task Clean_Events_Lookalikes_And_Empty_Fields_Do_Not_Match()
    {
        var svc = await LoadedAsync();

        Assert.Empty(svc.Match(Event()));
        Assert.Empty(svc.Match(Event(ip: "203.0.113.70")));                                                  // near miss, not a prefix match
        Assert.Empty(svc.Match(Event(attributes: (TumLogAttributes.Hostname, "notevil.example.com"))));
        Assert.Empty(svc.Match(Event(attributes: (TumLogAttributes.Hostname, "WIN-WORKSTATION01"))));
        Assert.Empty(svc.Match(Event(path: "/index.html")));
        Assert.Empty(svc.Match(Event(attributes: ("Url", "/index.html"))));
        Assert.Empty(svc.Match(Event(attributes: ("SHA256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85"))));   // 63 chars
        Assert.Empty(svc.Match(new TumLogEntry { ClientIp = "", Attributes = null }));
    }

    [Fact]
    public async Task A_File_Path_In_RequestPath_Is_Not_Read_As_A_Host()
    {
        var svc = await LoadedAsync();

        Assert.Empty(svc.Match(Event(path: "malware.test/file.log")));
        var connect = Event(path: "malware.test:443");
        connect.HttpMethod = "CONNECT";   // a proxy log's tunnel target has no scheme
        Assert.Contains(svc.Match(connect), m => m.Feed == "urlhaus");
    }

    [Theory]
    [InlineData("[2001:db8::2]:443", "2001:db8::2")]
    [InlineData("[2001:db8::2]", "2001:db8::2")]
    [InlineData("2001:db8::2", "2001:db8::2")]
    [InlineData("example.test:443", "example.test")]
    [InlineData("[2001:db8::2", null)]
    [InlineData("[malware.test]:443", null)]
    [InlineData("[malware.test]", null)]
    [InlineData("[192.0.2.1]:443", null)]
    [InlineData("/index.html", null)]
    [InlineData("?q=1", null)]
    [InlineData("[2001:db8::2]x", null)]
    public void Host_Of_A_Bare_Host_Handles_Brackets_And_Ports(string raw, string? expected)
        => Assert.Equal(expected, IocNormalizer.HostOf(raw));

    [Fact]
    public void Nothing_Matches_Before_A_First_Sync()
    {
        var svc = Service(new StubHandler(_ => Ok("")), Feed("feodo", IocFeedFormat.FeodoIpBlocklist));
        Assert.Empty(svc.Match(Event(ip: "203.0.113.7")));
    }

    [Fact]
    public async Task Each_Matching_Field_Is_Reported_Once_Per_Feed_And_Value()
    {
        var feed = Feed("many", IocFeedFormat.FeodoIpBlocklist);
        var svc = Service(new StubHandler(_ => Ok(string.Join('\n', Enumerable.Range(1, 50).Select(i => "203.0.113." + i)))), feed);
        await svc.SyncAsync(feed);

        var entry = new TumLogEntry
        {
            ClientIp = "203.0.113.1",
            Attributes = new Dictionary<string, string> { ["DestinationIp"] = "203.0.113.2", ["SourceIp"] = "203.0.113.1" }   // 203.0.113.1 twice
        };

        Assert.Equal(new[] { "203.0.113.1", "203.0.113.2" }, svc.Match(entry).Select(m => m.Value).Order());
    }

    [Fact]
    public async Task Suricata_Eve_Dns_Http_Tls_Domain_Attributes_Trigger_Ioc_Matches()
    {
        var svc = await LoadedAsync();

        // Positive: dns_query, http_host (with optional port), tls_sni (with subdomain/trailing dot)
        Assert.Contains(svc.Match(Event(attributes: ("dns_query", "c2.bad.test"))),
            m => m is { Feed: "misp", Type: IocType.Domain, Value: "c2.bad.test", Field: "dns_query" });
        Assert.Contains(svc.Match(Event(attributes: ("dns_query", "sub.evil.example.com"))),
            m => m is { Feed: "urlhaus", Type: IocType.Domain, Value: "evil.example.com", Field: "dns_query" });
        Assert.Contains(svc.Match(Event(attributes: ("http_host", "evil.example.com:8080"))),
            m => m is { Feed: "urlhaus", Type: IocType.Domain, Value: "evil.example.com", Field: "http_host" });
        Assert.Contains(svc.Match(Event(attributes: ("tls_sni", "a.c2.bad.test."))),
            m => m is { Feed: "misp", Type: IocType.Domain, Value: "c2.bad.test", Field: "tls_sni" });
        Assert.Contains(svc.Match(Event(attributes: ("tls_sni", "malware.test"))),
            m => m is { Feed: "urlhaus", Type: IocType.Domain, Value: "malware.test", Field: "tls_sni" });

        // Negative & boundary: clean domains, lookalikes, and empty/whitespace values must not match
        Assert.Empty(svc.Match(Event(attributes: ("dns_query", "clean.example.org"))));
        Assert.Empty(svc.Match(Event(attributes: ("http_host", "notevil.example.com"))));
        Assert.Empty(svc.Match(Event(attributes: ("tls_sni", ""))));
        Assert.Empty(svc.Match(Event(attributes: ("tls_sni", "   "))));
    }
}
