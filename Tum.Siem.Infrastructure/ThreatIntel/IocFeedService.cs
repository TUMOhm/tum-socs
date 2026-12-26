// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Immutable;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Configuration;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.ThreatIntel;

/// <summary>
/// Threat-intelligence IOC store and matcher. Each feed's indicators live in an immutable <see cref="IocSnapshot"/>
/// that a sync replaces whole; a failed sync keeps the previous snapshot and records the error. The indicators are
/// global (not per tenant): the alert a match raises is dispatched in the tenant of the event.
/// </summary>
public sealed class IocFeedService : IIocMatcher, IIocFeedStatusView
{
    public const string HttpClientName = "IocFeedClient";
    public const long MaxResponseBytes = 64L * 1024 * 1024;
    public static readonly TimeSpan SyncTimeout = TimeSpan.FromMinutes(2);
    private const int MaxMatchesPerEvent = 8;
    private const int MaxErrorLength = 300;
    private const string MispQuery = "{\"returnFormat\":\"json\",\"to_ids\":1}";

    // Event fields read for each indicator kind. The decoders write Sigma-style names; the lookup is case-insensitive.
    private static readonly string[] IpFields = [TumLogAttributes.DestinationIp, "SourceIp", "src_ip", "dst_ip"];
    private static readonly string[] HostFields = [TumLogAttributes.Hostname, "DestinationHostname", "QueryName", "Domain", "Url", "url", "dns_query", "http_host", "tls_sni"];
    private static readonly string[] HashFields = ["SHA256", "SHA1", "MD5", "FileHash", "Hash", "Hashes", "sha256", "sha1", "md5"];
    private static readonly char[] HashSeparators = [',', ';', ' '];

    private sealed record FeedState(IocSnapshot Snapshot, DateTimeOffset? LastSyncUtc, string? LastError);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<IocFeedService> _logger;
    private readonly TimeProvider _time;
    private readonly IocOptions _options;
    private readonly IReadOnlyList<IocFeedOptions> _feeds;
    private ImmutableDictionary<string, FeedState> _state = ImmutableDictionary<string, FeedState>.Empty;

    public IocFeedService(IHttpClientFactory httpClientFactory, IOptions<IocOptions> options, ILogger<IocFeedService> logger, TimeProvider? timeProvider = null)
    {
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
        _options = options?.Value ?? new IocOptions();
        _feeds = ValidFeeds(_options, _logger);
    }

    /// <summary>The feeds that the background worker syncs: the feature and the feed are both enabled.</summary>
    public IReadOnlyList<IocFeedOptions> ActiveFeeds => _options.Enabled ? _feeds.Where(f => f.Enabled).ToList() : [];

    private static List<IocFeedOptions> ValidFeeds(IocOptions options, ILogger logger)
    {
        var valid = new List<IocFeedOptions>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var feed in options.Feeds ?? [])
        {
            string name = feed?.Name?.Trim() ?? string.Empty;
            if (feed == null || name.Length is 0 or > 64
                || !Uri.TryCreate(feed.Url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https")
                || !Enum.IsDefined(feed.Format)
                || !names.Add(name))   // last, so an invalid feed does not reserve its name
            {
                logger.LogWarning("Ignoring IOC feed #{Index}: it needs a unique Name (up to 64 characters), an absolute http(s) Url and a known Format.", valid.Count + 1);
                continue;
            }

            valid.Add(feed);
        }

        return valid;
    }

    /// <summary>Downloads and parses one feed and swaps its snapshot in. Returns false (previous snapshot kept) on any failure.</summary>
    public async Task<bool> SyncAsync(IocFeedOptions feed, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(feed);
        string name = feed.Name.Trim();
        string? error;
        IocParseResult? parsed = null;
        try
        {
            if (feed.Format == IocFeedFormat.MispJson && !string.IsNullOrEmpty(feed.ApiKey)
                && !(Uri.TryCreate(feed.Url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps))
            {
                throw new InvalidDataException("A feed with an ApiKey must use an https Url; no request was sent.");
            }

            string body = await DownloadAsync(feed, cancellationToken).ConfigureAwait(false);
            parsed = IocFeedParser.Parse(feed.Format, body);
            error = parsed.Error;
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested && ex is HttpRequestException or OperationCanceledException or IOException or InvalidDataException)
        {
            error = ex is OperationCanceledException ? "Feed download timed out." : ex.Message;
        }

        var previous = _state.GetValueOrDefault(name);
        if (error != null || parsed == null)
        {
            error = Truncate(error ?? "Feed could not be read.");
            Publish(name, new FeedState(previous?.Snapshot ?? IocSnapshot.Empty, previous?.LastSyncUtc, error));
            _logger.LogWarning("IOC feed {Feed} sync failed ({Error}); keeping the previous snapshot.", Sanitize(name), Sanitize(error));
            return false;
        }

        Publish(name, new FeedState(parsed.Snapshot, _time.GetUtcNow(), null));
        _logger.LogInformation("IOC feed {Feed} synced: {Ips} ip, {Domains} domain, {Hashes} hash indicators; {Malformed} malformed and {Unsupported} unsupported records skipped.",
            Sanitize(name), parsed.Snapshot.Count(IocType.Ip), parsed.Snapshot.Count(IocType.Domain),
            parsed.Snapshot.Count(IocType.Md5) + parsed.Snapshot.Count(IocType.Sha1) + parsed.Snapshot.Count(IocType.Sha256),
            parsed.Malformed, parsed.Unsupported);
        return true;
    }

    private void Publish(string name, FeedState state) => ImmutableInterlocked.AddOrUpdate(ref _state, name, state, (_, _) => state);

    private async Task<string> DownloadAsync(IocFeedOptions feed, CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(SyncTimeout);
        var client = _httpClientFactory.CreateClient(HttpClientName);
        bool misp = feed.Format == IocFeedFormat.MispJson;
        using var request = new HttpRequestMessage(misp ? HttpMethod.Post : HttpMethod.Get, feed.Url);
        if (misp)
        {
            request.Content = new StringContent(MispQuery, Encoding.UTF8, "application/json");
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        }

        if (misp && !string.IsNullOrEmpty(feed.ApiKey))
        {
            // Sent as a header only; the key is not part of any log line or error text.
            request.Headers.TryAddWithoutValidation("Authorization", feed.ApiKey);
        }

        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"Feed returned HTTP {(int)response.StatusCode}.");
        }

        if (response.Content.Headers.ContentLength > MaxResponseBytes)
        {
            throw new InvalidDataException($"Feed is larger than {MaxResponseBytes} bytes.");
        }

        // Content-Length is optional (chunked responses), so the cap is enforced while reading too.
        await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk, deadline.Token).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > MaxResponseBytes)
            {
                throw new InvalidDataException($"Feed is larger than {MaxResponseBytes} bytes.");
            }

            buffer.Write(chunk, 0, read);
        }

        return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }

    public IReadOnlyList<IocFeedStatusDto> GetStatus()
    {
        var state = _state;
        var result = new List<IocFeedStatusDto>(_feeds.Count);
        foreach (var feed in _feeds)
        {
            string name = feed.Name.Trim();
            var s = state.GetValueOrDefault(name);
            var snapshot = s?.Snapshot ?? IocSnapshot.Empty;
            result.Add(new IocFeedStatusDto
            {
                Name = name,
                Enabled = _options.Enabled && feed.Enabled,
                IndicatorCounts = new Dictionary<string, int>
                {
                    ["ip"] = snapshot.Count(IocType.Ip),
                    ["domain"] = snapshot.Count(IocType.Domain),
                    ["md5"] = snapshot.Count(IocType.Md5),
                    ["sha1"] = snapshot.Count(IocType.Sha1),
                    ["sha256"] = snapshot.Count(IocType.Sha256)
                },
                LastSyncUtc = s?.LastSyncUtc,
                LastError = s?.LastError
            });
        }

        return result;
    }

    public IReadOnlyList<IocMatch> Match(TumLogEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var state = _state;
        if (state.IsEmpty)
        {
            return [];
        }

        var matches = new List<IocMatch>();
        void Add(string feed, IocType type, string value, string field)
        {
            if (matches.Count < MaxMatchesPerEvent && !matches.Exists(m => m.Feed == feed && m.Type == type && m.Value == value))
            {
                matches.Add(new IocMatch(feed, type, value, field));
            }
        }

        void CheckHost(string? raw, string field)
        {
            string? host = IocNormalizer.HostOf(raw);
            if (host == null)
            {
                return;
            }

            if (IocNormalizer.TryNormalizeIp(host, out string ip))
            {
                foreach (var (feed, s) in state)
                {
                    if (!s.Snapshot.IsEmpty && s.Snapshot.Contains(IocType.Ip, ip)) Add(feed, IocType.Ip, ip, field);
                }
            }
            else if (IocNormalizer.TryNormalizeDomain(host, out string domain))
            {
                foreach (var (feed, s) in state)
                {
                    if (s.Snapshot.MatchDomain(domain) is { } hit) Add(feed, IocType.Domain, hit, field);
                }
            }
        }

        CheckHost(entry.ClientIp, nameof(TumLogEntry.ClientIp));
        // RequestPath can also hold a file path (agent events), so a host is read only from a full URL or a proxy CONNECT target.
        if (entry.RequestPath?.Contains("://", StringComparison.Ordinal) == true
            || string.Equals(entry.HttpMethod, "CONNECT", StringComparison.OrdinalIgnoreCase))
        {
            CheckHost(entry.RequestPath, nameof(TumLogEntry.RequestPath));
        }

        foreach (string field in IpFields)
        {
            CheckHost(TumLogAttributes.Get(entry, field), field);
        }

        foreach (string field in HostFields)
        {
            CheckHost(TumLogAttributes.Get(entry, field), field);
        }

        foreach (string field in HashFields)
        {
            if (TumLogAttributes.Get(entry, field) is not { Length: > 0 } text)
            {
                continue;
            }

            // A hash field holds one hash, or Sysmon's "SHA1=..,MD5=..,SHA256=.." list.
            foreach (string token in text.Split(HashSeparators, StringSplitOptions.RemoveEmptyEntries))
            {
                string candidate = token[(token.IndexOf('=') + 1)..];
                if (!IocNormalizer.TryNormalizeHash(candidate, out string hash, out var type))
                {
                    continue;
                }

                foreach (var (feed, s) in state)
                {
                    if (s.Snapshot.Contains(type, hash)) Add(feed, type, hash, field);
                }
            }
        }

        return matches;
    }

    private static string Truncate(string text) => text.Length <= MaxErrorLength ? text : text[..MaxErrorLength];

    private static string Sanitize(string text) => Tum.Trust.Security.Infrastructure.Logging.LogText.Sanitize(text);
}

/// <summary>Syncs every enabled feed on its own interval. Does nothing unless the feature is enabled.</summary>
public sealed class IocFeedSyncBackgroundService(IocFeedService feeds, ILogger<IocFeedSyncBackgroundService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var active = feeds.ActiveFeeds;
        if (active.Count == 0)
        {
            return;
        }

        var next = active.ToDictionary(f => f, _ => DateTimeOffset.MinValue);
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                foreach (var feed in active)
                {
                    if (DateTimeOffset.UtcNow < next[feed])
                    {
                        continue;
                    }

                    try
                    {
                        await feeds.SyncAsync(feed, stoppingToken).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        logger.LogWarning(ex, "IOC feed sync attempt failed; retrying at the next interval.");
                    }

                    next[feed] = DateTimeOffset.UtcNow.AddMinutes(feed.EffectiveIntervalMinutes);
                }

                await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
