// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// CISA Known Exploited Vulnerabilities: keeps the catalog (downloaded or imported, persisted so it survives restarts
/// and works offline) and matches it against the fleet's OSV findings by CVE id or alias. Each match carries the
/// catalog's remediation due date, days remaining and overdue state.
/// </summary>
public sealed class KevPrioritizerService : IKevPrioritizerService
{
    public const string HttpClientName = "CisaKevClient";
    public const string DefaultFeedUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    private const string StoreFileName = "kev_catalog.json";
    private const long MaxFeedBytes = 32 * 1024 * 1024;
    private static readonly TimeSpan BodyTimeout = TimeSpan.FromMinutes(2);

    private readonly IEndpointDepthService _depth;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<KevPrioritizerService> _logger;
    private readonly TimeProvider _time;
    private readonly string _feedUrl;
    private readonly string _storePath;
    private readonly object _lock = new();
    private Catalog _catalog;

    private sealed record Catalog(string Version, DateTimeOffset? SyncedAtUtc, IReadOnlyDictionary<string, KevEntry> Entries);

    internal sealed record StoredCatalog(string Version, DateTimeOffset? SyncedAtUtc, List<KevEntry> Entries);

    public KevPrioritizerService(
        IEndpointDepthService depth,
        IHttpClientFactory httpClientFactory,
        IOptions<SiemServerOptions> options,
        IConfiguration configuration,
        ILogger<KevPrioritizerService> logger,
        TimeProvider? timeProvider = null)
    {
        _depth = depth ?? throw new ArgumentNullException(nameof(depth));
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
        _feedUrl = configuration?["Siem:Kev:FeedUrl"] is { Length: > 0 } url ? url : DefaultFeedUrl;
        var opts = options?.Value ?? new SiemServerOptions();
        string dir = Path.IsPathRooted(opts.StorageDirectory) ? opts.StorageDirectory : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);
        Directory.CreateDirectory(dir);
        _storePath = Path.Combine(dir, StoreFileName);
        _catalog = LoadStored();
    }

    public async Task<KevSyncResult> SyncAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var client = _httpClientFactory.CreateClient(HttpClientName);
            using var response = await client.GetAsync(_feedUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength > MaxFeedBytes)
            {
                return Failed($"KEV feed is larger than {MaxFeedBytes} bytes.");
            }

            // HttpClient.Timeout stops at the headers with ResponseHeadersRead: the body needs its own deadline.
            using var bodyCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            bodyCts.CancelAfter(BodyTimeout);
            // Content-Length is optional (chunked responses), so the cap is enforced while reading too.
            await using var body = await response.Content.ReadAsStreamAsync(bodyCts.Token).ConfigureAwait(false);
            using var buffer = new MemoryStream();
            var chunk = new byte[81920];
            int read;
            while ((read = await body.ReadAsync(chunk, bodyCts.Token).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > MaxFeedBytes)
                {
                    return Failed($"KEV feed is larger than {MaxFeedBytes} bytes.");
                }

                await buffer.WriteAsync(chunk.AsMemory(0, read), bodyCts.Token).ConfigureAwait(false);
            }

            // Drop a UTF-8 BOM like ReadAsStringAsync did: JsonDocument rejects a leading U+FEFF.
            return Import(Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length).TrimStart('\uFEFF'));
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested && ex is HttpRequestException or OperationCanceledException or IOException)
        {
            _logger.LogWarning(ex, "CISA KEV sync from {Url} failed; keeping the stored catalog.", _feedUrl);
            return Failed($"KEV sync failed: {ex.Message}");
        }
    }

    public KevSyncResult Import(string kevJson)
    {
        Catalog parsed;
        try
        {
            parsed = Parse(kevJson, _time.GetUtcNow());
        }
        catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException)
        {
            return Failed($"Not a valid KEV catalog: {ex.Message}");
        }

        lock (_lock)
        {
            // Written first, published after: a failed write keeps memory and disk on the previous catalog.
            var stored = new StoredCatalog(parsed.Version, parsed.SyncedAtUtc, parsed.Entries.Values.ToList());
            string temp = _storePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(temp, AotJson.Serialize(stored));
                File.Move(temp, _storePath, overwrite: true);
            }
            catch (IOException ex)
            {
                return Failed($"Could not store the KEV catalog: {ex.Message}");
            }
            finally
            {
                try { File.Delete(temp); } catch { }
            }

            _catalog = parsed;
        }

        return new KevSyncResult { Succeeded = true, CatalogVersion = parsed.Version, EntryCount = parsed.Entries.Count, SyncedAtUtc = parsed.SyncedAtUtc };
    }

    public KevUrgentQueueResponse GetUrgentQueue()
    {
        Catalog catalog;
        lock (_lock)
        {
            catalog = _catalog;
        }

        DateOnly today = DateOnly.FromDateTime(_time.GetUtcNow().UtcDateTime);
        var items = new List<KevUrgentItem>();
        var rescan = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var finding in _depth.GetFleetVulnerabilitySummary().Findings)
        {
            if (finding.Aliases is null && !finding.VulnerabilityId.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
            {
                rescan.Add(finding.Hostname);   // legacy scan: the CVE behind this GHSA/OSV id was never stored
            }

            var kev = new[] { finding.VulnerabilityId }.Concat(finding.Aliases ?? [])
                .Select(id => catalog.Entries.TryGetValue(id.Trim(), out var e) ? e : null)
                .FirstOrDefault(e => e != null);
            if (kev == null)
            {
                continue;
            }

            int days = kev.DueDate.DayNumber - today.DayNumber;
            items.Add(new KevUrgentItem
            {
                AgentId = finding.AgentId,
                Hostname = finding.Hostname,
                CveId = kev.CveId,
                PackageName = finding.PackageName,
                InstalledVersion = finding.InstalledVersion,
                FixedVersion = finding.FixedVersion,
                VulnerabilityName = kev.VulnerabilityName,
                DateAdded = kev.DateAdded,
                DueDate = kev.DueDate,
                DaysRemaining = days,
                Overdue = days < 0,
                KnownRansomwareUse = kev.KnownRansomwareUse,
                RequiredAction = kev.RequiredAction
            });
        }

        var ordered = items
            .GroupBy(i => (i.AgentId, i.CveId, i.PackageName)).Select(g => g.First())
            .OrderByDescending(i => i.Overdue)
            .ThenBy(i => i.DueDate)
            .ThenByDescending(i => i.KnownRansomwareUse)
            .ThenBy(i => i.Hostname, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new KevUrgentQueueResponse
        {
            CatalogVersion = catalog.Version,
            CatalogEntryCount = catalog.Entries.Count,
            CatalogSyncedAtUtc = catalog.SyncedAtUtc,
            AffectedHostCount = ordered.Select(i => i.AgentId).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
            OverdueCount = ordered.Count(i => i.Overdue),
            Items = ordered,
            RescanRecommendedHosts = rescan.ToList()
        };
    }

    /// <summary>Parses CISA's KEV JSON (catalogVersion + vulnerabilities[cveID, dateAdded, dueDate, ...]).</summary>
    private static Catalog Parse(string json, DateTimeOffset syncedAtUtc)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (!root.TryGetProperty("vulnerabilities", out var vulns) || vulns.ValueKind != JsonValueKind.Array)
        {
            throw new FormatException("missing 'vulnerabilities' array");
        }

        string version = root.TryGetProperty("catalogVersion", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "unknown";
        var entries = new Dictionary<string, KevEntry>(StringComparer.OrdinalIgnoreCase);
        int index = 0;
        foreach (var item in vulns.EnumerateArray())
        {
            // A malformed entry rejects the whole import: silently dropping it would replace a good catalog with a
            // smaller one and hide an actively exploited CVE.
            string? cve = Str(item, "cveID");
            if (string.IsNullOrWhiteSpace(cve) || !DateOnly.TryParse(Str(item, "dueDate"), CultureInfo.InvariantCulture, out var due))
            {
                throw new FormatException($"entry {index} has no cveID or no valid dueDate");
            }

            index++;

            DateOnly.TryParse(Str(item, "dateAdded"), CultureInfo.InvariantCulture, out var added);
            entries[cve.Trim()] = new KevEntry
            {
                CveId = cve.Trim(),
                VendorProject = Str(item, "vendorProject") ?? string.Empty,
                Product = Str(item, "product") ?? string.Empty,
                VulnerabilityName = Str(item, "vulnerabilityName") ?? string.Empty,
                DateAdded = added,
                DueDate = due,
                RequiredAction = Str(item, "requiredAction") ?? string.Empty,
                KnownRansomwareUse = string.Equals(Str(item, "knownRansomwareCampaignUse"), "Known", StringComparison.OrdinalIgnoreCase)
            };
        }

        if (entries.Count == 0)
        {
            throw new FormatException("the catalog has no entries");
        }

        return new Catalog(version, syncedAtUtc, entries);
    }

    private static string? Str(JsonElement e, string name) => e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;

    private Catalog LoadStored()
    {
        try
        {
            if (File.Exists(_storePath) && AotJson.Deserialize<StoredCatalog>(File.ReadAllText(_storePath)) is { } stored)
            {
                return new Catalog(stored.Version, stored.SyncedAtUtc,
                    stored.Entries.ToDictionary(e => e.CveId, StringComparer.OrdinalIgnoreCase));
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Stored KEV catalog at {Path} is unreadable; starting empty until the next sync.", _storePath);
        }

        return new Catalog("none", null, new Dictionary<string, KevEntry>(StringComparer.OrdinalIgnoreCase));
    }

    private static KevSyncResult Failed(string error) => new() { Succeeded = false, Error = error };
}

/// <summary>Daily KEV sync (first run shortly after start-up). Disable with Siem:Kev:SyncEnabled=false.</summary>
public sealed class KevSyncBackgroundService(IKevPrioritizerService kev, IConfiguration configuration, ILogger<KevSyncBackgroundService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (string.Equals(configuration["Siem:Kev:SyncEnabled"], "false", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        try
        {
            await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken);
            while (!stoppingToken.IsCancellationRequested)
            {
                // A failed attempt (network, storage) is logged and retried tomorrow; it never stops the worker.
                try
                {
                    var result = await kev.SyncAsync(stoppingToken);
                    logger.LogInformation("CISA KEV sync: {Outcome} ({Count} entries, version {Version}).",
                        result.Succeeded ? "ok" : result.Error, result.EntryCount, result.CatalogVersion);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogWarning(ex, "CISA KEV sync attempt failed; retrying at the next interval.");
                }

                await Task.Delay(TimeSpan.FromHours(24), stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
