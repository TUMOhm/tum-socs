// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Log.Core.Interfaces;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// Thread-safe, disk-persisted endpoint depth engine providing authentic OS inventory tracking,
/// centralized FIM baseline &amp; change correlation, automated OSV.dev fleet vulnerability correlation,
/// agent group management, and deployment wizard generation.
/// </summary>
public sealed class EndpointDepthService : IEndpointDepthService
{
    private const string InventoryStoreFileName = "endpoint_inventory_store.json";
    private const string FimSnapshotStoreFileName = "agent_fim_snapshots.json";
    private const string AgentGroupsFileName = "agent_groups.json";
    private const string FleetCveStoreFileName = "agent_cve_scans.json";

    private static readonly HashSet<string> OsvSupportedEcosystems = new(StringComparer.OrdinalIgnoreCase)
    {
        "Debian",
        "Ubuntu",
        "Alpine",
        "NuGet",
        "npm",
        "PyPI",
        "Go",
        "Maven",
        "crates.io",
        "RubyGems",
        "Packagist"
    };

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    // Wizard config snippets embed JSON inside quoted heredocs / single-quoted here-strings, not HTML,
    // so relaxed escaping keeps placeholders like <AGENT_ID> readable while still escaping ", \, and control chars.
    private static readonly JsonSerializerOptions WizardConfigJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    internal sealed class WizardAgentConfig
    {
        public string ServerUrl { get; set; } = string.Empty;
        public string AgentId { get; set; } = string.Empty;
        public string AgentToken { get; set; } = string.Empty;
        public string AgentGroup { get; set; } = string.Empty;
        public int HeartbeatIntervalSeconds { get; set; } = 30;

        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string[]? FimPaths { get; set; }

        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string[]? LogFiles { get; set; }
    }

    private readonly string _storageDir;
    private readonly IAgentFleetService _agentFleet;
    private readonly IPostureAndCveService _postureCve;
    private readonly ITamperProofLogStorage _wormStorage;
    private readonly IEbpfFileTracingService? _ebpfTracing;
    private readonly ILogger<EndpointDepthService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly Func<AgentReleaseManifest?> _releaseManifest;
    private readonly object _lock = new();

    private readonly Dictionary<string, AgentInventorySnapshotDto> _inventories = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, AgentFimSnapshotDto> _fimSnapshots = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, AgentGroupDto> _groups = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, AgentVulnerabilityScanResult> _cveScans = new(StringComparer.OrdinalIgnoreCase);

    public EndpointDepthService(
        IOptions<SiemServerOptions> options,
        IAgentFleetService agentFleet,
        IPostureAndCveService postureCve,
        ITamperProofLogStorage wormStorage,
        ILogger<EndpointDepthService> logger,
        IEbpfFileTracingService? ebpfTracing = null,
        TimeProvider? timeProvider = null,
        Func<AgentReleaseManifest?>? releaseManifest = null)
    {
        var opts = options?.Value ?? new SiemServerOptions();
        _storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);

        Directory.CreateDirectory(_storageDir);
        _agentFleet = agentFleet ?? throw new ArgumentNullException(nameof(agentFleet));
        _postureCve = postureCve ?? throw new ArgumentNullException(nameof(postureCve));
        _wormStorage = wormStorage ?? throw new ArgumentNullException(nameof(wormStorage));
        _ebpfTracing = ebpfTracing;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _releaseManifest = releaseManifest ?? (static () => null);

        LoadAllStores();
        EnsureDefaultGroups();
    }

    public AgentInventorySnapshotDto SaveInventory(string agentId, string hostname, AgentInventoryReportRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        DateTimeOffset now = _timeProvider.GetUtcNow();

        var snapshot = new AgentInventorySnapshotDto
        {
            AgentId = agentId.Trim(),
            Hostname = string.IsNullOrWhiteSpace(request.Hostname) ? hostname : request.Hostname.Trim(),
            OsDescription = request.OsDescription ?? string.Empty,
            Architecture = request.Architecture ?? string.Empty,
            CollectedAtUtc = request.CollectedAtUtc == default ? now : request.CollectedAtUtc,
            ReceivedAtUtc = now,
            Packages = (request.Packages ?? Array.Empty<InventoryPackageDto>()).Take(500).ToList(),
            ListeningPorts = (request.ListeningPorts ?? Array.Empty<InventoryPortDto>()).Take(300).ToList(),
            Processes = (request.Processes ?? Array.Empty<InventoryProcessDto>()).Take(150).ToList(),
            NetworkInterfaces = (request.NetworkInterfaces ?? Array.Empty<InventoryNetworkInterfaceDto>()).Take(64).ToList(),
            CollectionWarnings = (request.CollectionWarnings ?? Array.Empty<string>()).Take(32).ToList()
        };
        snapshot = snapshot with { AiRuntimeFindings = AiShadowItDetector.Detect(snapshot) };

        lock (_lock)
        {
            _inventories[snapshot.AgentId] = snapshot;
            PersistDictionaryAtomically(InventoryStoreFileName, _inventories);
        }

        return snapshot;
    }

    public IReadOnlyList<AiShadowItFindingDto> GetAiShadowItFindings()
    {
        static int Rank(string severity) => severity switch { "High" => 0, "Medium" => 1, _ => 2 };
        lock (_lock)
        {
            return _inventories.Values
                .SelectMany(i => i.AiRuntimeFindings ?? Array.Empty<AiShadowItFindingDto>())
                .OrderBy(f => Rank(f.Severity))
                .ThenBy(f => f.Hostname, StringComparer.OrdinalIgnoreCase)
                .ThenBy(f => f.Runtime, StringComparer.Ordinal)
                .ToList();
        }
    }

    public AgentInventorySnapshotDto? GetInventory(string agentId)
    {
        if (string.IsNullOrWhiteSpace(agentId)) return null;
        lock (_lock)
        {
            return _inventories.TryGetValue(agentId.Trim(), out var snap) ? snap : null;
        }
    }

    public AgentFimSnapshotDto SaveFimSnapshot(string agentId, AgentFimSnapshotRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        DateTimeOffset now = _timeProvider.GetUtcNow();

        var files = (request.Files ?? Array.Empty<AgentFimBaselineFileDto>()).Take(2000).ToList();
        var snapshot = new AgentFimSnapshotDto
        {
            AgentId = agentId.Trim(),
            CapturedAtUtc = request.CapturedAtUtc == default ? now : request.CapturedAtUtc,
            ReceivedAtUtc = now,
            MonitoredPaths = (request.MonitoredPaths ?? Array.Empty<string>()).Take(100).ToList(),
            TotalIndexedFiles = Math.Max(request.TotalIndexedFiles, files.Count),
            Files = files
        };

        lock (_lock)
        {
            _fimSnapshots[snapshot.AgentId] = snapshot;
            PersistDictionaryAtomically(FimSnapshotStoreFileName, _fimSnapshots);
        }

        return snapshot;
    }

    public AgentFimSnapshotDto? GetFimSnapshot(string agentId)
    {
        if (string.IsNullOrWhiteSpace(agentId)) return null;
        lock (_lock)
        {
            return _fimSnapshots.TryGetValue(agentId.Trim(), out var snap) ? snap : null;
        }
    }

    public async Task<FimModuleSummaryResponse> GetFimSummaryAsync(
        int eventLimit = 100,
        int fileLimit = 200,
        CancellationToken cancellationToken = default)
    {
        int cappedEvents = Math.Clamp(eventLimit, 1, 500);
        int cappedFiles = Math.Clamp(fileLimit, 1, 1000);

        IReadOnlyList<TumLogEntry> recentWormEntries = await _wormStorage
            .GetRecentEntriesAsync(Math.Max(500, cappedEvents * 4), cancellationToken)
            .ConfigureAwait(false);

        var fimAlerts = new List<FimAlertRecordDto>();
        foreach (TumLogEntry entry in recentWormEntries)
        {
            if (entry.EventName.StartsWith("FIM.", StringComparison.OrdinalIgnoreCase))
            {
                string changeType = entry.EventName switch
                {
                    "FIM.FILE_CREATED" => "Created",
                    "FIM.FILE_MODIFIED" => "Modified",
                    "FIM.FILE_DELETED" => "Deleted",
                    "FIM.FILE_RENAMED" => "Renamed",
                    _ => "Modified"
                };

                fimAlerts.Add(new FimAlertRecordDto
                {
                    EventId = entry.LogId,
                    TimestampUtc = entry.TimestampUtc,
                    AgentName = entry.ApplicationName.StartsWith("agent:", StringComparison.OrdinalIgnoreCase)
                        ? entry.ApplicationName[6..]
                        : entry.ApplicationName,
                    EventName = entry.EventName,
                    ChangeType = changeType,
                    Severity = entry.Severity.ToString(),
                    FilePath = ExtractFilePathFromFimPayload(entry.PayloadSanitized),
                    OldHash = ExtractHashFromFimPayload(entry.PayloadSanitized, "oldSha256=")
                        ?? ExtractHashFromFimPayload(entry.PayloadSanitized, "previousSha256="),
                    NewHash = ExtractHashFromFimPayload(entry.PayloadSanitized, "newSha256=")
                        ?? ExtractHashFromFimPayload(entry.PayloadSanitized, "sha256="),
                    Summary = entry.PayloadSanitized,
                    Source = "AgentFIM"
                });
            }
        }

        int passiveCount = 0;
        if (_ebpfTracing != null)
        {
            var passiveAlerts = _ebpfTracing.GetRecentAlerts(100);
            passiveCount = passiveAlerts.Count;
            foreach (var ebpf in passiveAlerts)
            {
                fimAlerts.Add(new FimAlertRecordDto
                {
                    EventId = ebpf.EventId.ToString("N"),
                    TimestampUtc = new DateTimeOffset(DateTime.SpecifyKind(ebpf.Timestamp, DateTimeKind.Utc)),
                    AgentName = ebpf.ProcessName ?? "kernel-sensor",
                    EventName = "EBPF.TAMPER_ALERT",
                    ChangeType = "Modified",
                    Severity = "Critical",
                    FilePath = ebpf.FilePath,
                    OldHash = ebpf.PreviousSha256,
                    NewHash = ebpf.CurrentSha256,
                    Summary = ebpf.ThreatDetails ?? $"Binary hash mismatch on {ebpf.FilePath}",
                    Source = "PassiveSensor"
                });
            }
        }

        var orderedEvents = fimAlerts
            .OrderByDescending(e => e.TimestampUtc)
            .Take(cappedEvents)
            .ToList();

        var fleet = _agentFleet.GetFleetSummary();
        var hostLookup = fleet.Agents.ToDictionary(a => a.AgentId, a => a.Hostname, StringComparer.OrdinalIgnoreCase);

        List<AgentFimSnapshotDto> snapshots;
        lock (_lock)
        {
            snapshots = _fimSnapshots.Values.ToList();
        }

        var monitoredPaths = snapshots
            .SelectMany(s => s.MonitoredPaths)
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var agentFiles = new List<FimInventoryFileRowDto>();
        foreach (var snap in snapshots.OrderByDescending(s => s.ReceivedAtUtc))
        {
            string host = hostLookup.TryGetValue(snap.AgentId, out var h) ? h : snap.AgentId;
            foreach (var f in snap.Files)
            {
                if (agentFiles.Count >= cappedFiles) break;
                agentFiles.Add(new FimInventoryFileRowDto
                {
                    AgentId = snap.AgentId,
                    Hostname = host,
                    FilePath = f.FilePath,
                    Sha256Hex = f.Sha256Hex,
                    SizeBytes = f.SizeBytes,
                    LastWriteTimeUtc = f.LastWriteTimeUtc
                });
            }
        }

        int totalMonitoredFiles = snapshots.Sum(s => s.TotalIndexedFiles);

        return new FimModuleSummaryResponse
        {
            TotalAgentsReporting = snapshots.Count,
            TotalMonitoredFiles = totalMonitoredFiles,
            TotalFimEvents = orderedEvents.Count,
            CreatedEventsCount = orderedEvents.Count(e => e.ChangeType == "Created"),
            ModifiedEventsCount = orderedEvents.Count(e => e.ChangeType == "Modified"),
            DeletedEventsCount = orderedEvents.Count(e => e.ChangeType == "Deleted"),
            RenamedEventsCount = orderedEvents.Count(e => e.ChangeType == "Renamed"),
            PassiveEbpfAlertsCount = passiveCount,
            MonitoredPaths = monitoredPaths,
            RecentEvents = orderedEvents,
            AgentFiles = agentFiles
        };
    }

    public async Task<AgentExploreDetailResponse?> GetAgentDetailAsync(
        string agentId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(agentId)) return null;
        string trimmedId = agentId.Trim();

        var fleet = _agentFleet.GetFleetSummary();
        AgentSummaryDto? agent = fleet.Agents.FirstOrDefault(a =>
            string.Equals(a.AgentId, trimmedId, StringComparison.OrdinalIgnoreCase));
        if (agent == null) return null;

        AgentInventorySnapshotDto? inventory;
        AgentFimSnapshotDto? fimSnapshot;
        AgentVulnerabilityScanResult? cveScan;
        lock (_lock)
        {
            _inventories.TryGetValue(agent.AgentId, out inventory);
            _fimSnapshots.TryGetValue(agent.AgentId, out fimSnapshot);
            _cveScans.TryGetValue(agent.AgentId, out cveScan);
        }

        IReadOnlyList<TumLogEntry> recentEntries = await _wormStorage
            .GetRecentEntriesAsync(500, cancellationToken)
            .ConfigureAwait(false);

        string expectedApp = $"agent:{agent.Hostname}";
        var agentLogs = recentEntries
            .Where(e => string.Equals(e.ApplicationName, expectedApp, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(e => e.TimestampUtc)
            .Take(80)
            .Select(e => new AgentRecentLogRowDto
            {
                LogId = e.LogId,
                TimestampUtc = e.TimestampUtc,
                EventName = e.EventName,
                Severity = e.Severity.ToString(),
                PayloadSanitized = e.PayloadSanitized
            })
            .ToList();

        var agentFimEvents = recentEntries
            .Where(e => string.Equals(e.ApplicationName, expectedApp, StringComparison.OrdinalIgnoreCase) &&
                        e.EventName.StartsWith("FIM.", StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(e => e.TimestampUtc)
            .Take(50)
            .Select(e => new FimAlertRecordDto
            {
                EventId = e.LogId,
                TimestampUtc = e.TimestampUtc,
                AgentName = agent.Hostname,
                EventName = e.EventName,
                ChangeType = e.EventName.Replace("FIM.FILE_", "", StringComparison.OrdinalIgnoreCase),
                Severity = e.Severity.ToString(),
                FilePath = ExtractFilePathFromFimPayload(e.PayloadSanitized),
                Summary = e.PayloadSanitized,
                Source = "AgentFIM"
            })
            .ToList();

        return new AgentExploreDetailResponse
        {
            Agent = agent,
            Inventory = inventory,
            FimSnapshot = fimSnapshot,
            LatestVulnerabilityScan = cveScan,
            RecentFimEvents = agentFimEvents,
            RecentLogs = agentLogs
        };
    }

    public async Task<AgentVulnerabilityScanResult?> ScanAgentVulnerabilitiesAsync(
        string agentId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(agentId)) return null;
        string trimmedId = agentId.Trim();

        var fleet = _agentFleet.GetFleetSummary();
        AgentSummaryDto? agent = fleet.Agents.FirstOrDefault(a =>
            string.Equals(a.AgentId, trimmedId, StringComparison.OrdinalIgnoreCase));
        if (agent == null) return null;

        AgentInventorySnapshotDto? inventory;
        lock (_lock)
        {
            _inventories.TryGetValue(agent.AgentId, out inventory);
        }

        if (inventory == null || inventory.Packages.Count == 0)
        {
            throw new InvalidOperationException(
                $"Agent '{agent.Hostname}' has not uploaded an installed software package inventory yet.");
        }

        var warnings = new List<string>();
        var scanPackages = new List<PackageCoordinate>();
        foreach (var pkg in inventory.Packages)
        {
            if (scanPackages.Count >= 100) break;
            if (string.IsNullOrWhiteSpace(pkg.Name) || string.IsNullOrWhiteSpace(pkg.Version)) continue;

            if (OsvSupportedEcosystems.Contains(pkg.Ecosystem))
            {
                scanPackages.Add(new PackageCoordinate
                {
                    Ecosystem = pkg.Ecosystem,
                    Name = pkg.Name,
                    Version = pkg.Version
                });
            }
        }

        if (scanPackages.Count == 0)
        {
            int skippedCount = inventory.Packages.Count;
            warnings.Add(
                $"Skipped {skippedCount} package(s) from non-OSV ecosystem(s) (e.g. Windows DisplayName registry entries cannot be mapped 1:1 without CPE/SBOM).");

            var emptyScan = new AgentVulnerabilityScanResult
            {
                AgentId = agent.AgentId,
                Hostname = agent.Hostname,
                ScannedAtUtc = _timeProvider.GetUtcNow(),
                PackagesEvaluated = 0,
                FindingsCount = 0,
                SkippedEcosystemWarnings = warnings,
                Findings = Array.Empty<AgentVulnerabilityFindingDto>()
            };

            lock (_lock)
            {
                _cveScans[agent.AgentId] = emptyScan;
                PersistDictionaryAtomically(FleetCveStoreFileName, _cveScans);
            }

            return emptyScan;
        }

        CveScanResponse osvResult = await _postureCve.ScanPackagesForCvesAsync(
            new CveScanRequest { Packages = scanPackages },
            cancellationToken).ConfigureAwait(false);

        var findings = new List<AgentVulnerabilityFindingDto>();
        foreach (var pkgRes in osvResult.Results)
        {
            foreach (var vuln in pkgRes.Vulnerabilities)
            {
                findings.Add(new AgentVulnerabilityFindingDto
                {
                    AgentId = agent.AgentId,
                    Hostname = agent.Hostname,
                    VulnerabilityId = vuln.Id,
                    PackageName = pkgRes.Name,
                    InstalledVersion = pkgRes.Version,
                    Ecosystem = pkgRes.Ecosystem,
                    Severity = vuln.Severity,
                    Summary = vuln.Summary,
                    ReferenceUrl = vuln.ReferenceUrl,
                    Aliases = vuln.Aliases
                });
            }
        }

        var result = new AgentVulnerabilityScanResult
        {
            AgentId = agent.AgentId,
            Hostname = agent.Hostname,
            ScannedAtUtc = osvResult.ScannedAtUtc,
            PackagesEvaluated = osvResult.TotalPackagesScanned,
            FindingsCount = findings.Count,
            CriticalCount = findings.Count(f => string.Equals(f.Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase)),
            HighCount = findings.Count(f => string.Equals(f.Severity, "HIGH", StringComparison.OrdinalIgnoreCase)),
            MediumCount = findings.Count(f => string.Equals(f.Severity, "MEDIUM", StringComparison.OrdinalIgnoreCase) || string.Equals(f.Severity, "MODERATE", StringComparison.OrdinalIgnoreCase)),
            LowCount = findings.Count(f => string.Equals(f.Severity, "LOW", StringComparison.OrdinalIgnoreCase)),
            SkippedEcosystemWarnings = warnings,
            Findings = findings
        };

        lock (_lock)
        {
            _cveScans[agent.AgentId] = result;
            PersistDictionaryAtomically(FleetCveStoreFileName, _cveScans);
        }

        return result;
    }

    public FleetVulnerabilitySummaryResponse GetFleetVulnerabilitySummary()
    {
        List<AgentVulnerabilityScanResult> scans;
        lock (_lock)
        {
            scans = _cveScans.Values
                .OrderByDescending(s => s.FindingsCount)
                .ThenByDescending(s => s.ScannedAtUtc)
                .ToList();
        }

        var allFindings = scans
            .SelectMany(s => s.Findings)
            .OrderByDescending(f => SeverityOrder(f.Severity))
            .ThenBy(f => f.Hostname, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new FleetVulnerabilitySummaryResponse
        {
            TotalAgentsScanned = scans.Count,
            TotalPackagesEvaluated = scans.Sum(s => s.PackagesEvaluated),
            VulnerableAgentsCount = scans.Count(s => s.FindingsCount > 0),
            TotalFindings = allFindings.Count,
            CriticalCount = scans.Sum(s => s.CriticalCount),
            HighCount = scans.Sum(s => s.HighCount),
            MediumCount = scans.Sum(s => s.MediumCount),
            LowCount = scans.Sum(s => s.LowCount),
            AgentSummaries = scans,
            Findings = allFindings
        };
    }

    public IReadOnlyList<AgentGroupDto> GetGroups()
    {
        var fleet = _agentFleet.GetFleetSummary();
        var countsByGroup = fleet.Agents
            .GroupBy(a => a.AgentGroup, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        lock (_lock)
        {
            return _groups.Values
                .OrderByDescending(g => g.IsSystemDefault)
                .ThenBy(g => g.Name, StringComparer.OrdinalIgnoreCase)
                .Select(g => g with
                {
                    AssignedAgentCount = countsByGroup.TryGetValue(g.Name, out int c) ? c : 0
                })
                .ToList();
        }
    }

    public AgentGroupDto CreateGroup(UpsertAgentGroupRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        string name = NormalizeGroupName(request.Name);
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("Group name must be 2-64 alphanumeric, hyphen, or underscore characters.");
        }

        lock (_lock)
        {
            if (_groups.ContainsKey(name))
            {
                throw new InvalidOperationException($"Agent group '{name}' already exists.");
            }

            var group = new AgentGroupDto
            {
                GroupId = name,
                Name = name,
                Description = (request.Description ?? string.Empty).Trim(),
                FimMonitoredPaths = NormalizePaths(request.FimMonitoredPaths),
                CollectInventory = request.CollectInventory,
                HeartbeatIntervalSeconds = Math.Clamp(request.HeartbeatIntervalSeconds, 5, 3600),
                IsSystemDefault = false,
                AssignedAgentCount = 0,
                UpdatedAtUtc = _timeProvider.GetUtcNow()
            };

            _groups[name] = group;
            PersistDictionaryAtomically(AgentGroupsFileName, _groups);
            return group;
        }
    }

    public AgentGroupDto? UpdateGroup(string groupId, UpsertAgentGroupRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(groupId)) return null;

        lock (_lock)
        {
            if (!_groups.TryGetValue(groupId.Trim(), out var existing))
            {
                return null;
            }

            var updated = existing with
            {
                Description = request.Description != null ? request.Description.Trim() : existing.Description,
                FimMonitoredPaths = request.FimMonitoredPaths != null ? NormalizePaths(request.FimMonitoredPaths) : existing.FimMonitoredPaths,
                CollectInventory = request.CollectInventory,
                HeartbeatIntervalSeconds = Math.Clamp(request.HeartbeatIntervalSeconds, 5, 3600),
                UpdatedAtUtc = _timeProvider.GetUtcNow()
            };

            _groups[existing.GroupId] = updated;
            PersistDictionaryAtomically(AgentGroupsFileName, _groups);
            return updated;
        }
    }

    public bool DeleteGroup(string groupId, out string? rejectionReason)
    {
        rejectionReason = null;
        if (string.IsNullOrWhiteSpace(groupId)) return false;

        string key = groupId.Trim();
        lock (_lock)
        {
            if (!_groups.TryGetValue(key, out var existing))
            {
                return false;
            }

            if (existing.IsSystemDefault)
            {
                rejectionReason = "Built-in system default group cannot be deleted.";
                return false;
            }

            _groups.Remove(key);
            PersistDictionaryAtomically(AgentGroupsFileName, _groups);
            return true;
        }
    }

    public DeployAgentWizardResponse BuildDeployWizard(string targetOs, string serverUrl, string? agentGroup)
    {
        string os = (targetOs ?? "linux").Trim().ToLowerInvariant();
        if (os is not ("linux" or "windows" or "macos"))
        {
            os = "linux";
        }

        string safeServer = string.IsNullOrWhiteSpace(serverUrl) ? "https://siem.example.local" : serverUrl.Trim().TrimEnd('/');
        string safeGroup = string.IsNullOrWhiteSpace(agentGroup) ? "default" : NormalizeGroupName(agentGroup);
        if (string.IsNullOrWhiteSpace(safeGroup)) safeGroup = "default";

        // The release manifest only publishes linux-x64 and win-x64; macOS stays manual.
        AgentReleaseManifest? manifest = os is "linux" or "windows" ? _releaseManifest() : null;
        AgentReleaseArtifact? artifact = manifest?.ForOs(os);

        string windowsConfigJson = AotJson.Serialize(new WizardAgentConfig
        {
            ServerUrl = safeServer,
            AgentId = "<AGENT_ID>",
            AgentToken = "<ENROLLMENT_TOKEN>",
            AgentGroup = safeGroup,
            HeartbeatIntervalSeconds = 30
        }, WizardConfigJsonOptions);

        string linuxConfigJson = AotJson.Serialize(new WizardAgentConfig
        {
            ServerUrl = safeServer,
            AgentId = "<AGENT_ID>",
            AgentToken = "<ENROLLMENT_TOKEN>",
            AgentGroup = safeGroup,
            HeartbeatIntervalSeconds = 30,
            FimPaths = ["/etc/passwd", "/etc/ssh/sshd_config"],
            LogFiles = ["/var/log/auth.log"]
        }, WizardConfigJsonOptions).Replace("\r\n", "\n", StringComparison.Ordinal);

        string macOsConfigJson = AotJson.Serialize(new WizardAgentConfig
        {
            ServerUrl = safeServer,
            AgentId = "<AGENT_ID>",
            AgentToken = "<ENROLLMENT_TOKEN>",
            AgentGroup = safeGroup,
            HeartbeatIntervalSeconds = 30,
            FimPaths = ["/etc/passwd", "/etc/ssh/sshd_config"],
            LogFiles = ["/var/log/system.log"]
        }, WizardConfigJsonOptions).Replace("\r\n", "\n", StringComparison.Ordinal);

        string stopWindowsAgent =
            $"try {{ & schtasks /End /TN '{AgentInstallLayout.WindowsTaskName}' *>&1 | Out-Null }} catch {{ }}; " +
            $"Get-Process -Name '{AgentInstallLayout.WindowsProcessName}' -ErrorAction SilentlyContinue | Where-Object {{ $_.Path -eq '{AgentInstallLayout.WindowsBinaryPath}' }} | ForEach-Object {{ try {{ $_.Kill(); [void]$_.WaitForExit(10000) }} catch {{ }} }}";

        var steps = os switch
        {
            "windows" => new List<DeployWizardStepDto>
            {
                new()
                {
                    StepNumber = 1,
                    Title = "Enroll Agent Credential",
                    Description = $"Generate a dedicated Agent ID and one-time X-Agent-Token in group '{safeGroup}'.",
                    CommandSnippet = $"POST {safeServer}/api/agents/enroll {{ \"hostname\": \"$env:COMPUTERNAME\", \"osPlatform\": \"windows\", \"agentGroup\": \"{safeGroup}\" }}"
                },
                new()
                {
                    StepNumber = 2,
                    Title = "Create Agent Directory & Download Binary",
                    Description = artifact == null
                        ? $"Prepare {AgentInstallLayout.WindowsBinDir} and copy the Native AOT {AgentInstallLayout.WindowsBinaryName} binary."
                        : $"Download and verify the SHA-256 checksum of the Native AOT {AgentInstallLayout.WindowsBinaryName} v{manifest!.Version} binary (x64), then copy it to {AgentInstallLayout.WindowsBinDir}.",
                    CommandSnippet = artifact == null
                        ? $"$Src = Join-Path (Get-Location) '{AgentInstallLayout.WindowsBinaryName}'; " +
                          $"if (-not (Test-Path -LiteralPath $Src -PathType Leaf)) {{ throw \"{AgentInstallLayout.WindowsBinaryName} not found in the current directory; the running agent was left untouched.\" }}; " +
                          $"New-Item -ItemType Directory -Force '{AgentInstallLayout.WindowsBinDir}' -ErrorAction Stop | Out-Null; " +
                          $"{stopWindowsAgent}; " +
                          $"Copy-Item -Force -LiteralPath $Src -Destination '{AgentInstallLayout.WindowsBinaryPath}' -ErrorAction Stop"
                        : "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; " +
                          "$TmpDir = Join-Path $env:TEMP ('tum-agent-' + [Guid]::NewGuid().ToString('N')); " +
                          "New-Item -ItemType Directory -Path $TmpDir -ErrorAction Stop | Out-Null; " +
                          $"try {{ $TmpBin = Join-Path $TmpDir '{AgentInstallLayout.WindowsBinaryName}'; " +
                          $"Invoke-WebRequest -UseBasicParsing -Uri '{EscapeSingleQuotedPowerShell(artifact.Url)}' -OutFile $TmpBin -ErrorAction Stop; " +
                          $"if ((Get-FileHash -Algorithm SHA256 -Path $TmpBin -ErrorAction Stop).Hash -ne '{artifact.Sha256}') {{ throw 'SHA-256 checksum mismatch for {AgentInstallLayout.WindowsBinaryName}' }}; " +
                          $"New-Item -ItemType Directory -Force '{AgentInstallLayout.WindowsBinDir}' -ErrorAction Stop | Out-Null; " +
                          $"{stopWindowsAgent}; " +
                          $"Copy-Item -Force $TmpBin '{AgentInstallLayout.WindowsBinaryPath}' -ErrorAction Stop }} " +
                          "finally { Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue }"
                },
                new()
                {
                    StepNumber = 3,
                    Title = $"Write Protected Config File ({AgentInstallLayout.WindowsConfigPath})",
                    Description = $"Create {AgentInstallLayout.WindowsConfigDir}, restrict ACLs to SYSTEM and Administrators, and write {AgentInstallLayout.ConfigFileName} with serverUrl, agentId, and agentToken. Re-running the wizard on an already-enrolled host replaces its identity while preserving host-specific settings; any existing {AgentInstallLayout.WindowsConfigPath} is backed up first to {AgentInstallLayout.WindowsConfigPath}.bak-<timestamp>.",
                    CommandSnippet = $$"""
                        New-Item -ItemType Directory -Force -Path '{{AgentInstallLayout.WindowsConfigDir}}' -ErrorAction Stop | Out-Null
                        & icacls '{{AgentInstallLayout.WindowsConfigDir}}' /inheritance:r /grant:r "SYSTEM:(OI)(CI)(F)" "Administrators:(OI)(CI)(F)" | Out-Null
                        if ($LASTEXITCODE -ne 0) { throw "icacls failed with exit code $LASTEXITCODE" }
                        $ConfigContent = @'
                        {{windowsConfigJson}}
                        '@
                        $TmpTpl = Join-Path '{{AgentInstallLayout.WindowsConfigDir}}' ('.appsettings.tpl.' + [Guid]::NewGuid().ToString('N') + '.tmp')
                        $TmpOut = Join-Path '{{AgentInstallLayout.WindowsConfigDir}}' ('.appsettings.out.' + [Guid]::NewGuid().ToString('N') + '.tmp')
                        try {
                            $BackupPath = $null
                            if (Test-Path -LiteralPath '{{AgentInstallLayout.WindowsConfigPath}}' -PathType Leaf) {
                                $BackupPath = "{{AgentInstallLayout.WindowsConfigPath}}.bak-" + (Get-Date -Format 'yyyyMMddHHmmss')
                                New-Item -ItemType File -Path $BackupPath -Force -ErrorAction Stop | Out-Null
                                & icacls $BackupPath /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
                                if ($LASTEXITCODE -ne 0) { throw "icacls failed with exit code $LASTEXITCODE" }
                                Copy-Item -Force -LiteralPath '{{AgentInstallLayout.WindowsConfigPath}}' -Destination $BackupPath -ErrorAction Stop
                            }
                            New-Item -ItemType File -Path $TmpTpl -Force -ErrorAction Stop | Out-Null
                            & icacls $TmpTpl /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
                            if ($LASTEXITCODE -ne 0) { throw "icacls failed with exit code $LASTEXITCODE" }
                            [System.IO.File]::WriteAllText($TmpTpl, $ConfigContent, (New-Object System.Text.UTF8Encoding($false)))
                            $StagePath = $TmpTpl
                            if ($null -ne $BackupPath) {
                                $MergeOk = $false
                                if (Test-Path -LiteralPath '{{AgentInstallLayout.WindowsBinaryPath}}' -PathType Leaf) {
                                    New-Item -ItemType File -Path $TmpOut -Force -ErrorAction Stop | Out-Null
                                    & icacls $TmpOut /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
                                    if ($LASTEXITCODE -ne 0) { throw "icacls failed with exit code $LASTEXITCODE" }
                                    $prevEap = $ErrorActionPreference
                                    $ErrorActionPreference = 'Continue'
                                    try {
                                        & '{{AgentInstallLayout.WindowsBinaryPath}}' --merge-config '{{AgentInstallLayout.WindowsConfigPath}}' $TmpTpl $TmpOut 2>&1 | Out-Null
                                        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $TmpOut -PathType Leaf) -and ((Get-Item -LiteralPath $TmpOut).Length -gt 0)) {
                                            $MergeOk = $true
                                        }
                                    } catch {
                                        $MergeOk = $false
                                    } finally {
                                        $ErrorActionPreference = $prevEap
                                    }
                                }
                                if ($MergeOk) {
                                    $StagePath = $TmpOut
                                } else {
                                    [Console]::Error.WriteLine("WARNING: Could not merge existing {{AgentInstallLayout.WindowsConfigPath}}; writing fresh template. Host-specific settings were not carried forward (backup saved to $BackupPath).")
                                }
                            }
                            Move-Item -Force -LiteralPath $StagePath -Destination '{{AgentInstallLayout.WindowsConfigPath}}' -ErrorAction Stop
                        } finally {
                            if (Test-Path -LiteralPath $TmpTpl) { Remove-Item -Force -LiteralPath $TmpTpl -ErrorAction SilentlyContinue }
                            if (Test-Path -LiteralPath $TmpOut) { Remove-Item -Force -LiteralPath $TmpOut -ErrorAction SilentlyContinue }
                        }
                        & icacls '{{AgentInstallLayout.WindowsConfigPath}}' /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
                        if ($LASTEXITCODE -ne 0) { throw "icacls failed with exit code $LASTEXITCODE" }
                        """
                },
                new()
                {
                    StepNumber = 4,
                    Title = "Verify Connectivity (--once)",
                    Description = "Run a single authentic diagnostic pass to verify TLS, heartbeat, OS inventory, and FIM baseline shipping.",
                    CommandSnippet = $$"""
                        $__tumSavedEnv = @(Get-ChildItem Env:TUM_* -ErrorAction SilentlyContinue)
                        try {
                            Get-ChildItem Env:TUM_* -ErrorAction SilentlyContinue | Remove-Item
                            & '{{AgentInstallLayout.WindowsBinaryPath}}' --config '{{AgentInstallLayout.WindowsConfigPath}}' --once
                            if ($LASTEXITCODE -ne 0) { throw "{{AgentInstallLayout.WindowsProcessName}} --once failed with exit code $LASTEXITCODE" }
                        } finally {
                            foreach ($__e in $__tumSavedEnv) { Set-Item -Path ("Env:" + $__e.Name) -Value $__e.Value }
                        }
                        """
                },
                new()
                {
                    StepNumber = 5,
                    Title = "Register Persistent Scheduled Task",
                    Description = $"Register the SYSTEM scheduled task '{AgentInstallLayout.WindowsTaskName}', stop any previously running agent instance, and start the task so it loads the new configuration.",
                    CommandSnippet = $$"""
                        & schtasks /Create /F /SC ONSTART /RU SYSTEM /TN '{{AgentInstallLayout.WindowsTaskName}}' /TR "`"{{AgentInstallLayout.WindowsBinaryPath}}`" --config `"{{AgentInstallLayout.WindowsConfigPath}}`""
                        if ($LASTEXITCODE -ne 0) { throw "schtasks /Create failed with exit code $LASTEXITCODE" }
                        if (Get-Command Set-ScheduledTask -ErrorAction SilentlyContinue) { Set-ScheduledTask -TaskName '{{AgentInstallLayout.WindowsTaskName}}' -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 0)) | Out-Null }
                        try { & schtasks /End /TN '{{AgentInstallLayout.WindowsTaskName}}' *>&1 | Out-Null } catch { }
                        Get-Process -Name '{{AgentInstallLayout.WindowsProcessName}}' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq '{{AgentInstallLayout.WindowsBinaryPath}}' } | ForEach-Object { try { $_.Kill(); [void]$_.WaitForExit(10000) } catch { } }
                        & schtasks /Run /TN '{{AgentInstallLayout.WindowsTaskName}}'
                        if ($LASTEXITCODE -ne 0) { throw "schtasks /Run failed with exit code $LASTEXITCODE" }
                        """
                }
            },
            "macos" => new List<DeployWizardStepDto>
            {
                new()
                {
                    StepNumber = 1,
                    Title = "Enroll Agent Credential",
                    Description = $"Generate an Agent ID and one-time X-Agent-Token in group '{safeGroup}'.",
                    CommandSnippet = $"POST {safeServer}/api/agents/enroll {{ \"hostname\": \"$(scutil --get ComputerName)\", \"osPlatform\": \"macos\", \"agentGroup\": \"{safeGroup}\" }}"
                },
                new()
                {
                    StepNumber = 2,
                    Title = $"Install Binary to {AgentInstallLayout.MacOsBinDir}",
                    Description = $"Copy the macOS arm64/x64 {AgentInstallLayout.MacOsBinaryName} binary to {AgentInstallLayout.MacOsBinaryPath} with 0755 permissions and prepare {AgentInstallLayout.MacOsConfigDir}.",
                    CommandSnippet = $"sudo install -m 0755 ./{AgentInstallLayout.MacOsBinaryName} {AgentInstallLayout.MacOsBinaryPath} && sudo install -d -m 0750 {AgentInstallLayout.MacOsConfigDir}"
                },
                new()
                {
                    StepNumber = 3,
                    Title = $"Write Protected Config File ({AgentInstallLayout.MacOsConfigPath})",
                    Description = $"Restrict permissions to 0600 (root only) containing ServerUrl, AgentId, and X-Agent-Token. Re-running the wizard on an already-enrolled host replaces its identity while preserving host-specific settings; any existing {AgentInstallLayout.MacOsConfigPath} is backed up first to {AgentInstallLayout.MacOsConfigPath}.bak-<timestamp>.",
                    CommandSnippet = RenderUnixWizardConfigSnippet(
                        AgentInstallLayout.MacOsBinaryPath,
                        AgentInstallLayout.MacOsConfigDir,
                        AgentInstallLayout.MacOsConfigPath,
                        macOsConfigJson)
                },
                new()
                {
                    StepNumber = 4,
                    Title = "Run --once Pre-Flight Probe",
                    Description = "Confirm heartbeat, process/socket inventory, and SHA-256 baseline sync succeed.",
                    CommandSnippet = $"( set -e; sudo sh -c 'set -e; for v in $(env | sed -n \"s/^\\(TUM_[A-Za-z0-9_]*\\)=.*/\\1/p\"); do unset \"$v\"; done; exec {AgentInstallLayout.MacOsBinaryPath} --config {AgentInstallLayout.MacOsConfigPath} --once' )"
                },
                new()
                {
                    StepNumber = 5,
                    Title = "Launch Daemon Process",
                    Description = "Start continuous background monitoring via launchctl or terminal daemon.",
                    CommandSnippet = $"sudo nohup {AgentInstallLayout.MacOsBinaryPath} --config {AgentInstallLayout.MacOsConfigPath} > {AgentInstallLayout.MacOsLogPath} 2>&1 &"
                }
            },
            _ => new List<DeployWizardStepDto>
            {
                new()
                {
                    StepNumber = 1,
                    Title = "Enroll Agent Credential",
                    Description = $"Generate an Agent ID and one-time X-Agent-Token for group '{safeGroup}'.",
                    CommandSnippet = $"POST {safeServer}/api/agents/enroll {{ \"hostname\": \"$(hostname -f)\", \"osPlatform\": \"linux\", \"agentGroup\": \"{safeGroup}\" }}"
                },
                new()
                {
                    StepNumber = 2,
                    Title = "Install Standalone Binary",
                    Description = artifact == null
                        ? $"Deploy the Native AOT {AgentInstallLayout.LinuxBinaryName} Linux binary to {AgentInstallLayout.LinuxBinaryPath}."
                        : $"Download, verify the SHA-256 checksum of, and deploy the Native AOT {AgentInstallLayout.LinuxBinaryName} v{manifest!.Version} Linux binary (for x86_64 hosts) to {AgentInstallLayout.LinuxBinaryPath}.",
                    CommandSnippet = artifact == null
                        ? $"sudo install -m 0755 ./{AgentInstallLayout.LinuxBinaryName} {AgentInstallLayout.LinuxBinaryPath} && sudo install -d -m 0750 {AgentInstallLayout.LinuxConfigDir}"
                        : "( set -e; TMPD=\"$(mktemp -d)\"; trap 'rm -rf \"$TMPD\"' EXIT;\n" +
                          $"curl -fsSL --proto '=https' --tlsv1.2 '{EscapeSingleQuotedShell(artifact.Url)}' -o \"$TMPD/{AgentInstallLayout.LinuxBinaryName}\";\n" +
                          $"echo '{artifact.Sha256}  '\"$TMPD\"'/{AgentInstallLayout.LinuxBinaryName}' | sha256sum -c -;\n" +
                          $"sudo install -m 0755 \"$TMPD/{AgentInstallLayout.LinuxBinaryName}\" {AgentInstallLayout.LinuxBinaryPath};\n" +
                          $"sudo install -d -m 0750 {AgentInstallLayout.LinuxConfigDir} )"
                },
                new()
                {
                    StepNumber = 3,
                    Title = $"Write Protected Config File ({AgentInstallLayout.LinuxConfigPath})",
                    Description = $"Restrict permissions to 0600 (root only) containing ServerUrl, AgentId, and X-Agent-Token. Re-running the wizard on an already-enrolled host replaces its identity while preserving host-specific settings; any existing {AgentInstallLayout.LinuxConfigPath} is backed up first to {AgentInstallLayout.LinuxConfigPath}.bak-<timestamp>.",
                    CommandSnippet = RenderUnixWizardConfigSnippet(
                        AgentInstallLayout.LinuxBinaryPath,
                        AgentInstallLayout.LinuxConfigDir,
                        AgentInstallLayout.LinuxConfigPath,
                        linuxConfigJson)
                },
                new()
                {
                    StepNumber = 4,
                    Title = "Run --once Pre-Flight Check",
                    Description = "Validate heartbeat, dpkg/apk package inventory, listening ports, and FIM baseline sync.",
                    CommandSnippet = $"( set -e; sudo sh -c 'set -e; for v in $(env | sed -n \"s/^\\(TUM_[A-Za-z0-9_]*\\)=.*/\\1/p\"); do unset \"$v\"; done; exec {AgentInstallLayout.LinuxBinaryPath} --config {AgentInstallLayout.LinuxConfigPath} --once' )"
                },
                new()
                {
                    StepNumber = 5,
                    Title = "Enable systemd Service",
                    Description = $"Write {AgentInstallLayout.LinuxServicePath}, enable the systemd unit, and restart {AgentInstallLayout.LinuxServiceName} so it loads the new configuration.",
                    CommandSnippet = $$"""
                        cat <<'EOF' | sudo tee {{AgentInstallLayout.LinuxServicePath}} > /dev/null
                        [Unit]
                        Description=TUM-OpenSIEM Endpoint Agent ({{safeGroup}})
                        After=network-online.target
                        Wants=network-online.target

                        [Service]
                        Type=simple
                        ExecStart={{AgentInstallLayout.LinuxBinaryPath}} --config {{AgentInstallLayout.LinuxConfigPath}}
                        Restart=always
                        RestartSec=5
                        NoNewPrivileges=true

                        [Install]
                        WantedBy=multi-user.target
                        EOF
                        sudo systemctl daemon-reload && sudo systemctl enable {{AgentInstallLayout.LinuxServiceName}} && sudo systemctl restart {{AgentInstallLayout.LinuxServiceName}}
                        """.Replace("\r\n", "\n", StringComparison.Ordinal)
                }
            }
        };

        return new DeployAgentWizardResponse
        {
            TargetOs = os,
            ServerUrl = safeServer,
            AgentGroup = safeGroup,
            AgentBinaryName = AgentInstallLayout.BinaryNameForOs(os),
            AgentVersion = artifact != null ? manifest!.Version : null,
            BinaryUrl = artifact?.Url,
            BinarySha256 = artifact?.Sha256,
            Steps = steps
        };
    }

    private static string RenderUnixWizardConfigSnippet(string binPath, string configDir, string configPath, string configJson)
    {
        return $$"""
            ( set -e;
            sudo install -d -m 0750 {{configDir}}
            BACKUP=""
            if sudo [ -f {{configPath}} ]; then
              BACKUP="{{configPath}}.bak-$(date +%Y%m%d%H%M%S)"
              sudo cp -a {{configPath}} "$BACKUP" || { echo "ERROR: backup failed; config not replaced" >&2; exit 1; }
            fi
            TMP_TPL="$(sudo mktemp {{configDir}}/.appsettings.tpl.XXXXXX)"
            TMP_OUT=""
            trap 'if [ -n "$TMP_TPL" ]; then sudo rm -f "$TMP_TPL"; fi; if [ -n "$TMP_OUT" ]; then sudo rm -f "$TMP_OUT"; fi' EXIT
            sudo chmod 0600 "$TMP_TPL"
            sudo tee "$TMP_TPL" >/dev/null <<'__TUM_AGENT_CONFIG_EOF__'
            {{configJson}}
            __TUM_AGENT_CONFIG_EOF__
            STAGE="$TMP_TPL"
            if [ -n "$BACKUP" ]; then
              TMP_OUT="$(sudo mktemp {{configDir}}/.appsettings.out.XXXXXX)"
              sudo chmod 0600 "$TMP_OUT"
              if sudo [ -x {{binPath}} ] && sudo {{binPath}} --merge-config {{configPath}} "$TMP_TPL" "$TMP_OUT" 2>/dev/null; then
                STAGE="$TMP_OUT"
              else
                echo "WARNING: Could not merge existing {{configPath}}; writing fresh template. Host-specific settings were not carried forward (backup saved to $BACKUP)." >&2
              fi
            fi
            sudo chmod 0600 "$STAGE"
            sudo mv -f "$STAGE" {{configPath}}
            sudo chmod 0600 {{configPath}} )
            """.Replace("\r\n", "\n", StringComparison.Ordinal);
    }

    private static string EscapeSingleQuotedShell(string value)
    {
        return value.Replace("'", "'\"'\"'", StringComparison.Ordinal);
    }

    private static string EscapeSingleQuotedPowerShell(string value)
    {
        return value.Replace("'", "''", StringComparison.Ordinal);
    }

    private void LoadAllStores()
    {
        LoadDictionaryFromDisk(InventoryStoreFileName, _inventories);
        LoadDictionaryFromDisk(FimSnapshotStoreFileName, _fimSnapshots);
        LoadDictionaryFromDisk(AgentGroupsFileName, _groups);
        LoadDictionaryFromDisk(FleetCveStoreFileName, _cveScans);
    }

    private void EnsureDefaultGroups()
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();
        var defaults = new[]
        {
            new AgentGroupDto
            {
                GroupId = "default",
                Name = "default",
                Description = "Baseline fleet monitoring group for standard Linux & Windows hosts.",
                FimMonitoredPaths = ["/etc/passwd", "/etc/ssh/sshd_config", "/etc/sudoers"],
                CollectInventory = true,
                HeartbeatIntervalSeconds = 30,
                IsSystemDefault = true,
                UpdatedAtUtc = now
            },
            new AgentGroupDto
            {
                GroupId = "web-servers",
                Name = "web-servers",
                Description = "Public-facing NGINX / Kestrel web tier with TLS cert and reverse-proxy config FIM.",
                FimMonitoredPaths = ["/etc/nginx", "/etc/ssl/certs", "/var/www"],
                CollectInventory = true,
                HeartbeatIntervalSeconds = 20,
                IsSystemDefault = false,
                UpdatedAtUtc = now
            },
            new AgentGroupDto
            {
                GroupId = "database",
                Name = "database",
                Description = "PostgreSQL / ClickHouse stateful nodes requiring strict config & schema FIM.",
                FimMonitoredPaths = ["/etc/postgresql", "/etc/clickhouse-server"],
                CollectInventory = true,
                HeartbeatIntervalSeconds = 15,
                IsSystemDefault = false,
                UpdatedAtUtc = now
            }
        };

        lock (_lock)
        {
            bool changed = false;
            foreach (var g in defaults)
            {
                if (!_groups.ContainsKey(g.GroupId))
                {
                    _groups[g.GroupId] = g;
                    changed = true;
                }
            }

            if (changed)
            {
                PersistDictionaryAtomically(AgentGroupsFileName, _groups);
            }
        }
    }

    private void LoadDictionaryFromDisk<T>(string fileName, Dictionary<string, T> target)
    {
        string path = Path.Combine(_storageDir, fileName);
        if (!File.Exists(path)) return;

        try
        {
            string json = File.ReadAllText(path, Encoding.UTF8);
            var loaded = AotJson.Deserialize<Dictionary<string, T>>(json, JsonOptions);
            if (loaded == null) return;

            foreach (var kvp in loaded)
            {
                target[kvp.Key] = kvp.Value;
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed loading persisted store '{Path}'; starting with empty map.", path);
        }
    }

    private void PersistDictionaryAtomically<T>(string fileName, Dictionary<string, T> source)
    {
        string path = Path.Combine(_storageDir, fileName);
        string tmp = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(AotJson.Serialize(source, JsonOptions));
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmp, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
            {
                try { File.Delete(tmp); } catch { }
            }
        }
    }

    private static int SeverityOrder(string severity) => severity.ToUpperInvariant() switch
    {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" or "MODERATE" => 2,
        "LOW" => 1,
        _ => 0
    };

    private static string ExtractFilePathFromFimPayload(string payload)
    {
        if (string.IsNullOrWhiteSpace(payload)) return string.Empty;
        int firstQuote = payload.IndexOf('\'');
        if (firstQuote >= 0)
        {
            int secondQuote = payload.IndexOf('\'', firstQuote + 1);
            if (secondQuote > firstQuote + 1)
            {
                return payload[(firstQuote + 1)..secondQuote];
            }
        }

        return string.Empty;
    }

    private static string? ExtractHashFromFimPayload(string payload, string marker)
    {
        if (string.IsNullOrWhiteSpace(payload)) return null;
        int idx = payload.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return null;

        int start = idx + marker.Length;
        int end = start;
        while (end < payload.Length && payload[end] != ',' && payload[end] != ')' && !char.IsWhiteSpace(payload[end]))
        {
            end++;
        }

        string val = payload[start..end].Trim();
        return string.IsNullOrWhiteSpace(val) || val == "n/a" ? null : val;
    }

    private static string NormalizeGroupName(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        string clean = new string(raw.Trim().ToLowerInvariant().Where(c => char.IsLetterOrDigit(c) || c == '-' || c == '_').ToArray());
        return clean.Length is >= 2 and <= 64 ? clean : string.Empty;
    }

    private static IReadOnlyList<string> NormalizePaths(IReadOnlyList<string>? rawPaths)
    {
        if (rawPaths == null) return Array.Empty<string>();
        return rawPaths
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(64)
            .ToList();
    }
}
