// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Infrastructure.Serialization;

using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// Durable endpoint agent fleet registry with atomic JSON persistence and constant-time SHA-256 token authentication.
/// </summary>
public sealed class AgentFleetService : IAgentFleetService
{
    private const string RegistryFileName = "agents_registry.json";
    private static readonly TimeSpan ActiveHeartbeatWindow = TimeSpan.FromMinutes(5);
    private static readonly byte[] DummyTokenHash = new byte[32];

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    internal sealed class PersistedAgentRecord
    {
        public string AgentId { get; set; } = string.Empty;
        public string Hostname { get; set; } = string.Empty;
        public string AgentGroup { get; set; } = "default";
        public string OsPlatform { get; set; } = "linux";
        public string? OsVersion { get; set; }
        public string? IpAddress { get; set; }
        public double? CpuUsagePercent { get; set; }
        public double? MemoryUsagePercent { get; set; }
        public double? DiskUsagePercent { get; set; }
        public int? InstalledPackagesCount { get; set; }
        public string TokenHashHex { get; set; } = string.Empty;
        public DateTimeOffset EnrolledAtUtc { get; set; }
        public DateTimeOffset? LastHeartbeatUtc { get; set; }
        public string? TenantId { get; set; }
    }

    private readonly string _registryFilePath;
    private readonly ILogger<AgentFleetService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly IControlPlaneStore? _controlPlaneStore;
    private readonly ITenantContext? _tenants;
    private readonly object _lock = new();
    private readonly List<PersistedAgentRecord> _agents = new();
    private bool _storeLoaded;

    public AgentFleetService(
        IOptions<SiemServerOptions> options,
        ILogger<AgentFleetService> logger,
        TimeProvider? timeProvider = null,
        IControlPlaneStore? controlPlaneStore = null,
        ITenantContext? tenants = null)
    {
        _tenants = tenants;
        var opts = options?.Value ?? new SiemServerOptions();
        string storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);

        _registryFilePath = Path.Combine(storageDir, RegistryFileName);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _controlPlaneStore = controlPlaneStore;

        if (_controlPlaneStore == null)
        {
            LoadFromDiskNoLock();
        }
    }

    public AgentFleetSummaryResponse GetFleetSummary()
    {
        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            DateTimeOffset now = _timeProvider.GetUtcNow();
            var dtos = _agents
                .Where(VisibleToCaller)
                .Select(a => ToSummaryDto(a, now))
                .OrderByDescending(a => a.LastHeartbeatUtc ?? a.EnrolledAtUtc)
                .ToList();

            return new AgentFleetSummaryResponse
            {
                TotalAgents = dtos.Count,
                ActiveAgents = dtos.Count(a => a.Status == AgentStatusValues.Active),
                DisconnectedAgents = dtos.Count(a => a.Status == AgentStatusValues.Disconnected),
                PendingAgents = dtos.Count(a => a.Status == AgentStatusValues.Pending),
                Agents = dtos
            };
        }
    }

    public EnrollAgentResponse EnrollAgent(EnrollAgentRequest request, string? baseUrl = null)
    {
        ArgumentNullException.ThrowIfNull(request);

        string hostname = (request.Hostname ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(hostname))
        {
            throw new ArgumentException("Hostname is required to enroll an agent.", nameof(request));
        }

        if (hostname.Length > 255)
        {
            throw new ArgumentException("Hostname must not exceed 255 characters.", nameof(request));
        }

        string agentGroup = string.IsNullOrWhiteSpace(request.AgentGroup) ? "default" : request.AgentGroup.Trim();
        string osPlatform = string.IsNullOrWhiteSpace(request.OsPlatform) ? "linux" : request.OsPlatform.Trim().ToLowerInvariant();

        string agentId = $"agt-{Guid.NewGuid().ToString("N")[..12]}";
        string plaintextToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        string tokenHashHex = ComputeSha256Hex(plaintextToken);
        DateTimeOffset now = _timeProvider.GetUtcNow();

        var record = new PersistedAgentRecord
        {
            AgentId = agentId,
            Hostname = hostname,
            AgentGroup = agentGroup,
            OsPlatform = osPlatform,
            TokenHashHex = tokenHashHex,
            EnrolledAtUtc = now,
            LastHeartbeatUtc = null,
            TenantId = CallerTenant
        };

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.UpsertAgent(ToStoreRecord(record, now));
                _agents.Add(record);
            }
            else
            {
                _agents.Add(record);
                SaveToDiskAtomicNoLock();
            }
        }

        _logger.LogInformation("Enrolled endpoint agent '{AgentId}' for host '{Hostname}' (group: {Group}, os: {Os})",
            LogText.Sanitize(agentId), LogText.Sanitize(hostname), LogText.Sanitize(agentGroup), LogText.Sanitize(osPlatform));

        string heartbeatPath = $"/api/agents/{agentId}/heartbeat";
        string fullEndpoint = string.IsNullOrWhiteSpace(baseUrl)
            ? heartbeatPath
            : $"{baseUrl.TrimEnd('/')}{heartbeatPath}";

        string curlCommand =
            $"curl -X POST \"{fullEndpoint}\" -H \"Content-Type: application/json\" -H \"X-Agent-Token: {plaintextToken}\" " +
            "-d '{\"ipAddress\":\"10.0.0.10\",\"osVersion\":\"Ubuntu 24.04\",\"cpuUsagePercent\":12.5,\"memoryUsagePercent\":44.2,\"diskUsagePercent\":38.0,\"installedPackagesCount\":412}'";

        string powerShellCommand =
            $"Invoke-RestMethod -Method Post -Uri \"{fullEndpoint}\" -Headers @{{ \"X-Agent-Token\" = \"{plaintextToken}\" }} -ContentType \"application/json\" " +
            "-Body '{\"ipAddress\":\"10.0.0.10\",\"osVersion\":\"Windows Server 2022\",\"cpuUsagePercent\":15.0,\"memoryUsagePercent\":48.0,\"diskUsagePercent\":42.0,\"installedPackagesCount\":185}'";

        return new EnrollAgentResponse
        {
            Agent = ToSummaryDto(record, now),
            EnrollmentToken = plaintextToken,
            HeartbeatEndpoint = heartbeatPath,
            CurlCommand = curlCommand,
            PowerShellCommand = powerShellCommand
        };
    }

    public AgentSummaryDto? RecordHeartbeat(string agentId, string? agentToken, AgentHeartbeatRequest request)
    {
        if (string.IsNullOrWhiteSpace(agentId) || string.IsNullOrWhiteSpace(agentToken))
        {
            return null;
        }

        request ??= new AgentHeartbeatRequest();
        ValidateMetrics(request);

        byte[] providedHash = SHA256.HashData(Encoding.UTF8.GetBytes(agentToken.Trim()));

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            var record = _agents.FirstOrDefault(a =>
                string.Equals(a.AgentId, agentId.Trim(), StringComparison.OrdinalIgnoreCase));

            if (record == null)
            {
                // Constant-time dummy comparison to avoid leaking agent existence via timing
                _ = CryptographicOperations.FixedTimeEquals(providedHash, DummyTokenHash);
                return null;
            }

            byte[] storedHash;
            try
            {
                storedHash = Convert.FromHexString(record.TokenHashHex);
            }
            catch (FormatException)
            {
                return null;
            }

            if (storedHash.Length != providedHash.Length ||
                !CryptographicOperations.FixedTimeEquals(providedHash, storedHash))
            {
                _logger.LogWarning("Rejected agent heartbeat for '{AgentId}': invalid X-Agent-Token.", record.AgentId);
                return null;
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            string? nextIp = !string.IsNullOrWhiteSpace(request.IpAddress) ? request.IpAddress.Trim() : record.IpAddress;
            string? nextOsVersion = !string.IsNullOrWhiteSpace(request.OsVersion) ? request.OsVersion.Trim() : record.OsVersion;
            double? nextCpu = request.CpuUsagePercent.HasValue ? Math.Round(request.CpuUsagePercent.Value, 2) : record.CpuUsagePercent;
            double? nextMem = request.MemoryUsagePercent.HasValue ? Math.Round(request.MemoryUsagePercent.Value, 2) : record.MemoryUsagePercent;
            double? nextDisk = request.DiskUsagePercent.HasValue ? Math.Round(request.DiskUsagePercent.Value, 2) : record.DiskUsagePercent;
            int? nextPackages = request.InstalledPackagesCount.HasValue ? request.InstalledPackagesCount.Value : record.InstalledPackagesCount;

            if (_controlPlaneStore != null)
            {
                var candidate = new PersistedAgentRecord
                {
                    AgentId = record.AgentId,
                    Hostname = record.Hostname,
                    AgentGroup = record.AgentGroup,
                    OsPlatform = record.OsPlatform,
                    OsVersion = nextOsVersion,
                    IpAddress = nextIp,
                    CpuUsagePercent = nextCpu,
                    MemoryUsagePercent = nextMem,
                    DiskUsagePercent = nextDisk,
                    InstalledPackagesCount = nextPackages,
                    TokenHashHex = record.TokenHashHex,
                    EnrolledAtUtc = record.EnrolledAtUtc,
                    LastHeartbeatUtc = now,
                    TenantId = record.TenantId
                };
                _controlPlaneStore.UpsertAgent(ToStoreRecord(candidate, now));
            }

            record.IpAddress = nextIp;
            record.OsVersion = nextOsVersion;
            record.CpuUsagePercent = nextCpu;
            record.MemoryUsagePercent = nextMem;
            record.DiskUsagePercent = nextDisk;
            record.InstalledPackagesCount = nextPackages;
            record.LastHeartbeatUtc = now;

            if (_controlPlaneStore == null)
            {
                SaveToDiskAtomicNoLock();
            }

            return ToSummaryDto(record, now);
        }
    }

    public bool DeleteAgent(string agentId)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            return false;
        }

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            string trimmedId = agentId.Trim();
            var existing = _agents.FirstOrDefault(a =>
                string.Equals(a.AgentId, trimmedId, StringComparison.OrdinalIgnoreCase));
            if (existing == null || !VisibleToCaller(existing))
            {
                return false;   // another tenant's agent is reported as not found
            }

            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.DeleteAgent(existing.AgentId);
                _agents.Remove(existing);
            }
            else
            {
                _agents.Remove(existing);
                SaveToDiskAtomicNoLock();
            }

            _logger.LogInformation("Revoked and deleted endpoint agent '{AgentId}'.", existing.AgentId);
            return true;
        }
    }

    private static void ValidateMetrics(AgentHeartbeatRequest request)
    {
        ValidatePercentage(request.CpuUsagePercent, nameof(request.CpuUsagePercent));
        ValidatePercentage(request.MemoryUsagePercent, nameof(request.MemoryUsagePercent));
        ValidatePercentage(request.DiskUsagePercent, nameof(request.DiskUsagePercent));

        if (request.InstalledPackagesCount.HasValue && request.InstalledPackagesCount.Value < 0)
        {
            throw new ArgumentException("InstalledPackagesCount must be non-negative.", nameof(request));
        }
    }

    private static void ValidatePercentage(double? value, string fieldName)
    {
        if (!value.HasValue) return;
        if (double.IsNaN(value.Value) || double.IsInfinity(value.Value) || value.Value < 0.0 || value.Value > 100.0)
        {
            throw new ArgumentException($"{fieldName} must be between 0 and 100.", fieldName);
        }
    }

    private static AgentSummaryDto ToSummaryDto(PersistedAgentRecord record, DateTimeOffset nowUtc)
    {
        string status;
        if (!record.LastHeartbeatUtc.HasValue)
        {
            status = AgentStatusValues.Pending;
        }
        else if (nowUtc - record.LastHeartbeatUtc.Value <= ActiveHeartbeatWindow)
        {
            status = AgentStatusValues.Active;
        }
        else
        {
            status = AgentStatusValues.Disconnected;
        }

        return new AgentSummaryDto
        {
            AgentId = record.AgentId,
            Hostname = record.Hostname,
            AgentGroup = record.AgentGroup,
            OsPlatform = record.OsPlatform,
            OsVersion = record.OsVersion,
            IpAddress = record.IpAddress,
            Status = status,
            CpuUsagePercent = record.CpuUsagePercent,
            MemoryUsagePercent = record.MemoryUsagePercent,
            DiskUsagePercent = record.DiskUsagePercent,
            InstalledPackagesCount = record.InstalledPackagesCount,
            EnrolledAtUtc = record.EnrolledAtUtc,
            LastHeartbeatUtc = record.LastHeartbeatUtc,
            TenantId = TenantIds.Normalize(record.TenantId)
        };
    }

    private string CallerTenant => _tenants?.TenantId ?? TenantIds.Default;

    /// <summary>Platform (default-tenant) callers see the whole fleet; a tenant sees only the agents it enrolled.</summary>
    private bool VisibleToCaller(PersistedAgentRecord record)
        => CallerTenant == TenantIds.Default || TenantIds.Normalize(record.TenantId) == CallerTenant;

    private static string ComputeSha256Hex(string value)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))).ToLowerInvariant();
    }

    private void EnsureStoreLoadedNoLock()
    {
        if (_controlPlaneStore == null || _storeLoaded)
        {
            return;
        }

        var loaded = _controlPlaneStore.LoadAgents();
        _agents.Clear();
        foreach (var item in loaded)
        {
            if (string.IsNullOrWhiteSpace(item.AgentId))
            {
                continue;
            }

            _agents.Add(new PersistedAgentRecord
            {
                AgentId = item.AgentId.Trim(),
                Hostname = item.Hostname,
                AgentGroup = string.IsNullOrWhiteSpace(item.AgentGroup) ? "default" : item.AgentGroup,
                OsPlatform = string.IsNullOrWhiteSpace(item.OsPlatform) ? "linux" : item.OsPlatform,
                OsVersion = item.OsVersion,
                IpAddress = item.IpAddress,
                CpuUsagePercent = item.CpuUsagePercent,
                MemoryUsagePercent = item.MemoryUsagePercent,
                DiskUsagePercent = item.DiskUsagePercent,
                InstalledPackagesCount = item.InstalledPackagesCount,
                TokenHashHex = Convert.ToHexString(item.TokenHash ?? Array.Empty<byte>()).ToLowerInvariant(),
                EnrolledAtUtc = item.EnrolledAtUtc,
                LastHeartbeatUtc = item.LastHeartbeatUtc,
                TenantId = item.TenantId
            });
        }

        _storeLoaded = true;
    }

    private static ControlPlaneAgentRecord ToStoreRecord(PersistedAgentRecord record, DateTimeOffset nowUtc)
    {
        var summary = ToSummaryDto(record, nowUtc);
        byte[] tokenHashBytes = string.IsNullOrWhiteSpace(record.TokenHashHex)
            ? Array.Empty<byte>()
            : Convert.FromHexString(record.TokenHashHex);

        return new ControlPlaneAgentRecord
        {
            AgentId = record.AgentId,
            Hostname = record.Hostname,
            IpAddress = record.IpAddress,
            OsPlatform = record.OsPlatform,
            OsVersion = record.OsVersion,
            AgentGroup = record.AgentGroup,
            Status = summary.Status,
            TokenHash = tokenHashBytes,
            CpuUsagePercent = record.CpuUsagePercent,
            MemoryUsagePercent = record.MemoryUsagePercent,
            DiskUsagePercent = record.DiskUsagePercent,
            InstalledPackagesCount = record.InstalledPackagesCount,
            LastHeartbeatUtc = record.LastHeartbeatUtc,
            EnrolledAtUtc = record.EnrolledAtUtc,
            TenantId = TenantIds.Normalize(record.TenantId)
        };
    }

    private void LoadFromDiskNoLock()
    {
        if (!File.Exists(_registryFilePath))
        {
            return;
        }

        try
        {
            string json = File.ReadAllText(_registryFilePath, Encoding.UTF8);
            var loaded = AotJson.Deserialize<List<PersistedAgentRecord>>(json, JsonOptions);
            if (loaded != null)
            {
                _agents.Clear();
                _agents.AddRange(loaded.Where(a => !string.IsNullOrWhiteSpace(a.AgentId)));
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load persisted agent fleet registry from '{Path}'.", _registryFilePath);
        }
    }

    private void SaveToDiskAtomicNoLock()
    {
        string? dir = Path.GetDirectoryName(_registryFilePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{_registryFilePath}.{Guid.NewGuid():N}.tmp";
        string json = AotJson.Serialize(_agents, JsonOptions);
        File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, _registryFilePath, overwrite: true);
    }
}
