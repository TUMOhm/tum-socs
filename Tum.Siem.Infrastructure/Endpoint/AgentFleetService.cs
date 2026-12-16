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
    private static readonly TimeSpan BootstrapTokenTtl = TimeSpan.FromMinutes(15);
    private static readonly byte[] DummyTokenHash = new byte[32];

    private sealed record BootstrapScriptEntry(
        string AgentId,
        string AgentGroup,
        string? ServerBaseUrl,
        byte[] Nonce,
        byte[] Ciphertext,
        byte[] Tag,
        DateTimeOffset ExpiresAtUtc);

    internal sealed class BootstrapAgentConfig
    {
        public string ServerUrl { get; set; } = string.Empty;
        public string AgentId { get; set; } = string.Empty;
        public string AgentToken { get; set; } = string.Empty;
        public string AgentGroup { get; set; } = string.Empty;
        public int HeartbeatIntervalSeconds { get; set; } = 30;
    }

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
    private readonly Func<AgentReleaseManifest?> _releaseManifest;
    private readonly object _lock = new();
    private readonly List<PersistedAgentRecord> _agents = new();
    private readonly Dictionary<string, BootstrapScriptEntry> _bootstrapTokens = new(StringComparer.Ordinal);
    private bool _storeLoaded;

    public AgentFleetService(
        IOptions<SiemServerOptions> options,
        ILogger<AgentFleetService> logger,
        TimeProvider? timeProvider = null,
        IControlPlaneStore? controlPlaneStore = null,
        ITenantContext? tenants = null,
        Func<AgentReleaseManifest?>? releaseManifest = null)
    {
        _tenants = tenants;
        _releaseManifest = releaseManifest ?? (static () => null);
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

        string bootstrapToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        string bootstrapHashHex = ComputeSha256Hex(bootstrapToken);
        DateTimeOffset bootstrapExpiresAt = now.Add(BootstrapTokenTtl);
        (byte[] nonce, byte[] ciphertext, byte[] tag) = SealBootstrapToken(bootstrapToken, plaintextToken);
        string? normalizedBaseUrl = NormalizeHttpsBaseUrl(baseUrl);

        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            PruneExpiredBootstrapTokensNoLock(now);
            _bootstrapTokens[bootstrapHashHex] = new BootstrapScriptEntry(
                agentId,
                agentGroup,
                normalizedBaseUrl,
                nonce,
                ciphertext,
                tag,
                bootstrapExpiresAt);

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
        string fullEndpoint = normalizedBaseUrl == null
            ? heartbeatPath
            : $"{normalizedBaseUrl}{heartbeatPath}";

        string linuxInstallUrl = normalizedBaseUrl == null
            ? $"/api/agents/install.sh?token={bootstrapToken}"
            : $"{normalizedBaseUrl}/api/agents/install.sh?token={bootstrapToken}";
        string windowsInstallUrl = normalizedBaseUrl == null
            ? $"/api/agents/install.ps1?token={bootstrapToken}"
            : $"{normalizedBaseUrl}/api/agents/install.ps1?token={bootstrapToken}";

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
            PowerShellCommand = powerShellCommand,
            // Plain "sudo bash" works under every sudoers policy (--preserve-env can be refused). sudo drops exported
            // variables, so to override the binary pass them after sudo: ... | sudo TUM_AGENT_BINARY_URL=... TUM_AGENT_SHA256=... bash
            LinuxInstallCommand = $"curl -fsSL --proto '=https' --tlsv1.2 \"{linuxInstallUrl}\" | sudo bash",
            WindowsInstallCommand = $"[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm \"{windowsInstallUrl}\" | iex",
            BootstrapExpiresAtUtc = bootstrapExpiresAt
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

    public AgentSummaryDto? GetEnrolledAgent(string agentId, string? tenantId = null)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            return null;
        }

        string? requiredTenant = tenantId != null ? TenantIds.Normalize(tenantId) : null;
        lock (_lock)
        {
            EnsureStoreLoadedNoLock();
            var record = _agents.FirstOrDefault(a =>
                string.Equals(a.AgentId, agentId.Trim(), StringComparison.OrdinalIgnoreCase));
            if (record == null)
            {
                return null;
            }

            if (requiredTenant != null &&
                !string.Equals(TenantIds.Normalize(record.TenantId), requiredTenant, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            return ToSummaryDto(record, _timeProvider.GetUtcNow());
        }
    }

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

    public string? RedeemInstallScript(string? bootstrapToken, string osPlatform, string? serverBaseUrl = null)
    {
        if (string.IsNullOrWhiteSpace(bootstrapToken))
        {
            return null;
        }

        string trimmedToken = bootstrapToken.Trim();
        string hashHex = ComputeSha256Hex(trimmedToken);
        DateTimeOffset now = _timeProvider.GetUtcNow();
        BootstrapScriptEntry? entry;

        lock (_lock)
        {
            PruneExpiredBootstrapTokensNoLock(now);
            if (!_bootstrapTokens.Remove(hashHex, out entry))
            {
                return null;
            }
        }

        if (entry.ExpiresAtUtc < now)
        {
            return null;
        }

        string? agentToken = UnsealBootstrapToken(trimmedToken, entry.Nonce, entry.Ciphertext, entry.Tag);
        if (string.IsNullOrEmpty(agentToken))
        {
            return null;
        }

        string effectiveServerUrl = !string.IsNullOrWhiteSpace(serverBaseUrl)
            ? serverBaseUrl.Trim().TrimEnd('/')
            : (entry.ServerBaseUrl ?? "https://localhost:5001");

        if (!Uri.TryCreate(effectiveServerUrl, UriKind.Absolute, out Uri? parsedUri) ||
            parsedUri.Scheme != Uri.UriSchemeHttps)
        {
            effectiveServerUrl = "https://localhost:5001";
        }

        _logger.LogInformation("Redeemed single-use onboarding bootstrap script for agent '{AgentId}' (os: {Os}).",
            LogText.Sanitize(entry.AgentId), LogText.Sanitize(osPlatform));

        AgentReleaseArtifact? artifact = _releaseManifest()?.ForOs(osPlatform);
        return string.Equals(osPlatform, "windows", StringComparison.OrdinalIgnoreCase)
            ? RenderWindowsInstallScript(effectiveServerUrl, entry.AgentId, agentToken, entry.AgentGroup, artifact)
            : RenderLinuxInstallScript(effectiveServerUrl, entry.AgentId, agentToken, entry.AgentGroup, artifact);
    }

    private void PruneExpiredBootstrapTokensNoLock(DateTimeOffset now)
    {
        if (_bootstrapTokens.Count == 0)
        {
            return;
        }

        List<string>? expiredKeys = null;
        foreach (var kvp in _bootstrapTokens)
        {
            if (kvp.Value.ExpiresAtUtc < now)
            {
                expiredKeys ??= new List<string>();
                expiredKeys.Add(kvp.Key);
            }
        }

        if (expiredKeys != null)
        {
            foreach (string key in expiredKeys)
            {
                _bootstrapTokens.Remove(key);
            }
        }
    }

    private static byte[] DeriveBootstrapKey(string bootstrapToken)
    {
        return SHA256.HashData(Encoding.UTF8.GetBytes("tum-agent-bootstrap:" + bootstrapToken));
    }

    private static (byte[] Nonce, byte[] Ciphertext, byte[] Tag) SealBootstrapToken(string bootstrapToken, string plaintextAgentToken)
    {
        byte[] key = DeriveBootstrapKey(bootstrapToken);
        byte[] nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);
        byte[] plaintext = Encoding.UTF8.GetBytes(plaintextAgentToken);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];

        using var aes = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag);
        CryptographicOperations.ZeroMemory(key);
        CryptographicOperations.ZeroMemory(plaintext);
        return (nonce, ciphertext, tag);
    }

    private static string? UnsealBootstrapToken(string bootstrapToken, byte[] nonce, byte[] ciphertext, byte[] tag)
    {
        byte[] key = DeriveBootstrapKey(bootstrapToken);
        byte[] plaintext = new byte[ciphertext.Length];
        try
        {
            using var aes = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
            aes.Decrypt(nonce, ciphertext, tag, plaintext);
            return Encoding.UTF8.GetString(plaintext);
        }
        catch (CryptographicException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static string? NormalizeHttpsBaseUrl(string? baseUrl)
    {
        if (string.IsNullOrWhiteSpace(baseUrl))
        {
            return null;
        }

        string trimmed = baseUrl.Trim().TrimEnd('/');
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? parsed) ||
            parsed.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("Installer and agent server URLs must use HTTPS.", nameof(baseUrl));
        }

        return trimmed;
    }

    private static string EscapeSingleQuotedShell(string value)
    {
        return value.Replace("'", "'\"'\"'", StringComparison.Ordinal);
    }

    private static string EscapeSingleQuotedPowerShell(string value)
    {
        return value.Replace("'", "''", StringComparison.Ordinal);
    }

    private static string SanitizeGroupForUnit(string group)
    {
        var sb = new StringBuilder(group.Length);
        foreach (char c in group)
        {
            if (char.IsLetterOrDigit(c) || c is '-' or '_' or '.')
            {
                sb.Append(c);
            }
        }
        return sb.Length > 0 ? sb.ToString() : "default";
    }

    private static string RenderLinuxInstallScript(string serverUrl, string agentId, string agentToken, string agentGroup, AgentReleaseArtifact? artifact = null)
    {
        // Release-manifest default, used only when the operator did not set TUM_AGENT_BINARY_URL themselves.
        string manifestDefault = artifact == null ? "" : $$"""
            # The manifest only ships linux-x64: other architectures keep whatever binary they already have.
            if [[ -z "${TUM_AGENT_BINARY_URL:-}" && "$(uname -m)" == "x86_64" ]]; then
              TUM_AGENT_BINARY_URL='{{EscapeSingleQuotedShell(artifact.Url)}}'
              TUM_AGENT_SHA256='{{artifact.Sha256}}'
            fi

            """;
        string safeUrl = EscapeSingleQuotedShell(serverUrl);
        string safeId = EscapeSingleQuotedShell(agentId);
        string safeToken = EscapeSingleQuotedShell(agentToken);
        string cleanGroup = SanitizeGroupForUnit(agentGroup);
        string safeGroup = EscapeSingleQuotedShell(cleanGroup);
        string configJson = AotJson.Serialize(new BootstrapAgentConfig
        {
            ServerUrl = serverUrl,
            AgentId = agentId,
            AgentToken = agentToken,
            AgentGroup = cleanGroup,
            HeartbeatIntervalSeconds = 30
        }, JsonOptions);

        return $$"""
            #!/usr/bin/env bash
            set -euo pipefail

            SERVER_URL='{{safeUrl}}'
            AGENT_ID='{{safeId}}'
            AGENT_TOKEN='{{safeToken}}'
            AGENT_GROUP='{{safeGroup}}'
            CONFIG_DIR='{{AgentInstallLayout.LinuxConfigDir}}'
            CONFIG_PATH="${CONFIG_DIR}/{{AgentInstallLayout.ConfigFileName}}"
            BIN_PATH='{{AgentInstallLayout.LinuxBinaryPath}}'
            SERVICE_PATH='{{AgentInstallLayout.LinuxServicePath}}'

            BINARY_REPLACED=0
            BACKUP_DIR=''
            TMP_BIN=''
            TMP_CFG_TPL=''
            TMP_CFG_OUT=''
            RESTORING=0
            cleanup_install_temps() {
              local exit_code=$?
              if [[ -n "${TMP_BIN}" ]]; then
                rm -f "${TMP_BIN}"
              fi
              if [[ -n "${TMP_CFG_TPL}" ]]; then
                rm -f "${TMP_CFG_TPL}"
              fi
              if [[ -n "${TMP_CFG_OUT}" ]]; then
                rm -f "${TMP_CFG_OUT}"
              fi
              if [[ "${exit_code}" -ne 0 && "${BINARY_REPLACED}" == 1 && "${RESTORING}" == 0 && -n "${BACKUP_DIR}" ]]; then
                echo "ERROR: Install failed after binary swap (exit ${exit_code}); rolling back from ${BACKUP_DIR}." >&2
                RESTORING=1
                if (
                  if [[ -f "${BACKUP_DIR}/bin" ]]; then
                    cp -a "${BACKUP_DIR}/bin" "${BIN_PATH}.rollback" || exit 1
                    mv -f "${BIN_PATH}.rollback" "${BIN_PATH}" || exit 1
                  else
                    rm -f "${BIN_PATH}" || exit 1
                  fi
                  if [[ -f "${BACKUP_DIR}/config" ]]; then
                    cp -a "${BACKUP_DIR}/config" "${CONFIG_PATH}" || exit 1
                    chmod 0600 "${CONFIG_PATH}" || exit 1
                  else
                    rm -f "${CONFIG_PATH}" || exit 1
                  fi
                  if [[ -f "${BACKUP_DIR}/unit" ]]; then
                    cp -a "${BACKUP_DIR}/unit" "${SERVICE_PATH}" || exit 1
                  else
                    rm -f "${SERVICE_PATH}" || exit 1
                  fi
                  if command -v systemctl >/dev/null 2>&1; then
                    systemctl daemon-reload || exit 1
                  fi
                ); then
                  RESTORING=0
                fi
              fi
              if [[ -n "${BACKUP_DIR}" ]]; then
                if [[ "${RESTORING}" == 1 ]]; then
                  # A rollback step failed: the backups are the only copy of the previous install.
                  echo "ERROR: Rollback did not finish; the previous binary, config and unit are kept in ${BACKUP_DIR}." >&2
                else
                  rm -rf "${BACKUP_DIR}"
                fi
              fi
            }
            trap cleanup_install_temps EXIT

            install -d -m 0750 "${CONFIG_DIR}"
            TMP_CFG_TPL="$(mktemp "${CONFIG_DIR}/.appsettings.tpl.XXXXXX")"
            chmod 0600 "${TMP_CFG_TPL}"
            cat <<'__TUM_AGENT_CONFIG_EOF__' > "${TMP_CFG_TPL}"
            {{configJson}}
            __TUM_AGENT_CONFIG_EOF__
            if [[ -f "${CONFIG_PATH}" ]]; then
              TMP_CFG_OUT="$(mktemp "${CONFIG_DIR}/.appsettings.out.XXXXXX")"
              chmod 0600 "${TMP_CFG_OUT}"
            fi

            {{manifestDefault}}if [[ -n "${TUM_AGENT_BINARY_URL:-}" ]]; then
              if [[ -z "${TUM_AGENT_SHA256:-}" ]]; then
                echo "ERROR: TUM_AGENT_SHA256 is required when TUM_AGENT_BINARY_URL is set." >&2
                exit 1
              fi
              TMP_BIN="$(mktemp)"
              curl -fsSL --proto '=https' --tlsv1.2 "${TUM_AGENT_BINARY_URL}" -o "${TMP_BIN}"
              echo "${TUM_AGENT_SHA256}  ${TMP_BIN}" | sha256sum -c -
              BACKUP_DIR="$(mktemp -d)"
              chmod 0700 "${BACKUP_DIR}"
              if [[ -f "${BIN_PATH}" ]]; then
                cp -a "${BIN_PATH}" "${BACKUP_DIR}/bin"
              fi
              if [[ -f "${CONFIG_PATH}" ]]; then
                cp -a "${CONFIG_PATH}" "${BACKUP_DIR}/config"
              fi
              if [[ -f "${SERVICE_PATH}" ]]; then
                cp -a "${SERVICE_PATH}" "${BACKUP_DIR}/unit"
              fi
              install -m 0755 "${TMP_BIN}" "${BIN_PATH}"
              rm -f "${TMP_BIN}"
              TMP_BIN=''
              BINARY_REPLACED=1
            fi

            TMP_CFG_STAGE="${TMP_CFG_TPL}"
            if [[ -f "${CONFIG_PATH}" ]]; then
              if [[ -z "${TMP_CFG_OUT}" ]]; then
                TMP_CFG_OUT="$(mktemp "${CONFIG_DIR}/.appsettings.out.XXXXXX")"
                chmod 0600 "${TMP_CFG_OUT}"
              fi
              if [[ -x "${BIN_PATH}" ]] && "${BIN_PATH}" --merge-config "${CONFIG_PATH}" "${TMP_CFG_TPL}" "${TMP_CFG_OUT}" 2>/dev/null; then
                TMP_CFG_STAGE="${TMP_CFG_OUT}"
              else
                CONFIG_BACKUP="${CONFIG_PATH}.bak-$(date +%Y%m%d%H%M%S)"
                cp -a "${CONFIG_PATH}" "${CONFIG_BACKUP}"
                chmod 0600 "${CONFIG_BACKUP}"
                echo "WARNING: Could not merge existing ${CONFIG_PATH}; writing fresh template. Host-specific settings were not carried forward (backup saved to ${CONFIG_BACKUP})." >&2
              fi
            fi
            chmod 0600 "${TMP_CFG_STAGE}"
            mv -f "${TMP_CFG_STAGE}" "${CONFIG_PATH}"
            chmod 0600 "${CONFIG_PATH}"
            if [[ -n "${TMP_CFG_TPL}" ]]; then
              rm -f "${TMP_CFG_TPL}"
              TMP_CFG_TPL=''
            fi
            if [[ -n "${TMP_CFG_OUT}" ]]; then
              rm -f "${TMP_CFG_OUT}"
              TMP_CFG_OUT=''
            fi

            if command -v systemctl >/dev/null 2>&1 && [[ -x "${BIN_PATH}" ]]; then
              cat <<EOF > "${SERVICE_PATH}"
            [Unit]
            Description=TUM-OpenSIEM Endpoint Agent (${AGENT_GROUP})
            After=network-online.target
            Wants=network-online.target

            [Service]
            Type=simple
            ExecStart=${BIN_PATH} --config ${CONFIG_PATH}
            Restart=always
            RestartSec=5
            NoNewPrivileges=true

            [Install]
            WantedBy=multi-user.target
            EOF
              systemctl daemon-reload
              if [[ "${BINARY_REPLACED}" == 1 ]]; then
                # A new binary was installed: restart so an already-running service picks it up,
                # and roll back to the previous installation if the service does not stay active.
                RESTART_OK=0
                if systemctl enable {{AgentInstallLayout.LinuxServiceName}} && systemctl restart {{AgentInstallLayout.LinuxServiceName}}; then
                  sleep 2
                  for _ in 1 2 3; do
                    if systemctl is-active --quiet {{AgentInstallLayout.LinuxServiceName}}; then
                      RESTART_OK=1
                      break
                    fi
                    sleep 1
                  done
                fi
                if [[ "${RESTART_OK}" != 1 ]]; then
                  echo "ERROR: {{AgentInstallLayout.LinuxServiceName}} failed to become active after binary swap; rolling back." >&2
                  RESTORING=1
                  systemctl stop {{AgentInstallLayout.LinuxServiceName}} || true
                  if [[ -f "${BACKUP_DIR}/bin" ]]; then
                    cp -a "${BACKUP_DIR}/bin" "${BIN_PATH}.rollback"
                    mv -f "${BIN_PATH}.rollback" "${BIN_PATH}"
                  fi
                  if [[ -f "${BACKUP_DIR}/config" ]]; then
                    cp -a "${BACKUP_DIR}/config" "${CONFIG_PATH}"
                    chmod 0600 "${CONFIG_PATH}"
                  fi
                  if [[ -f "${BACKUP_DIR}/unit" ]]; then
                    cp -a "${BACKUP_DIR}/unit" "${SERVICE_PATH}"
                  fi
                  systemctl daemon-reload
                  if [[ -f "${BACKUP_DIR}/bin" ]]; then
                    systemctl restart {{AgentInstallLayout.LinuxServiceName}} || echo "WARNING: Failed to restart previous {{AgentInstallLayout.LinuxServiceName}} after rollback." >&2
                  fi
                  RESTORING=0
                  rm -rf "${BACKUP_DIR}"
                  BACKUP_DIR=''
                  echo "ERROR: Rollback complete; new agent binary did not stay active." >&2
                  exit 1
                fi
                rm -rf "${BACKUP_DIR}"
                BACKUP_DIR=''
              else
                # No download: leave a running agent alone, as before.
                systemctl enable --now {{AgentInstallLayout.LinuxServiceName}}
              fi
            fi

            if [[ -x "${BIN_PATH}" ]]; then
              "${BIN_PATH}" --config "${CONFIG_PATH}" --once
              echo "TUM-OpenSIEM agent '${AGENT_ID}' installed, registered, and verified."
            else
              # Read-only reachability check: a real heartbeat here would mark a half-installed agent Active.
              if curl -fsS --proto '=https' --tlsv1.2 "${SERVER_URL}/health" >/dev/null; then
                echo "DIAGNOSTIC: Config written to ${CONFIG_PATH}; server ${SERVER_URL} is reachable."
              else
                echo "DIAGNOSTIC: Config written to ${CONFIG_PATH}; server ${SERVER_URL} did not answer /health." >&2
              fi
              echo "ERROR: Agent binary not found at ${BIN_PATH}; systemd service was NOT installed." >&2
              echo "Recovery: Place {{AgentInstallLayout.LinuxBinaryName}} at ${BIN_PATH} and create/enable {{AgentInstallLayout.LinuxServiceUnitFileName}} using ${CONFIG_PATH}, or generate a new enrollment command with TUM_AGENT_BINARY_URL and TUM_AGENT_SHA256 set (bootstrap tokens are single-use)." >&2
              exit 1
            fi
            """.Replace("\r\n", "\n", StringComparison.Ordinal);
    }

    private static string RenderWindowsInstallScript(string serverUrl, string agentId, string agentToken, string agentGroup, AgentReleaseArtifact? artifact = null)
    {
        // Release-manifest default, used only when the operator did not set TUM_AGENT_BINARY_URL themselves.
        string manifestDefault = artifact == null ? "" : $$"""
            if (-not $BinaryUrl) {
                $BinaryUrl = '{{EscapeSingleQuotedPowerShell(artifact.Url)}}'
                $BinarySha256 = '{{artifact.Sha256}}'
            }

            """;
        string safeUrl = EscapeSingleQuotedPowerShell(serverUrl);
        string safeId = EscapeSingleQuotedPowerShell(agentId);
        string safeToken = EscapeSingleQuotedPowerShell(agentToken);
        string cleanGroup = SanitizeGroupForUnit(agentGroup);
        string safeGroup = EscapeSingleQuotedPowerShell(cleanGroup);
        string configJson = AotJson.Serialize(new BootstrapAgentConfig
        {
            ServerUrl = serverUrl,
            AgentId = agentId,
            AgentToken = agentToken,
            AgentGroup = cleanGroup,
            HeartbeatIntervalSeconds = 30
        }, JsonOptions);

        return $$"""
            $ErrorActionPreference = 'Stop'
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

            $ServerUrl = '{{safeUrl}}'
            $AgentId = '{{safeId}}'
            $AgentToken = '{{safeToken}}'
            $AgentGroup = '{{safeGroup}}'
            $ConfigDir = '{{AgentInstallLayout.WindowsConfigDir}}'
            $ConfigPath = Join-Path $ConfigDir '{{AgentInstallLayout.ConfigFileName}}'
            $BinDir = '{{AgentInstallLayout.WindowsBinDir}}'
            $BinPath = Join-Path $BinDir '{{AgentInstallLayout.WindowsBinaryName}}'

            # Script variables, not $env: (irm | iex runs in the caller's session, so a default written to $env
            # would look like an operator override to the next install in that window).
            $BinaryUrl = $env:TUM_AGENT_BINARY_URL
            $BinarySha256 = $env:TUM_AGENT_SHA256
            {{manifestDefault}}if ($BinaryUrl) {
                if (-not $BinarySha256) {
                    throw "TUM_AGENT_SHA256 is required when TUM_AGENT_BINARY_URL is set."
                }
                $CurrentUri = [Uri]$BinaryUrl
                for ($hop = 0; $hop -lt 5; $hop++) {
                    if ($CurrentUri.Scheme -ne 'https') {
                        throw "TUM_AGENT_BINARY_URL must use https (got '$($CurrentUri.Scheme)')."
                    }
                    $Req = [System.Net.HttpWebRequest]::Create($CurrentUri)
                    $Req.AllowAutoRedirect = $false
                    $Resp = [System.Net.HttpWebResponse]$Req.GetResponse()
                    $Code = [int]$Resp.StatusCode
                    if ($Code -ge 300 -and $Code -lt 400 -and $Resp.Headers['Location']) {
                        $NextUri = [Uri]::new($CurrentUri, $Resp.Headers['Location'])
                        $Resp.Close()
                        $CurrentUri = $NextUri
                        continue
                    }
                    $Resp.Close()
                    break
                }
                if ($CurrentUri.Scheme -ne 'https') {
                    throw "Redirected TUM_AGENT_BINARY_URL must use https."
                }
                New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
                $TmpBin = Join-Path $env:TEMP ("tum-siem-agent-" + [Guid]::NewGuid().ToString("N") + ".exe")
                Invoke-WebRequest -Uri $CurrentUri.AbsoluteUri -MaximumRedirection 0 -OutFile $TmpBin -UseBasicParsing
                $ActualHash = (Get-FileHash -Path $TmpBin -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($ActualHash -ne $BinarySha256.Trim().ToLowerInvariant()) {
                    Remove-Item -Force $TmpBin
                    throw "SHA-256 checksum mismatch for {{AgentInstallLayout.WindowsBinaryName}}"
                }
                # Windows cannot replace a running executable: stop the installed agent first (re-enrollment).
                Get-Process -Name '{{AgentInstallLayout.WindowsProcessName}}' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $BinPath } | ForEach-Object {
                    try { $_.Kill(); [void]$_.WaitForExit(10000) } catch { }
                }
                Move-Item -Force $TmpBin $BinPath
            }

            New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
            & icacls $ConfigDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)(F)" "Administrators:(OI)(CI)(F)" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls on $ConfigDir failed with exit code $LASTEXITCODE" }
            $ConfigContent = @'
            {{configJson}}
            '@
            $TmpTpl = Join-Path $ConfigDir ('.appsettings.tpl.' + [Guid]::NewGuid().ToString('N') + '.tmp')
            $TmpOut = Join-Path $ConfigDir ('.appsettings.out.' + [Guid]::NewGuid().ToString('N') + '.tmp')
            try {
                $BackupPath = $null
                if (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
                    $BackupPath = "$ConfigPath.bak-" + (Get-Date -Format 'yyyyMMddHHmmss')
                    New-Item -ItemType File -Path $BackupPath -Force -ErrorAction Stop | Out-Null
                    & icacls $BackupPath /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "icacls on $BackupPath failed with exit code $LASTEXITCODE" }
                    Copy-Item -Force -LiteralPath $ConfigPath -Destination $BackupPath -ErrorAction Stop
                }
                New-Item -ItemType File -Path $TmpTpl -Force -ErrorAction Stop | Out-Null
                & icacls $TmpTpl /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "icacls on $TmpTpl failed with exit code $LASTEXITCODE" }
                [System.IO.File]::WriteAllText($TmpTpl, $ConfigContent, (New-Object System.Text.UTF8Encoding($false)))
                $StagePath = $TmpTpl
                if ($null -ne $BackupPath) {
                    $MergeOk = $false
                    if (Test-Path -LiteralPath $BinPath -PathType Leaf) {
                        New-Item -ItemType File -Path $TmpOut -Force -ErrorAction Stop | Out-Null
                        & icacls $TmpOut /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
                        if ($LASTEXITCODE -ne 0) { throw "icacls on $TmpOut failed with exit code $LASTEXITCODE" }
                        $prevEap = $ErrorActionPreference
                        $ErrorActionPreference = 'Continue'
                        try {
                            & $BinPath --merge-config $ConfigPath $TmpTpl $TmpOut 2>&1 | Out-Null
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
                        [Console]::Error.WriteLine("WARNING: Could not merge existing $ConfigPath; writing fresh template. Host-specific settings were not carried forward (backup saved to $BackupPath).")
                    }
                }
                Move-Item -Force -LiteralPath $StagePath -Destination $ConfigPath -ErrorAction Stop
            } finally {
                if (Test-Path -LiteralPath $TmpTpl) { Remove-Item -Force -LiteralPath $TmpTpl -ErrorAction SilentlyContinue }
                if (Test-Path -LiteralPath $TmpOut) { Remove-Item -Force -LiteralPath $TmpOut -ErrorAction SilentlyContinue }
            }
            & icacls $ConfigPath /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls on $ConfigPath failed with exit code $LASTEXITCODE" }

            if (Test-Path $BinPath) {
                & $BinPath --config $ConfigPath --once
                if ($LASTEXITCODE -ne 0) {
                    throw "{{AgentInstallLayout.WindowsProcessName}} --once verification failed with exit code $LASTEXITCODE"
                }
                $TaskName = '{{AgentInstallLayout.WindowsTaskName}}'
                & schtasks /Create /F /SC ONSTART /RU SYSTEM /TN $TaskName /TR "`"$BinPath`" --config `"$ConfigPath`"" | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "schtasks /Create failed with exit code $LASTEXITCODE" }
                if (Get-Command Set-ScheduledTask -ErrorAction SilentlyContinue) {
                    Set-ScheduledTask -TaskName $TaskName -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 0)) | Out-Null
                }
                & schtasks /Run /TN $TaskName | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "schtasks /Run failed with exit code $LASTEXITCODE" }
                Write-Output "TUM-OpenSIEM agent '$AgentId' (group: $AgentGroup) installed, scheduled, and verified."
            } else {
                # Read-only reachability check: a real heartbeat here would mark a half-installed agent Active.
                try {
                    Invoke-WebRequest -UseBasicParsing -Method Get -Uri "$ServerUrl/health" | Out-Null
                    Write-Output "DIAGNOSTIC: Config written to $ConfigPath; server $ServerUrl is reachable."
                } catch {
                    Write-Warning "DIAGNOSTIC: Config written to $ConfigPath; server $ServerUrl did not answer /health."
                }
                throw "Agent binary not found at $BinPath; background task was NOT registered. Place {{AgentInstallLayout.WindowsBinaryName}} at $BinPath and register the task using $ConfigPath, or generate a new enrollment command with TUM_AGENT_BINARY_URL and TUM_AGENT_SHA256 set (bootstrap tokens are single-use)."
            }
            """;
    }
}
