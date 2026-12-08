// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Persistence;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Identity;

/// <summary>
/// File-backed scoped read-only API key service (<c>tum_ro_*</c>) with SHA-256 constant-time verification.
/// </summary>
public sealed class ReadOnlyApiKeyService : IReadOnlyApiKeyService
{
    public const string KeyPrefix = "tum_ro_";
    private const string FileName = "readonly_api_keys.json";
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    internal sealed class PersistedApiKeyRecord
    {
        public string KeyId { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string DisplayPrefix { get; set; } = string.Empty;
        public string KeyHashHex { get; set; } = string.Empty;
        public List<string> Scopes { get; set; } = new();
        public string CreatedBy { get; set; } = string.Empty;
        public string TenantId { get; set; } = TenantIds.Default;
        public DateTimeOffset CreatedAtUtc { get; set; }
        public DateTimeOffset? ExpiresAtUtc { get; set; }
        public DateTimeOffset? LastUsedAtUtc { get; set; }
        public bool Revoked { get; set; }
    }

    private readonly string _filePath;
    private readonly ILogger<ReadOnlyApiKeyService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly object _lock = new();
    private readonly List<PersistedApiKeyRecord> _records = new();
    private bool _loadFailed;

    public ReadOnlyApiKeyService(
        IOptions<SiemServerOptions> options,
        ILogger<ReadOnlyApiKeyService>? logger = null,
        TimeProvider? timeProvider = null)
    {
        var opts = options?.Value ?? new SiemServerOptions();
        string storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);
        _filePath = Path.Combine(storageDir, FileName);
        _logger = logger ?? NullLogger<ReadOnlyApiKeyService>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
        LoadNoLock();
    }

    public IReadOnlyList<ReadOnlyApiKeyDto> ListKeys(string? tenantId = null)
    {
        string? normalizedTenant = string.IsNullOrWhiteSpace(tenantId) ? null : TenantIds.Normalize(tenantId);
        lock (_lock)
        {
            return _records
                .Where(r => normalizedTenant == null || string.Equals(TenantIds.Normalize(r.TenantId), normalizedTenant, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(r => r.CreatedAtUtc)
                .Select(ToDto)
                .ToList();
        }
    }

    public CreateReadOnlyApiKeyResponse CreateKey(CreateReadOnlyApiKeyRequest request, string createdBy, string tenantId)
    {
        ArgumentNullException.ThrowIfNull(request);
        string name = (request.Name ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(name) || name.Length > 100)
        {
            throw new ArgumentException("API key name must be between 1 and 100 characters.", nameof(request));
        }

        List<string> validatedScopes = ValidateReadOnlyScopes(request.Scopes);
        if (request.ExpiresInDays.HasValue && (request.ExpiresInDays.Value < 1 || request.ExpiresInDays.Value > 3650))
        {
            throw new ArgumentException("ExpiresInDays must be between 1 and 3650.", nameof(request));
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        string keyId = $"rokey-{Guid.NewGuid():N}"[..18];
        string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        string plaintextKey = $"{KeyPrefix}{secret}";
        string hashHex = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(plaintextKey))).ToLowerInvariant();

        var record = new PersistedApiKeyRecord
        {
            KeyId = keyId,
            Name = name,
            DisplayPrefix = $"{KeyPrefix}{secret[..8]}...",
            KeyHashHex = hashHex,
            Scopes = validatedScopes,
            CreatedBy = string.IsNullOrWhiteSpace(createdBy) ? "system" : createdBy.Trim(),
            TenantId = TenantIds.Normalize(tenantId),
            CreatedAtUtc = now,
            ExpiresAtUtc = request.ExpiresInDays.HasValue ? now.AddDays(request.ExpiresInDays.Value) : null,
            Revoked = false
        };

        lock (_lock)
        {
            EnsureLoadedOrThrowNoLock();
            _records.Add(record);
            SaveAtomicNoLock();
        }

        _logger.LogInformation("Created read-only telemetry API key '{KeyId}' with {ScopeCount} scope(s).",
            keyId, validatedScopes.Count);

        return new CreateReadOnlyApiKeyResponse
        {
            Key = ToDto(record),
            PlaintextKey = plaintextKey
        };
    }

    public bool RevokeKey(string keyId, string? tenantId = null)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return false;
        }

        string? normalizedTenant = string.IsNullOrWhiteSpace(tenantId) ? null : TenantIds.Normalize(tenantId);
        lock (_lock)
        {
            EnsureLoadedOrThrowNoLock();
            var match = _records.FirstOrDefault(r =>
                string.Equals(r.KeyId, keyId.Trim(), StringComparison.OrdinalIgnoreCase) &&
                (normalizedTenant == null || string.Equals(TenantIds.Normalize(r.TenantId), normalizedTenant, StringComparison.OrdinalIgnoreCase)));

            if (match == null)
            {
                return false;
            }

            if (match.Revoked)
            {
                // Idempotent: a retry after a revoke whose response was lost must not report "not found".
                return true;
            }

            bool previousRevoked = match.Revoked;
            match.Revoked = true;
            try
            {
                SaveAtomicNoLock();
            }
            catch
            {
                match.Revoked = previousRevoked;
                throw;
            }
            return true;
        }
    }

    public ReadOnlyApiKeyPrincipal? ValidateKey(string? rawKey)
    {
        if (string.IsNullOrWhiteSpace(rawKey))
        {
            return null;
        }

        string trimmed = rawKey.Trim();
        if (!trimmed.StartsWith(KeyPrefix, StringComparison.Ordinal))
        {
            return null;
        }

        byte[] providedHash = SHA256.HashData(Encoding.UTF8.GetBytes(trimmed));
        DateTimeOffset now = _timeProvider.GetUtcNow();

        lock (_lock)
        {
            PersistedApiKeyRecord? matched = null;
            foreach (var r in _records)
            {
                byte[] storedHash;
                try
                {
                    storedHash = Convert.FromHexString(r.KeyHashHex);
                }
                catch (FormatException)
                {
                    continue;
                }

                if (storedHash.Length == providedHash.Length &&
                    CryptographicOperations.FixedTimeEquals(providedHash, storedHash))
                {
                    matched = r;
                }
            }

            if (matched == null || matched.Revoked || (matched.ExpiresAtUtc.HasValue && matched.ExpiresAtUtc.Value < now))
            {
                return null;
            }

            matched.LastUsedAtUtc = now;
            try
            {
                SaveAtomicNoLock();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Best-effort LastUsedAtUtc persistence failed for key '{KeyId}'.", LogText.Sanitize(matched.KeyId));
            }

            return new ReadOnlyApiKeyPrincipal
            {
                KeyId = matched.KeyId,
                Name = matched.Name,
                Scopes = matched.Scopes.AsReadOnly(),
                TenantId = TenantIds.Normalize(matched.TenantId)
            };
        }
    }

    private static List<string> ValidateReadOnlyScopes(IReadOnlyList<string>? requested)
    {
        if (requested == null || requested.Count == 0)
        {
            return ReadOnlyTelemetryScopes.DefaultScopes.ToList();
        }

        var result = new List<string>();
        foreach (string raw in requested)
        {
            string trimmed = (raw ?? string.Empty).Trim();
            string? canonical = ReadOnlyTelemetryScopes.AllowedScopes.FirstOrDefault(s =>
                string.Equals(s, trimmed, StringComparison.OrdinalIgnoreCase));
            if (canonical == null)
            {
                throw new ArgumentException(
                    $"Scope '{trimmed}' is not permitted on read-only telemetry API keys. Allowed: {string.Join(", ", ReadOnlyTelemetryScopes.AllowedScopes)}.");
            }

            if (!result.Contains(canonical, StringComparer.OrdinalIgnoreCase))
            {
                result.Add(canonical);
            }
        }

        return result;
    }

    private static ReadOnlyApiKeyDto ToDto(PersistedApiKeyRecord r) => new()
    {
        KeyId = r.KeyId,
        Name = r.Name,
        KeyPrefix = r.DisplayPrefix,
        Scopes = r.Scopes.AsReadOnly(),
        CreatedBy = r.CreatedBy,
        TenantId = TenantIds.Normalize(r.TenantId),
        CreatedAtUtc = r.CreatedAtUtc,
        ExpiresAtUtc = r.ExpiresAtUtc,
        LastUsedAtUtc = r.LastUsedAtUtc,
        Revoked = r.Revoked
    };

    private void LoadNoLock() =>
        _loadFailed = !JsonFileStoreHelper.TryLoadList(
            _filePath,
            json => AotJson.Deserialize<List<PersistedApiKeyRecord>>(json, JsonOptions),
            _records,
            _logger);

    private void EnsureLoadedOrThrowNoLock()
    {
        if (_loadFailed)
        {
            LoadNoLock();
            if (_loadFailed)
            {
                throw new InvalidOperationException("Read-only API key store could not be loaded; refusing to overwrite existing keys.");
            }
        }
    }

    private void SaveAtomicNoLock()
    {
        EnsureLoadedOrThrowNoLock();
        JsonFileStoreHelper.SaveAtomic(
            _filePath,
            _records,
            records => AotJson.Serialize(records, JsonOptions));
    }
}
