// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Persistence;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// File-backed per-user personal view preset store (filters, columns, and graph mode).
/// </summary>
public sealed class PersonalViewPresetService : IPersonalViewPresetService
{
    private const string FileName = "personal_view_presets.json";
    private const int MaxPresetsPerUser = 25;

    private static readonly HashSet<string> AllowedViewTypes =
        new(StringComparer.OrdinalIgnoreCase) { "explorer", "attack-graph" };

    private static readonly HashSet<string> AllowedGraphModes =
        new(StringComparer.OrdinalIgnoreCase) { "kill-chain", "radial", "threat-map" };

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    internal sealed class PersistedPresetRecord
    {
        public string PresetId { get; set; } = string.Empty;
        public string? OwnerKey { get; set; }
        public string Username { get; set; } = string.Empty;
        public string TenantId { get; set; } = TenantIds.Default;
        public string Name { get; set; } = string.Empty;
        public string ViewType { get; set; } = "explorer";
        public string Query { get; set; } = "*";
        public string TimeRange { get; set; } = "24h";
        public List<string> Columns { get; set; } = new();
        public string GraphMode { get; set; } = "kill-chain";
        public DateTimeOffset UpdatedAtUtc { get; set; }
    }

    private readonly string _filePath;
    private readonly ILogger<PersonalViewPresetService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly object _lock = new();
    private readonly List<PersistedPresetRecord> _records = new();
    private bool _loadFailed;

    public PersonalViewPresetService(
        IOptions<SiemServerOptions> options,
        ILogger<PersonalViewPresetService>? logger = null,
        TimeProvider? timeProvider = null)
    {
        var opts = options?.Value ?? new SiemServerOptions();
        string storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);
        _filePath = Path.Combine(storageDir, FileName);
        _logger = logger ?? NullLogger<PersonalViewPresetService>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
        LoadNoLock();
    }

    public IReadOnlyList<PersonalViewPresetDto> ListPresets(string username, string tenantId, string? ownerKey = null)
    {
        string user = NormalizeUser(username);
        string tenant = TenantIds.Normalize(tenantId);
        lock (_lock)
        {
            return _records
                .Where(r => MatchesOwner(r, user, tenant, ownerKey))
                .OrderByDescending(r => r.UpdatedAtUtc)
                .Select(ToDto)
                .ToList();
        }
    }

    public PersonalViewPresetDto SavePreset(string username, string tenantId, SavePersonalViewPresetRequest request, string? ownerKey = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        string user = NormalizeUser(username);
        string tenant = TenantIds.Normalize(tenantId);
        string name = (request.Name ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(name) || name.Length > 80)
        {
            throw new ArgumentException("Preset name must be between 1 and 80 characters.", nameof(request));
        }

        string viewType = !string.IsNullOrWhiteSpace(request.ViewType) && AllowedViewTypes.Contains(request.ViewType.Trim())
            ? request.ViewType.Trim().ToLowerInvariant()
            : "explorer";

        string graphMode = !string.IsNullOrWhiteSpace(request.GraphMode) && AllowedGraphModes.Contains(request.GraphMode.Trim())
            ? request.GraphMode.Trim().ToLowerInvariant()
            : "kill-chain";

        List<string> columns = (request.Columns ?? Array.Empty<string>())
            .Select(c => (c ?? string.Empty).Trim())
            .Where(c => !string.IsNullOrWhiteSpace(c) && c.Length <= 40)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(16)
            .ToList();

        DateTimeOffset now = _timeProvider.GetUtcNow();

        lock (_lock)
        {
            EnsureLoadedOrThrowNoLock();
            PersistedPresetRecord? existing = !string.IsNullOrWhiteSpace(request.PresetId)
                ? _records.FirstOrDefault(r =>
                    string.Equals(r.PresetId, request.PresetId.Trim(), StringComparison.OrdinalIgnoreCase) &&
                    MatchesOwner(r, user, tenant, ownerKey))
                : null;

            bool addedNew = existing == null;
            if (existing == null)
            {
                int userCount = _records.Count(r => MatchesOwner(r, user, tenant, ownerKey));
                if (userCount >= MaxPresetsPerUser)
                {
                    throw new ArgumentException($"Maximum of {MaxPresetsPerUser} personal view presets reached.");
                }

                existing = new PersistedPresetRecord
                {
                    PresetId = $"preset-{Guid.NewGuid():N}"[..19],
                    OwnerKey = ownerKey,
                    Username = user,
                    TenantId = tenant
                };
                _records.Add(existing);
            }
            else if (string.IsNullOrEmpty(existing.OwnerKey) && !string.IsNullOrEmpty(ownerKey))
            {
                existing.OwnerKey = ownerKey;
            }

            // Keep the previous values so a failed save leaves memory matching the file (as DeletePreset does).
            var (oldName, oldViewType, oldQuery, oldTimeRange, oldColumns, oldGraphMode, oldUpdatedAt) =
                (existing.Name, existing.ViewType, existing.Query, existing.TimeRange, existing.Columns, existing.GraphMode, existing.UpdatedAtUtc);

            existing.Name = name;
            existing.ViewType = viewType;
            existing.Query = string.IsNullOrWhiteSpace(request.Query) ? "*" : request.Query.Trim();
            existing.TimeRange = string.IsNullOrWhiteSpace(request.TimeRange) ? "24h" : request.TimeRange.Trim();
            existing.Columns = columns;
            existing.GraphMode = graphMode;
            existing.UpdatedAtUtc = now;

            try
            {
                SaveAtomicNoLock();
            }
            catch
            {
                if (addedNew)
                {
                    _records.Remove(existing);
                }
                else
                {
                    (existing.Name, existing.ViewType, existing.Query, existing.TimeRange, existing.Columns, existing.GraphMode, existing.UpdatedAtUtc) =
                        (oldName, oldViewType, oldQuery, oldTimeRange, oldColumns, oldGraphMode, oldUpdatedAt);
                }

                throw;
            }

            return ToDto(existing);
        }
    }

    public bool DeletePreset(string username, string tenantId, string presetId, string? ownerKey = null)
    {
        if (string.IsNullOrWhiteSpace(presetId))
        {
            return false;
        }

        string user = NormalizeUser(username);
        string tenant = TenantIds.Normalize(tenantId);
        lock (_lock)
        {
            var removedItems = _records.Where(r =>
                string.Equals(r.PresetId, presetId.Trim(), StringComparison.OrdinalIgnoreCase) &&
                MatchesOwner(r, user, tenant, ownerKey)).ToList();
            if (removedItems.Count > 0)
            {
                foreach (var item in removedItems)
                {
                    _records.Remove(item);
                }

                try
                {
                    SaveAtomicNoLock();
                }
                catch
                {
                    _records.AddRange(removedItems);
                    throw;
                }
                return true;
            }
            return false;
        }
    }

    private static bool MatchesOwner(PersistedPresetRecord record, string user, string tenant, string? ownerKey)
    {
        if (!string.Equals(TenantIds.Normalize(record.TenantId), tenant, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(ownerKey))
        {
            if (!string.IsNullOrEmpty(record.OwnerKey))
            {
                return string.Equals(record.OwnerKey, ownerKey, StringComparison.Ordinal);
            }

            // Legacy records without OwnerKey belong only to local accounts of that username, never federated callers.
            bool isLocalCaller = ownerKey.StartsWith("local:", StringComparison.Ordinal) ||
                                 ownerKey.StartsWith("local-name:", StringComparison.Ordinal);
            return isLocalCaller && string.Equals(record.Username, user, StringComparison.OrdinalIgnoreCase);
        }

        return string.IsNullOrEmpty(record.OwnerKey) &&
               string.Equals(record.Username, user, StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeUser(string username) =>
        string.IsNullOrWhiteSpace(username) ? "anonymous" : username.Trim();

    private static PersonalViewPresetDto ToDto(PersistedPresetRecord r) => new()
    {
        PresetId = r.PresetId,
        Name = r.Name,
        ViewType = r.ViewType,
        Query = r.Query,
        TimeRange = r.TimeRange,
        Columns = r.Columns.AsReadOnly(),
        GraphMode = r.GraphMode,
        UpdatedAtUtc = r.UpdatedAtUtc
    };

    private void LoadNoLock() =>
        _loadFailed = !JsonFileStoreHelper.TryLoadList(
            _filePath,
            json => AotJson.Deserialize<List<PersistedPresetRecord>>(json, JsonOptions),
            _records,
            _logger);

    private void EnsureLoadedOrThrowNoLock()
    {
        if (_loadFailed)
        {
            LoadNoLock();
            if (_loadFailed)
            {
                throw new InvalidOperationException("Personal view presets store could not be loaded; refusing to overwrite existing presets.");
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
