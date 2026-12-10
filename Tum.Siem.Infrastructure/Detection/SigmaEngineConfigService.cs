// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Manages runtime Sigma logsource routing configuration (1-hop alias map and extra global-bucket products)
/// with PostgreSQL control-plane persistence (or atomic JSON fallback), boot-time hard-cap enforcement,
/// WORM audit logging, and atomic index snapshot swaps across all tenant engines.
/// </summary>
public sealed class SigmaEngineConfigService : ISigmaEngineConfigService
{
    public const string SettingKey = "sigma.engine.config";
    public const string FallbackFileName = "sigma_engine_config.json";
    public const string AuditEventUpdated = "SIGMA.ENGINE.CONFIG_UPDATED";
    public const string AuditEventImported = "SIGMA.ENGINE.CONFIG_IMPORTED";
    public const int SupportedSchemaVersion = 1;
    private const int MaxAuditSummaryItems = 12;

    private static readonly JsonSerializerOptions IndentedJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    internal sealed class PersistedSigmaEngineConfig
    {
        public int SchemaVersion { get; set; } = SupportedSchemaVersion;
        public Dictionary<string, string> LogsourceAliases { get; set; } = new();
        public List<string> GlobalBucketProducts { get; set; } = new();
        public DateTimeOffset? UpdatedAtUtc { get; set; }
        public string? UpdatedBy { get; set; }
    }

    private readonly ISigmaRuleEngine _sigmaEngine;
    private readonly IControlPlaneStore? _controlPlaneStore;
    private readonly ITamperProofLogStorage? _ledgerStorage;
    private readonly ILogger<SigmaEngineConfigService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly string _fallbackFilePath;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private bool _restored;
    private string _source = "defaults";
    private DateTimeOffset? _updatedAtUtc;
    private string? _updatedBy;

    public SigmaEngineConfigService(
        ISigmaRuleEngine sigmaEngine,
        IOptions<SiemServerOptions> siemOptions,
        ILogger<SigmaEngineConfigService>? logger = null,
        IControlPlaneStore? controlPlaneStore = null,
        ITamperProofLogStorage? ledgerStorage = null,
        TimeProvider? timeProvider = null)
    {
        _sigmaEngine = sigmaEngine ?? throw new ArgumentNullException(nameof(sigmaEngine));
        var opts = siemOptions?.Value ?? throw new ArgumentNullException(nameof(siemOptions));
        _logger = logger ?? NullLogger<SigmaEngineConfigService>.Instance;
        _controlPlaneStore = controlPlaneStore;
        _ledgerStorage = ledgerStorage;
        _timeProvider = timeProvider ?? TimeProvider.System;

        string storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);
        _fallbackFilePath = Path.Combine(storageDir, FallbackFileName);
    }

    /// <inheritdoc />
    public void RestorePersistedConfig()
    {
        _gate.Wait();
        try
        {
            TryRestoreCoreLocked(throwOnStoreError: false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private void TryRestoreCoreLocked(bool throwOnStoreError)
    {
        if (_restored)
        {
            return;
        }

        string? json;
        DateTimeOffset? storeUpdatedAt = null;
        string? storeUpdatedBy = null;

        if (_controlPlaneStore != null)
        {
            ControlPlaneSettingRecord? record;
            try
            {
                record = _controlPlaneStore.LoadSettingJson(SettingKey);
            }
            catch (ControlPlanePersistenceException ex) when (!throwOnStoreError)
            {
                _logger.LogWarning(
                    ex,
                    "Control-plane store unavailable while restoring Sigma engine config at startup; keeping validated boot defaults until store recovers.");
                return;
            }

            if (record == null || string.IsNullOrWhiteSpace(record.SettingValueJson))
            {
                _restored = true;
                return;
            }

            json = record.SettingValueJson;
            storeUpdatedAt = record.UpdatedAtUtc;
            storeUpdatedBy = record.UpdatedBy;
        }
        else
        {
            if (!File.Exists(_fallbackFilePath))
            {
                _restored = true;
                return;
            }

            json = File.ReadAllText(_fallbackFilePath, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(json))
            {
                _restored = true;
                return;
            }
        }

        PersistedSigmaEngineConfig? persisted;
        try
        {
            persisted = AotJson.Deserialize<PersistedSigmaEngineConfig>(json, IndentedJsonOptions);
        }
        catch (JsonException ex)
        {
            _logger.LogError(ex, "Persisted Sigma engine configuration could not be parsed; keeping validated boot defaults.");
            _restored = true;
            return;
        }

        if (persisted == null)
        {
            _restored = true;
            return;
        }

        if (persisted.SchemaVersion != SupportedSchemaVersion)
        {
            _logger.LogError(
                "Persisted Sigma engine configuration has unsupported schemaVersion={SchemaVersion}; keeping validated boot defaults.",
                persisted.SchemaVersion);
            _restored = true;
            return;
        }

        var limits = _sigmaEngine.GetLogsourceRoutingLimits();
        if (!SigmaLogsourceRoutingConfig.TryCreate(
                persisted.LogsourceAliases,
                persisted.GlobalBucketProducts,
                limits,
                out var validated,
                out string? error))
        {
            _logger.LogError(
                "Persisted Sigma engine configuration failed validation against current boot-time limits ({Error}); keeping validated boot defaults.",
                LogText.Sanitize(error));
            _restored = true;
            return;
        }

        _sigmaEngine.UpdateLogsourceRouting(validated!);
        _source = "persisted";
        _updatedAtUtc = persisted.UpdatedAtUtc ?? storeUpdatedAt;
        _updatedBy = persisted.UpdatedBy ?? storeUpdatedBy;
        _restored = true;

        _logger.LogInformation(
            "Restored persisted Sigma logsource routing config (aliases={AliasCount}, globalBucketProducts={GlobalCount}).",
            validated!.Aliases.Count,
            validated.GlobalBucketProducts.Count);
    }

    /// <inheritdoc />
    public SigmaEngineConfigResponse GetConfig()
    {
        _gate.Wait();
        try
        {
            TryRestoreCoreLocked(throwOnStoreError: true);
            return BuildResponseLocked();
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public SigmaEngineConfigExportDto ExportConfig()
    {
        _gate.Wait();
        try
        {
            TryRestoreCoreLocked(throwOnStoreError: true);
            var routing = _sigmaEngine.GetLogsourceRouting();
            return new SigmaEngineConfigExportDto
            {
                SchemaVersion = SupportedSchemaVersion,
                ExportedAtUtc = _timeProvider.GetUtcNow(),
                LogsourceAliases = new Dictionary<string, string>(routing.Aliases, StringComparer.Ordinal),
                GlobalBucketProducts = routing.GlobalBucketProducts.ToList()
            };
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public Task<SigmaEngineConfigUpdateResult> UpdateConfigAsync(
        UpdateSigmaEngineConfigRequest request,
        string actor,
        CancellationToken cancellationToken = default)
    {
        if (request == null)
        {
            throw new ArgumentException("Sigma engine configuration payload is required.", nameof(request));
        }

        if (request.LogsourceAliases == null && request.GlobalBucketProducts == null)
        {
            throw new ArgumentException("At least one of 'logsourceAliases' or 'globalBucketProducts' must be provided.", nameof(request));
        }

        return ApplyConfigChangeAsync(
            request.LogsourceAliases,
            request.GlobalBucketProducts,
            actor,
            AuditEventUpdated,
            "updated",
            cancellationToken);
    }

    /// <inheritdoc />
    public Task<SigmaEngineConfigUpdateResult> ImportConfigAsync(
        ImportSigmaEngineConfigRequest request,
        string actor,
        CancellationToken cancellationToken = default)
    {
        if (request == null)
        {
            throw new ArgumentException("Sigma engine configuration import payload is required.", nameof(request));
        }

        if (request.SchemaVersion.HasValue && request.SchemaVersion.Value != SupportedSchemaVersion)
        {
            throw new ArgumentException(
                $"Unsupported schemaVersion '{request.SchemaVersion.Value}'. Expected {SupportedSchemaVersion}.",
                nameof(request));
        }

        if (request.LogsourceAliases == null || request.GlobalBucketProducts == null)
        {
            throw new ArgumentException(
                "Import payload must explicitly include both 'logsourceAliases' and 'globalBucketProducts'.",
                nameof(request));
        }

        return ApplyConfigChangeAsync(
            request.LogsourceAliases,
            request.GlobalBucketProducts,
            actor,
            AuditEventImported,
            "imported",
            cancellationToken);
    }

    private async Task<SigmaEngineConfigUpdateResult> ApplyConfigChangeAsync(
        Dictionary<string, string>? requestedAliases,
        List<string>? requestedGlobalProducts,
        string actor,
        string auditEventName,
        string actionVerb,
        CancellationToken cancellationToken)
    {
        string safeActor = string.IsNullOrWhiteSpace(actor)
            ? "admin"
            : LogText.Sanitize(actor.Trim());
        if (safeActor.Length > 64)
        {
            safeActor = safeActor[..64];
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            TryRestoreCoreLocked(throwOnStoreError: true);
            var previousRouting = _sigmaEngine.GetLogsourceRouting();
            var limits = _sigmaEngine.GetLogsourceRoutingLimits();

            IEnumerable<KeyValuePair<string, string>> effectiveAliases = requestedAliases != null
                ? requestedAliases
                : previousRouting.Aliases;
            IEnumerable<string> effectiveGlobalProducts = requestedGlobalProducts != null
                ? requestedGlobalProducts
                : previousRouting.GlobalBucketProducts;

            if (!SigmaLogsourceRoutingConfig.TryCreate(
                    effectiveAliases,
                    effectiveGlobalProducts,
                    limits,
                    out var nextRouting,
                    out string? validationError))
            {
                throw new ArgumentException(validationError ?? "Invalid Sigma logsource routing configuration.");
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            string auditSummary = BuildAuditSummary(safeActor, actionVerb, previousRouting, nextRouting!);

            string? previousPersistedJson = TryReadRawPersistedLocked();
            DateTimeOffset? previousUpdatedAt = _updatedAtUtc;
            string? previousUpdatedBy = _updatedBy;

            var persisted = new PersistedSigmaEngineConfig
            {
                SchemaVersion = SupportedSchemaVersion,
                LogsourceAliases = new Dictionary<string, string>(nextRouting!.Aliases, StringComparer.Ordinal),
                GlobalBucketProducts = nextRouting.GlobalBucketProducts.ToList(),
                UpdatedAtUtc = now,
                UpdatedBy = safeActor
            };

            string serialized = AotJson.Serialize(persisted, IndentedJsonOptions);
            PersistRawLocked(serialized, safeActor, now);

            if (_ledgerStorage != null)
            {
                try
                {
                    await _ledgerStorage.AppendEntryAsync(new TumLogEntry
                    {
                        EventName = auditEventName,
                        StandardAction = auditEventName,
                        Category = LogCategory.AuditTrail,
                        Severity = "Warning",
                        UserId = safeActor,
                        PayloadSanitized = auditSummary,
                        TimestampUtc = now
                    }, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogError(ex, "Failed to append WORM audit entry '{EventName}'; aborting Sigma engine config change.", auditEventName);
                    TryRollbackPersistedLocked(previousPersistedJson, previousUpdatedBy, previousUpdatedAt);
                    throw new IOException($"Unable to record {auditEventName} WORM audit entry; configuration change aborted.", ex);
                }
            }

            _sigmaEngine.UpdateLogsourceRouting(nextRouting);
            _source = "persisted";
            _updatedAtUtc = now;
            _updatedBy = safeActor;
            _restored = true;

            _logger.LogInformation(
                "Sigma logsource routing config {Action} by {Actor} (aliases={AliasCount}, globalBucketProducts={GlobalCount}).",
                actionVerb,
                safeActor,
                nextRouting.Aliases.Count,
                nextRouting.GlobalBucketProducts.Count);

            return new SigmaEngineConfigUpdateResult
            {
                Config = BuildResponseLocked(),
                AuditSummary = auditSummary
            };
        }
        finally
        {
            _gate.Release();
        }
    }

    private SigmaEngineConfigResponse BuildResponseLocked()
    {
        var routing = _sigmaEngine.GetLogsourceRouting();
        var limits = _sigmaEngine.GetLogsourceRoutingLimits();

        return new SigmaEngineConfigResponse
        {
            LogsourceAliases = new Dictionary<string, string>(routing.Aliases, StringComparer.Ordinal),
            GlobalBucketProducts = routing.GlobalBucketProducts.ToList(),
            BuiltInGlobalBucketProducts = [SigmaLogsourceRoutingConfig.BuiltInGlobalProduct],
            Limits = new SigmaEngineConfigLimitsDto
            {
                MaxLogsourceAliases = limits.MaxAliases,
                MaxGlobalBucketProducts = limits.MaxGlobalBucketProducts,
                MaxLogsourceValueLength = limits.MaxValueLength
            },
            Source = _source,
            UpdatedAtUtc = _updatedAtUtc,
            UpdatedBy = _updatedBy
        };
    }

    private string? TryReadRawPersistedLocked()
    {
        try
        {
            if (_controlPlaneStore != null)
            {
                return _controlPlaneStore.LoadSettingJson(SettingKey)?.SettingValueJson;
            }

            return File.Exists(_fallbackFilePath) ? File.ReadAllText(_fallbackFilePath, Encoding.UTF8) : null;
        }
        catch
        {
            return null;
        }
    }

    private void PersistRawLocked(string json, string actor, DateTimeOffset updatedAtUtc)
    {
        if (_controlPlaneStore != null)
        {
            _controlPlaneStore.UpsertSettingJson(SettingKey, json, actor, updatedAtUtc);
            return;
        }

        string? dir = Path.GetDirectoryName(Path.GetFullPath(_fallbackFilePath));
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = _fallbackFilePath + ".tmp";
        File.WriteAllText(tempPath, json, Encoding.UTF8);
        File.Move(tempPath, _fallbackFilePath, overwrite: true);
    }

    private void TryRollbackPersistedLocked(string? previousJson, string? previousBy, DateTimeOffset? previousAt)
    {
        try
        {
            if (previousJson != null)
            {
                PersistRawLocked(previousJson, previousBy ?? "system", previousAt ?? _timeProvider.GetUtcNow());
            }
            else if (_controlPlaneStore == null && File.Exists(_fallbackFilePath))
            {
                File.Delete(_fallbackFilePath);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Best-effort rollback of persisted Sigma engine config failed after audit error.");
        }
    }

    private static string BuildAuditSummary(
        string actor,
        string actionVerb,
        SigmaLogsourceRoutingConfig oldConfig,
        SigmaLogsourceRoutingConfig newConfig)
    {
        var addedAliases = new List<string>();
        var changedAliases = new List<string>();
        var removedAliases = new List<string>();

        foreach (var kvp in newConfig.Aliases)
        {
            if (!oldConfig.Aliases.TryGetValue(kvp.Key, out string? oldTarget))
            {
                addedAliases.Add($"{kvp.Key}->{kvp.Value}");
            }
            else if (!string.Equals(oldTarget, kvp.Value, StringComparison.Ordinal))
            {
                changedAliases.Add($"{kvp.Key}:{oldTarget}->{kvp.Value}");
            }
        }

        foreach (var kvp in oldConfig.Aliases)
        {
            if (!newConfig.Aliases.ContainsKey(kvp.Key))
            {
                removedAliases.Add($"{kvp.Key}->{kvp.Value}");
            }
        }

        var oldGlobals = new HashSet<string>(oldConfig.GlobalBucketProducts, StringComparer.Ordinal);
        var newGlobals = new HashSet<string>(newConfig.GlobalBucketProducts, StringComparer.Ordinal);
        var addedGlobals = newConfig.GlobalBucketProducts.Where(g => !oldGlobals.Contains(g)).ToList();
        var removedGlobals = oldConfig.GlobalBucketProducts.Where(g => !newGlobals.Contains(g)).ToList();

        return $"Actor '{actor}' {actionVerb} Sigma logsource routing: " +
               $"aliases {oldConfig.Aliases.Count}->{newConfig.Aliases.Count} " +
               $"(added={FormatSample(addedAliases)}, changed={FormatSample(changedAliases)}, removed={FormatSample(removedAliases)}); " +
               $"globalBucketProducts {oldConfig.GlobalBucketProducts.Count}->{newConfig.GlobalBucketProducts.Count} " +
               $"(added={FormatSample(addedGlobals)}, removed={FormatSample(removedGlobals)}).";
    }

    private static string FormatSample(IReadOnlyList<string> items)
    {
        if (items.Count == 0)
        {
            return "[]";
        }

        if (items.Count <= MaxAuditSummaryItems)
        {
            return "[" + string.Join(", ", items) + "]";
        }

        return "[" + string.Join(", ", items.Take(MaxAuditSummaryItems)) + $", ... (+{items.Count - MaxAuditSummaryItems} more)]";
    }
}
