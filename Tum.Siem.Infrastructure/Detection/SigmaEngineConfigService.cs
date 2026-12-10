// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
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
/// two-phase audited commits to the WORM ledger, multi-replica revision sync, startup outage recovery,
/// and atomic index snapshot swaps across all tenant engines.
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

    internal sealed class PendingSigmaEngineConfigEdit
    {
        public string ChangeId { get; set; } = string.Empty;
        public string AuditEventName { get; set; } = string.Empty;
        public string? Mode { get; set; }
        public bool? ForceAuditLinear { get; set; }
        public int? HybridLinearThreshold { get; set; }
        public int? GlobalBucketWarningThreshold { get; set; }
        public Dictionary<string, string> LogsourceAliases { get; set; } = new();
        public List<string> GlobalBucketProducts { get; set; } = new();
        public DateTimeOffset UpdatedAtUtc { get; set; }
        public string? UpdatedBy { get; set; }
    }

    internal sealed class PersistedSigmaEngineConfig
    {
        public int? SchemaVersion { get; set; }
        public bool? HasCommittedConfig { get; set; }
        public long Revision { get; set; }
        public string? Mode { get; set; }
        public bool? ForceAuditLinear { get; set; }
        public int? HybridLinearThreshold { get; set; }
        public int? GlobalBucketWarningThreshold { get; set; }
        public Dictionary<string, string> LogsourceAliases { get; set; } = new();
        public List<string> GlobalBucketProducts { get; set; } = new();
        public DateTimeOffset? UpdatedAtUtc { get; set; }
        public string? UpdatedBy { get; set; }

        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public PendingSigmaEngineConfigEdit? PendingEdit { get; set; }
    }

    private readonly ISigmaRuleEngine _sigmaEngine;
    private readonly IControlPlaneStore? _controlPlaneStore;
    private readonly ITamperProofLogStorage? _ledgerStorage;
    private readonly ILogger<SigmaEngineConfigService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly string _fallbackFilePath;
    private readonly SigmaLogsourceRoutingConfig _bootDefaults;
    private readonly SigmaEngineRuntimeMode _bootRuntimeMode;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private bool _restored;
    private volatile bool _pendingStartupRestore;
    private bool _hasCommittedConfig;
    private long _lastAppliedRevision;
    private string? _lastAppliedRawJson;
    private DateTimeOffset? _lastAppliedUpdatedAtUtc;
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
        _bootDefaults = _sigmaEngine.GetLogsourceRouting();
        _bootRuntimeMode = _sigmaEngine.GetEvaluationSettings();

        string storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);
        _fallbackFilePath = Path.Combine(storageDir, FallbackFileName);
    }

    /// <summary>
    /// Indicates whether a shared control-plane store is configured (multi-replica sync eligible).
    /// </summary>
    internal bool HasSharedControlPlaneStore => _controlPlaneStore != null;

    /// <summary>
    /// Indicates whether startup restore failed due to a store or file I/O outage and is awaiting recovery.
    /// </summary>
    public bool IsStartupRestorePending => _pendingStartupRestore;

    /// <inheritdoc />
    public void RestorePersistedConfig()
    {
        _gate.Wait();
        try
        {
            SyncFromStoreLocked(throwOnStoreError: false, allowCorrelationReplay: false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Checks the backing store for a newer committed configuration revision (multi-replica sync) or
    /// completes a deferred startup restore after a store/file outage. Returns <c>true</c> when the live
    /// engine routing was updated.
    /// </summary>
    public bool TrySyncFromStore(bool replayCorrelationsIfPending = true)
    {
        _gate.Wait();
        try
        {
            return SyncFromStoreLocked(throwOnStoreError: false, allowCorrelationReplay: replayCorrelationsIfPending);
        }
        finally
        {
            _gate.Release();
        }
    }

    private bool SyncFromStoreLocked(bool throwOnStoreError, bool allowCorrelationReplay)
    {
        // In single-node file mode, once restored we do not re-read disk on every request.
        if (_controlPlaneStore == null && _restored)
        {
            return false;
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
                if (!_restored)
                {
                    _pendingStartupRestore = true;
                }

                _logger.LogWarning(
                    ex,
                    "Control-plane store unavailable while syncing Sigma engine config; keeping active routing until store recovers.");
                return false;
            }

            if (_restored &&
                string.Equals(record?.SettingValueJson, _lastAppliedRawJson, StringComparison.Ordinal) &&
                record?.UpdatedAtUtc == _lastAppliedUpdatedAtUtc)
            {
                return false;
            }

            if (record == null || string.IsNullOrWhiteSpace(record.SettingValueJson))
            {
                bool reverted = false;
                if (_hasCommittedConfig || string.Equals(_source, "persisted", StringComparison.Ordinal))
                {
                    if (_sigmaEngine.SupportsLogsourceRoutingUpdates)
                    {
                        _sigmaEngine.UpdateEngineConfiguration(_bootDefaults, _bootRuntimeMode);
                        reverted = true;
                    }
                    _source = "defaults";
                    _updatedAtUtc = null;
                    _updatedBy = null;
                    _hasCommittedConfig = false;
                    _lastAppliedRevision = 0;
                }

                _lastAppliedRawJson = record?.SettingValueJson;
                _lastAppliedUpdatedAtUtc = record?.UpdatedAtUtc;
                _restored = true;
                _pendingStartupRestore = false;
                return reverted;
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
                _pendingStartupRestore = false;
                return false;
            }

            try
            {
                json = File.ReadAllText(_fallbackFilePath, Encoding.UTF8);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (!throwOnStoreError)
                {
                    if (!_restored)
                    {
                        _pendingStartupRestore = true;
                    }

                    _logger.LogError(ex, "Persisted Sigma engine configuration fallback file could not be read; keeping validated boot defaults.");
                    return false;
                }

                if (ex is IOException)
                {
                    throw;
                }

                throw new IOException("Persisted Sigma engine configuration fallback file could not be read.", ex);
            }

            if (string.IsNullOrWhiteSpace(json))
            {
                _restored = true;
                _pendingStartupRestore = false;
                return false;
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
            _lastAppliedRawJson = json;
            _lastAppliedUpdatedAtUtc = storeUpdatedAt;
            _restored = true;
            _pendingStartupRestore = false;
            return false;
        }

        if (persisted == null)
        {
            _lastAppliedRawJson = json;
            _lastAppliedUpdatedAtUtc = storeUpdatedAt;
            _restored = true;
            _pendingStartupRestore = false;
            return false;
        }

        if (persisted.SchemaVersion != SupportedSchemaVersion)
        {
            _logger.LogError(
                "Persisted Sigma engine configuration has missing or unsupported schemaVersion={SchemaVersion}; keeping validated boot defaults.",
                persisted.SchemaVersion);
            _lastAppliedRawJson = json;
            _lastAppliedUpdatedAtUtc = storeUpdatedAt;
            _restored = true;
            _pendingStartupRestore = false;
            return false;
        }

        if (persisted.PendingEdit != null)
        {
            _logger.LogWarning(
                "Detected interrupted uncommitted Sigma engine configuration edit (changeId={ChangeId}); ignoring unaudited pending state and retaining last committed configuration.",
                LogText.Sanitize(persisted.PendingEdit.ChangeId));
        }

        // Legacy v1 records without hasCommittedConfig are treated as committed; explicit false means
        // an interrupted/rolled-back first write with no committed configuration yet.
        bool recordHasCommitted = persisted.HasCommittedConfig ?? true;
        if (!recordHasCommitted)
        {
            bool reverted = false;
            if (_hasCommittedConfig || string.Equals(_source, "persisted", StringComparison.Ordinal))
            {
                if (_sigmaEngine.SupportsLogsourceRoutingUpdates)
                {
                    _sigmaEngine.UpdateEngineConfiguration(_bootDefaults, _bootRuntimeMode);
                    reverted = true;
                }
                _source = "defaults";
                _updatedAtUtc = null;
                _updatedBy = null;
                _hasCommittedConfig = false;
            }

            _lastAppliedRevision = persisted.Revision;
            _lastAppliedRawJson = json;
            _lastAppliedUpdatedAtUtc = storeUpdatedAt;
            _restored = true;
            _pendingStartupRestore = false;
            return reverted;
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
            _lastAppliedRawJson = json;
            _lastAppliedUpdatedAtUtc = storeUpdatedAt;
            _restored = true;
            _pendingStartupRestore = false;
            return false;
        }

        if (!TryResolveRuntimeMode(
                _bootRuntimeMode,
                persisted.Mode,
                persisted.ForceAuditLinear,
                persisted.HybridLinearThreshold,
                persisted.GlobalBucketWarningThreshold,
                out var validatedMode,
                out string? modeError))
        {
            _logger.LogError(
                "Persisted Sigma engine runtime mode failed validation ({Error}); keeping validated boot defaults.",
                LogText.Sanitize(modeError));
            _lastAppliedRawJson = json;
            _lastAppliedUpdatedAtUtc = storeUpdatedAt;
            _restored = true;
            _pendingStartupRestore = false;
            return false;
        }

        if (!_sigmaEngine.SupportsLogsourceRoutingUpdates)
        {
            _logger.LogError("Active Sigma rule engine does not support runtime logsource routing updates; keeping boot routing.");
            _lastAppliedRawJson = json;
            _lastAppliedUpdatedAtUtc = storeUpdatedAt;
            _restored = true;
            _pendingStartupRestore = false;
            return false;
        }

        bool wasStartupRestorePending = _pendingStartupRestore;
        if (!wasStartupRestorePending &&
            _hasCommittedConfig &&
            persisted.Revision == _lastAppliedRevision &&
            RoutingEquals(_sigmaEngine.GetLogsourceRouting(), validated!) &&
            _sigmaEngine.GetEvaluationSettings() == validatedMode)
        {
            _lastAppliedRawJson = json;
            _lastAppliedUpdatedAtUtc = storeUpdatedAt;
            _restored = true;
            return false;
        }

        _sigmaEngine.UpdateEngineConfiguration(validated!, validatedMode!);
        _source = "persisted";
        _hasCommittedConfig = true;
        _lastAppliedRevision = persisted.Revision;
        _updatedAtUtc = persisted.UpdatedAtUtc ?? storeUpdatedAt;
        _updatedBy = persisted.UpdatedBy ?? storeUpdatedBy;
        _lastAppliedRawJson = json;
        _lastAppliedUpdatedAtUtc = storeUpdatedAt;
        _restored = true;

        // Publish recovery completion only after the correlation windows are rebuilt: IsStartupRestorePending is
        // read without the gate, so clearing it before the replay would let callers observe "recovered" while the
        // windows still hold boot-routing state (and the replay's reset would then drop anything evaluated meanwhile).
        try
        {
            if (wasStartupRestorePending && allowCorrelationReplay && _ledgerStorage != null)
            {
                try
                {
                    int replayed = _sigmaEngine.WarmUpCorrelations(_ledgerStorage.ReadSealedEntries(), _timeProvider.GetUtcNow());
                    _logger.LogInformation(
                        "Recovered deferred startup Sigma logsource routing and rebuilt correlation windows from {ReplayedCount} sealed ledger entries.",
                        replayed);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Restored Sigma logsource routing after startup outage, but correlation re-warmup encountered an error.");
                }
            }
        }
        finally
        {
            _pendingStartupRestore = false;
        }

        _logger.LogInformation(
            "Restored persisted Sigma logsource routing config (revision={Revision}, aliases={AliasCount}, globalBucketProducts={GlobalCount}).",
            persisted.Revision,
            validated!.Aliases.Count,
            validated.GlobalBucketProducts.Count);
        return true;
    }

    /// <inheritdoc />
    public SigmaEngineConfigResponse GetConfig()
    {
        _gate.Wait();
        try
        {
            SyncFromStoreLocked(throwOnStoreError: true, allowCorrelationReplay: true);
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
            SyncFromStoreLocked(throwOnStoreError: true, allowCorrelationReplay: true);
            var routing = _sigmaEngine.GetLogsourceRouting();
            var runtimeMode = _sigmaEngine.GetEvaluationSettings();
            return new SigmaEngineConfigExportDto
            {
                SchemaVersion = SupportedSchemaVersion,
                ExportedAtUtc = _timeProvider.GetUtcNow(),
                Mode = runtimeMode.Mode.ToString(),
                ForceAuditLinear = runtimeMode.ForceAuditLinear,
                HybridLinearThreshold = runtimeMode.HybridLinearThreshold,
                GlobalBucketWarningThreshold = runtimeMode.GlobalBucketWarningThreshold,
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

        if (request.AddAlias != null &&
            (string.IsNullOrWhiteSpace(request.AddAlias.From) || string.IsNullOrWhiteSpace(request.AddAlias.To)))
        {
            throw new ArgumentException("addAlias requires non-empty 'from' and 'to' values.", nameof(request));
        }

        if (request.LogsourceAliases == null &&
            request.AddAlias == null &&
            request.GlobalBucketProducts == null &&
            request.Mode == null &&
            !request.ForceAuditLinear.HasValue &&
            !request.HybridLinearThreshold.HasValue &&
            !request.GlobalBucketWarningThreshold.HasValue)
        {
            throw new ArgumentException(
                "At least one of 'mode', 'forceAuditLinear', 'hybridLinearThreshold', 'globalBucketWarningThreshold', 'logsourceAliases', 'addAlias', or 'globalBucketProducts' must be provided.",
                nameof(request));
        }

        return ApplyConfigChangeAsync(
            request.Mode,
            request.ForceAuditLinear,
            request.HybridLinearThreshold,
            request.GlobalBucketWarningThreshold,
            request.LogsourceAliases,
            request.GlobalBucketProducts,
            actor,
            AuditEventUpdated,
            "updated",
            cancellationToken,
            request.AddAlias);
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
            request.Mode,
            request.ForceAuditLinear,
            request.HybridLinearThreshold,
            request.GlobalBucketWarningThreshold,
            request.LogsourceAliases,
            request.GlobalBucketProducts,
            actor,
            AuditEventImported,
            "imported",
            cancellationToken);
    }

    internal static bool TryResolveRuntimeMode(
        SigmaEngineRuntimeMode baseline,
        string? requestedMode,
        bool? requestedForceAuditLinear,
        int? requestedHybridThreshold,
        int? requestedGlobalBucketWarningThreshold,
        out SigmaEngineRuntimeMode? resolved,
        out string? error)
    {
        SigmaEvaluationMode nextMode = baseline.Mode;
        bool modeProvided = !string.IsNullOrWhiteSpace(requestedMode);
        if (requestedMode != null)
        {
            if (!SigmaEngineRuntimeMode.TryParseMode(requestedMode, out nextMode))
            {
                resolved = null;
                error = $"Invalid Sigma evaluation mode '{requestedMode}'. Supported modes: Hybrid, Indexed (LogsourceIndex), Linear, ForceAuditLinear.";
                return false;
            }
        }

        bool nextForceAudit;
        if (requestedForceAuditLinear.HasValue)
        {
            nextForceAudit = requestedForceAuditLinear.Value;
            if (!nextForceAudit && !modeProvided && nextMode == SigmaEvaluationMode.ForceAuditLinear)
            {
                nextMode = SigmaEvaluationMode.Hybrid;
            }
        }
        else if (modeProvided)
        {
            nextForceAudit = nextMode == SigmaEvaluationMode.ForceAuditLinear;
        }
        else
        {
            nextForceAudit = baseline.ForceAuditLinear;
        }

        int nextHybridThreshold = requestedHybridThreshold ?? baseline.HybridLinearThreshold;
        int nextWarningThreshold = requestedGlobalBucketWarningThreshold ?? baseline.GlobalBucketWarningThreshold;

        return SigmaEngineRuntimeMode.TryCreate(
            nextMode,
            nextForceAudit,
            nextHybridThreshold,
            nextWarningThreshold,
            out resolved,
            out error);
    }

    private async Task<SigmaEngineConfigUpdateResult> ApplyConfigChangeAsync(
        string? requestedMode,
        bool? requestedForceAuditLinear,
        int? requestedHybridLinearThreshold,
        int? requestedGlobalBucketWarningThreshold,
        Dictionary<string, string>? requestedAliases,
        List<string>? requestedGlobalProducts,
        string actor,
        string auditEventName,
        string actionVerb,
        CancellationToken cancellationToken,
        SigmaAliasPatchDto? addedAlias = null)
    {
        if (!_sigmaEngine.SupportsLogsourceRoutingUpdates)
        {
            throw new NotSupportedException("The active Sigma rule engine does not support runtime logsource routing updates.");
        }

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
            SyncFromStoreLocked(throwOnStoreError: true, allowCorrelationReplay: true);
            var previousRouting = _sigmaEngine.GetLogsourceRouting();
            var previousMode = _sigmaEngine.GetEvaluationSettings();
            var limits = _sigmaEngine.GetLogsourceRoutingLimits();

            IEnumerable<KeyValuePair<string, string>> effectiveAliases = requestedAliases != null
                ? requestedAliases
                : previousRouting.Aliases;
            if (addedAlias != null)
            {
                // Merged here, under the gate and after the store sync, so an alias another administrator saved
                // since this caller last read the map is kept. Same key normalization as routing validation (and
                // the dry-run preview), so a padded or differently cased key replaces its existing entry.
                var merged = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (var (from, to) in effectiveAliases)
                {
                    string key = (from ?? string.Empty).Trim().ToLowerInvariant();
                    if (!merged.TryAdd(key, to))
                    {
                        throw new ArgumentException($"Duplicate alias key after lowercase normalization: '{key}'.");
                    }
                }

                merged[addedAlias.From.Trim().ToLowerInvariant()] = addedAlias.To;
                effectiveAliases = merged;
            }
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

            if (!TryResolveRuntimeMode(
                    previousMode,
                    requestedMode,
                    requestedForceAuditLinear,
                    requestedHybridLinearThreshold,
                    requestedGlobalBucketWarningThreshold,
                    out var nextMode,
                    out string? modeError))
            {
                throw new ArgumentException(modeError ?? "Invalid Sigma evaluation mode configuration.");
            }

            // Read exact current persisted state fail-closed BEFORE any upsert so rollback never loses a prior row.
            string? previousPersistedJson = ReadRawPersistedLocked();
            DateTimeOffset? previousUpdatedAt = _updatedAtUtc;
            string? previousUpdatedBy = _updatedBy;
            bool previousHadCommitted = _hasCommittedConfig;
            long nextRevision = _lastAppliedRevision + 1;

            DateTimeOffset now = _timeProvider.GetUtcNow();
            string auditSummary = BuildAuditSummary(safeActor, actionVerb, previousRouting, nextRouting!, previousMode, nextMode!);

            var committedRecord = new PersistedSigmaEngineConfig
            {
                SchemaVersion = SupportedSchemaVersion,
                HasCommittedConfig = true,
                Revision = nextRevision,
                Mode = nextMode!.Mode.ToString(),
                ForceAuditLinear = nextMode.ForceAuditLinear,
                HybridLinearThreshold = nextMode.HybridLinearThreshold,
                GlobalBucketWarningThreshold = nextMode.GlobalBucketWarningThreshold,
                LogsourceAliases = new Dictionary<string, string>(nextRouting!.Aliases, StringComparer.Ordinal),
                GlobalBucketProducts = nextRouting.GlobalBucketProducts.ToList(),
                UpdatedAtUtc = now,
                UpdatedBy = safeActor,
                PendingEdit = null
            };
            string committedSerialized = AotJson.Serialize(committedRecord, IndentedJsonOptions);

            if (_ledgerStorage != null)
            {
                // Phase 1: Stage pending edit while keeping the last committed value intact in the stored record.
                // If the process stops before WORM audit completes, startup ignores PendingEdit and keeps committed state.
                var stagedRecord = new PersistedSigmaEngineConfig
                {
                    SchemaVersion = SupportedSchemaVersion,
                    HasCommittedConfig = previousHadCommitted,
                    Revision = _lastAppliedRevision,
                    Mode = previousHadCommitted ? previousMode.Mode.ToString() : null,
                    ForceAuditLinear = previousHadCommitted ? previousMode.ForceAuditLinear : null,
                    HybridLinearThreshold = previousHadCommitted ? previousMode.HybridLinearThreshold : null,
                    GlobalBucketWarningThreshold = previousHadCommitted ? previousMode.GlobalBucketWarningThreshold : null,
                    LogsourceAliases = previousHadCommitted
                        ? new Dictionary<string, string>(previousRouting.Aliases, StringComparer.Ordinal)
                        : new Dictionary<string, string>(StringComparer.Ordinal),
                    GlobalBucketProducts = previousHadCommitted
                        ? previousRouting.GlobalBucketProducts.ToList()
                        : new List<string>(),
                    UpdatedAtUtc = previousHadCommitted ? previousUpdatedAt : null,
                    UpdatedBy = previousHadCommitted ? previousUpdatedBy : null,
                    PendingEdit = new PendingSigmaEngineConfigEdit
                    {
                        ChangeId = Guid.NewGuid().ToString("N"),
                        AuditEventName = auditEventName,
                        Mode = nextMode.Mode.ToString(),
                        ForceAuditLinear = nextMode.ForceAuditLinear,
                        HybridLinearThreshold = nextMode.HybridLinearThreshold,
                        GlobalBucketWarningThreshold = nextMode.GlobalBucketWarningThreshold,
                        LogsourceAliases = new Dictionary<string, string>(nextRouting.Aliases, StringComparer.Ordinal),
                        GlobalBucketProducts = nextRouting.GlobalBucketProducts.ToList(),
                        UpdatedAtUtc = now,
                        UpdatedBy = safeActor
                    }
                };
                string stagedSerialized = AotJson.Serialize(stagedRecord, IndentedJsonOptions);
                PersistRawLocked(stagedSerialized, previousUpdatedBy ?? safeActor, previousUpdatedAt ?? now);

                // Phase 2: Seal WORM audit entry. If canceled before the ledger accepts the append (OperationCanceledException),
                // roll back synchronously without the canceled token and rethrow cancellation. If the ledger accepts the append
                // and completes normally, finish committing and applying even if the request token later signaled cancellation.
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
                catch (OperationCanceledException)
                {
                    _logger.LogWarning("Sigma engine config WORM audit append '{EventName}' was canceled before sealing; rolling back staged edit.", auditEventName);
                    TryRollbackPersistedLocked(previousPersistedJson, previousUpdatedBy, previousUpdatedAt);
                    throw;
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to append WORM audit entry '{EventName}'; aborting Sigma engine config change.", auditEventName);
                    TryRollbackPersistedLocked(previousPersistedJson, previousUpdatedBy, previousUpdatedAt);
                    throw new IOException($"Unable to record {auditEventName} WORM audit entry; configuration change aborted.", ex);
                }
            }

            // Phase 3: Commit the audited configuration (clears PendingEdit and advances Revision).
            PersistRawLocked(committedSerialized, safeActor, now);

            _sigmaEngine.UpdateEngineConfiguration(nextRouting, nextMode);
            _source = "persisted";
            _hasCommittedConfig = true;
            _lastAppliedRevision = nextRevision;
            _updatedAtUtc = now;
            _updatedBy = safeActor;
            _lastAppliedRawJson = committedSerialized;
            _lastAppliedUpdatedAtUtc = _controlPlaneStore != null
                ? now
                : null;
            _restored = true;
            _pendingStartupRestore = false;

            _logger.LogInformation(
                "Sigma engine config {Action} by {Actor} (revision={Revision}, mode={Mode}, threshold={Threshold}, aliases={AliasCount}, globalBucketProducts={GlobalCount}).",
                actionVerb,
                safeActor,
                nextRevision,
                nextMode.EffectiveMode,
                nextMode.HybridLinearThreshold,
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
        var runtimeMode = _sigmaEngine.GetEvaluationSettings();
        var bucketStats = _sigmaEngine.GetBucketStats();

        return new SigmaEngineConfigResponse
        {
            Mode = runtimeMode.Mode.ToString(),
            ForceAuditLinear = runtimeMode.ForceAuditLinear,
            EffectiveMode = runtimeMode.EffectiveMode.ToString(),
            HybridLinearThreshold = runtimeMode.HybridLinearThreshold,
            GlobalBucketWarningThreshold = runtimeMode.GlobalBucketWarningThreshold,
            LogsourceAliases = new Dictionary<string, string>(routing.Aliases, StringComparer.Ordinal),
            GlobalBucketProducts = routing.GlobalBucketProducts.ToList(),
            BuiltInGlobalBucketProducts = [SigmaLogsourceRoutingConfig.BuiltInGlobalProduct],
            Limits = new SigmaEngineConfigLimitsDto
            {
                MaxLogsourceAliases = limits.MaxAliases,
                MaxGlobalBucketProducts = limits.MaxGlobalBucketProducts,
                MaxLogsourceValueLength = limits.MaxValueLength,
                MaxHybridLinearThreshold = SigmaEngineOptions.MaxHybridLinearThreshold,
                MaxGlobalBucketWarningThreshold = SigmaEngineOptions.MaxGlobalBucketWarningThreshold
            },
            BucketStats = bucketStats,
            Source = _source,
            UpdatedAtUtc = _updatedAtUtc,
            UpdatedBy = _updatedBy
        };
    }

    private string? ReadRawPersistedLocked()
    {
        if (_controlPlaneStore != null)
        {
            return _controlPlaneStore.LoadSettingJson(SettingKey)?.SettingValueJson;
        }

        if (!File.Exists(_fallbackFilePath))
        {
            return null;
        }

        try
        {
            return File.ReadAllText(_fallbackFilePath, Encoding.UTF8);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException("Persisted Sigma engine configuration fallback file could not be read.", ex);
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
                DateTimeOffset ts = previousAt ?? _timeProvider.GetUtcNow();
                PersistRawLocked(previousJson, previousBy ?? "system", ts);
                _lastAppliedRawJson = previousJson;
                _lastAppliedUpdatedAtUtc = _controlPlaneStore != null ? ts : null;
                return;
            }

            if (_controlPlaneStore != null)
            {
                if (_controlPlaneStore.DeleteSettingJson(SettingKey))
                {
                    _lastAppliedRawJson = null;
                    _lastAppliedUpdatedAtUtc = null;
                    return;
                }

                // Fallback for custom stores that do not override DeleteSettingJson: clear PendingEdit
                // and mark HasCommittedConfig = false so startup restores boot defaults instead of rejected values.
                var emptyUncommitted = new PersistedSigmaEngineConfig
                {
                    SchemaVersion = SupportedSchemaVersion,
                    HasCommittedConfig = false,
                    Revision = 0,
                    PendingEdit = null
                };
                string markerJson = AotJson.Serialize(emptyUncommitted, IndentedJsonOptions);
                DateTimeOffset now = _timeProvider.GetUtcNow();
                _controlPlaneStore.UpsertSettingJson(SettingKey, markerJson, "system", now);
                _lastAppliedRawJson = markerJson;
                _lastAppliedUpdatedAtUtc = now;
            }
            else if (File.Exists(_fallbackFilePath))
            {
                File.Delete(_fallbackFilePath);
                _lastAppliedRawJson = null;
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
        SigmaLogsourceRoutingConfig newConfig,
        SigmaEngineRuntimeMode oldMode,
        SigmaEngineRuntimeMode newMode)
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

        string modePart = oldMode != newMode
            ? $" mode={oldMode.EffectiveMode}->{newMode.EffectiveMode}, threshold={oldMode.HybridLinearThreshold}->{newMode.HybridLinearThreshold}, globalBucketWarn={oldMode.GlobalBucketWarningThreshold}->{newMode.GlobalBucketWarningThreshold};"
            : string.Empty;

        return $"Actor '{actor}' {actionVerb} Sigma logsource routing:{modePart} " +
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

    private static bool RoutingEquals(SigmaLogsourceRoutingConfig left, SigmaLogsourceRoutingConfig right)
    {
        if (left.Aliases.Count != right.Aliases.Count ||
            left.GlobalBucketProducts.Count != right.GlobalBucketProducts.Count)
        {
            return false;
        }

        foreach (var kvp in left.Aliases)
        {
            if (!right.Aliases.TryGetValue(kvp.Key, out string? otherValue) ||
                !string.Equals(kvp.Value, otherValue, StringComparison.Ordinal))
            {
                return false;
            }
        }

        for (int i = 0; i < left.GlobalBucketProducts.Count; i++)
        {
            if (!string.Equals(left.GlobalBucketProducts[i], right.GlobalBucketProducts[i], StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }
}
