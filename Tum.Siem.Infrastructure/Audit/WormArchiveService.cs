// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Audit;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Tenancy;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Audit;

/// <summary>
/// Tenant-scoped WORM cold archive, isolated DR restore-and-verify drill, and retention-guarded purge service.
/// Signs manifests and DR reports with <see cref="IKeyCustody"/> when present and records all operations
/// in the live WORM audit ledger.
/// </summary>
public sealed class WormArchiveService : IWormArchiveService
{
    private readonly TumLogOptions _logOptions;
    private readonly WormArchiveOptions _archiveOptions;
    private readonly ITamperProofLogStorage _ledger;
    private readonly IRetentionFreezePolicy _freezePolicy;
    private readonly IKeyCustody? _keyCustody;
    private readonly ITenantContext? _tenantContext;
    private readonly TimeProvider _time;
    private readonly ILogger<WormArchiveService> _logger;
    private readonly TimeSpan _auditAppendTimeout;
    private readonly bool _tenancyEnabled;

    public WormArchiveService(
        TumLogOptions logOptions,
        IOptions<WormArchiveOptions> archiveOptions,
        ITamperProofLogStorage ledger,
        IRetentionFreezePolicy freezePolicy,
        ILogger<WormArchiveService> logger,
        IKeyCustody? keyCustody = null,
        ITenantContext? tenantContext = null,
        TimeProvider? timeProvider = null,
        TimeSpan? auditAppendTimeout = null,
        bool tenancyEnabled = false)
    {
        _tenancyEnabled = tenancyEnabled;
        _auditAppendTimeout = auditAppendTimeout is { } t && t > TimeSpan.Zero ? t : TimeSpan.FromSeconds(10);
        _logOptions = logOptions ?? throw new ArgumentNullException(nameof(logOptions));
        _archiveOptions = (archiveOptions ?? throw new ArgumentNullException(nameof(archiveOptions))).Value;
        _ledger = ledger ?? throw new ArgumentNullException(nameof(ledger));
        _freezePolicy = freezePolicy ?? throw new ArgumentNullException(nameof(freezePolicy));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _keyCustody = keyCustody;
        _tenantContext = tenantContext;
        _time = timeProvider ?? TimeProvider.System;
    }

    public async Task<WormArchiveStatusResult> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        string tenantId = ResolveCurrentTenantId();
        var recent = new List<WormArchiveSummaryDto>();
        int archiveCount = 0;

        string targetKind = _archiveOptions.S3 is { IsConfigured: true } ? "s3" : "directory";
        if (_archiveOptions.IsConfigured)
        {
            var target = CreateTargetForTenant(tenantId);
            using var targetScope = target as IDisposable;
            targetKind = target.TargetKind;
            var manifests = await target.ListManifestsAsync(cancellationToken).ConfigureAwait(false);
            archiveCount = manifests.Count;
            recent.AddRange(manifests.Take(20).Select(ToSummary));
        }

        var latest = recent.FirstOrDefault();
        return new WormArchiveStatusResult
        {
            BackgroundWorkerEnabled = _archiveOptions.Enabled && _archiveOptions.IsConfigured,
            ArchiveTargetConfigured = _archiveOptions.IsConfigured,
            TargetKind = targetKind,
            ArchiveAfterDays = _archiveOptions.ArchiveAfterDays,
            WormRetentionDays = _logOptions.WormRetentionDays,
            RequireArchiveBeforePurge = _archiveOptions.RequireArchiveBeforePurge,
            TenantId = tenantId,
            ArchiveCount = archiveCount,
            LatestArchiveId = latest?.ArchiveId,
            LatestArchiveCreatedAtUtc = latest?.CreatedAtUtc,
            RecentArchives = recent
        };
    }

    public async Task<IReadOnlyList<WormArchiveSummaryDto>> ListArchivesAsync(CancellationToken cancellationToken = default)
    {
        string tenantId = ResolveCurrentTenantId();
        if (!_archiveOptions.IsConfigured)
        {
            return Array.Empty<WormArchiveSummaryDto>();
        }

        var target = CreateTargetForTenant(tenantId);
        using var targetScope = target as IDisposable;
        var manifests = await target.ListManifestsAsync(cancellationToken).ConfigureAwait(false);
        return manifests.Select(ToSummary).ToArray();
    }

    public Task<WormArchiveRunResult> ArchiveNowAsync(
        TriggerWormArchiveRequest? request,
        string actor,
        CancellationToken cancellationToken = default)
    {
        string tenantId = ResolveCurrentTenantId();
        int afterDays = request?.ArchiveAfterDays ?? _archiveOptions.ArchiveAfterDays;
        if (afterDays < 0 || afterDays > 36500)
        {
            throw new ArgumentOutOfRangeException(nameof(request), afterDays, "ArchiveAfterDays must be between 0 and 36500.");
        }

        return ArchiveForTenantAsync(
            tenantId,
            afterDays,
            request?.IncludeAlreadyArchived ?? false,
            actor,
            cancellationToken);
    }

    public async Task<WormArchiveRunResult> ArchiveForTenantAsync(
        string tenantId,
        int archiveAfterDays,
        bool includeAlreadyArchived,
        string actor,
        CancellationToken cancellationToken = default)
    {
        ValidateTenantId(tenantId);
        if (!_archiveOptions.IsConfigured)
        {
            throw new InvalidOperationException("WORM cold archive target is not configured (set Siem:WormArchive:ArchiveDirectory).");
        }

        string ledgerDir = ResolveLedgerDirectory(tenantId);
        var target = CreateTargetForTenant(tenantId);
        using var targetScope = target as IDisposable;
        DateOnly todayUtc = DateOnly.FromDateTime(_time.GetUtcNow().UtcDateTime);

        ITamperProofLogStorage targetStorage = _ledger is ILedgerStorageTargetProvider routed
            ? routed.ResolveStorageForTarget(tenantId)
            : _ledger;
        Func<DateOnly, CancellationToken, Task<int>>? externalSealer = targetStorage is TamperProofLogChain liveChain
            ? (day, ct) => liveChain.SealCompletedDayCheckpointsAsync(day, ct)
            : null;

        var archiver = new WormColdArchiver(
            ledgerDir,
            target,
            hmacKey: _logOptions.LedgerHmacKey,
            tenantId: tenantId,
            signManifest: BuildSigner());

        WormArchiveRunResult result;
        try
        {
            result = await archiver.ArchiveEligibleSegmentsAsync(
                archiveAfterDays,
                utcToday: todayUtc,
                includeAlreadyArchived: includeAlreadyArchived,
                sealCompletedSegments: true,
                cancellationToken: cancellationToken,
                externalSealer: externalSealer).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The archiver's own failure is what the caller must see, even when it cannot be audited either.
            await TryAppendWormAuditAsync(
                tenantId,
                actor,
                eventName: "WORM.ARCHIVE.FAILED",
                severity: "Error",
                payload: $"WORM cold archive failed for tenant '{tenantId}': {ex.Message}").ConfigureAwait(false);
            throw;
        }

        if (result.ArchivedSegmentCount > 0 || !result.Succeeded)
        {
            // The bundles are already published: an audit failure is reported on the result, never in place of it.
            result.AuditRecordingError = await TryAppendWormAuditAsync(
                tenantId,
                actor,
                eventName: result.Succeeded ? "WORM.ARCHIVE.COMPLETED" : "WORM.ARCHIVE.FAILED",
                severity: result.Succeeded ? "Information" : "Error",
                payload: result.Succeeded
                    ? $"WORM cold archive '{result.ArchiveId}' copied {result.ArchivedSegmentCount} sealed segment(s) ({result.TotalRecordCount} record(s), {result.TotalBytesCopied} bytes) for tenant '{tenantId}'. Manifest SHA-256={result.Manifest?.ManifestSha256}."
                    : $"WORM cold archive refused/failed for tenant '{tenantId}': {result.Message}").ConfigureAwait(false);
        }

        _logger.LogInformation(
            "WORM archive sweep for tenant '{TenantId}': succeeded={Succeeded}, archived={Archived}, skippedExisting={Skipped}, archiveId={ArchiveId}",
            tenantId, result.Succeeded, result.ArchivedSegmentCount, result.SkippedAlreadyArchivedCount, result.ArchiveId);

        return result;
    }

    public async Task<WormDrDrillReport> RunDrDrillAsync(
        RunWormDrDrillRequest request,
        string actor,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        string tenantId = ResolveCurrentTenantId();
        if (!_archiveOptions.IsConfigured)
        {
            throw new InvalidOperationException("WORM cold archive target is not configured (set Siem:WormArchive:ArchiveDirectory).");
        }

        if (!DirectoryWormArchiveTarget.IsValidArchiveId(request.ArchiveId))
        {
            throw new ArgumentException($"Invalid archive identifier '{request.ArchiveId}'.", nameof(request));
        }

        var target = CreateTargetForTenant(tenantId);
        using var targetScope = target as IDisposable;
        if (string.Equals(target.TargetKind, "s3", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("API-triggered DR drill requires a local or mounted directory target; use 'ledger dr-drill' against a downloaded or mirrored S3 bundle.");
        }

        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(request.ArchiveId, cancellationToken).ConfigureAwait(false);
        string drillRoot = ResolveDrDrillRootDirectory(tenantId);
        Directory.CreateDirectory(drillRoot);

        string runSlug = FormattableString.Invariant($"run-{_time.GetUtcNow():yyyyMMddHHmmss}-{Guid.NewGuid().ToString("N")[..8]}");
        string runDir = DirectoryWormArchiveTarget.ResolveContainedPath(drillRoot, runSlug);
        string restoreDir = DirectoryWormArchiveTarget.ResolveContainedPath(runDir, "restored");
        string reportPath = DirectoryWormArchiveTarget.ResolveContainedPath(runDir, WormDrDrillReport.DefaultReportFileName);

        string ledgerDir = ResolveLedgerDirectory(tenantId);
        if (DirectoryWormArchiveTarget.IsSameOrInside(restoreDir, ledgerDir) ||
            DirectoryWormArchiveTarget.IsSameOrInside(ledgerDir, restoreDir))
        {
            throw new InvalidOperationException("DR drill staging directory must never overlap with the live ledger directory.");
        }

        var runner = new WormDrDrillRunner(
            hmacKey: _logOptions.LedgerHmacKey,
            signReport: BuildSigner(),
            trustedPublicKeysSpki: BuildTrustedManifestPublicKeys(),
            requireTrustedManifestSignature: _archiveOptions.RequireSignedManifests);

        WormDrDrillReport report;
        try
        {
            report = await runner.RunDrillAsync(
                bundleDir,
                restoreDir,
                reportPath,
                expectedTenantId: tenantId,
                expectedArchiveId: request.ArchiveId,
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (!request.KeepRestoredFiles && Directory.Exists(restoreDir))
            {
                try
                {
                    Directory.Delete(restoreDir, recursive: true);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // A cleanup failure never replaces a written report or the drill's own exception.
                    _logger.LogWarning(ex, "Could not clean up temporary DR drill restored segments at '{RestoreDir}'; the restored files may need manual removal.", restoreDir);
                }
            }
        }

        // The report file is already written and signed: an audit failure is reported beside it, never in place of it.
        report.AuditRecordingError = await TryAppendWormAuditAsync(
            tenantId,
            actor,
            eventName: report.Passed ? "WORM.DR.DRILL.PASSED" : "WORM.DR.DRILL.FAILED",
            severity: report.Passed ? "Information" : "Critical",
            payload: $"DR drill '{report.DrillId}' for archive '{report.ArchiveId}' (tenant '{tenantId}'): passed={report.Passed}, verifiedSegments={report.VerifiedSegmentCount}/{report.ExpectedSegmentCount}, verifiedRecords={report.VerifiedRecordCount}, missing={report.MissingSegmentCount}, tampered={report.TamperedCount}, gaps={report.GapCount}, reportSha256={report.ReportSha256}.").ConfigureAwait(false);

        return report;
    }

    public Task<WormRetentionPurgeResult> PurgeExpiredSegmentsAsync(
        RunWormRetentionPurgeRequest? request,
        string actor,
        CancellationToken cancellationToken = default)
    {
        string tenantId = ResolveCurrentTenantId();
        return PurgeForTenantAsync(tenantId, request?.DryRun ?? true, actor, cancellationToken);
    }

    public async Task<WormRetentionPurgeResult> PurgeForTenantAsync(
        string tenantId,
        bool dryRun,
        string actor,
        CancellationToken cancellationToken = default)
    {
        ValidateTenantId(tenantId);
        string ledgerDir = ResolveLedgerDirectory(tenantId);
        IWormArchiveTarget? target = _archiveOptions.IsConfigured ? CreateTargetForTenant(tenantId) : null;
        using var targetScope = target as IDisposable;
        DateOnly todayUtc = DateOnly.FromDateTime(_time.GetUtcNow().UtcDateTime);

        // Invariant: a copy inside (or containing) the live ledger is not a second copy. The archiver refuses such a
        // layout when archiving; archive evidence for a guarded purge is held to the same two-way rule.
        if (_archiveOptions.RequireArchiveBeforePurge && target is DirectoryWormArchiveTarget directoryTarget)
        {
            string archiveRoot = DirectoryWormArchiveTarget.ResolveFilesystemPath(directoryTarget.TargetLocation);
            string liveRoot = DirectoryWormArchiveTarget.ResolveFilesystemPath(ledgerDir);
            if (DirectoryWormArchiveTarget.IsSameOrInside(archiveRoot, liveRoot) ||
                DirectoryWormArchiveTarget.IsSameOrInside(liveRoot, archiveRoot))
            {
                throw new InvalidOperationException("The archive directory must never overlap the live ledger directory; refusing to use it as purge evidence.");
            }
        }

        if (!dryRun)
        {
            await AppendWormAuditProtectedAsync(
                tenantId,
                actor,
                eventName: "WORM.RETENTION.PURGE.STARTED",
                severity: "Warning",
                payload: $"WORM retention purge started (tenant '{tenantId}', retentionDays={_logOptions.WormRetentionDays}, requireArchive={_archiveOptions.RequireArchiveBeforePurge}).").ConfigureAwait(false);
        }

        var purgedDuringRun = new List<string>();
        var purger = new WormRetentionPurger(_logOptions.LedgerHmacKey);
        WormRetentionPurgeResult result;
        try
        {
            result = await purger.PurgeExpiredSegmentsAsync(
                ledgerDir,
                wormRetentionDays: _logOptions.WormRetentionDays,
                requireArchiveBeforePurge: _archiveOptions.RequireArchiveBeforePurge,
                archiveTarget: target,
                isSegmentFrozenAsync: (day, ct) => _freezePolicy.IsSegmentFrozenAsync(day, tenantId, ct),
                utcToday: todayUtc,
                dryRun: dryRun,
                cancellationToken: cancellationToken,
                onSegmentPurged: purgedDuringRun.Add).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            if (!dryRun || purgedDuringRun.Count > 0)
            {
                string outcomeKind = ex is OperationCanceledException ? "cancelled" : "failed";
                string purgedSummary = purgedDuringRun.Count > 0 ? string.Join(", ", purgedDuringRun) : "none";
                // Segments may already be deleted: the purge's own failure must reach the caller, audited or not.
                await TryAppendWormAuditAsync(
                    tenantId,
                    actor,
                    eventName: "WORM.RETENTION.PURGE.FAILED",
                    severity: "Error",
                    payload: $"WORM retention purge {outcomeKind} (tenant '{tenantId}', dryRun={dryRun}, purgedBeforeStop={purgedDuringRun.Count} [{purgedSummary}]): {ex.Message}").ConfigureAwait(false);
            }

            throw;
        }

        if (!dryRun || result.RefusedUnarchivedSegments.Count > 0 || result.Errors.Count > 0)
        {
            string eventName = result.Succeeded
                ? "WORM.RETENTION.PURGE.COMPLETED"
                : result.Errors.Count > 0
                    ? "WORM.RETENTION.PURGE.FAILED"
                    : "WORM.RETENTION.PURGE.REFUSED";

            // Segments are already deleted: an audit failure is reported on the result, never in place of it.
            result.AuditRecordingError = await TryAppendWormAuditAsync(
                tenantId,
                actor,
                eventName: eventName,
                severity: result.Succeeded ? "Warning" : "Error",
                payload: $"WORM retention purge (tenant '{tenantId}', dryRun={dryRun}, retentionDays={result.WormRetentionDays}, requireArchive={result.RequireArchiveBeforePurge}): purged={result.PurgedSegments.Count}, refusedUnarchived={result.RefusedUnarchivedSegments.Count}, frozen={result.SkippedFrozenSegments.Count}, deferred={result.DeferredForContinuitySegments.Count}, errors={result.Errors.Count}.").ConfigureAwait(false);
        }

        return result;
    }

    /// <summary>Lists default plus all provisioned tenant IDs that have ledger directories on disk.</summary>
    internal IReadOnlyList<string> DiscoverTenantIds()
    {
        var tenants = new List<string> { TenantIds.Default };

        // Invariant: with tenancy off only the default tenant is served, so leftover tenant directories are never
        // swept (archived or auto-purged) on behalf of a tenant the host no longer exposes.
        if (!_tenancyEnabled)
        {
            return tenants;
        }

        string tenantsRoot = Path.Combine(Path.GetFullPath(_logOptions.StorageDirectory), "tenants");
        if (Directory.Exists(tenantsRoot))
        {
            foreach (string dir in Directory.EnumerateDirectories(tenantsRoot))
            {
                string id = Path.GetFileName(dir);
                if (TenantIds.IsValid(id) && !string.Equals(id, TenantIds.Default, StringComparison.Ordinal))
                {
                    tenants.Add(id);
                }
            }
        }

        return tenants;
    }

    private string ResolveCurrentTenantId()
    {
        string tenantId = _tenantContext?.TenantId ?? TenantIds.Default;
        ValidateTenantId(tenantId);
        return tenantId;
    }

    private static void ValidateTenantId(string tenantId)
    {
        if (tenantId != TenantIds.Default && !TenantIds.IsValid(tenantId))
        {
            throw new InvalidOperationException($"Invalid tenant identifier '{tenantId}'.");
        }
    }

    private string ResolveLedgerDirectory(string tenantId)
    {
        string baseDir = Path.GetFullPath(_logOptions.StorageDirectory);
        return tenantId == TenantIds.Default
            ? baseDir
            : TenantRoutedLedger.TenantDirectory(baseDir, tenantId);
    }

    private IWormArchiveTarget CreateTargetForTenant(string tenantId)
    {
        if (_archiveOptions.S3 is { IsConfigured: true } s3Options)
        {
            return new S3WormArchiveTarget(
                s3Options,
                trustedPublicKeysSpki: BuildTrustedManifestPublicKeys(),
                requireTrustedManifestSignature: _archiveOptions.RequireSignedManifests,
                tenantId: tenantId,
                timeProvider: _time);
        }

        string configuredRoot = ResolveConfiguredPath(_archiveOptions.ArchiveDirectory!);
        string tenantRoot = tenantId == TenantIds.Default
            ? configuredRoot
            : DirectoryWormArchiveTarget.ResolveContainedPath(Path.Combine(configuredRoot, "tenants"), tenantId);
        if (!DirectoryWormArchiveTarget.IsResolvedInside(tenantRoot, configuredRoot))
        {
            throw new InvalidOperationException($"Archive directory for tenant '{tenantId}' is a link that leaves the configured archive root.");
        }

        if (tenantId != TenantIds.Default)
        {
            // Staying inside the shared root is not tenant isolation: a link under 'tenants' that points at another
            // tenant's directory resolves inside the root too. The shared root itself may be a mount or alias, so the
            // tenant's location is compared with where its own name sits below the resolved root.
            string expected = Path.Combine(DirectoryWormArchiveTarget.ResolveFilesystemPath(configuredRoot), "tenants", tenantId);
            string actual = DirectoryWormArchiveTarget.ResolveFilesystemPath(tenantRoot);
            var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (!string.Equals(
                    Path.TrimEndingDirectorySeparator(Path.GetFullPath(expected)),
                    Path.TrimEndingDirectorySeparator(Path.GetFullPath(actual)),
                    cmp))
            {
                throw new InvalidOperationException($"Archive directory for tenant '{tenantId}' is an alias that does not resolve to that tenant's own directory.");
            }
        }

        // For a tenant, the configured root is the durable base: a retry re-commits its own name, 'tenants' and the tenant's entry.
        // Purge and archive evidence uses the same manifest trust policy as the DR drill, so a bundle the drill would refuse never authorizes deletion.
        return new DirectoryWormArchiveTarget(
            tenantRoot,
            durableBase: tenantId == TenantIds.Default ? null : configuredRoot,
            trustedPublicKeysSpki: BuildTrustedManifestPublicKeys(),
            requireTrustedManifestSignature: _archiveOptions.RequireSignedManifests,
            hmacKey: _logOptions.LedgerHmacKey,
            tenantId: tenantId);
    }

    private string ResolveDrDrillRootDirectory(string tenantId)
    {
        string baseDrRoot = !string.IsNullOrWhiteSpace(_archiveOptions.DrDrillRootDirectory)
            ? ResolveConfiguredPath(_archiveOptions.DrDrillRootDirectory!)
            : Path.Combine(ResolveConfiguredPath(_archiveOptions.ArchiveDirectory!), ".dr-drills");

        return tenantId == TenantIds.Default
            ? baseDrRoot
            : DirectoryWormArchiveTarget.ResolveContainedPath(Path.Combine(baseDrRoot, "tenants"), tenantId);
    }

    private static string ResolveConfiguredPath(string path)
        => Path.IsPathRooted(path)
            ? Path.GetFullPath(path)
            : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, path));

    private Func<byte[], WormArtifactSignature>? BuildSigner()
    {
        if (_keyCustody == null)
        {
            return null;
        }

        return payload => new WormArtifactSignature(
            _keyCustody.KeyId,
            _keyCustody.Algorithm,
            Convert.ToBase64String(_keyCustody.PublicKeySpki),
            Convert.ToBase64String(_keyCustody.Sign(payload)));
    }

    private List<byte[]> BuildTrustedManifestPublicKeys()
    {
        var keys = new List<byte[]>();
        if (_keyCustody != null && _keyCustody.PublicKeySpki is { Length: > 0 } custodyKey)
        {
            keys.Add(custodyKey);
        }

        if (_archiveOptions.TrustedManifestPublicKeysSpkiBase64 != null)
        {
            foreach (string entry in _archiveOptions.TrustedManifestPublicKeysSpkiBase64)
            {
                if (string.IsNullOrWhiteSpace(entry))
                {
                    continue;
                }

                try
                {
                    byte[] decoded = Convert.FromBase64String(entry.Trim());
                    if (decoded.Length > 0)
                    {
                        keys.Add(decoded);
                    }
                }
                catch (FormatException ex)
                {
                    _logger.LogWarning(ex, "Ignoring malformed base64 entry in Siem:WormArchive:TrustedManifestPublicKeysSpkiBase64.");
                }
            }
        }

        return keys;
    }

    /// <summary>
    /// Appends an outcome event after the operation it describes has already committed. A failure is logged and returned
    /// (null when recorded) so the committed result is not lost; pre-operation events keep using the throwing append.
    /// The wait is bounded: the append's cancellation only stops it while it is still queued, so a ledger write or
    /// flush that stalls after the batch was selected would otherwise hold back a result that is already final. An
    /// expired wait is reported as unconfirmed, not failed, because the append can still commit.
    /// </summary>
    private async Task<string?> TryAppendWormAuditAsync(
        string tenantId,
        string actor,
        string eventName,
        string severity,
        string payload)
    {
        try
        {
            await AppendWormAuditProtectedAsync(tenantId, actor, eventName, severity, payload).ConfigureAwait(false);
            return null;
        }
        catch (TimeoutException ex)
        {
            _logger.LogError(ex, "WORM audit event '{EventName}' for tenant '{TenantId}' was not confirmed within {Seconds}s after the operation committed; it may still be recorded.", eventName, tenantId, _auditAppendTimeout.TotalSeconds);
            return $"The operation completed but its '{eventName}' audit event is unconfirmed: the ledger did not acknowledge the append in time, and it may still be recorded.";
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "WORM audit event '{EventName}' for tenant '{TenantId}' could not be recorded after the operation committed.", eventName, tenantId);
            return $"The operation completed but its '{eventName}' audit event could not be recorded: {ex.Message}";
        }
    }

    /// <summary>
    /// Appends an audit event and waits for its receipt for at most the audit append timeout, whether the append is
    /// still queued (it is then cancelled and never written) or already selected (it cannot be cancelled and may still
    /// commit). Throws <see cref="TimeoutException"/> when the wait expires, so a pre-operation event stays fail-closed.
    /// </summary>
    private async Task AppendWormAuditProtectedAsync(
        string tenantId,
        string actor,
        string eventName,
        string severity,
        string payload)
    {
        // The deadline starts before storage is touched: resolving a cold tenant's ledger or opening its file can block
        // synchronously, so the append is dispatched to the pool and only then awaited under the deadline.
        using var auditCts = new CancellationTokenSource(_auditAppendTimeout);
        CancellationToken auditToken = auditCts.Token;
        Task append = Task.Run(() => AppendWormAuditAsync(tenantId, actor, eventName, severity, payload, auditToken), CancellationToken.None);
        try
        {
            await append.WaitAsync(_auditAppendTimeout + TimeSpan.FromMilliseconds(250)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // Still in flight: observe its eventual outcome so it is never an unobserved fault.
            _ = append.ContinueWith(
                static t => _ = t.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            throw;
        }
    }

    private async Task AppendWormAuditAsync(
        string tenantId,
        string actor,
        string eventName,
        string severity,
        string payload,
        CancellationToken cancellationToken)
    {
        ITamperProofLogStorage targetStorage = _ledger is ILedgerStorageTargetProvider routed
            ? routed.ResolveStorageForTarget(tenantId)
            : _ledger;

        await targetStorage.AppendEntryAsync(new TumLogEntry
        {
            EventName = eventName,
            StandardAction = eventName,
            Category = LogCategory.AuditTrail,
            Severity = severity,
            UserId = string.IsNullOrWhiteSpace(actor) ? "system" : actor,
            PayloadSanitized = payload,
            TimestampUtc = _time.GetUtcNow()
        }, cancellationToken).ConfigureAwait(false);
    }

    private static WormArchiveSummaryDto ToSummary(WormArchiveManifest m) => new()
    {
        ArchiveId = m.ArchiveId,
        CreatedAtUtc = m.CreatedAtUtc,
        TenantId = m.TenantId,
        ArchiveToolVersion = m.ArchiveToolVersion,
        HashMode = m.HashMode,
        SegmentCount = m.Segments?.Count ?? 0,
        TotalRecordCount = m.TotalRecordCount,
        FirstRecordSeq = m.FirstRecordSeq,
        LastRecordSeq = m.LastRecordSeq,
        FirstRecordTimestampUtc = m.FirstRecordTimestampUtc,
        LastRecordTimestampUtc = m.LastRecordTimestampUtc,
        ChainHeadHash = m.ChainHeadHash,
        MerkleRoot = m.MerkleRoot,
        ManifestSha256 = m.ManifestSha256,
        IsSigned = !string.IsNullOrWhiteSpace(m.ManifestSignatureBase64)
    };
}
