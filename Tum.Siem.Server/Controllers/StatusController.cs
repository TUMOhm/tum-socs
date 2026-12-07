// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Server.Authentication;
using Tum.Siem.Server.DTOs.Responses;
using Tum.Siem.Server.Extensions;

namespace Tum.Siem.Server.Controllers;

[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public sealed class StatusController : ControllerBase
{
    private readonly ITamperProofLogStorage _storage;
    private readonly ISigmaRuleEngine _sigmaEngine;
    private readonly TumLogOptions _tumLogOptions;
    private readonly SiemServerOptions _options;
    private readonly IControlPlaneStore? _controlPlaneStore;
    private readonly ITimeSyncStatus? _timeSync;
    private readonly ITenantContext? _tenantContext;

    public StatusController(
        ITamperProofLogStorage storage,
        ISigmaRuleEngine sigmaEngine,
        TumLogOptions tumLogOptions,
        IOptions<SiemServerOptions> options,
        IControlPlaneStore? controlPlaneStore = null,
        ITimeSyncStatus? timeSync = null,
        ITenantContext? tenantContext = null)
    {
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _sigmaEngine = sigmaEngine ?? throw new ArgumentNullException(nameof(sigmaEngine));
        _tumLogOptions = tumLogOptions ?? throw new ArgumentNullException(nameof(tumLogOptions));
        _options = options?.Value ?? new SiemServerOptions();
        _controlPlaneStore = controlPlaneStore;
        _timeSync = timeSync;
        _tenantContext = tenantContext;
    }

    /// <summary>
    /// Checks the operational status, Merkle integrity seal, control-plane backend health, and active rule engine metrics.
    /// </summary>
    private TimeSpan IntegrityCacheTtl => TimeSpan.FromSeconds(Math.Clamp(_options.StatusIntegrityCacheTtlSeconds, 1, 86_400));
    private TimeSpan MaxStaleIntegrityAge => TimeSpan.FromSeconds(Math.Clamp(_options.StatusMaxStaleIntegrityAgeSeconds, (int)IntegrityCacheTtl.TotalSeconds, 86_400));
    private TimeSpan ColdStartVerifyWait => TimeSpan.FromSeconds(Math.Clamp(_options.StatusColdStartVerifyWaitSeconds, 1, 60));
    private TimeSpan BackgroundVerifyTimeout => TimeSpan.FromSeconds(Math.Clamp(_options.StatusBackgroundVerifyTimeoutSeconds, 5, 3_600));
    private static readonly ConditionalWeakTable<ITamperProofLogStorage, ConcurrentDictionary<string, IntegrityCacheEntry>> IntegrityCache = new();

    private sealed record IntegritySnapshot(bool Intact, long VerifiedAtTimestamp);

    private sealed class IntegrityCacheEntry
    {
        public readonly object Sync = new();
        public volatile IntegritySnapshot? Snapshot;
        public Task<bool>? InFlight;
    }

    [AllowAnonymous]
    [EnableRateLimiting(ServiceCollectionExtensions.StatusRateLimitPolicyName)]
    [HttpGet]
    [ProducesResponseType(typeof(SystemStatusResponse), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetStatus(CancellationToken cancellationToken)
    {
        bool intact = await GetCachedChainIntegrityAsync(cancellationToken);
        var recent = await _storage.GetRecentEntriesAsync(1, cancellationToken);
        string lastHash = recent.Count > 0 ? recent[0].TamperProofHash : "GENESIS_LEGAL_SEAL";
        string merkleRoot = recent.Count > 0 ? recent[0].MerkleRoot : "GENESIS_MERKLE_ROOT";

        string controlPlaneBackend = ControlPlanePersistenceOptions.LocalJsonBackendName;
        bool controlPlaneHealthy = true;
        if (_controlPlaneStore != null)
        {
            controlPlaneBackend = _controlPlaneStore.BackendName;
            controlPlaneHealthy = await _controlPlaneStore.CheckHealthAsync(cancellationToken);
        }

        var time = _timeSync?.Current;
        var response = new SystemStatusResponse
        {
            Engine = "TUM-OpenSIEM Sovereign Edition",
            Version = typeof(StatusController).Assembly.GetName().Version?.ToString(3) ?? "2.0.0",
            Status = (intact && controlPlaneHealthy) ? "Operational" : "Degraded",
            ChainIntact = intact,
            ControlPlaneBackend = controlPlaneBackend,
            ControlPlaneHealthy = controlPlaneHealthy,
            LastTamperProofHash = lastHash,
            GlobalMerkleRoot = merkleRoot,
            ActiveSigmaRules = _sigmaEngine.ActiveRuleCount,
            // Only claim synchronization from a recent, in-tolerance measurement; otherwise null plus the reason.
            NtpSynchronizedWith = time is { Synchronized: true } && DateTimeOffset.UtcNow - time.CheckedAtUtc is var age && age >= TimeSpan.Zero && age < TimeSpan.FromMinutes(15)
                ? time.Server
                : null,
            NtpOffsetMs = time?.Offset?.TotalMilliseconds,
            NtpStratum = time?.Stratum,
            NtpCheckedAtUtc = time?.CheckedAtUtc,
            NtpError = time?.Error,
            WormRetentionDays = _tumLogOptions.WormRetentionDays,
            DemoToolsEnabled = _options.EnableDemoTools,
            TimestampUtc = DateTimeOffset.UtcNow
        };

        return Ok(response);
    }

    private async Task<bool> GetCachedChainIntegrityAsync(CancellationToken cancellationToken)
    {
        string tenantId = _tenantContext?.TenantId ?? TenantIds.Default;
        var byTenant = IntegrityCache.GetValue(_storage, static _ => new ConcurrentDictionary<string, IntegrityCacheEntry>(StringComparer.Ordinal));
        var entry = byTenant.GetOrAdd(tenantId, static _ => new IntegrityCacheEntry());

        var snapshot = entry.Snapshot;
        TimeSpan? snapshotAge = snapshot != null ? Stopwatch.GetElapsedTime(snapshot.VerifiedAtTimestamp) : null;
        if (snapshot != null && snapshotAge < IntegrityCacheTtl)
        {
            return snapshot.Intact;
        }

        var inFlight = StartOrGetInFlightVerification(entry, _storage, tenantId, IntegrityCacheTtl, BackgroundVerifyTimeout);

        // Re-read after StartOrGetInFlightVerification in case another caller just completed a fresh snapshot.
        snapshot = entry.Snapshot;
        snapshotAge = snapshot != null ? Stopwatch.GetElapsedTime(snapshot.VerifiedAtTimestamp) : null;

        // Stale-while-refresh: serve the last verified state within the bounded max-stale window while refreshing.
        if (snapshot != null && snapshotAge < MaxStaleIntegrityAge)
        {
            return snapshot.Intact;
        }

        // Cold start or stale window exceeded: wait briefly for exact state; fail closed (Degraded) on timeout.
        try
        {
            return await inFlight.WaitAsync(ColdStartVerifyWait, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    private static Task<bool> StartOrGetInFlightVerification(
        IntegrityCacheEntry entry,
        ITamperProofLogStorage storage,
        string tenantId,
        TimeSpan cacheTtl,
        TimeSpan backgroundTimeout)
    {
        lock (entry.Sync)
        {
            if (entry.Snapshot is { } fresh && Stopwatch.GetElapsedTime(fresh.VerifiedAtTimestamp) < cacheTtl)
            {
                return Task.FromResult(fresh.Intact);
            }

            if (entry.InFlight is { IsCompleted: false } existing)
            {
                return existing;
            }

            var task = Task.Run(async () =>
            {
                using var tenantScope = TenantScope.Use(tenantId);
                using var timeoutCts = new CancellationTokenSource(backgroundTimeout);
                try
                {
                    bool verified = await storage.VerifyChainIntegrityAsync(timeoutCts.Token).ConfigureAwait(false);
                    entry.Snapshot = new IntegritySnapshot(verified, Stopwatch.GetTimestamp());
                    return verified;
                }
                catch
                {
                    // Fail closed on verification failure/timeout so an unverified ledger never stays cached as intact.
                    entry.Snapshot = new IntegritySnapshot(false, Stopwatch.GetTimestamp());
                    return false;
                }
            });
            entry.InFlight = task;
            return task;
        }
    }
}
