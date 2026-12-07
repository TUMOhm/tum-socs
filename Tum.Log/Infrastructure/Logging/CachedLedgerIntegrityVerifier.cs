// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Optional capability for routing wrappers (such as <c>TenantRoutedLedger</c>) to expose a
    /// lightweight key for the current tenant without synchronously constructing the underlying
    /// <see cref="ITamperProofLogStorage"/> chain on the caller thread, and to resolve that
    /// tenant's concrete storage inside the background verification task.
    /// </summary>
    public interface ILedgerStorageTargetProvider
    {
        string CurrentTargetKey { get; }
        ITamperProofLogStorage ResolveStorageForTarget(string targetKey);
    }

    /// <summary>
    /// Tri-state outcome of a bounded ledger integrity check so callers can fail closed without
    /// misreporting a timed-out or errored scan as a confirmed cryptographic break.
    /// </summary>
    public enum LedgerIntegrityVerdict
    {
        VerifiedIntact = 0,
        TamperDetected = 1,
        VerificationUnavailable = 2
    }

    /// <summary>
    /// Single-flight, bounded-wait, fail-closed integrity verification cache keyed per concrete
    /// tenant target so multi-million-event WORM ledgers never block dashboard or compliance HTTP endpoints.
    /// </summary>
    public sealed class CachedLedgerIntegrityVerifier
    {
        public static readonly TimeSpan DefaultCacheTtl = TimeSpan.FromMinutes(5);
        public static readonly TimeSpan DefaultBoundedWait = TimeSpan.FromMilliseconds(250);
        // Allow multi-million-event ledger scans to finish and populate the cache while still
        // bounding truly hung I/O; HTTP callers still return within DefaultBoundedWait (250 ms).
        public static readonly TimeSpan DefaultScanTimeout = TimeSpan.FromMinutes(10);

        private sealed class State
        {
            public readonly object Lock = new();
            public bool HasSnapshot;
            public bool ChainIntact;
            public DateTimeOffset VerifiedAtUtc;
            public Task<LedgerIntegrityVerdict>? InFlight;
        }

        private readonly ConditionalWeakTable<ITamperProofLogStorage, ConcurrentDictionary<string, State>> _states = new();
        private readonly TimeSpan _cacheTtl;
        private readonly TimeSpan _scanTimeout;

        public CachedLedgerIntegrityVerifier(TimeSpan? cacheTtl = null, TimeSpan? scanTimeout = null)
        {
            _cacheTtl = cacheTtl ?? DefaultCacheTtl;
            _scanTimeout = scanTimeout ?? DefaultScanTimeout;
        }

        public async Task<bool> GetChainIntegrityAsync(
            ITamperProofLogStorage storage,
            TimeSpan? boundedWait = null,
            CancellationToken cancellationToken = default)
        {
            LedgerIntegrityVerdict verdict = await GetChainIntegrityStatusAsync(storage, boundedWait, cancellationToken)
                .ConfigureAwait(false);
            return verdict == LedgerIntegrityVerdict.VerifiedIntact;
        }

        public async Task<LedgerIntegrityVerdict> GetChainIntegrityStatusAsync(
            ITamperProofLogStorage storage,
            TimeSpan? boundedWait = null,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(storage);

            // Key by lightweight tenant identifier so cold chain construction stays off the request thread.
            string targetKey = storage is ILedgerStorageTargetProvider provider
                ? provider.CurrentTargetKey
                : string.Empty;

            var tenantStates = _states.GetValue(storage, _ => new ConcurrentDictionary<string, State>(StringComparer.Ordinal));
            var state = tenantStates.GetOrAdd(targetKey, _ => new State());
            DateTimeOffset now = DateTimeOffset.UtcNow;
            Task<LedgerIntegrityVerdict> task;

            lock (state.Lock)
            {
                if (state.HasSnapshot && (now - state.VerifiedAtUtc) <= _cacheTtl)
                {
                    return state.ChainIntact
                        ? LedgerIntegrityVerdict.VerifiedIntact
                        : LedgerIntegrityVerdict.TamperDetected;
                }

                if (state.InFlight == null || state.InFlight.IsCompleted)
                {
                    state.InFlight = RunVerificationAsync(storage, targetKey, state, _scanTimeout);
                }

                task = state.InFlight;
            }

            TimeSpan wait = boundedWait ?? DefaultBoundedWait;
            if (wait > TimeSpan.Zero)
            {
                var delay = Task.Delay(wait, cancellationToken);
                var finished = await Task.WhenAny(task, delay).ConfigureAwait(false);
                if (finished == task)
                {
                    return await task.ConfigureAwait(false);
                }
            }

            cancellationToken.ThrowIfCancellationRequested();

            // Fail closed whenever no fresh cached verdict is available within boundedWait.
            return LedgerIntegrityVerdict.VerificationUnavailable;
        }

        private static async Task<LedgerIntegrityVerdict> RunVerificationAsync(
            ITamperProofLogStorage storage,
            string targetKey,
            State state,
            TimeSpan scanTimeout)
        {
            try
            {
                using var scanCts = scanTimeout > TimeSpan.Zero
                    ? new CancellationTokenSource(scanTimeout)
                    : new CancellationTokenSource();

                bool intact = await Task.Run(async () =>
                {
                    ITamperProofLogStorage target = storage is ILedgerStorageTargetProvider provider
                        ? provider.ResolveStorageForTarget(targetKey)
                        : storage;
                    return await target.VerifyChainIntegrityAsync(scanCts.Token).ConfigureAwait(false);
                }, scanCts.Token).ConfigureAwait(false);

                lock (state.Lock)
                {
                    state.HasSnapshot = true;
                    state.ChainIntact = intact;
                    state.VerifiedAtUtc = DateTimeOffset.UtcNow;
                }

                return intact
                    ? LedgerIntegrityVerdict.VerifiedIntact
                    : LedgerIntegrityVerdict.TamperDetected;
            }
            catch
            {
                // Do not cache transient scan exceptions or timeouts as confirmed integrity breaks.
                return LedgerIntegrityVerdict.VerificationUnavailable;
            }
        }
    }
}
