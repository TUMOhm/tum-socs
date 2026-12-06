// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class CachedLedgerIntegrityVerifierTests
{
    private sealed class StubLedgerStorage : ITamperProofLogStorage
    {
        private readonly TaskCompletionSource _scanStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private TaskCompletionSource<bool> _gate = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _verifyCalls;

        public int VerifyCalls => Volatile.Read(ref _verifyCalls);
        public Task ScanStarted => _scanStarted.Task;

        public void Complete(bool intact) => _gate.TrySetResult(intact);
        public void Fail(Exception ex) => _gate.TrySetException(ex);

        public void ResetGate() => _gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public IReadOnlyList<Task<TamperProofReceipt>> AppendEntries(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public async Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
        {
            var gate = Volatile.Read(ref _gate);
            Interlocked.Increment(ref _verifyCalls);
            _scanStarted.TrySetResult();
            return await gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);
    }

    private sealed class StubTargetProvider : ITamperProofLogStorage, ILedgerStorageTargetProvider
    {
        private readonly Dictionary<string, ITamperProofLogStorage> _targets = new(StringComparer.Ordinal);
        public string ActiveKey { get; set; }
        public Func<string, ITamperProofLogStorage, ITamperProofLogStorage>? OnResolve { get; set; }

        public StubTargetProvider(string initialKey, ITamperProofLogStorage initialTarget)
        {
            ActiveKey = initialKey;
            _targets[initialKey] = initialTarget;
        }

        public void SetTarget(string key, ITamperProofLogStorage target)
        {
            _targets[key] = target;
            ActiveKey = key;
        }

        public string CurrentTargetKey => ActiveKey;

        public ITamperProofLogStorage ResolveStorageForTarget(string targetKey)
        {
            ITamperProofLogStorage resolved = _targets[targetKey];
            return OnResolve != null ? OnResolve(targetKey, resolved) : resolved;
        }

        private ITamperProofLogStorage ActiveTarget => _targets[ActiveKey];

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => ActiveTarget.AppendEntryAsync(entry, cancellationToken);

        public IReadOnlyList<Task<TamperProofReceipt>> AppendEntries(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
            => ActiveTarget.AppendEntries(entries, cancellationToken);

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
            => ActiveTarget.VerifyChainIntegrityAsync(cancellationToken);

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => ActiveTarget.GetRecentEntriesAsync(count, cancellationToken);

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => ActiveTarget.ExportComplianceAuditLogAsync(fromUtc, toUtc, cancellationToken);
    }

    [Fact]
    public async Task SingleFlight_And_BoundedWait_FailClosed_While_LargeLedgerScan_Runs()
    {
        var verifier = new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5));
        var ledger = new StubLedgerStorage();

        // 10 concurrent calls while scan is slow -> must trigger only 1 background scan and fail closed (false) within bounded wait
        var concurrent = Enumerable.Range(0, 10)
            .Select(_ => verifier.GetChainIntegrityAsync(ledger, TimeSpan.FromMilliseconds(25)))
            .ToArray();
        await ledger.ScanStarted.WaitAsync(TimeSpan.FromSeconds(2));
        bool[] initialResults = await Task.WhenAll(concurrent);

        Assert.All(initialResults, r => Assert.False(r));
        Assert.Equal(1, ledger.VerifyCalls);

        // Once the background scan completes, waiting deterministically returns true from cache without triggering another scan
        ledger.Complete(true);
        var deadline = DateTime.UtcNow.AddSeconds(2);
        bool cached = false;
        while (DateTime.UtcNow < deadline)
        {
            cached = await verifier.GetChainIntegrityAsync(ledger, TimeSpan.FromMilliseconds(25));
            if (cached) break;
            await Task.Yield();
        }

        Assert.True(cached);
        Assert.Equal(1, ledger.VerifyCalls);
    }

    [Fact]
    public async Task Cache_Is_Isolated_Per_Resolved_Tenant_Ledger()
    {
        var verifier = new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5));
        var ledgerA = new StubLedgerStorage();
        var ledgerB = new StubLedgerStorage();
        var router = new StubTargetProvider("tenant-a", ledgerA);

        ledgerA.Complete(true);
        Assert.Equal(LedgerIntegrityVerdict.VerifiedIntact, await verifier.GetChainIntegrityStatusAsync(router, TimeSpan.FromSeconds(1)));

        // Switch active tenant target on the same router instance -> must NOT reuse tenant-a's cached VerifiedIntact
        router.SetTarget("tenant-b", ledgerB);
        ledgerB.Complete(false);
        Assert.Equal(LedgerIntegrityVerdict.TamperDetected, await verifier.GetChainIntegrityStatusAsync(router, TimeSpan.FromSeconds(1)));
        Assert.Equal(1, ledgerA.VerifyCalls);
        Assert.Equal(1, ledgerB.VerifyCalls);
    }

    [Fact]
    public async Task Scan_Exception_Fails_Closed_Without_Caching_Negative_Verdict()
    {
        var verifier = new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5));
        var ledger = new StubLedgerStorage();
        ledger.Fail(new InvalidOperationException("transient IO error"));

        Assert.False(await verifier.GetChainIntegrityAsync(ledger, TimeSpan.FromSeconds(1)));
        Assert.Equal(1, ledger.VerifyCalls);

        // Next call must retry immediately when storage recovers
        ledger.ResetGate();
        ledger.Complete(true);
        Assert.True(await verifier.GetChainIntegrityAsync(ledger, TimeSpan.FromSeconds(1)));
        Assert.Equal(2, ledger.VerifyCalls);
    }

    [Fact]
    public async Task GetChainIntegrityStatusAsync_Distinguishes_Unavailable_From_TamperDetected()
    {
        var verifier = new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5));
        var slowLedger = new StubLedgerStorage();

        // Timeout while scan is pending -> VerificationUnavailable (never VerifiedIntact, never TamperDetected)
        LedgerIntegrityVerdict pending = await verifier.GetChainIntegrityStatusAsync(slowLedger, TimeSpan.FromMilliseconds(20));
        Assert.Equal(LedgerIntegrityVerdict.VerificationUnavailable, pending);
        Assert.False(await verifier.GetChainIntegrityAsync(slowLedger, TimeSpan.FromMilliseconds(5)));

        // Confirmed tamper break -> TamperDetected
        var tamperedLedger = new StubLedgerStorage();
        tamperedLedger.Complete(false);
        LedgerIntegrityVerdict tampered = await verifier.GetChainIntegrityStatusAsync(tamperedLedger, TimeSpan.FromSeconds(1));
        Assert.Equal(LedgerIntegrityVerdict.TamperDetected, tampered);
    }

    [Fact]
    public async Task Cold_Target_Resolution_Stays_Within_BoundedWait()
    {
        var verifier = new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5));
        var ledger = new StubLedgerStorage();
        using var releaseResolve = new ManualResetEventSlim(false);
        var resolveStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var router = new StubTargetProvider("cold-tenant", ledger)
        {
            OnResolve = (_, target) =>
            {
                resolveStarted.TrySetResult();
                releaseResolve.Wait(TimeSpan.FromSeconds(5));
                return target;
            }
        };

        var sw = System.Diagnostics.Stopwatch.StartNew();
        LedgerIntegrityVerdict verdict = await verifier.GetChainIntegrityStatusAsync(router, TimeSpan.FromMilliseconds(30));
        sw.Stop();

        Assert.Equal(LedgerIntegrityVerdict.VerificationUnavailable, verdict);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Expected bounded return under 2000ms (without waiting 5s), took {sw.ElapsedMilliseconds}ms");
        await resolveStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

        releaseResolve.Set();
        ledger.Complete(true);

        var deadline = DateTime.UtcNow.AddSeconds(2);
        LedgerIntegrityVerdict resolvedVerdict = LedgerIntegrityVerdict.VerificationUnavailable;
        while (DateTime.UtcNow < deadline)
        {
            resolvedVerdict = await verifier.GetChainIntegrityStatusAsync(router, TimeSpan.FromMilliseconds(25));
            if (resolvedVerdict == LedgerIntegrityVerdict.VerifiedIntact) break;
            await Task.Yield();
        }
        Assert.Equal(LedgerIntegrityVerdict.VerifiedIntact, resolvedVerdict);
    }

    [Fact]
    public async Task Stalled_Scan_Times_Out_And_Allows_Subsequent_Scan()
    {
        var verifier = new CachedLedgerIntegrityVerifier(
            cacheTtl: TimeSpan.FromMinutes(5),
            scanTimeout: TimeSpan.FromMilliseconds(50));
        var ledger = new StubLedgerStorage();

        // First scan stalls past scanTimeout -> cancels and returns VerificationUnavailable
        Assert.Equal(
            LedgerIntegrityVerdict.VerificationUnavailable,
            await verifier.GetChainIntegrityStatusAsync(ledger, TimeSpan.FromMilliseconds(20)));
        await ledger.ScanStarted.WaitAsync(TimeSpan.FromSeconds(2));

        // Wait deterministically for the timed-out background task to clear InFlight so a replacement scan can start
        ledger.ResetGate();
        ledger.Complete(true);

        var deadline = DateTime.UtcNow.AddSeconds(2);
        LedgerIntegrityVerdict recovered = LedgerIntegrityVerdict.VerificationUnavailable;
        while (DateTime.UtcNow < deadline)
        {
            recovered = await verifier.GetChainIntegrityStatusAsync(ledger, TimeSpan.FromMilliseconds(50));
            if (recovered == LedgerIntegrityVerdict.VerifiedIntact) break;
            await Task.Yield();
        }

        Assert.Equal(LedgerIntegrityVerdict.VerifiedIntact, recovered);
        Assert.Equal(2, ledger.VerifyCalls);
    }
}
