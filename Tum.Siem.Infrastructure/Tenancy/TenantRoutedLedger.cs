// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Tenancy;

/// <summary>
/// Store-per-tenant WORM ledger. The default tenant keeps the existing ledger in StorageDirectory; every other tenant
/// gets its own hash chain in StorageDirectory/tenants/{tenantId}/, opened on first use. Each call goes to the chain
/// of <see cref="ITenantContext"/>'s tenant, so every service that reads or appends through ITamperProofLogStorage
/// is tenant-scoped without knowing about tenants.
/// ponytail: work outside a request (syslog, agents, background jobs) uses the default tenant; chains stay open for
/// the process lifetime (fine for tens of tenants; add idle eviction for thousands).
/// </summary>
public sealed class TenantRoutedLedger : ITamperProofLogStorage, ILedgerEntryCountProvider, ILedgerStorageTargetProvider
{
    private readonly TamperProofLogChain _default;
    private readonly TumLogOptions _options;
    private readonly ITenantContext? _tenants;
    private readonly ConcurrentDictionary<string, Lazy<TamperProofLogChain>> _chains = new(StringComparer.Ordinal);

    public TenantRoutedLedger(TamperProofLogChain defaultChain, TumLogOptions options, ITenantContext? tenants)
    {
        _default = defaultChain ?? throw new ArgumentNullException(nameof(defaultChain));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _tenants = tenants;
    }

    public static string TenantDirectory(string storageDirectory, string tenantId) => Path.Combine(storageDirectory, "tenants", tenantId);

    public bool CurrentIsDefault => (_tenants?.TenantId ?? TenantIds.Default) == TenantIds.Default;

    /// <summary>The chain for the current tenant. An invalid id fails closed instead of becoming a path.</summary>
    public TamperProofLogChain Current => GetChainForTenant(_tenants?.TenantId ?? TenantIds.Default);

    public string CurrentTargetKey => _tenants?.TenantId ?? TenantIds.Default;

    public ITamperProofLogStorage ResolveStorageForTarget(string targetKey) => GetChainForTenant(targetKey);

    private TamperProofLogChain GetChainForTenant(string tenant)
    {
        if (tenant == TenantIds.Default)
        {
            return _default;
        }

        if (!TenantIds.IsValid(tenant))
        {
            throw new InvalidOperationException($"Invalid tenant id '{tenant}'.");
        }

        var chain = _chains.GetOrAdd(tenant, t => new Lazy<TamperProofLogChain>(
            () => new TamperProofLogChain(_options.WithStorageDirectory(TenantDirectory(_options.StorageDirectory, t)))));
        try
        {
            return chain.Value;
        }
        catch
        {
            // Lazy caches the exception: drop exactly this entry so the next call retries once storage recovers.
            _chains.TryRemove(new KeyValuePair<string, Lazy<TamperProofLogChain>>(tenant, chain));
            throw;
        }
    }

    public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        => Current.AppendEntryAsync(entry, cancellationToken);

    public IReadOnlyList<Task<TamperProofReceipt>> AppendEntries(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
        => Current.AppendEntries(entries, cancellationToken);

    public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
        => Current.VerifyChainIntegrityAsync(cancellationToken);

    public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
        => Current.GetRecentEntriesAsync(count, cancellationToken);

    public Task<LedgerVerificationSnapshot> VerifyChainWithRecentEntriesAsync(int recentCount, CancellationToken cancellationToken = default)
        => Current.VerifyChainWithRecentEntriesAsync(recentCount, cancellationToken);

    public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
        => Current.ExportComplianceAuditLogAsync(fromUtc, toUtc, cancellationToken);

    public long TotalEntryCount => Current.TotalEntryCount;

    /// <summary>The whole verified chain (correlation warm-up), not the interface default's recent window.</summary>
    public IEnumerable<TumLogEntry> ReadSealedEntries() => Current.ReadSealedEntries();
}
