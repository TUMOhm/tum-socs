// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Operations;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Tenancy;

/// <summary>
/// A ClickHouse table per tenant: "{table}_t_{tenant}" (created by the adapter on first write). The default tenant
/// keeps the configured table.
/// </summary>
public sealed class TenantClickHouse
{
    private readonly ClickHouseSinkOptions _options;
    private readonly ILoggerFactory _loggers;
    private readonly ConcurrentDictionary<string, Lazy<ClickHouseSinkAdapter>> _adapters = new(StringComparer.Ordinal);
    private readonly object _retentionLock = new();

    public TenantClickHouse(ClickHouseSinkOptions options, ILoggerFactory loggers)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _loggers = loggers ?? throw new ArgumentNullException(nameof(loggers));
    }

    public static string TableName(string baseTable, string tenantId)
        => TenantIds.IsValid(tenantId) && tenantId != TenantIds.Default
            ? $"{baseTable}_t_{tenantId.Replace('-', '_')}"
            : throw new ArgumentException($"No separate table for tenant '{tenantId}'.", nameof(tenantId));

    public ClickHouseSinkAdapter For(string tenantId) => _adapters.GetOrAdd(tenantId, t => new Lazy<ClickHouseSinkAdapter>(() =>
    {
        int retentionDays;
        lock (_retentionLock)
        {
            retentionDays = _options.RetentionDays;
        }

        return new ClickHouseSinkAdapter(new ClickHouseSinkOptions
        {
            EndpointUri = _options.EndpointUri,
            Database = _options.Database,
            TableName = TableName(_options.TableName, t),
            Username = _options.Username,
            Password = _options.Password,
            BatchSize = _options.BatchSize,
            FlushIntervalMs = _options.FlushIntervalMs,
            RetentionDays = retentionDays,
            AutoCreateSchema = _options.AutoCreateSchema,
            IsEnabled = _options.IsEnabled,
            AllowInsecureTransport = _options.AllowInsecureTransport,
            CustomHttpMessageHandler = _options.CustomHttpMessageHandler
        }, logger: _loggers.CreateLogger<ClickHouseSinkAdapter>());
    })).Value;

    public async Task UpdateRetentionDaysAsync(int retentionDays, CancellationToken cancellationToken = default)
    {
        int effectiveDays = retentionDays > 0 ? Math.Max(90, retentionDays) : 0;
        Lazy<ClickHouseSinkAdapter>[] snapshot;
        lock (_retentionLock)
        {
            _options.RetentionDays = effectiveDays;
            snapshot = _adapters.Values.ToArray();
        }

        foreach (Lazy<ClickHouseSinkAdapter> lazy in snapshot)
        {
            await lazy.Value.UpdateRetentionDaysAsync(retentionDays, cancellationToken).ConfigureAwait(false);
        }
    }
}

/// <summary>
/// Replicates every tenant ledger (StorageDirectory/tenants/{id}/) into that tenant's ClickHouse table, with the same
/// checkpointed, retrying loop as the default ledger. New tenant directories are picked up while running.
/// </summary>
public sealed class TenantColumnarReplicationService : BackgroundService
{
    private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(5);

    private readonly string _storageDirectory;
    private readonly string _checkpointFileName;
    private readonly int _batchSize;
    private readonly TenantClickHouse _tables;
    private readonly ILoggerFactory _loggers;
    private readonly Dictionary<string, ColumnarReplicationService> _running = new(StringComparer.Ordinal);

    public TenantColumnarReplicationService(string storageDirectory, string checkpointFileName, int batchSize, TenantClickHouse tables, ILoggerFactory loggers)
    {
        _storageDirectory = storageDirectory;
        _checkpointFileName = checkpointFileName;
        _batchSize = batchSize;
        _tables = tables ?? throw new ArgumentNullException(nameof(tables));
        _loggers = loggers ?? throw new ArgumentNullException(nameof(loggers));
    }

    /// <summary>Tenants that currently have a running replicator.</summary>
    public IReadOnlyCollection<string> Tenants { get { lock (_running) { return _running.Keys.ToList(); } } }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            await StartNewTenantsAsync(stoppingToken).ConfigureAwait(false);
            try
            {
                await Task.Delay(ScanInterval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    public async Task StartNewTenantsAsync(CancellationToken cancellationToken)
    {
        string root = Path.Combine(_storageDirectory, "tenants");
        if (!Directory.Exists(root))
        {
            return;
        }

        foreach (string dir in Directory.GetDirectories(root))
        {
            string tenant = Path.GetFileName(dir);
            if (!TenantIds.IsValid(tenant) || tenant == TenantIds.Default)
            {
                continue;
            }

            ColumnarReplicationService service;
            lock (_running)
            {
                if (_running.ContainsKey(tenant))
                {
                    continue;
                }

                var replicator = new ColumnarLedgerReplicator(
                    _tables.For(tenant),
                    new LedgerFileReader(dir),
                    Path.Combine(dir, ".replication", _checkpointFileName),
                    _batchSize,
                    _loggers.CreateLogger<ColumnarLedgerReplicator>());
                service = new ColumnarReplicationService(new[] { replicator }, _loggers.CreateLogger<ColumnarReplicationService>());
                _running[tenant] = service;
            }

            await service.StartAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        List<ColumnarReplicationService> services;
        lock (_running)
        {
            services = _running.Values.ToList();
        }

        await Task.WhenAll(services.Select(s => s.StopAsync(cancellationToken))).ConfigureAwait(false);
    }
}
