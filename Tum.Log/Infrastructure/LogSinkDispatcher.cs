// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Multi-destination sink dispatcher managing asynchronous log delivery to Local WORM storage,
    /// RFC 5424 Syslog servers (UDP/TCP), and Columnar Storage engines (ClickHouse, DuckDB).
    /// Fails closed on unimplemented, disabled, or unreachable sinks rather than reporting false delivery.
    /// </summary>
    public class LogSinkDispatcher : ILogSinkDispatcher
    {
        private readonly TumLogOptions _options;
        private readonly ITamperProofLogStorage _storage;
        private readonly Dictionary<StorageSinkType, IColumnarSinkAdapter> _columnarAdapters = new();
        private readonly ILogger<LogSinkDispatcher> _logger;

        /// <summary>
        /// Initializes a new instance of the <see cref="LogSinkDispatcher"/> class.
        /// </summary>
        /// <param name="options">Options instance.</param>
        /// <param name="storage">Tamper-proof storage instance.</param>
        /// <param name="columnarAdapters">Optional columnar storage adapters.</param>
        /// <param name="logger">Optional logger instance.</param>
        public LogSinkDispatcher(
            TumLogOptions? options = null,
            ITamperProofLogStorage? storage = null,
            IEnumerable<IColumnarSinkAdapter>? columnarAdapters = null,
            ILogger<LogSinkDispatcher>? logger = null)
        {
            _options = options ?? new TumLogOptions();
            _storage = storage ?? new TamperProofLogChain(_options);
            _logger = logger ?? NullLogger<LogSinkDispatcher>.Instance;

            if (columnarAdapters != null)
            {
                foreach (var adapter in columnarAdapters)
                {
                    _columnarAdapters[adapter.SinkType] = adapter;
                }
            }
        }

        /// <summary>
        /// Registers or updates a columnar storage adapter (ClickHouse or DuckDB).
        /// </summary>
        /// <param name="adapter">The columnar adapter.</param>
        public void RegisterColumnarAdapter(IColumnarSinkAdapter adapter)
        {
            ArgumentNullException.ThrowIfNull(adapter);
            _columnarAdapters[adapter.SinkType] = adapter;
        }

        /// <inheritdoc />
        public Task<List<StorageSinkType>> DispatchAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(entry);

            entry.FailedSinks.Clear();
            return CompleteDispatchAsync(entry, _storage.AppendEntryAsync(entry, cancellationToken), cancellationToken);
        }

        /// <inheritdoc />
        public IReadOnlyList<Task<List<StorageSinkType>>> DispatchMany(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(entries);

            if (entries.Count == 0)
            {
                return Array.Empty<Task<List<StorageSinkType>>>();
            }

            for (int i = 0; i < entries.Count; i++)
            {
                var entry = entries[i] ?? throw new ArgumentNullException(nameof(entries), "A batch entry is null.");
                entry.FailedSinks.Clear();
            }

            var receiptTasks = _storage.AppendEntries(entries, cancellationToken);
            var results = new Task<List<StorageSinkType>>[entries.Count];
            for (int i = 0; i < entries.Count; i++)
            {
                results[i] = CompleteDispatchAsync(entries[i], receiptTasks[i], cancellationToken);
            }

            return results;
        }

        private async Task<List<StorageSinkType>> CompleteDispatchAsync(
            TumLogEntry entry,
            Task<TamperProofReceipt> receiptTask,
            CancellationToken cancellationToken)
        {
            var successfulSinks = new List<StorageSinkType>();

            // Always write to sovereign local WORM Merkle Chain first
            var receipt = await receiptTask.ConfigureAwait(false);
            entry.TamperProofHash = receipt.EntryHashSha256;
            entry.PreviousEntryHash = receipt.PreviousEntryHashSha256;
            entry.MerkleRoot = receipt.MerkleRootSha256;
            successfulSinks.Add(StorageSinkType.LocalWormFile);

            // Dispatch to configured external sinks
            foreach (var dest in _options.Destinations)
            {
                if (!dest.IsEnabled || dest.SinkType == StorageSinkType.LocalWormFile)
                {
                    continue;
                }

                try
                {
                    switch (dest.SinkType)
                    {
                        case StorageSinkType.SyslogRfc5424:
                            // Format RFC 5424 Syslog Header: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD-ID] MSG
                            string syslogMsg = $"<134>1 {entry.TimestampUtc:O} {Environment.MachineName} {entry.ApplicationName} 1 {entry.StandardAction} [tumlog@2026 correlationId=\"{entry.CorrelationId}\" category=\"{entry.Category}\" clientIp=\"{entry.ClientIp}\"] {entry.PayloadSanitized}";
                            await SendSyslogRfc5424Async(dest.EndpointUri, syslogMsg, cancellationToken).ConfigureAwait(false);
                            successfulSinks.Add(StorageSinkType.SyslogRfc5424);
                            break;

                        case StorageSinkType.ClickHouseColumnar:
                        case StorageSinkType.DuckDbEmbedded:
                            if (_columnarAdapters.TryGetValue(dest.SinkType, out var adapter) && adapter.IsEnabled)
                            {
                                int ingested = await adapter.IngestBatchAsync(new[] { entry }, cancellationToken).ConfigureAwait(false);
                                if (ingested > 0)
                                {
                                    successfulSinks.Add(dest.SinkType);
                                }
                                else
                                {
                                    entry.FailedSinks[dest.SinkType] = "ADAPTER_INGESTED_ZERO_ROWS";
                                }
                            }
                            else
                            {
                                entry.FailedSinks[dest.SinkType] = "ADAPTER_DISABLED_OR_MISSING";
                                _logger.LogWarning("Columnar sink {SinkType} is configured but adapter is disabled or missing.", dest.SinkType);
                            }
                            break;

                        case StorageSinkType.AwsS3ObjectLock:
                            // Per-entry real-time S3 dispatch is intentionally separate from sealed daily WORM cold archive
                            // bundles (handled by S3WormArchiveTarget : IWormArchiveTarget) and remains unimplemented here.
                        case StorageSinkType.ElasticsearchOpenSearch:
                        case StorageSinkType.AzureBlobStorage:
                        case StorageSinkType.KafkaStreaming:
                        case StorageSinkType.GrpcCollector:
                        default:
                            entry.FailedSinks[dest.SinkType] = "UNIMPLEMENTED_SINK";
                            _logger.LogWarning("Sink {SinkType} is not implemented; entry {LogId} was not delivered to this sink.",
                                dest.SinkType, LogText.Sanitize(entry.LogId));
                            break;
                    }
                }
                catch (Exception ex)
                {
                    entry.FailedSinks[dest.SinkType] = ex.Message;
                    _logger.LogWarning(ex, "Failed to dispatch log entry {LogId} to destination sink {SinkType}: {Message}",
                        LogText.Sanitize(entry.LogId), dest.SinkType, LogText.Sanitize(ex.Message));
                }
            }

            return successfulSinks;
        }

        private static async Task SendSyslogRfc5424Async(string endpointUri, string syslogMsg, CancellationToken cancellationToken)
        {
            if (string.IsNullOrWhiteSpace(endpointUri) ||
                !Uri.TryCreate(endpointUri, UriKind.Absolute, out var uri) ||
                string.IsNullOrWhiteSpace(uri.Host))
            {
                throw new InvalidOperationException("MISSING_OR_INVALID_SYSLOG_ENDPOINT");
            }

            string scheme = uri.Scheme.ToLowerInvariant();
            int port = uri.Port > 0 ? uri.Port : 514;

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));

            if (scheme is "tcp" or "syslog+tcp")
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(uri.Host, port, timeoutCts.Token).ConfigureAwait(false);
                using var stream = tcp.GetStream();
                byte[] tcpBytes = Encoding.UTF8.GetBytes(syslogMsg + "\n");
                await stream.WriteAsync(tcpBytes, timeoutCts.Token).ConfigureAwait(false);
                await stream.FlushAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            else if (scheme is "udp" or "syslog+udp" or "syslog")
            {
                using var udp = new UdpClient();
                byte[] udpBytes = Encoding.UTF8.GetBytes(syslogMsg);
                await udp.SendAsync(udpBytes, uri.Host, port, timeoutCts.Token).ConfigureAwait(false);
            }
            else
            {
                throw new InvalidOperationException($"UNSUPPORTED_SYSLOG_SCHEME: {uri.Scheme}");
            }
        }
    }
}
