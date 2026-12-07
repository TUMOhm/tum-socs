// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Adapters.DuckDB;
using Tum.Trust.Security.Infrastructure.Alerts;
using Tum.Trust.Security.Infrastructure.Ingestion;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Trust.Security.Infrastructure.Sigma;

namespace Tum.Log
{
    /// <summary>
    /// Extension methods for setting up TUMLog sovereign application compliance and threat defense logging in an <see cref="IServiceCollection"/>.
    /// </summary>
    public static class DependencyInjection
    {
        /// <summary>
        /// Registers TUMLog Application-Layer Logging, AI PII Sanitization, Threat Detection,
        /// 90-day append-only WORM Merkle chain ledger (aligned with Thai Computer Crime Act Section 26 technical controls),
        /// High-Throughput RingBuffer Ingestor, Columnar Adapters (ClickHouse, DuckDB),
        /// Native Sigma Rule Engine, Dynamic Risk Pipeline (0-100), and Real-time Alert Dispatcher.
        /// </summary>
        /// <param name="services">The service collection.</param>
        /// <param name="configure">Optional configuration callback.</param>
        /// <returns>The service collection for chaining.</returns>
        public static IServiceCollection AddTumLog(
            this IServiceCollection services,
            Action<TumLogOptions>? configure = null)
        {
            ArgumentNullException.ThrowIfNull(services);

            var options = new TumLogOptions();
            configure?.Invoke(options);

            services.TryAddSingleton(options);
            services.TryAddSingleton<ITumPiiSanitizer, TumPiiSanitizer>();
            services.TryAddSingleton<ITumThreatDetector, TumThreatDetector>();
            services.TryAddSingleton<IOutboundLeakDetector, OutboundLeakDetector>();
            services.TryAddSingleton<IEndpointRegistry, EndpointRegistry>();
            services.TryAddSingleton<ITamperProofLogStorage, TamperProofLogChain>();
            services.TryAddSingleton<ILogSinkDispatcher, LogSinkDispatcher>();
            services.TryAddSingleton<ITumLogEngine, TumLogEngine>();
            services.TryAddSingleton<ClickHouseSinkAdapter>();
            services.TryAddSingleton<DuckDbSinkAdapter>();
            services.AddSingleton<IColumnarSinkAdapter>(sp => sp.GetRequiredService<ClickHouseSinkAdapter>());
            services.AddSingleton<IColumnarSinkAdapter>(sp => sp.GetRequiredService<DuckDbSinkAdapter>());

            // Sprint 2: Native Sigma Rule Engine, Dynamic Risk Engine, and Alert Dispatcher
            services.TryAddSingleton<ISigmaRuleEngine, SigmaRuleEngine>();
            services.TryAddSingleton<IDynamicRiskEngine, DynamicRiskEngine>();
            services.TryAddSingleton<IAlertDispatcher, AlertDispatcher>();
            services.TryAddSingleton<Tum.Log.Core.Models.Ebpf.EbpfSnifferOptions>();
            services.TryAddSingleton<Tum.Log.Core.Interfaces.IEbpfPacketSniffer, Tum.Log.Infrastructure.Ebpf.EbpfPacketSniffer>();
            services.TryAddSingleton<Tum.Log.Core.Models.Ebpf.EbpfFileHookOptions>();
            services.TryAddSingleton<Tum.Log.Core.Interfaces.IEbpfFileHookMonitor, Tum.Log.Infrastructure.Ebpf.EbpfFileHookMonitor>();

            services.TryAddSingleton<ITumRingBufferIngestor>(sp =>
            {
                var opts = sp.GetRequiredService<TumLogOptions>();
                var dispatcher = sp.GetRequiredService<ILogSinkDispatcher>();
                return new TumRingBufferIngestor(
                    new TumRingBufferOptions
                    {
                        Capacity = opts.ChannelBufferCapacity,
                        BatchSize = 5000,
                        FlushIntervalMs = 50
                    },
                    async (batch, ct) =>
                    {
                        for (int i = 0; i < batch.Count; i++)
                        {
                            await dispatcher.DispatchAsync(batch[i], ct).ConfigureAwait(false);
                        }
                    });
            });

            return services;
        }
    }
}
