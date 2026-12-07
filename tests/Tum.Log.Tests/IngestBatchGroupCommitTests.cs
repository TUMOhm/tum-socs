// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Alerts;
using Tum.Trust.Security.Infrastructure.Analytics;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Trust.Security.Infrastructure.Serialization;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class IngestBatchGroupCommitTests : IDisposable
    {
        private readonly string _dir = Path.Combine(Path.GetTempPath(), "ingest_batch_" + Guid.NewGuid().ToString("N"));

        public void Dispose()
        {
            GC.SuppressFinalize(this);
            if (Directory.Exists(_dir))
            {
                try { Directory.Delete(_dir, true); } catch { }
            }
        }

        [Fact]
        public async Task A_Batch_Is_Sealed_In_Arrival_Order_With_Shared_Fsyncs()
        {
            var tumOptions = new TumLogOptions { StorageDirectory = _dir };
            var storage = new TamperProofLogChain(tumOptions);
            var pii = new TumPiiSanitizer();
            var engine = new TumLogEngine(pii, new TumThreatDetector(), new OutboundLeakDetector(pii, tumOptions), storage,
                new LogSinkDispatcher(tumOptions, storage), new EndpointRegistry(), tumOptions);
            var sigma = new SigmaRuleEngine();
            var pipeline = new EventIngestionPipeline(engine, sigma, new DynamicRiskEngine(),
                new ThreatAnalyticsEngine(storage, sigma, null, tumOptions), new AlertDispatcher(Array.Empty<AlertChannelConfig>()),
                Options.Create(new SiemServerOptions { StorageDirectory = _dir }), NullLogger<EventIngestionPipeline>.Instance);

            var entries = Enumerable.Range(0, 300).Select(i => new TumLogEntry { LogId = $"batch-{i:D4}", EventName = "SYSLOG.TEST" }).ToList();
            var results = await pipeline.IngestBatchAsync(entries);

            Assert.All(results, r => Assert.Null(r.Error));
            Assert.Equal(entries.Select(e => e.LogId), results.Select(r => r!.Response!.LogId));
            Assert.True(storage.SealedBatchCount < entries.Count, $"{storage.SealedBatchCount} fsync batches for {entries.Count} entries");

            var onDisk = Directory.GetFiles(_dir, "tumlog_*.jsonl").SelectMany(File.ReadLines)
                .Select(l => JsonSerializer.Deserialize(l, TumLogJsonSerializerContext.Default.TumLogEntry)!.LogId)
                .ToList();
            Assert.Equal(entries.Select(e => e.LogId), onDisk);               // chain order == arrival order
            Assert.True(await storage.VerifyChainIntegrityAsync());
        }

        /// <summary>Throws for one entry, as the real detector can on a timestamp the site offset cannot convert.</summary>
        private sealed class ThrowingOtObserver(string badLogId) : Tum.Siem.Infrastructure.Detection.IOtDriftObserver
        {
            public System.Collections.Generic.IReadOnlyList<Tum.Siem.Domain.Entities.Detection.OtDriftAlert> Observe(TumLogEntry e)
                => e.LogId == badLogId ? throw new ArgumentOutOfRangeException(nameof(e), "bad OT timestamp") : [];
        }

        [Fact]
        public async Task An_Ot_Observation_Failure_Fails_Only_Its_Own_Entry()
        {
            var tumOptions = new TumLogOptions { StorageDirectory = _dir };
            var storage = new TamperProofLogChain(tumOptions);
            var pii = new TumPiiSanitizer();
            var engine = new TumLogEngine(pii, new TumThreatDetector(), new OutboundLeakDetector(pii, tumOptions), storage,
                new LogSinkDispatcher(tumOptions, storage), new EndpointRegistry(), tumOptions);
            var sigma = new SigmaRuleEngine();
            var pipeline = new EventIngestionPipeline(engine, sigma, new DynamicRiskEngine(),
                new ThreatAnalyticsEngine(storage, sigma, null, tumOptions), new AlertDispatcher(Array.Empty<AlertChannelConfig>()),
                Options.Create(new SiemServerOptions { StorageDirectory = _dir }), NullLogger<EventIngestionPipeline>.Instance,
                otDrift: new ThrowingOtObserver("ot-1"));

            var entries = Enumerable.Range(0, 3).Select(i => new TumLogEntry { LogId = $"ot-{i}", EventName = "SYSLOG.TEST" }).ToList();
            var results = await pipeline.IngestBatchAsync(entries);

            Assert.IsType<ArgumentOutOfRangeException>(results[1].Error);
            Assert.Null(results[1].SealedEntry);                                // not sealed: a retry may append it
            Assert.Null(results[0].Error);
            Assert.Null(results[2].Error);
            var onDisk = Directory.GetFiles(_dir, "tumlog_*.jsonl").SelectMany(File.ReadLines)
                .Select(l => JsonSerializer.Deserialize(l, TumLogJsonSerializerContext.Default.TumLogEntry)!.LogId)
                .ToList();
            Assert.Equal(["ot-0", "ot-2"], onDisk);
        }
    }
}
