// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Alerts;
using Tum.Trust.Security.Infrastructure.Analytics;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Infrastructure.Ingestion;

namespace Tum.Trust.Security.Tests
{
    public partial class EndpointAgentFimTests
    {
        [GeneratedRegex("line \\d{3}")]
        private static partial Regex LineNumberRegex();
        private static string CreateTempDirectory(string prefix)
        {
            string path = Path.Combine(Path.GetTempPath(), $"{prefix}_{Guid.NewGuid():N}");
            Directory.CreateDirectory(path);
            return path;
        }

        private static void CleanupDirectory(string path)
        {
            if (Directory.Exists(path))
            {
                try { Directory.Delete(path, recursive: true); } catch { }
            }
        }

        private static string ComputeExpectedSha256Hex(string utf8Text)
        {
            return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(utf8Text))).ToLowerInvariant();
        }

        private static async Task<FimChangeEvent?> WaitForFimEventAsync(
            ConcurrentQueue<FimChangeEvent> queue,
            Func<FimChangeEvent, bool> predicate,
            TimeSpan timeout)
        {
            DateTimeOffset deadline = DateTimeOffset.UtcNow.Add(timeout);
            while (DateTimeOffset.UtcNow < deadline)
            {
                var snapshot = queue.ToArray();
                FimChangeEvent? match = snapshot.FirstOrDefault(predicate);
                if (match != null)
                {
                    return match;
                }

                await Task.Delay(40);
            }

            return null;
        }

        // =========================================================================
        // 1. Real SHA-256 File Integrity Monitoring (FIM) Tests
        // =========================================================================

        [Fact]
        public async Task FileIntegrityMonitor_DetectsRealCreateModifyRenameAndDeleteWithExactSha256Hashes()
        {
            string tempDir = CreateTempDirectory("tum_fim_test");
            try
            {
                string baselineFile = Path.Combine(tempDir, "sshd_config");
                const string initialContent = "PermitRootLogin no\nPasswordAuthentication no\n";
                await File.WriteAllTextAsync(baselineFile, initialContent, new UTF8Encoding(false));
                string expectedInitialHash = ComputeExpectedSha256Hex(initialContent);

                var observedEvents = new ConcurrentQueue<FimChangeEvent>();
                using var fim = new FileIntegrityMonitor(
                    new[] { tempDir },
                    maxFileSizeBytes: 64L * 1024 * 1024,
                    debounceMilliseconds: 80,
                    includeSubdirectories: true);

                fim.ChangeDetected += ev => observedEvents.Enqueue(ev);

                int baselineCount = fim.BuildBaseline();
                Assert.Equal(1, baselineCount);
                Assert.True(fim.TryGetBaseline(baselineFile, out var baselineEntry));
                Assert.NotNull(baselineEntry);
                Assert.Equal(expectedInitialHash, baselineEntry!.Sha256Hex);

                fim.Start();

                // 1. Create a new file -> FIM.FILE_CREATED with exact SHA-256
                string createdFile = Path.Combine(tempDir, "authorized_keys");
                const string createdContent = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey admin@tum\n";
                string expectedCreatedHash = ComputeExpectedSha256Hex(createdContent);
                await File.WriteAllTextAsync(createdFile, createdContent, new UTF8Encoding(false));

                FimChangeEvent? createdEvent = await WaitForFimEventAsync(
                    observedEvents,
                    e => e.ChangeType == FimChangeType.Created &&
                         string.Equals(Path.GetFullPath(e.FilePath), Path.GetFullPath(createdFile), StringComparison.OrdinalIgnoreCase),
                    TimeSpan.FromSeconds(5));

                Assert.NotNull(createdEvent);
                Assert.Null(createdEvent!.OldHash);
                Assert.Equal(expectedCreatedHash, createdEvent.NewHash);
                Assert.Equal(Encoding.UTF8.GetByteCount(createdContent), createdEvent.SizeBytes);

                // 2. Modify existing baselined file -> FIM.FILE_MODIFIED with OldHash != NewHash
                const string modifiedContent = "PermitRootLogin yes\nPasswordAuthentication yes\n";
                string expectedModifiedHash = ComputeExpectedSha256Hex(modifiedContent);
                Assert.NotEqual(expectedInitialHash, expectedModifiedHash);

                await File.WriteAllTextAsync(baselineFile, modifiedContent, new UTF8Encoding(false));

                FimChangeEvent? modifiedEvent = await WaitForFimEventAsync(
                    observedEvents,
                    e => e.ChangeType == FimChangeType.Modified &&
                         string.Equals(Path.GetFullPath(e.FilePath), Path.GetFullPath(baselineFile), StringComparison.OrdinalIgnoreCase),
                    TimeSpan.FromSeconds(5));

                Assert.NotNull(modifiedEvent);
                Assert.Equal(expectedInitialHash, modifiedEvent!.OldHash);
                Assert.Equal(expectedModifiedHash, modifiedEvent.NewHash);
                Assert.NotEqual(modifiedEvent.OldHash, modifiedEvent.NewHash);

                // Verify ToAgentEvent maps hashes & metadata cleanly
                AgentEventDto agentEvent = modifiedEvent.ToAgentEvent();
                Assert.Equal("FIM.FILE_MODIFIED", agentEvent.EventName);
                Assert.Equal(expectedInitialHash, agentEvent.FileHashBefore);
                Assert.Equal(expectedModifiedHash, agentEvent.FileHashAfter);
                Assert.Equal("SecurityThreat", agentEvent.Category);

                // 3. Rename file -> FIM.FILE_RENAMED preserving hash and paths
                string renamedFile = Path.Combine(tempDir, "authorized_keys.bak");
                File.Move(createdFile, renamedFile);

                FimChangeEvent? renamedEvent = await WaitForFimEventAsync(
                    observedEvents,
                    e => e.ChangeType == FimChangeType.Renamed &&
                         string.Equals(Path.GetFullPath(e.FilePath), Path.GetFullPath(renamedFile), StringComparison.OrdinalIgnoreCase),
                    TimeSpan.FromSeconds(5));

                Assert.NotNull(renamedEvent);
                Assert.Equal(Path.GetFullPath(createdFile), Path.GetFullPath(renamedEvent!.OldFilePath!));
                Assert.Equal(expectedCreatedHash, renamedEvent.NewHash);

                // 4. Delete renamed file -> FIM.FILE_DELETED with previous SHA-256 and null NewHash
                File.Delete(renamedFile);

                FimChangeEvent? deletedEvent = await WaitForFimEventAsync(
                    observedEvents,
                    e => e.ChangeType == FimChangeType.Deleted &&
                         string.Equals(Path.GetFullPath(e.FilePath), Path.GetFullPath(renamedFile), StringComparison.OrdinalIgnoreCase),
                    TimeSpan.FromSeconds(5));

                Assert.NotNull(deletedEvent);
                Assert.Equal(expectedCreatedHash, deletedEvent!.OldHash);
                Assert.Null(deletedEvent.NewHash);

                // Verify queued events can be drained cleanly
                IReadOnlyList<FimChangeEvent> drained = fim.DrainEvents(50);
                Assert.True(drained.Count >= 4);
            }
            finally
            {
                CleanupDirectory(tempDir);
            }
        }

        [Fact]
        public void FileIntegrityMonitor_EnforcesMaxFileSizeGuard_AndDeterministicScanDetectsChanges()
        {
            string tempDir = CreateTempDirectory("tum_fim_guard_test");
            try
            {
                string smallFile = Path.Combine(tempDir, "small.conf");
                string hugeFile = Path.Combine(tempDir, "oversized.bin");

                File.WriteAllText(smallFile, "v1", new UTF8Encoding(false));
                File.WriteAllBytes(hugeFile, new byte[128]); // Exceeds 64-byte guard

                using var fim = new FileIntegrityMonitor(
                    new[] { tempDir },
                    maxFileSizeBytes: 64,
                    debounceMilliseconds: 50);

                // Only the small file should be baselined; oversized file is skipped safely
                Assert.Equal(1, fim.BuildBaseline());
                Assert.True(fim.TryGetBaseline(smallFile, out _));
                Assert.False(fim.TryGetBaseline(hugeFile, out _));

                // Modify small file and verify deterministic ScanForChanges detects exact SHA-256 delta
                string expectedBefore = ComputeExpectedSha256Hex("v1");
                string expectedAfter = ComputeExpectedSha256Hex("v2-updated");
                File.WriteAllText(smallFile, "v2-updated", new UTF8Encoding(false));

                IReadOnlyList<FimChangeEvent> changes = fim.ScanForChanges();
                var mod = Assert.Single(changes);
                Assert.Equal(FimChangeType.Modified, mod.ChangeType);
                Assert.Equal(expectedBefore, mod.OldHash);
                Assert.Equal(expectedAfter, mod.NewHash);
            }
            finally
            {
                CleanupDirectory(tempDir);
            }
        }

        [Fact]
        public void BuildBaseline_WhenCanceled_PreservesPreviousBaselineIntact()
        {
            string tempDir = CreateTempDirectory("tum_fim_cancel");
            try
            {
                string f1 = Path.Combine(tempDir, "a.txt");
                string f2 = Path.Combine(tempDir, "b.txt");
                File.WriteAllText(f1, "alpha");
                File.WriteAllText(f2, "beta");

                using var fim = new FileIntegrityMonitor(new[] { tempDir }, debounceMilliseconds: 0);
                Assert.Equal(2, fim.BuildBaseline());

                using var cts = new CancellationTokenSource();
                cts.Cancel();

                Assert.ThrowsAny<OperationCanceledException>(() => fim.BuildBaseline(cts.Token));
                Assert.Equal(2, fim.BaselineFileCount);
                Assert.True(fim.TryGetBaseline(f1, out _));
                Assert.True(fim.TryGetBaseline(f2, out _));
            }
            finally
            {
                CleanupDirectory(tempDir);
            }
        }

        [Fact]
        public void ScanForChanges_ResumesAcrossTargetsAndBatchesBeyondScanBudget()
        {
            string tempDir = CreateTempDirectory("tum_fim_resume");
            try
            {
                string dirA = Path.Combine(tempDir, "dirA");
                string dirB = Path.Combine(tempDir, "dirB");
                Directory.CreateDirectory(dirA);
                Directory.CreateDirectory(dirB);

                File.WriteAllText(Path.Combine(dirA, "a1.txt"), "1");
                File.WriteAllText(Path.Combine(dirA, "a2.txt"), "2");
                File.WriteAllText(Path.Combine(dirA, "a3.txt"), "3");
                string targetB = Path.Combine(dirB, "b1.txt");
                File.WriteAllText(targetB, "b-initial");
                File.WriteAllText(Path.Combine(dirB, "b2.txt"), "b2-initial");

                using var fim = new FileIntegrityMonitor(new[] { dirA, dirB }, debounceMilliseconds: 0, maxFilesPerScan: 2);
                // Baseline is capped at 2; first seed targetB via a full-budget monitor or test creation/modification:
                // Create a fresh monitor with budget 2 after baseline is built? No, maxFilesPerScan is per-scan.
                // Modify targetB after building a full baseline? Let's test that ScanForChanges with budget=2 reaches dirB!
                // Even simpler: dirB's b1.txt is newly created or modified and detected within 3 budgeted scans.
                File.WriteAllText(targetB, "b-modified");

                var allDetected = new List<Tum.Siem.Agent.Models.FimChangeEvent>();
                for (int i = 0; i < 4; i++)
                {
                    allDetected.AddRange(fim.ScanForChanges());
                }

                Assert.Contains(allDetected, e => string.Equals(e.FilePath, Path.GetFullPath(targetB), StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                CleanupDirectory(tempDir);
            }
        }

        // =========================================================================
        // 2. Real Log File Tailer & Rotation Tests
        // =========================================================================

        [Fact]
        public void LogFileTailer_CapturesAppendedLines_HandlesTruncationAndRotation_AndEnforcesBatchBounds()
        {
            string tempDir = CreateTempDirectory("tum_tailer_test");
            try
            {
                string logPath = Path.Combine(tempDir, "auth.log");
                File.WriteAllText(logPath, "2026-11-28T00:00:01Z INFO sshd accepted key\n2026-11-28T00:00:02Z WARN failed login\n", new UTF8Encoding(false));

                var tailer = new LogFileTailer(new[] { logPath }, startAtEndOnFirstSeen: false);

                // 1. Initial poll captures both lines and advances byte offset
                IReadOnlyList<TailedLogLine> batch1 = tailer.PollNewLines(maxLines: 50);
                Assert.Equal(2, batch1.Count);
                Assert.Contains("sshd accepted key", batch1[0].Line);
                Assert.Contains("failed login", batch1[1].Line);
                long offsetAfterBatch1 = tailer.GetTrackedOffset(logPath);
                Assert.True(offsetAfterBatch1 > 0);

                // Second immediate poll returns empty (no duplicate reads)
                Assert.Empty(tailer.PollNewLines(maxLines: 50));

                // 2. Append 3 new lines and verify bounded batching (maxLines = 2 -> reads 2, then 1)
                File.AppendAllText(
                    logPath,
                    "2026-11-28T00:00:03Z ERROR permission denied\n2026-11-28T00:00:04Z CRITICAL root shell spawned\n2026-11-28T00:00:05Z INFO session closed\n",
                    new UTF8Encoding(false));

                IReadOnlyList<TailedLogLine> bounded1 = tailer.PollNewLines(maxLines: 2);
                Assert.Equal(2, bounded1.Count);
                Assert.Contains("permission denied", bounded1[0].Line);
                Assert.Contains("root shell spawned", bounded1[1].Line);
                Assert.Equal("Error", bounded1[0].ToAgentEvent().Severity);
                Assert.Equal("Critical", bounded1[1].ToAgentEvent().Severity);

                IReadOnlyList<TailedLogLine> bounded2 = tailer.PollNewLines(maxLines: 2);
                Assert.Single(bounded2);
                Assert.Contains("session closed", bounded2[0].Line);
                long offsetBeforeRotation = tailer.GetTrackedOffset(logPath);
                Assert.True(offsetBeforeRotation > offsetAfterBatch1);

                // 3. Truncate / copytruncate rotation -> file is now shorter than tracked offset
                File.WriteAllText(logPath, "2026-11-28T01:00:00Z INFO post-rotation line 1\n", new UTF8Encoding(false));

                IReadOnlyList<TailedLogLine> rotatedBatch = tailer.PollNewLines(maxLines: 50);
                var rotatedLine = Assert.Single(rotatedBatch);
                Assert.Equal(0, rotatedLine.ByteOffset);
                Assert.Contains("post-rotation line 1", rotatedLine.Line);
                Assert.True(tailer.GetTrackedOffset(logPath) < offsetBeforeRotation);

                // 4. Replace-with-larger-file rotation -> prefix hash mismatch resets offset to 0
                File.WriteAllText(
                    logPath,
                    "2026-11-28T02:00:00Z WARN brand new inode file line A\n2026-11-28T02:00:01Z INFO brand new inode file line B\n",
                    new UTF8Encoding(false));

                IReadOnlyList<TailedLogLine> replacedBatch = tailer.PollNewLines(maxLines: 50);
                Assert.Equal(2, replacedBatch.Count);
                Assert.Equal(0, replacedBatch[0].ByteOffset);
                Assert.Contains("brand new inode file line A", replacedBatch[0].Line);
                Assert.Contains("brand new inode file line B", replacedBatch[1].Line);
            }
            finally
            {
                CleanupDirectory(tempDir);
            }
        }

        // =========================================================================
        // 3. Authentic OS Telemetry Collector Tests
        // =========================================================================

        [Fact]
        public async Task SystemTelemetryCollector_ReturnsAuthenticOsTelemetryWithinValidBounds()
        {
            var collector = new SystemTelemetryCollector();
            AgentHeartbeatPayload payload = await collector.CollectAsync();

            Assert.False(string.IsNullOrWhiteSpace(payload.OsVersion));

            if (payload.DiskUsagePercent.HasValue)
            {
                Assert.InRange(payload.DiskUsagePercent.Value, 0.0, 100.0);
            }

            if (payload.MemoryUsagePercent.HasValue)
            {
                Assert.InRange(payload.MemoryUsagePercent.Value, 0.0, 100.0);
            }

            if (payload.CpuUsagePercent.HasValue)
            {
                Assert.InRange(payload.CpuUsagePercent.Value, 0.0, 100.0);
            }

            if (payload.InstalledPackagesCount.HasValue)
            {
                Assert.True(payload.InstalledPackagesCount.Value >= 0);
            }

            // Verify AOT source-generated JSON serialization produces exact camelCase keys matching AgentHeartbeatRequest
            string json = JsonSerializer.Serialize(payload, AgentJsonContext.Default.AgentHeartbeatPayload);
            using JsonDocument doc = JsonDocument.Parse(json);
            Assert.True(doc.RootElement.TryGetProperty("osVersion", out JsonElement osElem));
            Assert.Equal(payload.OsVersion, osElem.GetString());
        }

        // =========================================================================
        // 4. AgentIngestController Auth, Validation & WORM Pipeline Integration Tests
        // =========================================================================

        [Fact]
        public async Task AgentIngestController_EnforcesFailClosedAuth_ValidatesBatchLimits_AndIngestsIntoWormPipeline()
        {
            string storageDir = CreateTempDirectory("tum_agent_ingest_test");
            try
            {
                // Verify [AllowAnonymous] attribute is present on AgentIngestController (authenticated strictly via X-Agent-Token)
                Assert.NotNull(typeof(AgentIngestController).GetCustomAttribute<AllowAnonymousAttribute>());

                var siemOptions = Options.Create(new SiemServerOptions { StorageDirectory = storageDir });
                var fleetService = new AgentFleetService(siemOptions, NullLogger<AgentFleetService>.Instance);

                var tumOptions = new TumLogOptions { StorageDirectory = storageDir };
                var storage = new TamperProofLogChain(tumOptions);
                var piiSanitizer = new TumPiiSanitizer();
                var threatDetector = new TumThreatDetector();
                var leakDetector = new OutboundLeakDetector(piiSanitizer, tumOptions);
                var endpointRegistry = new EndpointRegistry();
                var dispatcher = new LogSinkDispatcher(tumOptions, storage);
                var logEngine = new TumLogEngine(piiSanitizer, threatDetector, leakDetector, storage, dispatcher, endpointRegistry, tumOptions);

                var sigmaEngine = new SigmaRuleEngine();
                var riskEngine = new DynamicRiskEngine();
                var analytics = new ThreatAnalyticsEngine(storage, sigmaEngine, null, tumOptions);
                var alertDispatcher = new AlertDispatcher(Array.Empty<AlertChannelConfig>());
                var pipeline = new EventIngestionPipeline(
                    logEngine,
                    sigmaEngine,
                    riskEngine,
                    analytics,
                    alertDispatcher,
                    siemOptions,
                    NullLogger<EventIngestionPipeline>.Instance);

                // Enroll an authentic agent and record initial IP via heartbeat
                EnrollAgentResponse enrolled = fleetService.EnrollAgent(new EnrollAgentRequest
                {
                    Hostname = "prod-fim-node-01.tum.internal",
                    AgentGroup = "production",
                    OsPlatform = "linux"
                });
                fleetService.RecordHeartbeat(enrolled.Agent.AgentId, enrolled.EnrollmentToken, new AgentHeartbeatRequest
                {
                    IpAddress = "10.50.60.70",
                    OsVersion = "Ubuntu 24.04.1 LTS"
                });

                var controller = new AgentIngestController(fleetService, pipeline)
                {
                    ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
                };

                var sampleBatch = new AgentEventBatchRequest
                {
                    Events = new[]
                    {
                        new AgentSubmittedEventDto
                        {
                            EventName = "FIM.FILE_MODIFIED",
                            Severity = "Warning",
                            Category = "SecurityThreat",
                            SourcePath = "/etc/ssh/sshd_config",
                            FileHashBefore = "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000",
                            FileHashAfter = "9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff",
                            Message = "FIM detected content modification on /etc/ssh/sshd_config",
                            TimestampUtc = DateTimeOffset.UtcNow
                        },
                        new AgentSubmittedEventDto
                        {
                            EventName = "AGENT.LOG_LINE",
                            Severity = "Error",
                            Category = "AuditTrail",
                            SourcePath = "/var/log/auth.log",
                            Message = "Failed password for invalid user admin from 198.51.100.99",
                            TimestampUtc = DateTimeOffset.UtcNow
                        }
                    }
                };

                // 1. Missing X-Agent-Token -> 401 Unauthorized (fail-closed)
                controller.HttpContext.Request.Headers.Remove(AgentsController.AgentTokenHeaderName);
                Assert.IsType<UnauthorizedObjectResult>(await controller.IngestEvents(enrolled.Agent.AgentId, sampleBatch));

                // 2. Wrong X-Agent-Token -> 401 Unauthorized (fail-closed)
                const string wrongToken = "0000000000000000000000000000000000000000000000000000000000000000";
                controller.HttpContext.Request.Headers[AgentsController.AgentTokenHeaderName] = wrongToken;
                Assert.IsType<UnauthorizedObjectResult>(await controller.IngestEvents(enrolled.Agent.AgentId, sampleBatch, agentToken: wrongToken));

                // 3. Valid X-Agent-Token with empty batch -> 400 BadRequest
                controller.HttpContext.Request.Headers[AgentsController.AgentTokenHeaderName] = enrolled.EnrollmentToken;
                Assert.IsType<BadRequestObjectResult>(await controller.IngestEvents(enrolled.Agent.AgentId, new AgentEventBatchRequest { Events = Array.Empty<AgentSubmittedEventDto>() }, agentToken: enrolled.EnrollmentToken));

                // 4. Valid X-Agent-Token with oversized batch (> 100 events) -> 400 BadRequest
                var oversized = new AgentEventBatchRequest
                {
                    Events = Enumerable.Range(0, AgentIngestController.MaxEventsPerBatch + 1)
                        .Select(i => new AgentSubmittedEventDto { EventName = "AGENT.LOG_LINE", Message = $"line {i}" })
                        .ToList()
                };
                Assert.IsType<BadRequestObjectResult>(await controller.IngestEvents(enrolled.Agent.AgentId, oversized, agentToken: enrolled.EnrollmentToken));

                // 5. Valid X-Agent-Token with valid batch -> 200 OK & persisted into WORM Merkle storage
                var okResult = Assert.IsType<OkObjectResult>(await controller.IngestEvents(enrolled.Agent.AgentId, sampleBatch, agentToken: enrolled.EnrollmentToken));
                var batchResp = Assert.IsType<AgentEventBatchResponse>(okResult.Value);

                Assert.Equal(enrolled.Agent.AgentId, batchResp.AgentId);
                Assert.Equal("prod-fim-node-01.tum.internal", batchResp.Hostname);
                Assert.Equal(2, batchResp.IngestedCount);
                Assert.Equal(2, batchResp.LogIds.Count);
                Assert.All(batchResp.Results, r => Assert.False(string.IsNullOrWhiteSpace(r.TamperProofHash)));

                // Verify events landed in authentic WORM storage with proper agent attribution and intact Merkle chain
                IReadOnlyList<TumLogEntry> persistedEntries = await storage.GetRecentEntriesAsync(10);
                Assert.Equal(2, persistedEntries.Count);
                Assert.All(persistedEntries, e =>
                {
                    Assert.Equal("agent:prod-fim-node-01.tum.internal", e.ApplicationName);
                    Assert.Equal("10.50.60.70", e.ClientIp);
                });

                TumLogEntry fimEntry = persistedEntries.Single(e => e.EventName == "FIM.FILE_MODIFIED");
                Assert.Equal(LogCategory.SecurityThreat, fimEntry.Category);
                Assert.Equal("/etc/ssh/sshd_config", fimEntry.RequestPath);
                Assert.Contains("aaaa1111bbbb2222", fimEntry.PayloadSanitized, StringComparison.Ordinal);
                Assert.Contains("9999888877776666", fimEntry.PayloadSanitized, StringComparison.Ordinal);

                Assert.True(await storage.VerifyChainIntegrityAsync());
            }
            finally
            {
                CleanupDirectory(storageDir);
            }
        }

        [Fact]
        public async Task AgentIngestController_Seals_A_Batch_With_Shared_Fsyncs_In_Submission_Order()
        {
            string storageDir = CreateTempDirectory("tum_agent_batch_test");
            try
            {
                var siemOptions = Options.Create(new SiemServerOptions { StorageDirectory = storageDir });
                var fleetService = new AgentFleetService(siemOptions, NullLogger<AgentFleetService>.Instance);
                var tumOptions = new TumLogOptions { StorageDirectory = storageDir };
                var storage = new TamperProofLogChain(tumOptions);
                var pii = new TumPiiSanitizer();
                var logEngine = new TumLogEngine(pii, new TumThreatDetector(), new OutboundLeakDetector(pii, tumOptions), storage,
                    new LogSinkDispatcher(tumOptions, storage), new EndpointRegistry(), tumOptions);
                var sigma = new SigmaRuleEngine();
                var pipeline = new EventIngestionPipeline(logEngine, sigma, new DynamicRiskEngine(),
                    new ThreatAnalyticsEngine(storage, sigma, null, tumOptions), new AlertDispatcher(Array.Empty<AlertChannelConfig>()),
                    siemOptions, NullLogger<EventIngestionPipeline>.Instance);

                EnrollAgentResponse enrolled = fleetService.EnrollAgent(new EnrollAgentRequest { Hostname = "batch-node", AgentGroup = "production", OsPlatform = "linux" });
                var controller = new AgentIngestController(fleetService, pipeline)
                {
                    ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
                };
                controller.HttpContext.Request.Headers[AgentsController.AgentTokenHeaderName] = enrolled.EnrollmentToken;

                var batch = new AgentEventBatchRequest
                {
                    Events = Enumerable.Range(0, AgentIngestController.MaxEventsPerBatch)
                        .Select(i => new AgentSubmittedEventDto { EventName = "AGENT.LOG_LINE", Message = $"line {i:D3}" })
                        .ToList()
                };

                var ok = Assert.IsType<OkObjectResult>(await controller.IngestEvents(enrolled.Agent.AgentId, batch, agentToken: enrolled.EnrollmentToken));
                var response = Assert.IsType<AgentEventBatchResponse>(ok.Value);
                Assert.Equal(batch.Events.Count, response.IngestedCount);

                // Group commit, as the syslog path: fewer fsynced batches than events.
                Assert.True(storage.SealedBatchCount < batch.Events.Count, $"{storage.SealedBatchCount} fsync batches for {batch.Events.Count} events");

                // Chain order on disk == submission order, and the chain verifies.
                var lines = Directory.GetFiles(storageDir, "tumlog_*.jsonl").SelectMany(File.ReadLines)
                    .Where(l => l.Contains("line ", StringComparison.Ordinal)).ToList();
                Assert.Equal(batch.Events.Select(e => e.Message), lines.Select(l => LineNumberRegex().Match(l).Value));
                Assert.True(await storage.VerifyChainIntegrityAsync());
            }
            finally
            {
                CleanupDirectory(storageDir);
            }
        }

        // =========================================================================
        // 5. SiemServerClient Wire Contract & Fail-Closed Retry Semantics Tests
        // =========================================================================

        private sealed class RecordingHttpMessageHandler : HttpMessageHandler
        {
            private readonly Func<HttpRequestMessage, int, HttpResponseMessage> _responder;
            public int CallCount { get; private set; }
            public HttpRequestMessage? LastRequest { get; private set; }
            public string? LastRequestBody { get; private set; }

            public RecordingHttpMessageHandler(Func<HttpRequestMessage, int, HttpResponseMessage> responder)
            {
                _responder = responder;
            }

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                CallCount++;
                LastRequest = request;
                LastRequestBody = request.Content != null
                    ? await request.Content.ReadAsStringAsync(cancellationToken)
                    : null;

                return _responder(request, CallCount);
            }
        }

        [Fact]
        public async Task SiemServerClient_SendsAuthenticatedHeaders_RetriesTransient5xx_AndFailsClosedOn401()
        {
            var options = new AgentOptions
            {
                ServerUrl = "https://siem.test.local:5000",
                AgentId = "agt-1234567890ab",
                AgentToken = "secret-agent-token-xyz",
                MaxRetryAttempts = 2
            };

            // 1. Transient 503 followed by 200 OK -> retries and succeeds
            var retryHandler = new RecordingHttpMessageHandler((_, attempt) =>
                attempt == 1
                    ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { Content = new StringContent("busy") }
                    : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"status\":\"active\"}") });

            using (var client = new SiemServerClient(options, retryHandler, initialBackoff: TimeSpan.FromMilliseconds(10)))
            {
                SiemPostResult res = await client.SendHeartbeatAsync(new AgentHeartbeatPayload
                {
                    IpAddress = "10.0.0.5",
                    OsVersion = "Linux 6.8",
                    DiskUsagePercent = 42.5
                });

                Assert.True(res.Success);
                Assert.Equal(200, res.StatusCode);
                Assert.Equal(2, retryHandler.CallCount);
                Assert.Equal("https://siem.test.local:5000/api/agents/agt-1234567890ab/heartbeat", retryHandler.LastRequest!.RequestUri!.ToString());
                Assert.Equal("secret-agent-token-xyz", retryHandler.LastRequest.Headers.GetValues(SiemServerClient.AgentTokenHeaderName).Single());
                Assert.Contains("\"diskUsagePercent\":42.5", retryHandler.LastRequestBody, StringComparison.Ordinal);
            }

            // 2. HTTP 401 Unauthorized -> fails closed immediately on attempt 1 without retrying
            var authFailHandler = new RecordingHttpMessageHandler((_, _) =>
                new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = new StringContent("unauthorized") });

            using (var client = new SiemServerClient(options, authFailHandler, initialBackoff: TimeSpan.FromMilliseconds(10)))
            {
                SiemPostResult res = await client.SendEventsAsync(new[]
                {
                    new AgentEventDto { EventName = "FIM.FILE_MODIFIED", Message = "test" }
                });

                Assert.False(res.Success);
                Assert.Equal(401, res.StatusCode);
                Assert.Equal(1, authFailHandler.CallCount);
            }
        }

        [Fact]
        public void Validate_Should_Reject_Cleartext_NonLoopback_ServerUrl_Unless_Allowed()
        {
            var remoteHttp = new AgentOptions
            {
                ServerUrl = "http://siem.internal:5000",
                AgentId = "agt-1234567890ab",
                AgentToken = "secret-agent-token-xyz",
                AllowInsecureTransport = false
            };
            Assert.Contains(remoteHttp.Validate(requireServerCredentials: true), e => e.Contains("https://", StringComparison.OrdinalIgnoreCase));

            remoteHttp.AllowInsecureTransport = true;
            Assert.Empty(remoteHttp.Validate(requireServerCredentials: true));

            var loopbackHttp = new AgentOptions
            {
                ServerUrl = "http://localhost:5000",
                AgentId = "agt-1234567890ab",
                AgentToken = "secret-agent-token-xyz"
            };
            Assert.Empty(loopbackHttp.Validate(requireServerCredentials: true));
        }
    }
}
