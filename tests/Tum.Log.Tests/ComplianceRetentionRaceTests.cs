// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class ComplianceRetentionRaceTests
    {
        // Real ledger, but the first append (the shortening audit) lets another writer change retention while it awaits.
        private sealed class RacingStorage(ITamperProofLogStorage inner, Action duringAppend) : ITamperProofLogStorage
        {
            private int _appends;

            public async Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            {
                // The append is durable first; then the interference (a concurrent writer, a client disconnect) happens.
                var receipt = await inner.AppendEntryAsync(entry, cancellationToken);
                if (Interlocked.Increment(ref _appends) == 1)
                {
                    duringAppend();
                }

                return receipt;
            }

            public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default) => inner.VerifyChainIntegrityAsync(cancellationToken);
            public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default) => inner.GetRecentEntriesAsync(count, cancellationToken);
            public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default) => inner.ExportComplianceAuditLogAsync(fromUtc, toUtc, cancellationToken);
        }

        [Fact]
        public async Task RefusalOutcome_IsAudited_EvenIfTheClientCancelsAfterTheFirstRecord()
        {
            string dir = Path.Combine(Path.GetTempPath(), "compliance_race_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                using var cts = new CancellationTokenSource();
                var options = new TumLogOptions { StorageDirectory = dir };
                var storage = new RacingStorage(new TamperProofLogChain(options), () =>
                {
                    options.WormRetentionDays = 60;
                    cts.Cancel();
                });
                var controller = new ComplianceController(options, new TumPiiSanitizer(options), storage);

                var result = await controller.UpdatePolicy(new UpdateCompliancePolicyRequest
                {
                    EnableAutoPiiMasking = true,
                    WormRetentionDays = 30,
                    ConfirmRetentionShortening = true
                }, cts.Token);

                Assert.IsType<ConflictObjectResult>(result);
                var recent = await storage.GetRecentEntriesAsync(10);
                Assert.Contains(recent, e => e.EventName == "WORM.RETENTION.SHORTENING_NOT_APPLIED");
            }
            finally
            {
                try { Directory.Delete(dir, true); } catch { }
            }
        }

        [Fact]
        public async Task Shortening_IsRefused_WhenRetentionChangesWhileTheAuditIsWritten()
        {
            string dir = Path.Combine(Path.GetTempPath(), "compliance_race_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                var options = new TumLogOptions { StorageDirectory = dir };
                var storage = new RacingStorage(new TamperProofLogChain(options), () => options.WormRetentionDays = 60);
                var controller = new ComplianceController(options, new TumPiiSanitizer(options), storage);

                var result = await controller.UpdatePolicy(new UpdateCompliancePolicyRequest
                {
                    EnableAutoPiiMasking = true,
                    WormRetentionDays = 30,
                    ConfirmRetentionShortening = true,
                    ConfirmedFromRetentionDays = 90,
                    ConfirmedToRetentionDays = 30
                }, CancellationToken.None);

                Assert.IsType<ConflictObjectResult>(result);
                Assert.Equal(60, options.WormRetentionDays); // the concurrent value is kept, not overwritten with 30

                // The sealed "shortened" audit is followed by an explicit "not applied" outcome.
                var recent = await storage.GetRecentEntriesAsync(10);
                Assert.Contains(recent, e => e.EventName == "WORM.RETENTION.SHORTENED");
                Assert.Contains(recent, e => e.EventName == "WORM.RETENTION.SHORTENING_NOT_APPLIED");
            }
            finally
            {
                try { Directory.Delete(dir, true); } catch { }
            }
        }
    }
}
