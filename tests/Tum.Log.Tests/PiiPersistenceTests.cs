// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    /// <summary>
    /// PDPA: a detected PII value must not reach disk, exports or API payloads in any form,
    /// including detection metadata (previously PiiDetectionResult.RawSnippet held the unmasked value).
    /// </summary>
    public class PiiPersistenceTests : IDisposable
    {
        private const string ThaiNationalId = "1100500123451"; // Modulo-11 valid
        private const string Email = "alice@example.co.th";

        private readonly string _dir = Path.Combine(Path.GetTempPath(), "pii_persist_" + Guid.NewGuid().ToString("N"));

        public void Dispose()
        {
            if (Directory.Exists(_dir))
            {
                try { Directory.Delete(_dir, true); } catch { }
            }
            GC.SuppressFinalize(this);
        }

        private (TumLogEngine Engine, TamperProofLogChain Storage) CreateEngine()
        {
            var options = new TumLogOptions { StorageDirectory = _dir };
            var storage = new TamperProofLogChain(options);
            var sanitizer = new TumPiiSanitizer();
            var engine = new TumLogEngine(
                sanitizer,
                new TumThreatDetector(),
                new OutboundLeakDetector(sanitizer, options),
                storage,
                new LogSinkDispatcher(options, storage),
                new EndpointRegistry(),
                options);
            return (engine, storage);
        }

        [Fact]
        public async Task Detected_Pii_Is_Absent_From_Ledger_Recent_Entries_And_Export()
        {
            var (engine, storage) = CreateEngine();
            var logged = await engine.LogAsync(new TumLogEntry
            {
                EventName = "KYC.SUBMIT",
                UserId = Email,
                RequestPath = $"/api/kyc?citizenId={ThaiNationalId}",
                PayloadSanitized = $"customer id={ThaiNationalId} email={Email}"
            });

            Assert.True(logged.PiiRedactedCount >= 2);
            Assert.NotEmpty(logged.RedactedDetails);
            Assert.All(logged.RedactedDetails, d => Assert.False(string.IsNullOrEmpty(d.MaskedSnippet)));

            string ledger = string.Concat(Directory.GetFiles(_dir, "tumlog_*.jsonl").Select(File.ReadAllText));
            string recent = JsonSerializer.Serialize((await storage.GetRecentEntriesAsync(10)).ToList(),
                TumLogJsonSerializerContext.Default.ListTumLogEntry);
            string export = await storage.ExportComplianceAuditLogAsync(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));

            foreach (var (name, text) in new[] { ("ledger", ledger), ("recent", recent), ("export", export) })
            {
                Assert.False(text.Contains(ThaiNationalId, StringComparison.Ordinal), $"Thai national ID found in {name}");
                Assert.False(text.Contains(Email, StringComparison.OrdinalIgnoreCase), $"email found in {name}");
                Assert.DoesNotContain("RawSnippet", text, StringComparison.Ordinal);
            }

            Assert.True(await storage.VerifyChainIntegrityAsync());
        }

        [Fact]
        public async Task Legacy_Ledger_Lines_With_RawSnippet_Still_Load_And_Verify()
        {
            // Lines written by earlier releases carry RawSnippet inside RedactedDetails. The property is gone,
            // so it is ignored on read; it was never part of the entry hash, so verification is unaffected.
            var (engine, storage) = CreateEngine();
            await engine.LogAsync(new TumLogEntry { EventName = "KYC.SUBMIT", PayloadSanitized = $"id={ThaiNationalId}" });

            string file = Directory.GetFiles(_dir, "tumlog_*.jsonl").Single();
            string line = File.ReadAllText(file).TrimEnd();
            string legacy = line.Replace("\"MaskedSnippet\":", "\"RawSnippet\":\"legacy-raw-value\",\"MaskedSnippet\":", StringComparison.Ordinal);
            Assert.NotEqual(line, legacy);
            File.WriteAllText(file, legacy + Environment.NewLine);

            var reopened = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
            Assert.Single(await reopened.GetRecentEntriesAsync(10));
            Assert.True(await reopened.VerifyChainIntegrityAsync());
        }
    }
}
