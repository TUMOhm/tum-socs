// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class LedgerHashVersionTests : IDisposable
    {
        private const string Genesis = "0000000000000000000000000000000000000000000000000000000000000000";
        private readonly string _dir = Path.Combine(Path.GetTempPath(), "ledger_hash_" + Guid.NewGuid().ToString("N"));

        public LedgerHashVersionTests() => Directory.CreateDirectory(_dir);

        public void Dispose()
        {
            GC.SuppressFinalize(this);
            if (Directory.Exists(_dir))
            {
                try { Directory.Delete(_dir, true); } catch { }
            }
        }

        /// <summary>
        /// Finds the file and line of the index-th entry across the ordered daily files, so tests keep working
        /// when UTC midnight falls between two appends and the ledger rolls over to a new file.
        /// </summary>
        private (string File, string[] Lines, int Line) Locate(int index)
        {
            foreach (string file in Directory.GetFiles(_dir, "tumlog_*.jsonl").OrderBy(f => f, StringComparer.Ordinal))
            {
                var lines = File.ReadAllLines(file);
                var nonEmpty = Enumerable.Range(0, lines.Length).Where(i => lines[i].Length > 0).ToList();
                if (index < nonEmpty.Count)
                {
                    return (file, lines, nonEmpty[index]);
                }

                index -= nonEmpty.Count;
            }

            throw new InvalidOperationException("Entry not found in ledger.");
        }

        private string FirstLine => Locate(0).Lines[Locate(0).Line];

        private TamperProofLogChain Chain() => new(new TumLogOptions { StorageDirectory = _dir });

        private static TumLogEntry RichEntry(string id) => new()
        {
            LogId = id,
            EventName = "HTTP.REQUEST",
            Severity = "Critical",
            ApplicationName = "billing-api",
            Environment = "Production",
            ClientIp = "203.0.113.9",
            ExecutionDurationMs = 12.345,
            PayloadSanitized = "id=1 UNION SELECT ***",
            PiiRedactedCount = 1,
            DefenseModeApplied = ThreatDefenseMode.AuditOnly,
            RedactedDetails = { new PiiDetectionResult { Type = PiiType.ThaiNationalId, MaskedSnippet = "1-****-*****-**-3", CharacterOffset = 4 } },
            SecurityThreats = { new SecurityThreatAlert { ThreatType = ThreatType.SqlInjection, MatchedPattern = "union select", SuspiciousSnippet = "UNION SELECT" } }
        };

        private void RewriteLine(int index, Action<TumLogEntry> mutate)
        {
            var (file, lines, line) = Locate(index);
            var entry = JsonSerializer.Deserialize(lines[line], TumLogJsonSerializerContext.Default.TumLogEntry)!;
            mutate(entry);
            lines[line] = JsonSerializer.Serialize(entry, TumLogJsonSerializerContext.Default.TumLogEntry);
            File.WriteAllLines(file, lines);
        }

        [Fact]
        public async Task New_Entries_Are_Sealed_With_The_Current_Version_And_Verify()
        {
            var chain = Chain();
            var receipt = await chain.AppendEntryAsync(RichEntry("e1"));

            var stored = JsonSerializer.Deserialize(FirstLine, TumLogJsonSerializerContext.Default.TumLogEntry)!;
            Assert.Equal(TamperProofLogChain.CurrentHashVersion, stored.HashVersion);
            Assert.Equal(receipt.EntryHashSha256, stored.TamperProofHash);
            Assert.True(await chain.VerifyChainIntegrityAsync());
            Assert.True(await Chain().VerifyChainIntegrityAsync()); // after a restart, from disk
        }

        public static readonly IReadOnlyDictionary<string, Action<TumLogEntry>> NewlySealedFields =
            new Dictionary<string, Action<TumLogEntry>>(StringComparer.Ordinal)
        {
            { "Severity", e => e.Severity = "Information" },
            { "ApplicationName", e => e.ApplicationName = "other-app" },
            { "Environment", e => e.Environment = "Staging" },
            { "ExecutionDurationMs", e => e.ExecutionDurationMs = 1 },
            { "PiiRedactedCount", e => e.PiiRedactedCount = 0 },
            { "CorrelationId", e => e.CorrelationId = "forged" },
            { "DefenseModeApplied", e => e.DefenseModeApplied = ThreatDefenseMode.Disabled },
            { "RedactedDetails", e => e.RedactedDetails.Clear() },
            { "SecurityThreats", e => e.SecurityThreats[0].MatchedPattern = "benign" },
            { "OutboundLeaks", e => e.OutboundLeaks.Add(new OutboundLeakDetection { MatchedPattern = "x" }) },
        };

        public static TheoryData<string> NewlySealedFieldNames()
        {
            var data = new TheoryData<string>();
            foreach (string key in NewlySealedFields.Keys)
            {
                data.Add(key);
            }
            return data;
        }

        [Theory]
        [MemberData(nameof(NewlySealedFieldNames))]
        public async Task Tampering_With_A_Field_Unsealed_In_V1_Is_Now_Detected(string field)
        {
            var chain = Chain();
            await chain.AppendEntryAsync(RichEntry("e1"));
            await chain.AppendEntryAsync(RichEntry("e2"));

            RewriteLine(0, NewlySealedFields[field]);

            Assert.False(await chain.VerifyChainIntegrityAsync(), $"{field} change went undetected");
        }

        [Fact]
        public async Task Delivery_Status_Is_Not_Sealed()
        {
            var chain = Chain();
            await chain.AppendEntryAsync(RichEntry("e1"));

            // FailedSinks/DispatchedSinks are updated after sealing by design.
            RewriteLine(0, e => e.FailedSinks[StorageSinkType.ClickHouseColumnar] = "timeout");
            Assert.True(await chain.VerifyChainIntegrityAsync());
        }

        [Fact]
        public async Task Downgrading_An_Entry_To_V1_To_Hide_An_Edit_Is_Detected()
        {
            var chain = Chain();
            await chain.AppendEntryAsync(RichEntry("e1"));
            await chain.AppendEntryAsync(RichEntry("e2"));

            RewriteLine(0, e => { e.Severity = "Information"; e.HashVersion = 1; });
            Assert.False(await chain.VerifyChainIntegrityAsync());
        }

        [Fact]
        public async Task Unknown_Hash_Version_Fails_Closed()
        {
            var chain = Chain();
            await chain.AppendEntryAsync(RichEntry("e1"));

            RewriteLine(0, e => e.HashVersion = 99);
            Assert.False(await chain.VerifyChainIntegrityAsync());
        }

        [Fact]
        public async Task Unknown_Hash_Version_Fails_Closed_Even_If_Hash_Equals_Sentinel()
        {
            await Chain().AppendEntryAsync(RichEntry("e1"));

            RewriteLine(0, e =>
            {
                // TryComputeEntryHash yields (false, "") for v99. Store exactly that, with a matching Merkle root and
                // head, so the only thing that can fail verification is the scanner honouring the false result.
                e.HashVersion = 99;
                e.TamperProofHash = string.Empty;
                e.MerkleRoot = Sha($"{Genesis}:");
            });

            Assert.False(await Chain().VerifyChainIntegrityAsync());
        }

        [Fact]
        public async Task Null_Detection_Element_Fails_Verification_Without_Throwing()
        {
            await Chain().AppendEntryAsync(RichEntry("e1"));

            string file = Locate(0).File;
            string raw = File.ReadAllText(file);
            string mutated = raw.Replace("\"RedactedDetails\":[{", "\"RedactedDetails\":[null,{", StringComparison.Ordinal);
            Assert.NotEqual(raw, mutated);
            File.WriteAllText(file, mutated);

            Assert.False(await Chain().VerifyChainIntegrityAsync());
        }

        [Fact]
        public async Task Legacy_V1_Ledger_Still_Verifies_And_Continues_With_V2_Entries()
        {
            // Two entries exactly as the previous release wrote them (no HashVersion property).
            var lines = new List<string>();
            string prev = Genesis, merkle = Genesis;
            foreach (var id in new[] { "legacy1", "legacy2" })
            {
                var e = new TumLogEntry { LogId = id, EventName = "AUTH.LOGIN", TimestampUtc = new DateTimeOffset(2026, 11, 1, 8, 0, 0, TimeSpan.Zero), PreviousEntryHash = prev };
                e.TamperProofHash = ReferenceV1Hash(e);
                merkle = Sha($"{merkle}:{e.TamperProofHash}");
                e.MerkleRoot = merkle;
                prev = e.TamperProofHash;

                string json = JsonSerializer.Serialize(e, TumLogJsonSerializerContext.Default.TumLogEntry);
                lines.Add(json.Replace(",\"HashVersion\":0", string.Empty, StringComparison.Ordinal));
            }

            Assert.DoesNotContain("HashVersion", lines[0]);
            File.WriteAllLines(Path.Combine(_dir, "tumlog_20261101.jsonl"), lines);

            var chain = Chain();
            Assert.True(await chain.VerifyChainIntegrityAsync());

            await chain.AppendEntryAsync(RichEntry("modern"));
            Assert.True(await chain.VerifyChainIntegrityAsync());
            Assert.True(await Chain().VerifyChainIntegrityAsync());
        }

        /// <summary>Independent copy of the v1 format; fails if the production v1 payload ever changes.</summary>
        private static string ReferenceV1Hash(TumLogEntry e)
        {
            static string F(string? v) => string.IsNullOrEmpty(v) ? "0:" : $"{v.Length.ToString(CultureInfo.InvariantCulture)}:{v}";
            string payload = string.Join("|",
                F(e.LogId), e.TimestampUtc.UtcTicks.ToString(CultureInfo.InvariantCulture), F(e.EventName),
                ((int)e.Category).ToString(CultureInfo.InvariantCulture), F(e.ClientIp), F(e.UserId), F(e.RequestPath),
                F(e.HttpMethod), e.StatusCode?.ToString(CultureInfo.InvariantCulture) ?? string.Empty, F(e.StandardAction),
                F(e.PayloadSanitized), ((uint)e.ComplianceFlags).ToString(CultureInfo.InvariantCulture), F(e.PreviousEntryHash));
            return Sha(payload);
        }

        private static string Sha(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();
    }
}
