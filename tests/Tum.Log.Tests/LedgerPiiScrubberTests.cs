// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Server.Cli;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class LedgerPiiScrubberTests : IDisposable
    {
        private const string RawId = "1100500123451";
        private const string RawKey = "sk_live_LEAKED_KEY";
        private static readonly string[] ExpectedRemovedCheckpoints = ["clickhouse.checkpoint.json"];

        private readonly string _root = Path.Combine(Path.GetTempPath(), "scrub_" + Guid.NewGuid().ToString("N"));
        private string Ledger => Path.Combine(_root, "ledger");
        private string Backup => Path.Combine(_root, "backup");

        public LedgerPiiScrubberTests() => Directory.CreateDirectory(Ledger);

        public void Dispose()
        {
            GC.SuppressFinalize(this);
            if (Directory.Exists(_root))
            {
                try { Directory.Delete(_root, true); } catch { }
            }
        }

        /// <summary>
        /// Writes a real chained ledger, then injects RawSnippet the way releases before the fix stored it.
        /// RawSnippet was never hashed, so the injected ledger still verifies, exactly like a real legacy ledger.
        /// </summary>
        private async Task<string[]> CreateLegacyLedgerAsync()
        {
            var options = new TumLogOptions { StorageDirectory = Ledger };
            var storage = new TamperProofLogChain(options);
            var sanitizer = new TumPiiSanitizer();
            var engine = new TumLogEngine(sanitizer, new TumThreatDetector(), new OutboundLeakDetector(sanitizer, options),
                storage, new LogSinkDispatcher(options, storage), new EndpointRegistry(), options);

            await engine.LogAsync(new TumLogEntry { EventName = "KYC.SUBMIT", PayloadSanitized = $"id={RawId}" });
            await engine.LogAsync(new TumLogEntry { EventName = "AUTH.LOGIN", PayloadSanitized = "no pii here" });
            await engine.LogAsync(new TumLogEntry
            {
                EventName = "KYC.SUBMIT",
                PayloadSanitized = $"again id={RawId}",
                OutboundLeaks =
                {
                    new OutboundLeakDetection
                    {
                        LeakType = OutboundLeakType.PiiLeakagePrevented,
                        MatchedPattern = "key",
                        RedactedSnippet = "[REDACTED]",
                        Severity = "High",
                        TimestampUtc = new DateTimeOffset(2026, 11, 28, 0, 0, 0, TimeSpan.Zero)
                    }
                }
            });

            string file = Directory.GetFiles(Ledger, "tumlog_*.jsonl").Single();
            var lines = File.ReadAllLines(file);
            for (int i = 0; i < lines.Length; i++)
            {
                lines[i] = lines[i].Replace("\"MaskedSnippet\":", $"\"RawSnippet\":\"{RawId}\",\"MaskedSnippet\":", StringComparison.Ordinal);
            }

            lines[2] = lines[2].Replace("\"RedactedSnippet\":\"[REDACTED]\"",
                $"\"RawSnippet\":\"{RawKey}\",\"RedactedSnippet\":\"[REDACTED]\"",
                StringComparison.Ordinal);
            File.WriteAllText(file, string.Join("\n", lines) + "\n");

            Assert.Contains(RawId, File.ReadAllText(file));
            Assert.Contains(RawKey, File.ReadAllText(file));
            Assert.True(await new TamperProofLogChain(new TumLogOptions { StorageDirectory = Ledger }).VerifyChainIntegrityAsync());
            return lines;
        }

        private string LedgerText => File.ReadAllText(Directory.GetFiles(Ledger, "tumlog_*.jsonl").Single());

        [Fact]
        public async Task Scrub_Removes_Raw_Values_Keeps_Other_Lines_Byte_Identical_And_Chain_Verifies()
        {
            var before = await CreateLegacyLedgerAsync();

            var result = await new LedgerPiiScrubber(Ledger).ScrubAsync(Backup, dryRun: false);

            Assert.True(result.Succeeded, result.Message);
            Assert.Equal(1, result.FilesChanged);
            Assert.Equal(2, result.LinesChanged);
            Assert.DoesNotContain(RawId, LedgerText);
            Assert.DoesNotContain(RawKey, LedgerText);
            Assert.DoesNotContain("RawSnippet", LedgerText);
            Assert.Contains("MaskedSnippet", LedgerText); // masked metadata kept

            var after = LedgerText.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.Equal(before[1], after[1]); // untouched line is byte-identical

            Assert.True(await new TamperProofLogChain(new TumLogOptions { StorageDirectory = Ledger }).VerifyChainIntegrityAsync());

            string backupFile = Directory.GetFiles(Backup).Single();
            Assert.Contains(RawId, File.ReadAllText(backupFile)); // original preserved for recovery
        }

        [Fact]
        public async Task Dry_Run_Reports_Without_Changing_Anything()
        {
            await CreateLegacyLedgerAsync();
            string original = LedgerText;

            var result = await new LedgerPiiScrubber(Ledger).ScrubAsync(null, dryRun: true);

            Assert.True(result.Succeeded);
            Assert.Equal(2, result.LinesChanged);
            Assert.Equal(original, LedgerText);
            Assert.False(Directory.Exists(Backup));
        }

        [Fact]
        public async Task Second_Run_Finds_Nothing()
        {
            await CreateLegacyLedgerAsync();
            Assert.True((await new LedgerPiiScrubber(Ledger).ScrubAsync(Backup, false)).Succeeded);

            var again = await new LedgerPiiScrubber(Ledger).ScrubAsync(Path.Combine(_root, "backup2"), false);
            Assert.True(again.Succeeded);
            Assert.Equal(0, again.LinesChanged);
        }

        [Fact]
        public async Task Refuses_To_Touch_A_Ledger_Whose_Chain_Is_Already_Broken()
        {
            await CreateLegacyLedgerAsync();
            string file = Directory.GetFiles(Ledger, "tumlog_*.jsonl").Single();
            File.WriteAllText(file, LedgerText.Replace("no pii here", "tampered!!!", StringComparison.Ordinal));
            string tampered = LedgerText;

            var result = await new LedgerPiiScrubber(Ledger).ScrubAsync(Backup, false);

            Assert.False(result.Succeeded);
            Assert.Contains("BEFORE", result.Message);
            Assert.Equal(tampered, LedgerText);
            Assert.False(Directory.Exists(Backup));
        }

        [Fact]
        public async Task Failed_Post_Verification_Restores_The_Original_Files()
        {
            await CreateLegacyLedgerAsync();
            string original = LedgerText;
            int calls = 0;
            var scrubber = new LedgerPiiScrubber(Ledger, (_, _) => Task.FromResult(++calls == 1)); // passes before, fails after

            var result = await scrubber.ScrubAsync(Backup, false);

            Assert.False(result.Succeeded);
            Assert.Contains("restored", result.Message);
            Assert.Equal(original, LedgerText);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("inside")]
        public async Task Rejects_Missing_Or_Nested_Backup_Directory(string? backup)
        {
            await CreateLegacyLedgerAsync();
            string? path = backup == null ? null : Path.Combine(Ledger, backup);

            var result = await new LedgerPiiScrubber(Ledger).ScrubAsync(path, false);

            Assert.False(result.Succeeded);
            Assert.Contains(RawId, LedgerText);
        }

        [Fact]
        public async Task Rejects_A_Non_Empty_Backup_Directory()
        {
            await CreateLegacyLedgerAsync();
            Directory.CreateDirectory(Backup);
            File.WriteAllText(Path.Combine(Backup, "earlier.jsonl"), "keep me");

            var result = await new LedgerPiiScrubber(Ledger).ScrubAsync(Backup, false);

            Assert.False(result.Succeeded);
            Assert.Equal("keep me", File.ReadAllText(Path.Combine(Backup, "earlier.jsonl")));
        }

        [Fact]
        public async Task Resets_Replication_Checkpoints_Because_Offsets_Moved()
        {
            await CreateLegacyLedgerAsync();
            string replication = Path.Combine(Ledger, ".replication");
            Directory.CreateDirectory(replication);
            File.WriteAllText(Path.Combine(replication, "clickhouse.checkpoint.json"), "{\"FileName\":\"x\",\"Offset\":123}");

            var result = await new LedgerPiiScrubber(Ledger).ScrubAsync(Backup, false);

            Assert.True(result.Succeeded);
            Assert.Equal(ExpectedRemovedCheckpoints, result.RemovedCheckpoints);
            Assert.False(File.Exists(Path.Combine(replication, "clickhouse.checkpoint.json")));
        }

        public static TheoryData<string[], int> InvalidCliArgumentCases { get; } = new()
        {
            { [], 2 },
            { ["unknown"], 2 },
            { ["scrub-raw-pii"], 2 },
            { ["scrub-raw-pii", "--storage", "x"], 2 },
            { ["scrub-raw-pii", "--storage", "x", "--backup", "y", "--dry-run"], 2 },
            { ["scrub-raw-pii", "--storage", "x", "--bogus"], 2 },
        };

        [Theory]
        [MemberData(nameof(InvalidCliArgumentCases))]
        public async Task Cli_Rejects_Invalid_Arguments(string[] args, int expectedExitCode)
        {
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            Assert.Equal(expectedExitCode, await LedgerCommand.RunAsync(args, stdout, stderr));
            Assert.Contains("Usage", stderr.ToString());
        }

        [Fact]
        public async Task Cli_Scrubs_And_Returns_Zero()
        {
            await CreateLegacyLedgerAsync();
            var stdout = new StringWriter();

            int code = await LedgerCommand.RunAsync(new[] { "scrub-raw-pii", "--storage", Ledger, "--backup", Backup }, stdout, new StringWriter());

            Assert.Equal(0, code);
            Assert.Contains("lines changed: 2", stdout.ToString());
            Assert.DoesNotContain(RawId, LedgerText);
        }
    }
}
