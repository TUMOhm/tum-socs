// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Audit;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Audit;
using Tum.Siem.Server.Cli;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// End-to-end verification of WORM cold archiving, isolated DR restore-and-verify drills,
/// retention-purge archive guard, CLI exit codes, path-traversal protection, WORM audit logging,
/// and fail-closed admin RBAC.
/// </summary>
public sealed class WormArchiveAndDrDrillTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "worm_archive_dr_" + Guid.NewGuid().ToString("N"));

    public WormArchiveAndDrDrillTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        if (Directory.Exists(_root))
        {
            try { Directory.Delete(_root, recursive: true); } catch { }
        }
    }

    private string SubDir(string name)
    {
        string path = Path.Combine(_root, name);
        Directory.CreateDirectory(path);
        return path;
    }

    /// <summary>
    /// Builds an authentic multi-day SHA-256 (or v3 HMAC-SHA256) chained WORM ledger spanning
    /// the given UTC dates with <paramref name="entriesPerDay"/> records per day.
    /// </summary>
    private static async Task<List<string>> SeedMultiDayLedgerAsync(
        string ledgerDir,
        DateOnly[] days,
        int entriesPerDay = 3,
        byte[]? hmacKey = null)
    {
        Directory.CreateDirectory(ledgerDir);
        var options = new TumLogOptions
        {
            StorageDirectory = ledgerDir,
            LedgerHmacKey = hmacKey
        };
        var chain = new TamperProofLogChain(options);

        int total = days.Length * entriesPerDay;
        for (int i = 0; i < total; i++)
        {
            DateOnly day = days[i / entriesPerDay];
            var ts = new DateTimeOffset(day.Year, day.Month, day.Day, 10, i % 60, 0, TimeSpan.Zero);
            await chain.AppendEntryAsync(new TumLogEntry
            {
                EventName = $"SEC.EVENT.{i}",
                StandardAction = "AUTH.LOGIN",
                Category = LogCategory.AuditTrail,
                UserId = $"user-{i}",
                PayloadSanitized = $"authentic-record-{i:D4}",
                TimestampUtc = ts
            });
        }

        // Collect lines from all generated files in LedgerFileOrder (safe even if loop crosses UTC midnight)
        // and redistribute across the requested UTC day files, preserving exact byte order and cryptographic chaining.
        var generatedFiles = LedgerFileOrder.Sort(Directory.GetFiles(ledgerDir, "tumlog_*.jsonl"));
        Assert.NotEmpty(generatedFiles);
        var collectedLines = new List<string>(total);
        foreach (string genFile in generatedFiles)
        {
            collectedLines.AddRange(await File.ReadAllLinesAsync(genFile));
            File.Delete(genFile);
        }

        string[] allLines = collectedLines.ToArray();
        Assert.Equal(total, allLines.Length);

        var createdFiles = new List<string>();
        for (int d = 0; d < days.Length; d++)
        {
            string fileName = LedgerFileOrder.FileNameFor(days[d].ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
            string filePath = Path.Combine(ledgerDir, fileName);
            var slice = allLines.Skip(d * entriesPerDay).Take(entriesPerDay).ToArray();
            await File.WriteAllTextAsync(filePath, string.Join("\n", slice) + "\n", new UTF8Encoding(false));
            createdFiles.Add(filePath);
        }

        // Verify seeded multi-day ledger is genuinely intact under TamperProofLogChain.
        var verifiedChain = new TamperProofLogChain(options);
        Assert.True(await verifiedChain.VerifyChainIntegrityAsync());
        return createdFiles;
    }

    [Fact]
    public async Task Archive_And_Restore_RoundTrip_Copies_Only_Aged_Sealed_Segments_And_Verifies_Cleanly()
    {
        string ledgerDir = SubDir("rt_ledger");
        string archiveDir = SubDir("rt_archive");
        string restoreDir = Path.Combine(_root, "rt_restore");

        var today = new DateOnly(2026, 12, 10);
        var days = new[]
        {
            today.AddDays(-60),
            today.AddDays(-45),
            today.AddDays(-30),
            today.AddDays(-5),  // too young for ArchiveAfterDays = 30
            today               // active today segment, never archived
        };
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, days, entriesPerDay: 4);

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archiver = new WormColdArchiver(ledgerDir, target);

        var archiveResult = await archiver.ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);

        Assert.True(archiveResult.Succeeded, archiveResult.Message);
        Assert.Equal(3, archiveResult.ArchivedSegmentCount);
        Assert.Equal(2, archiveResult.SkippedActiveOrNotAgedCount);
        Assert.Equal(12, archiveResult.TotalRecordCount);
        Assert.NotNull(archiveResult.Manifest);
        Assert.Equal(1, archiveResult.Manifest!.FirstRecordSeq);
        Assert.Equal(12, archiveResult.Manifest.LastRecordSeq);
        Assert.True(archiveResult.Manifest.VerifyManifestSha256());

        // Live segments are NEVER moved or deleted by archiving.
        foreach (string liveFile in liveFiles)
        {
            Assert.True(File.Exists(liveFile), $"Live segment '{liveFile}' must remain untouched.");
        }

        // Re-running archiving is idempotent and skips already-archived segments.
        var secondRun = await archiver.ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(secondRun.Succeeded);
        Assert.Equal(0, secondRun.ArchivedSegmentCount);
        Assert.Equal(3, secondRun.SkippedAlreadyArchivedCount);

        // DR drill restores into isolated target directory and verifies hashes, Merkle root, and seq continuity.
        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(archiveResult.ArchiveId);
        var runner = new WormDrDrillRunner();
        var report = await runner.RunDrillAsync(bundleDir, restoreDir);

        Assert.True(report.Passed, report.Summary);
        Assert.True(report.ManifestValid);
        Assert.True(report.AllFileHashesValid);
        Assert.True(report.MerkleChainValid);
        Assert.True(report.SequenceContinuous);
        Assert.Equal(3, report.ExpectedSegmentCount);
        Assert.Equal(3, report.RestoredSegmentCount);
        Assert.Equal(3, report.VerifiedSegmentCount);
        Assert.Equal(0, report.MissingSegmentCount);
        Assert.Equal(0, report.TamperedCount);
        Assert.Equal(0, report.GapCount);
        Assert.Equal(12, report.VerifiedRecordCount);
        Assert.Equal(1, report.VerifiedFirstRecordSeq);
        Assert.Equal(12, report.VerifiedLastRecordSeq);
        Assert.Equal(archiveResult.Manifest.MerkleRoot, report.RecomputedMerkleRoot);
        Assert.Equal(archiveResult.Manifest.ChainHeadHash, report.RecomputedChainHeadHash);
        Assert.Empty(report.Findings);
        Assert.True(report.VerifyReportSha256());

        string reportFile = Path.Combine(restoreDir, WormDrDrillReport.DefaultReportFileName);
        Assert.True(File.Exists(reportFile));
        var parsedReport = JsonSerializer.Deserialize(
            await File.ReadAllBytesAsync(reportFile),
            TumLogJsonSerializerContext.Default.WormDrDrillReport);
        Assert.NotNull(parsedReport);
        Assert.True(parsedReport!.VerifyReportSha256());
    }

    [Fact]
    public async Task Incremental_Archive_Of_Later_Sealed_Segment_Verifies_With_Prior_Chain_Anchor()
    {
        string ledgerDir = SubDir("inc_ledger");
        string archiveDir = SubDir("inc_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today.AddDays(-20), today], entriesPerDay: 3);

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archiver = new WormColdArchiver(ledgerDir, target);

        // First archive only segments >= 30 days old (day -40).
        var first = await archiver.ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(first.Succeeded);
        Assert.Equal(1, first.ArchivedSegmentCount);
        Assert.Equal(1, first.Manifest!.FirstRecordSeq);
        Assert.Equal(3, first.Manifest.LastRecordSeq);

        // Later archive with threshold 15 days archives ONLY day -20 (skipping day -40).
        var second = await archiver.ArchiveEligibleSegmentsAsync(archiveAfterDays: 15, utcToday: today);
        Assert.True(second.Succeeded);
        Assert.Equal(1, second.ArchivedSegmentCount);
        Assert.Equal(1, second.SkippedAlreadyArchivedCount);
        Assert.Equal(4, second.Manifest!.FirstRecordSeq);
        Assert.Equal(6, second.Manifest.LastRecordSeq);
        Assert.Equal(first.Manifest.ChainHeadHash, second.Manifest.InitialPreviousEntryHash);
        Assert.Equal(first.Manifest.MerkleRoot, second.Manifest.InitialMerkleRoot);

        // DR drill on the incremental bundle verifies cleanly against its anchor.
        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(second.ArchiveId);
        var report = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "inc_restore"));
        Assert.True(report.Passed, report.Summary);
        Assert.Equal(4, report.VerifiedFirstRecordSeq);
        Assert.Equal(6, report.VerifiedLastRecordSeq);
    }

    [Fact]
    public async Task HmacKeyed_V3_Ledger_Archive_And_DrDrill_Pass_With_Key_And_Fail_Closed_Without_Key()
    {
        byte[] hmacKey = RandomNumberGenerator.GetBytes(32);
        string ledgerDir = SubDir("v3_ledger");
        string archiveDir = SubDir("v3_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 3, hmacKey: hmacKey);

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archiver = new WormColdArchiver(ledgerDir, target, hmacKey: hmacKey);
        var archive = await archiver.ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(archive.Succeeded, archive.Message);
        Assert.Equal("hmac-sha256", archive.Manifest!.HashMode);

        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(archive.ArchiveId);

        // With correct key -> PASS.
        var passReport = await new WormDrDrillRunner(hmacKey: hmacKey).RunDrillAsync(bundleDir, Path.Combine(_root, "v3_restore_ok"));
        Assert.True(passReport.Passed, passReport.Summary);

        // Without key -> FAIL CLOSED.
        var failReport = await new WormDrDrillRunner(hmacKey: null).RunDrillAsync(bundleDir, Path.Combine(_root, "v3_restore_nokey"));
        Assert.False(failReport.Passed);
        Assert.True(failReport.TamperedCount > 0);
        Assert.Contains(failReport.Findings, f => f.Code == "RECORD_TAMPERED");
    }

    [Fact]
    public async Task DrDrill_Detects_Single_Byte_Tamper_With_Exact_File_And_Byte_Offset()
    {
        string ledgerDir = SubDir("tamp_ledger");
        string archiveDir = SubDir("tamp_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-50), today.AddDays(-40), today], entriesPerDay: 3);

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archive = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(archive.Succeeded);

        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(archive.ArchiveId);
        string seg2Name = archive.Manifest!.Segments[1].FileName;
        string seg2Path = Path.Combine(bundleDir, seg2Name);
        byte[] originalBytes = await File.ReadAllBytesAsync(seg2Path);

        // Case 1: Flip 1 byte in record 2's payload (valid JSON, broken entry hash).
        int firstNewline = Array.IndexOf(originalBytes, (byte)'\n');
        Assert.True(firstNewline > 0);
        long expectedRecord2Offset = firstNewline + 1;
        string fullText = Encoding.UTF8.GetString(originalBytes);
        int payloadIdx = fullText.IndexOf("authentic-record-0004", StringComparison.Ordinal);
        Assert.True(payloadIdx > expectedRecord2Offset);

        byte[] payloadTampered = (byte[])originalBytes.Clone();
        payloadTampered[payloadIdx] = (byte)'X'; // single-byte flip
        await File.WriteAllBytesAsync(seg2Path, payloadTampered);

        var report1 = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "tamp_restore_1"));
        Assert.False(report1.Passed);
        Assert.False(report1.AllFileHashesValid);
        Assert.False(report1.MerkleChainValid);
        Assert.True(report1.TamperedCount >= 1);
        var recordFinding = Assert.Single(report1.Findings, f => f.Code == "RECORD_TAMPERED");
        Assert.Equal(seg2Name, recordFinding.FileName);
        Assert.Equal(expectedRecord2Offset, recordFinding.ByteOffset);
        Assert.Equal(2, recordFinding.LineNumber);
        Assert.True(report1.VerifyReportSha256());

        // Case 2: Flip 1 byte breaking JSON syntax (opening quote of first property on record 2) -> exact byte offset reported.
        byte[] syntaxTampered = (byte[])originalBytes.Clone();
        syntaxTampered[expectedRecord2Offset + 1] = (byte)'X'; // breaks JSON object property syntax
        await File.WriteAllBytesAsync(seg2Path, syntaxTampered);

        var report2 = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "tamp_restore_2"));
        Assert.False(report2.Passed);
        var parseFinding = Assert.Single(report2.Findings, f => f.Code == "RECORD_PARSE_ERROR");
        Assert.Equal(seg2Name, parseFinding.FileName);
        Assert.NotNull(parseFinding.ByteOffset);
        Assert.True(parseFinding.ByteOffset >= expectedRecord2Offset);

        // Case 3: Append 1 whitespace byte (all entries still parse & hash, yet raw file SHA-256 fails) -> detected with file + offset.
        byte[] whitespaceTampered = originalBytes.Concat([(byte)' ']).ToArray();
        await File.WriteAllBytesAsync(seg2Path, whitespaceTampered);

        var report3 = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "tamp_restore_3"));
        Assert.False(report3.Passed);
        Assert.False(report3.AllFileHashesValid);
        Assert.True(report3.TamperedCount >= 1);
        var hashFinding = Assert.Single(report3.Findings, f => f.Code == "SEGMENT_HASH_MISMATCH");
        Assert.Equal(seg2Name, hashFinding.FileName);
        Assert.Equal(originalBytes.Length, hashFinding.ByteOffset);
    }

    [Fact]
    public async Task DrDrill_Detects_Deleted_Segment_As_Missing_With_Sequence_Gap()
    {
        string ledgerDir = SubDir("miss_ledger");
        string archiveDir = SubDir("miss_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-50), today.AddDays(-40), today], entriesPerDay: 3);

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archive = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(archive.Succeeded);

        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(archive.ArchiveId);
        string deletedName = archive.Manifest!.Segments[0].FileName;
        File.Delete(Path.Combine(bundleDir, deletedName));

        var report = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "miss_restore"));

        Assert.False(report.Passed);
        Assert.False(report.AllFileHashesValid);
        Assert.False(report.MerkleChainValid);
        Assert.False(report.SequenceContinuous);
        Assert.Equal(1, report.MissingSegmentCount);
        Assert.True(report.GapCount >= 3);
        var missingFinding = Assert.Single(report.Findings, f => f.Code == "SEGMENT_MISSING");
        Assert.Equal(deletedName, missingFinding.FileName);
    }

    [Fact]
    public async Task DrDrill_Detects_Reordered_Segments_And_Reordered_Lines_As_Chain_Failure()
    {
        string ledgerDir = SubDir("reord_ledger");
        string archiveDir = SubDir("reord_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-50), today.AddDays(-40), today], entriesPerDay: 3);

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archive = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(archive.Succeeded);

        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(archive.ArchiveId);
        string manifestPath = Path.Combine(bundleDir, WormArchiveManifest.ManifestFileName);
        byte[] originalManifestBytes = await File.ReadAllBytesAsync(manifestPath);

        // Case A: Reorder segments in the manifest AND recompute ManifestSha256 -> caught by order & chain checks!
        var reorderedManifest = JsonSerializer.Deserialize(originalManifestBytes, TumLogJsonSerializerContext.Default.WormArchiveManifest)!;
        reorderedManifest.Segments.Reverse();
        reorderedManifest.ManifestSha256 = reorderedManifest.ComputeManifestSha256();
        await File.WriteAllBytesAsync(manifestPath, JsonSerializer.SerializeToUtf8Bytes(reorderedManifest, TumLogIndentedJsonSerializerContext.Default.WormArchiveManifest));

        var reportA = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "reord_restore_a"));
        Assert.False(reportA.Passed);
        Assert.False(reportA.MerkleChainValid);
        Assert.Contains(reportA.Findings, f => f.Code == "SEGMENT_ORDER_INVALID");
        Assert.Contains(reportA.Findings, f => f.Code == "CHAIN_LINK_BROKEN");

        // Restore valid manifest, then Case B: swap two lines inside segment 1.
        await File.WriteAllBytesAsync(manifestPath, originalManifestBytes);
        string seg1Path = Path.Combine(bundleDir, archive.Manifest!.Segments[0].FileName);
        string[] seg1Lines = await File.ReadAllLinesAsync(seg1Path);
        (seg1Lines[0], seg1Lines[1]) = (seg1Lines[1], seg1Lines[0]);
        await File.WriteAllTextAsync(seg1Path, string.Join("\n", seg1Lines) + "\n", new UTF8Encoding(false));

        var reportB = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "reord_restore_b"));
        Assert.False(reportB.Passed);
        Assert.False(reportB.MerkleChainValid);
        Assert.Contains(reportB.Findings, f => f.Code == "CHAIN_LINK_BROKEN");
    }

    [Fact]
    public async Task DrDrill_Detects_Tampered_Manifest_Tampered_Signature_And_Path_Traversal()
    {
        string ledgerDir = SubDir("man_ledger");
        string archiveDir = SubDir("man_archive");
        string keyPath = Path.Combine(_root, "custody.p8");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);

        using var custody = new SoftwareKeyCustody(keyPath);
        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archiver = new WormColdArchiver(
            ledgerDir,
            target,
            signManifest: payload => new WormArtifactSignature(
                custody.KeyId, custody.Algorithm, Convert.ToBase64String(custody.PublicKeySpki), Convert.ToBase64String(custody.Sign(payload))));

        var archive = await archiver.ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(archive.Succeeded);

        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(archive.ArchiveId);
        string manifestPath = Path.Combine(bundleDir, WormArchiveManifest.ManifestFileName);
        byte[] validManifestBytes = await File.ReadAllBytesAsync(manifestPath);

        // Baseline: signed manifest passes cleanly.
        var okReport = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "man_restore_ok"));
        Assert.True(okReport.Passed, okReport.Summary);
        Assert.True(okReport.ManifestSignatureVerified);

        // Case 1: Tamper manifest field without updating hash -> MANIFEST_TAMPERED.
        var tampered = JsonSerializer.Deserialize(validManifestBytes, TumLogJsonSerializerContext.Default.WormArchiveManifest)!;
        tampered.ArchiveToolVersion = "9.9.9-tampered";
        await File.WriteAllBytesAsync(manifestPath, JsonSerializer.SerializeToUtf8Bytes(tampered, TumLogIndentedJsonSerializerContext.Default.WormArchiveManifest));

        var tamperReport = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "man_restore_tamper"));
        Assert.False(tamperReport.Passed);
        Assert.False(tamperReport.ManifestValid);
        Assert.Contains(tamperReport.Findings, f => f.Code == "MANIFEST_TAMPERED");
        Assert.False(tamperReport.ManifestSignatureVerified);

        // Case 2: Re-hash tampered manifest (but signature stays invalid) -> MANIFEST_SIGNATURE_INVALID.
        tampered.ManifestSha256 = tampered.ComputeManifestSha256();
        await File.WriteAllBytesAsync(manifestPath, JsonSerializer.SerializeToUtf8Bytes(tampered, TumLogIndentedJsonSerializerContext.Default.WormArchiveManifest));

        var sigReport = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "man_restore_sig"));
        Assert.False(sigReport.Passed);
        Assert.False(sigReport.ManifestValid);
        Assert.False(sigReport.ManifestSignatureVerified);
        Assert.Contains(sigReport.Findings, f => f.Code == "MANIFEST_SIGNATURE_INVALID");

        // Case 3: Path traversal in manifest segment fileName -> SEGMENT_PATH_INVALID.
        var traversal = JsonSerializer.Deserialize(validManifestBytes, TumLogJsonSerializerContext.Default.WormArchiveManifest)!;
        traversal.Segments[0].FileName = "../../outside.jsonl";
        traversal.ManifestSha256 = traversal.ComputeManifestSha256();
        traversal.ManifestSignatureBase64 = null;
        traversal.PublicKeySpkiBase64 = null;
        await File.WriteAllBytesAsync(manifestPath, JsonSerializer.SerializeToUtf8Bytes(traversal, TumLogIndentedJsonSerializerContext.Default.WormArchiveManifest));

        var travReport = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "man_restore_trav"));
        Assert.False(travReport.Passed);
        Assert.Contains(travReport.Findings, f => f.Code == "SEGMENT_PATH_INVALID");
    }

    [Fact]
    public async Task RetentionPurge_Refuses_Unarchived_Segment_When_Guard_Enabled_And_Allows_After_Archive()
    {
        string ledgerDir = SubDir("purge_ledger");
        string archiveDir = SubDir("purge_archive");
        var today = new DateOnly(2026, 12, 10);
        var expiredDay = today.AddDays(-120);   // expired (> 90d)
        var frozenDay = today.AddDays(-110);    // expired (> 90d), but legally frozen
        var retainedDay = today.AddDays(-45);   // inside 90d retention

        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [expiredDay, frozenDay, retainedDay, today], entriesPerDay: 2);
        string expiredFile = liveFiles[0];
        string frozenFile = liveFiles[1];
        string retainedFile = liveFiles[2];
        string todayFile = liveFiles[3];

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var purger = new WormRetentionPurger();

        ValueTask<bool> FreezePolicy(DateOnly day, System.Threading.CancellationToken _)
            => ValueTask.FromResult(day == frozenDay);

        // 1. Guard enabled, nothing archived yet -> REFUSES to delete expiredFile.
        var refused = await purger.PurgeExpiredSegmentsAsync(
            ledgerDir, wormRetentionDays: 90, requireArchiveBeforePurge: true, archiveTarget: target,
            isSegmentFrozenAsync: FreezePolicy, utcToday: today, dryRun: false);

        Assert.False(refused.Succeeded);
        Assert.Single(refused.RefusedUnarchivedSegments, Path.GetFileName(expiredFile));
        Assert.Empty(refused.PurgedSegments);
        Assert.Single(refused.SkippedFrozenSegments, Path.GetFileName(frozenFile));
        Assert.True(File.Exists(expiredFile));
        Assert.True(File.Exists(frozenFile));
        Assert.True(File.Exists(retainedFile));
        Assert.True(File.Exists(todayFile));

        // 2. Guard enabled with null archive target -> fails closed and still refuses.
        var refusedNoTarget = await purger.PurgeExpiredSegmentsAsync(
            ledgerDir, wormRetentionDays: 90, requireArchiveBeforePurge: true, archiveTarget: null,
            isSegmentFrozenAsync: FreezePolicy, utcToday: today, dryRun: false);
        Assert.False(refusedNoTarget.Succeeded);
        Assert.True(File.Exists(expiredFile));

        // 3. Archive aged segments (>= 100d old), then tamper archived copy -> guard STILL refuses!
        var archive = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(archiveAfterDays: 100, utcToday: today);
        Assert.True(archive.Succeeded);
        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(archive.ArchiveId);
        string archivedExpiredCopy = Path.Combine(bundleDir, Path.GetFileName(expiredFile));
        byte[] goodCopy = await File.ReadAllBytesAsync(archivedExpiredCopy);
        byte[] badCopy = (byte[])goodCopy.Clone();
        badCopy[5] ^= 0xFF;
        await File.WriteAllBytesAsync(archivedExpiredCopy, badCopy);

        var refusedCorruptArchive = await purger.PurgeExpiredSegmentsAsync(
            ledgerDir, wormRetentionDays: 90, requireArchiveBeforePurge: true, archiveTarget: target,
            isSegmentFrozenAsync: FreezePolicy, utcToday: today, dryRun: false);
        Assert.False(refusedCorruptArchive.Succeeded);
        Assert.True(File.Exists(expiredFile));

        // 4. Restore intact archived copy -> purge succeeds for expiredFile only!
        await File.WriteAllBytesAsync(archivedExpiredCopy, goodCopy);
        var allowed = await purger.PurgeExpiredSegmentsAsync(
            ledgerDir, wormRetentionDays: 90, requireArchiveBeforePurge: true, archiveTarget: target,
            isSegmentFrozenAsync: FreezePolicy, utcToday: today, dryRun: false);

        Assert.True(allowed.Succeeded, allowed.Message);
        Assert.Single(allowed.PurgedSegments, Path.GetFileName(expiredFile));
        Assert.Empty(allowed.RefusedUnarchivedSegments);
        Assert.False(File.Exists(expiredFile));
        Assert.True(File.Exists(frozenFile));    // legal hold preserved
        Assert.True(File.Exists(retainedFile));  // within 90d preserved
        Assert.True(File.Exists(todayFile));     // active day preserved

        // 5. Default guard off (RequireArchiveBeforePurge = false) purges unarchived expired segment when not frozen.
        string ledgerDir2 = SubDir("purge_default_ledger");
        var liveFiles2 = await SeedMultiDayLedgerAsync(ledgerDir2, [expiredDay, today], entriesPerDay: 2);
        var defaultPurge = await purger.PurgeExpiredSegmentsAsync(
            ledgerDir2, wormRetentionDays: 90, requireArchiveBeforePurge: false, archiveTarget: null,
            utcToday: today, dryRun: false);
        Assert.True(defaultPurge.Succeeded);
        Assert.Single(defaultPurge.PurgedSegments, Path.GetFileName(liveFiles2[0]));
        Assert.False(File.Exists(liveFiles2[0]));
        Assert.True(File.Exists(liveFiles2[1]));
    }

    [Fact]
    public async Task Cli_Archive_And_DrDrill_Return_Zero_On_Pass_And_NonZero_On_Failure_Or_Usage_Error()
    {
        string ledgerDir = SubDir("cli_ledger");
        string archiveDir = SubDir("cli_archive");
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today.AddDays(-35), today], entriesPerDay: 2);

        // Usage errors -> exit code 2.
        Assert.Equal(2, await RunCliAsync(["archive"], new StringWriter(), new StringWriter()));
        Assert.Equal(2, await RunCliAsync(["dr-drill", "--archive", archiveDir], new StringWriter(), new StringWriter()));

        // CLI archive -> exit code 0.
        var archiveOut = new StringWriter();
        var archiveErr = new StringWriter();
        int archiveExit = await RunCliAsync(
            ["archive", "--storage", ledgerDir, "--archive", archiveDir, "--after-days", "30"],
            archiveOut, archiveErr);
        Assert.Equal(0, archiveExit);
        Assert.Contains("segments: 2", archiveOut.ToString());

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var manifests = await target.ListManifestsAsync();
        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(manifests.Single().ArchiveId);

        // CLI dr-drill on intact archive -> exit code 0, report written.
        string restoreOk = Path.Combine(_root, "cli_restore_ok");
        string reportPath = Path.Combine(_root, "cli_report.json");
        var drillOut = new StringWriter();
        var drillErr = new StringWriter();
        int drillExit = await RunCliAsync(
            ["dr-drill", "--archive", bundleDir, "--restore", restoreOk, "--report", reportPath],
            drillOut, drillErr);
        Assert.Equal(0, drillExit);
        Assert.Contains("passed: True", drillOut.ToString());
        Assert.True(File.Exists(reportPath));

        // Tamper 1 byte in archived segment -> CLI dr-drill exits non-zero (1) and reports file + offset on stderr.
        string segPath = Path.Combine(bundleDir, manifests.Single().Segments[0].FileName);
        byte[] bytes = await File.ReadAllBytesAsync(segPath);
        bytes[10] ^= 0x01;
        await File.WriteAllBytesAsync(segPath, bytes);

        var failOut = new StringWriter();
        var failErr = new StringWriter();
        int failExit = await RunCliAsync(
            ["dr-drill", "--archive", bundleDir, "--restore", Path.Combine(_root, "cli_restore_fail")],
            failOut, failErr);
        Assert.Equal(1, failExit);
        Assert.Contains(manifests.Single().Segments[0].FileName, failErr.ToString());
        Assert.Contains("@", failErr.ToString());
    }

    [Fact]
    public async Task Api_Enforces_Admin_Rbac_Blocks_Path_Traversal_Audits_To_Worm_And_Runs_Full_Lifecycle()
    {
        string storageDir = SubDir("api_storage");
        string archiveDir = SubDir("api_archive");
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        var liveFiles = await SeedMultiDayLedgerAsync(storageDir, [today.AddDays(-120), today.AddDays(-40), today], entriesPerDay: 2);
        string expiredLiveFile = liveFiles[0];

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = storageDir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_worm_archive",
            ["Siem:WormRetentionDays"] = "90",
            ["Siem:WormArchive:Enabled"] = "false",
            ["Siem:WormArchive:ArchiveDirectory"] = archiveDir,
            ["Siem:WormArchive:ArchiveAfterDays"] = "30",
            ["Siem:WormArchive:RequireArchiveBeforePurge"] = "true",
            ["Auth:SigningKey"] = "worm-archive-test-signing-key-32-bytes-minimum!!!",
            ["Auth:AdminPassword"] = "ArchiveAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(WormArchiveController).Assembly);

        await using var app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();

        // Provision Analyst and ComplianceAuditor users via IAuthService to verify strict Admin-only RBAC.
        var auth = app.Services.GetRequiredService<IAuthService>();
        auth.CreateUser(new CreateUserRequest
        {
            Username = "analyst_arch",
            Password = "AnalystUser!2026",
            Role = AdminUserRoles.SocAnalyst
        });
        auth.CreateUser(new CreateUserRequest
        {
            Username = "auditor_arch",
            Password = "AuditorUser!2026",
            Role = AdminUserRoles.ComplianceAuditor
        });

        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

        // 1. Unauthenticated -> 401 on all endpoints.
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/worm/archive/status")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/worm/archive/list")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("/api/worm/archive/run", new TriggerWormArchiveRequest())).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("/api/worm/archive/dr-drill", new RunWormDrDrillRequest { ArchiveId = "a1" })).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("/api/worm/archive/retention/purge", new RunWormRetentionPurgeRequest { DryRun = true })).StatusCode);

        // 2. SocAnalyst -> 403 Forbidden on all endpoints.
        await LoginAsync(client, "analyst_arch", "AnalystUser!2026");
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/worm/archive/status")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/worm/archive/list")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/worm/archive/run", new TriggerWormArchiveRequest())).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/worm/archive/dr-drill", new RunWormDrDrillRequest { ArchiveId = "a1" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/worm/archive/retention/purge", new RunWormRetentionPurgeRequest { DryRun = true })).StatusCode);

        // 3. ComplianceAuditor -> 403 Forbidden on all endpoints (admin RBAC only).
        await LoginAsync(client, "auditor_arch", "AuditorUser!2026");
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/worm/archive/status")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/worm/archive/list")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/worm/archive/run", new TriggerWormArchiveRequest())).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/worm/archive/dr-drill", new RunWormDrDrillRequest { ArchiveId = "a1" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/api/worm/archive/retention/purge", new RunWormRetentionPurgeRequest { DryRun = true })).StatusCode);

        // 4. Administrator: purge before archive is REFUSED (409 Conflict) because RequireArchiveBeforePurge = true.
        await LoginAsync(client, "admin", "ArchiveAdmin!2026");
        var statusResp = await client.GetAsync("/api/worm/archive/status");
        Assert.Equal(HttpStatusCode.OK, statusResp.StatusCode);
        var status = (await statusResp.Content.ReadFromJsonAsync<WormArchiveStatusResult>())!;
        Assert.True(status.ArchiveTargetConfigured);
        Assert.True(status.RequireArchiveBeforePurge);

        var purgeBeforeArchive = await client.PostAsJsonAsync("/api/worm/archive/retention/purge", new RunWormRetentionPurgeRequest { DryRun = false });
        Assert.Equal(HttpStatusCode.Conflict, purgeBeforeArchive.StatusCode);
        var refusedBody = (await purgeBeforeArchive.Content.ReadFromJsonAsync<WormRetentionPurgeResult>())!;
        Assert.False(refusedBody.Succeeded);
        Assert.Single(refusedBody.RefusedUnarchivedSegments, Path.GetFileName(expiredLiveFile));
        Assert.True(File.Exists(expiredLiveFile));

        // 5. Administrator triggers manual archive -> copies 2 aged sealed segments, leaves live files intact.
        var runResp = await client.PostAsJsonAsync("/api/worm/archive/run", new TriggerWormArchiveRequest());
        Assert.Equal(HttpStatusCode.OK, runResp.StatusCode);
        var runResult = (await runResp.Content.ReadFromJsonAsync<WormArchiveRunResult>())!;
        Assert.True(runResult.Succeeded);
        Assert.Equal(2, runResult.ArchivedSegmentCount);
        Assert.NotNull(runResult.Manifest);
        Assert.False(string.IsNullOrWhiteSpace(runResult.Manifest!.ManifestSignatureBase64));

        var listResp = await client.GetAsync("/api/worm/archive/list");
        Assert.Equal(HttpStatusCode.OK, listResp.StatusCode);
        var list = (await listResp.Content.ReadFromJsonAsync<List<WormArchiveSummaryDto>>())!;
        Assert.Single(list, x => x.ArchiveId == runResult.ArchiveId && x.IsSigned);

        // 6. Path traversal archiveId is rejected with 400 Bad Request.
        foreach (string badId in new[] { "../secret", "..\\secret", "a/b", "archive..1" })
        {
            var badDrill = await client.PostAsJsonAsync("/api/worm/archive/dr-drill", new RunWormDrDrillRequest { ArchiveId = badId });
            Assert.Equal(HttpStatusCode.BadRequest, badDrill.StatusCode);
        }

        // 7. Administrator runs DR drill via API -> 200 OK, signed-off report passes.
        var drillResp = await client.PostAsJsonAsync("/api/worm/archive/dr-drill", new RunWormDrDrillRequest { ArchiveId = runResult.ArchiveId });
        Assert.Equal(HttpStatusCode.OK, drillResp.StatusCode);
        var drillReport = (await drillResp.Content.ReadFromJsonAsync<WormDrDrillReport>())!;
        Assert.True(drillReport.Passed, drillReport.Summary);
        Assert.True(drillReport.ManifestSignatureVerified);
        Assert.True(drillReport.VerifyReportSha256());
        Assert.True(WormDrDrillRunner.VerifyEmbeddedEcdsaSignature(
            drillReport.ComputeCanonicalPayload(),
            drillReport.PublicKeySpkiBase64,
            drillReport.ReportSignatureBase64,
            drillReport.SignatureAlgorithm));

        // 8. Verify archive and DR drill operations were recorded in the live WORM audit ledger, and chain stays intact!
        var liveLedger = app.Services.GetRequiredService<ITamperProofLogStorage>();
        var recent = await liveLedger.GetRecentEntriesAsync(50);
        Assert.Contains(recent, e => e.EventName == "WORM.ARCHIVE.COMPLETED");
        Assert.Contains(recent, e => e.EventName == "WORM.DR.DRILL.PASSED");
        Assert.Contains(recent, e => e.EventName == "WORM.RETENTION.PURGE.REFUSED");
        Assert.True(await liveLedger.VerifyChainIntegrityAsync());

        // 9. Now that expired segment IS verified-archived, purge succeeds!
        var purgeAfterArchive = await client.PostAsJsonAsync("/api/worm/archive/retention/purge", new RunWormRetentionPurgeRequest { DryRun = false });
        Assert.Equal(HttpStatusCode.OK, purgeAfterArchive.StatusCode);
        var purgedBody = (await purgeAfterArchive.Content.ReadFromJsonAsync<WormRetentionPurgeResult>())!;
        Assert.True(purgedBody.Succeeded);
        Assert.Single(purgedBody.PurgedSegments, Path.GetFileName(expiredLiveFile));
        Assert.False(File.Exists(expiredLiveFile));

        await app.StopAsync();
    }

    [Fact]
    public async Task Api_Fails_Closed_With_503_When_Archive_Target_Unconfigured()
    {
        string storageDir = SubDir("unconf_storage");
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = storageDir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_worm_unconf",
            ["Siem:WormArchive:Enabled"] = "false",
            ["Siem:WormArchive:ArchiveDirectory"] = string.Empty,
            ["Auth:SigningKey"] = "worm-archive-unconf-signing-key-32-bytes-min!!!!!",
            ["Auth:AdminPassword"] = "UnconfAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(WormArchiveController).Assembly);

        await using var app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();

        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
        await LoginAsync(client, "admin", "UnconfAdmin!2026");

        var status = await (await client.GetAsync("/api/worm/archive/status")).Content.ReadFromJsonAsync<WormArchiveStatusResult>();
        Assert.False(status!.ArchiveTargetConfigured);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.PostAsJsonAsync("/api/worm/archive/run", new TriggerWormArchiveRequest())).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.PostAsJsonAsync("/api/worm/archive/dr-drill", new RunWormDrDrillRequest { ArchiveId = "archive-1" })).StatusCode);

        await app.StopAsync();
    }

    [Fact]
    public async Task BackgroundWorker_Archives_Default_And_Provisioned_Tenants_Independently()
    {
        string storageDir = SubDir("mt_storage");
        string archiveDir = SubDir("mt_archive");
        var today = DateOnly.FromDateTime(DateTime.UtcNow);

        // Seed default tenant + tenant-alpha with aged segments.
        await SeedMultiDayLedgerAsync(storageDir, [today.AddDays(-40), today], entriesPerDay: 2);
        string tenantDir = Tum.Siem.Infrastructure.Tenancy.TenantRoutedLedger.TenantDirectory(storageDir, "tenant-alpha");
        await SeedMultiDayLedgerAsync(tenantDir, [today.AddDays(-35), today], entriesPerDay: 3);

        var logOpts = new TumLogOptions { StorageDirectory = storageDir, WormRetentionDays = 90 };
        var defaultChain = new TamperProofLogChain(logOpts);
        var routedLedger = new Tum.Siem.Infrastructure.Tenancy.TenantRoutedLedger(defaultChain, logOpts, null);
        var archiveOpts = Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions
        {
            Enabled = true,
            ArchiveDirectory = archiveDir,
            ArchiveAfterDays = 30,
            RequireArchiveBeforePurge = true
        });

        var svc = new WormArchiveService(
            logOpts,
            archiveOpts,
            routedLedger,
            new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance,
            tenancyEnabled: true);
        var worker = new WormArchiveBackgroundService(
            svc,
            archiveOpts,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveBackgroundService>.Instance);

        await worker.RunSweepOnceAsync(default);

        // Default tenant archive exists at root; tenant-alpha archive exists under tenants/tenant-alpha.
        var defaultTarget = new DirectoryWormArchiveTarget(archiveDir);
        var defaultManifests = await defaultTarget.ListManifestsAsync();
        Assert.Single(defaultManifests);
        Assert.Equal("default", defaultManifests[0].TenantId);
        Assert.Equal(2, defaultManifests[0].TotalRecordCount);

        var alphaTarget = new DirectoryWormArchiveTarget(Path.Combine(archiveDir, "tenants", "tenant-alpha"));
        var alphaManifests = await alphaTarget.ListManifestsAsync();
        Assert.Single(alphaManifests);
        Assert.Equal("tenant-alpha", alphaManifests[0].TenantId);
        Assert.Equal(3, alphaManifests[0].TotalRecordCount);

        // DR drill passes independently for both tenants.
        var defaultDrill = await new WormDrDrillRunner().RunDrillAsync(
            await defaultTarget.ResolveArchiveBundleDirectoryAsync(defaultManifests[0].ArchiveId),
            Path.Combine(_root, "mt_restore_default"));
        Assert.True(defaultDrill.Passed, defaultDrill.Summary);

        var alphaDrill = await new WormDrDrillRunner().RunDrillAsync(
            await alphaTarget.ResolveArchiveBundleDirectoryAsync(alphaManifests[0].ArchiveId),
            Path.Combine(_root, "mt_restore_alpha"));
        Assert.True(alphaDrill.Passed, alphaDrill.Summary);
    }

    [Fact]
    public async Task Null_Segment_Entry_In_Manifest_Is_Skipped_During_Listing_And_Writes_Failed_Drill_Report()
    {
        string ledgerDir = SubDir("nullseg_ledger");
        string archiveDir = SubDir("nullseg_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var validArchive = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(validArchive.Succeeded);

        // Plant a damaged bundle whose manifest contains a null element inside "Segments".
        string badBundleDir = Path.Combine(archiveDir, "archive-20261210000000-badnull1");
        Directory.CreateDirectory(badBundleDir);
        string damagedJson = """
            {
              "SchemaVersion": 1,
              "ArchiveId": "archive-20261210000000-badnull1",
              "CreatedAtUtc": "2026-12-10T00:00:00Z",
              "TenantId": "default",
              "Segments": [null],
              "ManifestSha256": "deadbeef"
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(badBundleDir, WormArchiveManifest.ManifestFileName), damagedJson);

        // ListManifestsAsync must skip the damaged manifest and still return the valid one without throwing.
        var listed = await target.ListManifestsAsync();
        Assert.Single(listed);
        Assert.Equal(validArchive.ArchiveId, listed[0].ArchiveId);

        // VerifyManifestSha256 directly returns false without NullReferenceException.
        var parsedBad = JsonSerializer.Deserialize(damagedJson, TumLogJsonSerializerContext.Default.WormArchiveManifest)!;
        Assert.False(parsedBad.HasNonNullSegments());
        Assert.False(parsedBad.VerifyManifestSha256());

        // DR drill must not throw; it must finalize and write a failed report.
        string restoreDir = Path.Combine(_root, "nullseg_restore");
        var report = await new WormDrDrillRunner().RunDrillAsync(badBundleDir, restoreDir);
        Assert.False(report.Passed);
        Assert.False(report.ManifestValid);
        Assert.Contains(report.Findings, f => f.Code == "MANIFEST_INVALID_SCHEMA");
        Assert.True(File.Exists(Path.Combine(restoreDir, WormDrDrillReport.DefaultReportFileName)));
    }

    [Fact]
    public async Task SealCompletedDayCheckpointsAsync_Honors_Cancellation_And_Releases_Lock()
    {
        string ledgerDir = SubDir("seal_cancel_ledger");
        // The append below names its file by the real UTC date, so the sealing cutoff must come from the same clock.
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-5), today.AddDays(-4), today], entriesPerDay: 3);
        foreach (string cp in Directory.GetFiles(ledgerDir, "*.checkpoint.json"))
        {
            File.Delete(cp);
        }

        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir });
        foreach (string cp in Directory.GetFiles(ledgerDir, "*.checkpoint.json"))
        {
            File.Delete(cp);
        }
        using var cts = new System.Threading.CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => chain.SealCompletedDayCheckpointsAsync(today, cts.Token));

        // Lock must have been released so subsequent appends and sealing succeed normally.
        var receipt = await chain.AppendEntryAsync(new TumLogEntry
        {
            EventName = "POST.CANCEL.APPEND",
            StandardAction = "TEST",
            Category = LogCategory.AuditTrail,
            UserId = "tester",
            PayloadSanitized = "ok"
        });
        Assert.False(string.IsNullOrEmpty(receipt.EntryHashSha256));

        int sealedCount = await chain.SealCompletedDayCheckpointsAsync(today);
        Assert.Equal(2, sealedCount);
    }

    [Fact]
    public async Task SealCompletedDayCheckpointsAsync_Cancelled_After_Acquiring_The_Lock_Writes_Nothing_And_Releases_It()
    {
        string ledgerDir = SubDir("seal_cancel_held_ledger");
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-5), today.AddDays(-4), today], entriesPerDay: 3);
        foreach (string cp in Directory.GetFiles(ledgerDir, "*.checkpoint.json"))
        {
            File.Delete(cp);
        }

        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir });
        foreach (string cp in Directory.GetFiles(ledgerDir, "*.checkpoint.json"))
        {
            File.Delete(cp);
        }

        // Cancelled while the sealer already holds the append lock (the token was live when it was acquired).
        using var cts = new System.Threading.CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => chain.SealCompletedDayCheckpointsAsync(today, cts.Token, afterLockAcquired: cts.Cancel));
        Assert.Empty(Directory.GetFiles(ledgerDir, "*.checkpoint.json"));

        // A leaked lock fails here with a timeout instead of hanging the run.
        var receipt = await chain.AppendEntryAsync(new TumLogEntry
        {
            EventName = "POST.CANCEL.HELD.APPEND",
            StandardAction = "TEST",
            Category = LogCategory.AuditTrail,
            UserId = "tester",
            PayloadSanitized = "ok"
        }).WaitAsync(TimeSpan.FromSeconds(20));
        Assert.False(string.IsNullOrEmpty(receipt.EntryHashSha256));

        // Boundary: the same call with a token that stays live seals both completed days.
        Assert.Equal(2, await chain.SealCompletedDayCheckpointsAsync(today, default, afterLockAcquired: null).WaitAsync(TimeSpan.FromSeconds(20)));
    }

    [Fact]
    public async Task Archive_Isolation_Rejects_Symlink_Or_Junction_Into_Live_Ledger_And_Allows_Sibling()
    {
        string ledgerDir = SubDir("sym_ledger");
        string siblingArchiveDir = SubDir("sym_archive_sibling");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);

        // Genuine sibling directory is accepted.
        Assert.False(DirectoryWormArchiveTarget.IsSameOrInside(siblingArchiveDir, ledgerDir));
        Assert.False(DirectoryWormArchiveTarget.IsSameOrInside(ledgerDir, siblingArchiveDir));

        string linkPath = Path.Combine(_root, "sym_link_to_ledger");
        bool linkCreated = TryCreateDirectoryLink(linkPath, ledgerDir);
        Assert.True(linkCreated, "Expected directory symlink or Windows NTFS junction creation to succeed in temp dir.");

        // Direct link to live ledger and a not-yet-created subdirectory under the link must both be rejected.
        Assert.True(DirectoryWormArchiveTarget.IsSameOrInside(linkPath, ledgerDir));
        string nestedUnderLink = Path.Combine(linkPath, "nested_archive_target");
        Assert.True(DirectoryWormArchiveTarget.IsSameOrInside(nestedUnderLink, ledgerDir));

        var archiver = new WormColdArchiver(ledgerDir, new DirectoryWormArchiveTarget(nestedUnderLink));
        var res = await archiver.ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.False(res.Succeeded);
        Assert.Contains("separate", res.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(Directory.Exists(Path.Combine(ledgerDir, "nested_archive_target")));
    }

    [Fact]
    public async Task RetentionPurge_Preserves_Chain_Continuity_Across_Live_Verify_Restart_Archive_And_DrDrill()
    {
        byte[] hmacKey = RandomNumberGenerator.GetBytes(32);
        string ledgerDir = SubDir("cont_ledger");
        string archiveDir = SubDir("cont_archive");
        var today = new DateOnly(2026, 12, 10);
        var day1 = today.AddDays(-120);
        var day2 = today.AddDays(-40);

        await SeedMultiDayLedgerAsync(ledgerDir, [day1, day2, today], entriesPerDay: 3, hmacKey: hmacKey);
        var opts = new TumLogOptions { StorageDirectory = ledgerDir, LedgerHmacKey = hmacKey };
        var liveChain = new TamperProofLogChain(opts);
        Assert.True(await liveChain.VerifyChainIntegrityAsync());

        // Archive only day1 (>= 100d old). Archive evidence verifies every keyed record, so the target carries the ledger key.
        var target = new DirectoryWormArchiveTarget(archiveDir, hmacKey: hmacKey);
        var arch1 = await new WormColdArchiver(ledgerDir, target, hmacKey: hmacKey)
            .ArchiveEligibleSegmentsAsync(archiveAfterDays: 100, utcToday: today);
        Assert.True(arch1.Succeeded, arch1.Message);
        Assert.Equal(1, arch1.ArchivedSegmentCount);

        // Purge expired day1 (> 90d) with archive guard enabled.
        var purger = new WormRetentionPurger(hmacKey);
        var purge = await purger.PurgeExpiredSegmentsAsync(
            ledgerDir, wormRetentionDays: 90, requireArchiveBeforePurge: true, archiveTarget: target,
            utcToday: today, dryRun: false);
        Assert.True(purge.Succeeded, purge.Message);
        Assert.Single(purge.PurgedSegments);
        Assert.True(File.Exists(Path.Combine(ledgerDir, WormRetentionAnchor.AnchorFileName)));

        // Live in-memory chain AND freshly restarted chain both verify cleanly without resetting sequence numbers.
        Assert.True(await liveChain.VerifyChainIntegrityAsync());
        var restartedChain = new TamperProofLogChain(opts);
        Assert.True(await restartedChain.VerifyChainIntegrityAsync());
        Assert.Equal(9, restartedChain.TotalEntryCount);

        // Subsequent archive of surviving day2 succeeds, starts at seq 4, links to day1 head, and passes DR drill!
        var arch2 = await new WormColdArchiver(ledgerDir, target, hmacKey: hmacKey)
            .ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(arch2.Succeeded, arch2.Message);
        Assert.Equal(1, arch2.ArchivedSegmentCount);
        Assert.Equal(4, arch2.Manifest!.FirstRecordSeq);
        Assert.Equal(6, arch2.Manifest.LastRecordSeq);
        Assert.Equal(arch1.Manifest!.ChainHeadHash, arch2.Manifest.InitialPreviousEntryHash);
        Assert.Equal(arch1.Manifest.MerkleRoot, arch2.Manifest.InitialMerkleRoot);

        string bundle2Dir = await target.ResolveArchiveBundleDirectoryAsync(arch2.ArchiveId);
        var drill2 = await new WormDrDrillRunner(hmacKey: hmacKey).RunDrillAsync(bundle2Dir, Path.Combine(_root, "cont_restore"));
        Assert.True(drill2.Passed, drill2.Summary);

        // Tampering the retention anchor must fail closed on both verification and archiving.
        string anchorPath = Path.Combine(ledgerDir, WormRetentionAnchor.AnchorFileName);
        string anchorText = await File.ReadAllTextAsync(anchorPath);
        await File.WriteAllTextAsync(anchorPath, anchorText.Replace("hmac-sha256", "sha256", StringComparison.Ordinal));
        Assert.False(await new TamperProofLogChain(opts).VerifyChainIntegrityAsync());
        var tamperedArchive = await new WormColdArchiver(ledgerDir, target, hmacKey: hmacKey)
            .ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today, includeAlreadyArchived: true);
        Assert.False(tamperedArchive.Succeeded);
    }

    [Fact]
    public async Task RetentionPurge_Defers_Later_Expired_Segment_When_Earlier_Segment_Is_Frozen()
    {
        string ledgerDir = SubDir("defer_ledger");
        var today = new DateOnly(2026, 12, 10);
        var frozenDay = today.AddDays(-120);   // oldest, legally frozen
        var expiredDay = today.AddDays(-110);  // expired, not frozen — deleting would create interior gap

        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [frozenDay, expiredDay, today], entriesPerDay: 2);
        var purger = new WormRetentionPurger();
        var result = await purger.PurgeExpiredSegmentsAsync(
            ledgerDir,
            wormRetentionDays: 90,
            requireArchiveBeforePurge: false,
            isSegmentFrozenAsync: (day, _) => ValueTask.FromResult(day == frozenDay),
            utcToday: today,
            dryRun: false);

        Assert.True(result.Succeeded, result.Message);
        Assert.Empty(result.PurgedSegments);
        Assert.Single(result.SkippedFrozenSegments, Path.GetFileName(liveFiles[0]));
        Assert.Single(result.DeferredForContinuitySegments, Path.GetFileName(liveFiles[1]));
        Assert.True(File.Exists(liveFiles[0]));
        Assert.True(File.Exists(liveFiles[1]));
        Assert.True(await new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir }).VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Archive_Ignores_InFlight_Partial_Line_In_Active_Today_Segment()
    {
        string ledgerDir = SubDir("inflight_ledger");
        string archiveDir = SubDir("inflight_archive");
        var today = new DateOnly(2026, 12, 10);
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);

        // Simulate an in-flight append on today's active segment (incomplete JSON without newline).
        await File.AppendAllTextAsync(liveFiles[1], "{\"logId\":\"partial-in-flight", new UTF8Encoding(false));

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var res = await new WormColdArchiver(ledgerDir, target)
            .ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);

        Assert.True(res.Succeeded, res.Message);
        Assert.Equal(1, res.ArchivedSegmentCount);
        Assert.Equal(1, res.SkippedActiveOrNotAgedCount);
    }

    [Fact]
    public async Task Archive_Reports_Sealing_Failure_Separately_From_Policy_Skips()
    {
        string ledgerDir = SubDir("seal_fail_ledger");
        string archiveDir = SubDir("seal_fail_archive");
        var today = new DateOnly(2026, 12, 10);
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);

        // Block checkpoint creation by occupying the exact .checkpoint.json path with a directory.
        string blockingCheckpointDir = liveFiles[0] + ".checkpoint.json";
        if (File.Exists(blockingCheckpointDir))
        {
            File.Delete(blockingCheckpointDir);
        }
        Directory.CreateDirectory(blockingCheckpointDir);

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archiver = new WormColdArchiver(ledgerDir, target);

        // When sealing is requested (default), unsealed eligible segment fails closed.
        var failed = await archiver.ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today, sealCompletedSegments: true);
        Assert.False(failed.Succeeded);
        Assert.Single(failed.UnsealedEligibleSegments, Path.GetFileName(liveFiles[0]));
        Assert.Equal(1, failed.SkippedActiveOrNotAgedCount); // only today's active file

        // When sealing is intentionally disabled, unsealed segment stays a normal skip.
        var noSeal = await archiver.ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today, sealCompletedSegments: false);
        Assert.True(noSeal.Succeeded);
        Assert.Empty(noSeal.UnsealedEligibleSegments);
        Assert.Equal(2, noSeal.SkippedActiveOrNotAgedCount);
    }

    [Fact]
    public async Task Archive_Publishes_Separate_Valid_Bundles_For_Disjoint_Eligible_Ranges()
    {
        string ledgerDir = SubDir("disjoint_ledger");
        string archiveDir = SubDir("disjoint_archive");
        var today = new DateOnly(2026, 12, 10);
        var dayA = today.AddDays(-60);
        var dayB = today.AddDays(-50);
        var dayC = today.AddDays(-40);
        await SeedMultiDayLedgerAsync(ledgerDir, [dayA, dayB, dayC, today], entriesPerDay: 2);

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archiver = new WormColdArchiver(ledgerDir, target);

        // Archive A and B in separate bundles: a bundle only counts as archived when all of it is recoverable, so the
        // intact copy of B must not share a bundle with the corrupted copy of A.
        var first = await archiver.ArchiveEligibleSegmentsAsync(archiveAfterDays: 55, utcToday: today);
        Assert.True(first.Succeeded);
        Assert.Equal(1, first.ArchivedSegmentCount);
        var firstB = await archiver.ArchiveEligibleSegmentsAsync(archiveAfterDays: 45, utcToday: today);
        Assert.True(firstB.Succeeded);
        Assert.Equal(1, firstB.ArchivedSegmentCount);

        // Corrupt only A's archived copy so B remains intact-archived while A and C both need archiving!
        string firstBundleDir = await target.ResolveArchiveBundleDirectoryAsync(first.ArchiveId);
        string archivedA = Path.Combine(firstBundleDir, first.Manifest!.Segments[0].FileName);
        byte[] badA = await File.ReadAllBytesAsync(archivedA);
        badA[0] ^= 0xFF;
        await File.WriteAllBytesAsync(archivedA, badA);

        // Next default run must skip intact B and publish TWO separate contiguous bundles: one for A and one for C.
        var second = await archiver.ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(second.Succeeded, second.Message);
        Assert.Equal(2, second.ArchivedSegmentCount);
        Assert.Equal(1, second.SkippedAlreadyArchivedCount);
        Assert.Equal(2, second.PublishedArchiveIds.Count);

        foreach (string bundleId in second.PublishedArchiveIds)
        {
            string bDir = await target.ResolveArchiveBundleDirectoryAsync(bundleId);
            var report = await new WormDrDrillRunner().RunDrillAsync(bDir, Path.Combine(_root, "disjoint_restore_" + bundleId));
            Assert.True(report.Passed, report.Summary);
        }
    }

    [Fact]
    public async Task Archiver_And_DrDrill_Apply_Same_Bom_Rule_Only_At_Byte_Offset_Zero()
    {
        string ledgerDir = SubDir("bom_ledger");
        string archiveDir = SubDir("bom_archive");
        var today = new DateOnly(2026, 12, 10);
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);

        // Prepend UTF-8 BOM to line 2 (offset > 0) of the aged segment.
        byte[] raw = await File.ReadAllBytesAsync(liveFiles[0]);
        int nl = Array.IndexOf(raw, (byte)'\n');
        Assert.True(nl > 0);
        byte[] bom = [0xEF, 0xBB, 0xBF];
        byte[] withMidBom = raw[..(nl + 1)].Concat(bom).Concat(raw[(nl + 1)..]).ToArray();
        await File.WriteAllBytesAsync(liveFiles[0], withMidBom);

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var res = await new WormColdArchiver(ledgerDir, target)
            .ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);

        Assert.False(res.Succeeded);
        Assert.Contains("corrupt JSON", res.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DrDrill_Rejects_Report_Paths_Overwriting_Archive_Or_Restored_Segments()
    {
        string ledgerDir = SubDir("rep_ledger");
        string archiveDir = SubDir("rep_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archive = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(archive.Succeeded);

        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(archive.ArchiveId);
        string manifestPath = Path.Combine(bundleDir, WormArchiveManifest.ManifestFileName);
        byte[] originalManifest = await File.ReadAllBytesAsync(manifestPath);

        var runner = new WormDrDrillRunner();

        // Report path targeting archive-manifest.json inside source bundle must throw before touching anything.
        await Assert.ThrowsAsync<ArgumentException>(
            () => runner.RunDrillAsync(bundleDir, Path.Combine(_root, "rep_restore_1"), manifestPath));
        Assert.Equal(originalManifest, await File.ReadAllBytesAsync(manifestPath));

        // Report path colliding with a restored segment filename inside restore directory must throw.
        string restoreDir2 = Path.Combine(_root, "rep_restore_2");
        string collidingReport = Path.Combine(restoreDir2, archive.Manifest!.Segments[0].FileName);
        await Assert.ThrowsAsync<ArgumentException>(
            () => runner.RunDrillAsync(bundleDir, restoreDir2, collidingReport));
    }

    [Fact]
    public async Task DrDrill_Verifies_Custody_Signatures_Against_Trusted_Keys_And_Rejects_Rogue_Signer()
    {
        string ledgerDir = SubDir("sig_ledger");
        string archiveDir = SubDir("sig_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);

        using var trustedCustody = new SoftwareKeyCustody(Path.Combine(_root, "trusted_custody.p8"));
        using var rogueCustody = new SoftwareKeyCustody(Path.Combine(_root, "rogue_custody.p8"));

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archive = await new WormColdArchiver(
            ledgerDir,
            target,
            signManifest: payload => new WormArtifactSignature(
                trustedCustody.KeyId,
                trustedCustody.Algorithm,
                Convert.ToBase64String(trustedCustody.PublicKeySpki),
                Convert.ToBase64String(trustedCustody.Sign(payload))))
            .ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(archive.Succeeded);

        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(archive.ArchiveId);
        string manifestPath = Path.Combine(bundleDir, WormArchiveManifest.ManifestFileName);

        // 1. Trusted key verifies cleanly.
        var trustedRunner = new WormDrDrillRunner(
            trustedPublicKeysSpki: [trustedCustody.PublicKeySpki],
            requireTrustedManifestSignature: true);
        var okReport = await trustedRunner.RunDrillAsync(bundleDir, Path.Combine(_root, "sig_restore_ok"));
        Assert.True(okReport.Passed, okReport.Summary);
        Assert.True(okReport.ManifestEmbeddedSignatureValid);
        Assert.True(okReport.ManifestTrustedSignerVerified);
        Assert.True(okReport.ManifestSignatureVerified);

        // 2. Attacker alters metadata and re-signs with a rogue ECDSA keypair -> rejected as untrusted!
        var forged = JsonSerializer.Deserialize(await File.ReadAllBytesAsync(manifestPath), TumLogJsonSerializerContext.Default.WormArchiveManifest)!;
        forged.ArchiveToolVersion = "forged-1.0";
        forged.ManifestSha256 = forged.ComputeManifestSha256();
        byte[] forgedPayload = Encoding.UTF8.GetBytes(forged.ComputeCanonicalPayload());
        forged.SignedByKeyId = rogueCustody.KeyId;
        forged.SignatureAlgorithm = rogueCustody.Algorithm;
        forged.PublicKeySpkiBase64 = Convert.ToBase64String(rogueCustody.PublicKeySpki);
        forged.ManifestSignatureBase64 = Convert.ToBase64String(rogueCustody.Sign(forgedPayload));
        await File.WriteAllBytesAsync(manifestPath, JsonSerializer.SerializeToUtf8Bytes(forged, TumLogIndentedJsonSerializerContext.Default.WormArchiveManifest));

        var untrustedReport = await trustedRunner.RunDrillAsync(bundleDir, Path.Combine(_root, "sig_restore_rogue"));
        Assert.False(untrustedReport.Passed);
        Assert.True(untrustedReport.ManifestEmbeddedSignatureValid);
        Assert.False(untrustedReport.ManifestTrustedSignerVerified);
        Assert.False(untrustedReport.ManifestSignatureVerified);
        Assert.Contains(untrustedReport.Findings, f => f.Code == "MANIFEST_SIGNER_UNTRUSTED");

        // 3. Unsigned manifest is rejected when requireTrustedManifestSignature=true, allowed when false.
        forged.SignedByKeyId = null;
        forged.SignatureAlgorithm = null;
        forged.PublicKeySpkiBase64 = null;
        forged.ManifestSignatureBase64 = null;
        await File.WriteAllBytesAsync(manifestPath, JsonSerializer.SerializeToUtf8Bytes(forged, TumLogIndentedJsonSerializerContext.Default.WormArchiveManifest));

        var missingSigReport = await trustedRunner.RunDrillAsync(bundleDir, Path.Combine(_root, "sig_restore_unsigned_req"));
        Assert.False(missingSigReport.Passed);
        Assert.Contains(missingSigReport.Findings, f => f.Code == "MANIFEST_SIGNATURE_MISSING");

        var compatRunner = new WormDrDrillRunner(trustedPublicKeysSpki: [trustedCustody.PublicKeySpki], requireTrustedManifestSignature: false);
        var compatReport = await compatRunner.RunDrillAsync(bundleDir, Path.Combine(_root, "sig_restore_unsigned_ok"));
        Assert.True(compatReport.Passed, compatReport.Summary);
        Assert.Null(compatReport.ManifestTrustedSignerVerified);
    }

    [Fact]
    public async Task DrDrill_Handles_Duplicate_Segments_Invalid_Bounds_Negative_Counts_And_Io_Errors_With_Report()
    {
        string ledgerDir = SubDir("edge_ledger");
        string archiveDir = SubDir("edge_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-50), today.AddDays(-40), today], entriesPerDay: 3);

        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archive = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(archiveAfterDays: 30, utcToday: today);
        Assert.True(archive.Succeeded);

        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(archive.ArchiveId);
        string manifestPath = Path.Combine(bundleDir, WormArchiveManifest.ManifestFileName);
        byte[] goodManifestBytes = await File.ReadAllBytesAsync(manifestPath);
        var runner = new WormDrDrillRunner();

        // Case 1: Duplicate segment entry in manifest -> no overwrite throw, failed report written with SEGMENT_DUPLICATE.
        var dupManifest = JsonSerializer.Deserialize(goodManifestBytes, TumLogJsonSerializerContext.Default.WormArchiveManifest)!;
        dupManifest.Segments.Add(dupManifest.Segments[0]);
        dupManifest.ManifestSha256 = dupManifest.ComputeManifestSha256();
        await File.WriteAllBytesAsync(manifestPath, JsonSerializer.SerializeToUtf8Bytes(dupManifest, TumLogIndentedJsonSerializerContext.Default.WormArchiveManifest));

        string dupRestore = Path.Combine(_root, "edge_restore_dup");
        var dupReport = await runner.RunDrillAsync(bundleDir, dupRestore);
        Assert.False(dupReport.Passed);
        Assert.Contains(dupReport.Findings, f => f.Code == "SEGMENT_DUPLICATE");
        Assert.True(File.Exists(Path.Combine(dupRestore, WormDrDrillReport.DefaultReportFileName)));

        // Case 2: Declared per-segment sequence mismatch (1..3 and 8..10 while total stays 1..6).
        var seqManifest = JsonSerializer.Deserialize(goodManifestBytes, TumLogJsonSerializerContext.Default.WormArchiveManifest)!;
        seqManifest.Segments[1].FirstRecordSeq = 8;
        seqManifest.Segments[1].LastRecordSeq = 10;
        seqManifest.ManifestSha256 = seqManifest.ComputeManifestSha256();
        await File.WriteAllBytesAsync(manifestPath, JsonSerializer.SerializeToUtf8Bytes(seqManifest, TumLogIndentedJsonSerializerContext.Default.WormArchiveManifest));

        var seqReport = await runner.RunDrillAsync(bundleDir, Path.Combine(_root, "edge_restore_seq"));
        Assert.False(seqReport.Passed);
        Assert.False(seqReport.SequenceContinuous);
        Assert.Contains(seqReport.Findings, f => f.Code == "SEGMENT_SEQUENCE_MISMATCH");

        // Case 3: Negative count (long.MinValue + 1) rejected BEFORE copying any files (no OverflowException).
        var negManifest = JsonSerializer.Deserialize(goodManifestBytes, TumLogJsonSerializerContext.Default.WormArchiveManifest)!;
        negManifest.Segments[0].RecordCount = long.MinValue + 1;
        negManifest.ManifestSha256 = negManifest.ComputeManifestSha256();
        await File.WriteAllBytesAsync(manifestPath, JsonSerializer.SerializeToUtf8Bytes(negManifest, TumLogIndentedJsonSerializerContext.Default.WormArchiveManifest));

        string negRestore = Path.Combine(_root, "edge_restore_neg");
        var negReport = await runner.RunDrillAsync(bundleDir, negRestore);
        Assert.False(negReport.Passed);
        Assert.Equal(0, negReport.RestoredSegmentCount);
        Assert.Contains(negReport.Findings, f => f.Code == "MANIFEST_INVALID_COUNTS");
        Assert.False(File.Exists(Path.Combine(negRestore, negManifest.Segments[0].FileName)));

        // Case 4: Unreadable/locked source segment during copy -> finalized report with SEGMENT_RESTORE_IO_ERROR.
        await File.WriteAllBytesAsync(manifestPath, goodManifestBytes);
        string seg2Path = Path.Combine(bundleDir, archive.Manifest!.Segments[1].FileName);
        string ioRestore = Path.Combine(_root, "edge_restore_io");
        using (new FileStream(seg2Path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var ioReport = await runner.RunDrillAsync(bundleDir, ioRestore);
            Assert.False(ioReport.Passed);
            Assert.Contains(ioReport.Findings, f => f.Code == "SEGMENT_RESTORE_IO_ERROR");
            Assert.True(File.Exists(Path.Combine(ioRestore, WormDrDrillReport.DefaultReportFileName)));
        }
    }

    [Fact]
    public async Task Partial_Purge_Failure_And_Cancellation_Still_Preserve_Results_And_Write_Worm_Audit()
    {
        string ledgerDir = SubDir("part_purge_ledger");
        string archiveDir = SubDir("part_purge_archive");
        var today = new DateOnly(2026, 12, 10);
        var day1 = today.AddDays(-130);
        var day2 = today.AddDays(-120);
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [day1, day2, today], entriesPerDay: 2);

        // 1. Freeze callback throws on day2 AFTER day1 has already been purged -> result carries day1 + error!
        var logOpts = new TumLogOptions { StorageDirectory = ledgerDir, WormRetentionDays = 90 };
        var chain = new TamperProofLogChain(logOpts);
        var archiveOpts = Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions
        {
            ArchiveDirectory = archiveDir,
            RequireArchiveBeforePurge = false
        });

        var throwingFreeze = new DelegateFreezePolicy((day, _) =>
        {
            if (day == day2)
            {
                throw new InvalidOperationException("Simulated freeze store outage");
            }

            return ValueTask.FromResult(false);
        });

        var svc = new WormArchiveService(
            logOpts,
            archiveOpts,
            chain,
            throwingFreeze,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance,
            timeProvider: new FixedTimeProvider(new DateTimeOffset(today.ToDateTime(TimeOnly.FromTimeSpan(TimeSpan.FromHours(12)), DateTimeKind.Utc))));

        var partial = await svc.PurgeForTenantAsync("default", dryRun: false, actor: "admin-test");
        Assert.False(partial.Succeeded);
        Assert.Single(partial.PurgedSegments, Path.GetFileName(liveFiles[0]));
        Assert.NotEmpty(partial.Errors);
        Assert.False(File.Exists(liveFiles[0]));
        Assert.True(File.Exists(liveFiles[1]));

        var recent = await chain.GetRecentEntriesAsync(20);
        Assert.Contains(recent, e => e.EventName == "WORM.RETENTION.PURGE.STARTED");
        Assert.Contains(recent, e => e.EventName == "WORM.RETENTION.PURGE.FAILED" && e.PayloadSanitized.Contains("purged=1", StringComparison.Ordinal));

        // 2. Cancellation after deleting day2 must still append WORM.RETENTION.PURGE.FAILED with bounded audit token.
        using var cts = new System.Threading.CancellationTokenSource();
        var cancelFreeze = new DelegateFreezePolicy((day, ct) =>
        {
            if (day == day2)
            {
                return ValueTask.FromResult(false);
            }

            return ValueTask.FromResult(false);
        });

        string ledgerDir2 = SubDir("cancel_purge_ledger");
        var liveFiles2 = await SeedMultiDayLedgerAsync(ledgerDir2, [day1, day2, today], entriesPerDay: 2);
        var logOpts2 = new TumLogOptions { StorageDirectory = ledgerDir2, WormRetentionDays = 90 };
        var chain2 = new TamperProofLogChain(logOpts2);
        var cancelOnDay2 = new DelegateFreezePolicy((day, ct) =>
        {
            if (day == day2)
            {
                cts.Cancel();
                ct.ThrowIfCancellationRequested();
            }

            return ValueTask.FromResult(false);
        });
        var svc2 = new WormArchiveService(
            logOpts2,
            archiveOpts,
            chain2,
            cancelOnDay2,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance,
            timeProvider: new FixedTimeProvider(new DateTimeOffset(today.ToDateTime(TimeOnly.FromTimeSpan(TimeSpan.FromHours(12)), DateTimeKind.Utc))));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => svc2.PurgeForTenantAsync("default", dryRun: false, actor: "admin-cancel", cancellationToken: cts.Token));

        var recent2 = await chain2.GetRecentEntriesAsync(20);
        Assert.Contains(recent2, e => e.EventName == "WORM.RETENTION.PURGE.STARTED");
        Assert.Contains(recent2, e => e.EventName == "WORM.RETENTION.PURGE.FAILED" && e.PayloadSanitized.Contains(Path.GetFileName(liveFiles2[0]), StringComparison.Ordinal));
    }

    [Fact]
    public async Task BackgroundWorker_Handles_TenantDiscovery_Failure_Without_Throwing()
    {
        string storageDir = SubDir("bg_err_storage");
        string archiveDir = SubDir("bg_err_archive");

        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = storageDir });
        // A path the runtime rejects makes tenant discovery itself throw.
        var logOpts = new TumLogOptions { StorageDirectory = "bad\0path", WormRetentionDays = 90 };
        var errors = new ErrorLog();
        var archiveOpts = Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions
        {
            Enabled = true,
            ArchiveDirectory = archiveDir,
            ArchiveAfterDays = 30,
            AutoPurgeExpiredSegments = true
        });

        var svc = new WormArchiveService(
            logOpts,
            archiveOpts,
            chain,
            new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance,
            tenancyEnabled: true);
        var worker = new WormArchiveBackgroundService(svc, archiveOpts, errors);

        await worker.RunSweepOnceAsync(default);

        // Only the discovery failure is logged: no tenant sweep was started.
        Assert.Contains("tenant directory discovery", Assert.Single(errors.Messages), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Cli_Signed_KeyPath_Options_And_Validation_Paths_Are_Covered()
    {
        string ledgerDir = SubDir("cli_cov_ledger");
        string archiveDir = SubDir("cli_cov_archive");
        string keyPath = Path.Combine(_root, "cli_custody.p8");
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);

        using (var custody = new SoftwareKeyCustody(keyPath))
        {
            Assert.NotEmpty(custody.KeyId);
        }

        // Options validation boundaries.
        var opts = new Tum.Siem.Domain.Configuration.WormArchiveOptions { ArchiveAfterDays = 30, CheckIntervalMinutes = 60 };
        opts.Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => new Tum.Siem.Domain.Configuration.WormArchiveOptions { ArchiveAfterDays = -1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new Tum.Siem.Domain.Configuration.WormArchiveOptions { CheckIntervalMinutes = 0 }.Validate());

        // CLI argument validation -> exit code 2.
        Assert.Equal(2, await RunCliAsync(["archive", "--storage", ledgerDir, "--archive", archiveDir, "--after-days", "-5"], new StringWriter(), new StringWriter()));
        Assert.Equal(2, await RunCliAsync(["archive", "--unknown-flag"], new StringWriter(), new StringWriter()));
        Assert.Equal(2, await RunCliAsync(["dr-drill", "--unknown-flag"], new StringWriter(), new StringWriter()));

        // Missing signing key file -> exit code 1.
        Assert.Equal(1, await RunCliAsync(
            ["archive", "--storage", ledgerDir, "--archive", archiveDir, "--after-days", "30", "--key-path", Path.Combine(_root, "missing.p8")],
            new StringWriter(), new StringWriter()));

        // Signed archive + signed DR drill with --require-signature -> exit code 0.
        var outArchive = new StringWriter();
        Assert.Equal(0, await RunCliAsync(
            ["archive", "--storage", ledgerDir, "--archive", archiveDir, "--after-days", "30", "--tenant", "default", "--include-archived", "--key-path", keyPath],
            outArchive, new StringWriter()));

        var target = new DirectoryWormArchiveTarget(archiveDir);
        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync((await target.ListManifestsAsync()).Single().ArchiveId);

        Assert.Equal(0, await RunCliAsync(
            ["dr-drill", "--archive", bundleDir, "--restore", Path.Combine(_root, "cli_cov_restore"), "--key-path", keyPath, "--require-signature"],
            new StringWriter(), new StringWriter()));

        // Missing signing key on dr-drill -> exit code 1.
        Assert.Equal(1, await RunCliAsync(
            ["dr-drill", "--archive", bundleDir, "--restore", Path.Combine(_root, "cli_cov_restore_miss"), "--key-path", Path.Combine(_root, "missing.p8")],
            new StringWriter(), new StringWriter()));
    }

    [Fact]
    public async Task Api_Error_Branches_Return_400_404_And_422_For_Invalid_Requests()
    {
        string storageDir = SubDir("api_err_storage");
        string archiveDir = SubDir("api_err_archive");
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        var liveFiles = await SeedMultiDayLedgerAsync(storageDir, [today.AddDays(-40), today], entriesPerDay: 2);

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = storageDir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_worm_err",
            ["Siem:WormArchive:Enabled"] = "false",
            ["Siem:WormArchive:ArchiveDirectory"] = archiveDir,
            ["Siem:WormArchive:ArchiveAfterDays"] = "30",
            ["Auth:SigningKey"] = "worm-archive-err-signing-key-32-bytes-minimum!!!!",
            ["Auth:AdminPassword"] = "ErrAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(WormArchiveController).Assembly);

        await using var app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();

        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
        await LoginAsync(client, "admin", "ErrAdmin!2026");

        // Invalid ArchiveAfterDays -> 400 BadRequest.
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/worm/archive/run", new TriggerWormArchiveRequest { ArchiveAfterDays = -1 })).StatusCode);

        // Missing ArchiveId on dr-drill -> 400 BadRequest.
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/worm/archive/dr-drill", new RunWormDrDrillRequest { ArchiveId = "" })).StatusCode);

        // Non-existent ArchiveId on dr-drill -> 404 NotFound.
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsJsonAsync("/api/worm/archive/dr-drill", new RunWormDrDrillRequest { ArchiveId = "archive-nonexistent-001" })).StatusCode);

        // Unsealable segment -> 422 UnprocessableEntity and WORM.ARCHIVE.FAILED audited.
        string apiBlockingCp = liveFiles[0] + ".checkpoint.json";
        if (File.Exists(apiBlockingCp))
        {
            File.Delete(apiBlockingCp);
        }
        Directory.CreateDirectory(apiBlockingCp);
        var unsealResp = await client.PostAsJsonAsync("/api/worm/archive/run", new TriggerWormArchiveRequest());
        Assert.Equal(HttpStatusCode.UnprocessableEntity, unsealResp.StatusCode);

        await app.StopAsync();
    }

    [Fact]
    public async Task WebAuditMiddleware_Records_And_Mirrors_To_Worm_Even_When_RequestAborted_Is_Cancelled()
    {
        string storageDir = SubDir("wa_cancel_storage");
        var wormChain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = storageDir });
        var webAuditSvc = new WebAuditService(
            Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.SiemServerOptions { StorageDirectory = storageDir }),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WebAuditService>.Instance,
            wormStorage: wormChain);

        using var reqCts = new System.Threading.CancellationTokenSource();
        var httpContext = new Microsoft.AspNetCore.Http.DefaultHttpContext
        {
            RequestAborted = reqCts.Token
        };
        httpContext.Request.Method = "POST";
        httpContext.Request.Path = "/api/worm/archive/retention/purge";
        httpContext.Response.StatusCode = 200;

        var middleware = new Tum.Siem.Server.Middleware.WebAuditMiddleware(
            next: _ =>
            {
                reqCts.Cancel(); // simulate client disconnect after mutation ran
                return Task.CompletedTask;
            },
            logger: Microsoft.Extensions.Logging.Abstractions.NullLogger<Tum.Siem.Server.Middleware.WebAuditMiddleware>.Instance);

        await middleware.InvokeAsync(httpContext, webAuditSvc);

        var recentWorm = await wormChain.GetRecentEntriesAsync(10);
        Assert.Contains(recentWorm, e => e.EventName.StartsWith("WEB.AUDIT.", StringComparison.Ordinal));
    }

    [Fact]
    public void DrillReport_With_Null_Collections_Or_Items_Fails_Verification_And_Empty_Lists_Still_Verify()
    {
        var report = new WormDrDrillReport { DrillId = "d" };
        report.ReportSha256 = report.ComputeReportSha256();
        Assert.True(report.VerifyReportSha256());

        report.Findings.Add(null!);
        Assert.False(report.VerifyReportSha256());
        report.Findings = null!;
        Assert.False(report.VerifyReportSha256());
        report.Findings = new();
        report.SegmentResults.Add(null!);
        Assert.False(report.VerifyReportSha256());
        report.SegmentResults = null!;
        Assert.False(report.VerifyReportSha256());
    }

    [Fact]
    public async Task Purge_Waits_For_A_Running_Chain_Verification_So_It_Is_Not_Reported_As_A_Break()
    {
        string ledgerDir = SubDir("gate_ledger");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-120), today.AddDays(-110), today], entriesPerDay: 2);
        using var chain = new PausingChain(new TumLogOptions { StorageDirectory = ledgerDir }, Path.GetFileName(files[1]));

        var verify = Task.Run(() => chain.VerifyChainIntegrityAsync());
        Assert.True(chain.Reached.Wait(TimeSpan.FromSeconds(10)));
        var purge = Task.Run(() => new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today));
        Assert.NotSame(purge, await Task.WhenAny(purge, Task.Delay(500)));

        chain.Resume.Set();
        Assert.True(await verify);
        var result = await purge;
        Assert.Equal(2, result.PurgedSegments.Count);
        Assert.True(await chain.VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Purges_Of_One_Ledger_Directory_Do_Not_Overlap()
    {
        string ledgerDir = SubDir("serial_ledger");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-120), today], entriesPerDay: 2);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var first = Task.Run(() => new WormRetentionPurger().PurgeExpiredSegmentsAsync(
            ledgerDir, 90, utcToday: today,
            isSegmentFrozenAsync: async (_, _) => { entered.TrySetResult(); await resume.Task; return false; }));
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        var second = Task.Run(() => new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today));
        Assert.NotSame(second, await Task.WhenAny(second, Task.Delay(500)));

        resume.SetResult();
        Assert.Single((await first).PurgedSegments);
        Assert.Empty((await second).PurgedSegments);
        Assert.True((await second).Succeeded);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Purge_Refuses_A_Segment_Whose_Trailing_Record_Was_Lost(bool keepCheckpoint)
    {
        string ledgerDir = SubDir("truncated_ledger_" + keepCheckpoint);
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-120), today], entriesPerDay: 3);
        if (!keepCheckpoint)
        {
            File.Delete(files[0] + ".checkpoint.json");
        }

        var lines = await File.ReadAllLinesAsync(files[0]);
        await File.WriteAllTextAsync(files[0], string.Join("\n", lines.Take(2)) + "\n", new UTF8Encoding(false));

        var result = await new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today);

        Assert.False(result.Succeeded);
        Assert.Empty(result.PurgedSegments);
        Assert.True(File.Exists(files[0]));
        Assert.False(File.Exists(Path.Combine(ledgerDir, WormRetentionAnchor.AnchorFileName)));
    }

    [Fact]
    public async Task Sealing_Does_Not_Checkpoint_A_Segment_That_Fails_Verification()
    {
        string ledgerDir = SubDir("badseal_ledger");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-50), today.AddDays(-40), today], entriesPerDay: 2);
        foreach (string checkpoint in Directory.GetFiles(ledgerDir, "*.checkpoint.json"))
        {
            File.Delete(checkpoint);
        }

        var lines = await File.ReadAllLinesAsync(files[0]);
        lines[^1] = System.Text.RegularExpressions.Regex.Replace(
            lines[^1], "(\"merkleRoot\":\")[0-9a-f]{64}", "${1}" + new string('a', 64), System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        await File.WriteAllTextAsync(files[0], string.Join("\n", lines) + "\n", new UTF8Encoding(false));

        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir });
        Assert.Equal(0, await chain.SealCompletedDayCheckpointsAsync(today));
        Assert.Empty(Directory.GetFiles(ledgerDir, "*.checkpoint.json"));
    }

    private static TumLogEntry NewAuditEntry(string id) => new()
    {
        EventName = "SEC.EVENT." + id,
        StandardAction = "AUTH.LOGIN",
        Category = LogCategory.AuditTrail,
        UserId = "user-" + id,
        PayloadSanitized = "record-" + id,
        TimestampUtc = DateTimeOffset.UtcNow
    };

    /// <summary>An unkeyed (v2) entry whose own hash, link and Merkle root are all correct for <paramref name="previous"/>.</summary>
    private static TumLogEntry ForgeUnkeyedSuccessor(TumLogEntry previous)
    {
        var entry = NewAuditEntry("forged-" + Guid.NewGuid().ToString("N")[..6]);
        entry.TimestampUtc = previous.TimestampUtc.AddMinutes(1);
        entry.HashVersion = TamperProofLogChain.CurrentHashVersion;
        entry.PreviousEntryHash = previous.TamperProofHash;
        Assert.True(TamperProofLogChain.TryComputeEntryHash(entry, null, out string hash));
        entry.TamperProofHash = hash;
        entry.MerkleRoot = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{previous.MerkleRoot}:{hash}"))).ToLowerInvariant();
        return entry;
    }

    private static string SegmentPath(string ledgerDir, DateOnly day)
        => Path.Combine(ledgerDir, LedgerFileOrder.FileNameFor(day.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc)));

    [Fact]
    public async Task Restart_That_Cannot_Verify_The_Retention_Anchor_Blocks_Appends_Until_The_Key_Returns()
    {
        byte[] hmacKey = RandomNumberGenerator.GetBytes(32);
        string ledgerDir = SubDir("anchorblock_ledger");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-120)], entriesPerDay: 2, hmacKey: hmacKey);
        var purge = await new WormRetentionPurger(hmacKey).PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today);
        Assert.True(purge.Succeeded, purge.Message);
        Assert.Single(purge.PurgedSegments);

        // Without the key the keyed anchor cannot be verified: an append would start a chain detached from the purged history.
        var unkeyed = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir });
        await Assert.ThrowsAsync<InvalidOperationException>(() => unkeyed.AppendEntryAsync(NewAuditEntry("a")));
        Assert.Empty(Directory.GetFiles(ledgerDir, "tumlog_*.jsonl"));
        Assert.False(await unkeyed.VerifyChainIntegrityAsync());

        var keyed = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir, LedgerHmacKey = hmacKey });
        await keyed.AppendEntryAsync(NewAuditEntry("b"));
        Assert.Equal(3, keyed.TotalEntryCount);
        Assert.True(await keyed.VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Sealing_Resumed_From_A_Checkpoint_Rejects_An_Unkeyed_Entry_After_Keyed_History()
    {
        byte[] hmacKey = RandomNumberGenerator.GetBytes(32);
        string ledgerDir = SubDir("resume_keyed_ledger");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-50), today.AddDays(-40), today], entriesPerDay: 2, hmacKey: hmacKey);
        Assert.True(TamperProofLogChain.HasValidSealedCheckpoint(files[1]));

        // Replace the history after the last sealed keyed segment with correctly linked unkeyed (v2) entries.
        var keyedTail = JsonSerializer.Deserialize((await File.ReadAllLinesAsync(files[1]))[^1], TumLogJsonSerializerContext.Default.TumLogEntry)!;
        var forged = ForgeUnkeyedSuccessor(keyedTail);
        var forgedNext = ForgeUnkeyedSuccessor(forged);
        string forgedDay = SegmentPath(ledgerDir, today.AddDays(-30));
        await File.WriteAllTextAsync(forgedDay, JsonSerializer.Serialize(forged, TumLogJsonSerializerContext.Default.TumLogEntry) + "\n", new UTF8Encoding(false));
        await File.WriteAllTextAsync(files[2], JsonSerializer.Serialize(forgedNext, TumLogJsonSerializerContext.Default.TumLogEntry) + "\n", new UTF8Encoding(false));

        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir, LedgerHmacKey = hmacKey });
        Assert.Equal(0, await chain.SealCompletedDayCheckpointsAsync(today.AddDays(1)));

        Assert.False(File.Exists(forgedDay + ".checkpoint.json"));
        Assert.False(File.Exists(files[2] + ".checkpoint.json"));
        Assert.False(await chain.VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Sealing_Keeps_An_Existing_Checkpoint_That_Disagrees_With_A_Shortened_Segment()
    {
        string ledgerDir = SubDir("shortened_ledger");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 3);
        string checkpointPath = files[0] + ".checkpoint.json";
        byte[] original = await File.ReadAllBytesAsync(checkpointPath);

        // Losing the last whole record leaves a valid chain prefix; the old checkpoint is the evidence of the loss.
        var lines = await File.ReadAllLinesAsync(files[0]);
        await File.WriteAllTextAsync(files[0], string.Join("\n", lines.Take(2)) + "\n", new UTF8Encoding(false));

        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir });
        Assert.Equal(0, await chain.SealCompletedDayCheckpointsAsync(today));

        Assert.Equal(original, await File.ReadAllBytesAsync(checkpointPath));
        Assert.False(TamperProofLogChain.HasValidSealedCheckpoint(files[0]));
        var archive = await new WormColdArchiver(ledgerDir, new DirectoryWormArchiveTarget(SubDir("shortened_archive")))
            .ArchiveEligibleSegmentsAsync(30, utcToday: today);
        Assert.False(archive.Succeeded);
        Assert.Equal(0, archive.ArchivedSegmentCount);
    }

    [Fact]
    public async Task Retry_After_An_Unconfirmed_Base_Flush_Recommits_Every_Directory_Below_The_Durable_Base()
    {
        string ledgerDir = SubDir("retryflush_ledger");
        string baseDir = SubDir("retryflush_archive");
        string tenantsDir = Path.Combine(baseDir, "tenants");
        string tenantRoot = Path.Combine(tenantsDir, "acme");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 3);

        var failing = new DirectoryWormArchiveTarget(
            tenantRoot,
            dir =>
            {
                if (string.Equals(Path.GetFullPath(dir), Path.GetFullPath(baseDir), StringComparison.OrdinalIgnoreCase))
                {
                    throw new IOException("flush failed");
                }
            },
            durableBase: baseDir);
        await Assert.ThrowsAsync<IOException>(
            () => new WormColdArchiver(ledgerDir, failing).ArchiveEligibleSegmentsAsync(30, utcToday: today));
        Assert.True(Directory.Exists(tenantRoot)); // visible, but its 'tenants' entry was never confirmed

        // A new target instance (as after a restart) sees the directories but must still commit them.
        var flushed = new List<string>();
        var retry = new DirectoryWormArchiveTarget(tenantRoot, dir => flushed.Add(Path.GetFullPath(dir)), durableBase: baseDir);
        var run = await new WormColdArchiver(ledgerDir, retry).ArchiveEligibleSegmentsAsync(30, utcToday: today);

        Assert.True(run.Succeeded, run.Message);
        int baseFlush = flushed.IndexOf(Path.GetFullPath(baseDir));
        int tenantsFlush = flushed.IndexOf(Path.GetFullPath(tenantsDir));
        Assert.True(baseFlush >= 0 && tenantsFlush > baseFlush, string.Join(" | ", flushed));

        flushed.Clear();
        var segment = run.Manifest!.Segments[0];
        Assert.True(await retry.IsSegmentArchivedAsync(segment.FileName, segment.SizeBytes, segment.Sha256));
        Assert.Contains(Path.GetFullPath(baseDir), flushed);
        Assert.Contains(Path.GetFullPath(tenantsDir), flushed);

        Assert.Throws<ArgumentException>(() => new DirectoryWormArchiveTarget(tenantRoot, durableBase: SubDir("retryflush_unrelated")));
    }

    [Fact]
    public async Task Manifest_With_A_Damaged_Signature_Cannot_Authorize_Purge()
    {
        string ledgerDir = SubDir("badsig_ledger");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);
        using var custody = new SoftwareKeyCustody(Path.Combine(_root, "badsig.p8"));
        var target = new DirectoryWormArchiveTarget(SubDir("badsig_archive"));
        var archive = await new WormColdArchiver(
                ledgerDir,
                target,
                signManifest: payload => new WormArtifactSignature(
                    custody.KeyId, custody.Algorithm, Convert.ToBase64String(custody.PublicKeySpki), Convert.ToBase64String(custody.Sign(payload))))
            .ArchiveEligibleSegmentsAsync(30, utcToday: today);
        Assert.True(archive.Succeeded, archive.Message);
        var manifest = archive.Manifest!;
        var segment = manifest.Segments[0];
        Assert.True(await target.IsSegmentArchivedAsync(segment.FileName, segment.SizeBytes, segment.Sha256));

        byte[] signature = Convert.FromBase64String(manifest.ManifestSignatureBase64!);
        signature[^1] ^= 0xFF;
        manifest.ManifestSignatureBase64 = Convert.ToBase64String(signature);
        await RewriteManifestAsync(await target.ResolveArchiveBundleDirectoryAsync(archive.ArchiveId), manifest);

        Assert.False(await target.IsSegmentArchivedAsync(segment.FileName, segment.SizeBytes, segment.Sha256));
    }

    [Fact]
    public async Task Archived_Segment_Linked_To_Other_Bytes_In_The_Archive_Root_Cannot_Authorize_Purge()
    {
        var source = await ArchiveOneSegmentAsync("rootlink");
        var seg = source.Manifest.Segments[0];
        string segment = Path.Combine(source.BundleDir, seg.FileName);
        string elsewhere = Path.Combine(SubDir(Path.Combine("rootlink_archive", "stash")), "copy.jsonl");
        File.Move(segment, elsewhere);
        try
        {
            File.CreateSymbolicLink(segment, elsewhere);
        }
        catch (Exception) when (OperatingSystem.IsWindows())
        {
            return; // file symlinks need Developer Mode on Windows; Linux CI exercises this
        }

        Assert.False(await source.Target.IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
    }

    [Theory]
    [InlineData("head")]
    [InlineData("merkle")]
    [InlineData("count")]
    [InlineData("start")]
    [InlineData("startmerkle")]
    public async Task Manifest_With_A_Wrong_Declared_Segment_Boundary_Cannot_Authorize_Purge(string field)
    {
        var source = await ArchiveOneSegmentAsync("boundary_" + field);
        var seg = source.Manifest.Segments[0];
        Assert.True(await source.Target.IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
        switch (field)
        {
            case "head":
                seg.LastEntryHash = new string('a', 64);
                break;
            case "merkle":
                seg.MerkleRoot = new string('a', 64);
                break;
            case "count":
                // Still structurally consistent: one record fewer than the segment holds, with matching bounds.
                seg.RecordCount--;
                seg.LastRecordSeq--;
                source.Manifest.TotalRecordCount--;
                source.Manifest.LastRecordSeq--;
                Assert.True(source.Manifest.HasValidStructure());
                break;
            case "start":
                source.Manifest.InitialPreviousEntryHash = new string('a', 64);
                break;
            default:
                source.Manifest.InitialMerkleRoot = new string('a', 64);
                break;
        }

        await RewriteManifestAsync(source.BundleDir, source.Manifest);
        Assert.False(await source.Target.IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));

        // Only that candidate is rejected: a fresh intact bundle for the same segment authorizes it again.
        var again = await new WormColdArchiver(source.LedgerDir, source.Target).ArchiveEligibleSegmentsAsync(30, utcToday: new DateOnly(2026, 12, 10));
        Assert.True(again.Succeeded, again.Message);
        Assert.Equal(1, again.ArchivedSegmentCount);
        Assert.True(await source.Target.IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
    }

    [Fact]
    public async Task Every_Segment_Of_A_Multi_Segment_Bundle_Authorizes_Purge_From_Its_Carried_Start()
    {
        string ledgerDir = SubDir("twoseg_ledger");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-50), today.AddDays(-40), today], entriesPerDay: 2);
        File.WriteAllBytes(SegmentPath(ledgerDir, today.AddDays(-45)), []); // an empty day between them
        File.Delete(files[1] + ".checkpoint.json"); // so the run seals the empty day and its successor
        var target = new DirectoryWormArchiveTarget(SubDir("twoseg_archive"));
        var run = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(30, utcToday: today);
        Assert.True(run.Succeeded, run.Message);
        Assert.Equal(3, run.Manifest!.Segments.Count);
        foreach (var seg in run.Manifest.Segments)
        {
            Assert.True(await target.IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256), seg.FileName);
        }
    }

    private async Task<(string LedgerDir, string Container, string BaseDir, string TenantRoot)> SeedFlushWalkAsync(string name)
    {
        string ledgerDir = SubDir(name + "_ledger");
        await SeedMultiDayLedgerAsync(ledgerDir, [new DateOnly(2026, 11, 1), new DateOnly(2026, 12, 10)], entriesPerDay: 2);
        string container = SubDir(name + "_container");
        string baseDir = Path.Combine(container, "archive"); // not created yet
        return (ledgerDir, container, baseDir, Path.Combine(baseDir, "tenants", "acme"));
    }

    [Fact]
    public async Task First_Run_Flush_Walk_Stops_Once_The_Created_Base_Is_Committed()
    {
        var (ledgerDir, container, baseDir, tenantRoot) = await SeedFlushWalkAsync("walkstop");
        var flushed = new List<string>();
        var target = new DirectoryWormArchiveTarget(tenantRoot, dir => flushed.Add(Path.GetFullPath(dir)), durableBase: baseDir);
        var run = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(30, utcToday: new DateOnly(2026, 12, 10));

        Assert.True(run.Succeeded, run.Message);
        Assert.Contains(Path.GetFullPath(container), flushed);
        Assert.DoesNotContain(Path.GetFullPath(Path.GetDirectoryName(container)!), flushed); // nothing above what it created
    }

    [Fact]
    public async Task Purge_Evidence_Recommits_The_Existing_Durable_Base_Name()
    {
        var (ledgerDir, container, baseDir, tenantRoot) = await SeedFlushWalkAsync("walkbase");
        var run = await new WormColdArchiver(ledgerDir, new DirectoryWormArchiveTarget(tenantRoot, _ => { }, durableBase: baseDir))
            .ArchiveEligibleSegmentsAsync(30, utcToday: new DateOnly(2026, 12, 10));
        Assert.True(run.Succeeded, run.Message);

        // The base exists now, but a failed first flush of its parent may have left its name unconfirmed.
        var flushed = new List<string>();
        var retry = new DirectoryWormArchiveTarget(tenantRoot, dir => flushed.Add(Path.GetFullPath(dir)), durableBase: baseDir);
        var segment = run.Manifest!.Segments[0];
        Assert.True(await retry.IsSegmentArchivedAsync(segment.FileName, segment.SizeBytes, segment.Sha256));
        Assert.Contains(Path.GetFullPath(container), flushed);
        Assert.DoesNotContain(Path.GetFullPath(Path.GetDirectoryName(container)!), flushed);
    }

    [Fact]
    public async Task Archive_Root_With_A_Trailing_Separator_Still_Commits_Its_Name_In_The_Parent()
    {
        var (ledgerDir, container, _, _) = await SeedFlushWalkAsync("walkslash");
        string root = Path.Combine(container, "plain");
        Directory.CreateDirectory(root);
        var flushed = new List<string>();
        var target = new DirectoryWormArchiveTarget(root + Path.DirectorySeparatorChar, dir => flushed.Add(Path.GetFullPath(dir)));
        var run = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(30, utcToday: new DateOnly(2026, 12, 10));

        Assert.True(run.Succeeded, run.Message);
        Assert.Contains(Path.GetFullPath(container), flushed);
    }

    [Fact]
    public async Task Archive_Holds_Off_A_Concurrent_Retention_Purge_While_It_Seals_Checkpoints()
    {
        string ledgerDir = SubDir("sealpurge_ledger");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today.AddDays(-120), today], entriesPerDay: 2);
        Task<WormRetentionPurgeResult>? purge = null;
        bool purgeFinishedDuringSealing = true;

        var run = await new WormColdArchiver(ledgerDir, new DirectoryWormArchiveTarget(SubDir("sealpurge_archive")))
            .ArchiveEligibleSegmentsAsync(
                30,
                utcToday: today,
                externalSealer: async (_, _) =>
                {
                    purge = new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today);
                    await Task.WhenAny(purge, Task.Delay(500));
                    purgeFinishedDuringSealing = purge.IsCompleted;
                    return 0;
                });

        Assert.False(purgeFinishedDuringSealing);
        Assert.True(run.Succeeded, run.Message);
        Assert.Equal(2, run.ArchivedSegmentCount);
        Assert.True((await purge!).Succeeded);
        Assert.False(File.Exists(files[0]));
    }

    [Fact]
    public async Task Sealing_Does_Not_Collide_With_Another_Writers_Temporary_Checkpoint()
    {
        string ledgerDir = SubDir("tmpseal_ledger");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);
        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir });
        string checkpointPath = files[0] + ".checkpoint.json";
        File.Delete(checkpointPath);

        // Another sealer of the same directory is mid-write on the old shared temporary name.
        string otherTemp = checkpointPath + ".tmp";
        using (var other = new FileStream(otherTemp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            Assert.Equal(1, await chain.SealCompletedDayCheckpointsAsync(today));
        }

        Assert.True(TamperProofLogChain.HasValidSealedCheckpoint(files[0]));
        Assert.True(File.Exists(otherTemp));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Sealing_Resumed_From_An_Empty_Checkpointed_Segment_Takes_The_Keyed_State_From_Earlier_History(bool keyed)
    {
        byte[]? hmacKey = keyed ? RandomNumberGenerator.GetBytes(32) : null;
        string ledgerDir = SubDir("emptyseal_ledger_" + keyed);
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-50), today.AddDays(-40), today], entriesPerDay: 2, hmacKey: hmacKey);
        var options = new TumLogOptions { StorageDirectory = ledgerDir, LedgerHmacKey = hmacKey };
        var chain = new TamperProofLogChain(options);
        File.Delete(files[1] + ".checkpoint.json");
        if (keyed)
        {
            // Correctly linked unkeyed entries after keyed history are a downgrade and must stay unsealed.
            var keyedTail = JsonSerializer.Deserialize((await File.ReadAllLinesAsync(files[0]))[^1], TumLogJsonSerializerContext.Default.TumLogEntry)!;
            var forged = ForgeUnkeyedSuccessor(keyedTail);
            await File.WriteAllTextAsync(files[1], JsonSerializer.Serialize(forged, TumLogJsonSerializerContext.Default.TumLogEntry) + "\n", new UTF8Encoding(false));
        }

        // An empty day (a rolled back first append) between them is sealed on its own.
        string emptyDay = SegmentPath(ledgerDir, today.AddDays(-45));
        File.WriteAllBytes(emptyDay, []);
        Assert.Equal(1, await chain.SealCompletedDayCheckpointsAsync(today.AddDays(-42)));
        Assert.True(TamperProofLogChain.HasValidSealedCheckpoint(emptyDay));

        // Resuming from the empty segment's checkpoint must not invent keyed history for an unkeyed ledger.
        Assert.Equal(keyed ? 0 : 1, await chain.SealCompletedDayCheckpointsAsync(today));
        Assert.Equal(!keyed, TamperProofLogChain.HasValidSealedCheckpoint(files[1]));

        // The startup path resumes the same way.
        File.Delete(files[1] + ".checkpoint.json");
        _ = new TamperProofLogChain(options);
        Assert.Equal(!keyed, TamperProofLogChain.HasValidSealedCheckpoint(files[1]));
    }

    [Fact]
    public async Task Archive_Scan_Holds_Off_A_Concurrent_Retention_Purge_Until_It_Finishes()
    {
        string ledgerDir = SubDir("scanpurge_ledger");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today.AddDays(-120), today], entriesPerDay: 2);
        Task<WormRetentionPurgeResult>? purge = null;
        var target = new PurgeDuringScanTarget(async () =>
        {
            // A purge that starts mid-scan would delete the next segment before the scan reaches it.
            purge ??= new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today);
            await Task.WhenAny(purge, Task.Delay(500));
        });

        var run = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(30, utcToday: today);

        Assert.True(run.Succeeded, run.Message);
        Assert.Equal(2, run.SkippedAlreadyArchivedCount);
        var purged = await purge!;
        Assert.True(purged.Succeeded, purged.Message);
        Assert.Equal(2, purged.PurgedSegments.Count);
        Assert.False(File.Exists(files[0]));
    }

    private sealed class PurgeDuringScanTarget(Func<Task> onArchivedCheck) : IWormArchiveTarget
    {
        public string TargetKind => "test";
        public string TargetLocation => "test";

        public Task<string> WriteArchiveBundleAsync(
            string archiveId,
            IReadOnlyList<(string SourcePath, string FileName, string ExpectedSha256)> segments,
            WormArchiveManifest manifest,
            System.Threading.CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IReadOnlyList<WormArchiveManifest>> ListManifestsAsync(System.Threading.CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<WormArchiveManifest>>(Array.Empty<WormArchiveManifest>());

        public async Task<bool> IsSegmentArchivedAsync(string fileName, long sizeBytes, string sha256, System.Threading.CancellationToken cancellationToken = default)
        {
            await onArchivedCheck();
            return true;
        }

        public Task<string> ResolveArchiveBundleDirectoryAsync(string archiveId, System.Threading.CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }

    private async Task<(DirectoryWormArchiveTarget Target, string ArchiveDir, string BundleDir, WormArchiveManifest Manifest, string LedgerDir)> ArchiveOneSegmentAsync(string name)
    {
        string ledgerDir = SubDir(name + "_ledger");
        string archiveDir = SubDir(name + "_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 3);
        var target = new DirectoryWormArchiveTarget(archiveDir);
        var run = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(30, utcToday: today);
        Assert.True(run.Succeeded, run.Message);
        return (target, archiveDir, await target.ResolveArchiveBundleDirectoryAsync(run.ArchiveId), run.Manifest!, ledgerDir);
    }

    private static async Task RewriteManifestAsync(string bundleDir, WormArchiveManifest manifest)
    {
        manifest.ManifestSha256 = manifest.ComputeManifestSha256();
        await File.WriteAllBytesAsync(
            Path.Combine(bundleDir, WormArchiveManifest.ManifestFileName),
            JsonSerializer.SerializeToUtf8Bytes(manifest, TumLogJsonSerializerContext.Default.WormArchiveManifest));
    }

    [Fact]
    public async Task Archive_Bundle_Linked_Outside_The_Archive_Root_Is_Not_Listed_Resolved_Or_Trusted()
    {
        var source = await ArchiveOneSegmentAsync("outside");
        string archiveDir = SubDir("linked_root");
        Assert.True(TryCreateDirectoryLink(Path.Combine(archiveDir, source.Manifest.ArchiveId), source.BundleDir));
        var target = new DirectoryWormArchiveTarget(archiveDir);
        var segment = source.Manifest.Segments[0];

        Assert.Empty(await target.ListManifestsAsync());
        Assert.False(await target.IsSegmentArchivedAsync(segment.FileName, segment.SizeBytes, segment.Sha256));
        await Assert.ThrowsAsync<DirectoryNotFoundException>(() => target.ResolveArchiveBundleDirectoryAsync(source.Manifest.ArchiveId));
        Assert.Single(await source.Target.ListManifestsAsync());
    }

    [Fact]
    public async Task Tenant_Archive_Root_Linked_Outside_The_Configured_Root_Is_Rejected()
    {
        string archiveDir = SubDir("tenant_link_archive");
        Directory.CreateDirectory(Path.Combine(archiveDir, "tenants"));
        Assert.True(TryCreateDirectoryLink(Path.Combine(archiveDir, "tenants", "acme"), SubDir("tenant_link_elsewhere")));
        var logOpts = new TumLogOptions { StorageDirectory = SubDir("tenant_link_ledger") };
        var svc = new WormArchiveService(
            logOpts,
            Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions { ArchiveDirectory = archiveDir }),
            new TamperProofLogChain(logOpts),
            new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance);

        await Assert.ThrowsAsync<InvalidOperationException>(() => svc.ArchiveForTenantAsync("acme", 30, false, "admin"));
    }

    [Fact]
    public async Task Archived_Segment_Linked_Outside_The_Bundle_Fails_The_Drill()
    {
        var source = await ArchiveOneSegmentAsync("filelink");
        string segment = Path.Combine(source.BundleDir, source.Manifest.Segments[0].FileName);
        string outside = Path.Combine(SubDir("filelink_outside"), "copy.jsonl");
        File.Move(segment, outside);
        try
        {
            File.CreateSymbolicLink(segment, outside);
        }
        catch (Exception) when (OperatingSystem.IsWindows())
        {
            return; // file symlinks need Developer Mode on Windows; Linux CI exercises this
        }

        var report = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "filelink_restore"));

        Assert.False(report.Passed);
        Assert.Contains(report.Findings, f => f.Code == "SEGMENT_PATH_INVALID");
    }

    [Fact]
    public async Task Unconfirmed_Directory_Flush_Neither_Publishes_Nor_Authorizes_Purge()
    {
        var source = await ArchiveOneSegmentAsync("durable");
        var segment = source.Manifest.Segments[0];
        var failing = new DirectoryWormArchiveTarget(source.ArchiveDir, _ => throw new IOException("flush failed"));
        Assert.False(await failing.IsSegmentArchivedAsync(segment.FileName, segment.SizeBytes, segment.Sha256));
        Assert.True(await source.Target.IsSegmentArchivedAsync(segment.FileName, segment.SizeBytes, segment.Sha256));

        string archiveDir = SubDir("durable_failed_archive");
        var today = new DateOnly(2026, 12, 10);
        var target = new DirectoryWormArchiveTarget(archiveDir, dir =>
        {
            if (string.Equals(dir, archiveDir, StringComparison.Ordinal))
            {
                throw new IOException("flush failed");
            }
        });
        await Assert.ThrowsAsync<IOException>(
            () => new WormColdArchiver(source.LedgerDir, target).ArchiveEligibleSegmentsAsync(30, utcToday: today));
        Assert.Empty(Directory.GetFileSystemEntries(archiveDir));
    }

    [Fact]
    public void Directory_Flush_Succeeds_On_A_Real_Directory_And_Fails_Closed_On_Linux_When_It_Cannot()
    {
        DirectoryDurability.Flush(SubDir("flush_ok"));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Throws<IOException>(() => DirectoryDurability.Flush(Path.Combine(_root, "flush_missing")));
        }
    }

    [Fact]
    public async Task First_Archive_Of_A_New_Tenant_Root_Commits_Each_Created_Directory_To_Its_Parent()
    {
        string ledgerDir = SubDir("tenantroot_ledger");
        string baseDir = SubDir("tenantroot_archive");
        string tenantsDir = Path.Combine(baseDir, "tenants");
        string tenantRoot = Path.Combine(tenantsDir, "acme");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 3);
        var flushed = new List<string>();
        var target = new DirectoryWormArchiveTarget(tenantRoot, dir => flushed.Add(Path.GetFullPath(dir)), durableBase: baseDir);

        var run = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(30, utcToday: today);

        Assert.True(run.Succeeded, run.Message);
        int baseFlush = flushed.IndexOf(Path.GetFullPath(baseDir));
        int tenantsFlush = flushed.IndexOf(Path.GetFullPath(tenantsDir));
        Assert.True(baseFlush >= 0 && tenantsFlush > baseFlush, string.Join(" | ", flushed));

        // The purge guard re-commits the root's own name before trusting the bundle.
        flushed.Clear();
        var segment = run.Manifest!.Segments[0];
        Assert.True(await target.IsSegmentArchivedAsync(segment.FileName, segment.SizeBytes, segment.Sha256));
        Assert.Contains(Path.GetFullPath(tenantsDir), flushed);
    }

    [Fact]
    public async Task Purge_Commits_Each_Anchor_Before_Deleting_Its_Segment_And_Stops_When_That_Is_Unconfirmed()
    {
        string ledgerDir = SubDir("anchorflush_ledger");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today.AddDays(-120), today], entriesPerDay: 2);
        var segmentPresentAtFlush = new List<(bool First, bool Second)>();
        var purger = new WormRetentionPurger(flushDirectory: _ =>
            segmentPresentAtFlush.Add((File.Exists(files[0]), File.Exists(files[1]))));

        var result = await purger.PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today);

        Assert.True(result.Succeeded, result.Message);
        // earlier deletions, anchor 1 (segment 1 present), deletion 1, anchor 2 (segment 2 present), deletion 2.
        Assert.Equal([(true, true), (true, true), (false, true), (false, true), (false, false)], segmentPresentAtFlush);

        string failingDir = SubDir("anchorflush_fail_ledger");
        var failingFiles = await SeedMultiDayLedgerAsync(failingDir, [today.AddDays(-120), today], entriesPerDay: 2);
        string failingAnchor = Path.Combine(failingDir, WormRetentionAnchor.AnchorFileName);
        int failingFlushes = 0;
        var failing = new WormRetentionPurger(flushDirectory: _ =>
        {
            failingFlushes++;
            // Only the flush that commits the new anchor while the segment still exists fails; the preflight flush succeeds.
            if (File.Exists(failingAnchor) && File.Exists(failingFiles[0]))
            {
                throw new IOException("flush failed");
            }
        });

        var stopped = await failing.PurgeExpiredSegmentsAsync(failingDir, 90, utcToday: today);

        Assert.False(stopped.Succeeded);
        Assert.Empty(stopped.PurgedSegments);
        Assert.True(File.Exists(failingFiles[0]));
        Assert.True(failingFlushes >= 2, "the preflight flush must succeed and the anchor flush must be the one that fails");
    }

    [Theory]
    [InlineData("negative-count")]
    [InlineData("total-mismatch")]
    [InlineData("duplicate-segment")]
    public async Task Structurally_Invalid_Manifest_Cannot_Authorize_Purge(string defect)
    {
        var source = await ArchiveOneSegmentAsync("struct_" + defect);
        var segment = source.Manifest.Segments[0];
        Assert.True(source.Manifest.HasValidStructure());
        switch (defect)
        {
            case "negative-count": segment.RecordCount = -1; break;
            case "total-mismatch": segment.RecordCount = 0; segment.FirstRecordSeq = 0; segment.LastRecordSeq = 0; break;
            default: source.Manifest.Segments.Add(segment); break;
        }

        await RewriteManifestAsync(source.BundleDir, source.Manifest);

        Assert.False(await source.Target.IsSegmentArchivedAsync(segment.FileName, segment.SizeBytes, segment.Sha256));
    }

    [Fact]
    public async Task Failure_On_A_Later_Range_Reports_The_Bundles_Already_Published()
    {
        string ledgerDir = SubDir("partial_ledger");
        string archiveDir = SubDir("partial_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-60), today.AddDays(-50), today.AddDays(-40), today], entriesPerDay: 2);
        var inner = new DirectoryWormArchiveTarget(archiveDir);
        // Separate bundles for A and B: B's intact copy must not share a bundle with the corrupted copy of A.
        var first = await new WormColdArchiver(ledgerDir, inner).ArchiveEligibleSegmentsAsync(55, utcToday: today);
        await new WormColdArchiver(ledgerDir, inner).ArchiveEligibleSegmentsAsync(45, utcToday: today);
        string archivedA = Path.Combine(await inner.ResolveArchiveBundleDirectoryAsync(first.ArchiveId), first.Manifest!.Segments[0].FileName);
        await File.AppendAllTextAsync(archivedA, "x");

        // Ranges A and C are disjoint, so two bundles are written and the second write fails.
        var result = await new WormColdArchiver(ledgerDir, new SecondWriteFailsTarget(inner))
            .ArchiveEligibleSegmentsAsync(30, utcToday: today);

        Assert.False(result.Succeeded);
        string published = Assert.Single(result.PublishedArchiveIds);
        Assert.Equal(1, result.ArchivedSegmentCount);
        Assert.Equal(2, result.TotalRecordCount);
        Assert.Contains(published, result.Message, StringComparison.Ordinal);
        Assert.Contains("disk full", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Drill_Does_Not_Count_A_Segment_With_Wrong_Declared_Head_Or_Merkle_Root_As_Verified()
    {
        var source = await ArchiveOneSegmentAsync("headmismatch");
        source.Manifest.Segments[0].LastEntryHash = new string('a', 64);
        await RewriteManifestAsync(source.BundleDir, source.Manifest);

        var report = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "headmismatch_restore"));

        Assert.False(report.Passed);
        Assert.Equal(0, report.VerifiedSegmentCount);
        Assert.False(Assert.Single(report.SegmentResults).ChainValid);
    }

    [Fact]
    public async Task Drill_Stops_Instead_Of_Wrapping_The_Sequence_Past_Its_Maximum()
    {
        var source = await ArchiveOneSegmentAsync("overflow");
        var manifest = source.Manifest;
        manifest.TotalRecordCount = 1;
        manifest.FirstRecordSeq = manifest.LastRecordSeq = long.MaxValue;
        manifest.Segments[0].RecordCount = 1;
        manifest.Segments[0].FirstRecordSeq = manifest.Segments[0].LastRecordSeq = long.MaxValue;
        await RewriteManifestAsync(source.BundleDir, manifest);

        var report = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "overflow_restore"));

        Assert.False(report.Passed);
        Assert.Equal(long.MaxValue, report.VerifiedLastRecordSeq);
        Assert.Single(report.Findings, f => f.Code == "SEQUENCE_OVERFLOW");
    }

    [Fact]
    public async Task Drill_Report_Never_Overwrites_An_Existing_File()
    {
        var source = await ArchiveOneSegmentAsync("overwrite");
        string existing = Path.Combine(SubDir("overwrite_sibling"), WormArchiveManifest.ManifestFileName);
        await File.WriteAllTextAsync(existing, "sibling manifest");

        await Assert.ThrowsAsync<ArgumentException>(() => new WormDrDrillRunner().RunDrillAsync(
            source.BundleDir, Path.Combine(_root, "overwrite_restore"), existing));

        Assert.Equal("sibling manifest", await File.ReadAllTextAsync(existing));
        Assert.False(Directory.Exists(Path.Combine(_root, "overwrite_restore")));
    }

    [Fact]
    public async Task Status_Counts_Every_Archive_But_Lists_Only_The_Twenty_Most_Recent()
    {
        var source = await ArchiveOneSegmentAsync("count");
        for (int i = 0; i < 20; i++)
        {
            source.Manifest.ArchiveId = $"archive-extra-{i:D2}";
            source.Manifest.CreatedAtUtc = DateTimeOffset.UtcNow.AddHours(-(i + 1)); // older than the real archive, oldest last
            await RewriteManifestAsync(Directory.CreateDirectory(Path.Combine(source.ArchiveDir, source.Manifest.ArchiveId)).FullName, source.Manifest);
        }

        var logOpts = new TumLogOptions { StorageDirectory = source.LedgerDir };
        var svc = new WormArchiveService(
            logOpts,
            Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions { ArchiveDirectory = source.ArchiveDir }),
            new TamperProofLogChain(logOpts),
            new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance);

        var status = await svc.GetStatusAsync();

        Assert.Equal(21, status.ArchiveCount);
        Assert.Equal(20, status.RecentArchives.Count);
        Assert.DoesNotContain(status.RecentArchives, a => a.ArchiveId == "archive-extra-19"); // the oldest is the one left out
        Assert.Equal(
            status.RecentArchives.OrderByDescending(a => a.CreatedAtUtc).Select(a => a.ArchiveId),
            status.RecentArchives.Select(a => a.ArchiveId));
        Assert.DoesNotContain("archive-extra-", status.RecentArchives[0].ArchiveId, StringComparison.Ordinal); // the newest is the real archive
        Assert.Equal(status.RecentArchives[0].ArchiveId, status.LatestArchiveId);
    }

    [Fact]
    public async Task BackgroundWorker_Survives_A_Cancellation_That_Is_Not_Its_Own()
    {
        string ledgerDir = SubDir("bg_cancel_ledger");
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-120), today.AddDays(-1)], entriesPerDay: 2);
        var logOpts = new TumLogOptions { StorageDirectory = ledgerDir, WormRetentionDays = 90 };
        var archiveOpts = Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions
        {
            ArchiveDirectory = SubDir("bg_cancel_archive"),
            AutoPurgeExpiredSegments = true
        });
        bool reached = false;
        var svc = new WormArchiveService(
            logOpts,
            archiveOpts,
            new TamperProofLogChain(logOpts),
            new DelegateFreezePolicy((_, _) => { reached = true; throw new OperationCanceledException("audit deadline"); }),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance);
        var worker = new WormArchiveBackgroundService(svc, archiveOpts, Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveBackgroundService>.Instance);

        await worker.RunSweepOnceAsync(default);

        Assert.True(reached);
    }

    [Theory]
    [InlineData("archive", "--storage", "s", "--archive", "a", "--tenant", "--include-archived")]
    [InlineData("archive", "--storage", "s", "--archive", "a", "--key-path", "")]
    [InlineData("dr-drill", "--archive", "a", "--restore", "r", "--report", "--require-signature")]
    [InlineData("dr-drill", "--archive", "a", "--restore", "r", "--key-path", "  ")]
    public async Task Cli_Rejects_A_Missing_Or_Blank_Option_Value(params string[] args)
    {
        var stderr = new StringWriter();

        Assert.Equal(2, await RunCliAsync(args, new StringWriter(), stderr));
        Assert.Contains("requires a value", stderr.ToString(), StringComparison.Ordinal);
    }

    private sealed class SecondWriteFailsTarget(DirectoryWormArchiveTarget inner) : IWormArchiveTarget
    {
        private int _writes;

        public string TargetKind => inner.TargetKind;
        public string TargetLocation => inner.TargetLocation;

        public Task<string> WriteArchiveBundleAsync(
            string archiveId,
            IReadOnlyList<(string SourcePath, string FileName, string ExpectedSha256)> segments,
            WormArchiveManifest manifest,
            System.Threading.CancellationToken cancellationToken = default)
            => ++_writes == 1
                ? inner.WriteArchiveBundleAsync(archiveId, segments, manifest, cancellationToken)
                : throw new IOException("disk full");

        public Task<IReadOnlyList<WormArchiveManifest>> ListManifestsAsync(System.Threading.CancellationToken cancellationToken = default)
            => inner.ListManifestsAsync(cancellationToken);

        public Task<bool> IsSegmentArchivedAsync(string fileName, long sizeBytes, string sha256, System.Threading.CancellationToken cancellationToken = default)
            => inner.IsSegmentArchivedAsync(fileName, sizeBytes, sha256, cancellationToken);

        public Task<string> ResolveArchiveBundleDirectoryAsync(string archiveId, System.Threading.CancellationToken cancellationToken = default)
            => inner.ResolveArchiveBundleDirectoryAsync(archiveId, cancellationToken);
    }

    private sealed class PausingChain(TumLogOptions options, string pauseAt) : TamperProofLogChain(options), IDisposable
    {
        private int _paused;
        public System.Threading.ManualResetEventSlim Reached { get; } = new();
        public System.Threading.ManualResetEventSlim Resume { get; } = new();

        protected override Stream OpenLedgerForRead(string path, long offset)
        {
            if (Path.GetFileName(path) == pauseAt && System.Threading.Interlocked.Exchange(ref _paused, 1) == 0)
            {
                Reached.Set();
                Resume.Wait(TimeSpan.FromSeconds(30));
            }

            return base.OpenLedgerForRead(path, offset);
        }

        void IDisposable.Dispose()
        {
            Reached.Dispose();
            Resume.Dispose();
        }
    }

    [Fact]
    public async Task WebAudit_Mirrors_To_Worm_Even_When_The_Callers_Deadline_Already_Expired()
    {
        string storageDir = SubDir("wa_deadline_storage");
        var wormChain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = storageDir });
        var service = new WebAuditService(
            Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.SiemServerOptions { StorageDirectory = storageDir }),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WebAuditService>.Instance,
            wormStorage: wormChain);
        using var expired = new System.Threading.CancellationTokenSource();
        expired.Cancel();

        var record = await service.RecordAsync(new Tum.Siem.Domain.Entities.Audit.WebAuditEventRecord
        {
            EventType = "WEB_API_MUTATION",
            HttpMethod = "POST",
            RequestPath = "/api/worm/archive/retention/purge",
            StatusCode = 200
        }, expired.Token);

        Assert.True(record.WormMirrored);
        Assert.Contains(await wormChain.GetRecentEntriesAsync(10), e => e.EventName.StartsWith("WEB.AUDIT.", StringComparison.Ordinal));
    }

    private static bool TryCreateDirectoryLink(string linkPath, string targetPath)
    {
        try
        {
            Directory.CreateSymbolicLink(linkPath, targetPath);
            return true;
        }
        catch (Exception) when (OperatingSystem.IsWindows())
        {
            // Fall back to NTFS directory junction (works without Administrator/Developer Mode on Windows).
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c mklink /J \"{linkPath}\" \"{targetPath}\"",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var proc = System.Diagnostics.Process.Start(psi);
            proc?.WaitForExit(5000);
            return proc?.ExitCode == 0 && Directory.Exists(linkPath);
        }
    }

    private sealed class DelegateFreezePolicy(Func<DateOnly, System.Threading.CancellationToken, ValueTask<bool>> handler)
        : Tum.Siem.Application.Ports.Operations.IRetentionFreezePolicy
    {
        public ValueTask<bool> IsSegmentFrozenAsync(DateOnly segmentDateUtc, string tenantId, System.Threading.CancellationToken cancellationToken = default)
            => handler(segmentDateUtc, cancellationToken);
    }

    [Fact]
    public async Task Bundle_With_A_Missing_Segment_File_Does_Not_Authorize_Guarded_Purge()
    {
        string ledgerDir = SubDir("incomplete_ledger");
        string archiveDir = SubDir("incomplete_archive");
        var today = new DateOnly(2026, 12, 10);
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today.AddDays(-120), today], entriesPerDay: 2);
        var target = new DirectoryWormArchiveTarget(archiveDir);
        var run = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(30, utcToday: today);
        Assert.Equal(2, run.ArchivedSegmentCount);

        // Control: the complete bundle is evidence for its first segment.
        var first = run.Manifest!.Segments[0];
        Assert.True(await target.IsSegmentArchivedAsync(first.FileName, first.SizeBytes, first.Sha256));

        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(run.ArchiveId);
        File.Delete(Path.Combine(bundleDir, run.Manifest.Segments[1].FileName));

        // A is intact in the bundle, but the bundle can no longer be restored: the DR drill rejects it as SEGMENT_MISSING.
        Assert.False(await target.IsSegmentArchivedAsync(first.FileName, first.SizeBytes, first.Sha256));
        var purged = await new WormRetentionPurger().PurgeExpiredSegmentsAsync(
            ledgerDir, wormRetentionDays: 90, requireArchiveBeforePurge: true, archiveTarget: target,
            utcToday: today, dryRun: false);
        Assert.False(purged.Succeeded);
        Assert.Contains(Path.GetFileName(liveFiles[0]), purged.RefusedUnarchivedSegments);
        Assert.True(File.Exists(liveFiles[0]));
    }

    [Theory]
    [InlineData("head")]
    [InlineData("merkle")]
    public async Task Bundle_Level_Chain_End_Mismatch_Is_Not_Archive_Evidence_And_Fails_The_Drill(string field)
    {
        var source = await ArchiveOneSegmentAsync("bundleend_" + field);
        var segment = source.Manifest.Segments[0];
        Assert.True(await source.Target.IsSegmentArchivedAsync(segment.FileName, segment.SizeBytes, segment.Sha256));

        if (field == "head")
        {
            source.Manifest.ChainHeadHash = new string('a', 64);
        }
        else
        {
            source.Manifest.MerkleRoot = new string('b', 64);
        }

        await RewriteManifestAsync(source.BundleDir, source.Manifest);

        Assert.False(await new DirectoryWormArchiveTarget(source.ArchiveDir).IsSegmentArchivedAsync(segment.FileName, segment.SizeBytes, segment.Sha256));
        var report = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "bundleend_restore_" + field));
        Assert.False(report.Passed);
    }

    [Fact]
    public async Task Archive_Evidence_Applies_The_Same_Manifest_Trust_Policy_As_The_Drill()
    {
        string ledgerDir = SubDir("trust_ledger");
        string archiveDir = SubDir("trust_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);
        using var custody = new SoftwareKeyCustody(Path.Combine(_root, "trust_custody.p8"));
        using var other = new SoftwareKeyCustody(Path.Combine(_root, "trust_other.p8"));
        var target = new DirectoryWormArchiveTarget(archiveDir);
        var run = await new WormColdArchiver(ledgerDir, target, signManifest: payload => new WormArtifactSignature(
            custody.KeyId, custody.Algorithm, Convert.ToBase64String(custody.PublicKeySpki), Convert.ToBase64String(custody.Sign(payload))))
            .ArchiveEligibleSegmentsAsync(30, utcToday: today);
        var seg = run.Manifest!.Segments[0];

        Assert.True(await target.IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
        Assert.True(await new DirectoryWormArchiveTarget(archiveDir, trustedPublicKeysSpki: [custody.PublicKeySpki], requireTrustedManifestSignature: true)
            .IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
        // A rotation key alongside the signer keeps the bundle trusted; a trust set without the signer does not.
        Assert.True(await new DirectoryWormArchiveTarget(archiveDir, trustedPublicKeysSpki: [other.PublicKeySpki, custody.PublicKeySpki])
            .IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
        Assert.False(await new DirectoryWormArchiveTarget(archiveDir, trustedPublicKeysSpki: [other.PublicKeySpki])
            .IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
    }

    [Fact]
    public async Task Unsigned_Bundle_Is_Not_Archive_Evidence_When_Signed_Manifests_Are_Required()
    {
        var source = await ArchiveOneSegmentAsync("unsigned_policy");
        var seg = source.Manifest.Segments[0];

        Assert.True(await new DirectoryWormArchiveTarget(source.ArchiveDir).IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
        Assert.False(await new DirectoryWormArchiveTarget(source.ArchiveDir, requireTrustedManifestSignature: true)
            .IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
    }

    [Fact]
    public async Task Archive_Refuses_A_Segment_That_Does_Not_Match_Its_Sealed_Checkpoint()
    {
        string ledgerDir = SubDir("sealmismatch_ledger");
        string archiveDir = SubDir("sealmismatch_archive");
        var today = new DateOnly(2026, 12, 10);
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 3);
        await new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir }).SealCompletedDayCheckpointsAsync(today);

        string checkpointPath = liveFiles[0] + ".checkpoint.json";
        using (var doc = JsonDocument.Parse(await File.ReadAllBytesAsync(checkpointPath)))
        {
            var root = doc.RootElement;
            long length = root.GetProperty("fileLengthBytes").GetInt64();
            string last = root.GetProperty("lastBlockHash").GetString()!;
            string merkle = root.GetProperty("currentMerkleRoot").GetString()!;
            long count = root.GetProperty("totalEntryCount").GetInt64() + 1; // a seal that recorded one more record than the file holds
            string integrity = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
                FormattableString.Invariant($"v1|{Path.GetFileName(liveFiles[0])}|{length}|{last}|{merkle}|{count}"))));
            await File.WriteAllTextAsync(checkpointPath, JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["schemaVersion"] = 1,
                ["ledgerFileName"] = Path.GetFileName(liveFiles[0]),
                ["fileLengthBytes"] = length,
                ["lastBlockHash"] = last,
                ["currentMerkleRoot"] = merkle,
                ["totalEntryCount"] = count,
                ["checkpointIntegrityHash"] = integrity
            }));
        }

        var result = await new WormColdArchiver(ledgerDir, new DirectoryWormArchiveTarget(archiveDir)).ArchiveEligibleSegmentsAsync(30, utcToday: today);

        Assert.False(result.Succeeded);
        Assert.Contains("sealed checkpoint", result.Message, StringComparison.Ordinal);
        Assert.Empty(Directory.GetDirectories(archiveDir));
    }

    [Fact]
    public async Task Signing_Failure_On_A_Later_Range_Reports_The_Bundles_Already_Published()
    {
        string ledgerDir = SubDir("signfail_ledger");
        string archiveDir = SubDir("signfail_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-60), today.AddDays(-50), today.AddDays(-40), today], entriesPerDay: 2);
        var inner = new DirectoryWormArchiveTarget(archiveDir);
        var a = await new WormColdArchiver(ledgerDir, inner).ArchiveEligibleSegmentsAsync(55, utcToday: today);
        await new WormColdArchiver(ledgerDir, inner).ArchiveEligibleSegmentsAsync(45, utcToday: today);
        await File.AppendAllTextAsync(Path.Combine(await inner.ResolveArchiveBundleDirectoryAsync(a.ArchiveId), a.Manifest!.Segments[0].FileName), "x");

        using var custody = new SoftwareKeyCustody(Path.Combine(_root, "signfail_custody.p8"));
        int calls = 0;
        var result = await new WormColdArchiver(ledgerDir, inner, signManifest: payload =>
        {
            if (++calls == 2)
            {
                throw new InvalidOperationException("signer offline");
            }

            return new WormArtifactSignature(custody.KeyId, custody.Algorithm, Convert.ToBase64String(custody.PublicKeySpki), Convert.ToBase64String(custody.Sign(payload)));
        }).ArchiveEligibleSegmentsAsync(30, utcToday: today);

        Assert.False(result.Succeeded);
        string published = Assert.Single(result.PublishedArchiveIds);
        Assert.Contains(published, result.Message, StringComparison.Ordinal);
        Assert.Contains("signer offline", result.Message, StringComparison.Ordinal);
        Assert.Equal(3, Directory.GetDirectories(archiveDir).Length); // A's original, B's, and the one published before the signer failed
    }

    [Fact]
    public async Task Failed_Unlink_Segment_Must_End_Where_The_Committed_Anchor_Says()
    {
        string ledgerDir = SubDir("pendingunlink_ledger");
        var today = new DateOnly(2026, 12, 10);
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today.AddDays(-80), today], entriesPerDay: 3);
        string backup = Path.Combine(SubDir("pendingunlink_backup"), Path.GetFileName(liveFiles[0]));
        File.Copy(liveFiles[0], backup);

        var purge = await new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, wormRetentionDays: 90, utcToday: today, dryRun: false);
        Assert.Single(purge.PurgedSegments);
        Assert.False(File.Exists(liveFiles[0]));

        // The anchor was committed but the unlink "failed": the unchanged file is back and the ledger still verifies.
        File.Copy(backup, liveFiles[0]);
        Assert.True(await new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir }).VerifyChainIntegrityAsync());

        // The same file after losing its last whole record no longer ends at the committed boundary.
        string[] lines = (await File.ReadAllLinesAsync(liveFiles[0])).Where(l => !string.IsNullOrWhiteSpace(l)).ToArray();
        await File.WriteAllLinesAsync(liveFiles[0], lines[..^1]);
        Assert.False(await new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir }).VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Unreadable_Failed_Unlink_Segment_Blocks_Appends_Seals_Nothing_And_Does_Not_Abort_Startup()
    {
        string ledgerDir = SubDir("pendingunreadable_ledger");
        var today = new DateOnly(2026, 12, 10);
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today.AddDays(-80), today], entriesPerDay: 3);
        string backup = Path.Combine(SubDir("pendingunreadable_backup"), Path.GetFileName(liveFiles[0]));
        File.Copy(liveFiles[0], backup);
        await new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, wormRetentionDays: 90, utcToday: today, dryRun: false);
        File.Copy(backup, liveFiles[0]); // anchor committed, unlink "failed"

        // Metadata stays visible, but the contents cannot be opened for reading.
        using (new FileStream(liveFiles[0], FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir });
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => chain.AppendEntryAsync(new TumLogEntry
            {
                EventName = "SEC.EVENT.NEW",
                StandardAction = "AUTH.LOGIN",
                Category = LogCategory.AuditTrail,
                TimestampUtc = new DateTimeOffset(today.Year, today.Month, today.Day, 12, 0, 0, TimeSpan.Zero)
            }));
            Assert.Contains("retention purge", ex.Message, StringComparison.Ordinal);
            Assert.Equal(0, await chain.SealCompletedDayCheckpointsAsync(today));
            Assert.False(File.Exists(liveFiles[0] + ".checkpoint.json"));
        }
    }

    [Fact]
    public async Task Committed_Purge_Result_Survives_A_Failed_Outcome_Audit_And_Pre_Delete_Audit_Stays_Fail_Closed()
    {
        string ledgerDir = SubDir("auditfail_ledger");
        var today = new DateOnly(2026, 12, 10);
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today], entriesPerDay: 2);
        var logOpts = new TumLogOptions { StorageDirectory = ledgerDir, WormRetentionDays = 90 };
        var opts = Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions());
        var time = new FixedTimeProvider(new DateTimeOffset(today.ToDateTime(new TimeOnly(12, 0), DateTimeKind.Utc)));

        var failStarted = new FailingAuditLedger(new TamperProofLogChain(logOpts), "WORM.RETENTION.PURGE.STARTED");
        var strict = new WormArchiveService(logOpts, opts, failStarted, new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance, timeProvider: time);
        await Assert.ThrowsAsync<IOException>(() => strict.PurgeForTenantAsync("default", dryRun: false, actor: "admin"));
        Assert.True(File.Exists(liveFiles[0]));

        var failCompleted = new FailingAuditLedger(new TamperProofLogChain(logOpts), "WORM.RETENTION.PURGE.COMPLETED");
        var svc = new WormArchiveService(logOpts, opts, failCompleted, new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance, timeProvider: time);
        var result = await svc.PurgeForTenantAsync("default", dryRun: false, actor: "admin");

        Assert.True(result.Succeeded);
        Assert.Single(result.PurgedSegments);
        Assert.False(File.Exists(liveFiles[0]));
        Assert.NotNull(result.AuditRecordingError);
    }

    [Fact]
    public async Task Tenant_Directory_Alias_To_Another_Tenant_Is_Rejected_But_A_Linked_Shared_Root_Is_Allowed()
    {
        string archiveDir = SubDir("tenant_alias_archive");
        string tenants = Path.Combine(archiveDir, "tenants");
        Directory.CreateDirectory(Path.Combine(tenants, "other"));
        Assert.True(TryCreateDirectoryLink(Path.Combine(tenants, "acme"), Path.Combine(tenants, "other")));
        var logOpts = new TumLogOptions { StorageDirectory = SubDir("tenant_alias_ledger") };
        var svc = new WormArchiveService(
            logOpts,
            Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions { ArchiveDirectory = archiveDir }),
            new TamperProofLogChain(logOpts),
            new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance);

        await Assert.ThrowsAsync<InvalidOperationException>(() => svc.ArchiveForTenantAsync("acme", 30, false, "admin"));

        // The shared root itself may be a mount or alias.
        string realRoot = SubDir("tenant_alias_real_root");
        string linkedRoot = Path.Combine(_root, "tenant_alias_linked_root");
        Assert.True(TryCreateDirectoryLink(linkedRoot, realRoot));
        var logOpts2 = new TumLogOptions { StorageDirectory = SubDir("tenant_alias_ledger2") };
        Directory.CreateDirectory(Path.Combine(logOpts2.StorageDirectory, "tenants", "acme"));
        var svc2 = new WormArchiveService(
            logOpts2,
            Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions { ArchiveDirectory = linkedRoot }),
            new TamperProofLogChain(logOpts2),
            new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance);
        var ok = await svc2.ArchiveForTenantAsync("acme", 30, false, "admin");
        Assert.True(ok.Succeeded, ok.Message);
    }

    [Fact]
    public async Task Status_Reports_The_Background_Worker_Only_When_It_Would_Be_Registered()
    {
        var logOpts = new TumLogOptions { StorageDirectory = SubDir("worker_status_ledger") };
        WormArchiveService Create(Tum.Siem.Domain.Configuration.WormArchiveOptions o) => new(
            logOpts,
            Microsoft.Extensions.Options.Options.Create(o),
            new TamperProofLogChain(logOpts),
            new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance);

        Assert.False((await Create(new() { Enabled = true }).GetStatusAsync()).BackgroundWorkerEnabled);
        Assert.True((await Create(new() { Enabled = true, ArchiveDirectory = SubDir("worker_status_archive") }).GetStatusAsync()).BackgroundWorkerEnabled);
    }

    [Theory]
    [InlineData("/api/worm", true)]
    [InlineData("/api/worm/archive/status", true)]
    [InlineData("/API/WORM/archive", true)]
    [InlineData("/api/wormhole", false)]
    [InlineData("/api/worms/archive", false)]
    [InlineData("/api", false)]
    [InlineData(null, false)]
    public void Worm_Route_Matches_On_A_Path_Segment_Boundary(string? path, bool expected)
        => Assert.Equal(expected, WebAuditService.IsWormRoute(path));

    [Fact]
    public async Task Cli_Archive_Refuses_A_Root_Whose_Parent_Does_Not_Exist()
    {
        string ledgerDir = SubDir("cli_nested_ledger");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);
        string nested = Path.Combine(_root, "cli_nested_missing_parent", "child", "archive");
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        int code = await RunCliAsync(["archive", "--storage", ledgerDir, "--archive", nested, "--after-days", "30"], stdout, stderr, default);

        Assert.Equal(2, code);
        Assert.False(Directory.Exists(Path.Combine(_root, "cli_nested_missing_parent")));
        Assert.Contains("parent", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Manifest_With_Discontinuous_Segment_Sequence_Ranges_Is_Structurally_Invalid()
    {
        WormArchiveManifest Build(long secondFirst) => new()
        {
            TotalRecordCount = 2, FirstRecordSeq = 1, LastRecordSeq = 2,
            Segments =
            [
                new WormArchiveSegmentManifest { FileName = "tumlog_20260101.jsonl", RecordCount = 1, FirstRecordSeq = 1, LastRecordSeq = 1 },
                new WormArchiveSegmentManifest { FileName = "tumlog_20260102.jsonl", RecordCount = 1, FirstRecordSeq = secondFirst, LastRecordSeq = secondFirst }
            ]
        };

        Assert.True(Build(2).HasValidStructure());   // control: ranges run on from one another
        Assert.False(Build(3).HasValidStructure());  // [1,1] then [3,3] for a bundle declared [1,2]
        Assert.False(Build(1).HasValidStructure());  // overlap
    }

    [Fact]
    public async Task Manifest_Reached_Through_A_Link_Outside_Its_Bundle_Is_Not_Listed()
    {
        var source = await ArchiveOneSegmentAsync("manifestlink");
        var seg = source.Manifest.Segments[0];
        string stash = Path.Combine(source.ArchiveDir, ".stash");
        Directory.CreateDirectory(stash);
        var forged = source.Manifest;
        string forgedId = "forged-bundle";
        forged.ArchiveId = forgedId;
        await RewriteManifestAsync(stash, forged);
        string forgedDir = Path.Combine(source.ArchiveDir, forgedId);
        Directory.CreateDirectory(forgedDir);
        File.Copy(Path.Combine(source.BundleDir, seg.FileName), Path.Combine(forgedDir, seg.FileName));
        try
        {
            File.CreateSymbolicLink(Path.Combine(forgedDir, WormArchiveManifest.ManifestFileName), Path.Combine(stash, WormArchiveManifest.ManifestFileName));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // file links need a privilege this host does not grant
        }

        var listed = await new DirectoryWormArchiveTarget(source.ArchiveDir).ListManifestsAsync();
        Assert.DoesNotContain(listed, m => m.ArchiveId == forgedId);
    }

    [Fact]
    public async Task Bundle_With_An_Undeclared_Ledger_File_Does_Not_Authorize_Purge_And_Fails_The_Drill()
    {
        var source = await ArchiveOneSegmentAsync("undeclared");
        var seg = source.Manifest.Segments[0];
        Assert.True(await source.Target.IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));

        string extra = LedgerFileOrder.FileNameFor(new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        File.Copy(Path.Combine(source.BundleDir, seg.FileName), Path.Combine(source.BundleDir, extra));

        Assert.False(await new DirectoryWormArchiveTarget(source.ArchiveDir).IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
        var report = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "undeclared_restore"));
        Assert.Contains(report.Findings, f => f.Code == "UNEXPECTED_SEGMENT_FILE");
    }

    [Fact]
    public async Task Bundle_Segment_With_A_Malformed_Middle_Record_Does_Not_Authorize_Purge_And_Fails_The_Drill()
    {
        var source = await ArchiveOneSegmentAsync("middlerecord");
        var seg = source.Manifest.Segments[0];
        Assert.Equal(3, seg.RecordCount);
        string file = Path.Combine(source.BundleDir, seg.FileName);
        string[] lines = (await File.ReadAllLinesAsync(file)).Where(l => !string.IsNullOrWhiteSpace(l)).ToArray();
        lines[1] = "null";
        await File.WriteAllTextAsync(file, string.Join("\n", lines) + "\n", new UTF8Encoding(false));
        seg.SizeBytes = new FileInfo(file).Length;
        seg.Sha256 = await DirectoryWormArchiveTarget.ComputeFileSha256Async(file, default);
        await RewriteManifestAsync(source.BundleDir, source.Manifest);

        // The first and last lines, count, size and digest all agree with the manifest: only the middle record is bad.
        Assert.False(await new DirectoryWormArchiveTarget(source.ArchiveDir).IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
        var report = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "middlerecord_restore"));
        Assert.False(report.Passed);
    }

    [Fact]
    public async Task A_Bundle_Verdict_Is_Not_Reused_After_A_Sibling_Segment_Disappears()
    {
        string ledgerDir = SubDir("verdictreuse_ledger");
        string archiveDir = SubDir("verdictreuse_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today.AddDays(-120), today], entriesPerDay: 2);
        var target = new DirectoryWormArchiveTarget(archiveDir);
        var run = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(30, utcToday: today);
        Assert.Equal(2, run.ArchivedSegmentCount);
        var a = run.Manifest!.Segments[0];
        var b = run.Manifest.Segments[1];
        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(run.ArchiveId);

        var inventory = await target.LoadInventoryAsync();
        Assert.True(await inventory.IsSegmentArchivedAsync(a.FileName, a.SizeBytes, a.Sha256, default));

        File.Delete(Path.Combine(bundleDir, b.FileName));

        Assert.False(await inventory.IsSegmentArchivedAsync(b.FileName, b.SizeBytes, b.Sha256, default));
        Assert.False(await inventory.IsSegmentArchivedAsync(a.FileName, a.SizeBytes, a.Sha256, default));
    }

    [Fact]
    public async Task Archive_Evidence_Requires_The_Bundles_Tenant_And_The_Drill_Binds_To_The_Requested_Identity()
    {
        var source = await ArchiveOneSegmentAsync("identity");
        var seg = source.Manifest.Segments[0];
        Assert.True(await new DirectoryWormArchiveTarget(source.ArchiveDir, tenantId: "default").IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
        Assert.False(await new DirectoryWormArchiveTarget(source.ArchiveDir, tenantId: "acme").IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));

        var ok = await new WormDrDrillRunner().RunDrillAsync(
            source.BundleDir, Path.Combine(_root, "identity_ok"), expectedTenantId: "default", expectedArchiveId: source.Manifest.ArchiveId);
        Assert.True(ok.Passed);

        string wrongTenantRestore = Path.Combine(_root, "identity_tenant");
        var wrongTenant = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, wrongTenantRestore, expectedTenantId: "acme");
        Assert.False(wrongTenant.Passed);
        Assert.Contains(wrongTenant.Findings, f => f.Code == "MANIFEST_IDENTITY_MISMATCH");
        Assert.Empty(Directory.GetFiles(wrongTenantRestore, "tumlog_*.jsonl")); // rejected before any file was copied

        var wrongArchive = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "identity_restore_archive"), expectedArchiveId: "archive-other");
        Assert.Contains(wrongArchive.Findings, f => f.Code == "MANIFEST_IDENTITY_MISMATCH");
    }

    private async Task<WormDrDrillReport> DrillOverNullRowsAsync(string name, int rows)
    {
        var source = await ArchiveOneSegmentAsync(name);
        var seg = source.Manifest.Segments[0];
        await File.WriteAllTextAsync(Path.Combine(source.BundleDir, seg.FileName), string.Concat(Enumerable.Repeat("null\n", rows)), new UTF8Encoding(false));
        return await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, name + "_restore"));
    }

    [Fact]
    public async Task Drill_Retains_A_Bounded_Number_Of_Findings_For_A_Corrupt_Segment()
    {
        var report = await DrillOverNullRowsAsync("manyfindings", 5000);

        Assert.False(report.Passed);
        Assert.True(report.Findings.Count <= 1000, $"retained {report.Findings.Count} findings");
        Assert.Equal(0, report.Findings.First(f => f.Code == "RECORD_PARSE_ERROR").ByteOffset); // the first findings keep their exact offsets
        Assert.True(report.VerifiedSegmentCount == 0 && report.TamperedCount >= 5000);
    }

    [Fact]
    public async Task Drill_Reports_How_Many_Findings_It_Omitted_And_Signs_The_Count()
    {
        var report = await DrillOverNullRowsAsync("omittedfindings", 5000);

        Assert.True(report.OmittedFindingCount >= 4000, $"omitted {report.OmittedFindingCount}");
        Assert.True(report.VerifyReportSha256());
        report.OmittedFindingCount++;
        Assert.False(report.VerifyReportSha256());
    }

    [Fact]
    public async Task Target_Without_A_Pre_Provisioned_Parent_Refuses_To_Create_Nested_Directories()
    {
        string root = Path.Combine(_root, "noparent", "child", "archive");
        var target = new DirectoryWormArchiveTarget(root);
        var manifest = new WormArchiveManifest { ArchiveId = "archive-x" };

        await Assert.ThrowsAsync<DirectoryNotFoundException>(() => target.WriteArchiveBundleAsync("archive-x", [], manifest));
        Assert.False(Directory.Exists(Path.Combine(_root, "noparent")));

        // Control: with the parent in place only the root itself is created.
        string parent = SubDir("hasparent");
        await new DirectoryWormArchiveTarget(Path.Combine(parent, "archive")).WriteArchiveBundleAsync("archive-x", [], manifest);
        Assert.True(Directory.Exists(Path.Combine(parent, "archive", "archive-x")));
    }

    private async Task<(string LedgerDir, List<string> Files, TumLogOptions Options)> LedgerWithFailedUnlinkAsync(string name, bool shorten)
    {
        string ledgerDir = SubDir(name + "_ledger");
        var today = new DateOnly(2026, 12, 10);
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today.AddDays(-80), today.AddDays(-2), today], entriesPerDay: 3);
        string backup = Path.Combine(SubDir(name + "_backup"), Path.GetFileName(liveFiles[0]));
        File.Copy(liveFiles[0], backup);
        var purge = await new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, wormRetentionDays: 90, utcToday: today, dryRun: false);
        Assert.Single(purge.PurgedSegments);
        File.Copy(backup, liveFiles[0]);

        // No checkpoints: the file left by the failed unlink is replayed from the prior boundary, not fast-sought past.
        foreach (string checkpoint in Directory.GetFiles(ledgerDir, "*.checkpoint.json"))
        {
            File.Delete(checkpoint);
        }

        if (shorten)
        {
            string[] lines = (await File.ReadAllLinesAsync(liveFiles[0])).Where(l => !string.IsNullOrWhiteSpace(l)).ToArray();
            await File.WriteAllLinesAsync(liveFiles[0], lines[..^1]);
        }

        return (ledgerDir, liveFiles, new TumLogOptions { StorageDirectory = ledgerDir });
    }

    private static TumLogEntry AuditProbe() => new()
    {
        EventName = "PROBE", StandardAction = "PROBE", Category = LogCategory.AuditTrail, UserId = "u", PayloadSanitized = "p", TimestampUtc = DateTimeOffset.UtcNow
    };

    [Fact]
    public async Task Startup_Blocks_Appends_When_The_Failed_Unlink_Segment_Ends_Before_Its_Anchor()
    {
        var intact = await LedgerWithFailedUnlinkAsync("pendingstart_ok", shorten: false);
        var receipt = await new TamperProofLogChain(intact.Options).AppendEntryAsync(AuditProbe());
        Assert.NotNull(receipt);

        var shortened = await LedgerWithFailedUnlinkAsync("pendingstart_short", shorten: true);
        var chain = new TamperProofLogChain(shortened.Options);
        await Assert.ThrowsAsync<InvalidOperationException>(() => chain.AppendEntryAsync(AuditProbe()));
        Assert.False(await new TamperProofLogChain(shortened.Options).VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Sealing_Never_Checkpoints_A_Failed_Unlink_Segment_That_Ends_Before_Its_Anchor()
    {
        var shortened = await LedgerWithFailedUnlinkAsync("pendingseal_short", shorten: true);
        var chain = new TamperProofLogChain(shortened.Options);
        var today = new DateOnly(2026, 12, 10);

        Assert.Equal(0, await chain.SealCompletedDayCheckpointsAsync(today));
        foreach (string file in shortened.Files)
        {
            Assert.False(File.Exists(file + ".checkpoint.json"), file);
        }

        // Control: the intact file left by a failed unlink is sealed, with its successors, by the explicit sealer itself
        // (not by the constructor, which also writes checkpoints): remove what the constructor wrote, then seal.
        var intact = await LedgerWithFailedUnlinkAsync("pendingseal_ok", shorten: false);
        var intactChain = new TamperProofLogChain(intact.Options);
        foreach (string file in intact.Files)
        {
            File.Delete(file + ".checkpoint.json");
        }

        Assert.Equal(3, await intactChain.SealCompletedDayCheckpointsAsync(today));
        Assert.True(File.Exists(intact.Files[0] + ".checkpoint.json"));
        Assert.True(File.Exists(intact.Files[1] + ".checkpoint.json"));
        Assert.True(File.Exists(intact.Files[2] + ".checkpoint.json"));
    }

    private sealed class StallingAuditLedger(ITamperProofLogStorage inner, string stallingEventName) : ITamperProofLogStorage
    {
        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, System.Threading.CancellationToken cancellationToken = default)
            => entry.EventName == stallingEventName
                ? new TaskCompletionSource<TamperProofReceipt>().Task // selected, then never acknowledged: cancellation cannot reach it
                : inner.AppendEntryAsync(entry, cancellationToken);

        public Task<bool> VerifyChainIntegrityAsync(System.Threading.CancellationToken cancellationToken = default) => inner.VerifyChainIntegrityAsync(cancellationToken);

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, System.Threading.CancellationToken cancellationToken = default)
            => inner.GetRecentEntriesAsync(count, cancellationToken);

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, System.Threading.CancellationToken cancellationToken = default)
            => inner.ExportComplianceAuditLogAsync(fromUtc, toUtc, cancellationToken);
    }

    [Fact]
    public async Task A_Stalled_Outcome_Audit_Is_Reported_Unconfirmed_And_A_Stalled_Pre_Delete_Audit_Stays_Fail_Closed()
    {
        string ledgerDir = SubDir("auditstall_ledger");
        var today = new DateOnly(2026, 12, 10);
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today], entriesPerDay: 2);
        var logOpts = new TumLogOptions { StorageDirectory = ledgerDir, WormRetentionDays = 90 };
        var opts = Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions());
        var time = new FixedTimeProvider(new DateTimeOffset(today.ToDateTime(new TimeOnly(12, 0), DateTimeKind.Utc)));
        var wait = TimeSpan.FromMilliseconds(300);

        var strict = new WormArchiveService(logOpts, opts, new StallingAuditLedger(new TamperProofLogChain(logOpts), "WORM.RETENTION.PURGE.STARTED"),
            new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance, timeProvider: time, auditAppendTimeout: wait);
        var started = strict.PurgeForTenantAsync("default", dryRun: false, actor: "admin");
        Assert.Same(started, await Task.WhenAny(started, Task.Delay(TimeSpan.FromSeconds(20))));
        await Assert.ThrowsAsync<TimeoutException>(() => started);
        Assert.True(File.Exists(liveFiles[0]));

        var svc = new WormArchiveService(logOpts, opts, new StallingAuditLedger(new TamperProofLogChain(logOpts), "WORM.RETENTION.PURGE.COMPLETED"),
            new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance, timeProvider: time, auditAppendTimeout: wait);
        var purge = svc.PurgeForTenantAsync("default", dryRun: false, actor: "admin");
        Assert.Same(purge, await Task.WhenAny(purge, Task.Delay(TimeSpan.FromSeconds(20))));
        var result = await purge;

        Assert.True(result.Succeeded);
        Assert.False(File.Exists(liveFiles[0]));
        Assert.Contains("unconfirmed", result.AuditRecordingError, StringComparison.Ordinal);
    }

    private sealed class FailingAuditLedger(ITamperProofLogStorage inner, string failingEventName) : ITamperProofLogStorage
    {
        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, System.Threading.CancellationToken cancellationToken = default)
            => entry.EventName == failingEventName
                ? throw new IOException("simulated audit ledger I/O failure")
                : inner.AppendEntryAsync(entry, cancellationToken);

        public Task<bool> VerifyChainIntegrityAsync(System.Threading.CancellationToken cancellationToken = default) => inner.VerifyChainIntegrityAsync(cancellationToken);

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, System.Threading.CancellationToken cancellationToken = default)
            => inner.GetRecentEntriesAsync(count, cancellationToken);

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, System.Threading.CancellationToken cancellationToken = default)
            => inner.ExportComplianceAuditLogAsync(fromUtc, toUtc, cancellationToken);
    }

    private sealed class ErrorLog : Microsoft.Extensions.Logging.ILogger<WormArchiveBackgroundService>
    {
        public List<string> Messages { get; } = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel >= Microsoft.Extensions.Logging.LogLevel.Error)
            {
                Messages.Add(formatter(state, exception));
            }
        }
    }

    private sealed class FixedTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }

    // ---- Review round 11 ----

    private sealed class RunTenant(string tenantId) : Tum.Siem.Application.Ports.Identity.ITenantContext
    {
        public string TenantId { get; } = tenantId;
    }

    private sealed class BlockingAuditLedger(ITamperProofLogStorage inner, string blockingEventName, System.Threading.ManualResetEventSlim release) : ITamperProofLogStorage
    {
        /// <summary>Set when the worker is inside the stalled storage call.</summary>
        public System.Threading.ManualResetEventSlim Entered { get; } = new();

        /// <summary>Set when the worker has left the stalled call (its inner append, if any, is <see cref="InnerAppend"/>).</summary>
        public System.Threading.ManualResetEventSlim Exited { get; } = new();

        public Task InnerAppend { get; private set; } = Task.CompletedTask;

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, System.Threading.CancellationToken cancellationToken = default)
        {
            if (entry.EventName != blockingEventName)
            {
                return inner.AppendEntryAsync(entry, cancellationToken);
            }

            try
            {
                Entered.Set();
                // A synchronous stall inside the storage call itself. It holds until the test releases the gate (the test always
                // does, in a finally, after its assertions), never on a timer: a bounded stall could expire while a starved
                // pool was still delaying the deadline's own timer, and the append would then complete before the deadline fired.
                release.Wait();
                var appended = inner.AppendEntryAsync(entry, cancellationToken);
                InnerAppend = appended;
                return appended;
            }
            finally
            {
                Exited.Set();
            }
        }

        public Task<bool> VerifyChainIntegrityAsync(System.Threading.CancellationToken cancellationToken = default) => inner.VerifyChainIntegrityAsync(cancellationToken);

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, System.Threading.CancellationToken cancellationToken = default)
            => inner.GetRecentEntriesAsync(count, cancellationToken);

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, System.Threading.CancellationToken cancellationToken = default)
            => inner.ExportComplianceAuditLogAsync(fromUtc, toUtc, cancellationToken);
    }

    [Fact]
    public async Task A_Later_Checkpoint_Does_Not_Vouch_For_A_Failed_Unlink_Segment_That_Lost_A_Record()
    {
        var today = new DateOnly(2026, 12, 10);
        var ledger = await LedgerWithFailedUnlinkAsync("pendinglater", shorten: false);

        // Control: the failed-unlink file is intact, so its successors' checkpoints are trusted and appends work.
        var sealing = new TamperProofLogChain(ledger.Options);
        await sealing.SealCompletedDayCheckpointsAsync(today);
        Assert.True(File.Exists(ledger.Files[0] + ".checkpoint.json"));
        Assert.True(File.Exists(ledger.Files[1] + ".checkpoint.json"));
        Assert.True(File.Exists(ledger.Files[2] + ".checkpoint.json"));
        Assert.NotNull(await new TamperProofLogChain(ledger.Options).AppendEntryAsync(AuditProbe()));

        // The failed-unlink file now loses a whole record; its own checkpoint no longer matches it, but its successors' do.
        string[] lines = (await File.ReadAllLinesAsync(ledger.Files[0])).Where(l => !string.IsNullOrWhiteSpace(l)).ToArray();
        await File.WriteAllLinesAsync(ledger.Files[0], lines[..^1]);

        var restarted = new TamperProofLogChain(ledger.Options);
        await Assert.ThrowsAsync<InvalidOperationException>(() => restarted.AppendEntryAsync(AuditProbe()));

        // The explicit sealer must not seal an intact successor of the damaged file either.
        File.Delete(ledger.Files[2] + ".checkpoint.json");
        Assert.Equal(0, await restarted.SealCompletedDayCheckpointsAsync(today));
        Assert.False(File.Exists(ledger.Files[2] + ".checkpoint.json"));
    }

    [Fact]
    public async Task Archive_Evidence_Rechecks_The_Trust_Policy_On_The_Manifest_Read_At_Deletion_Time()
    {
        string ledgerDir = SubDir("trustswap_ledger");
        string archiveDir = SubDir("trustswap_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);
        using var custody = new SoftwareKeyCustody(Path.Combine(_root, "trustswap_custody.p8"));
        using var other = new SoftwareKeyCustody(Path.Combine(_root, "trustswap_other.p8"));
        var target = new DirectoryWormArchiveTarget(archiveDir, trustedPublicKeysSpki: [custody.PublicKeySpki], requireTrustedManifestSignature: true);
        var run = await new WormColdArchiver(ledgerDir, target, signManifest: payload => new WormArtifactSignature(
            custody.KeyId, custody.Algorithm, Convert.ToBase64String(custody.PublicKeySpki), Convert.ToBase64String(custody.Sign(payload))))
            .ArchiveEligibleSegmentsAsync(30, utcToday: today);
        var seg = run.Manifest!.Segments[0];
        var inventory = await target.LoadInventoryAsync(); // the trusted signature is what gets indexed
        string manifestPath = Path.Combine(await target.ResolveArchiveBundleDirectoryAsync(run.ArchiveId), WormArchiveManifest.ManifestFileName);

        // Only the signature fields change: the manifest digest does not cover them, and the segment bytes are untouched.
        var swapped = JsonSerializer.Deserialize(await File.ReadAllBytesAsync(manifestPath), TumLogJsonSerializerContext.Default.WormArchiveManifest)!;
        byte[] payload = Encoding.UTF8.GetBytes(swapped.ComputeCanonicalPayload());
        swapped.SignedByKeyId = other.KeyId;
        swapped.SignatureAlgorithm = other.Algorithm;
        swapped.PublicKeySpkiBase64 = Convert.ToBase64String(other.PublicKeySpki);
        swapped.ManifestSignatureBase64 = Convert.ToBase64String(other.Sign(payload));
        await File.WriteAllBytesAsync(manifestPath, JsonSerializer.SerializeToUtf8Bytes(swapped, TumLogIndentedJsonSerializerContext.Default.WormArchiveManifest));

        Assert.False(await inventory.IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256, default));

        // The drill names this case a signer problem, not a missing signature.
        var drill = await new WormDrDrillRunner(trustedPublicKeysSpki: [custody.PublicKeySpki], requireTrustedManifestSignature: true)
            .RunDrillAsync(Path.GetDirectoryName(manifestPath)!, Path.Combine(_root, "trustswap_restore"));
        Assert.Contains(drill.Findings, f => f.Code == "MANIFEST_SIGNER_UNTRUSTED");
        Assert.DoesNotContain(drill.Findings, f => f.Code == "MANIFEST_SIGNATURE_MISSING");
    }

    [Fact]
    public async Task A_Sibling_Replaced_With_Same_Length_And_Write_Time_Does_Not_Keep_A_Bundle_Verdict_Alive()
    {
        string ledgerDir = SubDir("samestamp_ledger");
        string archiveDir = SubDir("samestamp_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today.AddDays(-120), today], entriesPerDay: 2);
        var target = new DirectoryWormArchiveTarget(archiveDir);
        var run = await new WormColdArchiver(ledgerDir, target).ArchiveEligibleSegmentsAsync(30, utcToday: today);
        var a = run.Manifest!.Segments[0];
        var b = run.Manifest.Segments[1];
        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(run.ArchiveId);

        var inventory = await target.LoadInventoryAsync();
        Assert.True(await inventory.IsSegmentArchivedAsync(a.FileName, a.SizeBytes, a.Sha256, default));

        // Same length, same write time, different bytes: metadata cannot tell this from the file that was verified.
        string sibling = Path.Combine(bundleDir, b.FileName);
        var stamp = File.GetLastWriteTimeUtc(sibling);
        byte[] bytes = await File.ReadAllBytesAsync(sibling);
        int at = Array.IndexOf(bytes, (byte)'a');
        bytes[at] = (byte)(bytes[at] == (byte)'b' ? 'c' : 'b');
        await File.WriteAllBytesAsync(sibling, bytes);
        File.SetLastWriteTimeUtc(sibling, stamp);

        Assert.False(await inventory.IsSegmentArchivedAsync(a.FileName, a.SizeBytes, a.Sha256, default));
    }

    [Fact]
    public async Task Drill_Does_Not_Count_Records_That_Fail_The_Chain_Checks_As_Verified()
    {
        var source = await ArchiveOneSegmentAsync("wronginit");
        source.Manifest.InitialMerkleRoot = new string('a', 64); // the records themselves are intact
        await RewriteManifestAsync(source.BundleDir, source.Manifest);

        var report = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "wronginit_restore"));

        Assert.False(report.Passed);
        Assert.True(report.VerifiedRecordCount < report.ExpectedRecordCount, $"{report.VerifiedRecordCount}/{report.ExpectedRecordCount}");
    }

    [Fact]
    public async Task A_Negative_Omitted_Finding_Count_Does_Not_Verify()
    {
        var report = await DrillOverNullRowsAsync("negomitted", 5000);
        Assert.True(report.VerifyReportSha256());
        report.OmittedFindingCount = -1;
        Assert.False(report.VerifyReportSha256());

        var clean = await new WormDrDrillRunner().RunDrillAsync((await ArchiveOneSegmentAsync("negclean")).BundleDir, Path.Combine(_root, "negclean_restore"));
        Assert.Equal(0, clean.OmittedFindingCount);
        Assert.True(clean.VerifyReportSha256());
        clean.OmittedFindingCount = -1;
        Assert.False(clean.VerifyReportSha256());
    }

    [Fact]
    public async Task An_Anchor_Path_That_Is_A_Directory_Is_A_Recovery_Error_Not_A_Missing_Anchor()
    {
        var today = new DateOnly(2026, 12, 10);
        string ledgerDir = SubDir("anchordir_ledger");
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today], entriesPerDay: 2);
        Directory.CreateDirectory(Path.Combine(ledgerDir, WormRetentionAnchor.AnchorFileName));

        var purge = await new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today, dryRun: false);
        Assert.False(purge.Succeeded);
        Assert.Empty(purge.PurgedSegments);
        Assert.True(File.Exists(files[0]));

        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir });
        await Assert.ThrowsAsync<InvalidOperationException>(() => chain.AppendEntryAsync(AuditProbe()));

        // Control: a genuinely absent anchor is a ledger that has never been purged.
        string cleanDir = SubDir("anchordir_clean");
        await SeedMultiDayLedgerAsync(cleanDir, [today.AddDays(-130), today], entriesPerDay: 2);
        var ok = await new WormRetentionPurger().PurgeExpiredSegmentsAsync(cleanDir, 90, utcToday: today, dryRun: false);
        Assert.True(ok.Succeeded);
        Assert.Single(ok.PurgedSegments);
    }

    private async Task<(string LedgerDir, string File)> OnlySegmentLeftByFailedUnlinkAsync(string name, bool shorten)
    {
        // The expired segment is the only one: no successor and no checkpoint can contradict a shortened tail.
        string ledgerDir = SubDir(name + "_ledger");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130)], entriesPerDay: 3);
        string backup = Path.Combine(SubDir(name + "_backup"), Path.GetFileName(files[0]));
        File.Copy(files[0], backup);
        var first = await new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today, dryRun: false);
        Assert.Single(first.PurgedSegments);
        File.Copy(backup, files[0]);
        foreach (string checkpoint in Directory.GetFiles(ledgerDir, "*.checkpoint.json"))
        {
            File.Delete(checkpoint);
        }

        if (shorten)
        {
            string[] lines = (await File.ReadAllLinesAsync(files[0])).Where(l => !string.IsNullOrWhiteSpace(l)).ToArray();
            await File.WriteAllLinesAsync(files[0], lines[..^1]);
        }

        return (ledgerDir, files[0]);
    }

    [Fact]
    public async Task Purge_Retry_Does_Not_Replace_A_Committed_Anchor_With_A_Shorter_Boundary()
    {
        var today = new DateOnly(2026, 12, 10);
        var shortened = await OnlySegmentLeftByFailedUnlinkAsync("retryshort", shorten: true);
        string anchorPath = Path.Combine(shortened.LedgerDir, WormRetentionAnchor.AnchorFileName);
        byte[] anchorBefore = await File.ReadAllBytesAsync(anchorPath);

        var retry = await new WormRetentionPurger().PurgeExpiredSegmentsAsync(shortened.LedgerDir, 90, utcToday: today, dryRun: false);

        Assert.False(retry.Succeeded);
        Assert.Empty(retry.PurgedSegments);
        Assert.True(File.Exists(shortened.File));
        Assert.Equal(anchorBefore, await File.ReadAllBytesAsync(anchorPath));

        // Control: an intact file left by a failed unlink is still eligible for the retry.
        var intact = await OnlySegmentLeftByFailedUnlinkAsync("retryok", shorten: false);
        var done = await new WormRetentionPurger().PurgeExpiredSegmentsAsync(intact.LedgerDir, 90, utcToday: today, dryRun: false);
        Assert.True(done.Succeeded, done.Message);
        Assert.False(File.Exists(intact.File));
    }

    private async Task<(WormArchiveService Service, string LedgerDir, string ArchiveDir, List<string> Files, TumLogOptions Options)> ServiceOverExpiredLedgerAsync(
        string name, string? archiveDirOverride = null, bool tenancy = false, string? tenant = null)
    {
        string ledgerDir = SubDir(name + "_ledger");
        string archiveDir = archiveDirOverride ?? SubDir(name + "_archive");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today], entriesPerDay: 2);
        var logOpts = new TumLogOptions { StorageDirectory = ledgerDir, WormRetentionDays = 90 };
        var opts = Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions
        {
            Enabled = true, ArchiveDirectory = archiveDir, ArchiveAfterDays = 30, RequireArchiveBeforePurge = true, AutoPurgeExpiredSegments = true
        });
        var service = new WormArchiveService(logOpts, opts, new TamperProofLogChain(logOpts),
            new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance,
            tenantContext: tenant == null ? null : new RunTenant(tenant),
            timeProvider: new FixedTimeProvider(new DateTimeOffset(today.ToDateTime(new TimeOnly(12, 0), DateTimeKind.Utc))),
            tenancyEnabled: tenancy);
        return (service, ledgerDir, archiveDir, files, logOpts);
    }

    [Fact]
    public async Task Guarded_Purge_Refuses_An_Archive_That_Lives_Inside_The_Live_Ledger()
    {
        // The bundle is genuine and complete; only where it lives is wrong.
        var disjoint = await ServiceOverExpiredLedgerAsync("overlap_disjoint");
        await disjoint.Service.ArchiveForTenantAsync("default", 30, false, "admin");
        var control = await disjoint.Service.PurgeForTenantAsync("default", dryRun: false, "admin");
        Assert.True(control.Succeeded, control.Message);
        Assert.False(File.Exists(disjoint.Files[0]));

        var inside = await ServiceOverExpiredLedgerAsync("overlap_inside");
        // Build the genuine bundle elsewhere, then relocate it under the live ledger.
        var elsewhere = new DirectoryWormArchiveTarget(inside.ArchiveDir);
        var run = await new WormColdArchiver(inside.LedgerDir, elsewhere).ArchiveEligibleSegmentsAsync(30, utcToday: new DateOnly(2026, 12, 10));
        string moved = Path.Combine(inside.LedgerDir, "cold");
        Directory.CreateDirectory(moved);
        Directory.Move(await elsewhere.ResolveArchiveBundleDirectoryAsync(run.ArchiveId), Path.Combine(moved, run.ArchiveId));
        var opts = Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions
        {
            Enabled = true, ArchiveDirectory = moved, ArchiveAfterDays = 30, RequireArchiveBeforePurge = true
        });
        var svc = new WormArchiveService(inside.Options, opts, new TamperProofLogChain(inside.Options),
            new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance,
            timeProvider: new FixedTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero)));

        await Assert.ThrowsAsync<InvalidOperationException>(() => svc.PurgeForTenantAsync("default", dryRun: false, "admin"));
        Assert.True(File.Exists(inside.Files[0]));
    }

    [Fact]
    public async Task Scheduled_Sweeps_Ignore_Leftover_Tenant_Directories_When_Tenancy_Is_Off()
    {
        var off = await ServiceOverExpiredLedgerAsync("tenancyoff", tenancy: false);
        string leftover = Path.Combine(off.LedgerDir, "tenants", "acme");
        Directory.CreateDirectory(leftover);
        Assert.Equal(["default"], off.Service.DiscoverTenantIds());

        var on = await ServiceOverExpiredLedgerAsync("tenancyon", tenancy: true);
        Directory.CreateDirectory(Path.Combine(on.LedgerDir, "tenants", "acme"));
        Assert.Equal(["default", "acme"], on.Service.DiscoverTenantIds());
    }

    [Fact]
    public async Task The_Audit_Deadline_Starts_Before_Storage_Is_Invoked()
    {
        string ledgerDir = SubDir("syncstall_ledger");
        var today = new DateOnly(2026, 12, 10);
        var liveFiles = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today], entriesPerDay: 2);
        var logOpts = new TumLogOptions { StorageDirectory = ledgerDir, WormRetentionDays = 90 };
        var opts = Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.WormArchiveOptions());
        using var release = new System.Threading.ManualResetEventSlim();
        var ledger = new BlockingAuditLedger(new TamperProofLogChain(logOpts), "WORM.RETENTION.PURGE.STARTED", release);
        var svc = new WormArchiveService(logOpts, opts, ledger,
            new Tum.Siem.Infrastructure.Extensibility.AllowAllRetentionFreezePolicy(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance,
            timeProvider: new FixedTimeProvider(new DateTimeOffset(today.ToDateTime(new TimeOnly(12, 0), DateTimeKind.Utc))),
            auditAppendTimeout: TimeSpan.FromMilliseconds(300));

        try
        {
            var started = svc.PurgeForTenantAsync("default", dryRun: false, actor: "admin");

            // The call returned its task at once and the deadline, not the stalled storage, decides the outcome.
            await Assert.ThrowsAsync<TimeoutException>(() => started);

            // The stall really happened inside the storage call, not before it.
            Assert.True(ledger.Entered.Wait(TimeSpan.FromSeconds(20)), "the audit worker never entered the stalled storage call");
            Assert.True(File.Exists(liveFiles[0]));
        }
        finally
        {
            // Release the worker and let it leave the call before the gate and the ledger directory go away.
            release.Set();
            if (ledger.Entered.IsSet)
            {
                Assert.True(ledger.Exited.Wait(TimeSpan.FromSeconds(20)), "the audit worker never left the stalled storage call");
            }

            try { await ledger.InnerAppend.WaitAsync(TimeSpan.FromSeconds(20)); } catch (Exception) { /* only completion matters here */ }
        }
    }

    [Fact]
    public async Task Cli_Archive_Normalizes_A_Padded_Tenant_Id_So_A_Retry_Recognizes_Its_Own_Bundle()
    {
        string ledgerDir = SubDir("cli_tenant_ledger");
        string archiveDir = SubDir("cli_tenant_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);
        string[] args = ["archive", "--storage", ledgerDir, "--archive", archiveDir, "--after-days", "30", "--tenant", " acme "];

        Assert.Equal(0, await RunCliAsync(args, new StringWriter(), new StringWriter()));
        Assert.Equal(0, await RunCliAsync(args, new StringWriter(), new StringWriter()));

        var manifests = await new DirectoryWormArchiveTarget(archiveDir).ListManifestsAsync();
        Assert.Single(manifests);
        Assert.Equal("acme", manifests[0].TenantId);
        Assert.Equal(2, await RunCliAsync(["archive", "--storage", ledgerDir, "--archive", archiveDir, "--tenant", "  "], new StringWriter(), new StringWriter()));
    }

    [Fact]
    public async Task Service_Drill_Binds_The_Requested_Tenant_And_Archive_Id()
    {
        var svcSource = await ServiceOverExpiredLedgerAsync("drillbind");
        var run = await svcSource.Service.ArchiveForTenantAsync("default", 30, false, "admin");
        Assert.True(run.Succeeded, run.Message);

        // Control: the genuine archive passes for its own tenant and id.
        var ok = await svcSource.Service.RunDrDrillAsync(new RunWormDrDrillRequest { ArchiveId = run.ArchiveId }, "admin");
        Assert.True(ok.Passed, ok.Summary);

        // The same bytes planted in another tenant's archive root declare tenant 'default': the tenant 'acme' drill refuses them.
        string acmeRoot = Path.Combine(svcSource.ArchiveDir, "tenants", "acme");
        Directory.CreateDirectory(acmeRoot);
        string bundle = Path.Combine(svcSource.ArchiveDir, run.ArchiveId);
        CopyDirectory(bundle, Path.Combine(acmeRoot, run.ArchiveId));
        var acme = await ServiceOverExpiredLedgerAsync("drillbind_acme", archiveDirOverride: svcSource.ArchiveDir, tenancy: true, tenant: "acme");
        var wrongTenant = await acme.Service.RunDrDrillAsync(new RunWormDrDrillRequest { ArchiveId = run.ArchiveId }, "admin");
        Assert.False(wrongTenant.Passed);
        Assert.Contains(wrongTenant.Findings, f => f.Code == "MANIFEST_IDENTITY_MISMATCH");

        // A bundle filed under a different id than its manifest declares is refused for the requested id.
        string renamedId = "archive-renamed-0001";
        CopyDirectory(bundle, Path.Combine(svcSource.ArchiveDir, renamedId));
        var wrongId = await svcSource.Service.RunDrDrillAsync(new RunWormDrDrillRequest { ArchiveId = renamedId }, "admin");
        Assert.False(wrongId.Passed);
        Assert.Contains(wrongId.Findings, f => f.Code == "MANIFEST_IDENTITY_MISMATCH");
    }

    // ---- Review round 12 ----

    [Fact]
    public async Task Drill_Reports_The_Sequence_Bounds_Of_The_Records_It_Verified_Not_The_Ones_It_Saw()
    {
        var source = await ArchiveOneSegmentAsync("verifiedbounds");
        source.Manifest.InitialPreviousEntryHash = new string('a', 64); // record 1 fails its link; 2 and 3 chain from it
        await RewriteManifestAsync(source.BundleDir, source.Manifest);

        var report = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "verifiedbounds_restore"));

        Assert.False(report.Passed);
        Assert.Contains(report.Findings, f => f.Code == "CHAIN_LINK_BROKEN");
        Assert.Equal(2, report.VerifiedRecordCount);
        Assert.Equal(2, report.VerifiedFirstRecordSeq); // record 1 was seen but not verified
        Assert.Equal(3, report.VerifiedLastRecordSeq);
        Assert.Equal(0, report.GapCount); // nothing is missing
        Assert.True(report.SequenceContinuous);
    }

    [Fact]
    public async Task Drill_Does_Not_Report_Records_That_Fail_The_Merkle_Check_As_Missing()
    {
        var source = await ArchiveOneSegmentAsync("merklenotgap");
        source.Manifest.InitialMerkleRoot = new string('a', 64); // both records are present and parse; neither verifies
        await RewriteManifestAsync(source.BundleDir, source.Manifest);

        var report = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "merklenotgap_restore"));

        Assert.False(report.Passed);
        Assert.False(report.MerkleChainValid);
        Assert.Contains(report.Findings, f => f.Code == "MERKLE_ROOT_MISMATCH");
        Assert.Equal(0, report.VerifiedRecordCount);
        Assert.Equal(0, report.GapCount);
        Assert.True(report.SequenceContinuous);
        Assert.DoesNotContain(report.Findings, f => f.Code is "SEQUENCE_GAP" or "RECORD_COUNT_MISMATCH" or "TOTAL_RECORD_COUNT_MISMATCH");
    }

    [Fact]
    public async Task Drill_Does_Not_Report_Extra_Records_As_Gaps()
    {
        var source = await ArchiveOneSegmentAsync("extragap");
        string segment = Path.Combine(source.BundleDir, source.Manifest.Segments[0].FileName);
        string[] lines = (await File.ReadAllLinesAsync(segment)).Where(l => !string.IsNullOrWhiteSpace(l)).ToArray();
        await File.WriteAllLinesAsync(segment, [.. lines, lines[^1]]); // a duplicate of the last record: nothing is missing

        var report = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "extragap_restore"));

        Assert.False(report.Passed);
        Assert.False(report.SequenceContinuous);
        Assert.Equal(0, report.GapCount);
        Assert.Contains(report.Findings, f => f.Code == "RECORD_COUNT_MISMATCH");
    }

    [Fact]
    public async Task Drill_Still_Reports_A_Record_That_Is_Really_Missing_As_A_Gap()
    {
        var source = await ArchiveOneSegmentAsync("realgap");
        string segment = Path.Combine(source.BundleDir, source.Manifest.Segments[0].FileName);
        string[] lines = (await File.ReadAllLinesAsync(segment)).Where(l => !string.IsNullOrWhiteSpace(l)).ToArray();
        await File.WriteAllLinesAsync(segment, lines[..^1]);

        var report = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "realgap_restore"));

        Assert.False(report.Passed);
        Assert.False(report.SequenceContinuous);
        Assert.True(report.GapCount > 0);
    }

    [Fact]
    public async Task A_Dangling_Anchor_Link_Is_A_Recovery_Error_Not_A_Missing_Anchor()
    {
        var today = new DateOnly(2026, 12, 10);
        string ledgerDir = SubDir("anchordangling_ledger");
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today], entriesPerDay: 2);
        string anchorPath = Path.Combine(ledgerDir, WormRetentionAnchor.AnchorFileName);
        try
        {
            File.CreateSymbolicLink(anchorPath, Path.Combine(_root, "anchordangling_missing_target.json"));
        }
        catch (Exception) when (OperatingSystem.IsWindows())
        {
            // File symlinks need Developer Mode on Windows; Linux CI exercises this. On Linux File.ReadAllBytes on a
            // dangling link throws FileNotFoundException and File.Exists is false, exactly the shape this guards.
            return;
        }

        Assert.False(WormRetentionAnchorStore.TryLoadAnchor(ledgerDir, null, out var anchor, out bool corrupt));
        Assert.True(corrupt);
        Assert.Null(anchor);

        var purge = await new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today, dryRun: false);
        Assert.False(purge.Succeeded);
        Assert.Empty(purge.PurgedSegments);
        Assert.True(File.Exists(files[0]));

        // A restored ledger with no live segment must not restart from genesis behind an unreadable anchor.
        string emptyDir = SubDir("anchordangling_empty");
        File.CreateSymbolicLink(Path.Combine(emptyDir, WormRetentionAnchor.AnchorFileName), Path.Combine(_root, "anchordangling_missing_target2.json"));
        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = emptyDir });
        await Assert.ThrowsAsync<InvalidOperationException>(() => chain.AppendEntryAsync(AuditProbe()));
    }

    [Fact]
    public void An_Anchor_Path_That_Is_A_Link_To_A_Removed_Directory_Is_A_Recovery_Error()
    {
        // Runs on Windows too (a junction needs no privilege): the link entry exists, its target does not.
        string ledgerDir = SubDir("anchorjunction_ledger");
        string target = SubDir("anchorjunction_target");
        string anchorPath = Path.Combine(ledgerDir, WormRetentionAnchor.AnchorFileName);
        if (!TryCreateDirectoryLink(anchorPath, target))
        {
            return;
        }

        Directory.Delete(target);

        Assert.False(WormRetentionAnchorStore.TryLoadAnchor(ledgerDir, null, out var anchor, out bool corrupt));
        Assert.True(corrupt);
        Assert.Null(anchor);
    }

    [Fact]
    public void An_Absent_Anchor_Is_Still_Not_A_Recovery_Error()
    {
        string ledgerDir = SubDir("anchorabsent_ledger");
        Assert.True(WormRetentionAnchorStore.TryLoadAnchor(ledgerDir, null, out var anchor, out bool corrupt));
        Assert.False(corrupt);
        Assert.Null(anchor);
        Assert.True(WormRetentionAnchorStore.TryLoadAnchor(Path.Combine(_root, "anchorabsent_no_dir"), null, out anchor, out corrupt));
        Assert.False(corrupt);
    }

    [Fact]
    public async Task Archive_Sweep_On_A_Ledger_With_No_Live_Segments_Still_Rejects_A_Corrupt_Anchor()
    {
        var today = new DateOnly(2026, 12, 10);
        string ledgerDir = SubDir("emptyanchor_ledger");
        string archiveDir = SubDir("emptyanchor_archive");
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today.AddDays(-120)], entriesPerDay: 2);
        var archiver = new WormColdArchiver(ledgerDir, new DirectoryWormArchiveTarget(archiveDir));

        // Control: a genuinely empty ledger with no anchor is a clean no-op.
        string bareDir = SubDir("emptyanchor_bare");
        Assert.True((await new WormColdArchiver(bareDir, new DirectoryWormArchiveTarget(archiveDir)).ArchiveEligibleSegmentsAsync(30, utcToday: today)).Succeeded);

        // Retention removes every live segment and leaves a valid anchor: still a clean no-op.
        var purge = await new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today, dryRun: false);
        Assert.Equal(2, purge.PurgedSegments.Count);
        Assert.Empty(Directory.GetFiles(ledgerDir, "tumlog_*.jsonl"));
        Assert.True((await archiver.ArchiveEligibleSegmentsAsync(30, utcToday: today)).Succeeded);

        // The anchor is then damaged: that is a refusal, not "nothing to archive".
        await File.WriteAllTextAsync(Path.Combine(ledgerDir, WormRetentionAnchor.AnchorFileName), "{ not an anchor");
        var damaged = await archiver.ArchiveEligibleSegmentsAsync(30, utcToday: today);
        Assert.False(damaged.Succeeded);
        Assert.Contains("anchor", damaged.Message, StringComparison.OrdinalIgnoreCase);
        Assert.NotEmpty(files);
    }

    [Fact]
    public async Task A_Retry_Commits_An_Earlier_Failed_Deletion_Before_It_Moves_The_Anchor_Further()
    {
        var today = new DateOnly(2026, 12, 10);
        string ledgerDir = SubDir("retryflush_ledger");
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today.AddDays(-120), today], entriesPerDay: 2);

        // First call: earlier deletions flushed, the anchor flushed, the segment unlinked, then the flush that commits
        // the unlink fails.
        int calls = 0;
        var failing = new WormRetentionPurger(flushDirectory: _ =>
        {
            if (++calls == 3)
            {
                throw new IOException("flush failed after the unlink");
            }
        });
        var first = await failing.PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today);
        Assert.False(first.Succeeded);
        Assert.False(File.Exists(files[0]));
        Assert.True(File.Exists(files[1]));

        // Retry: the first flush must happen while the anchor still names the earlier segment, i.e. before the next anchor.
        var anchorAtFlush = new List<string>();
        var retry = new WormRetentionPurger(flushDirectory: dir =>
        {
            var bytes = File.ReadAllBytes(WormRetentionAnchorStore.GetAnchorPath(dir));
            anchorAtFlush.Add(JsonSerializer.Deserialize(bytes, TumLogJsonSerializerContext.Default.WormRetentionAnchor)!.LastPurgedFileName);
        });
        var second = await retry.PurgeExpiredSegmentsAsync(ledgerDir, 90, utcToday: today);

        Assert.True(second.Succeeded, second.Message);
        Assert.False(File.Exists(files[1]));
        Assert.Equal(Path.GetFileName(files[0]), anchorAtFlush[0]);
        Assert.Equal(Path.GetFileName(files[1]), anchorAtFlush[^1]);
    }

    private static async Task CorruptSameLengthAsync(string ledgerFile)
    {
        string text = await File.ReadAllTextAsync(ledgerFile);
        Assert.Contains("authentic-record-0000", text);
        await File.WriteAllTextAsync(ledgerFile, text.Replace("authentic-record-0000", "authentic-record-0009"), new UTF8Encoding(false));
    }

    [Fact]
    public async Task A_Failed_Unlink_Segment_Altered_To_The_Same_Length_Is_Not_Vouched_For_By_Any_Checkpoint()
    {
        var today = new DateOnly(2026, 12, 10);
        var ledger = await LedgerWithFailedUnlinkAsync("pendingsamelen", shorten: false);

        // Every segment is sealed while the failed-unlink file is still intact.
        await new TamperProofLogChain(ledger.Options).SealCompletedDayCheckpointsAsync(today);
        Assert.True(File.Exists(ledger.Files[0] + ".checkpoint.json"));
        Assert.True(File.Exists(ledger.Files[2] + ".checkpoint.json"));
        Assert.NotNull(await new TamperProofLogChain(ledger.Options).AppendEntryAsync(AuditProbe())); // control

        // A record's payload changes without changing the file's length, so its own checkpoint still matches the length
        // and a successor's checkpoint still matches the successor.
        await CorruptSameLengthAsync(ledger.Files[0]);

        var restarted = new TamperProofLogChain(ledger.Options);
        await Assert.ThrowsAsync<InvalidOperationException>(() => restarted.AppendEntryAsync(AuditProbe()));

        File.Delete(ledger.Files[2] + ".checkpoint.json");
        Assert.Equal(0, await restarted.SealCompletedDayCheckpointsAsync(today));
        Assert.False(File.Exists(ledger.Files[2] + ".checkpoint.json"));
    }

    [Fact]
    public async Task A_Failed_Unlink_Segment_Whose_Replay_Fails_Blocks_Appends_Even_When_It_Ends_At_The_Anchor()
    {
        var ledger = await LedgerWithFailedUnlinkAsync("pendingreplayfail", shorten: false); // no checkpoints: replayed from the prior boundary
        await CorruptSameLengthAsync(ledger.Files[0]); // stored hash, Merkle root and count are unchanged, so it still "ends" at the anchor

        await Assert.ThrowsAsync<InvalidOperationException>(() => new TamperProofLogChain(ledger.Options).AppendEntryAsync(AuditProbe()));
        Assert.False(await new TamperProofLogChain(ledger.Options).VerifyChainIntegrityAsync());
    }

    [Fact]
    public async Task Archive_Sweep_Verifies_A_Bundle_Once_While_Deletion_Authorization_Verifies_It_Every_Time()
    {
        var today = new DateOnly(2026, 12, 10);
        string ledgerDir = SubDir("sweepcost_ledger");
        string archiveDir = SubDir("sweepcost_archive");
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today.AddDays(-120), today.AddDays(-110), today], entriesPerDay: 2);
        var target = new DirectoryWormArchiveTarget(archiveDir);
        var archiver = new WormColdArchiver(ledgerDir, target);

        var first = await archiver.ArchiveEligibleSegmentsAsync(30, utcToday: today);
        Assert.Equal(3, first.ArchivedSegmentCount);
        Assert.Equal(0, target.BundleVerificationCount); // nothing was archived yet, so nothing to verify

        var second = await archiver.ArchiveEligibleSegmentsAsync(30, utcToday: today);
        Assert.Equal(3, second.SkippedAlreadyArchivedCount);
        Assert.Equal(1, target.BundleVerificationCount); // one bundle, scanned once for three skips

        // Deletion authorization never reuses a verdict.
        var inventory = await target.LoadInventoryAsync();
        foreach (var seg in first.Manifest!.Segments)
        {
            Assert.True(await inventory.IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256, default));
        }

        Assert.Equal(4, target.BundleVerificationCount);
    }

    // ---- Never-sealed tail ----

    private async Task<(string LedgerDir, string ArchiveDir, List<string> Files, DateOnly Today)> UnsealedTailLedgerAsync(string name, int unsealedIndex)
    {
        string ledgerDir = SubDir(name + "_ledger");
        string archiveDir = SubDir(name + "_archive");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-60), today.AddDays(-45), today], entriesPerDay: 2);

        // The seed seals completed days; remove the sidecar so this segment was never sealed.
        string sidecar = files[unsealedIndex] + ".checkpoint.json";
        Assert.True(File.Exists(sidecar));
        File.Delete(sidecar);
        return (ledgerDir, archiveDir, files, today);
    }

    [Fact]
    public async Task A_Never_Sealed_Tail_Is_Not_Bundled_Unless_The_Option_Is_Set()
    {
        var l = await UnsealedTailLedgerAsync("tail_default", unsealedIndex: 1);
        var target = new DirectoryWormArchiveTarget(l.ArchiveDir);

        var run = await new WormColdArchiver(l.LedgerDir, target).ArchiveEligibleSegmentsAsync(30, utcToday: l.Today, sealCompletedSegments: false);

        Assert.True(run.Succeeded, run.Message);
        Assert.Equal(1, run.ArchivedSegmentCount); // only the sealed segment
        Assert.True(run.Manifest!.TailSealed);
        Assert.Empty(run.UnsealedTailBundledSegments);
        Assert.DoesNotContain("tail-unsealed", run.Manifest.ComputeCanonicalPayload());
    }

    [Fact]
    public async Task A_Never_Sealed_Tail_Is_Bundled_Marked_And_A_Drill_Reports_It_Unverified_Never_Passed()
    {
        var l = await UnsealedTailLedgerAsync("tail_marked", unsealedIndex: 1);
        var target = new DirectoryWormArchiveTarget(l.ArchiveDir);

        var run = await new WormColdArchiver(l.LedgerDir, target)
            .ArchiveEligibleSegmentsAsync(30, utcToday: l.Today, sealCompletedSegments: false, bundleUnsealedTail: true);

        Assert.True(run.Succeeded, run.Message);
        Assert.Equal(2, run.ArchivedSegmentCount);
        Assert.False(run.Manifest!.TailSealed);
        Assert.Equal([Path.GetFileName(l.Files[1])], run.UnsealedTailBundledSegments);
        Assert.Contains("tail-unsealed", run.Manifest.ComputeCanonicalPayload());
        Assert.True(run.Manifest.VerifyManifestSha256());

        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(run.ArchiveId);
        var onDisk = JsonSerializer.Deserialize(
            await File.ReadAllBytesAsync(Path.Combine(bundleDir, WormArchiveManifest.ManifestFileName)),
            TumLogJsonSerializerContext.Default.WormArchiveManifest)!;
        Assert.False(onDisk.TailSealed);
        Assert.True(onDisk.VerifyManifestSha256());

        var report = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "tail_marked_restore"));

        // Everything inside the bundle verifies, and it is still not a pass.
        Assert.False(report.Passed);
        Assert.Equal("UnverifiedTail", report.VerificationStatus);
        Assert.False(report.TailSealed);
        Assert.True(report.ManifestValid);
        Assert.True(report.AllFileHashesValid);
        Assert.True(report.MerkleChainValid);
        Assert.True(report.SequenceContinuous);
        Assert.Equal(4, report.VerifiedRecordCount);
        var finding = Assert.Single(report.Findings);
        Assert.Equal(WormDrDrillReport.TailUnsealedFindingCode, finding.Code);
        Assert.Equal("Warning", finding.Severity);
        Assert.Equal(Path.GetFileName(l.Files[1]), finding.FileName);
        Assert.Contains("NOT CERTIFIED", report.Summary);
        Assert.True(report.VerifyReportSha256());

        // The status survives a round trip through the saved JSON report.
        var saved = JsonSerializer.Deserialize(
            await File.ReadAllBytesAsync(Path.Combine(_root, "tail_marked_restore", WormDrDrillReport.DefaultReportFileName)),
            TumLogJsonSerializerContext.Default.WormDrDrillReport)!;
        Assert.False(saved.TailSealed);
        Assert.Equal("UnverifiedTail", saved.VerificationStatus);
        Assert.True(saved.VerifyReportSha256());

        // It is never purge evidence, and is not recognized as an archived copy of either segment.
        foreach (var seg in run.Manifest.Segments)
        {
            Assert.False(await target.IsSegmentArchivedAsync(seg.FileName, seg.SizeBytes, seg.Sha256));
        }
    }

    [Fact]
    public async Task A_Sealed_Range_Keeps_Its_Digest_And_Passes_A_Drill_As_Before()
    {
        var source = await ArchiveOneSegmentAsync("tail_sealed_control");

        Assert.True(source.Manifest.TailSealed);
        Assert.DoesNotContain("tail-unsealed", source.Manifest.ComputeCanonicalPayload());
        Assert.True(source.Manifest.VerifyManifestSha256());

        var report = await new WormDrDrillRunner().RunDrillAsync(source.BundleDir, Path.Combine(_root, "tail_sealed_control_restore"));
        Assert.True(report.Passed, report.Summary);
        Assert.Equal("Passed", report.VerificationStatus);
        Assert.True(report.TailSealed);
        Assert.DoesNotContain("tail-unsealed", report.ComputeCanonicalPayload());

        // A manifest written before the field existed reads as sealed (the option only ever archived sealed segments).
        string legacyJson = (await File.ReadAllTextAsync(Path.Combine(source.BundleDir, WormArchiveManifest.ManifestFileName)))
            .Replace("\"tailSealed\": true,", string.Empty, StringComparison.OrdinalIgnoreCase)
            .Replace("\"tailSealed\":true,", string.Empty, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("tailSealed", legacyJson, StringComparison.OrdinalIgnoreCase);
        var legacy = JsonSerializer.Deserialize(Encoding.UTF8.GetBytes(legacyJson), TumLogJsonSerializerContext.Default.WormArchiveManifest)!;
        Assert.True(legacy.TailSealed);
        Assert.True(legacy.VerifyManifestSha256());
    }

    [Fact]
    public async Task Flipping_The_Tail_Marker_Back_To_Sealed_Is_Caught_As_Manifest_Tampering()
    {
        var l = await UnsealedTailLedgerAsync("tail_flip", unsealedIndex: 1);
        var target = new DirectoryWormArchiveTarget(l.ArchiveDir);
        var run = await new WormColdArchiver(l.LedgerDir, target)
            .ArchiveEligibleSegmentsAsync(30, utcToday: l.Today, sealCompletedSegments: false, bundleUnsealedTail: true);
        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(run.ArchiveId);

        // Re-labelling the range as sealed without recomputing the digest changes the canonical payload.
        var manifest = run.Manifest!;
        manifest.TailSealed = true;
        await File.WriteAllBytesAsync(
            Path.Combine(bundleDir, WormArchiveManifest.ManifestFileName),
            JsonSerializer.SerializeToUtf8Bytes(manifest, TumLogJsonSerializerContext.Default.WormArchiveManifest));

        var report = await new WormDrDrillRunner().RunDrillAsync(bundleDir, Path.Combine(_root, "tail_flip_restore"));

        Assert.False(report.Passed);
        Assert.Equal("Failed", report.VerificationStatus);
        Assert.Contains(report.Findings, f => f.Code == "MANIFEST_TAMPERED");
    }

    [Fact]
    public async Task An_Unsealed_Segment_Followed_By_A_Sealed_One_Still_Fails_Closed()
    {
        var l = await UnsealedTailLedgerAsync("tail_middle", unsealedIndex: 0);
        var target = new DirectoryWormArchiveTarget(l.ArchiveDir);

        var run = await new WormColdArchiver(l.LedgerDir, target)
            .ArchiveEligibleSegmentsAsync(30, utcToday: l.Today, sealCompletedSegments: false, bundleUnsealedTail: true);

        // Only a trailing run can be the unsealed tail; the earlier segment is reported unsealed, not bundled.
        Assert.False(run.Succeeded);
        Assert.Equal([Path.GetFileName(l.Files[0])], run.UnsealedEligibleSegments);
        Assert.Empty(run.UnsealedTailBundledSegments);
        Assert.Equal(1, run.ArchivedSegmentCount);
        Assert.True(run.Manifest!.TailSealed);
        Assert.DoesNotContain(run.Manifest.Segments, s => s.FileName == Path.GetFileName(l.Files[0]));
    }

    [Fact]
    public async Task A_Checkpoint_That_Exists_But_Does_Not_Match_Is_Never_Treated_As_An_Unsealed_Tail()
    {
        var l = await UnsealedTailLedgerAsync("tail_badseal", unsealedIndex: 1);

        // A sidecar that is present but invalid is a discrepancy, not a never-sealed file.
        await File.WriteAllTextAsync(l.Files[1] + ".checkpoint.json", "{ \"schemaVersion\": 1 }");
        var target = new DirectoryWormArchiveTarget(l.ArchiveDir);
        var run = await new WormColdArchiver(l.LedgerDir, target)
            .ArchiveEligibleSegmentsAsync(30, utcToday: l.Today, sealCompletedSegments: false, bundleUnsealedTail: true);

        Assert.Empty(run.UnsealedTailBundledSegments);
        Assert.DoesNotContain(run.Manifest?.Segments ?? [], s => s.FileName == Path.GetFileName(l.Files[1]));
        Assert.True(run.Manifest?.TailSealed ?? true);
    }

    private async Task<(string LedgerDir, string ArchiveDir, string PendingFile, DateOnly Today)> PendingUnlinkTailLedgerAsync(string name)
    {
        string ledgerDir = SubDir(name + "_ledger");
        string archiveDir = SubDir(name + "_archive");
        var today = new DateOnly(2026, 12, 10);
        var files = await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-130), today], entriesPerDay: 3);
        string backup = Path.Combine(SubDir(name + "_backup"), Path.GetFileName(files[0]));
        File.Copy(files[0], backup);
        await new WormRetentionPurger().PurgeExpiredSegmentsAsync(ledgerDir, wormRetentionDays: 90, utcToday: today, dryRun: false);

        // The anchor was committed but the unlink "failed": the file is back, never sealed.
        File.Copy(backup, files[0]);
        if (File.Exists(files[0] + ".checkpoint.json"))
        {
            File.Delete(files[0] + ".checkpoint.json");
        }

        return (ledgerDir, archiveDir, files[0], today);
    }

    [Fact]
    public async Task An_Intact_Pending_Unlink_Segment_Is_Still_Admitted_As_An_Unsealed_Tail()
    {
        var l = await PendingUnlinkTailLedgerAsync("tail_pending_intact");

        var run = await new WormColdArchiver(l.LedgerDir, new DirectoryWormArchiveTarget(l.ArchiveDir))
            .ArchiveEligibleSegmentsAsync(30, utcToday: l.Today, sealCompletedSegments: false, bundleUnsealedTail: true);

        Assert.True(run.Succeeded, run.Message);
        Assert.Equal([Path.GetFileName(l.PendingFile)], run.UnsealedTailBundledSegments);
    }

    [Fact]
    public async Task A_Pending_Unlink_Segment_That_Lost_Records_Is_Rejected_Not_Bundled_As_An_Unsealed_Tail()
    {
        var l = await PendingUnlinkTailLedgerAsync("tail_pending_short");
        string[] lines = (await File.ReadAllLinesAsync(l.PendingFile)).Where(x => !string.IsNullOrWhiteSpace(x)).ToArray();
        await File.WriteAllLinesAsync(l.PendingFile, lines[..^1]);

        var run = await new WormColdArchiver(l.LedgerDir, new DirectoryWormArchiveTarget(l.ArchiveDir))
            .ArchiveEligibleSegmentsAsync(30, utcToday: l.Today, sealCompletedSegments: false, bundleUnsealedTail: true);

        Assert.False(run.Succeeded);
        Assert.Empty(run.UnsealedTailBundledSegments);
        Assert.Equal(0, run.ArchivedSegmentCount);
        Assert.Empty(Directory.GetDirectories(l.ArchiveDir));
    }

    [Fact]
    public async Task An_Unsealed_Segment_Before_An_Already_Archived_Sealed_One_Is_Not_Bundled_On_Retry()
    {
        var l = await UnsealedTailLedgerAsync("tail_archived_successor", unsealedIndex: 0);
        var target = new DirectoryWormArchiveTarget(l.ArchiveDir);

        var first = await new WormColdArchiver(l.LedgerDir, target).ArchiveEligibleSegmentsAsync(30, utcToday: l.Today, sealCompletedSegments: false);
        Assert.Equal(1, first.ArchivedSegmentCount); // only the sealed successor

        var retry = await new WormColdArchiver(l.LedgerDir, target)
            .ArchiveEligibleSegmentsAsync(30, utcToday: l.Today, sealCompletedSegments: false, bundleUnsealedTail: true);

        Assert.False(retry.Succeeded);
        Assert.Empty(retry.UnsealedTailBundledSegments);
        Assert.Equal([Path.GetFileName(l.Files[0])], retry.UnsealedEligibleSegments);
        Assert.Equal(0, retry.ArchivedSegmentCount);
        Assert.Single(Directory.GetDirectories(l.ArchiveDir));
    }

    [Fact]
    public async Task A_Drill_Reports_The_Unsealed_Tail_Even_When_Identity_Validation_Fails_Early()
    {
        var l = await UnsealedTailLedgerAsync("tail_identity", unsealedIndex: 1);
        var target = new DirectoryWormArchiveTarget(l.ArchiveDir);
        var run = await new WormColdArchiver(l.LedgerDir, target)
            .ArchiveEligibleSegmentsAsync(30, utcToday: l.Today, sealCompletedSegments: false, bundleUnsealedTail: true);
        string bundleDir = await target.ResolveArchiveBundleDirectoryAsync(run.ArchiveId);

        var report = await new WormDrDrillRunner().RunDrillAsync(
            bundleDir, Path.Combine(_root, "tail_identity_restore"), expectedTenantId: "some-other-tenant");

        Assert.False(report.Passed);
        Assert.Equal("Failed", report.VerificationStatus);
        Assert.Contains(report.Findings, f => f.Code == "MANIFEST_IDENTITY_MISMATCH");
        Assert.False(report.TailSealed);
    }

    [Fact]
    public async Task Cli_Archive_Bundles_An_Unsealed_Tail_Only_On_Request_And_The_Drill_Exits_Non_Zero_With_The_Unverified_Status()
    {
        var l = await UnsealedTailLedgerAsync("tail_cli", unsealedIndex: 1);

        // The CLI seals first; occupying the sidecar path keeps the segment from being sealed.
        Directory.CreateDirectory(l.Files[1] + ".checkpoint.json");
        string[] baseArgs = ["archive", "--storage", l.LedgerDir, "--archive", l.ArchiveDir, "--after-days", "30"];

        // Negative: without the flag the unsealed segment fails the run closed (the sealed one is still archived).
        Assert.Equal(1, await RunCliAsync(baseArgs, new StringWriter(), new StringWriter()));
        var before = await new DirectoryWormArchiveTarget(l.ArchiveDir).ListManifestsAsync();
        Assert.Single(before);
        Assert.True(before[0].TailSealed);

        // Positive: with the flag the tail is bundled and marked, and a drill on that bundle is not a pass.
        Assert.Equal(0, await RunCliAsync([.. baseArgs, "--bundle-unsealed-tail", "--include-archived"], new StringWriter(), new StringWriter()));
        var manifests = await new DirectoryWormArchiveTarget(l.ArchiveDir).ListManifestsAsync();
        var marked = Assert.Single(manifests, m => !m.TailSealed);
        string bundle = Path.Combine(l.ArchiveDir, marked.ArchiveId);
        var drillErr = new StringWriter();
        Assert.Equal(1, await RunCliAsync(
            ["dr-drill", "--archive", bundle, "--restore", Path.Combine(_root, "tail_cli_restore")], new StringWriter(), drillErr));
        Assert.Contains("status: UnverifiedTail", drillErr.ToString());
        Assert.Contains(WormDrDrillReport.TailUnsealedFindingCode, drillErr.ToString());

        // An unknown flag is still a usage error.
        Assert.Equal(2, await RunCliAsync([.. baseArgs, "--bundle-unsealed-tails"], new StringWriter(), new StringWriter()));
    }

    /// <summary>
    /// Runs the CLI with an explicit, empty environment: the archive and drill commands read the ledger key from the
    /// environment, and a malformed value inherited by the test process must not decide these tests.
    /// </summary>
    private static Task<int> RunCliAsync(string[] args, TextWriter stdout, TextWriter stderr, Func<string, string?>? environment = null)
        => LedgerCommand.RunAsync(args, stdout, stderr, environment: environment ?? (_ => null));

    [Fact]
    public async Task Cli_Reads_The_Ledger_Key_Only_From_The_Supplied_Environment_And_Rejects_A_Malformed_One()
    {
        string ledgerDir = SubDir("cli_env_ledger");
        string archiveDir = SubDir("cli_env_archive");
        var today = new DateOnly(2026, 12, 10);
        await SeedMultiDayLedgerAsync(ledgerDir, [today.AddDays(-40), today], entriesPerDay: 2);
        string[] args = ["archive", "--storage", ledgerDir, "--archive", archiveDir, "--after-days", "30"];

        // A malformed key is a usage error (2) and nothing is archived.
        var err = new StringWriter();
        Assert.Equal(2, await RunCliAsync(args, new StringWriter(), err, name => name == LedgerCommand.HmacKeyVariable ? "not base64 !!" : null));
        Assert.Contains("must be base64", err.ToString());
        Assert.Empty(await new DirectoryWormArchiveTarget(archiveDir).ListManifestsAsync());

        // A blank key, like no key, leaves the unkeyed ledger archivable.
        Assert.Equal(0, await RunCliAsync(args, new StringWriter(), new StringWriter(), name => name == LedgerCommand.HmacKeyVariable ? "  " : null));
        Assert.Single(await new DirectoryWormArchiveTarget(archiveDir).ListManifestsAsync());
    }

    private static void CopyDirectory(string source, string destination)
    {
        Directory.CreateDirectory(destination);
        foreach (string file in Directory.GetFiles(source))
        {
            File.Copy(file, Path.Combine(destination, Path.GetFileName(file)));
        }
    }

    private static async Task LoginAsync(HttpClient client, string username, string password)
    {
        var resp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = username, Password = password });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var body = await resp.Content.ReadFromJsonAsync<LoginResponse>();
        Assert.NotNull(body);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", body!.Token);
    }
}
