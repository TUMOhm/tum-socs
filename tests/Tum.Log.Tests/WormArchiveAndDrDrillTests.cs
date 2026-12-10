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

        // Split the single today-named file written by AppendEntryAsync across the requested UTC day files,
        // preserving exact byte order and cryptographic chaining.
        string singleFile = Directory.GetFiles(ledgerDir, "tumlog_*.jsonl").Single();
        string[] allLines = await File.ReadAllLinesAsync(singleFile);
        Assert.Equal(total, allLines.Length);
        File.Delete(singleFile);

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
        Assert.Equal(2, await LedgerCommand.RunAsync(["archive"], new StringWriter(), new StringWriter()));
        Assert.Equal(2, await LedgerCommand.RunAsync(["dr-drill", "--archive", archiveDir], new StringWriter(), new StringWriter()));

        // CLI archive -> exit code 0.
        var archiveOut = new StringWriter();
        var archiveErr = new StringWriter();
        int archiveExit = await LedgerCommand.RunAsync(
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
        int drillExit = await LedgerCommand.RunAsync(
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
        int failExit = await LedgerCommand.RunAsync(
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
            Microsoft.Extensions.Logging.Abstractions.NullLogger<WormArchiveService>.Instance);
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

    private static async Task LoginAsync(HttpClient client, string username, string password)
    {
        var resp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = username, Password = password });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var body = await resp.Content.ReadFromJsonAsync<LoginResponse>();
        Assert.NotNull(body);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", body!.Token);
    }
}
