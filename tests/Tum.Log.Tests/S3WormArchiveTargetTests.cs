// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Audit;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Audit;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class S3WormArchiveTargetTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "s3_worm_archive_" + Guid.NewGuid().ToString("N"));

    public S3WormArchiveTargetTests() => Directory.CreateDirectory(_root);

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

    private static S3WormArchiveOptions CreateAwsOptions(
        string bucket = "tum-worm-bucket",
        string prefix = "tum-worm-archive",
        S3ObjectLockMode lockMode = S3ObjectLockMode.Compliance,
        int lockDays = 90) => new()
    {
        BucketName = bucket,
        Region = "ap-southeast-1",
        UsePathStyle = false,
        Prefix = prefix,
        AccessKeyId = "AKIAIOSFODNN7EXAMPLE",
        SecretAccessKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ObjectLockMode = lockMode,
        ObjectLockRetentionDays = lockDays
    };

    private static S3WormArchiveOptions CreateMinIoOptions(string bucket = "siem-worm") => new()
    {
        BucketName = bucket,
        Region = "us-east-1",
        Endpoint = "http://192.168.1.50:9000",
        UsePathStyle = true,
        Prefix = "worm",
        AccessKeyId = "minioadmin",
        SecretAccessKey = "minioadminsecret",
        ObjectLockMode = S3ObjectLockMode.Compliance,
        ObjectLockRetentionDays = 90
    };

    private static async Task<List<string>> SeedSealedLedgerAsync(string ledgerDir, DateOnly[] days, int entriesPerDay = 2)
    {
        Directory.CreateDirectory(ledgerDir);
        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir });
        int total = days.Length * entriesPerDay;
        for (int i = 0; i < total; i++)
        {
            DateOnly day = days[i / entriesPerDay];
            await chain.AppendEntryAsync(new TumLogEntry
            {
                EventName = $"SEC.EVENT.{i}",
                StandardAction = "AUTH.LOGIN",
                Category = LogCategory.AuditTrail,
                UserId = $"user-{i}",
                PayloadSanitized = $"record-{i:D4}",
                TimestampUtc = new DateTimeOffset(day.Year, day.Month, day.Day, 12, i % 60, 0, TimeSpan.Zero)
            });
        }

        var generated = LedgerFileOrder.Sort(Directory.GetFiles(ledgerDir, "tumlog_*.jsonl"));
        var allLines = new List<string>();
        foreach (string f in generated)
        {
            allLines.AddRange(File.ReadAllLines(f).Where(l => !string.IsNullOrWhiteSpace(l)));
            File.Delete(f);
            string cp = f + ".checkpoint.json";
            if (File.Exists(cp))
            {
                File.Delete(cp);
            }
        }

        var result = new List<string>();
        for (int d = 0; d < days.Length; d++)
        {
            string path = Path.Combine(ledgerDir, LedgerFileOrder.FileNameFor(days[d].ToDateTime(TimeOnly.MinValue)));
            File.WriteAllLines(path, allLines.Skip(d * entriesPerDay).Take(entriesPerDay));
            result.Add(path);
        }

        DateOnly sealBefore = days[^1].AddDays(1);
        await new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir })
            .SealCompletedDayCheckpointsAsync(sealBefore);
        return result;
    }

    [Fact]
    public async Task WriteArchiveBundleAsync_UploadsSegmentsBeforeManifest_WithObjectLockAndSigV4_AndLeavesSourceUntouched()
    {
        var day1 = new DateOnly(2026, 10, 1);
        var day2 = new DateOnly(2026, 10, 2);
        string ledgerDir = SubDir("ledger-aws");
        var files = await SeedSealedLedgerAsync(ledgerDir, [day1, day2]);
        byte[] origDay1 = await File.ReadAllBytesAsync(files[0]);

        var handler = new InMemoryS3Handler();
        using var http = new HttpClient(handler);
        var fixedNow = new FixedTimeProvider(new DateTimeOffset(2026, 12, 15, 10, 0, 0, TimeSpan.Zero));
        using var target = new S3WormArchiveTarget(CreateAwsOptions(), http, timeProvider: fixedNow);

        Assert.Equal("s3", target.TargetKind);
        Assert.Equal("s3://tum-worm-bucket/tum-worm-archive", target.TargetLocation);
        Assert.Equal(WormArchiveStorageClassification.ImmutableObjectLock, target.StorageClassification);

        var archiver = new WormColdArchiver(ledgerDir, target);
        var run = await archiver.ArchiveEligibleSegmentsAsync(
            archiveAfterDays: 30,
            utcToday: new DateOnly(2026, 12, 15),
            sealCompletedSegments: false);

        Assert.True(run.Succeeded, run.Message);
        Assert.Equal(2, run.ArchivedSegmentCount);
        Assert.NotNull(run.ArchiveId);

        // Source files must never be modified or deleted.
        Assert.True(File.Exists(files[0]));
        Assert.Equal(origDay1, await File.ReadAllBytesAsync(files[0]));

        // Segments must be uploaded before archive-manifest.json (atomic publication barrier).
        var putKeys = handler.PutOrder.ToList();
        Assert.Equal(3, putKeys.Count);
        Assert.EndsWith("/tumlog_20261001.jsonl", putKeys[0], StringComparison.Ordinal);
        Assert.EndsWith("/tumlog_20261002.jsonl", putKeys[1], StringComparison.Ordinal);
        Assert.EndsWith("/archive-manifest.json", putKeys[2], StringComparison.Ordinal);

        // Verify SigV4 + Object Lock Compliance headers on uploaded objects.
        var segObj = handler.Objects[putKeys[0]];
        Assert.StartsWith("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261215/ap-southeast-1/s3/aws4_request,", segObj.Authorization);
        Assert.Equal("COMPLIANCE", segObj.Headers["x-amz-object-lock-mode"]);
        Assert.Equal("2027-03-15T10:00:00Z", segObj.Headers["x-amz-object-lock-retain-until-date"]);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(origDay1)).ToLowerInvariant(), segObj.Headers["x-amz-meta-sha256"]);
        Assert.Equal(Convert.ToBase64String(SHA256.HashData(origDay1)), segObj.Headers["x-amz-checksum-sha256"]);
        Assert.Equal("SHA256", segObj.Headers["x-amz-sdk-checksum-algorithm"]);
    }

    [Fact]
    public async Task WriteArchiveBundleAsync_MinIoPathStyle_UsesEndpointAndPathStyleUri()
    {
        var day = new DateOnly(2026, 10, 5);
        string ledgerDir = SubDir("ledger-minio");
        await SeedSealedLedgerAsync(ledgerDir, [day]);

        var handler = new InMemoryS3Handler(usePathStyle: true, expectedBucket: "siem-worm");
        using var http = new HttpClient(handler);
        using var target = new S3WormArchiveTarget(CreateMinIoOptions(), http);

        var archiver = new WormColdArchiver(ledgerDir, target);
        var run = await archiver.ArchiveEligibleSegmentsAsync(
            archiveAfterDays: 1,
            utcToday: new DateOnly(2026, 12, 15),
            sealCompletedSegments: false);

        Assert.True(run.Succeeded, run.Message);
        Assert.All(handler.RecordedUris, uri =>
        {
            Assert.Equal("192.168.1.50", uri.Host);
            Assert.Equal(9000, uri.Port);
            Assert.True(
                uri.AbsolutePath == "/siem-worm" ||
                uri.AbsolutePath.StartsWith("/siem-worm/", StringComparison.Ordinal));
        });

        var manifests = await target.ListManifestsAsync();
        Assert.Single(manifests);
        Assert.Equal(run.ArchiveId, manifests[0].ArchiveId);
    }

    [Fact]
    public async Task WriteArchiveBundleAsync_RejectsDuplicateAndInvalidArchiveIds()
    {
        string ledgerDir = SubDir("ledger-dup");
        var files = await SeedSealedLedgerAsync(ledgerDir, [new DateOnly(2026, 10, 1)]);
        string sha = Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(files[0]))).ToLowerInvariant();

        var handler = new InMemoryS3Handler();
        using var http = new HttpClient(handler);
        using var target = new S3WormArchiveTarget(CreateAwsOptions(), http);

        var manifest = new WormArchiveManifest
        {
            ArchiveId = "archive-20261001-00000001",
            TenantId = "default",
            Segments =
            [
                new WormArchiveSegmentManifest
                {
                    FileName = "tumlog_20261001.jsonl",
                    SegmentDateUtc = "2026-10-01",
                    SizeBytes = new FileInfo(files[0]).Length,
                    Sha256 = sha
                }
            ]
        };
        manifest.ManifestSha256 = manifest.ComputeManifestSha256();

        await Assert.ThrowsAsync<ArgumentException>(() =>
            target.WriteArchiveBundleAsync("../escape", [(files[0], "tumlog_20261001.jsonl", sha)], manifest));

        await target.WriteArchiveBundleAsync(manifest.ArchiveId, [(files[0], "tumlog_20261001.jsonl", sha)], manifest);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            target.WriteArchiveBundleAsync(manifest.ArchiveId, [(files[0], "tumlog_20261001.jsonl", sha)], manifest));
    }

    [Fact]
    public async Task IsSegmentArchivedAsync_And_WormRetentionPurger_FailClosedOnMissingOrTamperedS3Object()
    {
        var day1 = new DateOnly(2026, 10, 1);
        string ledgerDir = SubDir("ledger-purge");
        var files = await SeedSealedLedgerAsync(ledgerDir, [day1]);

        var handler = new InMemoryS3Handler();
        using var http = new HttpClient(handler);
        using var target = new S3WormArchiveTarget(CreateAwsOptions(), http);

        var archiver = new WormColdArchiver(ledgerDir, target);
        var run = await archiver.ArchiveEligibleSegmentsAsync(
            archiveAfterDays: 1,
            utcToday: new DateOnly(2026, 12, 15),
            sealCompletedSegments: false);
        Assert.True(run.Succeeded, run.Message);

        string segKey = $"tum-worm-archive/{run.ArchiveId}/tumlog_20261001.jsonl";
        long size = new FileInfo(files[0]).Length;
        string sha = Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(files[0]))).ToLowerInvariant();

        // 1. Tamper metadata SHA-256 -> Purge Guard must refuse.
        var originalObj = handler.Objects[segKey];
        handler.Objects[segKey] = originalObj with
        {
            Headers = new Dictionary<string, string>(originalObj.Headers, StringComparer.OrdinalIgnoreCase)
            {
                ["x-amz-meta-sha256"] = new string('0', 64)
            }
        };
        Assert.False(await target.IsSegmentArchivedAsync("tumlog_20261001.jsonl", size, sha));

        var purger = new WormRetentionPurger();
        var refused = await purger.PurgeExpiredSegmentsAsync(
            ledgerDir,
            wormRetentionDays: 30,
            requireArchiveBeforePurge: true,
            archiveTarget: target,
            utcToday: new DateOnly(2026, 12, 15));
        Assert.False(refused.Succeeded);
        Assert.Contains("tumlog_20261001.jsonl", refused.RefusedUnarchivedSegments);
        Assert.True(File.Exists(files[0]));

        // 2. Restore authentic object -> Purge Guard approves and purges live segment.
        handler.Objects[segKey] = originalObj;
        Assert.True(await target.IsSegmentArchivedAsync("tumlog_20261001.jsonl", size, sha));

        var purged = await purger.PurgeExpiredSegmentsAsync(
            ledgerDir,
            wormRetentionDays: 30,
            requireArchiveBeforePurge: true,
            archiveTarget: target,
            utcToday: new DateOnly(2026, 12, 15));
        Assert.True(purged.Succeeded, purged.Message);
        Assert.Contains("tumlog_20261001.jsonl", purged.PurgedSegments);
        Assert.False(File.Exists(files[0]));
    }

    [Fact]
    public async Task ListManifestsAsync_PaginatesNewestFirst_AndSkipsCorruptManifests()
    {
        string ledgerDir = SubDir("ledger-list");
        var files = await SeedSealedLedgerAsync(ledgerDir, [new DateOnly(2026, 10, 1)]);
        byte[] bytes = await File.ReadAllBytesAsync(files[0]);
        string sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

        var handler = new InMemoryS3Handler(maxKeysPerPage: 1);
        using var http = new HttpClient(handler);
        using var target = new S3WormArchiveTarget(CreateAwsOptions(), http);

        var older = new WormArchiveManifest
        {
            ArchiveId = "archive-20261001-00000001",
            CreatedAtUtc = new DateTimeOffset(2026, 10, 2, 0, 0, 0, TimeSpan.Zero),
            TenantId = "default",
            Segments = [new WormArchiveSegmentManifest { FileName = "tumlog_20261001.jsonl", SizeBytes = bytes.Length, Sha256 = sha }]
        };
        older.ManifestSha256 = older.ComputeManifestSha256();

        var newer = new WormArchiveManifest
        {
            ArchiveId = "archive-20261002-00000002",
            CreatedAtUtc = new DateTimeOffset(2026, 10, 3, 0, 0, 0, TimeSpan.Zero),
            TenantId = "default",
            Segments = [new WormArchiveSegmentManifest { FileName = "tumlog_20261001.jsonl", SizeBytes = bytes.Length, Sha256 = sha }]
        };
        newer.ManifestSha256 = newer.ComputeManifestSha256();

        await target.WriteArchiveBundleAsync(older.ArchiveId, [(files[0], "tumlog_20261001.jsonl", sha)], older);
        await target.WriteArchiveBundleAsync(newer.ArchiveId, [(files[0], "tumlog_20261001.jsonl", sha)], newer);

        // Inject a corrupt manifest in S3; it must be ignored.
        handler.Objects["tum-worm-archive/archive-corrupt-00000003/archive-manifest.json"] =
            new StoredS3Object(Encoding.UTF8.GetBytes("{corrupt"), new Dictionary<string, string>(), string.Empty);

        var listed = await target.ListManifestsAsync();
        Assert.Equal(2, listed.Count);
        Assert.Equal(newer.ArchiveId, listed[0].ArchiveId);
        Assert.Equal(older.ArchiveId, listed[1].ArchiveId);
    }

    [Fact]
    public async Task MultiTenancy_ScopesPrefixAndIsolatesManifests()
    {
        string ledgerDir = SubDir("ledger-tenant");
        var files = await SeedSealedLedgerAsync(ledgerDir, [new DateOnly(2026, 10, 1)]);

        var handler = new InMemoryS3Handler();
        using var http = new HttpClient(handler);
        using var acmeTarget = new S3WormArchiveTarget(CreateAwsOptions(), http, tenantId: "acme");
        using var defaultTarget = new S3WormArchiveTarget(CreateAwsOptions(), http, tenantId: "default");

        var archiver = new WormColdArchiver(ledgerDir, acmeTarget, tenantId: "acme");
        var run = await archiver.ArchiveEligibleSegmentsAsync(
            archiveAfterDays: 1,
            utcToday: new DateOnly(2026, 12, 15),
            sealCompletedSegments: false);

        Assert.True(run.Succeeded, run.Message);
        Assert.Equal("s3://tum-worm-bucket/tum-worm-archive/tenants/acme", acmeTarget.TargetLocation);
        Assert.Single(await acmeTarget.ListManifestsAsync());
        Assert.Empty(await defaultTarget.ListManifestsAsync());

        string resolved = await acmeTarget.ResolveArchiveBundleDirectoryAsync(run.ArchiveId!);
        Assert.Equal($"s3://tum-worm-bucket/tum-worm-archive/tenants/acme/{run.ArchiveId}", resolved);
        await Assert.ThrowsAsync<ArgumentException>(() => acmeTarget.ResolveArchiveBundleDirectoryAsync("../other"));
        await Assert.ThrowsAsync<DirectoryNotFoundException>(() => acmeTarget.ResolveArchiveBundleDirectoryAsync("archive-missing-00000000"));
    }

    [Fact]
    public void DirectoryDurability_RecognizesLinuxNetworkMountFsyncErrnosOnly()
    {
        Assert.True(DirectoryDurability.IsDirectoryFsyncUnsupportedErrno(22));  // EINVAL
        Assert.True(DirectoryDurability.IsDirectoryFsyncUnsupportedErrno(95));  // EOPNOTSUPP / ENOTSUP
        Assert.False(DirectoryDurability.IsDirectoryFsyncUnsupportedErrno(5));  // EIO
        Assert.False(DirectoryDurability.IsDirectoryFsyncUnsupportedErrno(30)); // EROFS
    }

    [Fact]
    public void DirectoryWormArchiveTarget_DetectsNetworkSharesAsMutableBackup()
    {
        const string sampleProcMounts = """
            /dev/nvme0n1p2 / ext4 rw,relatime 0 0
            //192.168.1.20/siem-archive /mnt/smb-worm cifs rw,relatime,vers=3.0 0 0
            192.168.1.21:/export/worm /mnt/nfs-worm nfs4 rw,relatime 0 0
            """;

        Assert.True(DirectoryWormArchiveTarget.IsNetworkSharePath("/mnt/smb-worm/archive", () => sampleProcMounts));
        Assert.True(DirectoryWormArchiveTarget.IsNetworkSharePath("/mnt/nfs-worm/tenants/acme", () => sampleProcMounts));
        Assert.False(DirectoryWormArchiveTarget.IsNetworkSharePath("/var/lib/tum-siem/archive", () => sampleProcMounts));

        if (OperatingSystem.IsWindows())
        {
            Assert.True(DirectoryWormArchiveTarget.IsNetworkSharePath(@"\\192.168.1.20\siem-archive\worm"));
            var localTarget = new DirectoryWormArchiveTarget(SubDir("local-archive"));
            Assert.Equal(WormArchiveStorageClassification.LocalFilesystem, localTarget.StorageClassification);
            Assert.Equal(DirectoryWormArchiveTarget.LocalFilesystemLabel, localTarget.StorageClassificationLabel);
            Assert.False(localTarget.IsNetworkShareMount);
        }

        Assert.False(DirectoryWormArchiveTarget.IsNetworkSharePath(string.Empty, () => sampleProcMounts));
        const string escapedMount = "server:/export/worm\\040archive /mnt/worm\\040share nfs rw 0 0\n";
        Assert.True(DirectoryWormArchiveTarget.IsNetworkSharePath("/mnt/worm share/sub", () => escapedMount));
    }

    [Fact]
    public void S3WormArchiveOptions_Validate_RejectsInvalidInputs_AndAcceptsValidConfig()
    {
        var valid = CreateAwsOptions();
        valid.SessionToken = "sts-token";
        valid.Validate();
        Assert.True(valid.IsConfigured);

        Assert.Throws<ArgumentException>(() => { var o = CreateAwsOptions(bucket: ""); o.Validate(); });
        Assert.Throws<ArgumentException>(() => { var o = CreateAwsOptions(bucket: "bad/bucket"); o.Validate(); });
        Assert.Throws<ArgumentException>(() => { var o = CreateAwsOptions(bucket: "bad..bucket"); o.Validate(); });
        Assert.Throws<ArgumentException>(() => { var o = CreateAwsOptions(); o.Region = ""; o.Validate(); });
        Assert.Throws<ArgumentException>(() => { var o = CreateAwsOptions(); o.AccessKeyId = ""; o.Validate(); });
        Assert.Throws<ArgumentException>(() => { var o = CreateAwsOptions(); o.SecretAccessKey = ""; o.Validate(); });
        Assert.Throws<ArgumentException>(() => { var o = CreateAwsOptions(); o.Endpoint = "ftp://192.168.1.50"; o.Validate(); });
        Assert.Throws<ArgumentException>(() => { var o = CreateAwsOptions(); o.Endpoint = "not-a-uri"; o.Validate(); });
        Assert.Throws<ArgumentOutOfRangeException>(() => { var o = CreateAwsOptions(lockDays: -1); o.Validate(); });
        Assert.Throws<ArgumentOutOfRangeException>(() => { var o = CreateAwsOptions(lockDays: 36501); o.Validate(); });
        Assert.Throws<ArgumentOutOfRangeException>(() => { var o = CreateAwsOptions(); o.RequestTimeoutSeconds = 0; o.Validate(); });
        Assert.Throws<ArgumentOutOfRangeException>(() => { var o = CreateAwsOptions(); o.RequestTimeoutSeconds = 3601; o.Validate(); });
    }

    [Fact]
    public void S3WormArchiveTarget_ClassificationAndOwnedHttpClientLifecycle()
    {
        using var governanceTarget = new S3WormArchiveTarget(CreateAwsOptions(lockMode: S3ObjectLockMode.Governance));
        Assert.Equal(WormArchiveStorageClassification.MutableBackup, governanceTarget.StorageClassification);
        Assert.Equal(DirectoryWormArchiveTarget.MutableBackupLabel, governanceTarget.StorageClassificationLabel);

        using var noneTarget = new S3WormArchiveTarget(CreateAwsOptions(lockMode: S3ObjectLockMode.None, lockDays: 0));
        Assert.Equal(WormArchiveStorageClassification.MutableBackup, noneTarget.StorageClassification);

        var complianceOpts = CreateAwsOptions(lockMode: S3ObjectLockMode.Compliance, lockDays: 90);
        complianceOpts.Prefix = string.Empty;
        complianceOpts.SessionToken = "session-token-123";
        using var complianceTarget = new S3WormArchiveTarget(complianceOpts);
        Assert.Equal("s3://tum-worm-bucket", complianceTarget.TargetLocation);
        Assert.Equal("Immutable Object Lock", complianceTarget.StorageClassificationLabel);
    }

    [Fact]
    public async Task WormArchiveService_SupportsS3OptionsConfiguration_AndRejectsApiDrDrillOnS3()
    {
        string ledgerDir = SubDir("svc-ledger");
        var archiveOptions = new WormArchiveOptions
        {
            S3 = CreateMinIoOptions()
        };
        archiveOptions.Validate();
        Assert.True(archiveOptions.IsConfigured);

        var logOptions = new TumLogOptions { StorageDirectory = ledgerDir, WormRetentionDays = 90 };
        var ledger = new TamperProofLogChain(logOptions);
        var service = new WormArchiveService(
            logOptions,
            Options.Create(archiveOptions),
            ledger,
            new NoOpFreezePolicy(),
            NullLogger<WormArchiveService>.Instance);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.RunDrDrillAsync(new RunWormDrDrillRequest { ArchiveId = "archive-20261001-00000001" }, "admin"));
    }

    [Fact]
    public async Task IsSegmentArchivedAsync_RejectsUnsealedTail_AndTamperedObjectBodyDespiteMatchingHead()
    {
        var day1 = new DateOnly(2026, 10, 1);
        string ledgerDir = SubDir("ledger-body-tamper");
        var files = await SeedSealedLedgerAsync(ledgerDir, [day1]);
        byte[] origBytes = await File.ReadAllBytesAsync(files[0]);
        string sha = Convert.ToHexString(SHA256.HashData(origBytes)).ToLowerInvariant();

        var handler = new InMemoryS3Handler();
        using var http = new HttpClient(handler);
        using var target = new S3WormArchiveTarget(CreateAwsOptions(), http);

        // 1. Unsealed tail manifest must never authorize purge.
        var unsealedManifest = new WormArchiveManifest
        {
            ArchiveId = "archive-20261001-00000010",
            TenantId = "default",
            TailSealed = false,
            TotalRecordCount = 2,
            FirstRecordSeq = 1,
            LastRecordSeq = 2,
            Segments =
            [
                new WormArchiveSegmentManifest
                {
                    FileName = "tumlog_20261001.jsonl",
                    SegmentDateUtc = "2026-10-01",
                    SizeBytes = origBytes.Length,
                    Sha256 = sha,
                    RecordCount = 2,
                    FirstRecordSeq = 1,
                    LastRecordSeq = 2
                }
            ]
        };
        unsealedManifest.ManifestSha256 = unsealedManifest.ComputeManifestSha256();
        await target.WriteArchiveBundleAsync(unsealedManifest.ArchiveId, [(files[0], "tumlog_20261001.jsonl", sha)], unsealedManifest);
        Assert.False(await target.IsSegmentArchivedAsync("tumlog_20261001.jsonl", origBytes.Length, sha));

        // 2. Sealed manifest whose S3 object body was tampered (same length + same HeadObject metadata) must fail closed.
        var sealedManifest = new WormArchiveManifest
        {
            ArchiveId = "archive-20261001-00000011",
            TenantId = "default",
            TailSealed = true,
            TotalRecordCount = 2,
            FirstRecordSeq = 1,
            LastRecordSeq = 2,
            Segments =
            [
                new WormArchiveSegmentManifest
                {
                    FileName = "tumlog_20261001.jsonl",
                    SegmentDateUtc = "2026-10-01",
                    SizeBytes = origBytes.Length,
                    Sha256 = sha,
                    RecordCount = 2,
                    FirstRecordSeq = 1,
                    LastRecordSeq = 2
                }
            ]
        };
        sealedManifest.ManifestSha256 = sealedManifest.ComputeManifestSha256();
        await target.WriteArchiveBundleAsync(sealedManifest.ArchiveId, [(files[0], "tumlog_20261001.jsonl", sha)], sealedManifest);

        string segKey = $"tum-worm-archive/{sealedManifest.ArchiveId}/tumlog_20261001.jsonl";
        var stored = handler.Objects[segKey];
        byte[] tamperedBody = (byte[])stored.Data.Clone();
        tamperedBody[0] ^= 0xFF;
        handler.Objects[segKey] = stored with { Data = tamperedBody };

        Assert.False(await target.IsSegmentArchivedAsync("tumlog_20261001.jsonl", origBytes.Length, sha));
    }

    [Fact]
    public async Task S3WormArchiveTarget_NormalizesRepeatedSlashesInPrefix_AndUsesSingleListPerSweep()
    {
        var day1 = new DateOnly(2026, 10, 1);
        var day2 = new DateOnly(2026, 10, 2);
        string ledgerDir = SubDir("ledger-sweep");
        await SeedSealedLedgerAsync(ledgerDir, [day1, day2]);

        var opts = CreateAwsOptions(prefix: " /worm//archive/ ");
        var handler = new InMemoryS3Handler();
        using var http = new HttpClient(handler);
        using var target = new S3WormArchiveTarget(opts, http);

        Assert.Equal("s3://tum-worm-bucket/worm/archive", target.TargetLocation);

        var archiver = new WormColdArchiver(ledgerDir, target);
        var run1 = await archiver.ArchiveEligibleSegmentsAsync(1, utcToday: new DateOnly(2026, 12, 15), sealCompletedSegments: false);
        Assert.True(run1.Succeeded, run1.Message);

        int listCountBefore = handler.RecordedUris.Count(u => u.Query.Contains("list-type=2", StringComparison.Ordinal));

        var purger = new WormRetentionPurger();
        var purge = await purger.PurgeExpiredSegmentsAsync(
            ledgerDir,
            wormRetentionDays: 30,
            requireArchiveBeforePurge: true,
            archiveTarget: target,
            utcToday: new DateOnly(2026, 12, 15));
        Assert.True(purge.Succeeded, purge.Message);
        Assert.Equal(2, purge.PurgedSegments.Count);

        int listCountAfter = handler.RecordedUris.Count(u => u.Query.Contains("list-type=2", StringComparison.Ordinal));
        // Only one ListObjectsV2 sweep for all 2 segments (not N separate LIST calls).
        Assert.Equal(1, listCountAfter - listCountBefore);
    }

    [Fact]
    public void DirectoryWormArchiveTarget_DistinguishesWindowsExtendedLocalPathsFromUnc()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.False(DirectoryWormArchiveTarget.IsNetworkSharePath(@"\\?\C:\Windows\Temp\worm-archive"));
            Assert.True(DirectoryWormArchiveTarget.IsNetworkSharePath(@"\\?\UNC\fileserver\share\worm-archive"));
        }
    }

    private sealed class NoOpFreezePolicy : IRetentionFreezePolicy
    {
        public ValueTask<bool> IsSegmentFrozenAsync(DateOnly segmentDateUtc, string tenantId, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(false);
    }

    private sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed record StoredS3Object(byte[] Data, Dictionary<string, string> Headers, string Authorization);

    private sealed class InMemoryS3Handler(
        bool usePathStyle = false,
        string expectedBucket = "tum-worm-bucket",
        int maxKeysPerPage = 100) : HttpMessageHandler
    {
        public ConcurrentDictionary<string, StoredS3Object> Objects { get; } = new(StringComparer.Ordinal);
        public ConcurrentQueue<string> PutOrder { get; } = new();
        public ConcurrentQueue<Uri> RecordedUris { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Uri uri = request.RequestUri!;
            RecordedUris.Enqueue(uri);

            string auth = request.Headers.TryGetValues("Authorization", out var authValues)
                ? authValues.FirstOrDefault() ?? string.Empty
                : string.Empty;
            Assert.StartsWith("AWS4-HMAC-SHA256 Credential=", auth, StringComparison.Ordinal);

            string key = ExtractObjectKey(uri);

            if (request.Method == HttpMethod.Get && uri.Query.Contains("list-type=2", StringComparison.Ordinal))
            {
                var queryParams = ParseQuery(uri.Query);
                string prefix = queryParams.GetValueOrDefault("prefix", string.Empty);
                int startIndex = int.TryParse(queryParams.GetValueOrDefault("continuation-token", "0"), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
                    ? parsed
                    : 0;

                var matching = Objects.Keys
                    .Where(k => k.StartsWith(prefix, StringComparison.Ordinal))
                    .OrderBy(k => k, StringComparer.Ordinal)
                    .ToList();

                var page = matching.Skip(startIndex).Take(maxKeysPerPage).ToList();
                bool truncated = startIndex + page.Count < matching.Count;
                string? nextToken = truncated ? (startIndex + page.Count).ToString(CultureInfo.InvariantCulture) : null;

                var ns = XNamespace.Get("http://s3.amazonaws.com/doc/2006-03-01/");
                var root = new XElement(ns + "ListBucketResult",
                    new XElement(ns + "Name", expectedBucket),
                    new XElement(ns + "Prefix", prefix),
                    new XElement(ns + "IsTruncated", truncated ? "true" : "false"),
                    page.Select(k => new XElement(ns + "Contents", new XElement(ns + "Key", k))));

                if (nextToken != null)
                {
                    root.Add(new XElement(ns + "NextContinuationToken", nextToken));
                }

                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(new XDocument(root).ToString(), Encoding.UTF8, "application/xml")
                };
            }

            if (request.Method == HttpMethod.Put)
            {
                byte[] payload = request.Content != null
                    ? await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false)
                    : Array.Empty<byte>();

                string expectedSha256 = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();
                Assert.True(request.Headers.TryGetValues("x-amz-content-sha256", out var shaHeaders));
                Assert.Equal(expectedSha256, shaHeaders.First());

                var storedHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var h in request.Headers)
                {
                    storedHeaders[h.Key] = string.Join(",", h.Value);
                }

                if (request.Content != null)
                {
                    foreach (var h in request.Content.Headers)
                    {
                        storedHeaders[h.Key] = string.Join(",", h.Value);
                    }
                }

                Objects[key] = new StoredS3Object(payload, storedHeaders, auth);
                PutOrder.Enqueue(key);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }

            if (request.Method == HttpMethod.Head)
            {
                if (!Objects.TryGetValue(key, out var obj))
                {
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                }

                var resp = new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(Array.Empty<byte>())
                };
                resp.Content.Headers.ContentLength = obj.Data.Length;
                foreach (var kv in obj.Headers)
                {
                    if (kv.Key.StartsWith("x-amz-meta-", StringComparison.OrdinalIgnoreCase))
                    {
                        resp.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
                    }
                }

                return resp;
            }

            if (request.Method == HttpMethod.Get)
            {
                if (!Objects.TryGetValue(key, out var obj))
                {
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                }

                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(obj.Data)
                };
            }

            return new HttpResponseMessage(HttpStatusCode.MethodNotAllowed);
        }

        private string ExtractObjectKey(Uri uri)
        {
            string path = uri.AbsolutePath.TrimStart('/');
            if (usePathStyle)
            {
                string bucketPrefix = expectedBucket + "/";
                if (path.StartsWith(bucketPrefix, StringComparison.Ordinal))
                {
                    path = path[bucketPrefix.Length..];
                }
            }

            return Uri.UnescapeDataString(path);
        }

        private static Dictionary<string, string> ParseQuery(string query)
        {
            var dict = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (string part in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int idx = part.IndexOf('=');
                if (idx > 0)
                {
                    dict[Uri.UnescapeDataString(part[..idx])] = Uri.UnescapeDataString(part[(idx + 1)..]);
                }
            }

            return dict;
        }
    }
}
