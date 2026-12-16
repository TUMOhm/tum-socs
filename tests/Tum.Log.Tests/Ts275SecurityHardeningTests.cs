// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Audit;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Operations;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class Ts275SecurityHardeningTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ts275_hardening_" + Guid.NewGuid().ToString("N"));

    public Ts275SecurityHardeningTests()
    {
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
        }
    }

    // -------------------------------------------------------------------------
    // 1. TumPiiSanitizer: JSON escapes bypass secret redaction (CWE-532)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("{\"pass\\u0077ord\":\"s3cr3t-value\"}", "s3cr3t-value")]
    [InlineData("{\"\\u0061pi_key\":\"key-98765\"}", "key-98765")]
    [InlineData("{\"\\u0054oken\":\"tok-abc-123\"}", "tok-abc-123")]
    public void Sanitizer_Decodes_Json_Unicode_Escapes_In_Sensitive_Property_Names(string input, string secret)
    {
        var sanitizer = new TumPiiSanitizer();
        var (sanitized, detections) = sanitizer.SanitizeText(input);

        Assert.DoesNotContain(secret, sanitized, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_SECRET]", sanitized, StringComparison.Ordinal);
        Assert.Contains(detections, d => d.Type == PiiType.SecretOrPassword);
    }

    [Theory]
    [InlineData("{\"password\":\"abc\\\",def\",\"user\":\"alice\"}", "def", "\"user\":\"alice\"")]
    [InlineData("{\"secret\":\"part1\\\", \\\"k\\\":\\\"part2\\\"\",\"ok\":true}", "part2", "\"ok\":true")]
    [InlineData("{\"api_key\":\"val\\\\\\\"tail\",\"env\":\"prod\"}", "tail", "\"env\":\"prod\"")]
    public void Sanitizer_Consumes_Json_Escaped_Quotes_With_Delimiters_Without_Early_Termination(
        string input,
        string trailingSecretPart,
        string preservedSibling)
    {
        var sanitizer = new TumPiiSanitizer();
        var (sanitized, detections) = sanitizer.SanitizeText(input);

        Assert.DoesNotContain(trailingSecretPart, sanitized, StringComparison.Ordinal);
        Assert.Contains(preservedSibling, sanitized, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_SECRET]", sanitized, StringComparison.Ordinal);
        Assert.Contains(detections, d => d.Type == PiiType.SecretOrPassword);
    }

    [Fact]
    public void Sanitizer_Masks_Json_Secret_Embedded_In_Ordinary_Text_With_Stray_Quote()
    {
        var sanitizer = new TumPiiSanitizer();
        var (sanitized, detections) = sanitizer.SanitizeText("prefix \"unclosed {\"password\":\"hidden-secret\"} suffix");

        Assert.DoesNotContain("hidden-secret", sanitized, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_SECRET]", sanitized, StringComparison.Ordinal);
        Assert.Contains(detections, d => d.Type == PiiType.SecretOrPassword);
    }

    // -------------------------------------------------------------------------
    // 2. TumLogEngine: Copied log attributes bypass credential masking (CWE-532)
    // -------------------------------------------------------------------------

    [Fact]
    public async Task LogEngine_Masks_NameValue_Credentials_In_Ordinary_Attributes()
    {
        string ledgerDir = Path.Combine(_tempDir, "engine_attrs");
        Directory.CreateDirectory(ledgerDir);

        var options = new TumLogOptions
        {
            StorageDirectory = ledgerDir,
            EnableAutoPiiMasking = true,
            MaskSecretsAndPasswords = true,
            EnableThreatDetection = false
        };
        var sanitizer = new TumPiiSanitizer(options);
        var storage = new TamperProofLogChain(options);
        var engine = new TumLogEngine(
            sanitizer,
            new TumThreatDetector(),
            new OutboundLeakDetector(sanitizer, options),
            storage,
            new LogSinkDispatcher(options, storage),
            new EndpointRegistry(),
            options);

        var entry = new TumLogEntry
        {
            EventName = "PROCESS.CREATE",
            PayloadSanitized = "password=main-secret",
            Attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["message"] = "login failed password=attr-secret token=attr-tok-999",
                ["CommandLine"] = "cmd.exe /c curl -H api_key=attr-apikey-777 https://example.com"
            }
        };

        await engine.LogAsync(entry);

        Assert.DoesNotContain("main-secret", entry.PayloadSanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("attr-secret", entry.Attributes["message"], StringComparison.Ordinal);
        Assert.DoesNotContain("attr-tok-999", entry.Attributes["message"], StringComparison.Ordinal);
        Assert.DoesNotContain("attr-apikey-777", entry.Attributes["CommandLine"], StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", entry.Attributes["message"], StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", entry.Attributes["CommandLine"], StringComparison.Ordinal);
        Assert.True(entry.PiiRedactedCount >= 4);
    }

    // -------------------------------------------------------------------------
    // 3. CloudConnectorsService: Truncation bypasses secret masking (CWE-532)
    // -------------------------------------------------------------------------

    [Fact]
    public void CloudConnectorsService_Sanitizes_Complete_Json_Record_Before_Truncation()
    {
        string connDir = Path.Combine(_tempDir, "connectors");
        Directory.CreateDirectory(connDir);
        var storage = new TamperProofLogChain(new TumLogOptions { StorageDirectory = connDir });
        using var httpClient = new HttpClient();
        var service = new CloudConnectorsService(
            httpClient,
            storage,
            Options.Create(new SiemServerOptions { StorageDirectory = connDir }),
            NullLogger<CloudConnectorsService>.Instance,
            new TumPiiSanitizer());

        string padding = new('a', 250);
        string body = $"[{{\"id\":\"1\",\"pad\":\"{padding}\",\"secret\":\"must-not-leak-past-300-boundary\"}}]";

        var samples = service.ExtractSummarySamples(CloudConnectorIds.GitHubAudit, body);

        string sample = Assert.Single(samples);
        Assert.DoesNotContain("must-not-leak", sample, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_SECRET]", sample, StringComparison.Ordinal);
    }

    [Fact]
    public void CloudConnectorsService_Masks_Malformed_Truncated_Json_Without_Closing_Quote()
    {
        string connDir = Path.Combine(_tempDir, "connectors_malformed");
        Directory.CreateDirectory(connDir);
        var storage = new TamperProofLogChain(new TumLogOptions { StorageDirectory = connDir });
        using var httpClient = new HttpClient();
        var service = new CloudConnectorsService(
            httpClient,
            storage,
            Options.Create(new SiemServerOptions { StorageDirectory = connDir }),
            NullLogger<CloudConnectorsService>.Instance,
            new TumPiiSanitizer());

        string body = "{\"event\":\"sync\",\"password\":\"unterminated-secret-value-no-quote";

        var samples = service.ExtractSummarySamples(CloudConnectorIds.GitHubAudit, body);

        string sample = Assert.Single(samples);
        Assert.DoesNotContain("unterminated-secret-value-no-quote", sample, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_SECRET]", sample, StringComparison.Ordinal);
    }

    // -------------------------------------------------------------------------
    // 4. OidcProviderService: OIDC private key file permissions (CWE-732)
    // -------------------------------------------------------------------------

    [Fact]
    public void OidcProviderService_Persists_Private_Key_Atomically_With_Restrictive_Permissions()
    {
        string keyDir = Path.Combine(_tempDir, "oidc_keys");
        Directory.CreateDirectory(keyDir);
        string pemPath = Path.Combine(keyDir, OidcProviderService.SigningKeyFileName);

        using var rsa = RSA.Create(2048);
        OidcProviderService.PersistPemAtomically(pemPath, rsa.ExportPkcs8PrivateKeyPem());

        Assert.True(File.Exists(pemPath));
        Assert.Empty(Directory.GetFiles(keyDir, "*.tmp"));

        var auth = AuthService.CreateWithUsers(
            NullLogger<AuthService>.Instance,
            Array.Empty<AuthBootstrapUser>(),
            timeProvider: TimeProvider.System,
            storageDirectory: null);
        var config = new ConfigurationBuilder().Build();
        var options = Options.Create(new SiemServerOptions { StorageDirectory = keyDir });
        var provider = new OidcProviderService(
            auth,
            config,
            options,
            NullLogger<OidcProviderService>.Instance,
            TimeProvider.System);

        if (!OperatingSystem.IsWindows())
        {
            UnixFileMode mode = File.GetUnixFileMode(pemPath);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode);

            // Simulate a permissive existing file and verify LoadOrCreateSigningKey tightens it.
            File.SetUnixFileMode(pemPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            using var loaded = provider.LoadOrCreateSigningKey(keyDir);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(pemPath));
        }
        else
        {
            using var loaded = provider.LoadOrCreateSigningKey(keyDir);
            Assert.True(loaded.KeySize >= 2048);
        }
    }

    // -------------------------------------------------------------------------
    // 5. TamperProofLogChain: Timestamp overflow isolates invalid entry (CWE-755)
    // -------------------------------------------------------------------------

    [Fact]
    public async Task TamperProofLogChain_Timestamp_Overflow_Rejects_Only_Invalid_Entry_And_Seals_Valid_Neighbors()
    {
        string ledgerDir = Path.Combine(_tempDir, "overflow_batch");
        Directory.CreateDirectory(ledgerDir);
        var chain = new TamperProofLogChain(new TumLogOptions
        {
            StorageDirectory = ledgerDir,
            WormRetentionDays = 90
        });

        var valid1 = new TumLogEntry { LogId = "valid-1", EventName = "E1", TimestampUtc = DateTimeOffset.UtcNow };
        var overflow = new TumLogEntry { LogId = "overflow", EventName = "E2", TimestampUtc = DateTimeOffset.MaxValue };
        var valid2 = new TumLogEntry { LogId = "valid-2", EventName = "E3", TimestampUtc = DateTimeOffset.UtcNow };

        var tasks = chain.AppendEntries(new[] { valid1, overflow, valid2 });

        var receipt1 = await tasks[0];
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => tasks[1]);
        var receipt2 = await tasks[2];

        Assert.True(receipt1.IsChainIntact);
        Assert.True(receipt2.IsChainIntact);
        Assert.Equal(2, chain.TotalEntryCount);
        Assert.True(await chain.VerifyChainIntegrityAsync());
    }

    // -------------------------------------------------------------------------
    // 6. TamperProofLogChain: Hash-version downgrade bypasses keyed verification (CWE-345)
    // -------------------------------------------------------------------------

    [Fact]
    public async Task Keyed_Ledger_Replaced_Entirely_With_Forged_V2_Entries_Fails_Verification_Recovery_And_Replay()
    {
        string ledgerDir = Path.Combine(_tempDir, "downgrade_all_v2");
        Directory.CreateDirectory(ledgerDir);
        byte[] key = RandomNumberGenerator.GetBytes(32);

        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir, LedgerHmacKey = key });
        await chain.AppendEntryAsync(new TumLogEntry { LogId = "e1", EventName = "AUTH", ClientIp = "203.0.113.10" });
        await chain.AppendEntryAsync(new TumLogEntry { LogId = "e2", EventName = "AUTH", ClientIp = "203.0.113.11" });

        // Attacker without the key rewrites every entry as a consistent plain SHA-256 v2 chain.
        string ledgerFile = Directory.GetFiles(ledgerDir, "tumlog_*.jsonl").Single();
        var entries = File.ReadAllLines(ledgerFile)
            .Where(l => l.Length > 0)
            .Select(l => JsonSerializer.Deserialize(l, TumLogJsonSerializerContext.Default.TumLogEntry)!)
            .ToArray();
        ResealAllAsUnkeyedV2(entries);
        File.WriteAllLines(ledgerFile, entries.Select(e => JsonSerializer.Serialize(e, TumLogJsonSerializerContext.Default.TumLogEntry)));

        var reopened = new TamperProofLogChain(new TumLogOptions { StorageDirectory = ledgerDir, LedgerHmacKey = key });
        Assert.False(await reopened.VerifyChainIntegrityAsync());
        Assert.Empty(reopened.ReadSealedEntries());

        var snapshot = await TamperProofLogChain.VerifyDirectorySnapshotAsync(ledgerDir, key);
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.TamperDetected, snapshot.Status);
    }

    [Fact]
    public async Task MinimumHashVersion_Enforces_Keyed_History_Even_If_Boundary_File_Is_Deleted()
    {
        string ledgerDir = Path.Combine(_tempDir, "min_hash_version");
        Directory.CreateDirectory(ledgerDir);
        byte[] key = RandomNumberGenerator.GetBytes(32);

        var chain = new TamperProofLogChain(new TumLogOptions
        {
            StorageDirectory = ledgerDir,
            LedgerHmacKey = key,
            MinimumHashVersion = TamperProofLogChain.KeyedHashVersion
        });
        await chain.AppendEntryAsync(new TumLogEntry { LogId = "e1", EventName = "AUTH", ClientIp = "203.0.113.10" });
        await chain.AppendEntryAsync(new TumLogEntry { LogId = "e2", EventName = "AUTH", ClientIp = "203.0.113.11" });

        // Attacker deletes the boundary file and replaces the entire ledger with forged v2 entries.
        string boundaryFile = Path.Combine(ledgerDir, WormKeyBoundary.BoundaryFileName);
        if (File.Exists(boundaryFile)) File.Delete(boundaryFile);

        string ledgerFile = Directory.GetFiles(ledgerDir, "tumlog_*.jsonl").Single();
        var entries = File.ReadAllLines(ledgerFile)
            .Where(l => l.Length > 0)
            .Select(l => JsonSerializer.Deserialize(l, TumLogJsonSerializerContext.Default.TumLogEntry)!)
            .ToArray();
        ResealAllAsUnkeyedV2(entries);
        File.WriteAllLines(ledgerFile, entries.Select(e => JsonSerializer.Serialize(e, TumLogJsonSerializerContext.Default.TumLogEntry)));

        var reopened = new TamperProofLogChain(new TumLogOptions
        {
            StorageDirectory = ledgerDir,
            LedgerHmacKey = key,
            MinimumHashVersion = TamperProofLogChain.KeyedHashVersion
        });
        Assert.False(await reopened.VerifyChainIntegrityAsync());
        Assert.Empty(reopened.ReadSealedEntries());
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            reopened.AppendEntryAsync(new TumLogEntry { LogId = "e3", EventName = "AUTH" }));

        var snapshot = await TamperProofLogChain.VerifyDirectorySnapshotAsync(
            ledgerDir,
            key,
            minimumHashVersion: TamperProofLogChain.KeyedHashVersion);
        Assert.Equal(TamperProofLogChain.OfflineLedgerSnapshotStatus.TamperDetected, snapshot.Status);
    }

    // -------------------------------------------------------------------------
    // 7. DigitalReceiptService: Ambiguous encoding & amount rounding (CWE-345)
    // -------------------------------------------------------------------------

    [Fact]
    public async Task DigitalReceiptService_Rejects_Repartitioned_Colon_Fields_With_Reused_Signature()
    {
        string receiptDir = Path.Combine(_tempDir, "receipts_colon");
        byte[] key = SHA256.HashData(Encoding.UTF8.GetBytes("ts275-receipt-test-key-32-bytes!!"));
        var service = DigitalReceiptService.CreateForDirectory(receiptDir, key);

        var original = new ReceiptSubmissionRequest
        {
            ReceiptId = "a:b",
            TransactionRef = "c",
            IssuerDid = "did:tum:issuer",
            PayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            FiscalAmountThb = 10.00m,
            SignatureHex = string.Empty
        };
        string sig = service.ComputeSignatureHex(original);

        var repartitioned = original with
        {
            ReceiptId = "a",
            TransactionRef = "b:c",
            SignatureHex = sig
        };

        await Assert.ThrowsAsync<CryptographicException>(() => service.RecordReceiptAsync(repartitioned));
    }

    [Fact]
    public async Task DigitalReceiptService_Authenticates_Exact_Amount_Precision_In_Signature_And_LeafHash()
    {
        string receiptDir = Path.Combine(_tempDir, "receipts_precision");
        byte[] key = SHA256.HashData(Encoding.UTF8.GetBytes("ts275-receipt-test-key-32-bytes!!"));
        var service = DigitalReceiptService.CreateForDirectory(receiptDir, key);

        var signedAt10 = new ReceiptSubmissionRequest
        {
            ReceiptId = "REC-PREC-1",
            TransactionRef = "TXN-1",
            IssuerDid = "did:tum:issuer",
            PayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            FiscalAmountThb = 10.00m,
            SignatureHex = string.Empty
        };
        string sig10 = service.ComputeSignatureHex(signedAt10);

        var alteredAmount = signedAt10 with
        {
            FiscalAmountThb = 10.004m,
            SignatureHex = sig10
        };

        await Assert.ThrowsAsync<CryptographicException>(() => service.RecordReceiptAsync(alteredAmount));

        // Recording with the matching signature for 10.004m succeeds and verifies.
        var validSub = alteredAmount with { SignatureHex = service.ComputeSignatureHex(alteredAmount) };
        var entry = await service.RecordReceiptAsync(validSub);
        var verifyOk = await service.VerifyReceiptAsync(new ReceiptVerificationRequest
        {
            ReceiptId = entry.ReceiptId,
            ExpectedPayloadHash = entry.PayloadHash
        });
        Assert.True(verifyOk.IsValid);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static void ResealAllAsUnkeyedV2(TumLogEntry[] entries)
    {
        var payloadMethod = typeof(TamperProofLogChain).GetMethod("TryHashPayloadV2", BindingFlags.NonPublic | BindingFlags.Static)!;
        var merkleMethod = typeof(TamperProofLogChain).GetMethod("ComputeMerkleNode", BindingFlags.NonPublic | BindingFlags.Static)!;

        string prevHash = new('0', 64);
        string merkleRoot = new('0', 64);
        foreach (var entry in entries)
        {
            entry.PreviousEntryHash = prevHash;
            entry.HashVersion = TamperProofLogChain.CurrentHashVersion;
            string payload = (string)payloadMethod.Invoke(null, new object[] { entry })!;
            entry.TamperProofHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();
            merkleRoot = (string)merkleMethod.Invoke(null, new object[] { merkleRoot, entry.TamperProofHash })!;
            entry.MerkleRoot = merkleRoot;
            prevHash = entry.TamperProofHash;
        }
    }
}
