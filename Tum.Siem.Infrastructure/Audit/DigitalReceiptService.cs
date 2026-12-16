// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Audit;

/// <summary>
/// Append-only disk-backed digital receipt ledger using HMAC-SHA256 signature verification
/// and SHA-256 hash chaining with binary Merkle root computation.
/// </summary>
public class DigitalReceiptService : IDigitalReceiptService
{
    public const string SupportedSignatureAlgorithm = "HMAC-SHA256";
    private const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";
    private const string LedgerFileName = "digital_receipts.jsonl";

    private readonly ConcurrentDictionary<string, ReceiptLedgerEntry> _ledger = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _orderedLeafHashes = new();
    private readonly object _chainLock = new();
    private readonly string _ledgerFilePath;
    private readonly byte[] _hmacKey;
    private readonly ILogger<DigitalReceiptService> _logger;

    private string _latestChainHash = GenesisHash;
    private string _merkleRoot = GenesisHash;
    private bool _persistedChainIntact = true;

    public DigitalReceiptService(
        IOptions<SiemServerOptions> options,
        IConfiguration? configuration = null,
        ILogger<DigitalReceiptService>? logger = null)
    {
        _logger = logger ?? NullLogger<DigitalReceiptService>.Instance;
        var siemOptions = options?.Value ?? new SiemServerOptions();

        string baseDir = Path.IsPathRooted(siemOptions.StorageDirectory)
            ? siemOptions.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, siemOptions.StorageDirectory);

        string receiptsDir = Path.Combine(baseDir, "receipts");
        Directory.CreateDirectory(receiptsDir);
        _ledgerFilePath = Path.Combine(receiptsDir, LedgerFileName);
        _hmacKey = ResolveHmacKey(configuration);

        LoadFromDisk();
    }

    private DigitalReceiptService(
        string storageDirectory,
        byte[]? hmacKey,
        ILogger<DigitalReceiptService>? logger)
    {
        if (string.IsNullOrWhiteSpace(storageDirectory))
        {
            throw new ArgumentException("Storage directory cannot be empty.", nameof(storageDirectory));
        }

        _logger = logger ?? NullLogger<DigitalReceiptService>.Instance;
        Directory.CreateDirectory(storageDirectory);
        _ledgerFilePath = Path.Combine(storageDirectory, LedgerFileName);
        _hmacKey = hmacKey is { Length: >= 32 }
            ? hmacKey.ToArray()
            : RandomNumberGenerator.GetBytes(32);

        LoadFromDisk();
    }

    /// <summary>
    /// Creates an isolated <see cref="DigitalReceiptService"/> instance backed by a specific directory and HMAC key.
    /// </summary>
    public static DigitalReceiptService CreateForDirectory(
        string storageDirectory,
        byte[]? hmacKey = null,
        ILogger<DigitalReceiptService>? logger = null)
        => new(storageDirectory, hmacKey, logger);

    private byte[] ResolveHmacKey(IConfiguration? configuration)
    {
        string? configured = configuration?["Receipts:HmacKey"];
        if (string.IsNullOrWhiteSpace(configured))
        {
            configured = Environment.GetEnvironmentVariable("TUM_RECEIPT_HMAC_KEY");
        }

        if (!string.IsNullOrWhiteSpace(configured))
        {
            return SHA256.HashData(Encoding.UTF8.GetBytes(configured));
        }

        _logger.LogWarning("No Receipts:HmacKey or TUM_RECEIPT_HMAC_KEY configured. Using ephemeral per-process CSPRNG HMAC key.");
        return RandomNumberGenerator.GetBytes(32);
    }

    private void LoadFromDisk()
    {
        lock (_chainLock)
        {
            if (!File.Exists(_ledgerFilePath))
            {
                return;
            }

            string expectedPreviousHash = GenesisHash;

            foreach (string line in File.ReadLines(_ledgerFilePath, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                ReceiptLedgerEntry? entry;
                try
                {
                    entry = AotJson.Deserialize<ReceiptLedgerEntry>(line);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Corrupted receipt ledger line encountered in {Path}. Marking chain compromised.", _ledgerFilePath);
                    _persistedChainIntact = false;
                    break;
                }

                if (entry == null)
                {
                    _persistedChainIntact = false;
                    break;
                }

                string expectedLeaf = ComputeLeafHash(entry.ReceiptId, entry.PayloadHash, entry.FiscalAmountThb, expectedPreviousHash);
                if (!string.Equals(entry.PreviousHash, expectedPreviousHash, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(entry.LeafHash, expectedLeaf, StringComparison.OrdinalIgnoreCase))
                {
                    _logger.LogError("Hash chain verification failed on startup at receipt {ReceiptId}.", entry.ReceiptId);
                    _persistedChainIntact = false;
                }

                _ledger[entry.ReceiptId] = entry;
                _orderedLeafHashes.Add(entry.LeafHash);
                expectedPreviousHash = entry.LeafHash;
                _latestChainHash = entry.LeafHash;
            }

            _merkleRoot = ComputeMerkleRoot(_orderedLeafHashes);
        }
    }

    public string ComputeSignatureHex(ReceiptSubmissionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return ComputeHmacHex(
            request.ReceiptId,
            request.TransactionRef,
            request.IssuerDid,
            request.PayloadHash,
            request.FiscalAmountThb);
    }

    public Task<ReceiptLedgerEntry> RecordReceiptAsync(ReceiptSubmissionRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ct.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(request.ReceiptId))
        {
            throw new ArgumentException("ReceiptId is required.", nameof(request));
        }

        if (!string.Equals(request.SignatureAlgorithm, SupportedSignatureAlgorithm, StringComparison.OrdinalIgnoreCase))
        {
            throw new NotSupportedException(
                $"Unsupported signature algorithm '{request.SignatureAlgorithm}'. Only '{SupportedSignatureAlgorithm}' is supported in this build.");
        }

        if (!VerifyHmacSignature(
                request.ReceiptId,
                request.TransactionRef,
                request.IssuerDid,
                request.PayloadHash,
                request.FiscalAmountThb,
                request.SignatureHex))
        {
            throw new CryptographicException("Receipt SignatureHex verification failed against HMAC-SHA256.");
        }

        lock (_chainLock)
        {
            if (!_persistedChainIntact)
            {
                throw new InvalidOperationException("Receipt ledger chain integrity is compromised on disk; failing closed.");
            }

            if (_ledger.ContainsKey(request.ReceiptId))
            {
                throw new InvalidOperationException($"Receipt '{request.ReceiptId}' already exists in the append-only ledger.");
            }

            var previousHash = _latestChainHash;
            var leafHash = ComputeLeafHash(request.ReceiptId, request.PayloadHash, request.FiscalAmountThb, previousHash);

            var entry = new ReceiptLedgerEntry
            {
                ReceiptId = request.ReceiptId,
                TransactionRef = request.TransactionRef,
                IssuerDid = request.IssuerDid,
                PayloadHash = request.PayloadHash,
                FiscalAmountThb = request.FiscalAmountThb,
                SignatureHex = request.SignatureHex.ToLowerInvariant(),
                SignatureAlgorithm = SupportedSignatureAlgorithm,
                PreviousHash = previousHash,
                LeafHash = leafHash,
                RecordedAt = DateTimeOffset.UtcNow
            };

            byte[] serializedLine = Encoding.UTF8.GetBytes(AotJson.Serialize(entry) + "\n");
            using (var fs = new FileStream(
                       _ledgerFilePath,
                       FileMode.Append,
                       FileAccess.Write,
                       FileShare.Read,
                       bufferSize: 4096,
                       options: FileOptions.WriteThrough))
            {
                fs.Write(serializedLine, 0, serializedLine.Length);
                fs.Flush(flushToDisk: true);
            }

            _ledger[request.ReceiptId] = entry;
            _orderedLeafHashes.Add(leafHash);
            _latestChainHash = leafHash;
            _merkleRoot = ComputeMerkleRoot(_orderedLeafHashes);

            return Task.FromResult(entry);
        }
    }

    public Task<ReceiptVerificationResponse> VerifyReceiptAsync(ReceiptVerificationRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ct.ThrowIfCancellationRequested();

        var sw = Stopwatch.StartNew();

        if (!_ledger.TryGetValue(request.ReceiptId, out var entry))
        {
            sw.Stop();
            return Task.FromResult(new ReceiptVerificationResponse
            {
                ReceiptId = request.ReceiptId,
                IsValid = false,
                IsMerkleChained = false,
                IsTamperProof = false,
                VerificationLatencyMs = sw.Elapsed.TotalMilliseconds,
                StatusMessage = "Receipt not found in durable audit ledger."
            });
        }

        string recomputedLeaf = ComputeLeafHash(entry.ReceiptId, request.ExpectedPayloadHash, entry.FiscalAmountThb, entry.PreviousHash);
        bool isPayloadMatch = string.Equals(entry.PayloadHash, request.ExpectedPayloadHash, StringComparison.OrdinalIgnoreCase);
        bool isLeafValid = string.Equals(recomputedLeaf, entry.LeafHash, StringComparison.OrdinalIgnoreCase);
        bool isAlgorithmSupported = string.Equals(entry.SignatureAlgorithm, SupportedSignatureAlgorithm, StringComparison.OrdinalIgnoreCase);
        bool isSignatureValid = isAlgorithmSupported && VerifyHmacSignature(
            entry.ReceiptId,
            entry.TransactionRef,
            entry.IssuerDid,
            request.ExpectedPayloadHash,
            entry.FiscalAmountThb,
            entry.SignatureHex);

        bool isTamperProof = _persistedChainIntact && isPayloadMatch && isLeafValid && isSignatureValid;

        string currentRoot;
        lock (_chainLock)
        {
            currentRoot = _merkleRoot;
        }

        sw.Stop();
        return Task.FromResult(new ReceiptVerificationResponse
        {
            ReceiptId = entry.ReceiptId,
            IsValid = isTamperProof,
            IsMerkleChained = _persistedChainIntact,
            IsTamperProof = isTamperProof,
            MerkleRootHash = currentRoot,
            AuditProofHex = entry.LeafHash,
            SignatureAlgorithm = entry.SignatureAlgorithm,
            VerificationLatencyMs = sw.Elapsed.TotalMilliseconds,
            StatusMessage = isTamperProof
                ? "Receipt verified authentic via HMAC-SHA256 signature and SHA-256 Merkle chain."
                : "Receipt verification failed: payload hash, HMAC-SHA256 signature, or ledger chain integrity mismatch."
        });
    }

    public Task<ReceiptLedgerEntry?> GetReceiptAsync(string receiptId, CancellationToken ct = default)
    {
        _ledger.TryGetValue(receiptId, out var entry);
        return Task.FromResult(entry);
    }

    public string GetCurrentMerkleRoot()
    {
        lock (_chainLock)
        {
            return _merkleRoot;
        }
    }

    public (string merkleRoot, int count) GetLedgerSnapshot()
    {
        lock (_chainLock)
        {
            return (_merkleRoot, _ledger.Count);
        }
    }

    public int GetLedgerCount()
    {
        return _ledger.Count;
    }

    private string ComputeHmacHex(string receiptId, string transactionRef, string issuerDid, string payloadHash, decimal amount)
    {
        byte[] canonical = EncodeCanonicalFields(
            "TUM-RECEIPT-HMAC-V2",
            receiptId,
            transactionRef,
            issuerDid,
            payloadHash,
            FormatExactAmount(amount));
        using var hmac = new HMACSHA256(_hmacKey);
        byte[] tag = hmac.ComputeHash(canonical);
        return Convert.ToHexString(tag).ToLowerInvariant();
    }

    private bool VerifyHmacSignature(
        string receiptId,
        string transactionRef,
        string issuerDid,
        string payloadHash,
        decimal amount,
        string? signatureHex)
    {
        if (string.IsNullOrWhiteSpace(signatureHex))
        {
            return false;
        }

        byte[] submittedBytes;
        try
        {
            submittedBytes = Convert.FromHexString(signatureHex.Trim());
        }
        catch (FormatException)
        {
            return false;
        }

        byte[] canonical = EncodeCanonicalFields(
            "TUM-RECEIPT-HMAC-V2",
            receiptId,
            transactionRef,
            issuerDid,
            payloadHash,
            FormatExactAmount(amount));
        using var hmac = new HMACSHA256(_hmacKey);
        byte[] expectedBytes = hmac.ComputeHash(canonical);

        return submittedBytes.Length == expectedBytes.Length &&
               CryptographicOperations.FixedTimeEquals(submittedBytes, expectedBytes);
    }

    private static string ComputeLeafHash(string receiptId, string payloadHash, decimal amount, string previousHash)
    {
        byte[] raw = EncodeCanonicalFields(
            "TUM-RECEIPT-LEAF-V2",
            receiptId,
            payloadHash,
            FormatExactAmount(amount),
            previousHash);
        byte[] hashBytes = SHA256.HashData(raw);
        return Convert.ToHexString(hashBytes).ToLowerInvariant();
    }

    private static string FormatExactAmount(decimal amount)
        => amount.ToString("0.############################", CultureInfo.InvariantCulture);

    private static byte[] EncodeCanonicalFields(string domainTag, params string[] fields)
    {
        int totalBytes = 4 + Encoding.UTF8.GetByteCount(domainTag);
        foreach (string field in fields)
        {
            totalBytes += 4 + Encoding.UTF8.GetByteCount(field);
        }

        byte[] buffer = new byte[totalBytes];
        int offset = 0;

        WriteLengthPrefixed(buffer, ref offset, domainTag);
        foreach (string field in fields)
        {
            WriteLengthPrefixed(buffer, ref offset, field);
        }

        return buffer;
    }

    private static void WriteLengthPrefixed(byte[] buffer, ref int offset, string value)
    {
        int byteCount = Encoding.UTF8.GetByteCount(value);
        BinaryPrimitives.WriteInt32BigEndian(buffer.AsSpan(offset, 4), byteCount);
        offset += 4;
        Encoding.UTF8.GetBytes(value, buffer.AsSpan(offset, byteCount));
        offset += byteCount;
    }

    private static string ComputeMerkleRoot(List<string> leaves)
    {
        if (leaves.Count == 0)
        {
            return GenesisHash;
        }

        var level = new List<string>(leaves);
        while (level.Count > 1)
        {
            var next = new List<string>((level.Count + 1) / 2);
            for (int i = 0; i < level.Count; i += 2)
            {
                string left = level[i];
                string right = (i + 1 < level.Count) ? level[i + 1] : left;
                byte[] combined = SHA256.HashData(Encoding.UTF8.GetBytes($"{left}:{right}"));
                next.Add(Convert.ToHexString(combined).ToLowerInvariant());
            }
            level = next;
        }

        return level[0];
    }
}
