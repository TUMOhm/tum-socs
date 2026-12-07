// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Trust.Security.Core.Interfaces.Logging;

namespace Tum.Siem.Infrastructure.Audit;

/// <summary>
/// ECDSA P-256 key kept in a PKCS#8 file (created on first start, owner-only permissions on Unix).
/// ponytail: software custody; the file is as safe as the host. An HSM / PKCS#11 / KMS custodian implements
/// IKeyCustody the same way and replaces this registration.
/// </summary>
public sealed partial class SoftwareKeyCustody : IKeyCustody, IDisposable
{
    private readonly ECDsa _key;

    public SoftwareKeyCustody(string keyPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyPath);
        _key = ECDsa.Create();
        if (File.Exists(keyPath))
        {
            _key.ImportPkcs8PrivateKey(File.ReadAllBytes(keyPath), out _);
            if (!IsNistP256(_key))
            {
                throw new CryptographicException($"{keyPath} is not a NIST P-256 key.");
            }
        }
        else
        {
            _key.GenerateKey(ECCurve.NamedCurves.nistP256);
            PublishNewKey(keyPath, _key.ExportPkcs8PrivateKey());
            // Another process may have published first: use whatever key is now at the path.
            _key.ImportPkcs8PrivateKey(File.ReadAllBytes(keyPath), out _);
        }

        PublicKeySpki = _key.ExportSubjectPublicKeyInfo();
        KeyId = Convert.ToHexString(SHA256.HashData(PublicKeySpki))[..16].ToLowerInvariant();
    }

    public string KeyId { get; }
    public string Algorithm => "ECDSA-P256-SHA256";
    public string Backend => "software-file";
    public byte[] PublicKeySpki { get; }

    public byte[] Sign(byte[] data) => _key.SignData(data, HashAlgorithmName.SHA256);

    public bool Verify(byte[] data, byte[] signature) => _key.VerifyData(data, signature, HashAlgorithmName.SHA256);

    public void Dispose() => _key.Dispose();

    /// <summary>The named curve itself, not just its size (brainpoolP256r1 is 256-bit too).</summary>
    private static bool IsNistP256(ECDsa key)
    {
        var curve = key.ExportParameters(false).Curve;
        return curve.IsNamed && (curve.Oid.Value == "1.2.840.10045.3.1.7" || curve.Oid.FriendlyName is "nistP256" or "ECDSA_P256");
    }

    /// <summary>
    /// Writes the key to an owner-only temp file, flushes it, then moves it into place without replacing an existing
    /// key: a crash never leaves an empty or partial key at the path.
    /// </summary>
    private static void PublishNewKey(string keyPath, byte[] pkcs8)
    {
        string dir = Path.GetDirectoryName(Path.GetFullPath(keyPath))!;
        bool createdDir = !Directory.Exists(dir);
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(dir);
        }
        else
        {
            Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        string temp = keyPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            // Owner-only from creation: no window in which another user could open the file.
            var create = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows())
            {
                create.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var file = new FileStream(temp, create))
            {
                file.Write(pkcs8);
                file.Flush(true);
            }

            try
            {
                File.Move(temp, keyPath, overwrite: false);
            }
            catch (IOException) when (File.Exists(keyPath))
            {
                // Lost the race to another process: keep its key.
            }

            // Make the rename (and a just-created key directory) durable: otherwise a power cut can lose the key path
            // and the next start would mint a new key that no earlier checkpoint verifies against.
            SyncDirectory(dir);
            if (createdDir)
            {
                SyncDirectory(Path.GetDirectoryName(dir)!);
            }
        }
        finally
        {
            File.Delete(temp);
        }
    }

    /// <summary>fsync on the directory itself (POSIX). Windows NTFS journals the rename, so there is nothing to do.</summary>
    private static void SyncDirectory(string dir)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        int fd = PosixOpen(dir, 0 /* O_RDONLY */);
        if (fd < 0)
        {
            throw new IOException($"Cannot open {dir} to sync it (errno {Marshal.GetLastPInvokeError()}).");
        }

        try
        {
            if (PosixFsync(fd) != 0)
            {
                throw new IOException($"fsync of {dir} failed (errno {Marshal.GetLastPInvokeError()}).");
            }
        }
        finally
        {
            _ = PosixClose(fd);
        }
    }

    [LibraryImport("libc", EntryPoint = "open", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int PosixOpen(string path, int flags);

    [LibraryImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static partial int PosixFsync(int fd);

    [LibraryImport("libc", EntryPoint = "close")]
    private static partial int PosixClose(int fd);
}

/// <summary>Reads the ledger head (verifying the chain) and signs it with the custody key.</summary>
public sealed class LedgerCheckpointService : ILedgerCheckpointService
{
    private readonly ITamperProofLogStorage _ledger;
    private readonly IKeyCustody _custody;
    private readonly TimeProvider _time;

    public LedgerCheckpointService(ITamperProofLogStorage ledger, IKeyCustody custody, TimeProvider? timeProvider = null)
    {
        _ledger = ledger ?? throw new ArgumentNullException(nameof(ledger));
        _custody = custody ?? throw new ArgumentNullException(nameof(custody));
        _time = timeProvider ?? TimeProvider.System;
    }

    public async Task<SignedLedgerCheckpoint> CreateAsync(CancellationToken cancellationToken = default)
    {
        var snapshot = await _ledger.VerifyChainWithRecentEntriesAsync(1, cancellationToken).ConfigureAwait(false);
        var head = snapshot.RecentEntries.Count == 0 ? null : snapshot.RecentEntries[^1];
        var unsigned = new SignedLedgerCheckpoint
        {
            TotalEntryCount = snapshot.TotalEntryCount ?? (head == null ? 0 : null),
            LatestEntryHash = head?.TamperProofHash ?? string.Empty,
            LatestMerkleRoot = head?.MerkleRoot ?? string.Empty,
            LatestEntryUtc = head?.TimestampUtc,
            ChainIntact = snapshot.ChainIntact,
            SignedAtUtc = _time.GetUtcNow(),
            KeyId = _custody.KeyId,
            Algorithm = _custody.Algorithm,
            KeyBackend = _custody.Backend,
            PublicKeySpkiBase64 = Convert.ToBase64String(_custody.PublicKeySpki)
        };

        return unsigned with { SignatureBase64 = Convert.ToBase64String(_custody.Sign(Encoding.UTF8.GetBytes(unsigned.CanonicalPayload()))) };
    }

    public bool Verify(SignedLedgerCheckpoint checkpoint)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        if (checkpoint.KeyId != _custody.KeyId || checkpoint.Algorithm != _custody.Algorithm)
        {
            return false;
        }

        try
        {
            return _custody.Verify(Encoding.UTF8.GetBytes(checkpoint.CanonicalPayload()), Convert.FromBase64String(checkpoint.SignatureBase64));
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
