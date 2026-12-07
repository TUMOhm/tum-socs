// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;

namespace Tum.Siem.Infrastructure.Security;

/// <summary>
/// AES-256-GCM encryption for credentials stored at rest (AI provider API keys in Postgres or on disk).
/// Stored form: <c>v1:</c> + base64(nonce[12] | tag[16] | ciphertext). The purpose string is bound as associated
/// data, so a value cannot be moved to another field. Values without the prefix are legacy plaintext.
/// </summary>
public sealed class SecretProtector
{
    public const string Prefix = "v1:";
    public const string KeyEnvironmentVariable = "TUM_AI_KEY_ENCRYPTION_KEY";
    public const string KeyConfigKey = "Siem:Ai:KeyEncryptionKey";
    public const string KeyFileName = "ai_key_encryption.key";

    private readonly byte[] _key;

    public SecretProtector(byte[] key)
    {
        if (key is not { Length: 32 })
        {
            throw new ArgumentException("The secret encryption key must be exactly 32 bytes (AES-256).", nameof(key));
        }

        _key = key.ToArray();
    }

    /// <summary>
    /// Key from <c>TUM_AI_KEY_ENCRYPTION_KEY</c> / <c>Siem:Ai:KeyEncryptionKey</c> (base64, 32 bytes). Without one, a
    /// random key is generated once into <c>ai_key_encryption.key</c> (owner-only) in the appliance storage directory:
    /// a Postgres dump or backup then never holds both the ciphertext and its key.
    /// </summary>
    public static SecretProtector Create(IConfiguration configuration, string storageDirectory)
    {
        // An empty variable (compose passes TUM_AI_KEY_ENCRYPTION_KEY="" by default) counts as unset.
        string? configured = NonEmpty(configuration[KeyEnvironmentVariable]) ?? NonEmpty(configuration[KeyConfigKey]);
        if (!string.IsNullOrWhiteSpace(configured))
        {
            byte[] key;
            try
            {
                key = Convert.FromBase64String(configured.Trim());
            }
            catch (FormatException ex)
            {
                throw new InvalidOperationException($"{KeyEnvironmentVariable} must be base64 of exactly 32 bytes.", ex);
            }

            return new SecretProtector(key);
        }

        Directory.CreateDirectory(storageDirectory);
        string path = Path.Combine(storageDirectory, KeyFileName);
        if (!File.Exists(path))
        {
            // Owner-only from creation (umask can only remove bits), fully written and fsynced under a temporary
            // name, then published without overwrite: no window where the key is readable, never a partial key.
            string temp = $"{path}.{Guid.NewGuid():N}.tmp";
            try
            {
                var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
                if (!OperatingSystem.IsWindows())
                {
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }

                using (var fs = new FileStream(temp, options))
                {
                    fs.Write(RandomNumberGenerator.GetBytes(32));
                    fs.Flush(flushToDisk: true);
                }

                File.Move(temp, path, overwrite: false);
            }
            catch (IOException) when (File.Exists(path))
            {
                // Another process published its key first: use theirs.
            }
            finally
            {
                if (File.Exists(temp))
                {
                    try { File.Delete(temp); } catch { }
                }
            }
        }

        return new SecretProtector(File.ReadAllBytes(path));
    }

    private static string? NonEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    public string Protect(string plaintext, string purpose)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] data = Encoding.UTF8.GetBytes(plaintext);
        byte[] cipher = new byte[data.Length];
        byte[] tag = new byte[16];
        using (var aes = new AesGcm(_key, tag.Length))
        {
            aes.Encrypt(nonce, data, cipher, tag, Encoding.UTF8.GetBytes(purpose));
        }

        return Prefix + Convert.ToBase64String([.. nonce, .. tag, .. cipher]);
    }

    public static bool IsProtected(string? stored) => stored != null && stored.StartsWith(Prefix, StringComparison.Ordinal);

    /// <summary>Decrypts a <c>v1:</c> value. False when it is malformed, was encrypted under another key, or was altered.</summary>
    public bool TryUnprotect(string stored, string purpose, out string? plaintext)
    {
        plaintext = null;
        if (!IsProtected(stored))
        {
            return false;
        }

        try
        {
            byte[] blob = Convert.FromBase64String(stored[Prefix.Length..]);
            if (blob.Length < 28)
            {
                return false;
            }

            byte[] data = new byte[blob.Length - 28];
            using var aes = new AesGcm(_key, 16);
            aes.Decrypt(blob.AsSpan(0, 12), blob.AsSpan(28), blob.AsSpan(12, 16), data, Encoding.UTF8.GetBytes(purpose));
            plaintext = Encoding.UTF8.GetString(data);
            return true;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return false;
        }
    }
}
