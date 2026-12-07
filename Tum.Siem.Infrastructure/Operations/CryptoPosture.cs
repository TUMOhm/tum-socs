// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Win32;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Cryptographic posture for compliance evidence: whether the OS runs its crypto in FIPS mode (the .NET primitives
/// delegate to the OS: CNG on Windows, OpenSSL on Linux) and which primitives protect the evidence. All of them
/// (SHA-256, HMAC-SHA256, AES-256-GCM, RS256) are FIPS 140-approved algorithms; FIPS validation of the module itself
/// comes from the OS provider running in FIPS mode.
/// ponytail: HSM key custody (PKCS#11) is not integrated; keys come from configuration or the environment.
/// </summary>
public static class CryptoPosture
{
    public const string Algorithms = "SHA-256 / HMAC-SHA256 (WORM ledger), AES-256-GCM (stored provider keys), RS256 (OIDC tokens)";

    /// <summary>True/false when the OS reports its FIPS mode; null when it can't be determined here.</summary>
    public static bool? OsFipsModeEnabled(Func<string, string?>? readFile = null)
    {
        try
        {
            if (OperatingSystem.IsLinux())
            {
                string? flag = (readFile ?? (p => File.Exists(p) ? File.ReadAllText(p) : null))("/proc/sys/crypto/fips_enabled");
                return flag == null ? null : flag.Trim() == "1";
            }

            if (OperatingSystem.IsWindows())
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy");
                return key?.GetValue("Enabled") is int enabled ? enabled == 1 : false;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
        }

        return null;
    }
}
