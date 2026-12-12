// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Security.Cryptography;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Server.Cli;

/// <summary>
/// Offline ledger maintenance and disaster-recovery CLI, run instead of the web host:
/// <list type="bullet">
/// <item><c>dotnet Tum.Siem.Server.dll ledger scrub-raw-pii --storage &lt;dir&gt; (--backup &lt;dir&gt; | --dry-run)</c></item>
/// <item><c>dotnet Tum.Siem.Server.dll ledger archive --storage &lt;dir&gt; --archive &lt;dir&gt; [--after-days &lt;N&gt;] [--tenant &lt;id&gt;] [--include-archived] [--bundle-unsealed-tail] [--key-path &lt;file&gt;]</c></item>
/// <item><c>dotnet Tum.Siem.Server.dll ledger dr-drill --archive &lt;bundle-dir&gt; --restore &lt;empty-dir&gt; [--report &lt;file&gt;] [--key-path &lt;file&gt;]</c></item>
/// </list>
/// Exit codes: 0 success / drill passed, 1 failure / drill failed, 2 usage error.
/// </summary>
public static class LedgerCommand
{
    public const string Name = "ledger";

    private const string Usage = """
        Usage:
          ledger scrub-raw-pii --storage <ledger-dir> --backup <empty-dir>
          ledger scrub-raw-pii --storage <ledger-dir> --dry-run
          ledger archive --storage <ledger-dir> --archive <archive-dir> [--after-days <N>] [--tenant <id>] [--include-archived] [--bundle-unsealed-tail] [--key-path <p8-file>]
          ledger dr-drill --archive <archive-bundle-dir> --restore <empty-dir> [--report <report.json>] [--key-path <p8-file>] [--require-signature]

        Commands:
          scrub-raw-pii  Removes legacy RawSnippet fields from existing tumlog_*.jsonl files (STOP THE SERVER first).
          archive        Copies aged, sealed ledger segments and writes an atomic manifest to <archive-dir>. Never moves or deletes live segments.
          dr-drill       Restores an archive bundle into an isolated <empty-dir>, verifies file SHA-256 hashes, Merkle chain, and sequence continuity, and writes a signed-off JSON report. Exits non-zero on any failure.

        If the ledger is HMAC-keyed (v3), set the same key the server uses in the Siem__Ledger__HmacKey
        environment variable (base64); it is not accepted on the command line.
        """;

    public const string HmacKeyVariable = "Siem__Ledger__HmacKey";

    /// <param name="args">The subcommand and its options.</param>
    /// <param name="stdout">Receives success output.</param>
    /// <param name="stderr">Receives errors and failed-run output.</param>
    /// <param name="cancellationToken">Cancels the command.</param>
    /// <param name="environment">
    /// Looks up an environment variable by name; defaults to the process environment. Callers that must not depend on
    /// the ambient process environment (tests) supply their own.
    /// </param>
    public static async Task<int> RunAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken = default,
        Func<string, string?>? environment = null)
    {
        environment ??= Environment.GetEnvironmentVariable;
        if (args.Length == 0)
        {
            await stderr.WriteLineAsync(Usage);
            return 2;
        }

        return args[0] switch
        {
            "scrub-raw-pii" => await RunScrubRawPiiAsync(args[1..], stdout, stderr, environment, cancellationToken),
            "archive" => await RunArchiveAsync(args[1..], stdout, stderr, environment, cancellationToken),
            "dr-drill" => await RunDrDrillAsync(args[1..], stdout, stderr, environment, cancellationToken),
            _ => await UsageErrorAsync($"Unknown ledger subcommand '{args[0]}'.", stderr)
        };
    }

    private static async Task<int> RunScrubRawPiiAsync(string[] args, TextWriter stdout, TextWriter stderr, Func<string, string?> environment, CancellationToken cancellationToken)
    {
        string? storage = null;
        string? backup = null;
        bool dryRun = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--storage" when i + 1 < args.Length:
                    storage = args[++i];
                    break;
                case "--backup" when i + 1 < args.Length:
                    backup = args[++i];
                    break;
                case "--dry-run":
                    dryRun = true;
                    break;
                default:
                    return await UsageErrorAsync($"Unknown or incomplete argument '{args[i]}'.", stderr);
            }
        }

        bool hasBackup = backup != null;
        if (storage == null || hasBackup == dryRun) // exactly one of --backup / --dry-run
        {
            return await UsageErrorAsync("Specify --storage and exactly one of --backup or --dry-run.", stderr);
        }

        if (!TryReadHmacKey(stderr, environment, out byte[]? hmacKey))
        {
            return 2;
        }

        LedgerScrubResult result;
        try
        {
            result = await new LedgerPiiScrubber(storage, hmacKey: hmacKey).ScrubAsync(backup, dryRun, cancellationToken);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            await stderr.WriteLineAsync(ex.Message);
            return 1;
        }

        var output = result.Succeeded ? stdout : stderr;
        await output.WriteLineAsync(result.Message);
        await output.WriteLineAsync($"files scanned: {result.FilesScanned}, files changed: {result.FilesChanged}, lines changed: {result.LinesChanged}");
        if (result.RemovedCheckpoints.Count > 0)
        {
            await output.WriteLineAsync($"replication checkpoints reset (columnar stores will re-sync): {string.Join(", ", result.RemovedCheckpoints)}");
        }

        return result.Succeeded ? 0 : 1;
    }

    private static async Task<int> RunArchiveAsync(string[] args, TextWriter stdout, TextWriter stderr, Func<string, string?> environment, CancellationToken cancellationToken)
    {
        string? storage = null;
        string? archiveDir = null;
        int afterDays = 30;
        string tenantId = "default";
        bool includeArchived = false;
        bool bundleUnsealedTail = false;
        string? keyPath = null;

        if (FindOptionWithoutValue(args, "--storage", "--archive", "--after-days", "--tenant", "--key-path") is { } bare)
        {
            return await UsageErrorAsync($"{bare} requires a value.", stderr);
        }

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--storage" when i + 1 < args.Length:
                    storage = args[++i];
                    break;
                case "--archive" when i + 1 < args.Length:
                    archiveDir = args[++i];
                    break;
                case "--after-days" when i + 1 < args.Length:
                    if (!int.TryParse(args[++i], NumberStyles.Integer, CultureInfo.InvariantCulture, out afterDays) || afterDays < 0 || afterDays > 36500)
                    {
                        return await UsageErrorAsync("--after-days must be an integer between 0 and 36500.", stderr);
                    }
                    break;
                case "--tenant" when i + 1 < args.Length:
                    // Normalized once, here: the archiver stamps this id into the manifest and the target compares against it,
                    // so a padded id would make a retry reject the very bundle the previous run wrote.
                    tenantId = args[++i].Trim();
                    if (tenantId.Length == 0)
                    {
                        return await UsageErrorAsync("--tenant must not be empty.", stderr);
                    }

                    break;
                case "--include-archived":
                    includeArchived = true;
                    break;
                case "--bundle-unsealed-tail":
                    bundleUnsealedTail = true;
                    break;
                case "--key-path" when i + 1 < args.Length:
                    keyPath = args[++i];
                    break;
                default:
                    return await UsageErrorAsync($"Unknown or incomplete argument '{args[i]}'.", stderr);
            }
        }

        if (string.IsNullOrWhiteSpace(storage) || string.IsNullOrWhiteSpace(archiveDir))
        {
            return await UsageErrorAsync("Specify both --storage and --archive.", stderr);
        }

        if (!TryReadHmacKey(stderr, environment, out byte[]? hmacKey))
        {
            return 2;
        }

        ECDsa? signingKey = null;
        try
        {
            Func<byte[], WormArtifactSignature>? signer = null;
            if (!string.IsNullOrWhiteSpace(keyPath))
            {
                if (!TryLoadSigningKey(keyPath, stderr, out signingKey, out signer))
                {
                    return 1;
                }
            }

            // Only the archive root itself may be created: its parent must already exist, so a retry re-commits the
            // root's entry in a directory this run did not create (nested new directories could leave an unflushed
            // ancestor that no retry would revisit).
            string fullArchiveDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(archiveDir));
            string? archiveParent = Path.GetDirectoryName(fullArchiveDir);
            if (!Directory.Exists(fullArchiveDir) && (string.IsNullOrEmpty(archiveParent) || !Directory.Exists(archiveParent)))
            {
                await stderr.WriteLineAsync("The parent of --archive must already exist; create it first so every new directory entry can be made durable on retry.");
                return 2;
            }

            var target = new DirectoryWormArchiveTarget(archiveDir, hmacKey: hmacKey, tenantId: tenantId);
            var archiver = new WormColdArchiver(storage, target, hmacKey: hmacKey, tenantId: tenantId, signManifest: signer);
            var result = await archiver.ArchiveEligibleSegmentsAsync(
                afterDays,
                includeAlreadyArchived: includeArchived,
                cancellationToken: cancellationToken,
                bundleUnsealedTail: bundleUnsealedTail);

            var output = result.Succeeded ? stdout : stderr;
            await output.WriteLineAsync(result.Message);
            await output.WriteLineAsync(
                $"archiveId: {result.ArchiveId}, segments: {result.ArchivedSegmentCount}, records: {result.TotalRecordCount}, bytes: {result.TotalBytesCopied}");
            if (!string.IsNullOrWhiteSpace(result.ManifestPath))
            {
                await output.WriteLineAsync($"manifest: {result.ManifestPath}");
            }

            return result.Succeeded ? 0 : 1;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            await stderr.WriteLineAsync(ex.Message);
            return 1;
        }
        finally
        {
            signingKey?.Dispose();
        }
    }

    private static async Task<int> RunDrDrillAsync(string[] args, TextWriter stdout, TextWriter stderr, Func<string, string?> environment, CancellationToken cancellationToken)
    {
        string? archiveBundleDir = null;
        string? restoreDir = null;
        string? reportPath = null;
        string? keyPath = null;
        bool requireSignature = false;

        if (FindOptionWithoutValue(args, "--archive", "--restore", "--report", "--key-path") is { } bare)
        {
            return await UsageErrorAsync($"{bare} requires a value.", stderr);
        }

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--archive" when i + 1 < args.Length:
                    archiveBundleDir = args[++i];
                    break;
                case "--restore" when i + 1 < args.Length:
                    restoreDir = args[++i];
                    break;
                case "--report" when i + 1 < args.Length:
                    reportPath = args[++i];
                    break;
                case "--key-path" when i + 1 < args.Length:
                    keyPath = args[++i];
                    break;
                case "--require-signature":
                    requireSignature = true;
                    break;
                default:
                    return await UsageErrorAsync($"Unknown or incomplete argument '{args[i]}'.", stderr);
            }
        }

        if (string.IsNullOrWhiteSpace(archiveBundleDir) || string.IsNullOrWhiteSpace(restoreDir))
        {
            return await UsageErrorAsync("Specify both --archive and --restore.", stderr);
        }

        if (!TryReadHmacKey(stderr, environment, out byte[]? hmacKey))
        {
            return 2;
        }

        ECDsa? signingKey = null;
        try
        {
            Func<byte[], WormArtifactSignature>? signer = null;
            byte[][]? trustedKeys = null;
            if (!string.IsNullOrWhiteSpace(keyPath))
            {
                if (!TryLoadSigningKey(keyPath, stderr, out signingKey, out signer))
                {
                    return 1;
                }

                trustedKeys = [signingKey!.ExportSubjectPublicKeyInfo()];
            }

            var runner = new WormDrDrillRunner(
                hmacKey: hmacKey,
                signReport: signer,
                trustedPublicKeysSpki: trustedKeys,
                requireTrustedManifestSignature: requireSignature);
            var report = await runner.RunDrillAsync(archiveBundleDir, restoreDir, reportPath, cancellationToken: cancellationToken);

            var output = report.Passed ? stdout : stderr;
            await output.WriteLineAsync(report.Summary);
            await output.WriteLineAsync(
                $"drillId: {report.DrillId}, archiveId: {report.ArchiveId}, passed: {report.Passed}, status: {report.VerificationStatus}, segments: {report.VerifiedSegmentCount}/{report.ExpectedSegmentCount}, records: {report.VerifiedRecordCount}/{report.ExpectedRecordCount}, missing: {report.MissingSegmentCount}, tampered: {report.TamperedCount}, gaps: {report.GapCount}");
            await output.WriteLineAsync($"reportSha256: {report.ReportSha256}");

            foreach (var finding in report.Findings)
            {
                string location = finding.FileName ?? "-";
                if (finding.ByteOffset.HasValue)
                {
                    location += $"@{finding.ByteOffset.Value}";
                }

                await stderr.WriteLineAsync($"  [{finding.Code}] ({location}) {finding.Message}");
            }

            return report.Passed ? 0 : 1;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            await stderr.WriteLineAsync(ex.Message);
            return 1;
        }
        finally
        {
            signingKey?.Dispose();
        }
    }

    /// <summary>The first value-taking option followed by nothing, a blank, or another option.</summary>
    private static string? FindOptionWithoutValue(string[] args, params string[] valueOptions)
    {
        for (int i = 0; i < args.Length; i++)
        {
            if (!valueOptions.Contains(args[i], StringComparer.Ordinal))
            {
                continue;
            }

            if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) || args[i + 1].StartsWith("--", StringComparison.Ordinal))
            {
                return args[i];
            }

            i++;
        }

        return null;
    }

    private static bool TryReadHmacKey(TextWriter stderr, Func<string, string?> environment, out byte[]? hmacKey)
    {
        hmacKey = null;
        string? encodedKey = environment(HmacKeyVariable);
        if (string.IsNullOrWhiteSpace(encodedKey))
        {
            return true;
        }

        try
        {
            hmacKey = Convert.FromBase64String(encodedKey);
            return true;
        }
        catch (FormatException)
        {
            stderr.WriteLine($"{HmacKeyVariable} must be base64.");
            return false;
        }
    }

    private static bool TryLoadSigningKey(
        string keyPath,
        TextWriter stderr,
        out ECDsa? key,
        out Func<byte[], WormArtifactSignature>? signer)
    {
        key = null;
        signer = null;
        if (!File.Exists(keyPath))
        {
            stderr.WriteLine($"Signing key file '{keyPath}' does not exist.");
            return false;
        }

        try
        {
            var ecdsa = ECDsa.Create();
            ecdsa.ImportPkcs8PrivateKey(File.ReadAllBytes(keyPath), out _);
            var curve = ecdsa.ExportParameters(false).Curve;
            if (!curve.IsNamed || (curve.Oid.Value != "1.2.840.10045.3.1.7" && curve.Oid.FriendlyName is not ("nistP256" or "ECDSA_P256")))
            {
                ecdsa.Dispose();
                stderr.WriteLine($"Signing key '{keyPath}' must be a NIST P-256 ECDSA key.");
                return false;
            }

            byte[] spki = ecdsa.ExportSubjectPublicKeyInfo();
            string keyId = Convert.ToHexString(SHA256.HashData(spki))[..16].ToLowerInvariant();
            string spkiBase64 = Convert.ToBase64String(spki);

            key = ecdsa;
            signer = payload => new WormArtifactSignature(
                keyId,
                "ECDSA-P256-SHA256",
                spkiBase64,
                Convert.ToBase64String(ecdsa.SignData(payload, HashAlgorithmName.SHA256)));
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
        {
            stderr.WriteLine($"Failed to load signing key '{keyPath}': {ex.Message}");
            return false;
        }
    }

    private static async Task<int> UsageErrorAsync(string message, TextWriter stderr)
    {
        await stderr.WriteLineAsync($"{message}{Environment.NewLine}{Usage}");
        return 2;
    }
}
