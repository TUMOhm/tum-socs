// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>Outcome of a scrub run.</summary>
    public sealed record LedgerScrubResult(
        bool Succeeded,
        bool DryRun,
        int FilesScanned,
        int FilesChanged,
        int LinesChanged,
        IReadOnlyList<string> RemovedCheckpoints,
        string Message);

    /// <summary>
    /// One-off remediation for ledgers written before unmasked PII stopped being persisted: removes the
    /// legacy <c>RawSnippet</c> property (unmasked detected values) from <c>RedactedDetails</c> and
    /// <c>OutboundLeaks</c> in existing <c>tumlog_*.jsonl</c> files.
    /// <para>
    /// <c>RawSnippet</c> was never part of the entry hash, so the chain verifies identically afterwards.
    /// The run is fail-safe: it refuses to touch a ledger whose chain is already broken (it may be evidence),
    /// backs up every file it rewrites, rewrites only affected lines, re-verifies, and restores the backups
    /// automatically if verification fails. Run it only while the server is stopped.
    /// </para>
    /// </summary>
    public sealed class LedgerPiiScrubber
    {
        private const string LegacyProperty = "\"RawSnippet\"";
        private const string LedgerFilePattern = "tumlog_*.jsonl";

        private readonly string _storageDirectory;
        private readonly Func<string, CancellationToken, Task<bool>> _verifyChain;
        private readonly byte[]? _hmacKey;

        /// <param name="storageDirectory">Ledger directory (contains <c>tumlog_*.jsonl</c>).</param>
        /// <param name="verifyChain">Chain verification; defaults to <see cref="TamperProofLogChain.VerifyChainIntegrityAsync"/>.</param>
        /// <param name="hmacKey">Ledger HMAC key for the default verifier (required when the ledger has v3 entries).</param>
        public LedgerPiiScrubber(string storageDirectory, Func<string, CancellationToken, Task<bool>>? verifyChain = null, byte[]? hmacKey = null)
        {
            _hmacKey = hmacKey;
            _storageDirectory = Path.GetFullPath(storageDirectory ?? throw new ArgumentNullException(nameof(storageDirectory)));
            _verifyChain = verifyChain ?? DefaultVerifyAsync;
        }

        public async Task<LedgerScrubResult> ScrubAsync(string? backupDirectory, bool dryRun, CancellationToken cancellationToken = default)
        {
            if (!Directory.Exists(_storageDirectory))
            {
                return Fail(dryRun, $"Ledger directory '{_storageDirectory}' does not exist.");
            }

            string? backup = null;
            if (!dryRun)
            {
                if (string.IsNullOrWhiteSpace(backupDirectory))
                {
                    return Fail(dryRun, "A backup directory is required (or use a dry run).");
                }

                backup = Path.GetFullPath(backupDirectory);
                if (IsSameOrInside(backup, _storageDirectory))
                {
                    return Fail(dryRun, "The backup directory must be outside the ledger directory.");
                }

                if (Directory.Exists(backup) && Directory.EnumerateFileSystemEntries(backup).Any())
                {
                    return Fail(dryRun, $"Backup directory '{backup}' is not empty; refusing to overwrite an earlier backup.");
                }
            }

            var files = LedgerFileOrder.Sort(Directory.GetFiles(_storageDirectory, LedgerFilePattern));

            if (!await _verifyChain(_storageDirectory, cancellationToken).ConfigureAwait(false))
            {
                return Fail(dryRun, "Chain verification failed BEFORE scrubbing; no files were changed. " +
                    "Investigate the ledger first: a broken chain may be evidence of tampering.", files.Count);
            }

            // Plan: capture baseline length BEFORE reading each file so appends during planning are detected.
            var plan = new List<(string Path, long LengthBefore, string Content, int Lines)>();
            int totalLines = 0;
            foreach (string file in files)
            {
                var (lengthBefore, content, changed) = await RewriteFileAsync(file, cancellationToken).ConfigureAwait(false);
                if (changed > 0)
                {
                    plan.Add((file, lengthBefore, content, changed));
                    totalLines += changed;
                }
            }

            if (dryRun || plan.Count == 0)
            {
                string summary = plan.Count == 0
                    ? "No legacy RawSnippet values found; nothing to scrub."
                    : $"Dry run: would scrub {totalLines} line(s) in {plan.Count} file(s). No files were changed.";
                return new LedgerScrubResult(true, dryRun, files.Count, dryRun ? plan.Count : 0, dryRun ? totalLines : 0,
                    Array.Empty<string>(), summary);
            }

            Directory.CreateDirectory(backup!);
            var replaced = new List<string>();
            var removedCheckpoints = new List<string>();
            try
            {
                foreach (var (path, lengthBefore, content, _) in plan)
                {
                    if (new FileInfo(path).Length != lengthBefore)
                    {
                        throw new InvalidOperationException($"'{Path.GetFileName(path)}' changed during the scrub. Stop the server and retry.");
                    }

                    File.Copy(path, Path.Combine(backup!, Path.GetFileName(path)), overwrite: false);

                    string temp = path + ".scrub.tmp";
                    try
                    {
                        await WriteDurablyAsync(temp, content, cancellationToken).ConfigureAwait(false);

                        // A changed length means something appended while we worked: the server is running.
                        if (new FileInfo(path).Length != lengthBefore)
                        {
                            throw new InvalidOperationException($"'{Path.GetFileName(path)}' changed during the scrub. Stop the server and retry.");
                        }

                        File.Move(temp, path, overwrite: true);
                        replaced.Add(path);
                    }
                    finally
                    {
                        if (File.Exists(temp))
                        {
                            try { File.Delete(temp); } catch { }
                        }
                    }
                }

                if (!await _verifyChain(_storageDirectory, cancellationToken).ConfigureAwait(false))
                {
                    throw new InvalidOperationException("Chain verification failed AFTER scrubbing.");
                }

                // Byte offsets shifted, so columnar replication checkpoints are no longer valid. Removing them makes
                // replication restart from the beginning, which is safe (idempotent sinks). Run inside try so failures
                // trigger rollback instead of leaving updated ledgers with stale offsets.
                string replicationDir = Path.Combine(_storageDirectory, ".replication");
                if (Directory.Exists(replicationDir))
                {
                    foreach (string checkpoint in Directory.GetFiles(replicationDir, "*.checkpoint.json"))
                    {
                        File.Delete(checkpoint);
                        removedCheckpoints.Add(Path.GetFileName(checkpoint));
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                var restoreFailures = RestoreAllFromBackup(replaced, backup!);
                string recoveryNote = restoreFailures.Count == 0
                    ? $"All rewritten files were restored from '{backup}'."
                    : $"Restore failed for: {string.Join("; ", restoreFailures)}. Backups remain at '{backup}'.";
                return Fail(false, $"{ex.Message} {recoveryNote}", files.Count);
            }
            catch (OperationCanceledException)
            {
                RestoreAllFromBackup(replaced, backup!);
                throw;
            }

            return new LedgerScrubResult(true, false, files.Count, plan.Count, totalLines, removedCheckpoints,
                $"Scrubbed {totalLines} line(s) in {plan.Count} file(s); chain verified. Originals backed up to '{backup}'. " +
                "The backup still contains the raw values: store it securely and delete it once no longer needed.");
        }

        private static List<string> RestoreAllFromBackup(List<string> replaced, string backup)
        {
            var failures = new List<string>();
            foreach (string path in replaced)
            {
                try
                {
                    File.Copy(Path.Combine(backup, Path.GetFileName(path)), path, overwrite: true);
                }
                catch (Exception restoreEx)
                {
                    failures.Add($"{Path.GetFileName(path)} ({restoreEx.Message})");
                }
            }
            return failures;
        }

        private static async Task<(long LengthBefore, string Content, int ChangedLines)> RewriteFileAsync(string path, CancellationToken cancellationToken)
        {
            long lengthBefore = new FileInfo(path).Length;
            string original = await File.ReadAllTextAsync(path, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
            if (new FileInfo(path).Length != lengthBefore)
            {
                throw new InvalidOperationException($"'{Path.GetFileName(path)}' changed during the scrub. Stop the server and retry.");
            }

            if (!original.Contains(LegacyProperty, StringComparison.Ordinal))
            {
                return (lengthBefore, original, 0);
            }

            var output = new StringBuilder(original.Length);
            int changed = 0;
            int start = 0;
            while (start < original.Length)
            {
                int newline = original.IndexOf('\n', start);
                int end = newline < 0 ? original.Length : newline + 1;
                string segment = original.Substring(start, end - start);
                string line = segment.TrimEnd('\r', '\n');

                if (line.Contains(LegacyProperty, StringComparison.Ordinal))
                {
                    // Round-trip through the current model, which no longer has RawSnippet. Values that feed the
                    // entry hash are unchanged, so verification is unaffected by re-serialization.
                    var entry = JsonSerializer.Deserialize(line, TumLogJsonSerializerContext.Default.TumLogEntry)
                        ?? throw new InvalidOperationException($"Unreadable ledger line in '{Path.GetFileName(path)}'.");
                    string rewritten = JsonSerializer.Serialize(entry, TumLogJsonSerializerContext.Default.TumLogEntry);
                    output.Append(rewritten).Append(segment, line.Length, segment.Length - line.Length);
                    changed++;
                }
                else
                {
                    output.Append(segment);
                }

                start = end;
            }

            return (lengthBefore, output.ToString(), changed);
        }

        private static async Task WriteDurablyAsync(string path, string content, CancellationToken cancellationToken)
        {
            byte[] bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(content);
            using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
            await fs.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
            fs.Flush(flushToDisk: true);
        }

        private static bool IsSameOrInside(string candidate, string directory)
        {
            string c = Path.TrimEndingDirectorySeparator(candidate) + Path.DirectorySeparatorChar;
            string d = Path.TrimEndingDirectorySeparator(directory) + Path.DirectorySeparatorChar;
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            return c.StartsWith(d, comparison);
        }

        private Task<bool> DefaultVerifyAsync(string directory, CancellationToken cancellationToken)
            => new TamperProofLogChain(new TumLogOptions { StorageDirectory = directory, LedgerHmacKey = _hmacKey })
                .VerifyChainIntegrityAsync(cancellationToken);

        private static LedgerScrubResult Fail(bool dryRun, string message, int filesScanned = 0)
            => new(false, dryRun, filesScanned, 0, 0, Array.Empty<string>(), message);
    }
}
