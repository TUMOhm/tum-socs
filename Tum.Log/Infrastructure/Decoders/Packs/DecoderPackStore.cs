// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using Tum.Log.Core.Models.Decoders;

namespace Tum.Log.Infrastructure.Decoders.Packs
{
    /// <summary>
    /// Loads, validates, and atomically hot-reloads declarative YAML/JSON decoder packs from a configured directory.
    /// Enforces path traversal protection, symlink rejection, file size caps, and skip-invalid-load-rest semantics.
    /// </summary>
    public sealed class DecoderPackStore : IDecoderPackSnapshotProvider
    {
        /// <summary>
        /// Prefix of <see cref="CompiledDecoderPack.Source"/> for packs loaded from the local user-pack directory.
        /// </summary>
        public const string UserSourcePrefix = "user/";

        private readonly string _configuredDirectory;
        private readonly string _userDirectory;
        private readonly string _baseDirectory;
        private readonly object _reloadLock = new();
        private int _mutationDepth;
        private bool _reloadDeferred;
        private volatile bool _reloadsBlocked;
        private volatile DecoderPackSnapshot _current = DecoderPackSnapshot.Empty;
        private volatile IReadOnlyList<CompiledDecoderPack> _builtInPacks = Array.Empty<CompiledDecoderPack>();

        /// <param name="configuredDirectory">Built-in pack directory (never written by this store).</param>
        /// <param name="baseDirectory">Base directory for relative paths.</param>
        /// <param name="userDirectory">
        /// Optional local directory for operator-authored packs. A user pack with the same id as a built-in pack overrides
        /// it in the snapshot; the built-in pack files are never modified.
        /// </param>
        public DecoderPackStore(string? configuredDirectory = null, string? baseDirectory = null, string? userDirectory = null)
        {
            _configuredDirectory = configuredDirectory?.Trim() ?? string.Empty;
            _userDirectory = userDirectory?.Trim() ?? string.Empty;
            _baseDirectory = string.IsNullOrWhiteSpace(baseDirectory)
                ? AppContext.BaseDirectory
                : Path.GetFullPath(baseDirectory);
        }

        /// <summary>
        /// Built-in packs from the last reload, before any user-pack overrides were applied.
        /// </summary>
        public IReadOnlyList<CompiledDecoderPack> BuiltInPacks => _builtInPacks;

        /// <summary>
        /// Gets the resolved canonical user-pack directory path if configured and safe, otherwise <c>null</c>.
        /// </summary>
        /// <remarks>
        /// Returns <c>null</c> when the user directory equals, contains, or lies inside the built-in directory, so a
        /// built-in pack file can never be treated as (or deleted through) a user override.
        /// </remarks>
        public string? ResolvedUserDirectory =>
            TryResolveSafeDirectory(_userDirectory, _baseDirectory, out string? resolved, out _) &&
            resolved is not null && !OverlapsBuiltInDirectory(resolved)
                ? resolved
                : null;

        /// <summary>
        /// <c>true</c> after <see cref="BlockReloads"/> was called; every reload is then refused and the active snapshot is kept.
        /// </summary>
        public bool ReloadsBlocked => _reloadsBlocked;

        /// <summary>
        /// Refuses all further reloads (fail closed) because an unaudited on-disk change could not be rolled back.
        /// The active snapshot stays as it was; operator action or a restart is required.
        /// </summary>
        public void BlockReloads()
        {
            lock (_reloadLock)
            {
                _reloadsBlocked = true;
            }
        }

        /// <summary>
        /// Opens a mutation scope. While any scope is open, <see cref="Reload"/> calls from other callers are deferred
        /// so an unaudited file change is never published. Disposing the last scope runs one deferred reload, if any.
        /// </summary>
        public IDisposable BeginMutation()
        {
            lock (_reloadLock)
            {
                _mutationDepth++;
            }

            return new MutationScope(this);
        }

        /// <summary>
        /// Reloads on behalf of the owner of the open mutation scope (not deferred).
        /// </summary>
        public DecoderPackSnapshot ReloadForMutation() => ReloadCore(honorSuspension: false);

        private sealed class MutationScope(DecoderPackStore store) : IDisposable
        {
            private int _disposed;

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) == 0)
                {
                    store.EndMutation();
                }
            }
        }

        private void EndMutation()
        {
            bool runDeferred;
            lock (_reloadLock)
            {
                _mutationDepth--;
                runDeferred = _mutationDepth == 0 && _reloadDeferred;
            }

            if (runDeferred)
            {
                ReloadCore(honorSuspension: true);
            }
        }

        private bool OverlapsBuiltInDirectory(string resolvedUserDir)
        {
            if (!TryResolveSafeDirectory(_configuredDirectory, _baseDirectory, out string? builtIn, out _) || builtIn is null)
            {
                return false;
            }

            StringComparison cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (PathsOverlap(resolvedUserDir, builtIn, cmp))
            {
                return true;
            }

            string canonicalUser = ResolveCanonicalDirectoryPath(resolvedUserDir);
            string canonicalBuiltIn = ResolveCanonicalDirectoryPath(builtIn);
            return PathsOverlap(canonicalUser, canonicalBuiltIn, cmp);
        }

        private static bool PathsOverlap(string pathA, string pathB, StringComparison cmp)
        {
            string a = WithSingleTrailingSeparator(pathA);
            string b = WithSingleTrailingSeparator(pathB);
            return a.StartsWith(b, cmp) || b.StartsWith(a, cmp);
        }

        private static string ResolveCanonicalDirectoryPath(string path)
        {
            string fullPath = Path.GetFullPath(path);
            try
            {
                var trailing = new Stack<string>();
                string? current = Path.TrimEndingDirectorySeparator(fullPath);
                while (!string.IsNullOrEmpty(current))
                {
                    var info = new DirectoryInfo(current);
                    if (info.Exists)
                    {
                        FileSystemInfo? target = info.ResolveLinkTarget(returnFinalTarget: true);
                        string resolvedBase = Path.GetFullPath(target?.FullName ?? info.FullName);
                        while (trailing.Count > 0)
                        {
                            resolvedBase = Path.Combine(resolvedBase, trailing.Pop());
                        }
                        return Path.GetFullPath(resolvedBase);
                    }

                    string? parent = Path.GetDirectoryName(current);
                    if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.Ordinal))
                    {
                        break;
                    }

                    trailing.Push(Path.GetFileName(current));
                    current = parent;
                }
            }
            catch
            {
                // Fall back to the normalized path if link resolution is denied or unsupported.
            }

            return fullPath;
        }

        private static string WithSingleTrailingSeparator(string path)
        {
            // A volume root ("/" or "C:\\") keeps its separator when trimmed, so append only when absent.
            string trimmed = Path.TrimEndingDirectorySeparator(path);
            return Path.EndsInDirectorySeparator(trimmed) ? trimmed : trimmed + Path.DirectorySeparatorChar;
        }

        /// <inheritdoc />
        public DecoderPackSnapshot CurrentSnapshot => _current;

        /// <summary>
        /// Gets the resolved canonical pack directory path if configured and safe, otherwise <c>null</c>.
        /// </summary>
        public string? ResolvedDirectory =>
            TryResolveSafeDirectory(_configuredDirectory, _baseDirectory, out string? resolved, out _)
                ? resolved
                : null;

        /// <summary>
        /// Atomically replaces the active snapshot with an explicitly compiled in-memory collection of packs.
        /// Useful for programmatic SDK composition and deterministic testing.
        /// </summary>
        public DecoderPackSnapshot SwapPacks(
            IEnumerable<CompiledDecoderPack> packs,
            IEnumerable<DecoderPackValidationError>? errors = null,
            string directoryStatus = "loaded")
        {
            ArgumentNullException.ThrowIfNull(packs);
            lock (_reloadLock)
            {
                var router = new AhoCorasickRouter(packs);
                var errorList = errors?.ToArray() ?? Array.Empty<DecoderPackValidationError>();
                var next = new DecoderPackSnapshot(
                    generation: _current.Generation + 1,
                    loadedAtUtc: DateTimeOffset.UtcNow,
                    directoryStatus: directoryStatus,
                    packs: router.OrderedPacks,
                    errors: errorList,
                    router: router);

                Interlocked.Exchange(ref _current, next);
                return next;
            }
        }

        /// <summary>
        /// Reads, validates, and compiles all pack files in the configured directory (and the optional local user-pack
        /// directory) and swaps the immutable snapshot atomically so concurrent ingestion threads never observe partial state.
        /// A valid user pack whose id equals a built-in pack replaces that built-in pack in the snapshot; the built-in
        /// file itself is never modified.
        /// </summary>
        public DecoderPackSnapshot Reload() => ReloadCore(honorSuspension: true);

        private DecoderPackSnapshot ReloadCore(bool honorSuspension)
        {
            lock (_reloadLock)
            {
                if (_reloadsBlocked)
                {
                    return _current;
                }

                if (honorSuspension && _mutationDepth > 0)
                {
                    _reloadDeferred = true;
                    return _current;
                }

                _reloadDeferred = false;
                long nextGen = _current.Generation + 1;
                DateTimeOffset now = DateTimeOffset.UtcNow;

                var errors = new List<DecoderPackValidationError>();
                var builtIn = new List<CompiledDecoderPack>();
                string status = LoadConfiguredDirectory(builtIn, errors);
                CompiledDecoderPack[] builtInSnapshot = builtIn.ToArray();

                var merged = new List<CompiledDecoderPack>(builtIn);
                if (!string.IsNullOrWhiteSpace(_userDirectory))
                {
                    LoadUserDirectory(merged, errors, ref status);
                }

                var router = new AhoCorasickRouter(merged);
                var snapshot = new DecoderPackSnapshot(
                    generation: nextGen,
                    loadedAtUtc: now,
                    directoryStatus: status,
                    packs: router.OrderedPacks,
                    errors: errors.AsReadOnly(),
                    router: router);

                _builtInPacks = Array.AsReadOnly(builtInSnapshot);
                Interlocked.Exchange(ref _current, snapshot);
                return snapshot;
            }
        }

        private string LoadConfiguredDirectory(List<CompiledDecoderPack> loadedPacks, List<DecoderPackValidationError> errors)
        {
            if (string.IsNullOrWhiteSpace(_configuredDirectory))
            {
                return "disabled";
            }

            if (!TryResolveSafeDirectory(_configuredDirectory, _baseDirectory, out string? resolvedDir, out DecoderPackValidationError? dirError) ||
                resolvedDir is null)
            {
                if (dirError is not null)
                {
                    errors.Add(dirError);
                }

                return "error";
            }

            if (!Directory.Exists(resolvedDir))
            {
                return "missing";
            }

            return LoadDirectoryPacks(resolvedDir, string.Empty, loadedPacks, errors) ? "loaded" : "error";
        }

        private void LoadUserDirectory(List<CompiledDecoderPack> merged, List<DecoderPackValidationError> errors, ref string status)
        {
            if (!TryResolveSafeDirectory(_userDirectory, _baseDirectory, out string? resolvedUserDir, out DecoderPackValidationError? userDirError) ||
                resolvedUserDir is null)
            {
                if (userDirError is not null)
                {
                    errors.Add(userDirError with { Source = "<user-directory>" });
                }

                return;
            }

            if (OverlapsBuiltInDirectory(resolvedUserDir))
            {
                errors.Add(new DecoderPackValidationError(
                    "<user-directory>",
                    null,
                    "DIRECTORY_OVERLAP",
                    "The user pack directory must not equal, contain, or lie inside the built-in decoder packs directory; it was ignored."));
                return;
            }

            if (!Directory.Exists(resolvedUserDir))
            {
                return;
            }

            var userPacks = new List<CompiledDecoderPack>();
            LoadDirectoryPacks(resolvedUserDir, UserSourcePrefix, userPacks, errors);

            foreach (CompiledDecoderPack user in userPacks)
            {
                int existing = merged.FindIndex(p => string.Equals(p.Id, user.Id, StringComparison.OrdinalIgnoreCase));
                if (existing >= 0)
                {
                    merged[existing] = user;
                }
                else
                {
                    merged.Add(user);
                }
            }

            if (userPacks.Count > 0 && (status == "disabled" || status == "missing"))
            {
                status = "loaded";
            }
        }

        /// <summary>
        /// Enumerates, reads, and compiles packs under <paramref name="resolvedDir"/>. Returns <c>false</c> when the root
        /// itself is rejected (symbolic link or inaccessible), in which case no packs are loaded.
        /// </summary>
        private static bool LoadDirectoryPacks(
            string resolvedDir,
            string sourcePrefix,
            List<CompiledDecoderPack> loadedPacks,
            List<DecoderPackValidationError> errors)
        {
            var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string rootLabel = sourcePrefix.Length == 0 ? "<directory>" : "<user-directory>";

            string rootWithSep = resolvedDir.EndsWith(Path.DirectorySeparatorChar)
                ? resolvedDir
                : resolvedDir + Path.DirectorySeparatorChar;

            StringComparison pathComparison = OperatingSystem.IsWindows()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;

            // Reject symlinked root directory
            try
            {
                var rootInfo = new DirectoryInfo(resolvedDir);
                if ((rootInfo.Attributes & FileAttributes.ReparsePoint) != 0 || rootInfo.LinkTarget is not null)
                {
                    errors.Add(new DecoderPackValidationError(
                        rootLabel,
                        null,
                        "SYMLINK_REJECTED",
                        "Configured decoder packs directory cannot be a symbolic link or reparse point."));
                    return false;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                errors.Add(new DecoderPackValidationError(
                    rootLabel,
                    null,
                    "DIRECTORY_ACCESS_ERROR",
                    AccessErrorMessage("Unable to access the configured decoder packs directory", ex)));
                return false;
            }

            var dirErrors = new List<DecoderPackValidationError>();
            List<string> candidateFiles = EnumeratePackFilesSafely(resolvedDir, rootWithSep, pathComparison, dirErrors);
            foreach (DecoderPackValidationError e in dirErrors)
            {
                errors.Add(sourcePrefix.Length == 0 ? e : e with { Source = sourcePrefix + e.Source });
            }

            foreach (string filePath in candidateFiles)
            {
                string relativeName = sourcePrefix + Path.GetRelativePath(resolvedDir, filePath).Replace('\\', '/');

                if (loadedPacks.Count >= DecoderPackLimits.MaxPacksPerDirectory)
                {
                    errors.Add(new DecoderPackValidationError(
                        relativeName,
                        null,
                        "MAX_PACKS_EXCEEDED",
                        $"Skipped because maximum allowed {DecoderPackLimits.MaxPacksPerDirectory} packs per directory was reached."));
                    continue;
                }

                if (!TryReadPackFileBounded(filePath, relativeName, out string? content, out DecoderPackValidationError? readError) ||
                    content is null)
                {
                    if (readError is not null)
                    {
                        errors.Add(readError);
                    }
                    continue;
                }

                if (!CompiledDecoderPack.TryCompile(content, relativeName, out CompiledDecoderPack? compiled, out List<DecoderPackValidationError> packErrors) ||
                    compiled is null)
                {
                    errors.AddRange(packErrors);
                    continue;
                }

                if (!seenIds.Add(compiled.Id))
                {
                    errors.Add(new DecoderPackValidationError(
                        relativeName,
                        compiled.Id,
                        "DUPLICATE_PACK_ID",
                        $"Duplicate decoder pack id '{compiled.Id}'; only the first valid pack with this id is loaded."));
                    continue;
                }

                loadedPacks.Add(compiled);
            }

            return true;
        }

        /// <summary>
        /// Reads the original text of a loaded pack from its source file (built-in directory, or the local user directory
        /// for packs whose <see cref="CompiledDecoderPack.Source"/> starts with <see cref="UserSourcePrefix"/>).
        /// The path comes from the store's own enumeration, is re-canonicalized under its root, and symbolic links are rejected.
        /// </summary>
        public bool TryReadPackSourceText(CompiledDecoderPack pack, out string? text)
        {
            ArgumentNullException.ThrowIfNull(pack);
            text = null;
            if (!TryResolvePackSourcePath(pack, out string? fullPath, out string relativeName) || fullPath is null)
            {
                return false;
            }

            return TryReadPackFileBounded(fullPath, relativeName, out text, out _);
        }

        /// <summary>
        /// Resolves the canonical absolute file path backing a loaded pack, verifying it stays inside its root directory
        /// and is not a symbolic link. Returns <c>false</c> when the pack has no safe backing file.
        /// </summary>
        public bool TryResolvePackSourcePath(CompiledDecoderPack pack, out string? fullPath, out string relativeName)
        {
            ArgumentNullException.ThrowIfNull(pack);
            fullPath = null;
            relativeName = pack.Source ?? string.Empty;

            bool isUser = relativeName.StartsWith(UserSourcePrefix, StringComparison.Ordinal);
            string? root = isUser ? ResolvedUserDirectory : ResolvedDirectory;
            string relative = isUser ? relativeName[UserSourcePrefix.Length..] : relativeName;
            if (root is null || string.IsNullOrWhiteSpace(relative) || relative.Contains('\0'))
            {
                return false;
            }

            try
            {
                string candidate = Path.GetFullPath(Path.Combine(root, relative));
                string rootWithSep = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
                StringComparison cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                if (!candidate.StartsWith(rootWithSep, cmp))
                {
                    return false;
                }

                var info = new FileInfo(candidate);
                if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0 || info.LinkTarget is not null)
                {
                    return false;
                }

                fullPath = candidate;
                return true;
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        /// <summary>
        /// Validates and resolves a configured pack directory, blocking null bytes and relative path traversal (<c>..</c>).
        /// </summary>
        public static bool TryResolveSafeDirectory(
            string configuredDirectory,
            string baseDirectory,
            out string? resolvedPath,
            out DecoderPackValidationError? error)
        {
            resolvedPath = null;
            error = null;

            if (string.IsNullOrWhiteSpace(configuredDirectory))
            {
                return false;
            }

            if (configuredDirectory.Contains('\0'))
            {
                error = new DecoderPackValidationError("<directory>", null, "PATH_TRAVERSAL", "Configured decoder packs directory contains invalid NUL characters.");
                return false;
            }

            // Block any relative path containing '..' traversal segments; operators needing an external path
            // must configure an explicit rooted path.
            string[] segments = configuredDirectory.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries);
            if (!Path.IsPathRooted(configuredDirectory))
            {
                for (int i = 0; i < segments.Length; i++)
                {
                    if (segments[i] == "..")
                    {
                        error = new DecoderPackValidationError(
                            "<directory>",
                            null,
                            "PATH_TRAVERSAL",
                            "Relative decoder packs directory must not contain '..' path traversal segments.");
                        return false;
                    }
                }
            }

            try
            {
                string canonicalBase = Path.GetFullPath(baseDirectory);
                string candidate = Path.IsPathRooted(configuredDirectory)
                    ? Path.GetFullPath(configuredDirectory)
                    : Path.GetFullPath(Path.Combine(canonicalBase, configuredDirectory));

                if (!Path.IsPathRooted(configuredDirectory))
                {
                    string baseWithSep = canonicalBase.EndsWith(Path.DirectorySeparatorChar)
                        ? canonicalBase
                        : canonicalBase + Path.DirectorySeparatorChar;
                    StringComparison cmp = OperatingSystem.IsWindows()
                        ? StringComparison.OrdinalIgnoreCase
                        : StringComparison.Ordinal;

                    if (!candidate.Equals(canonicalBase, cmp) && !candidate.StartsWith(baseWithSep, cmp))
                    {
                        error = new DecoderPackValidationError(
                            "<directory>",
                            null,
                            "PATH_TRAVERSAL",
                            "Resolved relative decoder packs directory escapes the application base directory.");
                        return false;
                    }
                }

                resolvedPath = candidate;
                return true;
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                error = new DecoderPackValidationError("<directory>", null, "INVALID_PATH", $"Invalid decoder packs directory path: {ex.Message}");
                return false;
            }
        }

        private static List<string> EnumeratePackFilesSafely(
            string resolvedRoot,
            string rootWithSep,
            StringComparison pathComparison,
            List<DecoderPackValidationError> errors)
        {
            var results = new List<string>();
            var pendingDirs = new Queue<string>();
            pendingDirs.Enqueue(resolvedRoot);

            while (pendingDirs.Count > 0)
            {
                string dir = pendingDirs.Dequeue();

                string[] subDirs;
                try
                {
                    subDirs = Directory.GetDirectories(dir);
                    Array.Sort(subDirs, StringComparer.OrdinalIgnoreCase);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    string relDir = Path.GetRelativePath(resolvedRoot, dir).Replace('\\', '/');
                    errors.Add(new DecoderPackValidationError(relDir, null, "DIRECTORY_ACCESS_ERROR", AccessErrorMessage("Unable to list pack directory", ex)));
                    continue;
                }

                foreach (string sub in subDirs)
                {
                    string fullSub = Path.GetFullPath(sub);
                    string relSub = Path.GetRelativePath(resolvedRoot, fullSub).Replace('\\', '/');
                    if (!fullSub.StartsWith(rootWithSep, pathComparison))
                    {
                        errors.Add(new DecoderPackValidationError(relSub, null, "PATH_TRAVERSAL", "Subdirectory escapes configured packs root."));
                        continue;
                    }

                    try
                    {
                        var di = new DirectoryInfo(fullSub);
                        if ((di.Attributes & FileAttributes.ReparsePoint) != 0 || di.LinkTarget is not null)
                        {
                            errors.Add(new DecoderPackValidationError(relSub, null, "SYMLINK_REJECTED", "Symbolic link subdirectory inside packs directory is rejected."));
                            continue;
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        errors.Add(new DecoderPackValidationError(relSub, null, "DIRECTORY_ACCESS_ERROR", AccessErrorMessage("Unable to access pack subdirectory", ex)));
                        continue;
                    }

                    pendingDirs.Enqueue(fullSub);
                }

                string[] files;
                try
                {
                    files = Directory.GetFiles(dir);
                    Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    string relDir = Path.GetRelativePath(resolvedRoot, dir).Replace('\\', '/');
                    errors.Add(new DecoderPackValidationError(relDir, null, "DIRECTORY_ACCESS_ERROR", AccessErrorMessage("Unable to list pack directory", ex)));
                    continue;
                }

                foreach (string file in files)
                {
                    string ext = Path.GetExtension(file);
                    if (!ext.Equals(".yml", StringComparison.OrdinalIgnoreCase) &&
                        !ext.Equals(".yaml", StringComparison.OrdinalIgnoreCase) &&
                        !ext.Equals(".json", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string fullFile = Path.GetFullPath(file);
                    string relFile = Path.GetRelativePath(resolvedRoot, fullFile).Replace('\\', '/');
                    if (!fullFile.StartsWith(rootWithSep, pathComparison))
                    {
                        errors.Add(new DecoderPackValidationError(relFile, null, "PATH_TRAVERSAL", "Pack file path escapes configured packs root."));
                        continue;
                    }

                    try
                    {
                        var fi = new FileInfo(fullFile);
                        if ((fi.Attributes & FileAttributes.ReparsePoint) != 0 || fi.LinkTarget is not null)
                        {
                            errors.Add(new DecoderPackValidationError(relFile, null, "SYMLINK_REJECTED", "Symbolic link pack file is rejected."));
                            continue;
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        errors.Add(new DecoderPackValidationError(relFile, null, "FILE_READ_ERROR", AccessErrorMessage("Unable to inspect pack file", ex)));
                        continue;
                    }

                    results.Add(fullFile);
                }
            }

            results.Sort(StringComparer.OrdinalIgnoreCase);
            return results;
        }

        // Exception messages embed absolute host paths, which the inventory API must never expose;
        // the entry's relative source already names the file.
        private static string AccessErrorMessage(string action, Exception ex) =>
            ex is UnauthorizedAccessException ? $"{action}: access denied." : $"{action}: I/O error.";

        private static bool TryReadPackFileBounded(
            string fullPath,
            string relativeName,
            out string? content,
            out DecoderPackValidationError? error)
        {
            content = null;
            error = null;

            try
            {
                var info = new FileInfo(fullPath);
                if (info.Length > DecoderPackLimits.MaxPackFileBytes)
                {
                    error = new DecoderPackValidationError(
                        relativeName,
                        null,
                        "FILE_TOO_LARGE",
                        $"Pack file size ({info.Length} bytes) exceeds maximum allowed {DecoderPackLimits.MaxPackFileBytes} bytes.");
                    return false;
                }

                // Read with an explicit byte budget (+1 sentinel byte) to prevent TOCTOU growing-file OOM.
                byte[] buffer = new byte[DecoderPackLimits.MaxPackFileBytes + 1];
                int totalRead = 0;
                using (var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    int read;
                    while (totalRead < buffer.Length &&
                           (read = fs.Read(buffer, totalRead, buffer.Length - totalRead)) > 0)
                    {
                        totalRead += read;
                    }
                }

                if (totalRead > DecoderPackLimits.MaxPackFileBytes)
                {
                    error = new DecoderPackValidationError(
                        relativeName,
                        null,
                        "FILE_TOO_LARGE",
                        $"Pack file exceeds maximum allowed {DecoderPackLimits.MaxPackFileBytes} bytes.");
                    return false;
                }

                // Strict UTF-8 decoding (rejects invalid byte sequences instead of silently corrupting syntax)
                var strictUtf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
                content = strictUtf8.GetString(buffer, 0, totalRead);
                return true;
            }
            catch (DecoderFallbackException)
            {
                error = new DecoderPackValidationError(relativeName, null, "INVALID_ENCODING", "Pack file is not valid UTF-8.");
                return false;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                error = new DecoderPackValidationError(relativeName, null, "FILE_READ_ERROR", AccessErrorMessage("Unable to read pack file", ex));
                return false;
            }
        }
    }
}
