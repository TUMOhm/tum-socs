// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Runtime.InteropServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32.SafeHandles;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;

namespace Tum.Siem.Agent;

public static partial class Program
{
    private static readonly HashSet<string> IdentityConfigKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "ServerUrl",
        "AgentId",
        "AgentToken",
        "AgentGroup"
    };

    private static readonly HashSet<string> TransportSecurityConfigKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "AllowInsecureTransport"
    };

    public static async Task<int> Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--merge-config")
        {
            if (args.Length != 4)
            {
                await Console.Error.WriteLineAsync("Usage: Tum.Siem.Agent --merge-config <existing.json> <template.json> <out.json>").ConfigureAwait(false);
                PrintUsage();
                return 2;
            }

            if (!TryMergeConfigFiles(args[1], args[2], args[3], out string? mergeError))
            {
                await Console.Error.WriteLineAsync($"[ERROR] {mergeError}").ConfigureAwait(false);
                return 1;
            }

            return 0;
        }

        bool runOnce = false;
        string? configPath = null;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg is "--help" or "-h")
            {
                PrintUsage();
                return 0;
            }

            if (arg == "--once")
            {
                runOnce = true;
            }
            else if (arg == "--config" && i + 1 < args.Length)
            {
                configPath = args[++i];
            }
            else
            {
                await Console.Error.WriteLineAsync($"Unknown argument: {arg}").ConfigureAwait(false);
                PrintUsage();
                return 2;
            }
        }

        AgentOptions options;
        try
        {
            options = AgentOptions.Load(configPath);
        }
        catch (Exception ex)
        {
            await Console.Error.WriteLineAsync($"[ERROR] Failed to load agent configuration: {ex.Message}").ConfigureAwait(false);
            return 2;
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            try { cts.Cancel(); } catch { }
        };

        if (runOnce)
        {
            return await RunDiagnosticOnceAsync(options, cts.Token).ConfigureAwait(false);
        }

        IReadOnlyList<string> validationErrors = options.Validate(requireServerCredentials: true);
        if (validationErrors.Count > 0)
        {
            foreach (string err in validationErrors)
            {
                await Console.Error.WriteLineAsync($"[CONFIG ERROR] {err}").ConfigureAwait(false);
            }

            return 2;
        }

        return await RunDaemonAsync(options, cts.Token).ConfigureAwait(false);
    }

    private static async Task<int> RunDiagnosticOnceAsync(AgentOptions options, CancellationToken cancellationToken)
    {
        var telemetryCollector = new SystemTelemetryCollector();
        AgentHeartbeatPayload telemetry = await telemetryCollector.CollectAsync(cancellationToken).ConfigureAwait(false);

        using var fim = new FileIntegrityMonitor(
            options.FimPaths,
            options.MaxFimFileSizeBytes,
            options.FimDebounceMilliseconds,
            options.FimIncludeSubdirectories);

        int baselinedFiles = fim.BuildBaseline();
        AgentInventoryReportPayload inventory = SystemInventoryCollector.Collect(cancellationToken);
        telemetry = telemetry with { InstalledPackagesCount = inventory.Packages.Count > 0 ? inventory.Packages.Count : telemetry.InstalledPackagesCount };

        AgentFimSnapshotPayload fimSnapshot = new()
        {
            CapturedAtUtc = DateTimeOffset.UtcNow,
            MonitoredPaths = fim.ConfiguredPaths,
            TotalIndexedFiles = baselinedFiles,
            Files = fim.GetCurrentBaselineSnapshot()
        };

        var tailer = new LogFileTailer(options.LogFiles, startAtEndOnFirstSeen: false);
        IReadOnlyList<TailedLogLine> initialLogLines = tailer.PollNewLines(options.LogTailMaxLinesPerPoll);

        string telemetryJson = JsonSerializer.Serialize(telemetry, AgentJsonContext.Default.AgentHeartbeatPayload);
        Console.WriteLine($"[TUM-AGENT --once] Host={Environment.MachineName} BaselinedFimFiles={baselinedFiles} Packages={inventory.Packages.Count} Ports={inventory.ListeningPorts.Count} TailedLogLines={initialLogLines.Count}");
        Console.WriteLine($"[TUM-AGENT --once] Telemetry={telemetryJson}");

        bool hasCredentials = !string.IsNullOrWhiteSpace(options.AgentId) && !string.IsNullOrWhiteSpace(options.AgentToken);
        if (!hasCredentials)
        {
            Console.WriteLine("[TUM-AGENT --once] No TUM_AGENT_ID/TUM_AGENT_TOKEN configured; skipping server transmission.");
            return 0;
        }

        IReadOnlyList<string> errors = options.Validate(requireServerCredentials: true);
        if (errors.Count > 0)
        {
            foreach (string err in errors)
            {
                await Console.Error.WriteLineAsync($"[CONFIG ERROR] {err}").ConfigureAwait(false);
            }

            return 2;
        }

        using var client = new SiemServerClient(options);
        SiemPostResult hbResult = await client.SendHeartbeatAsync(telemetry, cancellationToken).ConfigureAwait(false);
        if (!hbResult.Success)
        {
            await Console.Error.WriteLineAsync($"[TUM-AGENT --once] Heartbeat failed (HTTP {hbResult.StatusCode}): {hbResult.ErrorMessage}").ConfigureAwait(false);
            return 1;
        }

        Console.WriteLine($"[TUM-AGENT --once] Heartbeat accepted (HTTP {hbResult.StatusCode}).");

        _ = await client.SendInventorySnapshotAsync(inventory, cancellationToken).ConfigureAwait(false);
        _ = await client.SendFimSnapshotAsync(fimSnapshot, cancellationToken).ConfigureAwait(false);

        if (initialLogLines.Count > 0)
        {
            List<AgentEventDto> events = initialLogLines.Select(l => l.ToAgentEvent()).ToList();
            bool sentOk = await SendInBatchesAsync(client, events, options.MaxBatchSize, cancellationToken).ConfigureAwait(false);
            if (!sentOk)
            {
                return 1;
            }
        }

        return 0;
    }

    private static async Task<int> RunDaemonAsync(AgentOptions options, CancellationToken cancellationToken)
    {
        var telemetryCollector = new SystemTelemetryCollector();
        using var fim = new FileIntegrityMonitor(
            options.FimPaths,
            options.MaxFimFileSizeBytes,
            options.FimDebounceMilliseconds,
            options.FimIncludeSubdirectories);

        int baselined = fim.BuildBaseline();
        fim.Start();

        var tailer = new LogFileTailer(options.LogFiles, startAtEndOnFirstSeen: true);
        // Seed initial offsets at end of existing log files so daemon tails new entries cleanly.
        _ = tailer.PollNewLines(1);

        (var winEvtReader, var journaldReader) = CreateNativeReaders(options);
        winEvtReader?.SeedAtEnd();
        journaldReader?.SeedAtEnd();

        using var client = new SiemServerClient(options);

        Console.WriteLine(
            $"[TUM-AGENT] Started agentId={options.AgentId} server={options.ServerUrl} " +
            $"fimPaths={options.FimPaths.Count} (baselined={baselined}) logFiles={options.LogFiles.Count} " +
            $"heartbeatSec={options.HeartbeatIntervalSeconds}");

        DateTimeOffset nextHeartbeatUtc = DateTimeOffset.MinValue;
        DateTimeOffset nextInventoryUtc = DateTimeOffset.MinValue;
        TimeSpan heartbeatInterval = TimeSpan.FromSeconds(options.HeartbeatIntervalSeconds);
        TimeSpan inventoryInterval = TimeSpan.FromMinutes(5);
        TimeSpan flushInterval = TimeSpan.FromSeconds(options.FlushIntervalSeconds);

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                DateTimeOffset now = DateTimeOffset.UtcNow;

                if (now >= nextHeartbeatUtc)
                {
                    AgentHeartbeatPayload telemetry = await telemetryCollector.CollectAsync(cancellationToken).ConfigureAwait(false);
                    SiemPostResult hbResult = await client.SendHeartbeatAsync(telemetry, cancellationToken).ConfigureAwait(false);
                    if (hbResult.Success)
                    {
                        Console.WriteLine($"[TUM-AGENT] Heartbeat OK ({now:O})");
                    }
                    else
                    {
                        await Console.Error.WriteLineAsync($"[TUM-AGENT] Heartbeat failed (HTTP {hbResult.StatusCode}): {hbResult.ErrorMessage}").ConfigureAwait(false);
                    }

                    nextHeartbeatUtc = DateTimeOffset.UtcNow.Add(heartbeatInterval);
                }

                if (now >= nextInventoryUtc)
                {
                    AgentInventoryReportPayload inventory = SystemInventoryCollector.Collect(cancellationToken);
                    _ = await client.SendInventorySnapshotAsync(inventory, cancellationToken).ConfigureAwait(false);

                    AgentFimSnapshotPayload fimSnapshot = new()
                    {
                        CapturedAtUtc = DateTimeOffset.UtcNow,
                        MonitoredPaths = fim.ConfiguredPaths,
                        TotalIndexedFiles = fim.BaselineFileCount,
                        Files = fim.GetCurrentBaselineSnapshot()
                    };
                    _ = await client.SendFimSnapshotAsync(fimSnapshot, cancellationToken).ConfigureAwait(false);

                    nextInventoryUtc = DateTimeOffset.UtcNow.Add(inventoryInterval);
                }

                await FlushPendingEventsAsync(fim, tailer, winEvtReader, journaldReader, client, options, cancellationToken).ConfigureAwait(false);

                await Task.Delay(flushInterval, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on graceful shutdown
        }
        finally
        {
            fim.Stop();
            try
            {
                using var shutdownCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                await FlushPendingEventsAsync(fim, tailer, winEvtReader, journaldReader, client, options, shutdownCts.Token).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort final flush on exit
            }

            Console.WriteLine("[TUM-AGENT] Stopped cleanly.");
        }

        return 0;
    }

    public static (WindowsEventLogReader? WindowsReader, SystemdJournaldReader? JournaldReader) CreateNativeReaders(AgentOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var win = options.EnableWindowsEventLog && OperatingSystem.IsWindows()
            ? new WindowsEventLogReader(options.WindowsEventChannels, options.CursorStateDirectory)
            : null;
        var jnl = options.EnableJournald && OperatingSystem.IsLinux()
            ? new SystemdJournaldReader(options.JournaldUnits, options.CursorStateDirectory, options.JournaldPriority)
            : null;
        return (win, jnl);
    }

    public static async Task FlushPendingEventsAsync(
        FileIntegrityMonitor fim,
        LogFileTailer tailer,
        WindowsEventLogReader? winEvtReader,
        SystemdJournaldReader? journaldReader,
        SiemServerClient client,
        AgentOptions options,
        CancellationToken cancellationToken)
    {
        var pending = new List<AgentEventDto>();

        IReadOnlyList<FimChangeEvent> fimEvents = fim.DrainEvents(options.MaxBatchSize);
        foreach (FimChangeEvent fimEvent in fimEvents)
        {
            pending.Add(fimEvent.ToAgentEvent());
        }

        IReadOnlyList<TailedLogLine> logLines = tailer.PollNewLines(options.LogTailMaxLinesPerPoll);
        foreach (TailedLogLine line in logLines)
        {
            pending.Add(line.ToAgentEvent());
        }

        if (winEvtReader is not null)
        {
            pending.AddRange(winEvtReader.PollNewEvents(options.LogTailMaxLinesPerPoll));
        }

        if (journaldReader is not null)
        {
            pending.AddRange(journaldReader.PollNewEvents(options.LogTailMaxLinesPerPoll));
        }

        if (pending.Count > 0)
        {
            bool sentOk = await SendInBatchesAsync(client, pending, options.MaxBatchSize, cancellationToken).ConfigureAwait(false);
            if (sentOk)
            {
                winEvtReader?.CommitCheckpoints();
                journaldReader?.CommitCheckpoints();
            }
            else
            {
                winEvtReader?.ResetPendingCheckpoints();
                journaldReader?.ResetPendingCheckpoints();
            }
        }
    }

    private static async Task<bool> SendInBatchesAsync(
        SiemServerClient client,
        List<AgentEventDto> events,
        int batchSize,
        CancellationToken cancellationToken)
    {
        int cappedBatch = Math.Clamp(batchSize, 1, AgentOptions.MaxAllowedBatchSize);
        bool allSucceeded = true;

        for (int offset = 0; offset < events.Count; offset += cappedBatch)
        {
            int count = Math.Min(cappedBatch, events.Count - offset);
            List<AgentEventDto> slice = events.GetRange(offset, count);

            SiemPostResult result = await client.SendEventsAsync(slice, cancellationToken).ConfigureAwait(false);
            if (!result.Success)
            {
                allSucceeded = false;
                await Console.Error.WriteLineAsync($"[TUM-AGENT] Failed to send batch of {count} events (HTTP {result.StatusCode}): {result.ErrorMessage}").ConfigureAwait(false);
            }
        }

        return allSucceeded;
    }

    /// <summary>
    /// Merges an existing agent config JSON object with a new enrollment template:
    /// replaces identity keys (ServerUrl, AgentId, AgentToken, AgentGroup) and transport-security overrides
    /// (AllowInsecureTransport) from the template (removing transport-security overrides when absent from the template),
    /// adds template keys missing from the existing config, preserves all other host-specific settings,
    /// and validates that the merged JSON deserializes cleanly as <see cref="AgentOptions"/>.
    /// </summary>
    public static bool TryMergeConfigJson(string existingJson, string templateJson, out string mergedJson, out string? error)
    {
        mergedJson = string.Empty;
        error = null;

        if (string.IsNullOrWhiteSpace(existingJson))
        {
            error = "Existing configuration is empty.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(templateJson))
        {
            error = "Template configuration is empty.";
            return false;
        }

        JsonObject? existingObj;
        try
        {
            existingObj = JsonNode.Parse(existingJson.TrimStart('\uFEFF')) as JsonObject;
        }
        catch (JsonException ex)
        {
            error = $"Failed to parse existing configuration JSON: {ex.Message}";
            return false;
        }

        if (existingObj is null)
        {
            error = "Existing configuration JSON root must be an object.";
            return false;
        }

        JsonObject? templateObj;
        try
        {
            templateObj = JsonNode.Parse(templateJson.TrimStart('\uFEFF')) as JsonObject;
        }
        catch (JsonException ex)
        {
            error = $"Failed to parse template configuration JSON: {ex.Message}";
            return false;
        }

        if (templateObj is null)
        {
            error = "Template configuration JSON root must be an object.";
            return false;
        }

        var templateKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<string, JsonNode?> kvp in templateObj)
        {
            templateKeys.Add(kvp.Key);
        }

        // Transport-security overrides must never be carried forward from an existing config unless the template sets them.
        var securityKeysToRemove = new List<string>();
        foreach (KeyValuePair<string, JsonNode?> existingProp in existingObj)
        {
            if (TransportSecurityConfigKeys.Contains(existingProp.Key) && !templateKeys.Contains(existingProp.Key))
            {
                securityKeysToRemove.Add(existingProp.Key);
            }
        }

        foreach (string key in securityKeysToRemove)
        {
            existingObj.Remove(key);
        }

        foreach (KeyValuePair<string, JsonNode?> kvp in templateObj)
        {
            string templateKey = kvp.Key;
            JsonNode? templateValue = kvp.Value;

            var matchingExistingKeys = new List<string>();
            foreach (KeyValuePair<string, JsonNode?> existingProp in existingObj)
            {
                if (string.Equals(existingProp.Key, templateKey, StringComparison.OrdinalIgnoreCase))
                {
                    matchingExistingKeys.Add(existingProp.Key);
                }
            }

            if (IdentityConfigKeys.Contains(templateKey) || TransportSecurityConfigKeys.Contains(templateKey))
            {
                if (matchingExistingKeys.Count > 0)
                {
                    string primaryKey = matchingExistingKeys[0];
                    for (int i = 1; i < matchingExistingKeys.Count; i++)
                    {
                        existingObj.Remove(matchingExistingKeys[i]);
                    }

                    existingObj[primaryKey] = templateValue?.DeepClone();
                }
                else
                {
                    existingObj[templateKey] = templateValue?.DeepClone();
                }
            }
            else if (matchingExistingKeys.Count == 0)
            {
                existingObj[templateKey] = templateValue?.DeepClone();
            }
        }

        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Indented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        }))
        {
            existingObj.WriteTo(writer);
        }

        string candidateJson = Encoding.UTF8.GetString(buffer.ToArray());

        AgentOptions validated;
        try
        {
            validated = AgentOptions.DeserializeFromJson(candidateJson);
        }
        catch (JsonException ex)
        {
            error = $"Merged configuration is not valid AgentOptions: {ex.Message}";
            return false;
        }

        if (validated.FimPaths.Any(string.IsNullOrWhiteSpace))
        {
            error = "Merged configuration failed validation: FimPaths must not contain null or empty entries.";
            return false;
        }

        IReadOnlyList<string> validationErrors = validated.Validate(requireServerCredentials: false);
        if (validationErrors.Count > 0)
        {
            error = $"Merged configuration failed validation: {string.Join("; ", validationErrors)}";
            return false;
        }

        mergedJson = candidateJson;
        return true;
    }

    public static bool TryMergeConfigFiles(string existingPath, string templatePath, string outputPath, out string? error)
    {
        if (string.IsNullOrWhiteSpace(outputPath))
        {
            error = "Output configuration path is required.";
            return false;
        }

        string? tempPath = null;
        bool moved = false;
        try
        {
            string existingJson = File.ReadAllText(existingPath, Encoding.UTF8);
            string templateJson = File.ReadAllText(templatePath, Encoding.UTF8);
            if (!TryMergeConfigJson(existingJson, templateJson, out string mergedJson, out error))
            {
                return false;
            }

            string fullOutputPath = Path.GetFullPath(outputPath);
            string? outputDir = Path.GetDirectoryName(fullOutputPath);
            if (string.IsNullOrEmpty(outputDir))
            {
                error = $"Invalid output configuration path: '{outputPath}'.";
                return false;
            }

            tempPath = Path.Combine(outputDir, $".{Path.GetFileName(fullOutputPath)}.{Guid.NewGuid():N}.tmp");
            byte[] utf8Bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(mergedJson);
            using (FileStream fs = CreateProtectedTempFileStream(tempPath))
            {
                fs.Write(utf8Bytes, 0, utf8Bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tempPath, fullOutputPath, overwrite: true);
            moved = true;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            error = $"Failed to merge configuration files: {ex.Message}";
            return false;
        }
        finally
        {
            if (!moved && tempPath is not null && File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { }
            }
        }
    }

    private static FileStream CreateProtectedTempFileStream(string tempPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new FileStream(tempPath, new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.None,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
            });
        }

        return WindowsProtectedFile.CreateNew(tempPath);
    }

    private static partial class WindowsProtectedFile
    {
        private const uint TokenQuery = 0x0008;
        private const uint TokenInformationClassUser = 1;
        private const uint SddlRevision1 = 1;
        private const uint GenericWrite = 0x40000000;
        private const uint CreateNewDisposition = 1;
        private const uint FileAttributeNormal = 0x00000080;
        private const int ErrorAccessDenied = 5;
        private const int ErrorInsufficientBuffer = 122;

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public uint Length;
            public nint SecurityDescriptor;
            public int InheritHandle;
        }

        public static FileStream CreateNew(string path)
        {
            string userSid = GetCurrentUserSid();
            string sddl = string.Equals(userSid, "S-1-5-18", StringComparison.OrdinalIgnoreCase)
                ? "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
                : $"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{userSid})";

            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SddlRevision1, out nint sdPtr, out _))
            {
                int err = Marshal.GetLastWin32Error();
                throw new IOException($"Failed to construct protected Windows security descriptor (Win32 error {err}).");
            }

            try
            {
                SecurityAttributes sa;
                unsafe
                {
                    sa = new SecurityAttributes
                    {
                        Length = (uint)sizeof(SecurityAttributes),
                        SecurityDescriptor = sdPtr,
                        InheritHandle = 0
                    };
                }

                nint handle = CreateFileW(path, GenericWrite, 0, ref sa, CreateNewDisposition, FileAttributeNormal, 0);
                if (handle == new nint(-1))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == ErrorAccessDenied)
                    {
                        throw new UnauthorizedAccessException($"Access denied creating '{path}' (Win32 error {err}).");
                    }

                    throw new IOException($"Failed to create protected file '{path}' (Win32 error {err}).");
                }

                var safeHandle = new SafeFileHandle(handle, ownsHandle: true);
                return new FileStream(safeHandle, FileAccess.Write);
            }
            finally
            {
                LocalFree(sdPtr);
            }
        }

        private static string GetCurrentUserSid()
        {
            if (!OpenProcessToken(GetCurrentProcess(), TokenQuery, out nint tokenHandle))
            {
                int err = Marshal.GetLastWin32Error();
                throw new IOException($"Failed to open process token (Win32 error {err}).");
            }

            nint buffer = 0;
            nint sidStringPtr = 0;
            try
            {
                _ = GetTokenInformation(tokenHandle, TokenInformationClassUser, 0, 0, out uint needed);
                int firstErr = Marshal.GetLastWin32Error();
                if (firstErr != ErrorInsufficientBuffer || needed == 0)
                {
                    throw new IOException($"Failed to query token user size (Win32 error {firstErr}).");
                }

                buffer = Marshal.AllocHGlobal((int)needed);
                if (!GetTokenInformation(tokenHandle, TokenInformationClassUser, buffer, needed, out _))
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new IOException($"Failed to query token user SID (Win32 error {err}).");
                }

                nint sidPtr = Marshal.ReadIntPtr(buffer);
                if (!ConvertSidToStringSidW(sidPtr, out sidStringPtr))
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new IOException($"Failed to format token user SID (Win32 error {err}).");
                }

                return Marshal.PtrToStringUni(sidStringPtr)
                    ?? throw new IOException("Token user SID formatted to null.");
            }
            finally
            {
                if (sidStringPtr != 0)
                {
                    LocalFree(sidStringPtr);
                }

                if (buffer != 0)
                {
                    Marshal.FreeHGlobal(buffer);
                }

                CloseHandle(tokenHandle);
            }
        }

        [LibraryImport("kernel32.dll")]
        private static partial nint GetCurrentProcess();

        [LibraryImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool OpenProcessToken(nint processHandle, uint desiredAccess, out nint tokenHandle);

        [LibraryImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool GetTokenInformation(
            nint tokenHandle,
            uint tokenInformationClass,
            nint tokenInformation,
            uint tokenInformationLength,
            out uint returnLength);

        [LibraryImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool ConvertSidToStringSidW(nint sid, out nint stringSid);

        [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string stringSecurityDescriptor,
            uint stringSdRevision,
            out nint securityDescriptor,
            out uint securityDescriptorSize);

        [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
        private static partial nint CreateFileW(
            string fileName,
            uint desiredAccess,
            uint shareMode,
            ref SecurityAttributes securityAttributes,
            uint creationDisposition,
            uint flagsAndAttributes,
            nint templateFile);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool CloseHandle(nint handle);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        private static partial nint LocalFree(nint hMem);
    }

    private static void PrintUsage()
    {
        Console.WriteLine("TUM-OpenSIEM Standalone Endpoint Agent (.NET 8 Native AOT)");
        Console.WriteLine("Usage: Tum.Siem.Agent [--config <path>] [--once] [--help]");
        Console.WriteLine("       Tum.Siem.Agent --merge-config <existing.json> <template.json> <out.json>");
        Console.WriteLine();
        Console.WriteLine("Environment Variables:");
        Console.WriteLine("  TUM_SERVER_URL              SIEM server base URL (e.g. https://siem.corp.local:5000)");
        Console.WriteLine("  TUM_AGENT_ID                Enrolled agent ID (e.g. agt-1a2b3c4d5e6f)");
        Console.WriteLine("  TUM_AGENT_TOKEN             Enrollment authentication token (sent via X-Agent-Token)");
        Console.WriteLine("  TUM_FIM_PATHS               Semicolon- or comma-separated paths to monitor for SHA-256 FIM");
        Console.WriteLine("  TUM_LOG_FILES               Semicolon- or comma-separated log files to tail");
        Console.WriteLine("  TUM_HEARTBEAT_INTERVAL_SEC  Heartbeat interval in seconds (default: 30)");
    }
}
