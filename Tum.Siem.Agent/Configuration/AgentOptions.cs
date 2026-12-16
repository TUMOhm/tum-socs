// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.Json;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Configuration;

/// <summary>
/// Configuration options for the standalone TUM-OpenSIEM endpoint agent.
/// Supports JSON configuration files and environment variable overrides.
/// </summary>
public sealed class AgentOptions
{
    public const int DefaultHeartbeatIntervalSeconds = 30;
    public const int DefaultFlushIntervalSeconds = 5;
    public const int DefaultMaxBatchSize = 50;
    public const int MaxAllowedBatchSize = 100;
    public const long DefaultMaxFimFileSizeBytes = 64L * 1024 * 1024; // 64 MB
    public const int DefaultFimDebounceMilliseconds = 250;
    public const int DefaultLogTailMaxLinesPerPoll = 200;
    public const int DefaultHttpTimeoutSeconds = 15;
    public const int DefaultMaxRetryAttempts = 3;
    public const long DefaultYaraMaxFileSizeBytes = 16L * 1024 * 1024;
    public const int DefaultYaraScanTimeoutSeconds = 30;
    public const int DefaultFalcoMaxLineBytes = 16 * 1024;
    public const int MaxFalcoLineBytes = 64 * 1024;
    public const int DefaultFalcoMaxEventsPerSecond = 100;
    public const int DefaultSocketCollectorIntervalSeconds = 30;
    public const int MinSocketCollectorIntervalSeconds = 5;
    public const int MaxSocketCollectorIntervalSeconds = 3600;
    public const int DefaultSocketCollectorMaxConnections = 500;
    public const int MaxAllowedSocketCollectorConnections = 2000;
    public const int DefaultPosturePollIntervalSeconds = 3600;
    public const int MinPosturePollIntervalSeconds = 60;
    public const int MaxPosturePollIntervalSeconds = 86400;

    public string ServerUrl { get; set; } = "http://localhost:5000";
    public string AgentId { get; set; } = string.Empty;
    public string AgentToken { get; set; } = string.Empty;
    public int HeartbeatIntervalSeconds { get; set; } = DefaultHeartbeatIntervalSeconds;
    public int FlushIntervalSeconds { get; set; } = DefaultFlushIntervalSeconds;
    public int MaxBatchSize { get; set; } = DefaultMaxBatchSize;
    public long MaxFimFileSizeBytes { get; set; } = DefaultMaxFimFileSizeBytes;
    public int FimDebounceMilliseconds { get; set; } = DefaultFimDebounceMilliseconds;
    public bool FimIncludeSubdirectories { get; set; } = true;
    public List<string> FimPaths { get; set; } = new();

    /// <summary>Also watch the upload/media/cache/temp directories found under the web roots (default on).</summary>
    public bool FimWebUploadDefaults { get; set; } = true;

    /// <summary>Web roots searched for those directories; empty means the platform defaults.</summary>
    public List<string> FimWebRoots { get; set; } = new();

    /// <summary>Scan files FIM reports as created or modified with the external <c>yara</c> tool (off by default).</summary>
    public bool YaraEnabled { get; set; }

    /// <summary>The yara executable: a name on PATH or a full path.</summary>
    public string YaraBinaryPath { get; set; } = "yara";

    /// <summary>Rules file for yara: source rules, or precompiled rules when the name ends in <c>.yarc</c>.</summary>
    public string YaraRulesPath { get; set; } = string.Empty;

    /// <summary>Files larger than this are not scanned.</summary>
    public long YaraMaxFileSizeBytes { get; set; } = DefaultYaraMaxFileSizeBytes;

    /// <summary>A scan still running after this many seconds is killed.</summary>
    public int YaraScanTimeoutSeconds { get; set; } = DefaultYaraScanTimeoutSeconds;
    public List<string> LogFiles { get; set; } = new();
    public int LogTailMaxLinesPerPoll { get; set; } = DefaultLogTailMaxLinesPerPoll;
    public bool EnableWindowsEventLog { get; set; } = true;
    public List<string> WindowsEventChannels { get; set; } =
    [
        "Security",
        "System",
        "Application",
        "Microsoft-Windows-Sysmon/Operational",
    ];
    public bool EnableJournald { get; set; } = true;
    public List<string> JournaldUnits { get; set; } = new();

    /// <summary>
    /// journalctl <c>-p</c> filter: a level (0-7 or emerg, alert, crit, err, warning, notice, info, debug) or a
    /// range such as <c>err..warning</c>. Unset means every priority.
    /// </summary>
    public string? JournaldPriority { get; set; }

    /// <summary>Ingest Falco alerts (Linux only, off by default). Falco itself does the eBPF; the agent only reads its JSON output.</summary>
    public bool FalcoEnabled { get; set; }

    /// <summary>File Falco writes alerts to (<c>json_output: true</c> plus <c>file_output</c>).</summary>
    public string? FalcoAlertFilePath { get; set; }

    /// <summary>Alerts less severe than this Falco priority (Emergency, Alert, Critical, Error, Warning, Notice, Informational, Debug) are dropped.</summary>
    public string FalcoMinimumPriority { get; set; } = "Notice";

    /// <summary>Alert lines longer than this many UTF-8 bytes are skipped and counted.</summary>
    public int FalcoMaxLineBytes { get; set; } = DefaultFalcoMaxLineBytes;

    /// <summary>Alerts beyond this many per second are dropped and counted.</summary>
    public int FalcoMaxEventsPerSecond { get; set; } = DefaultFalcoMaxEventsPerSecond;

    /// <summary>Collect live OS socket-to-process correlation events at a bounded interval (off by default).</summary>
    public bool SocketCollectorEnabled { get; set; }

    /// <summary>Polling interval in seconds for live OS socket-to-process correlation.</summary>
    public int SocketCollectorIntervalSeconds { get; set; } = DefaultSocketCollectorIntervalSeconds;

    /// <summary>Maximum number of socket connections inspected per poll cycle.</summary>
    public int SocketCollectorMaxConnections { get; set; } = DefaultSocketCollectorMaxConnections;

    /// <summary>Collect opt-in, allowlist-only, read-only OS security posture observations (off by default).</summary>
    public bool EnablePostureCollector { get; set; }

    /// <summary>Polling interval in seconds for OS posture observations.</summary>
    public int PosturePollIntervalSeconds { get; set; } = DefaultPosturePollIntervalSeconds;
    public string? CursorStateDirectory { get; set; }
    public int HttpTimeoutSeconds { get; set; } = DefaultHttpTimeoutSeconds;
    public int MaxRetryAttempts { get; set; } = DefaultMaxRetryAttempts;
    public bool AllowInsecureTransport { get; set; }

    /// <summary>
    /// Deserializes and normalizes configuration from JSON without reading process environment variables
    /// or probing the host filesystem for web upload directories. Uses the same source-generated
    /// <see cref="AgentJsonContext"/> as <see cref="Load"/> (Native AOT-safe).
    /// </summary>
    public static AgentOptions DeserializeFromJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        AgentOptions options = JsonSerializer.Deserialize(json, AgentJsonContext.Default.AgentOptions)
            ?? throw new JsonException("Agent configuration JSON deserialized to null.");
        Normalize(options, discoverWebUploads: false);
        return options;
    }

    /// <summary>
    /// Loads configuration from an optional JSON file and overlays standard TUM_* environment variables.
    /// </summary>
    public static AgentOptions Load(string? configFilePath = null)
    {
        AgentOptions options = new();

        string? resolvedPath = configFilePath;
        if (string.IsNullOrWhiteSpace(resolvedPath))
        {
            string localConfig = Path.Combine(Environment.CurrentDirectory, "appsettings.json");
            if (File.Exists(localConfig))
            {
                resolvedPath = localConfig;
            }
        }

        if (!string.IsNullOrWhiteSpace(resolvedPath))
        {
            if (!File.Exists(resolvedPath))
            {
                throw new FileNotFoundException($"Agent configuration file not found: '{resolvedPath}'.", resolvedPath);
            }

            string json = File.ReadAllText(resolvedPath);
            AgentOptions? deserialized = JsonSerializer.Deserialize(json, AgentJsonContext.Default.AgentOptions);
            if (deserialized != null)
            {
                options = deserialized;
            }
        }

        ApplyEnvironmentOverrides(options);
        Normalize(options);
        return options;
    }

    /// <summary>
    /// Applies standard environment variable overrides onto an existing <see cref="AgentOptions"/> instance.
    /// </summary>
    public static void ApplyEnvironmentOverrides(AgentOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        string? serverUrl = Environment.GetEnvironmentVariable("TUM_SERVER_URL");
        if (!string.IsNullOrWhiteSpace(serverUrl))
        {
            options.ServerUrl = serverUrl.Trim();
        }

        string? agentId = Environment.GetEnvironmentVariable("TUM_AGENT_ID");
        if (!string.IsNullOrWhiteSpace(agentId))
        {
            options.AgentId = agentId.Trim();
        }

        string? agentToken = Environment.GetEnvironmentVariable("TUM_AGENT_TOKEN");
        if (!string.IsNullOrWhiteSpace(agentToken))
        {
            options.AgentToken = agentToken.Trim();
        }

        string? fimPaths = Environment.GetEnvironmentVariable("TUM_FIM_PATHS");
        if (!string.IsNullOrWhiteSpace(fimPaths))
        {
            options.FimPaths = SplitPathList(fimPaths);
        }

        string? webUploads = Environment.GetEnvironmentVariable("TUM_FIM_WEB_UPLOADS");
        if (!string.IsNullOrWhiteSpace(webUploads) && bool.TryParse(webUploads.Trim(), out bool parsedWebUploads))
        {
            options.FimWebUploadDefaults = parsedWebUploads;
        }

        string? webRoots = Environment.GetEnvironmentVariable("TUM_FIM_WEB_ROOTS");
        if (!string.IsNullOrWhiteSpace(webRoots))
        {
            options.FimWebRoots = SplitPathList(webRoots);
        }

        string? logFiles = Environment.GetEnvironmentVariable("TUM_LOG_FILES");
        if (!string.IsNullOrWhiteSpace(logFiles))
        {
            options.LogFiles = SplitPathList(logFiles);
        }

        string? heartbeatSec = Environment.GetEnvironmentVariable("TUM_HEARTBEAT_INTERVAL_SEC");
        if (!string.IsNullOrWhiteSpace(heartbeatSec) && int.TryParse(heartbeatSec.Trim(), out int parsedInterval) && parsedInterval > 0)
        {
            options.HeartbeatIntervalSeconds = parsedInterval;
        }

        string? allowInsecure = Environment.GetEnvironmentVariable("TUM_ALLOW_INSECURE_TRANSPORT");
        if (!string.IsNullOrWhiteSpace(allowInsecure) && bool.TryParse(allowInsecure.Trim(), out bool parsedInsecure))
        {
            options.AllowInsecureTransport = parsedInsecure;
        }

        string? enableWinEvt = Environment.GetEnvironmentVariable("TUM_ENABLE_WINDOWS_EVENTLOG");
        if (!string.IsNullOrWhiteSpace(enableWinEvt) && bool.TryParse(enableWinEvt.Trim(), out bool parsedWinEvt))
        {
            options.EnableWindowsEventLog = parsedWinEvt;
        }

        string? winChannels = Environment.GetEnvironmentVariable("TUM_WINDOWS_EVENT_CHANNELS");
        if (!string.IsNullOrWhiteSpace(winChannels))
        {
            options.WindowsEventChannels = SplitCommaOrSemicolonList(winChannels, StringComparer.OrdinalIgnoreCase);
        }

        string? enableJournald = Environment.GetEnvironmentVariable("TUM_ENABLE_JOURNALD");
        if (!string.IsNullOrWhiteSpace(enableJournald) && bool.TryParse(enableJournald.Trim(), out bool parsedJournald))
        {
            options.EnableJournald = parsedJournald;
        }

        string? journaldUnits = Environment.GetEnvironmentVariable("TUM_JOURNALD_UNITS");
        if (!string.IsNullOrWhiteSpace(journaldUnits))
        {
            options.JournaldUnits = SplitCommaOrSemicolonList(journaldUnits, StringComparer.Ordinal);
        }

        string? journaldPriority = Environment.GetEnvironmentVariable("TUM_JOURNALD_PRIORITY");
        if (!string.IsNullOrWhiteSpace(journaldPriority))
        {
            options.JournaldPriority = journaldPriority.Trim();
        }

        string? cursorDir = Environment.GetEnvironmentVariable("TUM_CURSOR_STATE_DIR");
        if (!string.IsNullOrWhiteSpace(cursorDir))
        {
            options.CursorStateDirectory = cursorDir.Trim();
        }

        string? socketEnabled = Environment.GetEnvironmentVariable("TUM_SOCKET_COLLECTOR_ENABLED");
        if (!string.IsNullOrWhiteSpace(socketEnabled) && bool.TryParse(socketEnabled.Trim(), out bool parsedSocketEnabled))
        {
            options.SocketCollectorEnabled = parsedSocketEnabled;
        }

        string? socketInterval = Environment.GetEnvironmentVariable("TUM_SOCKET_COLLECTOR_INTERVAL_SEC");
        if (!string.IsNullOrWhiteSpace(socketInterval) && int.TryParse(socketInterval.Trim(), out int parsedSocketInterval) && parsedSocketInterval > 0)
        {
            options.SocketCollectorIntervalSeconds = parsedSocketInterval;
        }

        string? socketMaxConn = Environment.GetEnvironmentVariable("TUM_SOCKET_COLLECTOR_MAX_CONNECTIONS");
        if (!string.IsNullOrWhiteSpace(socketMaxConn) && int.TryParse(socketMaxConn.Trim(), out int parsedSocketMaxConn) && parsedSocketMaxConn > 0)
        {
            options.SocketCollectorMaxConnections = parsedSocketMaxConn;
        }

        string? postureEnabled = Environment.GetEnvironmentVariable("TUM_ENABLE_POSTURE_COLLECTOR");
        if (!string.IsNullOrWhiteSpace(postureEnabled) && bool.TryParse(postureEnabled.Trim(), out bool parsedPostureEnabled))
        {
            options.EnablePostureCollector = parsedPostureEnabled;
        }

        string? postureInterval = Environment.GetEnvironmentVariable("TUM_POSTURE_POLL_INTERVAL_SEC");
        if (!string.IsNullOrWhiteSpace(postureInterval) && int.TryParse(postureInterval.Trim(), out int parsedPostureInterval) && parsedPostureInterval > 0)
        {
            options.PosturePollIntervalSeconds = parsedPostureInterval;
        }
    }

    private static List<string> SplitCommaOrSemicolonList(string raw, StringComparer comparer)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new List<string>();
        }

        return raw
            .Split(PathSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Distinct(comparer)
            .ToList();
    }

    private static readonly char[] PathSeparators = [';', ','];

    public static List<string> SplitPathList(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new List<string>();
        }

        return raw
            .Split(PathSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal)
            .ToList();
    }

    public IReadOnlyList<string> Validate(bool requireServerCredentials)
    {
        var errors = new List<string>();

        if (requireServerCredentials)
        {
            if (string.IsNullOrWhiteSpace(ServerUrl) ||
                !Uri.TryCreate(ServerUrl, UriKind.Absolute, out Uri? uri) ||
                (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            {
                errors.Add("ServerUrl must be a valid absolute http:// or https:// URL (set TUM_SERVER_URL or config serverUrl).");
            }
            else if (uri.Scheme == Uri.UriSchemeHttp && !uri.IsLoopback && !AllowInsecureTransport)
            {
                errors.Add("Non-loopback ServerUrl must use https:// to protect X-Agent-Token in transit (set AllowInsecureTransport=true or TUM_ALLOW_INSECURE_TRANSPORT=true only on explicitly trusted private networks).");
            }

            if (string.IsNullOrWhiteSpace(AgentId))
            {
                errors.Add("AgentId is required (set TUM_AGENT_ID or config agentId).");
            }

            if (string.IsNullOrWhiteSpace(AgentToken))
            {
                errors.Add("AgentToken is required (set TUM_AGENT_TOKEN or config agentToken).");
            }
        }

        if (HeartbeatIntervalSeconds < 1)
        {
            errors.Add("HeartbeatIntervalSeconds must be >= 1.");
        }

        if (FlushIntervalSeconds < 1)
        {
            errors.Add("FlushIntervalSeconds must be >= 1.");
        }

        if (MaxFimFileSizeBytes <= 0)
        {
            errors.Add("MaxFimFileSizeBytes must be > 0.");
        }

        if (FalcoEnabled)
        {
            if (string.IsNullOrWhiteSpace(FalcoAlertFilePath))
            {
                errors.Add("FalcoAlertFilePath is required when FalcoEnabled is true.");
            }

            if (!Services.FalcoAlertReader.IsValidPriority(FalcoMinimumPriority))
            {
                errors.Add("FalcoMinimumPriority must be Emergency, Alert, Critical, Error, Warning, Notice, Informational or Debug.");
            }
        }

        return errors;
    }

    private static void Normalize(AgentOptions options, bool discoverWebUploads = true)
    {
        options.ServerUrl = (options.ServerUrl ?? string.Empty).Trim().TrimEnd('/');
        options.AgentId = (options.AgentId ?? string.Empty).Trim();
        options.AgentToken = (options.AgentToken ?? string.Empty).Trim();
        options.MaxBatchSize = Math.Clamp(options.MaxBatchSize <= 0 ? DefaultMaxBatchSize : options.MaxBatchSize, 1, MaxAllowedBatchSize);
        options.FimDebounceMilliseconds = Math.Clamp(options.FimDebounceMilliseconds, 0, 10_000);
        options.LogTailMaxLinesPerPoll = Math.Clamp(options.LogTailMaxLinesPerPoll <= 0 ? DefaultLogTailMaxLinesPerPoll : options.LogTailMaxLinesPerPoll, 1, 2000);
        options.HttpTimeoutSeconds = Math.Clamp(options.HttpTimeoutSeconds <= 0 ? DefaultHttpTimeoutSeconds : options.HttpTimeoutSeconds, 1, 120);
        options.MaxRetryAttempts = Math.Clamp(options.MaxRetryAttempts, 0, 10);
        options.YaraBinaryPath = string.IsNullOrWhiteSpace(options.YaraBinaryPath) ? "yara" : options.YaraBinaryPath.Trim();
        options.YaraRulesPath = (options.YaraRulesPath ?? string.Empty).Trim();
        options.YaraMaxFileSizeBytes = options.YaraMaxFileSizeBytes <= 0 ? DefaultYaraMaxFileSizeBytes : options.YaraMaxFileSizeBytes;
        options.YaraScanTimeoutSeconds = Math.Clamp(options.YaraScanTimeoutSeconds <= 0 ? DefaultYaraScanTimeoutSeconds : options.YaraScanTimeoutSeconds, 1, 600);
        options.FimPaths ??= new List<string>();
        options.LogFiles ??= new List<string>();
        options.FimWebRoots ??= new List<string>();
        options.WindowsEventChannels ??= new List<string>
        {
            "Security",
            "System",
            "Application",
            "Microsoft-Windows-Sysmon/Operational",
        };
        options.JournaldUnits ??= new List<string>();
        options.FalcoMaxLineBytes = Math.Clamp(options.FalcoMaxLineBytes <= 0 ? DefaultFalcoMaxLineBytes : options.FalcoMaxLineBytes, 1024, MaxFalcoLineBytes);
        options.FalcoMaxEventsPerSecond = Math.Clamp(options.FalcoMaxEventsPerSecond <= 0 ? DefaultFalcoMaxEventsPerSecond : options.FalcoMaxEventsPerSecond, 1, 10_000);
        options.SocketCollectorIntervalSeconds = Math.Clamp(
            options.SocketCollectorIntervalSeconds <= 0 ? DefaultSocketCollectorIntervalSeconds : options.SocketCollectorIntervalSeconds,
            MinSocketCollectorIntervalSeconds,
            MaxSocketCollectorIntervalSeconds);
        options.SocketCollectorMaxConnections = Math.Clamp(
            options.SocketCollectorMaxConnections <= 0 ? DefaultSocketCollectorMaxConnections : options.SocketCollectorMaxConnections,
            1,
            MaxAllowedSocketCollectorConnections);
        options.PosturePollIntervalSeconds = Math.Clamp(
            options.PosturePollIntervalSeconds <= 0 ? DefaultPosturePollIntervalSeconds : options.PosturePollIntervalSeconds,
            MinPosturePollIntervalSeconds,
            MaxPosturePollIntervalSeconds);
        if (discoverWebUploads)
        {
            ApplyWebUploadPolicy(options);
        }
    }

    /// <summary>Adds the web upload directories that exist to <see cref="FimPaths"/> when the default policy is on.</summary>
    public static void ApplyWebUploadPolicy(AgentOptions options)
    {
        if (!options.FimWebUploadDefaults)
        {
            return;
        }

        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var known = new HashSet<string>(options.FimPaths.Select(p => Path.GetFullPath(p)), comparer);
        var roots = options.FimWebRoots.Count > 0 ? options.FimWebRoots : WebUploadFimPolicy.DefaultWebRoots;
        foreach (string dir in WebUploadFimPolicy.Discover(roots))
        {
            if (known.Add(dir))
            {
                options.FimPaths.Add(dir);
            }
        }
    }
}
