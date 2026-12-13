// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Threading.Channels;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

/// <summary>A rule that matched a scanned file, with the tags printed by <c>yara -g</c>.</summary>
public sealed record YaraMatch(string Rule, IReadOnlyList<string> Tags, string Path);

/// <summary>Result of one yara child process: <see cref="Started"/> is false when the binary could not be launched.</summary>
public sealed record YaraRunResult(bool Started, int ExitCode, string Stdout, string Stderr, bool TimedOut);

/// <summary>Runs the yara command line tool. Production uses <see cref="YaraProcessRunner"/>; tests substitute a double.</summary>
public interface IYaraProcessRunner
{
    Task<YaraRunResult> RunAsync(string binaryPath, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken);
}

/// <summary>Launches yara as a child process with an argument list (no shell) and kills its tree on timeout.</summary>
public sealed class YaraProcessRunner : IYaraProcessRunner
{
    public async Task<YaraRunResult> RunAsync(string binaryPath, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo(binaryPath)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var process = new Process { StartInfo = startInfo };
        try
        {
            process.Start();
        }
        catch (Exception ex) when (ex is Win32Exception or FileNotFoundException or InvalidOperationException)
        {
            return new YaraRunResult(false, -1, string.Empty, ex.Message, false);
        }

        Task<string> stdout = process.StandardOutput.ReadToEndAsync(CancellationToken.None); // ends when the process exits or is killed
        Task<string> stderr = process.StandardError.ReadToEndAsync(CancellationToken.None);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        try
        {
            await process.WaitForExitAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
            {
                // Already exited.
            }

            cancellationToken.ThrowIfCancellationRequested();
            return new YaraRunResult(true, -1, string.Empty, string.Empty, true);
        }

        return new YaraRunResult(true, process.ExitCode, await stdout.ConfigureAwait(false), await stderr.ConfigureAwait(false), false);
    }
}

/// <summary>Parses <c>yara -g</c> stdout: one <c>RuleName [tag1,tag2] path</c> line per match.</summary>
public static class YaraOutputParser
{
    public static IReadOnlyList<YaraMatch> Parse(string? stdout)
    {
        var matches = new List<YaraMatch>();
        if (string.IsNullOrWhiteSpace(stdout))
        {
            return matches;
        }

        foreach (string raw in stdout.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            int space = line.IndexOf(' ');
            if (space <= 0 || !IsRuleIdentifier(line.AsSpan(0, space)))
            {
                continue;   // blank, indented/-s detail lines and anything that is not a rule name (errors, warnings)
            }

            string rest = line[(space + 1)..];
            var tags = new List<string>();
            if (rest.StartsWith('['))
            {
                int close = rest.IndexOf("] ", StringComparison.Ordinal);
                if (close < 0)
                {
                    continue;
                }

                tags.AddRange(rest[1..close].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                rest = rest[(close + 2)..];
            }

            if (rest.Length > 0)
            {
                matches.Add(new YaraMatch(line[..space], tags, rest));
            }
        }

        return matches;
    }

    private static bool IsRuleIdentifier(ReadOnlySpan<char> name)
    {
        foreach (char c in name)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c != '_')
            {
                return false;
            }
        }

        return true;
    }
}

/// <summary>
/// Scans files that FIM reports as created or modified with the external <c>yara</c> tool and turns each match into a
/// <c>FIM.YARA_MATCH</c> agent event. One scan runs at a time from a bounded queue (full queue: drop and count),
/// oversized files and an unchanged (path, sha256) are skipped, a scan past the timeout is killed, and a missing
/// binary or rules file is logged once and switches scanning off without touching FIM.
/// </summary>
public sealed class YaraFimScanner : IDisposable
{
    public const string MatchEventName = "FIM.YARA_MATCH";
    public const int QueueCapacity = 64;
    private const int MaxRememberedScans = 10_000;
    private const int MaxPendingEvents = 1_000;

    private static readonly StringComparer PathComparer =
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private readonly string _binaryPath;
    private readonly string _rulesPath;
    private readonly long _maxFileSizeBytes;
    private readonly TimeSpan _scanTimeout;
    private readonly IYaraProcessRunner _runner;
    private readonly Action<string> _log;
    private readonly Channel<FimChangeEvent> _queue =
        Channel.CreateBounded<FimChangeEvent>(new BoundedChannelOptions(QueueCapacity) { SingleReader = true, FullMode = BoundedChannelFullMode.Wait });
    private readonly ConcurrentDictionary<string, byte> _scanned = new(PathComparer);
    private readonly ConcurrentQueue<AgentEventDto> _events = new();
    private readonly CancellationTokenSource _cts = new();
    private Task? _loop;
    private volatile bool _disabled;
    private int _loggedScanError;
    private long _scans;
    private long _matches;
    private long _skippedTooLarge;
    private long _skippedDuplicate;
    private long _dropped;
    private long _timeouts;
    private long _errors;

    public YaraFimScanner(
        string binaryPath,
        string rulesPath,
        long maxFileSizeBytes,
        TimeSpan scanTimeout,
        IYaraProcessRunner runner,
        Action<string> log)
    {
        _binaryPath = binaryPath;
        _rulesPath = rulesPath;
        _maxFileSizeBytes = maxFileSizeBytes;
        _scanTimeout = scanTimeout;
        _runner = runner ?? throw new ArgumentNullException(nameof(runner));
        _log = log ?? throw new ArgumentNullException(nameof(log));
    }

    /// <summary>Returns a scanner for the options, or null when YARA scanning is off.</summary>
    public static YaraFimScanner? Create(AgentOptions options, Action<string> log)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.YaraEnabled
            ? new YaraFimScanner(
                options.YaraBinaryPath,
                options.YaraRulesPath,
                options.YaraMaxFileSizeBytes,
                TimeSpan.FromSeconds(options.YaraScanTimeoutSeconds),
                new YaraProcessRunner(),
                log)
            : null;
    }

    public long Scans => Interlocked.Read(ref _scans);
    public long MatchedFiles => Interlocked.Read(ref _matches);
    public long SkippedTooLarge => Interlocked.Read(ref _skippedTooLarge);
    public long SkippedDuplicate => Interlocked.Read(ref _skippedDuplicate);
    public long Dropped => Interlocked.Read(ref _dropped);
    public long Timeouts => Interlocked.Read(ref _timeouts);
    public long Errors => Interlocked.Read(ref _errors);

    /// <summary>True once the binary or rules file was found missing; no further scans are attempted.</summary>
    public bool IsDisabled => _disabled;

    public void Start()
    {
        _loop ??= Task.Run(() => RunLoopAsync(_cts.Token), _cts.Token);
    }

    /// <summary>Queues a created or modified file for scanning. Never blocks and never throws, so FIM is unaffected.</summary>
    public bool Offer(FimChangeEvent change)
    {
        if (_disabled || change.ChangeType is not (FimChangeType.Created or FimChangeType.Modified) ||
            string.IsNullOrEmpty(change.NewHash) || string.IsNullOrEmpty(change.FilePath))
        {
            return false;
        }

        if (change.SizeBytes is not { } size || size > _maxFileSizeBytes)
        {
            Interlocked.Increment(ref _skippedTooLarge);
            return false;
        }

        if (_scanned.Count >= MaxRememberedScans)
        {
            _scanned.Clear();
        }

        string key = change.FilePath + "\n" + change.NewHash;
        if (!_scanned.TryAdd(key, 0))
        {
            Interlocked.Increment(ref _skippedDuplicate);
            return false;
        }

        if (_queue.Writer.TryWrite(change))
        {
            return true;
        }

        _scanned.TryRemove(key, out _);
        Interlocked.Increment(ref _dropped);
        return false;
    }

    /// <summary>Moves up to <paramref name="maxCount"/> pending match events out for sending.</summary>
    public IReadOnlyList<AgentEventDto> DrainEvents(int maxCount = 100)
    {
        var drained = new List<AgentEventDto>();
        while (drained.Count < Math.Max(1, maxCount) && _events.TryDequeue(out AgentEventDto? item))
        {
            drained.Add(item);
        }

        return drained;
    }

    /// <summary>Stops accepting files, finishes what is queued, and waits for the scan loop to end.</summary>
    public async Task DrainAndStopAsync()
    {
        _queue.Writer.TryComplete();
        if (_loop is not null)
        {
            await _loop.ConfigureAwait(false);
        }
    }

    public async Task ScanAsync(FimChangeEvent change, CancellationToken cancellationToken)
    {
        if (_disabled)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(_rulesPath) || !File.Exists(_rulesPath))
        {
            Disable($"YARA rules file not found ('{_rulesPath}'); YARA scanning is off, FIM is unaffected.");
            return;
        }

        var arguments = new List<string> { "-w", "-g" };
        if (_rulesPath.EndsWith(".yarc", StringComparison.OrdinalIgnoreCase))
        {
            arguments.Add("-C");   // precompiled rules
        }

        arguments.Add(_rulesPath);
        arguments.Add(change.FilePath);

        Interlocked.Increment(ref _scans);
        YaraRunResult result = await _runner.RunAsync(_binaryPath, arguments, _scanTimeout, cancellationToken).ConfigureAwait(false);

        if (!result.Started)
        {
            Disable($"YARA binary '{_binaryPath}' could not be started ({result.Stderr}); YARA scanning is off, FIM is unaffected.");
            return;
        }

        if (result.TimedOut)
        {
            Interlocked.Increment(ref _timeouts);
            _log($"YARA scan of '{change.FilePath}' exceeded {_scanTimeout.TotalSeconds:0}s and was stopped.");
            return;
        }

        if (result.ExitCode != 0)
        {
            Interlocked.Increment(ref _errors);
            if (Interlocked.Exchange(ref _loggedScanError, 1) == 0)
            {
                string firstLine = result.Stderr.Split('\n', 2)[0].Trim();
                _log($"YARA scan failed (exit {result.ExitCode}): {firstLine}. Further scan errors are counted, not logged.");
            }

            return;
        }

        IReadOnlyList<YaraMatch> matches = YaraOutputParser.Parse(result.Stdout);
        if (matches.Count == 0)
        {
            return;
        }

        Interlocked.Increment(ref _matches);
        if (_events.Count >= MaxPendingEvents)
        {
            _events.TryDequeue(out _);
        }

        _events.Enqueue(BuildEvent(change, matches));
    }

    private static AgentEventDto BuildEvent(FimChangeEvent change, IReadOnlyList<YaraMatch> matches)
    {
        string[] rules = matches.Select(m => m.Rule).Distinct(StringComparer.Ordinal).ToArray();
        string[] tags = matches.SelectMany(m => m.Tags).Distinct(StringComparer.Ordinal).ToArray();
        return new AgentEventDto
        {
            EventName = MatchEventName,
            Severity = "Critical",
            Category = "SecurityThreat",
            Message = $"YARA matched rule(s) {string.Join(", ", rules)} in '{change.FilePath}' " +
                      $"(sha256={change.NewHash}, tags={(tags.Length > 0 ? string.Join(",", tags) : "none")}).",
            SourcePath = change.FilePath,
            FileHashAfter = change.NewHash,
            YaraRules = rules,
            YaraTags = tags,
            TimestampUtc = DateTimeOffset.UtcNow
        };
    }

    private void Disable(string reason)
    {
        if (!_disabled)
        {
            _disabled = true;
            _log(reason);
        }
    }

    private async Task RunLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            await foreach (FimChangeEvent change in _queue.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                try
                {
                    await ScanAsync(change, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref _errors);
                    _log($"YARA scan of '{change.FilePath}' failed: {ex.Message}");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Shutting down.
        }
    }

    public void Dispose()
    {
        _queue.Writer.TryComplete();
        _cts.Cancel();
        try
        {
            _loop?.Wait(TimeSpan.FromSeconds(5), CancellationToken.None); // _cts is already cancelled here
        }
        catch (AggregateException)
        {
            // Loop already faulted or cancelled.
        }

        _cts.Dispose();
    }
}
