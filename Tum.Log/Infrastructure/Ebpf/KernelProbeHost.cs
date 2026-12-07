// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Tum.Log.Infrastructure.Ebpf;

/// <summary>
/// Runs a kernel eBPF program (tracepoints/kprobes, compiled and loaded by bpftrace against the running kernel's BTF)
/// and hands every event line to a callback. bpftrace runs with "-f json", so every printf arrives JSON-escaped: a file
/// name containing a newline cannot forge a second event. Events reach user space through the kernel's perf/ring buffer;
/// what the kernel drops under load is counted in <see cref="Lost"/>.
/// ponytail: bpftrace instead of a libbpf loader + clang-built objects: no BPF toolchain in the build, one runtime
/// dependency (bpftrace >= 0.17, CAP_BPF/CAP_PERFMON or root). Swap in libbpf if per-event cost ever matters.
/// </summary>
public sealed class KernelProbeHost : IAsyncDisposable
{
    private readonly string _bpftrace;
    private readonly string _script;
    private readonly Action<string> _onEvent;
    private Process? _process;
    private Task? _reader;
    private long _received;
    private long _lost;
    private long _startedTicks;

    public KernelProbeHost(string script, Action<string> onEvent, string bpftracePath = "bpftrace")
    {
        _script = script ?? throw new ArgumentNullException(nameof(script));
        _onEvent = onEvent ?? throw new ArgumentNullException(nameof(onEvent));
        _bpftrace = bpftracePath;
        Status = "not started";
    }

    /// <summary>True once the script's BEGIN ran, i.e. every probe is attached.</summary>
    public bool IsAttached { get; private set; }

    /// <summary>Human-readable state, including why probes are not running (the fallback diagnostic).</summary>
    public string Status { get; private set; }

    public long Received => Interlocked.Read(ref _received);
    public long Lost => Interlocked.Read(ref _lost);

    /// <summary>Events per second since attach (the running benchmark).</summary>
    public double EventsPerSecond
    {
        get
        {
            long started = Interlocked.Read(ref _startedTicks);
            double seconds = started == 0 ? 0 : Stopwatch.GetElapsedTime(started).TotalSeconds;
            return seconds > 0 ? Received / seconds : 0;
        }
    }

    /// <summary>Starts the probes. Returns false (with <see cref="Status"/> saying why) when the kernel path is unavailable.</summary>
    public async Task<bool> StartAsync(TimeSpan attachTimeout, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsLinux())
        {
            Status = "unavailable: kernel eBPF probes need Linux";
            return false;
        }

        var start = new ProcessStartInfo(_bpftrace)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        // 1024 pages per CPU for the kernel->user event buffer (bpftrace default: 64): fewer drops under bursts.
        start.Environment["BPFTRACE_PERF_RB_PAGES"] = "1024";
        string maxStrLen = KernelProbeScripts.MaxStrLen.ToString(CultureInfo.InvariantCulture);
        start.Environment["BPFTRACE_MAX_STRLEN"] = maxStrLen;   // bpftrace >= 0.20
        start.Environment["BPFTRACE_STRLEN"] = maxStrLen;       // bpftrace 0.17-0.19 (Debian 12 Bookworm)
        start.ArgumentList.Add("-B");
        start.ArgumentList.Add("line");   // a pipe would otherwise hold a few events in bpftrace's 4 KB stdout buffer
        start.ArgumentList.Add("-f");
        start.ArgumentList.Add("json");
        start.ArgumentList.Add("-e");
        start.ArgumentList.Add(_script);
        start.ArgumentList.Add(Environment.ProcessId.ToString(CultureInfo.InvariantCulture));   // $1: never trace ourselves

        try
        {
            _process = Process.Start(start) ?? throw new InvalidOperationException("bpftrace did not start");
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            Status = $"unavailable: cannot run '{_bpftrace}' ({ex.Message}); install bpftrace >= 0.17";
            return false;
        }

        var attached = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var stderr = _process.StandardError.ReadToEndAsync(CancellationToken.None);
        _reader = Task.Run(() => ReadLoopAsync(_process, attached), CancellationToken.None);

        var done = await Task.WhenAny(attached.Task, Task.Delay(attachTimeout, cancellationToken)).ConfigureAwait(false);
        if (done == attached.Task && attached.Task.Result)
        {
            IsAttached = true;
            Interlocked.Exchange(ref _startedTicks, Stopwatch.GetTimestamp());
            Status = "attached";
            return true;
        }

        await StopAsync().ConfigureAwait(false);
        string why = (await stderr.ConfigureAwait(false)).Trim();
        Status = "unavailable: " + (why.Length > 0 ? why[..Math.Min(why.Length, 500)] : "probes did not attach in time (needs root or CAP_BPF + CAP_PERFMON)");
        return false;
    }

    private async Task ReadLoopAsync(Process process, TaskCompletionSource<bool> attached)
    {
        try
        {
            string? line;
            while ((line = await process.StandardOutput.ReadLineAsync().ConfigureAwait(false)) != null)
            {
                HandleLine(line, attached);
            }
        }
        finally
        {
            attached.TrySetResult(false);
            if (IsAttached)
            {
                IsAttached = false;
                Status = $"stopped (bpftrace exited)";
            }
        }
    }

    /// <summary>One line of bpftrace JSON output. Public for tests.</summary>
    public void HandleLine(string line, TaskCompletionSource<bool>? attached = null)
    {
        if (line.Length == 0 || line[0] != '{')
        {
            return;
        }

        try
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            switch (root.GetProperty("type").GetString())
            {
                case "printf" when root.GetProperty("data").GetString() is "ready\n":
                    attached?.TrySetResult(true);   // the script's BEGIN: every probe is attached now
                    break;
                case "printf" when root.GetProperty("data").GetString() is { } data:
                    Interlocked.Increment(ref _received);
                    _onEvent(data.TrimEnd('\n'));
                    break;
                case "lost_events" when root.GetProperty("data").TryGetProperty("events", out var n) && n.TryGetInt64(out long count):
                    Interlocked.Add(ref _lost, count);
                    break;
            }
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            // Not an event line (bpftrace warnings): ignore.
        }
    }

    public async Task StopAsync()
    {
        var process = Interlocked.Exchange(ref _process, null);
        if (process == null)
        {
            return;
        }

        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);   // bpftrace detaches every probe on exit
            }

            await process.WaitForExitAsync().ConfigureAwait(false);
            if (_reader != null)
            {
                await _reader.ConfigureAwait(false);
            }
        }
        finally
        {
            process.Dispose();
            IsAttached = false;
            Status = "stopped";
        }
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);
}
