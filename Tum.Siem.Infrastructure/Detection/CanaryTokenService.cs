// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Canary tokens and decoy routes persisted in the storage directory. Values are random (CSPRNG) and long enough that
/// no legitimate traffic contains one by chance, which is what makes a sighting a zero-false-positive signal.
/// ponytail: linear scan over active tokens per check, fine for the tens of canaries an operator plants; an
/// Aho-Corasick automaton is the upgrade path for thousands.
/// </summary>
public sealed class CanaryTokenService : ICanaryTokenService
{
    private const string StoreFileName = "canary_tokens.json";
    private const string Base62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _storePath;
    private readonly IAlertDispatcher? _alerts;
    private readonly ILogger<CanaryTokenService> _logger;
    private readonly TimeProvider _time;
    private static readonly TimeSpan TriggerThrottle = TimeSpan.FromSeconds(10);
    private readonly object _lock = new();
    private readonly object _throttleLock = new();
    private List<CanaryTokenDto> _tokens;
    private readonly bool _storeUnreadable;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset> _lastReported = new(StringComparer.Ordinal);

    public CanaryTokenService(
        IOptions<SiemServerOptions> options,
        ILogger<CanaryTokenService> logger,
        IAlertDispatcher? alerts = null,
        TimeProvider? timeProvider = null)
    {
        var opts = options?.Value ?? new SiemServerOptions();
        string dir = Path.IsPathRooted(opts.StorageDirectory) ? opts.StorageDirectory : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);
        Directory.CreateDirectory(dir);
        _storePath = Path.Combine(dir, StoreFileName);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _alerts = alerts;
        _time = timeProvider ?? TimeProvider.System;
        (_tokens, _storeUnreadable) = Load();
    }

    public CanaryTokenDto Mint(MintCanaryTokenRequest request, string? actor)
    {
        ArgumentNullException.ThrowIfNull(request);
        string kind = (request.Kind ?? string.Empty).Trim().ToLowerInvariant();
        if (!CanaryTokenKinds.All.Contains(kind))
        {
            throw new ArgumentException($"Unknown canary kind '{request.Kind}'. Allowed: {string.Join(", ", CanaryTokenKinds.All)}.");
        }

        var token = new CanaryTokenDto
        {
            Id = "cnry-" + Random(12).ToLowerInvariant(),
            Kind = kind,
            Label = (request.Label ?? string.Empty).Trim(),
            Value = kind switch
            {
                CanaryTokenKinds.ApiKey => "tum_sk_live_" + Random(32),
                CanaryTokenKinds.AwsKey => "AKIA" + Random(16).ToUpperInvariant(),
                CanaryTokenKinds.OidcClient => "svc-" + Random(20).ToLowerInvariant(),
                CanaryTokenKinds.EnvSecret => "tum_env_" + Random(40),
                _ => "/api/v1/internal/" + Random(10).ToLowerInvariant() + "/export"
            },
            Secret = kind == CanaryTokenKinds.AwsKey ? Random(40) : null,
            CreatedBy = string.IsNullOrWhiteSpace(actor) ? "system" : actor.Trim(),
            CreatedAtUtc = _time.GetUtcNow()
        };

        lock (_lock)
        {
            EnsureWritable();
            Commit(new List<CanaryTokenDto>(_tokens) { token });
        }

        return token;
    }

    public IReadOnlyList<CanaryTokenDto> List()
    {
        lock (_lock)
        {
            return _tokens.OrderByDescending(t => t.CreatedAtUtc).ToList();
        }
    }

    public bool Revoke(string id)
    {
        lock (_lock)
        {
            EnsureWritable();
            int i = _tokens.FindIndex(t => string.Equals(t.Id, id, StringComparison.Ordinal) && !t.Revoked);
            if (i < 0)
            {
                return false;
            }

            var next = new List<CanaryTokenDto>(_tokens);
            next[i] = next[i] with { Revoked = true, RevokedAtUtc = _time.GetUtcNow() };
            Commit(next);   // memory changes only once the file has it: a failed write leaves the token active everywhere
            return true;
        }
    }

    public CanaryTokenDto? FindIn(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }

        lock (_lock)
        {
            return _tokens.FirstOrDefault(t => !t.Revoked &&
                (text.Contains(t.Value, StringComparison.Ordinal) || (t.Secret != null && text.Contains(t.Secret, StringComparison.Ordinal))));
        }
    }

    public CanaryTokenDto? FindDecoyRoute(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return null;
        }

        string normalized = path.TrimEnd('/');
        lock (_lock)
        {
            return _tokens.FirstOrDefault(t => !t.Revoked && t.Kind == CanaryTokenKinds.DecoyRoute &&
                string.Equals(t.Value, normalized, StringComparison.OrdinalIgnoreCase));
        }
    }

    public async Task ReportTriggerAsync(CanaryTokenDto token, string channel, string sourceIp, string context, CancellationToken cancellationToken = default)
    {
        DateTimeOffset now = _time.GetUtcNow();

        // Admission control: the same canary from the same source within the throttle window is one sighting, so a
        // client hammering a decoy cannot turn each request into a store rewrite and an alert.
        string throttleKey = token.Id + "|" + sourceIp;
        lock (_throttleLock)   // check and reservation together: two concurrent sightings admit exactly one
        {
            if (_lastReported.TryGetValue(throttleKey, out var last) && now - last < TriggerThrottle)
            {
                return;
            }

            _lastReported[throttleKey] = now;
            if (_lastReported.Count > 10_000)
            {
                foreach (var stale in _lastReported.Where(kv => now - kv.Value >= TriggerThrottle).Select(kv => kv.Key).ToList())
                {
                    _lastReported.TryRemove(stale, out _);
                }
            }
        }

        // The counter is bookkeeping: a failed write must never cost the critical log or the alert.
        try
        {
            lock (_lock)
            {
                int i = _tokens.FindIndex(t => t.Id == token.Id);
                if (i >= 0 && !_storeUnreadable)
                {
                    var next = new List<CanaryTokenDto>(_tokens);
                    next[i] = next[i] with { TriggerCount = next[i].TriggerCount + 1, LastTriggeredAtUtc = now, LastTriggerSource = $"{channel} from {sourceIp}" };
                    Commit(next);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Could not record the trigger count for canary {CanaryId}; alerting anyway.", token.Id);
        }

        _logger.LogCritical(
            "CANARY_TRIGGERED {CanaryId} ({Kind}, {Label}) via {Channel} from {SourceIp}",
            token.Id, token.Kind, LogText.Sanitize(token.Label), channel, LogText.Sanitize(sourceIp));

        if (_alerts == null)
        {
            return;
        }

        try
        {
            // CancellationToken.None, not the caller's: a client disconnecting from a decoy must not cancel the alert.
            await _alerts.DispatchAlertAsync(new AlertNotification
            {
                Title = $"Canary triggered: {token.Kind} '{token.Label}'",
                Description = $"Canary {token.Id} was used via {channel} from {sourceIp}. Nothing legitimate uses this value: treat as an intrusion or a leak. Context: {LogText.Sanitize(context)}",
                RiskScore = 100,
                SeverityBand = RiskSeverityBand.Critical,
                ClientIp = string.IsNullOrWhiteSpace(sourceIp) ? "0.0.0.0" : sourceIp,
                StandardAction = "CANARY_TRIGGERED",
                MitreTechniques = ["T1552 - Unsecured Credentials"]
            }, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to dispatch the canary alert for {CanaryId}.", token.Id);
        }
    }

    private static string Random(int length) => RandomNumberGenerator.GetString(Base62, length);

    /// <summary>The stored tokens, and whether an existing store could not be read (absent is simply empty).</summary>
    private (List<CanaryTokenDto> Tokens, bool Unreadable) Load()
    {
        if (!File.Exists(_storePath))
        {
            return (new List<CanaryTokenDto>(), false);
        }

        try
        {
            return (AotJson.Deserialize<List<CanaryTokenDto>>(File.ReadAllText(_storePath)) ?? new List<CanaryTokenDto>(), false);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Canary token store at {Path} is unreadable: minting and revoking are blocked so it is never overwritten; fix the file and restart.", _storePath);
            return (new List<CanaryTokenDto>(), true);
        }
    }

    private void EnsureWritable()
    {
        if (_storeUnreadable)
        {
            throw new InvalidOperationException($"The canary token store at {_storePath} could not be read at start-up; refusing to overwrite it. Fix or restore the file and restart.");
        }
    }

    /// <summary>Writes the candidate list, then publishes it (callers hold <see cref="_lock"/>).</summary>
    private void Commit(List<CanaryTokenDto> next)
    {
        string temp = _storePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temp, AotJson.Serialize(next, JsonOptions));
            File.Move(temp, _storePath, overwrite: true);
        }
        finally
        {
            try { File.Delete(temp); } catch { }
        }

        _tokens = next;
    }
}
