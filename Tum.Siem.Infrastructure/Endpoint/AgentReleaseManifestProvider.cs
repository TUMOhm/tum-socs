// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// Thread-safe provider for <see cref="AgentReleaseManifest"/> that caches a successful load for the
/// lifetime of the process, while retrying failed (<see langword="null"/>) loads at most once per
/// <see cref="DefaultRetryInterval"/> so transient startup/network errors do not permanently disable
/// manifest-backed downloads without hammering a broken endpoint on every request.
/// </summary>
public sealed class AgentReleaseManifestProvider
{
    public static readonly TimeSpan DefaultRetryInterval = TimeSpan.FromSeconds(60);

    private readonly Func<AgentReleaseManifest?> _loader;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _retryInterval;
    private readonly object _lock = new();
    private AgentReleaseManifest? _cached;
    private DateTimeOffset? _lastFailureUtc;

    public AgentReleaseManifestProvider(
        Func<AgentReleaseManifest?> loader,
        TimeProvider? timeProvider = null,
        TimeSpan? retryInterval = null)
    {
        _loader = loader ?? throw new ArgumentNullException(nameof(loader));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _retryInterval = retryInterval ?? DefaultRetryInterval;
        if (_retryInterval < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(retryInterval), "Retry interval must be non-negative.");
        }
    }

    public AgentReleaseManifest? Get()
    {
        AgentReleaseManifest? cached = Volatile.Read(ref _cached);
        if (cached != null)
        {
            return cached;
        }

        lock (_lock)
        {
            if (_cached != null)
            {
                return _cached;
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            if (_lastFailureUtc.HasValue && now >= _lastFailureUtc.Value && (now - _lastFailureUtc.Value) < _retryInterval)
            {
                return null;
            }

            AgentReleaseManifest? loaded = _loader();
            if (loaded != null)
            {
                Volatile.Write(ref _cached, loaded);
                _lastFailureUtc = null;
                return loaded;
            }

            _lastFailureUtc = _timeProvider.GetUtcNow();
            return null;
        }
    }
}
