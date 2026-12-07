// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Concurrent;
using System.Threading;

namespace Tum.Log.Infrastructure.Ebpf;

/// <summary>
/// Per-key detection trackers whose keys come from untrusted input (process names, spoofable source IPs): at most
/// <see cref="MaxKeys"/> entries. A new key at the cap first sweeps idle trackers (at most once a second, so a full
/// map of active keys does not make every event O(n)); if the map is still full the event goes untracked.
/// </summary>
internal static class BoundedTrackerMap
{
    // ponytail: cap + throttled idle sweep; an LRU would only matter if active keys outnumber the cap
    public const int MaxKeys = 10_000;

    /// <summary>The key's tracker, or null when the map is full of active keys (the caller counts the event as untracked).</summary>
    public static T? GetOrAdd<T>(ConcurrentDictionary<string, T> map, string key, Func<T> create, Func<T, bool> isIdle, ref long lastSweepTicks)
        where T : class
    {
        if (map.TryGetValue(key, out var existing))
        {
            return existing;
        }

        if (map.Count >= MaxKeys)
        {
            long now = Environment.TickCount64, last = Interlocked.Read(ref lastSweepTicks);
            if (now - last >= 1000 && Interlocked.CompareExchange(ref lastSweepTicks, now, last) == last)
            {
                foreach (var entry in map)
                {
                    if (isIdle(entry.Value))
                    {
                        map.TryRemove(entry);
                    }
                }
            }

            if (map.Count >= MaxKeys)
            {
                return null;
            }
        }

        return map.GetOrAdd(key, _ => create());
    }
}
