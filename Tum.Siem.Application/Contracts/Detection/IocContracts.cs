// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Application.Contracts.Detection;

/// <summary>The kind of indicator an IOC feed carries.</summary>
public enum IocType
{
    Ip,
    Domain,
    Md5,
    Sha1,
    Sha256
}

/// <summary>One event field that matched an indicator from a feed.</summary>
/// <param name="Feed">Name of the feed that carries the indicator.</param>
/// <param name="Type">Indicator type.</param>
/// <param name="Value">The normalised indicator that matched (for a parent-domain match, the indicator domain).</param>
/// <param name="Field">The event field the matching value was read from.</param>
public sealed record IocMatch(string Feed, IocType Type, string Value, string Field);

/// <summary>Per-feed state for the admin status endpoint.</summary>
public sealed record IocFeedStatusDto
{
    public string Name { get; init; } = string.Empty;
    public bool Enabled { get; init; }

    /// <summary>Indicator counts keyed by type name (<c>ip</c>, <c>domain</c>, <c>md5</c>, <c>sha1</c>, <c>sha256</c>).</summary>
    public IReadOnlyDictionary<string, int> IndicatorCounts { get; init; } = new Dictionary<string, int>();

    /// <summary>When the last successful sync finished; null if none has.</summary>
    public DateTimeOffset? LastSyncUtc { get; init; }

    /// <summary>The last sync failure; null after a success. The previous snapshot stays active after a failure.</summary>
    public string? LastError { get; init; }
}
