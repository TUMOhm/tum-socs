// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Domain.Configuration;

/// <summary>How a threat-intelligence feed body is parsed.</summary>
public enum IocFeedFormat
{
    /// <summary>MISP <c>/attributes/restSearch</c> JSON (<c>{"response":{"Attribute":[...]}}</c>), fetched with POST.</summary>
    MispJson,

    /// <summary>abuse.ch Feodo Tracker IP blocklist (one IP per line, <c>#</c> comments).</summary>
    FeodoIpBlocklist,

    /// <summary>abuse.ch URLhaus hostfile (<c>127.0.0.1 host</c> lines).</summary>
    UrlhausHostfile,

    /// <summary>abuse.ch ThreatFox CSV export (quoted CSV with an <c>ioc_type</c> column).</summary>
    ThreatFoxCsv,

    /// <summary>abuse.ch MalwareBazaar SHA256 text list (one hash per line).</summary>
    MalwareBazaarSha256
}

/// <summary>One threat-intelligence feed. Disabled unless <see cref="Enabled"/> is set.</summary>
public sealed class IocFeedOptions
{
    public const int MinIntervalMinutes = 5;
    public const int MaxIntervalMinutes = 7 * 24 * 60;

    public string Name { get; set; } = string.Empty;
    public IocFeedFormat Format { get; set; } = IocFeedFormat.MispJson;
    public string Url { get; set; } = string.Empty;
    public bool Enabled { get; set; }
    public int IntervalMinutes { get; set; } = 60;

    /// <summary>MISP automation key, sent as the <c>Authorization</c> header. Supply it from a secret or environment variable; it is never logged or returned by the API.</summary>
    public string? ApiKey { get; set; }

    public int EffectiveIntervalMinutes => Math.Clamp(IntervalMinutes, MinIntervalMinutes, MaxIntervalMinutes);
}

/// <summary>Threat-intelligence IOC matching. The whole feature is off by default.</summary>
public sealed class IocOptions
{
    public const string SectionName = "Siem:Ioc";

    public bool Enabled { get; set; }
    public List<IocFeedOptions> Feeds { get; set; } = new();
}
