// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Detection;

/// <summary>Kinds of behavioral anomaly the cadence/entropy scorer reports.</summary>
public static class BehavioralFindingKinds
{
    /// <summary>Requests from one source arriving at near-uniform, sub-human intervals.</summary>
    public const string MachineCadence = "machine-cadence";

    /// <summary>Failures from one source accumulating over hours/days while staying under burst thresholds.</summary>
    public const string LowAndSlow = "low-and-slow";

    /// <summary>A payload, URL or argument containing a long high-entropy (encoded or obfuscated) token.</summary>
    public const string HighEntropyPayload = "high-entropy-payload";

    /// <summary>A service/agent process whose subtree ran a LotL tool, read credentials and connected out.</summary>
    public const string LotlIntentChain = "lotl-intent-chain";
}

/// <summary>An explainable behavioral anomaly: what was seen and the numbers that made it one.</summary>
public sealed record BehavioralFinding
{
    public string Kind { get; init; } = string.Empty;
    public string Source { get; init; } = string.Empty;

    /// <summary>0-100 contribution to risk.</summary>
    public double Score { get; init; }

    public string Summary { get; init; } = string.Empty;

    /// <summary>The measured features (e.g. mean interval, coefficient of variation, entropy bits/char).</summary>
    public IReadOnlyDictionary<string, string> Features { get; init; } = new Dictionary<string, string>();
}
