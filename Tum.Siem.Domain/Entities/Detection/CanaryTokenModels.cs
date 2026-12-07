// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Detection;

/// <summary>Kinds of deception asset an operator can mint.</summary>
public static class CanaryTokenKinds
{
    /// <summary>A decoy API key (tum_sk_live_...): planted in config, docs or a vault entry.</summary>
    public const string ApiKey = "api-key";

    /// <summary>A decoy AWS-style access key pair (AKIA... / secret).</summary>
    public const string AwsKey = "aws-key";

    /// <summary>A decoy OIDC client id.</summary>
    public const string OidcClient = "oidc-client";

    /// <summary>A decoy .env style secret value.</summary>
    public const string EnvSecret = "env-secret";

    /// <summary>A decoy HTTP route on this server (any request to it is a probe).</summary>
    public const string DecoyRoute = "decoy-route";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ApiKey, AwsKey, OidcClient, EnvSecret, DecoyRoute
    };
}

/// <summary>A tracked canary: nothing legitimate ever uses it, so any sighting is an attacker or a leak.</summary>
public sealed record CanaryTokenDto
{
    public string Id { get; set; } = string.Empty;
    public string Kind { get; set; } = CanaryTokenKinds.ApiKey;
    public string Label { get; set; } = string.Empty;

    /// <summary>The value to plant (or, for a decoy route, its path).</summary>
    public string Value { get; set; } = string.Empty;

    /// <summary>For an AWS-style key: the decoy secret that goes with <see cref="Value"/>.</summary>
    public string? Secret { get; init; }

    public string CreatedBy { get; set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; init; }
    public bool Revoked { get; init; }
    public DateTimeOffset? RevokedAtUtc { get; init; }
    public int TriggerCount { get; init; }
    public DateTimeOffset? LastTriggeredAtUtc { get; init; }
    public string? LastTriggerSource { get; init; }
}

public sealed record MintCanaryTokenRequest
{
    public string Kind { get; set; } = CanaryTokenKinds.ApiKey;
    public string Label { get; set; } = string.Empty;
}
