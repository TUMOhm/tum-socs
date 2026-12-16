// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Identity;

namespace Tum.Siem.Server.Authentication;

/// <summary>
/// Authentication scheme constants for TUM-OpenSIEM Bearer token authentication.
/// </summary>
public static class BearerAuthenticationDefaults
{
    public const string AuthenticationScheme = "Bearer";

    /// <summary>
    /// Claim saying whether the session belongs to a local registry account (<see cref="LocalAuthSource"/>) or an
    /// identity federated from an external IdP (<see cref="FederatedAuthSource"/>). A federated username can equal a
    /// local account's name, so code that resolves the caller against the local registry must check this first.
    /// </summary>
    public const string AuthSourceClaimType = "tum_auth_source";
    public const string LocalAuthSource = "local";
    public const string FederatedAuthSource = "federated";

    /// <summary>The local account incarnation (aid) the request authenticated as; absent for federated sessions.</summary>
    public const string AccountIdClaimType = "tum_account_id";

    /// <summary>The tenant whose stores the request uses. Federated sessions belong to the default (platform) tenant.</summary>
    public const string TenantClaimType = "tum_tenant";

    /// <summary>External OIDC/OAuth2 provider name for federated sessions.</summary>
    public const string ExternalProviderClaimType = "tum_ext_provider";

    /// <summary>External OIDC/OAuth2 subject identifier for federated sessions.</summary>
    public const string ExternalSubjectClaimType = "tum_ext_sub";
}

/// <summary>
/// ASP.NET Core authentication handler that validates signed Bearer tokens via <see cref="IAuthService"/>
/// and populates <see cref="ClaimsPrincipal"/> with identity and role claims.
/// </summary>
public sealed class BearerTokenAuthenticationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    private readonly IAuthService _authService;
    private readonly IOidcProviderService? _oidcProvider;
    private readonly IReadOnlyApiKeyService? _readOnlyApiKeys;
    private readonly bool _tenancyEnabled;

    public BearerTokenAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        IAuthService authService,
        IOidcProviderService? oidcProvider = null,
        IConfiguration? configuration = null,
        IReadOnlyApiKeyService? readOnlyApiKeys = null)
        : base(options, logger, encoder)
    {
        _authService = authService ?? throw new ArgumentNullException(nameof(authService));
        _oidcProvider = oidcProvider;
        _readOnlyApiKeys = readOnlyApiKeys;
        _tenancyEnabled = bool.TryParse(configuration?["Siem:Tenancy:Enabled"], out bool on) && on;
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        string? apiKeyHeader = Request.Headers.TryGetValue("X-Api-Key", out var xApiKeyValues)
            ? xApiKeyValues.FirstOrDefault()?.Trim()
            : null;

        string? bearerToken = null;
        if (Request.Headers.TryGetValue("Authorization", out var authHeaderValues))
        {
            string? header = authHeaderValues.FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(header) &&
                header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                bearerToken = header.Substring(7).Trim();
            }
        }

        string? readOnlyCandidate = !string.IsNullOrEmpty(apiKeyHeader)
            ? apiKeyHeader
            : (bearerToken != null && bearerToken.StartsWith("tum_ro_", StringComparison.Ordinal) ? bearerToken : null);

        if (readOnlyCandidate != null)
        {
            var apiPrincipal = _readOnlyApiKeys?.ValidateKey(readOnlyCandidate);
            if (apiPrincipal == null)
            {
                return Task.FromResult(AuthenticateResult.Fail("Invalid, expired, or revoked read-only API key."));
            }

            if (!_tenancyEnabled && !string.Equals(apiPrincipal.TenantId, TenantIds.Default, StringComparison.OrdinalIgnoreCase))
            {
                return Task.FromResult(AuthenticateResult.Fail("Cross-tenant API keys are disabled when multi-tenancy is off."));
            }

            var roClaims = new List<Claim>
            {
                new(ClaimTypes.NameIdentifier, $"apikey:{apiPrincipal.KeyId}"),
                // The operator-chosen name is not unique: add the key id and tenant so audit records and actor logs
                // point at the exact credential to revoke.
                new(ClaimTypes.Name, $"{apiPrincipal.Name} [apikey:{apiPrincipal.KeyId} tenant:{apiPrincipal.TenantId}]"),
                new(ClaimTypes.Role, "ReadOnlyApiKey"),
                new(BearerAuthenticationDefaults.AuthSourceClaimType, "api_key"),
                new(BearerAuthenticationDefaults.TenantClaimType, apiPrincipal.TenantId)
            };
            foreach (string scope in apiPrincipal.Scopes)
            {
                roClaims.Add(new Claim(SiemPermissions.ClaimType, scope));
            }

            var roIdentity = new ClaimsIdentity(roClaims, Scheme.Name);
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(roIdentity), Scheme.Name)));
        }

        if (bearerToken == null)
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        string token = bearerToken;
        if (string.IsNullOrEmpty(token))
        {
            return Task.FromResult(AuthenticateResult.Fail("Bearer token is empty."));
        }

        string username;
        string role;
        string fullName;
        string department;
        IReadOnlyList<string> effectivePermissions;
        string authSource;
        string? accountId;
        string? externalProvider = null;
        string? externalSubject = null;
        string tenantId = TenantIds.Default;

        // 1. Validate standards-compliant RS256 OAuth 2.0 / OIDC JWT access token first
        var oidcPrincipal = _oidcProvider?.ValidateAccessToken(token);
        if (oidcPrincipal != null)
        {
            if (oidcPrincipal.IsLocalAccount)
            {
                var currentAccount = _authService.GetUsers().FirstOrDefault(u =>
                    string.Equals(u.Username, oidcPrincipal.Username, StringComparison.OrdinalIgnoreCase));
                if (currentAccount == null || !currentAccount.IsActive)
                {
                    return Task.FromResult(AuthenticateResult.Fail("Local user account is disabled or no longer exists."));
                }

                // Usernames can be reused after a delete: the token is bound to the account incarnation that
                // authenticated (aid claim), not to the name, so a deleted account's token never authenticates its
                // replacement (whatever the timing of the delete, the code exchange, or the refresh).
                if (!string.Equals(oidcPrincipal.AccountId, currentAccount.AccountId, StringComparison.Ordinal))
                {
                    return Task.FromResult(AuthenticateResult.Fail("Token was issued to an earlier account with this username."));
                }

                // Same rule as AuthService.ValidateToken: with tenancy off a tenant account would route to default.
                if (currentAccount.TenantId != TenantIds.Default && !_tenancyEnabled)
                {
                    return Task.FromResult(AuthenticateResult.Fail("Tenant accounts cannot sign in while tenancy is disabled."));
                }

                tenantId = currentAccount.TenantId;
                authSource = BearerAuthenticationDefaults.LocalAuthSource;
                accountId = oidcPrincipal.AccountId;
                username = currentAccount.Username;
                role = currentAccount.Role;
                fullName = currentAccount.FullName;
                department = currentAccount.Department;
                effectivePermissions = currentAccount.Permissions ?? Array.Empty<string>();
            }
            else
            {
                authSource = BearerAuthenticationDefaults.FederatedAuthSource;
                accountId = null;
                externalProvider = oidcPrincipal.ExternalProvider;
                externalSubject = oidcPrincipal.ExternalSubject;
                username = oidcPrincipal.Username;
                role = oidcPrincipal.Role;
                fullName = oidcPrincipal.FullName;
                department = oidcPrincipal.Department;
                effectivePermissions = oidcPrincipal.Permissions is { Count: > 0 }
                    ? oidcPrincipal.Permissions
                    : SiemPermissions.GetDefaultPermissionsForRole(role);
            }
        }
        else
        {
            // 2. Fallback to legacy AuthService Bearer session token
            var profile = _authService.ValidateToken(token);
            if (profile == null)
            {
                return Task.FromResult(AuthenticateResult.Fail("Invalid, expired, or revoked Bearer token."));
            }

            authSource = BearerAuthenticationDefaults.LocalAuthSource;
            accountId = profile.AccountId;
            tenantId = profile.TenantId;
            username = profile.Username;
            role = profile.Role;
            fullName = profile.FullName;
            department = profile.Department;
            effectivePermissions = profile.Permissions is { Count: > 0 }
                ? profile.Permissions
                : SiemPermissions.GetDefaultPermissionsForRole(role);
        }

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, username),
            new(ClaimTypes.Name, username),
            new(ClaimTypes.Role, role),
            new(BearerAuthenticationDefaults.AuthSourceClaimType, authSource),
            new(BearerAuthenticationDefaults.TenantClaimType, tenantId)
        };

        // Map Administrator profile role to "Admin" role claim so [Authorize(Roles = "Admin")] evaluates consistently.
        if (string.Equals(role, "Administrator", StringComparison.OrdinalIgnoreCase))
        {
            claims.Add(new Claim(ClaimTypes.Role, "Admin"));
        }

        if (!string.IsNullOrWhiteSpace(accountId))
        {
            claims.Add(new Claim(BearerAuthenticationDefaults.AccountIdClaimType, accountId));
        }

        if (!string.IsNullOrWhiteSpace(externalProvider))
        {
            claims.Add(new Claim(BearerAuthenticationDefaults.ExternalProviderClaimType, externalProvider));
        }

        if (!string.IsNullOrWhiteSpace(externalSubject))
        {
            claims.Add(new Claim(BearerAuthenticationDefaults.ExternalSubjectClaimType, externalSubject));
        }

        if (!string.IsNullOrWhiteSpace(fullName))
        {
            claims.Add(new Claim("full_name", fullName));
        }

        if (!string.IsNullOrWhiteSpace(department))
        {
            claims.Add(new Claim("department", department));
        }

        foreach (string permission in effectivePermissions)
        {
            if (!string.IsNullOrWhiteSpace(permission))
            {
                claims.Add(new Claim(SiemPermissions.ClaimType, permission));
            }
        }

        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, Scheme.Name);

        return Task.FromResult(AuthenticateResult.Success(ticket));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (!Response.HasStarted)
        {
            Response.Headers.WWWAuthenticate = BearerAuthenticationDefaults.AuthenticationScheme;
        }

        return base.HandleChallengeAsync(properties);
    }
}
