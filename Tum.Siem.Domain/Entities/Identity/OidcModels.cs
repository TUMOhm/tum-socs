// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Tum.Siem.Domain.Entities.Identity;

/// <summary>
/// OpenID Connect Discovery 1.0 metadata document served at /.well-known/openid-configuration.
/// </summary>
public sealed record OidcDiscoveryDocument
{
    [JsonPropertyName("issuer")]
    public string Issuer { get; set; } = string.Empty;

    [JsonPropertyName("authorization_endpoint")]
    public string AuthorizationEndpoint { get; set; } = string.Empty;

    [JsonPropertyName("token_endpoint")]
    public string TokenEndpoint { get; set; } = string.Empty;

    [JsonPropertyName("userinfo_endpoint")]
    public string UserinfoEndpoint { get; set; } = string.Empty;

    [JsonPropertyName("jwks_uri")]
    public string JwksUri { get; set; } = string.Empty;

    [JsonPropertyName("revocation_endpoint")]
    public string RevocationEndpoint { get; set; } = string.Empty;

    [JsonPropertyName("response_types_supported")]
    public IReadOnlyList<string> ResponseTypesSupported { get; set; } = ["code"];

    [JsonPropertyName("subject_types_supported")]
    public IReadOnlyList<string> SubjectTypesSupported { get; set; } = ["public"];

    [JsonPropertyName("id_token_signing_alg_values_supported")]
    public IReadOnlyList<string> IdTokenSigningAlgValuesSupported { get; set; } = ["RS256"];

    [JsonPropertyName("scopes_supported")]
    public IReadOnlyList<string> ScopesSupported { get; set; } = ["openid", "profile", "email", "roles", "permissions", "offline_access"];

    [JsonPropertyName("token_endpoint_auth_methods_supported")]
    public IReadOnlyList<string> TokenEndpointAuthMethodsSupported { get; set; } = ["none", "client_secret_post"];

    [JsonPropertyName("revocation_endpoint_auth_methods_supported")]
    public IReadOnlyList<string> RevocationEndpointAuthMethodsSupported { get; set; } = ["none"];

    [JsonPropertyName("claims_supported")]
    public IReadOnlyList<string> ClaimsSupported { get; init; } =
    [
        "sub",
        "iss",
        "aud",
        "exp",
        "iat",
        "auth_time",
        "nonce",
        "preferred_username",
        "name",
        "role",
        "department",
        "permissions"
    ];

    [JsonPropertyName("code_challenge_methods_supported")]
    public IReadOnlyList<string> CodeChallengeMethodsSupported { get; set; } = ["S256"];

    [JsonPropertyName("grant_types_supported")]
    public IReadOnlyList<string> GrantTypesSupported { get; set; } = ["authorization_code", "refresh_token"];
}

/// <summary>
/// RFC 7517 JSON Web Key Set (JWKS) document served at /.well-known/jwks.json.
/// Contains public RSA key parameters only.
/// </summary>
public sealed record JsonWebKeySetDocument
{
    [JsonPropertyName("keys")]
    public IReadOnlyList<JsonWebKeyDto> Keys { get; set; } = Array.Empty<JsonWebKeyDto>();
}

/// <summary>
/// RFC 7517 public RSA JSON Web Key entry.
/// </summary>
public sealed record JsonWebKeyDto
{
    [JsonPropertyName("kty")]
    public string Kty { get; set; } = "RSA";

    [JsonPropertyName("use")]
    public string Use { get; set; } = "sig";

    [JsonPropertyName("alg")]
    public string Alg { get; set; } = "RS256";

    [JsonPropertyName("kid")]
    public string Kid { get; set; } = string.Empty;

    [JsonPropertyName("n")]
    public string N { get; set; } = string.Empty;

    [JsonPropertyName("e")]
    public string E { get; set; } = string.Empty;
}

/// <summary>
/// OAuth 2.0 Authorization Code + PKCE S256 authorization request payload.
/// </summary>
public sealed record OAuth2AuthorizeRequest
{
    [JsonPropertyName("client_id")]
    public string ClientId { get; set; } = string.Empty;

    [JsonPropertyName("redirect_uri")]
    public string RedirectUri { get; set; } = string.Empty;

    [JsonPropertyName("response_type")]
    public string ResponseType { get; set; } = "code";

    [JsonPropertyName("scope")]
    public string Scope { get; set; } = "openid profile roles offline_access";

    [JsonPropertyName("state")]
    public string? State { get; init; }

    [JsonPropertyName("nonce")]
    public string? Nonce { get; init; }

    [JsonPropertyName("code_challenge")]
    public string CodeChallenge { get; set; } = string.Empty;

    [JsonPropertyName("code_challenge_method")]
    public string CodeChallengeMethod { get; set; } = "S256";

    [JsonPropertyName("username")]
    public string Username { get; set; } = string.Empty;

    [JsonPropertyName("password")]
    public string Password { get; set; } = string.Empty;
}

/// <summary>
/// Authorization code issuance response returned by POST /oauth2/authorize.
/// </summary>
public sealed record OAuth2AuthorizeResponse
{
    [JsonPropertyName("code")]
    public string Code { get; set; } = string.Empty;

    [JsonPropertyName("state")]
    public string? State { get; init; }

    [JsonPropertyName("redirect_uri")]
    public string RedirectUri { get; set; } = string.Empty;

    [JsonPropertyName("expires_in")]
    public int ExpiresIn { get; init; }
}

/// <summary>
/// RFC 6749 OAuth 2.0 token endpoint request (authorization_code and refresh_token grants).
/// </summary>
public sealed record OAuth2TokenRequest
{
    [JsonPropertyName("grant_type")]
    public string GrantType { get; set; } = string.Empty;

    [JsonPropertyName("code")]
    public string? Code { get; init; }

    [JsonPropertyName("redirect_uri")]
    public string? RedirectUri { get; init; }

    [JsonPropertyName("client_id")]
    public string? ClientId { get; init; }

    [JsonPropertyName("client_secret")]
    public string? ClientSecret { get; init; }

    [JsonPropertyName("code_verifier")]
    public string? CodeVerifier { get; init; }

    [JsonPropertyName("refresh_token")]
    public string? RefreshToken { get; init; }

    [JsonPropertyName("scope")]
    public string? Scope { get; init; }
}

/// <summary>
/// RFC 6749 / OIDC Core 1.0 token response containing RS256 access_token, id_token, and refresh_token.
/// </summary>
public sealed record OAuth2TokenResponse
{
    [JsonPropertyName("access_token")]
    public string AccessToken { get; set; } = string.Empty;

    [JsonPropertyName("token_type")]
    public string TokenType { get; set; } = "Bearer";

    [JsonPropertyName("expires_in")]
    public int ExpiresIn { get; init; }

    [JsonPropertyName("id_token")]
    public string IdToken { get; set; } = string.Empty;

    [JsonPropertyName("refresh_token")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RefreshToken { get; init; }

    [JsonPropertyName("scope")]
    public string Scope { get; set; } = string.Empty;

    [JsonPropertyName("user")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public UserProfileDto? User { get; init; }
}

/// <summary>
/// RFC 7009 token revocation request payload.
/// </summary>
public sealed record OAuth2RevokeRequest
{
    [JsonPropertyName("token")]
    public string Token { get; set; } = string.Empty;

    [JsonPropertyName("token_type_hint")]
    public string? TokenTypeHint { get; init; }
}

/// <summary>
/// RFC 6749 section 5.2 standard OAuth 2.0 error payload.
/// </summary>
public sealed record OAuth2ErrorResponse
{
    [JsonPropertyName("error")]
    public string Error { get; set; } = string.Empty;

    [JsonPropertyName("error_description")]
    public string ErrorDescription { get; set; } = string.Empty;
}

/// <summary>
/// Authenticated OIDC identity used for local or federated token issuance.
/// </summary>
public sealed record OidcUserIdentity
{
    public string Username { get; set; } = string.Empty;
    public string FullName { get; set; } = string.Empty;
    public string Role { get; set; } = AdminUserRoles.SocAnalyst;
    public string Department { get; set; } = string.Empty;
    public string? Email { get; init; }
    public IReadOnlyList<string> Permissions { get; set; } = Array.Empty<string>();
    public bool IsLocalAccount { get; init; }

    /// <summary>Local accounts only: the account incarnation that authenticated (see <c>ManagedUserDto.AccountId</c>).</summary>
    public string? AccountId { get; init; }
    public string? ExternalSubject { get; init; }
    public string? ExternalProvider { get; init; }
}

/// <summary>
/// Verified principal extracted from an RS256 OAuth 2.0 access token.
/// </summary>
public sealed record OidcTokenPrincipal
{
    public string Subject { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string FullName { get; set; } = string.Empty;
    public string Role { get; set; } = string.Empty;
    public string Department { get; set; } = string.Empty;
    public string Jti { get; set; } = string.Empty;
    public string Scope { get; set; } = string.Empty;
    public IReadOnlyList<string> Permissions { get; set; } = Array.Empty<string>();
    public bool IsLocalAccount { get; init; }

    /// <summary>Local accounts only: the account incarnation the token was issued to (<c>aid</c> claim).</summary>
    public string? AccountId { get; init; }
    public string? ExternalSubject { get; init; }
    public string? ExternalProvider { get; init; }
    public DateTimeOffset IssuedAtUtc { get; init; }
    public DateTimeOffset ExpiresAtUtc { get; init; }
}

/// <summary>
/// OIDC Core 1.0 UserInfo endpoint response served at GET /oauth2/userinfo.
/// </summary>
public sealed record OidcUserInfoResponse
{
    [JsonPropertyName("sub")]
    public string Sub { get; set; } = string.Empty;

    [JsonPropertyName("preferred_username")]
    public string PreferredUsername { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("role")]
    public string Role { get; set; } = string.Empty;

    [JsonPropertyName("department")]
    public string Department { get; set; } = string.Empty;

    [JsonPropertyName("permissions")]
    public IReadOnlyList<string> Permissions { get; set; } = Array.Empty<string>();
}

/// <summary>
/// Structured outcome wrapper for OAuth 2.0 / OIDC service operations.
/// </summary>
public sealed record OAuth2OperationResult<T>
{
    public bool Succeeded { get; init; }
    public int StatusCode { get; set; } = 200;
    public T? Value { get; init; }
    public string? Error { get; init; }
    public string? ErrorDescription { get; init; }

    public static OAuth2OperationResult<T> Ok(T value) => new()
    {
        Succeeded = true,
        StatusCode = 200,
        Value = value
    };

    public static OAuth2OperationResult<T> Fail(string error, string errorDescription, int statusCode = 400) => new()
    {
        Succeeded = false,
        StatusCode = statusCode,
        Error = error,
        ErrorDescription = errorDescription
    };
}

/// <summary>
/// Supported external enterprise OIDC and OAuth 2.0 identity provider presets.
/// </summary>
public static class ExternalOidcProviderTypes
{
    public const string GenericOidc = "generic-oidc";
    public const string Keycloak = "keycloak";
    public const string EntraId = "entra-id";
    public const string Microsoft = "microsoft";
    public const string Okta = "okta";
    public const string Auth0 = "auth0";
    public const string Google = "google";
    public const string GitHub = "github";
    public const string CustomOAuth2 = "oauth2";

    public static readonly HashSet<string> Allowed = new(StringComparer.OrdinalIgnoreCase)
    {
        GenericOidc,
        Keycloak,
        EntraId,
        Microsoft,
        Okta,
        Auth0,
        Google,
        GitHub,
        CustomOAuth2
    };
}

/// <summary>
/// External upstream federation protocol modes.
/// </summary>
public static class ExternalAuthProtocols
{
    public const string Auto = "auto";
    public const string Oidc = "oidc";
    public const string OAuth2 = "oauth2";

    public static readonly HashSet<string> Allowed = new(StringComparer.OrdinalIgnoreCase)
    {
        Auto,
        Oidc,
        OAuth2
    };
}

/// <summary>
/// Sanitized external OIDC / OAuth 2.0 federation configuration view model returned by admin APIs.
/// Never exposes plaintext client secrets.
/// </summary>
public sealed record ExternalOidcConfigDto
{
    public bool Enabled { get; init; }
    public string ProviderName { get; set; } = "Enterprise SSO";
    public string ProviderType { get; set; } = ExternalOidcProviderTypes.GenericOidc;
    public string AuthProtocol { get; set; } = ExternalAuthProtocols.Auto;
    public string Authority { get; set; } = string.Empty;
    public string? AuthorizationEndpoint { get; init; }
    public string? TokenEndpoint { get; init; }
    public string? UserInfoEndpoint { get; init; }
    public string ClientId { get; set; } = string.Empty;
    public bool HasClientSecret { get; init; }
    public string? ClientSecretMasked { get; init; }
    public string Scopes { get; set; } = "openid profile email";
    public string RoleClaimName { get; set; } = "groups";
    public IReadOnlyList<string> AdminRoleValues { get; set; } = ["Administrator", "Admin", "siem-admin"];
    public IReadOnlyList<string> AnalystRoleValues { get; set; } = ["SOCAnalyst", "siem-analyst"];
    public IReadOnlyList<string> AuditorRoleValues { get; set; } = ["ComplianceAuditor", "siem-auditor"];
    public string DefaultRole { get; set; } = AdminUserRoles.SocAnalyst;
    public bool IsConfigured { get; init; }
    public DateTimeOffset? UpdatedAtUtc { get; init; }
}

/// <summary>
/// Admin request payload for updating external OIDC / OAuth 2.0 federation settings.
/// </summary>
public sealed record UpdateExternalOidcConfigRequest
{
    public bool Enabled { get; init; }
    public string? ProviderName { get; init; }
    public string? ProviderType { get; init; }
    public string? AuthProtocol { get; init; }
    public string? Authority { get; init; }
    public string? AuthorizationEndpoint { get; init; }
    public string? TokenEndpoint { get; init; }
    public string? UserInfoEndpoint { get; init; }
    public string? ClientId { get; init; }
    public string? ClientSecret { get; init; }
    public bool ClearClientSecret { get; init; }
    public string? Scopes { get; init; }
    public string? RoleClaimName { get; init; }
    public string[]? AdminRoleValues { get; init; }
    public string[]? AnalystRoleValues { get; init; }
    public string[]? AuditorRoleValues { get; init; }
    public string? DefaultRole { get; init; }
}

/// <summary>
/// Publicly discoverable SSO provider metadata returned to the login screen.
/// Contains zero secrets or internal endpoints.
/// </summary>
public sealed record OidcPublicProvidersResponse
{
    public bool LocalOAuth2Enabled { get; set; } = true;
    public bool ExternalOidcEnabled { get; init; }
    public IReadOnlyList<OidcPublicProviderItem> Providers { get; set; } = Array.Empty<OidcPublicProviderItem>();
}

/// <summary>
/// Public descriptor for an enabled external OIDC login provider.
/// </summary>
public sealed record OidcPublicProviderItem
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string ProviderType { get; set; } = string.Empty;
    public string LoginUrl { get; set; } = "/api/auth/oidc/login";
}

/// <summary>
/// Live discovery and JWKS / OAuth 2.0 connectivity test result for an external IdP.
/// </summary>
public sealed record OidcDiscoveryTestResponse
{
    public bool Success { get; init; }
    public string AuthProtocol { get; set; } = ExternalAuthProtocols.Oidc;
    public string Authority { get; set; } = string.Empty;
    public string? Issuer { get; init; }
    public string? AuthorizationEndpoint { get; init; }
    public string? TokenEndpoint { get; init; }
    public string? UserInfoEndpoint { get; init; }
    public string? JwksUri { get; init; }
    public int SigningKeyCount { get; init; }
    public long LatencyMs { get; init; }
    public string Message { get; set; } = string.Empty;
    public DateTimeOffset TestedAtUtc { get; init; }
}

/// <summary>
/// Authorization redirect descriptor for initiating external OIDC PKCE login.
/// </summary>
public sealed record OidcFederationAuthorizationRedirect
{
    public string AuthorizationUrl { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
    public int ExpiresInSeconds { get; init; }
}

/// <summary>
/// Result of verifying an external OIDC IdP callback and minting local SIEM tokens.
/// </summary>
public sealed record OidcFederationCallbackResult
{
    public bool Succeeded { get; init; }
    public int StatusCode { get; set; } = 200;
    public string? Error { get; init; }
    public string? ErrorDescription { get; init; }
    public OAuth2TokenResponse? Tokens { get; init; }
    public OidcUserIdentity? User { get; init; }
    public string? ReturnUrl { get; init; }
}

/// <summary>
/// Raised when external OIDC federation configuration or URL validation fails (HTTP 400).
/// </summary>
public sealed class OidcFederationValidationException : Exception
{
    public OidcFederationValidationException(string message) : base(message) { }
}

/// <summary>
/// Raised when external OIDC federation is disabled, unconfigured, or upstream IdP is unreachable (HTTP 503).
/// </summary>
public sealed class OidcFederationUnavailableException : Exception
{
    public OidcFederationUnavailableException(string message) : base(message) { }
    public OidcFederationUnavailableException(string message, Exception innerException) : base(message, innerException) { }
}
