// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Serialization;

using Tum.Trust.Security.Infrastructure.Logging;
namespace Tum.Siem.Infrastructure.Identity;

/// <summary>
/// External enterprise OIDC Identity Provider federation service supporting Keycloak,
/// Microsoft Entra ID, Okta, Auth0, Google Workspace, and generic OIDC providers.
/// Enforces SSRF protection, PKCE S256, CSRF state, replay nonce, and cryptographic
/// JWKS id_token signature verification via <see cref="JwtSecurityTokenHandler"/>.
/// </summary>
public sealed class OidcFederationService : IOidcFederationService
{
    public const string HttpClientName = "OidcFederation";
    private const string ConfigFileName = "oidc_federation_config.json";
    private const int PendingStateLifetimeSeconds = 600; // 10 minutes
    private const int UpstreamClockSkewSeconds = 60;

    private static readonly JsonSerializerOptions IndentedJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private static readonly string[] AllowedUpstreamIdTokenAlgorithms =
    [
        SecurityAlgorithms.RsaSha256,
        SecurityAlgorithms.RsaSha384,
        SecurityAlgorithms.RsaSha512,
        SecurityAlgorithms.EcdsaSha256,
        SecurityAlgorithms.EcdsaSha384,
        SecurityAlgorithms.EcdsaSha512
    ];

    internal sealed record PersistedFederationConfig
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
        public string? ClientSecret { get; init; }
        public string Scopes { get; set; } = "openid profile email";
        public string RoleClaimName { get; set; } = "groups";
        public string[] AdminRoleValues { get; set; } = ["Administrator", "Admin", "siem-admin"];
        public string[] AnalystRoleValues { get; set; } = ["SOCAnalyst", "siem-analyst"];
        public string[] AuditorRoleValues { get; set; } = ["ComplianceAuditor", "siem-auditor"];
        public string DefaultRole { get; set; } = AdminUserRoles.SocAnalyst;
        public DateTimeOffset? UpdatedAtUtc { get; init; }
    }

    private sealed record UpstreamDiscoveryMetadata(
        string Issuer,
        string AuthorizationEndpoint,
        string TokenEndpoint,
        string JwksUri,
        string? UserInfoEndpoint,
        bool UseOidcDiscovery);

    private sealed record PendingAuthState(
        string Nonce,
        string CodeVerifier,
        string CallbackUrl,
        string? ReturnUrl,
        string ClientId,
        string? ClientSecret,
        string ProviderType,
        string RoleClaimName,
        string[] AdminRoleValues,
        string[] AnalystRoleValues,
        string[] AuditorRoleValues,
        string DefaultRole,
        string ProviderName,
        UpstreamDiscoveryMetadata Discovery,
        DateTimeOffset ExpiresAtUtc);

    private readonly IHttpClientFactory? _httpClientFactory;
    private readonly HttpClient? _directHttpClient;
    private readonly IOidcProviderService _oidcProvider;
    private readonly ILogger<OidcFederationService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly string _configFilePath;
    private readonly object _configLock = new();
    private readonly ConcurrentDictionary<string, PendingAuthState> _pendingStates = new(StringComparer.Ordinal);

    private PersistedFederationConfig _currentConfig;

    public OidcFederationService(
        IHttpClientFactory httpClientFactory,
        IOidcProviderService oidcProvider,
        IOptions<SiemServerOptions> options,
        IConfiguration configuration,
        ILogger<OidcFederationService>? logger = null,
        TimeProvider? timeProvider = null)
    {
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _oidcProvider = oidcProvider ?? throw new ArgumentNullException(nameof(oidcProvider));
        ArgumentNullException.ThrowIfNull(configuration);

        _logger = logger ?? NullLogger<OidcFederationService>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _configFilePath = ResolveConfigFilePath(options?.Value, configuration);
        _currentConfig = LoadInitialConfigFromDisk(BuildBootstrapConfig(configuration));
    }

    /// <summary>
    /// Constructor overload accepting a direct <see cref="HttpClient"/> for deterministic unit testing
    /// with stubbed upstream OIDC IdP handlers in <c>tests/Tum.Log.Tests/</c>.
    /// </summary>
    public OidcFederationService(
        HttpClient httpClient,
        IOidcProviderService oidcProvider,
        IOptions<SiemServerOptions> options,
        IConfiguration configuration,
        ILogger<OidcFederationService>? logger = null,
        TimeProvider? timeProvider = null)
    {
        _directHttpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _oidcProvider = oidcProvider ?? throw new ArgumentNullException(nameof(oidcProvider));
        ArgumentNullException.ThrowIfNull(configuration);

        _logger = logger ?? NullLogger<OidcFederationService>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _configFilePath = ResolveConfigFilePath(options?.Value, configuration);
        _currentConfig = LoadInitialConfigFromDisk(BuildBootstrapConfig(configuration));
    }

    public ExternalOidcConfigDto GetConfig()
    {
        lock (_configLock)
        {
            return ToDto(_currentConfig);
        }
    }

    public Task<ExternalOidcConfigDto> UpdateConfigAsync(
        UpdateExternalOidcConfigRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        lock (_configLock)
        {
            DateTimeOffset now = _timeProvider.GetUtcNow();
            PersistedFederationConfig validated = BuildValidatedConfig(request, _currentConfig, now);
            PersistConfigAtomically(validated);
            _currentConfig = validated;

            _logger.LogInformation(
                "External OIDC federation config updated: enabled={Enabled}, provider={ProviderType}, authority={Authority}",
                validated.Enabled,
                LogText.Sanitize(validated.ProviderType),
                LogText.Sanitize(validated.Authority));

            return Task.FromResult(ToDto(validated));
        }
    }

    public OidcPublicProvidersResponse GetPublicProvidersInfo()
    {
        PersistedFederationConfig snapshot;
        lock (_configLock)
        {
            snapshot = _currentConfig;
        }

        bool externalReady = IsConfigured(snapshot);
        var providers = new List<OidcPublicProviderItem>();
        if (externalReady)
        {
            providers.Add(new OidcPublicProviderItem
            {
                Id = "primary-oidc",
                Name = string.IsNullOrWhiteSpace(snapshot.ProviderName) ? "Enterprise SSO" : snapshot.ProviderName,
                ProviderType = snapshot.ProviderType,
                LoginUrl = "/api/auth/oidc/login"
            });
        }

        return new OidcPublicProvidersResponse
        {
            LocalOAuth2Enabled = true,
            ExternalOidcEnabled = externalReady,
            Providers = providers
        };
    }

    public async Task<OidcDiscoveryTestResponse> TestDiscoveryAsync(
        UpdateExternalOidcConfigRequest? overrideRequest = null,
        CancellationToken cancellationToken = default)
    {
        PersistedFederationConfig effective;
        lock (_configLock)
        {
            effective = overrideRequest != null
                ? BuildValidatedConfig(overrideRequest, _currentConfig, _currentConfig.UpdatedAtUtc)
                : _currentConfig;
        }

        string effectiveProtocol = ResolveEffectiveProtocol(effective);
        if (string.IsNullOrWhiteSpace(effective.Authority) &&
            effectiveProtocol == ExternalAuthProtocols.Oidc)
        {
            throw new OidcFederationValidationException("Authority URL is required before testing OIDC discovery.");
        }

        if (!string.IsNullOrWhiteSpace(effective.Authority))
        {
            ValidateEndpointUrl(effective.Authority, "Authority");
        }

        var sw = Stopwatch.StartNew();
        try
        {
            UpstreamDiscoveryMetadata discovery = await ResolveDiscoveryOrOAuth2MetadataAsync(effective, cancellationToken)
                .ConfigureAwait(false);

            if (!discovery.UseOidcDiscovery)
            {
                sw.Stop();
                return new OidcDiscoveryTestResponse
                {
                    Success = true,
                    AuthProtocol = ExternalAuthProtocols.OAuth2,
                    Authority = effective.Authority,
                    Issuer = discovery.Issuer,
                    AuthorizationEndpoint = discovery.AuthorizationEndpoint,
                    TokenEndpoint = discovery.TokenEndpoint,
                    UserInfoEndpoint = discovery.UserInfoEndpoint,
                    JwksUri = null,
                    SigningKeyCount = 0,
                    LatencyMs = sw.ElapsedMilliseconds,
                    Message = $"OAuth 2.0 endpoints validated for '{effective.ProviderName}' (SSRF-checked Authorization, Token & UserInfo endpoints ready).",
                    TestedAtUtc = _timeProvider.GetUtcNow()
                };
            }

            JsonWebKeySet jwks = await FetchJwksAsync(discovery.JwksUri, cancellationToken)
                .ConfigureAwait(false);

            int keyCount = jwks.GetSigningKeys().Count;
            sw.Stop();

            if (keyCount == 0)
            {
                return new OidcDiscoveryTestResponse
                {
                    Success = false,
                    AuthProtocol = ExternalAuthProtocols.Oidc,
                    Authority = effective.Authority,
                    Issuer = discovery.Issuer,
                    AuthorizationEndpoint = discovery.AuthorizationEndpoint,
                    TokenEndpoint = discovery.TokenEndpoint,
                    UserInfoEndpoint = discovery.UserInfoEndpoint,
                    JwksUri = discovery.JwksUri,
                    SigningKeyCount = 0,
                    LatencyMs = sw.ElapsedMilliseconds,
                    Message = "OIDC discovery succeeded, but jwks_uri returned zero usable signing keys.",
                    TestedAtUtc = _timeProvider.GetUtcNow()
                };
            }

            return new OidcDiscoveryTestResponse
            {
                Success = true,
                AuthProtocol = ExternalAuthProtocols.Oidc,
                Authority = effective.Authority,
                Issuer = discovery.Issuer,
                AuthorizationEndpoint = discovery.AuthorizationEndpoint,
                TokenEndpoint = discovery.TokenEndpoint,
                UserInfoEndpoint = discovery.UserInfoEndpoint,
                JwksUri = discovery.JwksUri,
                SigningKeyCount = keyCount,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = $"OIDC discovery and JWKS verified ({keyCount} signing key(s) loaded).",
                TestedAtUtc = _timeProvider.GetUtcNow()
            };
        }
        catch (OidcFederationValidationException)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or OidcFederationUnavailableException)
        {
            sw.Stop();
            return new OidcDiscoveryTestResponse
            {
                Success = false,
                AuthProtocol = effectiveProtocol,
                Authority = effective.Authority,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = ex.Message,
                TestedAtUtc = _timeProvider.GetUtcNow()
            };
        }
    }

    public async Task<OidcFederationAuthorizationRedirect> CreateAuthorizationRedirectAsync(
        string callbackUrl,
        string? returnUrl = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(callbackUrl) || !Uri.TryCreate(callbackUrl, UriKind.Absolute, out _))
        {
            throw new OidcFederationValidationException("A valid absolute callbackUrl is required.");
        }

        PersistedFederationConfig config;
        lock (_configLock)
        {
            config = _currentConfig;
        }

        if (!IsConfigured(config))
        {
            throw new OidcFederationUnavailableException(
                "External OIDC/OAuth2 SSO is disabled or not configured. Configure an enabled provider via PUT /api/auth/oidc/config.");
        }

        if (!string.IsNullOrWhiteSpace(config.Authority))
        {
            ValidateEndpointUrl(config.Authority, "Authority");
        }

        UpstreamDiscoveryMetadata discovery = await ResolveDiscoveryOrOAuth2MetadataAsync(config, cancellationToken)
            .ConfigureAwait(false);

        DateTimeOffset now = _timeProvider.GetUtcNow();
        PruneExpiredPendingStates(now);

        string state = GenerateSecureToken(32);
        string nonce = GenerateSecureToken(32);
        string codeVerifier = GenerateSecureToken(32);
        string codeChallenge = ComputePkceS256Challenge(codeVerifier);

        string? safeReturnUrl = SanitizeRelativeReturnUrl(returnUrl);

        _pendingStates[state] = new PendingAuthState(
            Nonce: nonce,
            CodeVerifier: codeVerifier,
            CallbackUrl: callbackUrl,
            ReturnUrl: safeReturnUrl,
            ClientId: config.ClientId,
            ClientSecret: config.ClientSecret,
            ProviderType: config.ProviderType,
            RoleClaimName: config.RoleClaimName,
            AdminRoleValues: config.AdminRoleValues,
            AnalystRoleValues: config.AnalystRoleValues,
            AuditorRoleValues: config.AuditorRoleValues,
            DefaultRole: config.DefaultRole,
            ProviderName: config.ProviderName,
            Discovery: discovery,
            ExpiresAtUtc: now.AddSeconds(PendingStateLifetimeSeconds));

        string scopes = NormalizeScopesForProtocol(config.Scopes, discovery.UseOidcDiscovery, config.ProviderType);
        var queryParams = new List<string>
        {
            "response_type=code",
            $"client_id={Uri.EscapeDataString(config.ClientId)}",
            $"redirect_uri={Uri.EscapeDataString(callbackUrl)}",
            $"scope={Uri.EscapeDataString(scopes)}",
            $"state={Uri.EscapeDataString(state)}",
            $"code_challenge={Uri.EscapeDataString(codeChallenge)}",
            "code_challenge_method=S256"
        };

        if (discovery.UseOidcDiscovery)
        {
            queryParams.Add($"nonce={Uri.EscapeDataString(nonce)}");
        }

        string query = string.Join("&", queryParams);
        string separator = discovery.AuthorizationEndpoint.Contains('?') ? "&" : "?";
        string authorizationUrl = $"{discovery.AuthorizationEndpoint}{separator}{query}";

        return new OidcFederationAuthorizationRedirect
        {
            AuthorizationUrl = authorizationUrl,
            State = state,
            ExpiresInSeconds = PendingStateLifetimeSeconds
        };
    }

    public async Task<OidcFederationCallbackResult> HandleCallbackAsync(
        string? code,
        string? state,
        string callbackUrl,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(code) || string.IsNullOrWhiteSpace(state))
        {
            return new OidcFederationCallbackResult
            {
                Succeeded = false,
                StatusCode = 400,
                Error = "invalid_request",
                ErrorDescription = "Both code and state query parameters are required."
            };
        }

        // Atomic single-use state consumption prevents CSRF and callback replay
        if (!_pendingStates.TryRemove(state.Trim(), out var pending))
        {
            return new OidcFederationCallbackResult
            {
                Succeeded = false,
                StatusCode = 400,
                Error = "invalid_state",
                ErrorDescription = "OIDC state parameter is invalid, expired, or has already been consumed."
            };
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        if (now > pending.ExpiresAtUtc)
        {
            return new OidcFederationCallbackResult
            {
                Succeeded = false,
                StatusCode = 400,
                Error = "invalid_state",
                ErrorDescription = "OIDC authorization session has expired."
            };
        }

        // 1. Exchange authorization code at upstream token_endpoint with PKCE code_verifier
        UpstreamTokenExchangeResult tokenResult;
        try
        {
            ValidateEndpointUrl(pending.Discovery.TokenEndpoint, "token_endpoint");
            tokenResult = await ExchangeUpstreamCodeAsync(code.Trim(), pending, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Upstream OIDC/OAuth2 token exchange failed.");
            return new OidcFederationCallbackResult
            {
                Succeeded = false,
                StatusCode = 401,
                Error = "upstream_token_exchange_failed",
                ErrorDescription = ex.Message
            };
        }

        ClaimsPrincipal validatedPrincipal;
        if (pending.Discovery.UseOidcDiscovery)
        {
            if (string.IsNullOrWhiteSpace(tokenResult.IdToken))
            {
                return new OidcFederationCallbackResult
                {
                    Succeeded = false,
                    StatusCode = 401,
                    Error = "upstream_token_exchange_failed",
                    ErrorDescription = "Upstream token response did not include an id_token."
                };
            }

            // 2a. Fetch upstream JWKS and cryptographically verify id_token signature, iss, aud, exp, and nonce
            try
            {
                ValidateEndpointUrl(pending.Discovery.JwksUri, "jwks_uri");
                JsonWebKeySet jwks = await FetchJwksAsync(pending.Discovery.JwksUri, cancellationToken)
                    .ConfigureAwait(false);

                validatedPrincipal = ValidateUpstreamIdToken(tokenResult.IdToken, pending, jwks);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Upstream OIDC id_token cryptographic verification failed.");
                return new OidcFederationCallbackResult
                {
                    Succeeded = false,
                    StatusCode = 401,
                    Error = "invalid_id_token",
                    ErrorDescription = ex.Message
                };
            }

            // Best-effort UserInfo claim enrichment (e.g. Microsoft Graph / Google email/profile if sparse id_token)
            if (!string.IsNullOrWhiteSpace(tokenResult.AccessToken) &&
                !string.IsNullOrWhiteSpace(pending.Discovery.UserInfoEndpoint) &&
                NeedsUserInfoEnrichment(validatedPrincipal))
            {
                try
                {
                    var extraClaims = await FetchUserInfoClaimsAsync(
                        pending.Discovery.UserInfoEndpoint,
                        tokenResult.AccessToken,
                        pending.ProviderType,
                        cancellationToken).ConfigureAwait(false);
                    if (extraClaims.Count > 0)
                    {
                        validatedPrincipal = MergeClaims(validatedPrincipal, extraClaims);
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "Optional upstream OIDC UserInfo enrichment failed; proceeding with verified id_token claims.");
                }
            }
        }
        else
        {
            // 2b. Standard OAuth 2.0 mode (GitHub / custom OAuth 2.0 providers without OIDC id_token)
            if (string.IsNullOrWhiteSpace(tokenResult.AccessToken))
            {
                return new OidcFederationCallbackResult
                {
                    Succeeded = false,
                    StatusCode = 401,
                    Error = "upstream_token_exchange_failed",
                    ErrorDescription = "Upstream OAuth 2.0 token response did not include an access_token."
                };
            }

            try
            {
                if (string.IsNullOrWhiteSpace(pending.Discovery.UserInfoEndpoint))
                {
                    throw new OidcFederationUnavailableException("UserInfo endpoint is required for OAuth 2.0 authentication.");
                }

                ValidateEndpointUrl(pending.Discovery.UserInfoEndpoint, "userinfo_endpoint");
                var userInfoClaims = await FetchUserInfoClaimsAsync(
                    pending.Discovery.UserInfoEndpoint,
                    tokenResult.AccessToken,
                    pending.ProviderType,
                    cancellationToken).ConfigureAwait(false);

                if (!userInfoClaims.Any(c => c.Type == JwtRegisteredClaimNames.Sub || c.Type == "id" || c.Type == "login" || c.Type == JwtRegisteredClaimNames.Email))
                {
                    throw new SecurityTokenException("Upstream OAuth 2.0 UserInfo payload contained no usable user identifier.");
                }

                validatedPrincipal = new ClaimsPrincipal(new ClaimsIdentity(userInfoClaims, "oauth2-userinfo"));
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Upstream OAuth 2.0 UserInfo verification failed.");
                return new OidcFederationCallbackResult
                {
                    Succeeded = false,
                    StatusCode = 401,
                    Error = "upstream_userinfo_failed",
                    ErrorDescription = ex.Message
                };
            }
        }

        // 3. Map upstream claims + group/role claims to canonical TUM-OpenSIEM identity
        OidcUserIdentity user = MapUpstreamClaimsToUserIdentity(validatedPrincipal, pending);

        // 4. Mint local TUM-OpenSIEM RS256 OAuth 2.0 tokens
        string issuerBaseUrl = ExtractOrigin(callbackUrl);
        OAuth2TokenResponse localTokens = _oidcProvider.IssueTokensForFederatedUser(user, issuerBaseUrl);

        _logger.LogInformation(
            "Federated {Protocol} login succeeded for subject '{SubjectHash}' mapped to role '{Role}' via provider '{Provider}'.",
            pending.Discovery.UseOidcDiscovery ? "OIDC" : "OAuth2",
            ComputeOpaqueIdentifier(user.Username),
            user.Role,
            pending.ProviderName);

        return new OidcFederationCallbackResult
        {
            Succeeded = true,
            StatusCode = 200,
            Tokens = localTokens,
            User = user,
            ReturnUrl = pending.ReturnUrl
        };
    }

    internal static void ValidateEndpointUrl(string url, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            throw new OidcFederationValidationException($"{fieldName} is required.");
        }

        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri))
        {
            throw new OidcFederationValidationException($"{fieldName} '{url}' is not a valid absolute URI.");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new OidcFederationValidationException($"{fieldName} must not contain embedded userinfo credentials.");
        }

        if (!string.IsNullOrEmpty(uri.Fragment))
        {
            throw new OidcFederationValidationException($"{fieldName} must not contain a URI fragment.");
        }

        string host = uri.DnsSafeHost.Trim().TrimEnd('.');
        if (string.IsNullOrWhiteSpace(host))
        {
            throw new OidcFederationValidationException($"{fieldName} must contain a valid hostname or IP address.");
        }

        if (IsBlockedSsrfHost(host))
        {
            throw new OidcFederationValidationException(
                $"{fieldName} host '{host}' is blocked by SSRF cloud metadata and link-local protection.");
        }

        bool isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        bool isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);

        if (!isHttps && !isHttp)
        {
            throw new OidcFederationValidationException(
                $"{fieldName} scheme '{uri.Scheme}' is not allowed. Only HTTPS (or HTTP on localhost/loopback) is permitted.");
        }

        if (isHttp && !IsExplicitLoopbackHost(host))
        {
            throw new OidcFederationValidationException(
                $"{fieldName} must use HTTPS. Plain HTTP is only permitted for explicit localhost/loopback development testing.");
        }
    }

    internal static bool IsBlockedSsrfHost(string host)
        => OutboundHttpSecurity.IsBlockedMetadataOrLinkLocalHost(host);

    internal static bool IsExplicitLoopbackHost(string host)
    {
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            return IPAddress.IsLoopback(ip);
        }

        return false;
    }

    internal static string ComputeOpaqueIdentifier(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "none";
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(value.Trim()));
        return "sha256:" + Convert.ToHexString(hash)[..12].ToLowerInvariant();
    }

    internal static string? MaskSecret(string? secret)
    {
        if (string.IsNullOrWhiteSpace(secret))
        {
            return null;
        }

        string trimmed = secret.Trim();
        if (trimmed.Length <= 8)
        {
            return "****";
        }

        return $"{trimmed[..3]}...{trimmed[^4..]}";
    }

    private async Task<UpstreamDiscoveryMetadata> FetchDiscoveryAsync(
        string authority,
        CancellationToken cancellationToken)
    {
        string trimmedAuthority = authority.Trim().TrimEnd('/');
        string discoveryUrl = $"{trimmedAuthority}/.well-known/openid-configuration";
        ValidateEndpointUrl(discoveryUrl, "DiscoveryUrl");

        HttpClient client = GetHttpClient();
        using var response = await client.GetAsync(discoveryUrl, cancellationToken).ConfigureAwait(false);
        string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            throw new OidcFederationUnavailableException(
                $"Upstream OIDC discovery endpoint returned HTTP {(int)response.StatusCode}.");
        }

        using var doc = JsonDocument.Parse(body);
        JsonElement root = doc.RootElement;

        string? issuer = TryGetStringProperty(root, "issuer");
        string? authorizationEndpoint = TryGetStringProperty(root, "authorization_endpoint");
        string? tokenEndpoint = TryGetStringProperty(root, "token_endpoint");
        string? jwksUri = TryGetStringProperty(root, "jwks_uri");
        string? userinfoEndpoint = TryGetStringProperty(root, "userinfo_endpoint");

        if (string.IsNullOrWhiteSpace(issuer) ||
            string.IsNullOrWhiteSpace(authorizationEndpoint) ||
            string.IsNullOrWhiteSpace(tokenEndpoint) ||
            string.IsNullOrWhiteSpace(jwksUri))
        {
            throw new OidcFederationUnavailableException(
                "Upstream OIDC discovery document is missing required endpoints (issuer, authorization_endpoint, token_endpoint, or jwks_uri).");
        }

        ValidateEndpointUrl(authorizationEndpoint, "authorization_endpoint");
        ValidateEndpointUrl(tokenEndpoint, "token_endpoint");
        ValidateEndpointUrl(jwksUri, "jwks_uri");
        if (!string.IsNullOrWhiteSpace(userinfoEndpoint))
        {
            ValidateEndpointUrl(userinfoEndpoint, "userinfo_endpoint");
        }

        return new UpstreamDiscoveryMetadata(issuer, authorizationEndpoint, tokenEndpoint, jwksUri, userinfoEndpoint, UseOidcDiscovery: true);
    }

    private async Task<UpstreamDiscoveryMetadata> ResolveDiscoveryOrOAuth2MetadataAsync(
        PersistedFederationConfig config,
        CancellationToken cancellationToken)
    {
        string effectiveProtocol = ResolveEffectiveProtocol(config);
        if (effectiveProtocol == ExternalAuthProtocols.OAuth2)
        {
            var (authEndpoint, tokenEndpoint, userInfoEndpoint) = ResolveOAuth2Endpoints(config);
            ValidateEndpointUrl(authEndpoint, "authorizationEndpoint");
            ValidateEndpointUrl(tokenEndpoint, "tokenEndpoint");
            if (!string.IsNullOrWhiteSpace(userInfoEndpoint))
            {
                ValidateEndpointUrl(userInfoEndpoint, "userInfoEndpoint");
            }

            string issuer = !string.IsNullOrWhiteSpace(config.Authority)
                ? config.Authority
                : ExtractOrigin(authEndpoint);

            return new UpstreamDiscoveryMetadata(
                Issuer: issuer,
                AuthorizationEndpoint: authEndpoint,
                TokenEndpoint: tokenEndpoint,
                JwksUri: string.Empty,
                UserInfoEndpoint: userInfoEndpoint,
                UseOidcDiscovery: false);
        }

        UpstreamDiscoveryMetadata oidc = await FetchDiscoveryAsync(config.Authority, cancellationToken).ConfigureAwait(false);
        string? authOverride = !string.IsNullOrWhiteSpace(config.AuthorizationEndpoint) ? config.AuthorizationEndpoint : oidc.AuthorizationEndpoint;
        string? tokenOverride = !string.IsNullOrWhiteSpace(config.TokenEndpoint) ? config.TokenEndpoint : oidc.TokenEndpoint;
        string? userInfo = !string.IsNullOrWhiteSpace(config.UserInfoEndpoint)
            ? config.UserInfoEndpoint
            : !string.IsNullOrWhiteSpace(oidc.UserInfoEndpoint)
                ? oidc.UserInfoEndpoint
                : GetDefaultUserInfoEndpointForProvider(config.ProviderType);

        ValidateEndpointUrl(authOverride, "authorizationEndpoint");
        ValidateEndpointUrl(tokenOverride, "tokenEndpoint");
        if (!string.IsNullOrWhiteSpace(userInfo))
        {
            ValidateEndpointUrl(userInfo, "userInfoEndpoint");
        }

        return oidc with
        {
            AuthorizationEndpoint = authOverride,
            TokenEndpoint = tokenOverride,
            UserInfoEndpoint = userInfo,
            UseOidcDiscovery = true
        };
    }

    private static string ResolveEffectiveProtocol(PersistedFederationConfig config)
    {
        if (string.Equals(config.AuthProtocol, ExternalAuthProtocols.OAuth2, StringComparison.OrdinalIgnoreCase))
        {
            return ExternalAuthProtocols.OAuth2;
        }

        if (string.Equals(config.AuthProtocol, ExternalAuthProtocols.Oidc, StringComparison.OrdinalIgnoreCase))
        {
            return ExternalAuthProtocols.Oidc;
        }

        return config.ProviderType switch
        {
            ExternalOidcProviderTypes.GitHub => ExternalAuthProtocols.OAuth2,
            ExternalOidcProviderTypes.CustomOAuth2 => ExternalAuthProtocols.OAuth2,
            _ => ExternalAuthProtocols.Oidc
        };
    }

    private static (string AuthEndpoint, string TokenEndpoint, string? UserInfoEndpoint) ResolveOAuth2Endpoints(
        PersistedFederationConfig config)
    {
        if (string.Equals(config.ProviderType, ExternalOidcProviderTypes.GitHub, StringComparison.OrdinalIgnoreCase))
        {
            return (
                !string.IsNullOrWhiteSpace(config.AuthorizationEndpoint)
                    ? config.AuthorizationEndpoint
                    : "https://github.com/login/oauth/authorize",
                !string.IsNullOrWhiteSpace(config.TokenEndpoint)
                    ? config.TokenEndpoint
                    : "https://github.com/login/oauth/access_token",
                !string.IsNullOrWhiteSpace(config.UserInfoEndpoint)
                    ? config.UserInfoEndpoint
                    : "https://api.github.com/user");
        }

        if (string.Equals(config.ProviderType, ExternalOidcProviderTypes.Google, StringComparison.OrdinalIgnoreCase))
        {
            return (
                !string.IsNullOrWhiteSpace(config.AuthorizationEndpoint)
                    ? config.AuthorizationEndpoint
                    : "https://accounts.google.com/o/oauth2/v2/auth",
                !string.IsNullOrWhiteSpace(config.TokenEndpoint)
                    ? config.TokenEndpoint
                    : "https://oauth2.googleapis.com/token",
                !string.IsNullOrWhiteSpace(config.UserInfoEndpoint)
                    ? config.UserInfoEndpoint
                    : "https://www.googleapis.com/oauth2/v3/userinfo");
        }

        if (string.Equals(config.ProviderType, ExternalOidcProviderTypes.EntraId, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(config.ProviderType, ExternalOidcProviderTypes.Microsoft, StringComparison.OrdinalIgnoreCase))
        {
            return (
                !string.IsNullOrWhiteSpace(config.AuthorizationEndpoint)
                    ? config.AuthorizationEndpoint
                    : "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
                !string.IsNullOrWhiteSpace(config.TokenEndpoint)
                    ? config.TokenEndpoint
                    : "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                !string.IsNullOrWhiteSpace(config.UserInfoEndpoint)
                    ? config.UserInfoEndpoint
                    : "https://graph.microsoft.com/v1.0/me");
        }

        if (string.IsNullOrWhiteSpace(config.AuthorizationEndpoint) ||
            string.IsNullOrWhiteSpace(config.TokenEndpoint))
        {
            throw new OidcFederationValidationException(
                "AuthorizationEndpoint and TokenEndpoint are required when AuthProtocol is 'oauth2'.");
        }

        return (config.AuthorizationEndpoint, config.TokenEndpoint, config.UserInfoEndpoint);
    }

    private static string? GetDefaultUserInfoEndpointForProvider(string providerType) => providerType switch
    {
        ExternalOidcProviderTypes.Google => "https://www.googleapis.com/oauth2/v3/userinfo",
        ExternalOidcProviderTypes.EntraId or ExternalOidcProviderTypes.Microsoft => "https://graph.microsoft.com/v1.0/me",
        ExternalOidcProviderTypes.GitHub => "https://api.github.com/user",
        _ => null
    };

    private sealed record UpstreamTokenExchangeResult(string? IdToken, string? AccessToken);

    private async Task<JsonWebKeySet> FetchJwksAsync(string jwksUri, CancellationToken cancellationToken)
    {
        ValidateEndpointUrl(jwksUri, "jwks_uri");

        HttpClient client = GetHttpClient();
        using var response = await client.GetAsync(jwksUri, cancellationToken).ConfigureAwait(false);
        string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            throw new OidcFederationUnavailableException(
                $"Upstream JWKS endpoint returned HTTP {(int)response.StatusCode}.");
        }

        return new JsonWebKeySet(body);
    }

    private async Task<UpstreamTokenExchangeResult> ExchangeUpstreamCodeAsync(
        string code,
        PendingAuthState pending,
        CancellationToken cancellationToken)
    {
        var formFields = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "authorization_code"),
            new("code", code),
            new("redirect_uri", pending.CallbackUrl),
            new("client_id", pending.ClientId),
            new("code_verifier", pending.CodeVerifier)
        };

        if (!string.IsNullOrWhiteSpace(pending.ClientSecret))
        {
            formFields.Add(new KeyValuePair<string, string>("client_secret", pending.ClientSecret));
        }

        HttpClient client = GetHttpClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, pending.Discovery.TokenEndpoint)
        {
            Content = new FormUrlEncodedContent(formFields)
        };
        request.Headers.Accept.Add(new System.Net.Http.Headers.MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.UserAgent.ParseAdd("TUM-OpenSIEM/2.0");

        using var response = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
        string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new OidcFederationUnavailableException(
                $"Upstream token endpoint rejected authorization code exchange (HTTP {(int)response.StatusCode}).");
        }

        using var doc = JsonDocument.Parse(body);
        string? idToken = TryGetStringProperty(doc.RootElement, "id_token");
        string? accessToken = TryGetStringProperty(doc.RootElement, "access_token");
        return new UpstreamTokenExchangeResult(idToken, accessToken);
    }

    private async Task<List<Claim>> FetchUserInfoClaimsAsync(
        string userInfoEndpoint,
        string accessToken,
        string providerType,
        CancellationToken cancellationToken)
    {
        HttpClient client = GetHttpClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, userInfoEndpoint);
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
        request.Headers.Accept.Add(new System.Net.Http.Headers.MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.UserAgent.ParseAdd("TUM-OpenSIEM/2.0");

        using var response = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
        string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new OidcFederationUnavailableException(
                $"Upstream UserInfo endpoint returned HTTP {(int)response.StatusCode}.");
        }

        using var doc = JsonDocument.Parse(body);
        var claims = new List<Claim>();
        JsonElement root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            return claims;
        }

        void AddIfNonEmpty(string type, string? val)
        {
            if (!string.IsNullOrWhiteSpace(val))
            {
                claims.Add(new Claim(type, val.Trim()));
            }
        }

        // Standard OIDC + Google + Microsoft Graph + GitHub claim normalization (inspired by oauth2-lib/OAuth2)
        string? sub = TryGetStringOrNumberProperty(root, "sub") ?? TryGetStringOrNumberProperty(root, "id");
        AddIfNonEmpty(JwtRegisteredClaimNames.Sub, sub);

        string? email = TryGetStringProperty(root, "email")
            ?? TryGetStringProperty(root, "mail")
            ?? TryGetStringProperty(root, "userPrincipalName");

        string? login = TryGetStringProperty(root, "preferred_username")
            ?? TryGetStringProperty(root, "login")
            ?? TryGetStringProperty(root, "userPrincipalName");
        AddIfNonEmpty("preferred_username", login);

        string? fullName = TryGetStringProperty(root, "name")
            ?? TryGetStringProperty(root, "displayName");
        string? givenName = TryGetStringProperty(root, "given_name")
            ?? TryGetStringProperty(root, "givenName");
        string? familyName = TryGetStringProperty(root, "family_name")
            ?? TryGetStringProperty(root, "surname");

        AddIfNonEmpty("name", fullName);
        AddIfNonEmpty("given_name", givenName);
        AddIfNonEmpty("family_name", familyName);

        string? org = TryGetStringProperty(root, "department")
            ?? TryGetStringProperty(root, "org")
            ?? TryGetStringProperty(root, "hd") // Google Workspace hosted domain
            ?? TryGetStringProperty(root, "company"); // GitHub company
        AddIfNonEmpty("department", org);

        // GitHub private-email fallback: GET /user/emails (exact oauth2-lib/OAuth2 GitHubClient behavior)
        if (string.IsNullOrWhiteSpace(email) &&
            string.Equals(providerType, ExternalOidcProviderTypes.GitHub, StringComparison.OrdinalIgnoreCase) &&
            userInfoEndpoint.EndsWith("/user", StringComparison.OrdinalIgnoreCase))
        {
            string emailsUrl = userInfoEndpoint + "/emails";
            ValidateEndpointUrl(emailsUrl, "github_emails_endpoint");
            email = await FetchGitHubPrimaryEmailAsync(client, emailsUrl, accessToken, cancellationToken).ConfigureAwait(false);
        }

        AddIfNonEmpty(JwtRegisteredClaimNames.Email, email);

        foreach (string arrayProp in new[] { "roles", "groups", "role" })
        {
            if (root.TryGetProperty(arrayProp, out JsonElement propEl))
            {
                if (propEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement item in propEl.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(item.GetString()))
                        {
                            claims.Add(new Claim(arrayProp, item.GetString()!.Trim()));
                        }
                    }
                }
                else if (propEl.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(propEl.GetString()))
                {
                    claims.Add(new Claim(arrayProp, propEl.GetString()!.Trim()));
                }
            }
        }

        return claims;
    }

    private static async Task<string?> FetchGitHubPrimaryEmailAsync(
        HttpClient client,
        string emailsUrl,
        string accessToken,
        CancellationToken cancellationToken)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, emailsUrl);
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
            req.Headers.Accept.Add(new System.Net.Http.Headers.MediaTypeWithQualityHeaderValue("application/json"));
            req.Headers.UserAgent.ParseAdd("TUM-OpenSIEM/2.0");

            using var resp = await client.SendAsync(req, cancellationToken).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return null;
            }

            string json = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            string? fallback = null;
            foreach (JsonElement item in doc.RootElement.EnumerateArray())
            {
                string? addr = TryGetStringProperty(item, "email");
                if (string.IsNullOrWhiteSpace(addr))
                {
                    continue;
                }

                fallback ??= addr;
                bool isPrimary = item.TryGetProperty("primary", out var p) && p.ValueKind == JsonValueKind.True;
                bool isVerified = item.TryGetProperty("verified", out var v) && v.ValueKind == JsonValueKind.True;
                if (isPrimary && isVerified)
                {
                    return addr;
                }
            }

            return fallback;
        }
        catch
        {
            return null;
        }
    }

    private static bool NeedsUserInfoEnrichment(ClaimsPrincipal principal)
    {
        string? email = principal.FindFirst(JwtRegisteredClaimNames.Email)?.Value;
        string? name = principal.FindFirst("name")?.Value;
        return string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(name);
    }

    private static ClaimsPrincipal MergeClaims(ClaimsPrincipal existing, List<Claim> extraClaims)
    {
        var merged = new ClaimsIdentity(existing.Identity);
        foreach (Claim claim in extraClaims)
        {
            if (claim.Type == JwtRegisteredClaimNames.Sub && merged.FindFirst(JwtRegisteredClaimNames.Sub) != null)
            {
                continue;
            }

            if (claim.Type is "roles" or "groups" or "role" ||
                merged.FindFirst(claim.Type) == null)
            {
                merged.AddClaim(claim);
            }
        }

        return new ClaimsPrincipal(merged);
    }

    private static string? TryGetStringOrNumberProperty(JsonElement root, string propertyName)
    {
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty(propertyName, out var el))
        {
            return null;
        }

        return el.ValueKind switch
        {
            JsonValueKind.String => el.GetString(),
            JsonValueKind.Number => el.GetRawText(),
            _ => null
        };
    }

    private ClaimsPrincipal ValidateUpstreamIdToken(
        string idToken,
        PendingAuthState pending,
        JsonWebKeySet jwks)
    {
        var signingKeys = jwks.GetSigningKeys();
        if (signingKeys == null || signingKeys.Count == 0)
        {
            throw new SecurityTokenException("Upstream JWKS contains no usable signing keys.");
        }

        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
        var validationParameters = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = signingKeys,
            RequireSignedTokens = true,
            ValidAlgorithms = AllowedUpstreamIdTokenAlgorithms,
            ValidateIssuer = true,
            ValidIssuer = pending.Discovery.Issuer,
            ValidateAudience = true,
            ValidAudience = pending.ClientId,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromSeconds(UpstreamClockSkewSeconds),
            LifetimeValidator = (notBefore, expires, _, _) =>
            {
                DateTime nowUtc = _timeProvider.GetUtcNow().UtcDateTime;
                TimeSpan skew = TimeSpan.FromSeconds(UpstreamClockSkewSeconds);
                if (!expires.HasValue || expires.Value.Add(skew) <= nowUtc)
                {
                    return false;
                }

                if (notBefore.HasValue && notBefore.Value.Subtract(skew) > nowUtc)
                {
                    return false;
                }

                return true;
            }
        };

        ClaimsPrincipal principal = handler.ValidateToken(idToken, validationParameters, out SecurityToken validatedToken);
        if (validatedToken is not JwtSecurityToken jwt ||
            !AllowedUpstreamIdTokenAlgorithms.Contains(jwt.Header.Alg, StringComparer.Ordinal))
        {
            throw new SecurityTokenException("Upstream id_token uses an unsupported or non-asymmetric signing algorithm.");
        }

        // Strict OIDC Core §3.1.3.7 nonce verification (constant-time)
        string? tokenNonce = principal.FindFirst(JwtRegisteredClaimNames.Nonce)?.Value;
        if (string.IsNullOrWhiteSpace(tokenNonce))
        {
            throw new SecurityTokenException("Upstream id_token is missing the required nonce claim.");
        }

        byte[] actualNonce = Encoding.UTF8.GetBytes(tokenNonce);
        byte[] expectedNonce = Encoding.UTF8.GetBytes(pending.Nonce);
        if (!CryptographicOperations.FixedTimeEquals(actualNonce, expectedNonce))
        {
            throw new SecurityTokenException("Upstream id_token nonce mismatch (potential replay attack).");
        }

        return principal;
    }

    private static OidcUserIdentity MapUpstreamClaimsToUserIdentity(
        ClaimsPrincipal principal,
        PendingAuthState pending)
    {
        string sub = principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value ?? string.Empty;
        string? email = principal.FindFirst(JwtRegisteredClaimNames.Email)?.Value;
        string username = principal.FindFirst("preferred_username")?.Value
            ?? email
            ?? principal.FindFirst("upn")?.Value
            ?? sub;

        if (string.IsNullOrWhiteSpace(username))
        {
            username = "federated-user";
        }

        string fullName = principal.FindFirst("name")?.Value
            ?? BuildFullName(principal.FindFirst("given_name")?.Value, principal.FindFirst("family_name")?.Value)
            ?? username;

        string department = principal.FindFirst("department")?.Value
            ?? principal.FindFirst("org")?.Value
            ?? pending.ProviderName;

        HashSet<string> externalRoles = ExtractExternalRoleValues(principal, pending.RoleClaimName);
        string mappedRole = ResolveMappedSiemRole(externalRoles, pending);

        string trimmedFullName = fullName.Trim();
        if (trimmedFullName.Length > 256)
        {
            trimmedFullName = trimmedFullName[..256];
        }

        return new OidcUserIdentity
        {
            Username = username.Trim(),
            FullName = trimmedFullName,
            Role = mappedRole,
            Department = department.Trim(),
            Email = email,
            Permissions = OidcProviderService.ResolvePermissionsForRole(mappedRole),
            ExternalSubject = sub,
            ExternalProvider = pending.ProviderName
        };
    }

    private static HashSet<string> ExtractExternalRoleValues(ClaimsPrincipal principal, string configuredClaimName)
    {
        var values = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(configuredClaimName))
        {
            return values;
        }

        string selected = configuredClaimName.Trim();
        string[] segments = selected.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        foreach (var claim in principal.Claims)
        {
            if (string.Equals(claim.Type, selected, StringComparison.OrdinalIgnoreCase))
            {
                if (string.Equals(selected, "realm_access", StringComparison.OrdinalIgnoreCase))
                {
                    AddNestedJsonRoleValues(claim.Value, ["roles"], values);
                }
                else
                {
                    AddClaimValueOrJsonArray(claim.Value, values);
                }
            }
            else if (segments.Length > 1 && string.Equals(claim.Type, segments[0], StringComparison.OrdinalIgnoreCase))
            {
                AddNestedJsonRoleValues(claim.Value, segments[1..], values);
            }
        }

        return values;
    }

    private static void AddNestedJsonRoleValues(string rawJson, string[] pathSegments, HashSet<string> target)
    {
        if (string.IsNullOrWhiteSpace(rawJson) || pathSegments.Length == 0)
        {
            return;
        }

        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            JsonElement current = doc.RootElement;
            foreach (string segment in pathSegments)
            {
                if (current.ValueKind != JsonValueKind.Object ||
                    !TryGetPropertyCaseInsensitive(current, segment, out current))
                {
                    return;
                }
            }

            if (current.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in current.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(item.GetString()))
                    {
                        target.Add(item.GetString()!.Trim());
                    }
                }
            }
            else if (current.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(current.GetString()))
            {
                target.Add(current.GetString()!.Trim());
            }
        }
        catch (JsonException)
        {
            // Ignore malformed nested claim
        }
    }

    private static bool TryGetPropertyCaseInsensitive(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.TryGetProperty(name, out value))
        {
            return true;
        }

        foreach (var prop in obj.EnumerateObject())
        {
            if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    private static void AddClaimValueOrJsonArray(string rawValue, HashSet<string> target)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
        {
            return;
        }

        string trimmed = rawValue.Trim();
        if (trimmed.StartsWith('['))
        {
            try
            {
                var items = AotJson.Deserialize<List<string>>(trimmed);
                if (items != null)
                {
                    foreach (string item in items)
                    {
                        if (!string.IsNullOrWhiteSpace(item))
                        {
                            target.Add(item.Trim());
                        }
                    }
                    return;
                }
            }
            catch (JsonException)
            {
                // Fall through to literal value
            }
        }

        target.Add(trimmed);
    }

    private static string ResolveMappedSiemRole(HashSet<string> externalRoles, PendingAuthState pending)
    {
        if (pending.AdminRoleValues.Any(r => externalRoles.Contains(r)))
        {
            return AdminUserRoles.Administrator;
        }

        if (pending.AuditorRoleValues.Any(r => externalRoles.Contains(r)))
        {
            return AdminUserRoles.ComplianceAuditor;
        }

        if (pending.AnalystRoleValues.Any(r => externalRoles.Contains(r)))
        {
            return AdminUserRoles.SocAnalyst;
        }

        return AdminUserRoles.TryNormalize(pending.DefaultRole, out var normalized)
            ? normalized
            : AdminUserRoles.SocAnalyst;
    }

    private static string? BuildFullName(string? given, string? family)
    {
        string combined = $"{given} {family}".Trim();
        return string.IsNullOrWhiteSpace(combined) ? null : combined;
    }

    private HttpClient GetHttpClient()
    {
        if (_directHttpClient != null)
        {
            return _directHttpClient;
        }

        return _httpClientFactory!.CreateClient(HttpClientName);
    }

    private static PersistedFederationConfig BuildValidatedConfig(
        UpdateExternalOidcConfigRequest request,
        PersistedFederationConfig existing,
        DateTimeOffset? updatedAtUtc)
    {
        string providerType = string.IsNullOrWhiteSpace(request.ProviderType)
            ? existing.ProviderType
            : request.ProviderType.Trim().ToLowerInvariant();

        if (!ExternalOidcProviderTypes.Allowed.Contains(providerType))
        {
            throw new OidcFederationValidationException(
                $"Unsupported OIDC/OAuth2 providerType '{request.ProviderType}'. Allowed values: generic-oidc, keycloak, entra-id, microsoft, okta, auth0, google, github, oauth2.");
        }

        string authProtocol = string.IsNullOrWhiteSpace(request.AuthProtocol)
            ? existing.AuthProtocol
            : request.AuthProtocol.Trim().ToLowerInvariant();
        if (!ExternalAuthProtocols.Allowed.Contains(authProtocol))
        {
            throw new OidcFederationValidationException(
                $"Unsupported authProtocol '{request.AuthProtocol}'. Allowed values: auto, oidc, oauth2.");
        }

        string? authorizationEndpoint = request.AuthorizationEndpoint != null
            ? NormalizeOptionalEndpoint(request.AuthorizationEndpoint, "authorizationEndpoint")
            : existing.AuthorizationEndpoint;
        string? tokenEndpoint = request.TokenEndpoint != null
            ? NormalizeOptionalEndpoint(request.TokenEndpoint, "tokenEndpoint")
            : existing.TokenEndpoint;
        string? userInfoEndpoint = request.UserInfoEndpoint != null
            ? NormalizeOptionalEndpoint(request.UserInfoEndpoint, "userInfoEndpoint")
            : existing.UserInfoEndpoint;

        string authority = request.Authority != null
            ? request.Authority.Trim().TrimEnd('/')
            : existing.Authority;

        // Preset defaults when user picks Google / Microsoft / GitHub without typing Authority manually
        if (string.IsNullOrWhiteSpace(authority))
        {
            authority = providerType switch
            {
                ExternalOidcProviderTypes.Google => "https://accounts.google.com",
                ExternalOidcProviderTypes.GitHub => "https://github.com",
                _ => string.Empty
            };
        }

        if (!string.IsNullOrWhiteSpace(authority))
        {
            ValidateEndpointUrl(authority, "Authority");
        }
        else if (request.Enabled &&
                 (string.IsNullOrWhiteSpace(authorizationEndpoint) || string.IsNullOrWhiteSpace(tokenEndpoint)))
        {
            throw new OidcFederationValidationException("Authority URL (or explicit Authorization + Token endpoints) is required when external SSO is enabled.");
        }

        string clientId = request.ClientId != null
            ? request.ClientId.Trim()
            : existing.ClientId;

        if (request.Enabled && string.IsNullOrWhiteSpace(clientId))
        {
            throw new OidcFederationValidationException("ClientId is required when external OIDC federation is enabled.");
        }

        string? resolvedSecret;
        if (request.ClearClientSecret)
        {
            resolvedSecret = null;
        }
        else if (!string.IsNullOrWhiteSpace(request.ClientSecret))
        {
            resolvedSecret = request.ClientSecret.Trim();
        }
        else
        {
            resolvedSecret = existing.ClientSecret;
        }

        string defaultRole = existing.DefaultRole;
        if (!string.IsNullOrWhiteSpace(request.DefaultRole))
        {
            if (!AdminUserRoles.TryNormalize(request.DefaultRole, out string canonicalRole))
            {
                throw new OidcFederationValidationException(
                    "Invalid DefaultRole. Allowed roles: Administrator, SOCAnalyst, ComplianceAuditor.");
            }
            defaultRole = canonicalRole;
        }

        string providerName = !string.IsNullOrWhiteSpace(request.ProviderName)
            ? request.ProviderName.Trim()
            : existing.ProviderName;

        bool isOAuth2Only = string.Equals(authProtocol, ExternalAuthProtocols.OAuth2, StringComparison.OrdinalIgnoreCase) ||
                            (string.Equals(authProtocol, ExternalAuthProtocols.Auto, StringComparison.OrdinalIgnoreCase) &&
                             providerType is ExternalOidcProviderTypes.GitHub or ExternalOidcProviderTypes.CustomOAuth2);

        string scopes = !string.IsNullOrWhiteSpace(request.Scopes)
            ? NormalizeScopesForProtocol(request.Scopes, !isOAuth2Only, providerType)
            : existing.Scopes;

        string roleClaimName = !string.IsNullOrWhiteSpace(request.RoleClaimName)
            ? request.RoleClaimName.Trim()
            : (string.Equals(providerType, ExternalOidcProviderTypes.Keycloak, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(existing.RoleClaimName, "groups", StringComparison.OrdinalIgnoreCase))
                ? "realm_access.roles"
                : existing.RoleClaimName;

        return new PersistedFederationConfig
        {
            Enabled = request.Enabled,
            ProviderName = providerName,
            ProviderType = providerType,
            AuthProtocol = authProtocol,
            Authority = authority,
            AuthorizationEndpoint = authorizationEndpoint,
            TokenEndpoint = tokenEndpoint,
            UserInfoEndpoint = userInfoEndpoint,
            ClientId = clientId,
            ClientSecret = resolvedSecret,
            Scopes = scopes,
            RoleClaimName = roleClaimName,
            AdminRoleValues = NormalizeStringArray(request.AdminRoleValues, existing.AdminRoleValues),
            AnalystRoleValues = NormalizeStringArray(request.AnalystRoleValues, existing.AnalystRoleValues),
            AuditorRoleValues = NormalizeStringArray(request.AuditorRoleValues, existing.AuditorRoleValues),
            DefaultRole = defaultRole,
            UpdatedAtUtc = updatedAtUtc
        };
    }

    private static string? NormalizeOptionalEndpoint(string raw, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        ValidateEndpointUrl(trimmed, fieldName);
        return trimmed;
    }

    private static string NormalizeScopesForProtocol(string? scopes, bool requireOpenId, string providerType)
    {
        string defaultScopes = string.Equals(providerType, ExternalOidcProviderTypes.GitHub, StringComparison.OrdinalIgnoreCase)
            ? "read:user user:email"
            : requireOpenId ? "openid profile email" : "profile email";

        var list = (string.IsNullOrWhiteSpace(scopes) ? defaultScopes : scopes)
            .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        if (requireOpenId && !list.Contains("openid", StringComparer.Ordinal))
        {
            list.Insert(0, "openid");
        }

        return string.Join(' ', list);
    }

    private static string[] NormalizeStringArray(string[]? incoming, string[] fallback)
    {
        if (incoming == null)
        {
            return fallback;
        }

        return incoming
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static string EnsureOpenIdScope(string? scopes)
    {
        var list = (scopes ?? "openid profile email")
            .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        if (!list.Contains("openid", StringComparer.Ordinal))
        {
            list.Insert(0, "openid");
        }

        return string.Join(' ', list);
    }

    private static bool IsConfigured(PersistedFederationConfig config)
    {
        bool hasEndpointSource = !string.IsNullOrWhiteSpace(config.Authority) ||
                                 (!string.IsNullOrWhiteSpace(config.AuthorizationEndpoint) &&
                                  !string.IsNullOrWhiteSpace(config.TokenEndpoint));
        return config.Enabled &&
               hasEndpointSource &&
               !string.IsNullOrWhiteSpace(config.ClientId);
    }

    private static ExternalOidcConfigDto ToDto(PersistedFederationConfig config)
    {
        return new ExternalOidcConfigDto
        {
            Enabled = config.Enabled,
            ProviderName = config.ProviderName,
            ProviderType = config.ProviderType,
            AuthProtocol = config.AuthProtocol,
            Authority = config.Authority,
            AuthorizationEndpoint = config.AuthorizationEndpoint,
            TokenEndpoint = config.TokenEndpoint,
            UserInfoEndpoint = config.UserInfoEndpoint,
            ClientId = config.ClientId,
            HasClientSecret = !string.IsNullOrWhiteSpace(config.ClientSecret),
            ClientSecretMasked = MaskSecret(config.ClientSecret),
            Scopes = config.Scopes,
            RoleClaimName = config.RoleClaimName,
            AdminRoleValues = config.AdminRoleValues,
            AnalystRoleValues = config.AnalystRoleValues,
            AuditorRoleValues = config.AuditorRoleValues,
            DefaultRole = config.DefaultRole,
            IsConfigured = IsConfigured(config),
            UpdatedAtUtc = config.UpdatedAtUtc
        };
    }

    private static PersistedFederationConfig BuildBootstrapConfig(IConfiguration configuration)
    {
        string rawType = (configuration["Oidc:Federation:ProviderType"] ?? ExternalOidcProviderTypes.GenericOidc)
            .Trim().ToLowerInvariant();
        string providerType = ExternalOidcProviderTypes.Allowed.Contains(rawType)
            ? rawType
            : ExternalOidcProviderTypes.GenericOidc;

        bool enabled = bool.TryParse(configuration["Oidc:Federation:Enabled"], out bool parsedEnabled) && parsedEnabled;
        string authority = (configuration["Oidc:Federation:Authority"] ?? string.Empty).Trim().TrimEnd('/');
        string clientId = (configuration["Oidc:Federation:ClientId"] ?? string.Empty).Trim();
        string? clientSecret = configuration["Oidc:Federation:ClientSecret"];
        clientSecret = string.IsNullOrWhiteSpace(clientSecret) ? null : clientSecret.Trim();

        string defaultRole = AdminUserRoles.TryNormalize(configuration["Oidc:Federation:DefaultRole"], out var normalizedRole)
            ? normalizedRole
            : AdminUserRoles.SocAnalyst;

        return new PersistedFederationConfig
        {
            Enabled = enabled,
            ProviderName = (configuration["Oidc:Federation:ProviderName"] ?? "Enterprise SSO").Trim(),
            ProviderType = providerType,
            Authority = authority,
            ClientId = clientId,
            ClientSecret = clientSecret,
            Scopes = NormalizeScopesForProtocol(
                configuration["Oidc:Federation:Scopes"],
                providerType is not (ExternalOidcProviderTypes.GitHub or ExternalOidcProviderTypes.CustomOAuth2),
                providerType),
            RoleClaimName = (configuration["Oidc:Federation:RoleClaimName"] ?? "groups").Trim(),
            DefaultRole = defaultRole
        };
    }

    private PersistedFederationConfig LoadInitialConfigFromDisk(PersistedFederationConfig bootstrap)
    {
        if (!File.Exists(_configFilePath))
        {
            return bootstrap;
        }

        try
        {
            string json = File.ReadAllText(_configFilePath, Encoding.UTF8);
            var persisted = AotJson.Deserialize<PersistedFederationConfig>(json, IndentedJsonOptions);
            if (persisted != null)
            {
                string loadedType = ExternalOidcProviderTypes.Allowed.Contains(persisted.ProviderType)
                    ? persisted.ProviderType.Trim().ToLowerInvariant()
                    : ExternalOidcProviderTypes.GenericOidc;
                string loadedProto = ResolveEffectiveProtocol(persisted with { ProviderType = loadedType });
                return persisted with
                {
                    ProviderType = loadedType,
                    AuthProtocol = ExternalAuthProtocols.Allowed.Contains(persisted.AuthProtocol ?? string.Empty)
                        ? persisted.AuthProtocol!.Trim().ToLowerInvariant()
                        : ExternalAuthProtocols.Auto,
                    Authority = (persisted.Authority ?? string.Empty).Trim().TrimEnd('/'),
                    ClientId = (persisted.ClientId ?? string.Empty).Trim(),
                    Scopes = NormalizeScopesForProtocol(persisted.Scopes, loadedProto != ExternalAuthProtocols.OAuth2, loadedType),
                    DefaultRole = AdminUserRoles.TryNormalize(persisted.DefaultRole, out var normalized)
                        ? normalized
                        : AdminUserRoles.SocAnalyst
                };
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to load persisted external OIDC config from {Path}; using bootstrap defaults.", _configFilePath);
        }

        return bootstrap;
    }

    private void PersistConfigAtomically(PersistedFederationConfig config)
    {
        string? dir = Path.GetDirectoryName(_configFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{_configFilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(AotJson.Serialize(config, IndentedJsonOptions));
            using (var fs = new FileStream(
                       tempPath,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       bufferSize: 4096,
                       options: FileOptions.WriteThrough))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tempPath, _configFilePath, overwrite: true);
            OutboundHttpSecurity.RestrictUnixFilePermissions(_configFilePath);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { }
            }
        }
    }

    private static string ResolveConfigFilePath(SiemServerOptions? siemOptions, IConfiguration configuration)
    {
        string rawDir = !string.IsNullOrWhiteSpace(siemOptions?.StorageDirectory)
            ? siemOptions.StorageDirectory
            : configuration["Siem:StorageDirectory"] ?? "tum_logs";

        string storageDir = Path.IsPathRooted(rawDir.Trim())
            ? rawDir.Trim()
            : Path.Combine(AppContext.BaseDirectory, rawDir.Trim());

        return Path.Combine(storageDir, ConfigFileName);
    }

    private void PruneExpiredPendingStates(DateTimeOffset now)
    {
        foreach (var kvp in _pendingStates)
        {
            if (kvp.Value.ExpiresAtUtc <= now)
            {
                _pendingStates.TryRemove(kvp.Key, out _);
            }
        }
    }

    private static string? TryGetStringProperty(JsonElement root, string propertyName)
    {
        if (root.ValueKind == JsonValueKind.Object &&
            root.TryGetProperty(propertyName, out var el) &&
            el.ValueKind == JsonValueKind.String)
        {
            return el.GetString();
        }

        return null;
    }

    private static string ExtractOrigin(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return uri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
        }

        return "https://localhost";
    }

    private static string? SanitizeRelativeReturnUrl(string? returnUrl)
    {
        if (string.IsNullOrWhiteSpace(returnUrl))
        {
            return null;
        }

        string trimmed = returnUrl.Trim();
        if (trimmed.Any(char.IsControl))
        {
            return null;
        }

        // Prevent open-redirect: only allow single-leading-slash relative paths
        if (trimmed.StartsWith('/') &&
            !trimmed.StartsWith("//", StringComparison.Ordinal) &&
            !trimmed.StartsWith("/\\", StringComparison.Ordinal) &&
            Uri.TryCreate(trimmed, UriKind.Relative, out _))
        {
            return trimmed;
        }

        return null;
    }

    private static string GenerateSecureToken(int byteCount)
    {
        return Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(byteCount));
    }

    private static string ComputePkceS256Challenge(string codeVerifier)
    {
        return Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));
    }
}
