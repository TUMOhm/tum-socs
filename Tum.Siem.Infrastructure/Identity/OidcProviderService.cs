// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Serialization;

using Tum.Trust.Security.Infrastructure.Logging;
namespace Tum.Siem.Infrastructure.Identity;

/// <summary>
/// Standards-compliant OAuth 2.0 (RFC 6749, RFC 7636 PKCE S256, RFC 7009 Revocation)
/// and OpenID Connect Core 1.0 (Discovery, RS256 JWKS, ID Token, UserInfo) provider
/// backed by audited <see cref="JwtSecurityTokenHandler"/> and persistent RSA-2048 keys.
/// </summary>
public sealed class OidcProviderService : IOidcProviderService, IDisposable
{
    public const string DefaultClientId = "tum-siem-web";
    public const int AuthorizationCodeLifetimeSeconds = 60;
    public const int MinAccessTokenLifetimeSeconds = 900;     // 15 minutes
    public const int DefaultAccessTokenLifetimeSeconds = 1800; // 30 minutes
    public const int MaxAccessTokenLifetimeSeconds = 3600;     // 60 minutes
    public const int DefaultRefreshTokenLifetimeSeconds = 43200; // 12 hours (SOC shift cap)
    public const int DefaultAbsoluteSessionLifetimeSeconds = 43200; // 12 hours max session from auth_time

    internal const string SigningKeyFileName = "oidc_signing_key.pem";
    private const string TokenUseClaim = "token_use";
    private const string AccessTokenUse = "access";
    private const string IdTokenUse = "id";
    private const string AuthSourceClaim = "auth_source";
    private const string RevokedJtisFileName = "oidc_revoked_jtis.json";
    private const string IssuedIssuersFileName = "oidc_issued_issuers.json";

    private static readonly string[] DefaultCallbackPaths =
    [
        "/auth/callback",
        "/oauth2/callback",
        "/callback",
        "/",
        ""
    ];

    private static readonly HashSet<string> SupportedScopes = new(StringComparer.Ordinal)
    {
        "openid",
        "profile",
        "email",
        "roles",
        "permissions",
        "offline_access"
    };

    private static readonly Regex PkceChallengeRegex = new(
        @"^[A-Za-z0-9\-_]{43,128}$",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex PkceVerifierRegex = new(
        @"^[A-Za-z0-9\-._~]{43,128}$",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private sealed record AuthorizationCodeEntry(
        OidcUserIdentity User,
        string ClientId,
        string RedirectUri,
        string CodeChallenge,
        string Scope,
        string? Nonce,
        DateTimeOffset AuthTimeUtc,
        DateTimeOffset ExpiresAtUtc);

    private sealed class RefreshTokenEntry
    {
        public required string TokenHash { get; init; }
        public required string FamilyId { get; init; }
        public required string ClientId { get; init; }
        public required string Scope { get; init; }
        public required OidcUserIdentity User { get; init; }
        public required DateTimeOffset AuthTimeUtc { get; init; }
        public required DateTimeOffset ExpiresAtUtc { get; init; }
        public bool IsConsumed { get; set; }
        public bool IsRevoked { get; set; }
    }

    private readonly IAuthService _authService;
    private readonly ILogger<OidcProviderService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly int _accessTokenLifetimeSeconds;
    private readonly int _refreshTokenLifetimeSeconds;
    private readonly int _absoluteSessionLifetimeSeconds;
    private readonly HashSet<string> _allowedClientIds;
    private readonly HashSet<string> _staticAllowedRedirectUris;
    private readonly string[] _allowedOrigins;

    private readonly RSA _signingRsa;
    private readonly RSA _publicRsa;
    private readonly RsaSecurityKey _signingKey;
    private readonly RsaSecurityKey _publicSigningKey;
    private readonly SigningCredentials _signingCredentials;
    private readonly string _kid;
    private readonly JsonWebKeyDto _publicJwk;

    private readonly ConcurrentDictionary<string, AuthorizationCodeEntry> _authorizationCodes = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _revokedJtis = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, byte> _issuedIssuers = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RefreshTokenEntry> _refreshTokens = new(StringComparer.Ordinal);
    private readonly HashSet<string> _revokedFamilies = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<(string Jti, DateTimeOffset ExpiresAtUtc)>> _familyAccessJtis = new(StringComparer.Ordinal);
    private readonly object _refreshLock = new();
    private readonly object _persistenceLock = new();
    private readonly string? _configuredIssuer;
    private readonly string? _revokedJtisFilePath;
    private readonly string? _issuedIssuersFilePath;
    private readonly ConcurrentDictionary<string, byte> _persistedIssuers = new(StringComparer.OrdinalIgnoreCase);
    private volatile bool _revocationStoreCorrupted;
    private long _revokedJtisFileStamp = long.MinValue;
    private long _issuersFileStamp = long.MinValue;
    private volatile bool _revocationPersistPending;
    // Retries an unwritten revocation on its own, so it does not depend on this instance receiving authenticated
    // requests before a restart would drop it from memory.
    private readonly ITimer? _pendingRevocationTimer;
    private long _nextPendingPersistAttemptTicks;
    private const string AccountIdClaim = "aid";
    private bool _disposed;

    public OidcProviderService(
        IAuthService authService,
        IConfiguration configuration,
        IOptions<SiemServerOptions>? siemOptions = null,
        ILogger<OidcProviderService>? logger = null,
        TimeProvider? timeProvider = null)
    {
        _authService = authService ?? throw new ArgumentNullException(nameof(authService));
        ArgumentNullException.ThrowIfNull(configuration);

        _logger = logger ?? NullLogger<OidcProviderService>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _accessTokenLifetimeSeconds = ResolveAccessTokenLifetime(configuration);
        _refreshTokenLifetimeSeconds = ResolveRefreshTokenLifetime(configuration);
        _absoluteSessionLifetimeSeconds = ResolveAbsoluteSessionLifetime(configuration);
        _allowedClientIds = ResolveAllowedClients(configuration);
        _allowedOrigins = ResolveAllowedOrigins(configuration, siemOptions?.Value);
        _staticAllowedRedirectUris = ResolveStaticRedirectUris(configuration, _allowedOrigins);

        string? configuredIssuerRaw = configuration["Oidc:Issuer"];
        if (!string.IsNullOrWhiteSpace(configuredIssuerRaw))
        {
            // Same rules the token validator applies: never advertise or sign with an issuer it would then reject.
            if (!IsWellFormedIssuer(configuredIssuerRaw))
            {
                throw new InvalidOperationException(
                    $"Oidc:Issuer '{configuredIssuerRaw.Trim()}' must be an absolute http(s) URI without user info (e.g. https://siem.example.com).");
            }

            _configuredIssuer = NormalizeIssuer(configuredIssuerRaw);
            _issuedIssuers[_configuredIssuer] = 0;
        }

        string? storageDirectory = ResolveStorageDirectory(configuration, siemOptions?.Value);
        if (!string.IsNullOrWhiteSpace(storageDirectory))
        {
            _revokedJtisFilePath = Path.Combine(storageDirectory, RevokedJtisFileName);
            _issuedIssuersFilePath = Path.Combine(storageDirectory, IssuedIssuersFileName);
            LoadPersistedTokenMetadata();
            _pendingRevocationTimer = _timeProvider.CreateTimer(
                static state => ((OidcProviderService)state!).RetryPendingRevocationPersist(),
                this,
                TimeSpan.FromSeconds(5),
                TimeSpan.FromSeconds(5));
        }

        _signingRsa = LoadOrCreateSigningKey(storageDirectory);

        RSAParameters publicParams = _signingRsa.ExportParameters(includePrivateParameters: false);
        _publicRsa = RSA.Create();
        _publicRsa.ImportParameters(publicParams);

        string n = Base64UrlEncoder.Encode(publicParams.Modulus!);
        string e = Base64UrlEncoder.Encode(publicParams.Exponent!);
        _kid = ComputeRfc7638Thumbprint(n, e);

        _signingKey = new RsaSecurityKey(_signingRsa) { KeyId = _kid };
        _publicSigningKey = new RsaSecurityKey(_publicRsa) { KeyId = _kid };
        _signingCredentials = new SigningCredentials(_signingKey, SecurityAlgorithms.RsaSha256);

        _publicJwk = new JsonWebKeyDto
        {
            Kty = "RSA",
            Use = "sig",
            Alg = SecurityAlgorithms.RsaSha256,
            Kid = _kid,
            N = n,
            E = e
        };
    }

    public OidcDiscoveryDocument GetDiscoveryDocument(string issuerBaseUrl)
    {
        // Same selection as MintTokenBundleLocked: a client validating iss against discovery must see the signed value.
        string issuer = _configuredIssuer ?? NormalizeIssuer(issuerBaseUrl);
        return new OidcDiscoveryDocument
        {
            Issuer = issuer,
            AuthorizationEndpoint = $"{issuer}/oauth2/authorize",
            TokenEndpoint = $"{issuer}/oauth2/token",
            UserinfoEndpoint = $"{issuer}/oauth2/userinfo",
            JwksUri = $"{issuer}/.well-known/jwks.json",
            RevocationEndpoint = $"{issuer}/oauth2/revoke",
            ResponseTypesSupported = ["code"],
            SubjectTypesSupported = ["public"],
            IdTokenSigningAlgValuesSupported = [SecurityAlgorithms.RsaSha256],
            ScopesSupported = ["openid", "profile", "email", "roles", "permissions", "offline_access"],
            TokenEndpointAuthMethodsSupported = ["none", "client_secret_post"],
            RevocationEndpointAuthMethodsSupported = ["none"],
            ClaimsSupported =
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
            ],
            CodeChallengeMethodsSupported = ["S256"],
            GrantTypesSupported = ["authorization_code", "refresh_token"]
        };
    }

    public JsonWebKeySetDocument GetJwks()
    {
        return new JsonWebKeySetDocument
        {
            Keys = [_publicJwk]
        };
    }

    public OAuth2OperationResult<OAuth2AuthorizeResponse> AuthorizeWithCredentials(
        OAuth2AuthorizeRequest request,
        string issuerBaseUrl)
    {
        OAuth2AuthorizeRequest effectiveRequest = request ?? new OAuth2AuthorizeRequest();

        string responseType = (effectiveRequest.ResponseType ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(responseType))
        {
            return OAuth2OperationResult<OAuth2AuthorizeResponse>.Fail(
                "invalid_request",
                "Authorization request payload is required.");
        }

        if (!string.Equals(responseType, "code", StringComparison.Ordinal))
        {
            return OAuth2OperationResult<OAuth2AuthorizeResponse>.Fail(
                "unsupported_response_type",
                "Only response_type 'code' is supported.");
        }

        string clientId = (effectiveRequest.ClientId ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(clientId) || !_allowedClientIds.Contains(clientId))
        {
            return OAuth2OperationResult<OAuth2AuthorizeResponse>.Fail(
                "unauthorized_client",
                $"Client '{clientId}' is not authorized.");
        }

        string redirectUri = (effectiveRequest.RedirectUri ?? string.Empty).Trim();
        if (!IsRedirectUriAllowed(redirectUri, issuerBaseUrl))
        {
            return OAuth2OperationResult<OAuth2AuthorizeResponse>.Fail(
                "invalid_request",
                "The provided redirect_uri is not in the registered exact allowlist.");
        }

        string challengeMethod = (effectiveRequest.CodeChallengeMethod ?? string.Empty).Trim();
        if (!string.Equals(challengeMethod, "S256", StringComparison.Ordinal))
        {
            return OAuth2OperationResult<OAuth2AuthorizeResponse>.Fail(
                "invalid_request",
                "PKCE code_challenge_method must be 'S256'. Plain or missing PKCE is rejected.");
        }

        string codeChallenge = (effectiveRequest.CodeChallenge ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(codeChallenge) || !PkceChallengeRegex.IsMatch(codeChallenge))
        {
            return OAuth2OperationResult<OAuth2AuthorizeResponse>.Fail(
                "invalid_request",
                "A valid Base64Url-encoded PKCE S256 code_challenge is required.");
        }

        if (!TryNormalizeScope(effectiveRequest.Scope, out string normalizedScope, out string? scopeError))
        {
            return OAuth2OperationResult<OAuth2AuthorizeResponse>.Fail(
                "invalid_scope",
                scopeError!);
        }

        if (string.IsNullOrWhiteSpace(effectiveRequest.Username) || string.IsNullOrWhiteSpace(effectiveRequest.Password))
        {
            return OAuth2OperationResult<OAuth2AuthorizeResponse>.Fail(
                "access_denied",
                "Valid username and password credentials are required.",
                statusCode: 401);
        }

        var loginResult = _authService.Authenticate(new LoginRequest
        {
            Username = effectiveRequest.Username,
            Password = effectiveRequest.Password
        });

        if (loginResult == null)
        {
            return OAuth2OperationResult<OAuth2AuthorizeResponse>.Fail(
                "access_denied",
                "Invalid username or password.",
                statusCode: 401);
        }

        var userIdentity = new OidcUserIdentity
        {
            Username = loginResult.User.Username,
            FullName = loginResult.User.FullName,
            Role = loginResult.User.Role,
            Department = loginResult.User.Department,
            Permissions = loginResult.User.Permissions is { Count: > 0 }
                ? loginResult.User.Permissions
                : ResolvePermissionsForRole(loginResult.User.Role),
            IsLocalAccount = true,
            AccountId = loginResult.User.AccountId
        };

        DateTimeOffset now = _timeProvider.GetUtcNow();
        PruneExpiredAuthorizationCodes(now);

        string rawCode = GenerateSecureToken(32);
        string codeHash = ComputeSha256Hex(rawCode);

        var entry = new AuthorizationCodeEntry(
            User: userIdentity,
            ClientId: clientId,
            RedirectUri: redirectUri,
            CodeChallenge: codeChallenge,
            Scope: normalizedScope,
            Nonce: string.IsNullOrWhiteSpace(effectiveRequest.Nonce) ? null : effectiveRequest.Nonce.Trim(),
            AuthTimeUtc: now,
            ExpiresAtUtc: now.AddSeconds(AuthorizationCodeLifetimeSeconds));

        _authorizationCodes[codeHash] = entry;

        _logger.LogInformation(
            "Issued OAuth 2.0 PKCE S256 authorization code for user '{Username}' and client '{ClientId}'.",
            LogText.Sanitize(userIdentity.Username),
            LogText.Sanitize(clientId));

        return OAuth2OperationResult<OAuth2AuthorizeResponse>.Ok(new OAuth2AuthorizeResponse
        {
            Code = rawCode,
            State = effectiveRequest.State,
            RedirectUri = redirectUri,
            ExpiresIn = AuthorizationCodeLifetimeSeconds
        });
    }

    public OAuth2OperationResult<OAuth2TokenResponse> ExchangeToken(
        OAuth2TokenRequest request,
        string issuerBaseUrl)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.GrantType))
        {
            return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                "invalid_request",
                "grant_type is required.");
        }

        string grantType = request.GrantType.Trim();
        return grantType switch
        {
            "authorization_code" => HandleAuthorizationCodeGrant(request, issuerBaseUrl),
            "refresh_token" => HandleRefreshTokenGrant(request, issuerBaseUrl),
            _ => OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                "unsupported_grant_type",
                $"Grant type '{grantType}' is not supported. Supported values: authorization_code, refresh_token.")
        };
    }

    public OidcTokenPrincipal? ValidateAccessToken(string? token)
    {
        RetryPendingRevocationPersist();
        SyncRevocationsFromDisk();
        SyncIssuersFromDisk();
        if (_revocationStoreCorrupted)
        {
            return null;
        }

        string? rawToken = ExtractBearerToken(token);
        if (string.IsNullOrEmpty(rawToken))
        {
            return null;
        }

        try
        {
            var handler = CreateTokenHandler();
            var validationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = _publicSigningKey,
                RequireSignedTokens = true,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                ValidateIssuer = true,
                IssuerValidator = (issuer, _, _) => ValidateTokenIssuer(issuer),
                ValidateAudience = true,
                ValidAudiences = _allowedClientIds,
                ValidateLifetime = true,
                RequireExpirationTime = true,
                ClockSkew = TimeSpan.Zero,
                LifetimeValidator = (notBefore, expires, _, _) => ValidateTokenLifetime(notBefore, expires, TimeSpan.Zero)
            };

            ClaimsPrincipal principal = handler.ValidateToken(rawToken, validationParameters, out SecurityToken validatedToken);
            if (validatedToken is not JwtSecurityToken jwt ||
                !string.Equals(jwt.Header.Alg, SecurityAlgorithms.RsaSha256, StringComparison.Ordinal))
            {
                return null;
            }

            string? tokenUse = principal.FindFirst(TokenUseClaim)?.Value;
            if (!string.Equals(tokenUse, AccessTokenUse, StringComparison.Ordinal))
            {
                return null;
            }

            string? jti = principal.FindFirst(JwtRegisteredClaimNames.Jti)?.Value;
            if (string.IsNullOrWhiteSpace(jti))
            {
                return null;
            }

            if (_revokedJtis.ContainsKey(jti))
            {
                return null;
            }

            string sub = principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value ?? string.Empty;
            string username = principal.FindFirst("preferred_username")?.Value ?? sub;
            if (string.IsNullOrWhiteSpace(username))
            {
                return null;
            }

            string fullName = principal.FindFirst("name")?.Value ?? username;
            string role = principal.FindFirst("role")?.Value ?? string.Empty;
            string department = principal.FindFirst("department")?.Value ?? string.Empty;
            string scope = principal.FindFirst("scope")?.Value ?? string.Empty;
            string? authSource = principal.FindFirst(AuthSourceClaim)?.Value;
            if (!string.Equals(authSource, "local", StringComparison.Ordinal) &&
                !string.Equals(authSource, "federated", StringComparison.Ordinal))
            {
                return null;
            }
            bool isLocalAccount = string.Equals(authSource, "local", StringComparison.Ordinal);
            string? accountId = principal.FindFirst(AccountIdClaim)?.Value;
            if (isLocalAccount && string.IsNullOrWhiteSpace(accountId))
            {
                return null; // local tokens are bound to an account incarnation
            }

            List<string> permissions = ExtractPermissions(principal);

            return new OidcTokenPrincipal
            {
                Subject = sub,
                Username = username,
                FullName = fullName,
                Role = role,
                Department = department,
                Jti = jti,
                Scope = scope,
                Permissions = permissions,
                IsLocalAccount = isLocalAccount,
                AccountId = isLocalAccount ? accountId : null,
                ExternalProvider = isLocalAccount ? null : principal.FindFirst("ext_provider")?.Value,
                ExternalSubject = isLocalAccount ? null : principal.FindFirst("ext_sub")?.Value,
                IssuedAtUtc = new DateTimeOffset(jwt.ValidFrom, TimeSpan.Zero),
                ExpiresAtUtc = new DateTimeOffset(jwt.ValidTo, TimeSpan.Zero)
            };
        }
        catch (SecurityTokenException)
        {
            return null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    public bool RevokeToken(string? token)
    {
        string? rawToken = ExtractBearerToken(token);
        if (string.IsNullOrEmpty(rawToken))
        {
            return false;
        }

        // A revocation acknowledged with 503 earlier is still unwritten: any retry (even after the refresh token it
        // came from has expired and is no longer found) must persist it before success is reported.
        if (_revocationPersistPending && !PersistRevokedJtis())
        {
            throw new OidcRevocationStorageException();
        }

        SyncIssuersFromDisk();
        DateTimeOffset now = _timeProvider.GetUtcNow();
        string tokenHash = ComputeSha256Hex(rawToken);

        // 1. Check if token is a refresh token -> revoke its entire token family
        lock (_refreshLock)
        {
            PruneExpiredRefreshTokensLocked(now);
            if (_refreshTokens.TryGetValue(tokenHash, out var refreshEntry))
            {
                // The entry stays in _refreshTokens (marked revoked), so a retry after a storage failure lands here
                // again and re-persists the family before success is reported.
                if (!RevokeTokenFamilyLocked(refreshEntry.FamilyId, now, "Explicit RFC 7009 refresh token revocation"))
                {
                    throw new OidcRevocationStorageException();
                }

                return true;
            }
        }

        // 2. Otherwise verify signature as an RS256 JWT issued by this provider and revoke by jti
        try
        {
            var handler = CreateTokenHandler();
            var validationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = _publicSigningKey,
                RequireSignedTokens = true,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                ValidateIssuer = true,
                IssuerValidator = (issuer, _, _) => ValidateTokenIssuer(issuer),
                ValidateAudience = true,
                ValidAudiences = _allowedClientIds,
                ValidateLifetime = false,
                RequireExpirationTime = true
            };

            ClaimsPrincipal principal = handler.ValidateToken(rawToken, validationParameters, out SecurityToken validatedToken);
            if (validatedToken is not JwtSecurityToken jwt)
            {
                return false;
            }

            string? jti = principal.FindFirst(JwtRegisteredClaimNames.Jti)?.Value;
            if (string.IsNullOrWhiteSpace(jti))
            {
                return false;
            }

            PruneExpiredRevokedJtis(now);
            DateTimeOffset expiresAtUtc = new DateTimeOffset(jwt.ValidTo, TimeSpan.Zero);
            DateTimeOffset effectiveExp = expiresAtUtc > now ? expiresAtUtc : now.AddMinutes(5);
            // Never roll back: an earlier (or concurrent) revocation of the same jti must survive a failed write, and
            // keeping an unpersisted one in memory only makes this process stricter until the client retries.
            _revokedJtis.AddOrUpdate(jti, effectiveExp, (_, current) => current > effectiveExp ? current : effectiveExp);
            if (!PersistRevokedJtis())
            {
                throw new OidcRevocationStorageException();
            }
            _logger.LogInformation("Revoked OIDC JWT jti '{Jti}' via RFC 7009.", jti);
            return true;
        }
        catch (SecurityTokenException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    public OidcUserInfoResponse GetUserInfo(OidcTokenPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return new OidcUserInfoResponse
        {
            Sub = string.IsNullOrWhiteSpace(principal.Subject) ? principal.Username : principal.Subject,
            PreferredUsername = principal.Username,
            Name = string.IsNullOrWhiteSpace(principal.FullName) ? principal.Username : principal.FullName,
            Role = principal.Role,
            Department = principal.Department,
            Permissions = principal.Permissions ?? Array.Empty<string>()
        };
    }

    public OAuth2TokenResponse IssueTokensForFederatedUser(
        OidcUserIdentity user,
        string issuerBaseUrl)
    {
        ArgumentNullException.ThrowIfNull(user);

        string canonicalRole = AdminUserRoles.TryNormalize(user.Role, out var normalizedRole)
            ? normalizedRole
            : AdminUserRoles.SocAnalyst;

        var normalizedUser = user with
        {
            Role = canonicalRole,
            Permissions = user.Permissions is { Count: > 0 }
                ? user.Permissions
                : ResolvePermissionsForRole(canonicalRole),
            IsLocalAccount = false
        };

        DateTimeOffset now = _timeProvider.GetUtcNow();
        string familyId = Guid.NewGuid().ToString("N");

        return MintTokenBundle(
            user: normalizedUser,
            clientId: DefaultClientId,
            issuerBaseUrl: issuerBaseUrl,
            scope: "openid profile roles offline_access",
            nonce: null,
            authTimeUtc: now,
            familyId: familyId);
    }

    public static IReadOnlyList<string> ResolvePermissionsForRole(string? role)
    {
        return SiemPermissions.GetDefaultPermissionsForRole(role);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _pendingRevocationTimer?.Dispose();
        _signingRsa.Dispose();
        _publicRsa.Dispose();
    }

    private OAuth2OperationResult<OAuth2TokenResponse> HandleAuthorizationCodeGrant(
        OAuth2TokenRequest request,
        string issuerBaseUrl)
    {
        string code = (request.Code ?? string.Empty).Trim();
        string clientId = (request.ClientId ?? string.Empty).Trim();
        string redirectUri = (request.RedirectUri ?? string.Empty).Trim();
        string codeVerifier = (request.CodeVerifier ?? string.Empty).Trim();

        if (string.IsNullOrEmpty(code) ||
            string.IsNullOrEmpty(clientId) ||
            string.IsNullOrEmpty(redirectUri) ||
            string.IsNullOrEmpty(codeVerifier))
        {
            return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                "invalid_request",
                "Parameters code, client_id, redirect_uri, and code_verifier are all required.");
        }

        string codeHash = ComputeSha256Hex(code);

        // Atomic single-use removal: prevents authorization code replay even under concurrent requests
        if (!_authorizationCodes.TryRemove(codeHash, out var entry))
        {
            return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                "invalid_grant",
                "Authorization code is invalid or has already been used.");
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        if (now > entry.ExpiresAtUtc)
        {
            return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                "invalid_grant",
                "Authorization code has expired.");
        }

        if (!string.Equals(clientId, entry.ClientId, StringComparison.Ordinal))
        {
            return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                "invalid_grant",
                "client_id does not match the authorization code binding.");
        }

        if (!string.Equals(redirectUri, entry.RedirectUri, StringComparison.Ordinal))
        {
            return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                "invalid_grant",
                "redirect_uri does not match the authorization code binding.");
        }

        if (!VerifyPkceS256(codeVerifier, entry.CodeChallenge))
        {
            return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                "invalid_grant",
                "PKCE S256 code_verifier verification failed.");
        }

        if (entry.User.IsLocalAccount && !IsCurrentLocalAccount(entry.User))
        {
            return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                "invalid_grant",
                "The account that authorized this code is disabled or no longer exists.");
        }

        string familyId = Guid.NewGuid().ToString("N");
        var tokens = MintTokenBundle(
            user: entry.User,
            clientId: entry.ClientId,
            issuerBaseUrl: issuerBaseUrl,
            scope: entry.Scope,
            nonce: entry.Nonce,
            authTimeUtc: entry.AuthTimeUtc,
            familyId: familyId);

        return OAuth2OperationResult<OAuth2TokenResponse>.Ok(tokens);
    }

    private OAuth2OperationResult<OAuth2TokenResponse> HandleRefreshTokenGrant(
        OAuth2TokenRequest request,
        string issuerBaseUrl)
    {
        string rawRefreshToken = (request.RefreshToken ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(rawRefreshToken))
        {
            return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                "invalid_request",
                "refresh_token is required.");
        }

        string tokenHash = ComputeSha256Hex(rawRefreshToken);
        string requestedClientId = (request.ClientId ?? string.Empty).Trim();
        DateTimeOffset now = _timeProvider.GetUtcNow();

        OidcUserIdentity snapshotUser;
        string entryClientId;
        string entryScope;
        DateTimeOffset entryAuthTimeUtc;
        string entryFamilyId;

        // 1. Validate refresh token under lock WITHOUT consuming yet so fallible local account lookup can retry cleanly
        lock (_refreshLock)
        {
            PruneExpiredRefreshTokensLocked(now);

            if (!_refreshTokens.TryGetValue(tokenHash, out var found))
            {
                return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                    "invalid_grant",
                    "Refresh token is invalid or unrecognized.");
            }

            if (found.IsConsumed || found.IsRevoked || _revokedFamilies.Contains(found.FamilyId))
            {
                RevokeTokenFamilyLocked(
                    found.FamilyId,
                    now,
                    $"Refresh token replay detected for user '{found.User.Username}'");

                return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                    "invalid_grant",
                    "Refresh token reuse detected. The entire token family has been revoked.");
            }

            if (now > found.ExpiresAtUtc)
            {
                found.IsRevoked = true;
                return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                    "invalid_grant",
                    "Refresh token has expired.");
            }

            if (now >= found.AuthTimeUtc.AddSeconds(_absoluteSessionLifetimeSeconds))
            {
                found.IsRevoked = true;
                return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                    "invalid_grant",
                    "Session exceeded maximum absolute lifetime.");
            }

            if (!string.IsNullOrEmpty(requestedClientId) &&
                !string.Equals(requestedClientId, found.ClientId, StringComparison.Ordinal))
            {
                return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                    "invalid_grant",
                    "client_id does not match the refresh token binding.");
            }

            snapshotUser = found.User;
            entryClientId = found.ClientId;
            entryScope = found.Scope;
            entryAuthTimeUtc = found.AuthTimeUtc;
            entryFamilyId = found.FamilyId;
        }

        // 2. Re-resolve local account permissions/status ONLY when the token is bound to a local account;
        // federated sessions remain bound to their external provider/subject rather than colliding on username.
        OidcUserIdentity freshUser = snapshotUser;
        if (snapshotUser.IsLocalAccount)
        {
            var managedUsers = _authService.GetUsers();
            var currentAccount = managedUsers.FirstOrDefault(u =>
                string.Equals(u.Username, snapshotUser.Username, StringComparison.OrdinalIgnoreCase));
            if (currentAccount == null || !currentAccount.IsActive)
            {
                return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                    "invalid_grant",
                    "User account is disabled or no longer exists.");
            }

            // The family is bound to the account incarnation that authenticated, not to the username.
            if (!string.Equals(snapshotUser.AccountId, currentAccount.AccountId, StringComparison.Ordinal))
            {
                return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                    "invalid_grant",
                    "Refresh token was issued to an earlier account with this username.");
            }

            freshUser = snapshotUser with
            {
                Username = currentAccount.Username,
                FullName = currentAccount.FullName,
                Role = currentAccount.Role,
                Department = currentAccount.Department,
                Permissions = currentAccount.Permissions,
                IsLocalAccount = true
            };
        }

        // 3. Revalidate, consume, verify family is not revoked, and register rotated tokens atomically under _refreshLock
        lock (_refreshLock)
        {
            DateTimeOffset commitNow = _timeProvider.GetUtcNow();
            PruneExpiredRefreshTokensLocked(commitNow);

            if (!_refreshTokens.TryGetValue(tokenHash, out var found))
            {
                return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                    "invalid_grant",
                    "Refresh token is invalid or unrecognized.");
            }

            if (found.IsConsumed || found.IsRevoked || _revokedFamilies.Contains(found.FamilyId))
            {
                RevokeTokenFamilyLocked(
                    found.FamilyId,
                    commitNow,
                    $"Refresh token replay or family revocation detected for user '{found.User.Username}'");

                return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                    "invalid_grant",
                    "Refresh token reuse or revocation detected. The entire token family has been revoked.");
            }

            if (commitNow > found.ExpiresAtUtc)
            {
                found.IsRevoked = true;
                return OAuth2OperationResult<OAuth2TokenResponse>.Fail(
                    "invalid_grant",
                    "Refresh token has expired.");
            }

            found.IsConsumed = true;

            var rotatedTokens = MintTokenBundleLocked(
                user: freshUser,
                clientId: entryClientId,
                issuerBaseUrl: issuerBaseUrl,
                scope: entryScope,
                nonce: null,
                authTimeUtc: entryAuthTimeUtc,
                familyId: entryFamilyId);

            return OAuth2OperationResult<OAuth2TokenResponse>.Ok(rotatedTokens);
        }
    }

    private OAuth2TokenResponse MintTokenBundle(
        OidcUserIdentity user,
        string clientId,
        string issuerBaseUrl,
        string scope,
        string? nonce,
        DateTimeOffset authTimeUtc,
        string familyId)
    {
        lock (_refreshLock)
        {
            return MintTokenBundleLocked(user, clientId, issuerBaseUrl, scope, nonce, authTimeUtc, familyId);
        }
    }

    private OAuth2TokenResponse MintTokenBundleLocked(
        OidcUserIdentity user,
        string clientId,
        string issuerBaseUrl,
        string scope,
        string? nonce,
        DateTimeOffset authTimeUtc,
        string familyId)
    {
        if (_revokedFamilies.Contains(familyId))
        {
            throw new InvalidOperationException($"Token family '{familyId}' has been revoked.");
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        DateTimeOffset accessExp = now.AddSeconds(_accessTokenLifetimeSeconds);
        string issuer = _configuredIssuer ?? NormalizeIssuer(issuerBaseUrl);
        RecordIssuedIssuer(issuer);
        string accessJti = Guid.NewGuid().ToString("N");
        string idJti = Guid.NewGuid().ToString("N");
        IReadOnlyList<string> permissions = user.Permissions is { Count: > 0 }
            ? user.Permissions
            : ResolvePermissionsForRole(user.Role);

        var handler = CreateTokenHandler();

        // 1. RS256 Access Token JWT
        var accessClaims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.Username),
            new(JwtRegisteredClaimNames.Jti, accessJti),
            new(JwtRegisteredClaimNames.Iat, now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64),
            new(TokenUseClaim, AccessTokenUse),
            new(AuthSourceClaim, user.IsLocalAccount ? "local" : "federated"),
            new(AccountIdClaim, user.IsLocalAccount ? user.AccountId ?? string.Empty : string.Empty),
            new("scope", scope),
            new("role", user.Role),
            new("preferred_username", user.Username),
            new("name", string.IsNullOrWhiteSpace(user.FullName) ? user.Username : user.FullName),
            new("department", user.Department ?? string.Empty),
            new("permissions", AotJson.Serialize(permissions), JsonClaimValueTypes.JsonArray)
        };

        if (!user.IsLocalAccount)
        {
            if (!string.IsNullOrWhiteSpace(user.ExternalProvider))
            {
                accessClaims.Add(new Claim("ext_provider", user.ExternalProvider));
            }

            if (!string.IsNullOrWhiteSpace(user.ExternalSubject))
            {
                accessClaims.Add(new Claim("ext_sub", user.ExternalSubject));
            }
        }

        var accessDescriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = clientId,
            Subject = new ClaimsIdentity(accessClaims),
            NotBefore = now.UtcDateTime,
            IssuedAt = now.UtcDateTime,
            Expires = accessExp.UtcDateTime,
            SigningCredentials = _signingCredentials
        };
        string accessToken = handler.WriteToken(handler.CreateToken(accessDescriptor));

        // 2. RS256 OIDC ID Token JWT
        var idClaims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.Username),
            new(JwtRegisteredClaimNames.Jti, idJti),
            new(JwtRegisteredClaimNames.Iat, now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64),
            new("auth_time", authTimeUtc.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64),
            new(TokenUseClaim, IdTokenUse),
            new("preferred_username", user.Username),
            new("name", string.IsNullOrWhiteSpace(user.FullName) ? user.Username : user.FullName),
            new("role", user.Role),
            new("department", user.Department ?? string.Empty)
        };

        if (!string.IsNullOrWhiteSpace(nonce))
        {
            idClaims.Add(new Claim(JwtRegisteredClaimNames.Nonce, nonce));
        }

        if (!string.IsNullOrWhiteSpace(user.Email))
        {
            idClaims.Add(new Claim(JwtRegisteredClaimNames.Email, user.Email));
        }

        var idDescriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = clientId,
            Subject = new ClaimsIdentity(idClaims),
            NotBefore = now.UtcDateTime,
            IssuedAt = now.UtcDateTime,
            Expires = accessExp.UtcDateTime,
            SigningCredentials = _signingCredentials
        };
        string idToken = handler.WriteToken(handler.CreateToken(idDescriptor));

        // 3. CSPRNG Refresh Token (stored SHA-256 hashed with family tracking)
        string rawRefreshToken = GenerateSecureToken(32);
        string refreshHash = ComputeSha256Hex(rawRefreshToken);

        DateTimeOffset slidingExp = now.AddSeconds(_refreshTokenLifetimeSeconds);
        DateTimeOffset absoluteExp = authTimeUtc.AddSeconds(_absoluteSessionLifetimeSeconds);
        DateTimeOffset refreshExp = slidingExp <= absoluteExp ? slidingExp : absoluteExp;

        PruneExpiredRefreshTokensLocked(now);
        _refreshTokens[refreshHash] = new RefreshTokenEntry
        {
            TokenHash = refreshHash,
            FamilyId = familyId,
            ClientId = clientId,
            Scope = scope,
            User = user,
            AuthTimeUtc = authTimeUtc,
            ExpiresAtUtc = refreshExp
        };

        if (!_familyAccessJtis.TryGetValue(familyId, out var jtiList))
        {
            jtiList = new List<(string, DateTimeOffset)>();
            _familyAccessJtis[familyId] = jtiList;
        }
        jtiList.Add((accessJti, accessExp));

        return new OAuth2TokenResponse
        {
            AccessToken = accessToken,
            TokenType = "Bearer",
            ExpiresIn = _accessTokenLifetimeSeconds,
            IdToken = idToken,
            RefreshToken = rawRefreshToken,
            Scope = scope,
            User = new UserProfileDto
            {
                Username = user.Username,
                FullName = user.FullName,
                Role = user.Role,
                Department = user.Department ?? string.Empty,
                Permissions = permissions,
                // Same identity as the token's aid claim and the password-login profile; empty for federated accounts.
                AccountId = user.IsLocalAccount ? user.AccountId ?? string.Empty : string.Empty
            }
        };
    }

    /// <returns><c>false</c> if the family's access-token revocations could not be persisted (still revoked in memory).</returns>
    private bool RevokeTokenFamilyLocked(string familyId, DateTimeOffset now, string reason)
    {
        bool persisted = true;
        _revokedFamilies.Add(familyId);

        foreach (var entry in _refreshTokens.Values)
        {
            if (string.Equals(entry.FamilyId, familyId, StringComparison.Ordinal))
            {
                entry.IsRevoked = true;
            }
        }

        if (_familyAccessJtis.TryGetValue(familyId, out var jtis))
        {
            foreach (var (jti, exp) in jtis)
            {
                _revokedJtis[jti] = exp > now ? exp : now.AddMinutes(5);
            }

            if (jtis.Count > 0)
            {
                persisted = PersistRevokedJtis();
            }
        }

        _logger.LogWarning(
            "Revoked OAuth 2.0 token family '{FamilyId}': {Reason}.",
            familyId,
            reason);
        return persisted;
    }

    /// <summary>True if the local account behind a grant still exists, is active, and is the same incarnation.</summary>
    private bool IsCurrentLocalAccount(OidcUserIdentity user)
    {
        var current = _authService.GetUsers().FirstOrDefault(u =>
            string.Equals(u.Username, user.Username, StringComparison.OrdinalIgnoreCase));
        return current is { IsActive: true } &&
               string.Equals(current.AccountId, user.AccountId, StringComparison.Ordinal);
    }

    private bool ValidateTokenLifetime(DateTime? notBefore, DateTime? expires, TimeSpan clockSkew)
    {
        DateTime nowUtc = _timeProvider.GetUtcNow().UtcDateTime;
        if (!expires.HasValue || expires.Value.Add(clockSkew) <= nowUtc)
        {
            return false;
        }

        if (notBefore.HasValue && notBefore.Value.Subtract(clockSkew) > nowUtc)
        {
            return false;
        }

        return true;
    }

    private static bool VerifyPkceS256(string codeVerifier, string expectedCodeChallenge)
    {
        if (!PkceVerifierRegex.IsMatch(codeVerifier))
        {
            return false;
        }

        byte[] hash = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
        string computedChallenge = Base64UrlEncoder.Encode(hash);

        byte[] computedBytes = Encoding.ASCII.GetBytes(computedChallenge);
        byte[] expectedBytes = Encoding.ASCII.GetBytes(expectedCodeChallenge);
        return CryptographicOperations.FixedTimeEquals(computedBytes, expectedBytes);
    }

    private bool IsRedirectUriAllowed(string redirectUri, string issuerBaseUrl)
    {
        if (string.IsNullOrWhiteSpace(redirectUri) ||
            !Uri.TryCreate(redirectUri, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // RFC 6749 §3.1.2: Redirect URIs must not include a fragment component
        if (!string.IsNullOrEmpty(uri.Fragment))
        {
            return false;
        }

        string canonicalCandidate = NormalizeExactUri(uri);
        if (_staticAllowedRedirectUris.Contains(canonicalCandidate))
        {
            return true;
        }

        // Also allow exact callback paths on the current server's own issuer origin
        if (Uri.TryCreate(NormalizeIssuer(issuerBaseUrl), UriKind.Absolute, out var issuerUri))
        {
            string issuerOrigin = issuerUri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
            foreach (string path in DefaultCallbackPaths)
            {
                if (Uri.TryCreate($"{issuerOrigin}{path}", UriKind.Absolute, out var allowed) &&
                    string.Equals(canonicalCandidate, NormalizeExactUri(allowed), StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static string NormalizeExactUri(Uri uri)
    {
        string authority = uri.GetLeftPart(UriPartial.Authority).ToLowerInvariant();
        string pathAndQuery = uri.PathAndQuery;
        return $"{authority}{pathAndQuery}";
    }

    private static bool TryNormalizeScope(string? rawScope, out string normalizedScope, out string? error)
    {
        if (string.IsNullOrWhiteSpace(rawScope))
        {
            normalizedScope = "openid profile roles offline_access";
            error = null;
            return true;
        }

        string[] parts = rawScope.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var validScopes = new List<string>();
        foreach (string part in parts)
        {
            if (!SupportedScopes.Contains(part))
            {
                normalizedScope = string.Empty;
                error = $"Unsupported scope '{part}'.";
                return false;
            }

            if (!validScopes.Contains(part, StringComparer.Ordinal))
            {
                validScopes.Add(part);
            }
        }

        if (!validScopes.Contains("openid", StringComparer.Ordinal))
        {
            validScopes.Insert(0, "openid");
        }

        normalizedScope = string.Join(' ', validScopes);
        error = null;
        return true;
    }

    private static List<string> ExtractPermissions(ClaimsPrincipal principal)
    {
        var result = new List<string>();
        foreach (var claim in principal.FindAll("permissions"))
        {
            if (string.IsNullOrWhiteSpace(claim.Value))
            {
                continue;
            }

            if (claim.Value.StartsWith('['))
            {
                try
                {
                    var parsed = AotJson.Deserialize<List<string>>(claim.Value);
                    if (parsed != null)
                    {
                        foreach (string item in parsed)
                        {
                            if (!string.IsNullOrWhiteSpace(item) && !result.Contains(item, StringComparer.Ordinal))
                            {
                                result.Add(item);
                            }
                        }
                        continue;
                    }
                }
                catch (JsonException)
                {
                    // Fall through to literal value
                }
            }

            if (!result.Contains(claim.Value, StringComparer.Ordinal))
            {
                result.Add(claim.Value);
            }
        }

        return result;
    }

    internal RSA LoadOrCreateSigningKey(string? storageDirectory)
    {
        string? pemPath = string.IsNullOrWhiteSpace(storageDirectory)
            ? null
            : Path.Combine(storageDirectory, SigningKeyFileName);

        if (!string.IsNullOrWhiteSpace(pemPath) && File.Exists(pemPath))
        {
            try
            {
                if (!OperatingSystem.IsWindows())
                {
                    UnixFileMode mode = File.GetUnixFileMode(pemPath);
                    const UnixFileMode disallowed =
                        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
                    if ((mode & disallowed) != 0)
                    {
                        File.SetUnixFileMode(pemPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                        _logger.LogWarning(
                            "Tightened overly permissive Unix file mode ({Mode}) on existing OIDC signing key at {Path} to owner-only (0600).",
                            mode,
                            pemPath);
                    }
                }

                string pem = File.ReadAllText(pemPath, Encoding.UTF8);
                var existing = RSA.Create();
                existing.ImportFromPem(pem);
                if (existing.KeySize >= 2048)
                {
                    _logger.LogInformation("Loaded persistent RSA-{KeySize} OIDC signing key from {Path}.", existing.KeySize, pemPath);
                    return existing;
                }

                existing.Dispose();
                _logger.LogWarning("Existing OIDC signing key at {Path} is smaller than 2048 bits; regenerating RSA-2048 key.", pemPath);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to load OIDC signing key from {Path}; generating a new RSA-2048 key.", pemPath);
            }
        }

        var rsa = RSA.Create(2048);

        if (!string.IsNullOrWhiteSpace(pemPath))
        {
            PersistPemAtomically(pemPath, rsa.ExportPkcs8PrivateKeyPem());
            _logger.LogInformation("Generated and persisted new RSA-2048 OIDC signing key to {Path}.", pemPath);
        }

        return rsa;
    }

    internal static void PersistPemAtomically(string filePath, string pemContent)
    {
        string? dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrEmpty(dir))
        {
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(dir);
            }
            else
            {
                Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }

        string tempPath = $"{filePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(pemContent);
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                BufferSize = 4096,
                Options = FileOptions.WriteThrough
            };
            if (!OperatingSystem.IsWindows())
            {
                // Owner-only from creation: no window in which another local user can read the signing key.
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var fs = new FileStream(tempPath, options))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tempPath, filePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { }
            }
        }
    }

    private static string ComputeRfc7638Thumbprint(string n, string e)
    {
        // RFC 7638 §3.2: lexicographically ordered members for RSA public key
        string canonicalJson = $"{{\"e\":\"{e}\",\"kty\":\"RSA\",\"n\":\"{n}\"}}";
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(canonicalJson));
        return Base64UrlEncoder.Encode(digest);
    }

    private static JwtSecurityTokenHandler CreateTokenHandler()
    {
        return new JwtSecurityTokenHandler
        {
            MapInboundClaims = false
        };
    }

    private static string NormalizeIssuer(string? issuerBaseUrl)
    {
        if (string.IsNullOrWhiteSpace(issuerBaseUrl))
        {
            return "https://localhost";
        }

        return issuerBaseUrl.Trim().TrimEnd('/');
    }

    private static string? ExtractBearerToken(string? token)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        string trimmed = token.Trim();
        if (trimmed.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed.Substring(7).Trim();
        }

        return string.IsNullOrEmpty(trimmed) ? null : trimmed;
    }

    private static string GenerateSecureToken(int byteCount)
    {
        return Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(byteCount));
    }

    private static string ComputeSha256Hex(string input)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(input)));
    }

    private void PruneExpiredAuthorizationCodes(DateTimeOffset now)
    {
        foreach (var kvp in _authorizationCodes)
        {
            if (kvp.Value.ExpiresAtUtc <= now)
            {
                _authorizationCodes.TryRemove(kvp.Key, out _);
            }
        }
    }

    private void PruneExpiredRevokedJtis(DateTimeOffset now)
    {
        foreach (var kvp in _revokedJtis)
        {
            if (kvp.Value <= now)
            {
                _revokedJtis.TryRemove(kvp.Key, out _);
            }
        }
    }

    private void PruneExpiredRefreshTokensLocked(DateTimeOffset now)
    {
        List<string>? expiredKeys = null;
        foreach (var kvp in _refreshTokens)
        {
            if (kvp.Value.ExpiresAtUtc <= now)
            {
                expiredKeys ??= new List<string>();
                expiredKeys.Add(kvp.Key);
            }
        }

        if (expiredKeys != null)
        {
            foreach (string key in expiredKeys)
            {
                _refreshTokens.Remove(key);
            }
        }
    }

    private static int ResolveAccessTokenLifetime(IConfiguration configuration)
    {
        if (int.TryParse(configuration["Oidc:AccessTokenLifetimeSeconds"], NumberStyles.Integer, CultureInfo.InvariantCulture, out int configured))
        {
            return Math.Clamp(configured, MinAccessTokenLifetimeSeconds, MaxAccessTokenLifetimeSeconds);
        }

        return DefaultAccessTokenLifetimeSeconds;
    }

    private static int ResolveRefreshTokenLifetime(IConfiguration configuration)
    {
        if (int.TryParse(configuration["Oidc:RefreshTokenLifetimeSeconds"], NumberStyles.Integer, CultureInfo.InvariantCulture, out int configured))
        {
            return Math.Clamp(configured, 300, 30 * 24 * 3600);
        }

        return DefaultRefreshTokenLifetimeSeconds;
    }

    private static int ResolveAbsoluteSessionLifetime(IConfiguration configuration)
    {
        if (int.TryParse(configuration["Oidc:AbsoluteSessionLifetimeSeconds"], NumberStyles.Integer, CultureInfo.InvariantCulture, out int configured))
        {
            return Math.Clamp(configured, 900, 30 * 24 * 3600);
        }

        return DefaultAbsoluteSessionLifetimeSeconds;
    }

    private static HashSet<string> ResolveAllowedClients(IConfiguration configuration)
    {
        var clients = new HashSet<string>(StringComparer.Ordinal) { DefaultClientId };
        string? singleClient = configuration["Oidc:ClientId"];
        if (!string.IsNullOrWhiteSpace(singleClient))
        {
            clients.Add(singleClient.Trim());
        }

        var configuredList = configuration.GetSection("Oidc:AllowedClients").Get<string[]>();
        if (configuredList != null)
        {
            foreach (string c in configuredList)
            {
                if (!string.IsNullOrWhiteSpace(c))
                {
                    clients.Add(c.Trim());
                }
            }
        }

        return clients;
    }

    private static string[] ResolveAllowedOrigins(IConfiguration configuration, SiemServerOptions? siemOptions)
    {
        var origins = new List<string>();
        if (siemOptions?.CorsOrigins != null)
        {
            origins.AddRange(siemOptions.CorsOrigins);
        }

        var configOrigins = configuration.GetSection("Siem:CorsOrigins").Get<string[]>();
        if (configOrigins != null)
        {
            origins.AddRange(configOrigins);
        }

        var cleaned = origins
            .Where(o => !string.IsNullOrWhiteSpace(o) && !string.Equals(o.Trim(), "*", StringComparison.Ordinal))
            .Select(o => o.Trim().TrimEnd('/'))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        return cleaned.Length > 0 ? cleaned : ["http://localhost:5173", "http://localhost:5200"];
    }

    private static HashSet<string> ResolveStaticRedirectUris(IConfiguration configuration, string[] allowedOrigins)
    {
        var allowlist = new HashSet<string>(StringComparer.Ordinal);

        foreach (string origin in allowedOrigins)
        {
            foreach (string path in DefaultCallbackPaths)
            {
                if (Uri.TryCreate($"{origin}{path}", UriKind.Absolute, out var uri))
                {
                    allowlist.Add(NormalizeExactUri(uri));
                }
            }
        }

        var explicitUris = configuration.GetSection("Oidc:AllowedRedirectUris").Get<string[]>();
        if (explicitUris != null)
        {
            foreach (string raw in explicitUris)
            {
                if (!string.IsNullOrWhiteSpace(raw) &&
                    Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri) &&
                    string.IsNullOrEmpty(uri.Fragment))
                {
                    allowlist.Add(NormalizeExactUri(uri));
                }
            }
        }

        return allowlist;
    }

    private static string? ResolveStorageDirectory(IConfiguration configuration, SiemServerOptions? siemOptions)
    {
        string? rawDir = !string.IsNullOrWhiteSpace(siemOptions?.StorageDirectory)
            ? siemOptions.StorageDirectory
            : configuration["Siem:StorageDirectory"];

        if (string.IsNullOrWhiteSpace(rawDir))
        {
            return null;
        }

        string trimmed = rawDir.Trim();
        return Path.IsPathRooted(trimmed)
            ? trimmed
            : Path.Combine(AppContext.BaseDirectory, trimmed);
    }

    private static bool IsWellFormedIssuer(string? issuer)
        => !string.IsNullOrWhiteSpace(issuer) &&
           Uri.TryCreate(issuer.Trim(), UriKind.Absolute, out var uri) &&
           string.IsNullOrEmpty(uri.UserInfo) &&
           (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase));

    private string ValidateTokenIssuer(string? issuer)
    {
        if (!IsWellFormedIssuer(issuer))
        {
            throw new SecurityTokenInvalidIssuerException("Token issuer is missing or malformed.");
        }

        string normalized = NormalizeIssuer(issuer);
        if (_configuredIssuer != null)
        {
            if (!string.Equals(normalized, _configuredIssuer, StringComparison.OrdinalIgnoreCase))
            {
                throw new SecurityTokenInvalidIssuerException($"Token issuer '{normalized}' does not match configured issuer.");
            }

            return normalized;
        }

        // Memory only: this callback can run for tokens whose signature has not verified. Issuers other replicas
        // wrote are picked up by SyncIssuersFromDisk before validation starts.
        if (_issuedIssuers.ContainsKey(normalized))
        {
            return normalized;
        }

        throw _issuedIssuers.IsEmpty
            ? new SecurityTokenInvalidIssuerException("Token issuer cannot be verified because no issuer has been configured or issued.")
            : new SecurityTokenInvalidIssuerException($"Token issuer '{normalized}' is not recognized by this provider.");
    }

    private void RecordIssuedIssuer(string issuer)
    {
        if (string.IsNullOrWhiteSpace(issuer))
        {
            return;
        }

        _issuedIssuers.TryAdd(issuer, 0);
        // Retry on every mint until the issuer is on disk: a failed first write must not leave it memory-only.
        if (_issuedIssuersFilePath != null && !_persistedIssuers.ContainsKey(issuer))
        {
            PersistIssuedIssuers();
        }
    }

    private void LoadPersistedTokenMetadata()
    {
        lock (_persistenceLock)
        {
            DateTimeOffset now = _timeProvider.GetUtcNow();
            if (_revokedJtisFilePath != null)
            {
                try
                {
                    // Stamp first: a write landing between stamp and read is then re-read on the next sync, never skipped.
                    long stamp = FileStamp(_revokedJtisFilePath);
                    if (ReadRevokedJtisFile(_revokedJtisFilePath) is { } persisted)
                    {
                        MergeRevokedJtis(persisted, now);
                    }

                    _revokedJtisFileStamp = stamp;
                }
                catch (Exception ex)
                {
                    _revocationStoreCorrupted = true;
                    _logger.LogError(ex, "Failed to load persisted OIDC revoked JTI list from {Path}; failing closed on OIDC access token validation.", _revokedJtisFilePath);
                }
            }

            if (_issuedIssuersFilePath != null)
            {
                try
                {
                    long stamp = FileStamp(_issuedIssuersFilePath);
                    MergeIssuersFromFileLocked(_issuedIssuersFilePath);
                    _issuersFileStamp = stamp;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to load persisted OIDC issuers from {Path}.", _issuedIssuersFilePath);
                }
            }
        }
    }

    /// <summary>
    /// Reads the revoked-JTI file. Returns <c>null</c> only when the file does not exist (first run). Any other failure
    /// (unreadable, a directory at the path, malformed or null JSON) throws, so callers fail closed.
    /// </summary>
    private static Dictionary<string, DateTimeOffset>? ReadRevokedJtisFile(string path)
    {
        string json;
        try
        {
            json = File.ReadAllText(path, Encoding.UTF8);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }

        return AotJson.Deserialize<Dictionary<string, DateTimeOffset>>(json)
               ?? throw new InvalidDataException($"Persisted OIDC revoked JTI list at {path} deserialized as null.");
    }

    private void MergeRevokedJtis(Dictionary<string, DateTimeOffset> persisted, DateTimeOffset now)
    {
        foreach (var (jti, exp) in persisted)
        {
            if (!string.IsNullOrWhiteSpace(jti) && exp > now)
            {
                _revokedJtis.AddOrUpdate(jti, exp, (_, current) => current > exp ? current : exp);
            }
        }
    }

    /// <summary>ponytail: change detection by mtime + length; a same-tick rewrite of equal length is seen on the next change.</summary>
    private static long FileStamp(string path)
    {
        if (Directory.Exists(path))
        {
            return -1; // occupied by a directory: unreadable, never "unchanged since missing"
        }

        var info = new FileInfo(path);
        return info.Exists ? info.LastWriteTimeUtc.Ticks ^ (info.Length << 1) : 0;
    }

    /// <summary>Picks up issuers other replicas wrote (cheap stat; reads only when the file changed).</summary>
    private void SyncIssuersFromDisk()
    {
        string? path = _issuedIssuersFilePath;
        if (path == null || _configuredIssuer != null)
        {
            return;
        }

        long stamp;
        try
        {
            stamp = FileStamp(path);
        }
        catch (Exception)
        {
            return;
        }

        if (stamp == Interlocked.Read(ref _issuersFileStamp))
        {
            return;
        }

        lock (_persistenceLock)
        {
            try
            {
                MergeIssuersFromFileLocked(path);
                Interlocked.Exchange(ref _issuersFileStamp, stamp); // only after a successful read
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to reload persisted OIDC issuers from {Path}.", path);
            }
        }
    }

    /// <summary>
    /// Retries an unwritten revocation (one answered with 503) without waiting for the client: a logout retry may
    /// never reach the endpoint, because this process already rejects the revoked token. Runs from a 5 s timer and
    /// on token validation, throttled to every 5 s.
    /// </summary>
    private void RetryPendingRevocationPersist()
    {
        if (_disposed || !_revocationPersistPending)
        {
            return;
        }

        long nowTicks = _timeProvider.GetUtcNow().UtcTicks;
        long next = Interlocked.Read(ref _nextPendingPersistAttemptTicks);
        if (nowTicks < next ||
            Interlocked.CompareExchange(ref _nextPendingPersistAttemptTicks, nowTicks + TimeSpan.TicksPerSecond * 5, next) != next)
        {
            return;
        }

        PersistRevokedJtis();
    }

    /// <summary>
    /// Picks up revocations other replicas wrote to the shared file since this process last read it. A file that can
    /// no longer be read quarantines OIDC validation; one that reads cleanly again is a restored, trusted list.
    /// </summary>
    private void SyncRevocationsFromDisk()
    {
        string? path = _revokedJtisFilePath;
        if (path == null)
        {
            return;
        }

        long stamp;
        try
        {
            stamp = FileStamp(path);
        }
        catch (Exception)
        {
            stamp = -1;
        }

        if (stamp == Interlocked.Read(ref _revokedJtisFileStamp) && !_revocationStoreCorrupted)
        {
            return;
        }

        lock (_persistenceLock)
        {
            // While quarantined, always re-read: the path may have become readable (or absent) without a stamp change.
            if (stamp == Interlocked.Read(ref _revokedJtisFileStamp) && !_revocationStoreCorrupted)
            {
                return;
            }

            try
            {
                var persisted = ReadRevokedJtisFile(path);
                if (persisted == null && _revocationStoreCorrupted)
                {
                    // The history this process could not read is gone, not recovered: absence proves nothing about
                    // earlier revocations. Stay closed until a readable file is restored (or a restart with a rotated
                    // signing key makes every earlier token invalid anyway).
                    _logger.LogError("OIDC revoked JTI list at {Path} disappeared while quarantined; still failing closed. Restore the file or rotate the OIDC signing key and restart.", path);
                    return;
                }

                if (persisted != null)
                {
                    MergeRevokedJtis(persisted, _timeProvider.GetUtcNow());
                }

                // A clean read lifts the quarantine (a missing file is first-run state only if never quarantined).
                _revocationStoreCorrupted = false;

                // Only a successful read counts as synchronized; a failed one is retried on the next request.
                Interlocked.Exchange(ref _revokedJtisFileStamp, stamp);
            }
            catch (Exception ex)
            {
                _revocationStoreCorrupted = true;
                _logger.LogError(ex, "Persisted OIDC revoked JTI list at {Path} is unreadable; failing closed on OIDC access token validation.", path);
            }
        }
    }

    /// <summary>
    /// Writes the revoked-JTI list. Under a cross-process lock it first merges what is on disk (entries other replicas
    /// stored since this process loaded), so a whole-file write never drops them. If the file exists but cannot be
    /// read, it is left untouched and the write fails: overwriting it with only the JTIs this process knows would turn
    /// an unreadable list into an incomplete one that looks trusted after the next restart.
    /// </summary>
    private bool PersistRevokedJtis()
    {
        if (_revokedJtisFilePath == null)
        {
            return true;
        }

        lock (_persistenceLock)
        {
            try
            {
                using FileStream fileLock = AcquireFileLock(_revokedJtisFilePath);
                DateTimeOffset now = _timeProvider.GetUtcNow();
                var onDisk = ReadRevokedJtisFile(_revokedJtisFilePath);
                if (onDisk != null)
                {
                    MergeRevokedJtis(onDisk, now);
                }

                var active = _revokedJtis
                    .Where(kvp => kvp.Value > now)
                    .ToDictionary(kvp => kvp.Key, kvp => kvp.Value, StringComparer.Ordinal);
                WriteJsonAtomically(_revokedJtisFilePath, active);
                // Reached only when the existing file was readable (and merged) or absent: the file is now complete.
                _revocationStoreCorrupted = false;

                Interlocked.Exchange(ref _revokedJtisFileStamp, FileStamp(_revokedJtisFilePath));
                _revocationPersistPending = false;
                return true;
            }
            catch (Exception ex)
            {
                _revocationPersistPending = true;
                _logger.LogWarning(ex, "Failed to persist OIDC revoked JTI list to {Path}.", _revokedJtisFilePath);
                return false;
            }
        }
    }

    /// <summary>Merges persisted issuers into memory and marks them as on disk. A missing file is a no-op.</summary>
    private void MergeIssuersFromFileLocked(string path)
    {
        string json;
        try
        {
            json = File.ReadAllText(path, Encoding.UTF8);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return;
        }

        foreach (string iss in AotJson.Deserialize<List<string>>(json) ?? [])
        {
            if (!string.IsNullOrWhiteSpace(iss))
            {
                string normalized = NormalizeIssuer(iss);
                _issuedIssuers[normalized] = 0;
                _persistedIssuers[normalized] = 0;
            }
        }
    }

    /// <summary>Writes the union of the on-disk and in-memory issuers under a cross-process lock.</summary>
    private void PersistIssuedIssuers()
    {
        if (_issuedIssuersFilePath == null)
        {
            return;
        }

        lock (_persistenceLock)
        {
            try
            {
                using FileStream fileLock = AcquireFileLock(_issuedIssuersFilePath);
                try
                {
                    MergeIssuersFromFileLocked(_issuedIssuersFilePath);
                }
                catch (JsonException ex)
                {
                    _logger.LogWarning(ex, "Persisted OIDC issuers at {Path} are malformed; rewriting them from memory.", _issuedIssuersFilePath);
                }

                var all = _issuedIssuers.Keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToList();
                WriteJsonAtomically(_issuedIssuersFilePath, all);
                Interlocked.Exchange(ref _issuersFileStamp, FileStamp(_issuedIssuersFilePath));
                foreach (string issuer in all)
                {
                    _persistedIssuers[issuer] = 0;
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to persist OIDC issuers to {Path}; retrying on the next token issue.", _issuedIssuersFilePath);
            }
        }
    }

    /// <summary>
    /// Exclusive lock shared by every replica on the storage volume (FileShare.None maps to flock on Unix).
    /// ponytail: advisory lock file with a short spin; needs a shared filesystem with working locks (NFSv4, most RWX CSI drivers).
    /// </summary>
    private static FileStream AcquireFileLock(string targetPath)
    {
        string lockPath = targetPath + ".lock";
        string? dir = Path.GetDirectoryName(lockPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        for (int attempt = 0; ; attempt++)
        {
            try
            {
                return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (attempt < 100)
            {
                Thread.Sleep(20);
            }
        }
    }

    private static void WriteJsonAtomically<T>(string targetPath, T payload)
    {
        string? dir = Path.GetDirectoryName(targetPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{targetPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(AotJson.Serialize(payload));
            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tempPath, targetPath, overwrite: true);
            OutboundHttpSecurity.RestrictUnixFilePermissions(targetPath);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { }
            }
        }
    }
}
