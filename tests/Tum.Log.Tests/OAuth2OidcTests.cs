// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Web;
using Microsoft.AspNetCore.Authentication;
using Tum.Siem.Server.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Tum.Siem.Server.Controllers;
using Xunit;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Identity;

namespace Tum.Trust.Security.Tests;

public sealed class OAuth2OidcTests
{
    private const string TestIssuer = "https://siem.tum.local";
    private const string AllowedRedirectUri = "http://localhost:5173/auth/callback";

    private sealed class FakeTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;
        private readonly List<ManualTimer> _timers = new();

        public FakeTimeProvider(DateTimeOffset initialUtc) => _utcNow = initialUtc;

        /// <summary>Moves the clock and fires every timer that came due (on the calling thread).</summary>
        public void Advance(TimeSpan delta)
        {
            _utcNow = _utcNow.Add(delta);
            foreach (var timer in _timers.ToArray())
            {
                timer.FireIfDue(_utcNow);
            }
        }

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new ManualTimer(this, callback, state);
            timer.Change(dueTime, period);
            _timers.Add(timer);
            return timer;
        }

        private sealed class ManualTimer(FakeTimeProvider owner, TimerCallback callback, object? state) : ITimer
        {
            private DateTimeOffset? _due;
            private TimeSpan _period;

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                _due = dueTime == Timeout.InfiniteTimeSpan ? null : owner._utcNow + dueTime;
                _period = period;
                return true;
            }

            public void FireIfDue(DateTimeOffset now)
            {
                if (_due is { } due && due <= now)
                {
                    _due = _period > TimeSpan.Zero && _period != Timeout.InfiniteTimeSpan ? now + _period : null;
                    callback(state);
                }
            }

            public void Dispose()
            {
                _due = null;
                owner._timers.Remove(this);
            }

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class StubUpstreamIdpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, string, CancellationToken, Task<HttpResponseMessage>> _responder;

        public StubUpstreamIdpHandler(Func<HttpRequestMessage, string, CancellationToken, Task<HttpResponseMessage>> responder)
        {
            _responder = responder;
        }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            string body = request.Content != null
                ? await request.Content.ReadAsStringAsync(cancellationToken)
                : string.Empty;
            return await _responder(request, body, cancellationToken);
        }
    }

    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        if (Directory.Exists(dir))
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    private static (string Verifier, string Challenge) CreatePkceS256Pair()
    {
        string verifier = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
        string challenge = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        return (verifier, challenge);
    }

    private static (AuthService Auth, OidcProviderService Provider) CreateProvider(
        string storageDir,
        TimeProvider? timeProvider = null,
        Dictionary<string, string?>? extraConfig = null)
    {
        var clock = timeProvider ?? new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
        var auth = AuthService.CreateWithUsers(
            NullLogger<AuthService>.Instance,
            [
                new AuthBootstrapUser
                {
                    Username = "admin",
                    Password = "AdminOidcPassword!2026",
                    FullName = "SOC Lead Administrator",
                    Role = AdminUserRoles.Administrator,
                    Department = "Global SecOps"
                },
                new AuthBootstrapUser
                {
                    Username = "analyst",
                    Password = "AnalystOidcPassword!2026",
                    FullName = "SOC Tier 2 Analyst",
                    Role = AdminUserRoles.SocAnalyst,
                    Department = "Threat Hunting"
                }
            ],
            timeProvider: clock,
            storageDirectory: null);

        var configValues = new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = storageDir,
            ["Siem:CorsOrigins:0"] = "http://localhost:5173",
            ["Siem:CorsOrigins:1"] = "http://localhost:5200"
        };

        if (extraConfig != null)
        {
            foreach (var kvp in extraConfig)
            {
                configValues[kvp.Key] = kvp.Value;
            }
        }

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(configValues)
            .Build();

        var options = Options.Create(new SiemServerOptions
        {
            StorageDirectory = storageDir,
            CorsOrigins = ["http://localhost:5173", "http://localhost:5200"]
        });

        var provider = new OidcProviderService(
            auth,
            config,
            options,
            NullLogger<OidcProviderService>.Instance,
            clock);

        return (auth, provider);
    }

    private static OAuth2OidcController CreateOidcController(IOidcProviderService provider, string? bearerToken = null)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Scheme = "https";
        httpContext.Request.Host = new HostString("siem.tum.local");

        if (!string.IsNullOrEmpty(bearerToken))
        {
            httpContext.Request.Headers.Authorization = $"Bearer {bearerToken}";
        }

        return new OAuth2OidcController(provider)
        {
            ControllerContext = new ControllerContext { HttpContext = httpContext }
        };
    }

    private static (RSA Key, string Kid, string JwksJson) CreateUpstreamRsaIdpKey()
    {
        var rsa = RSA.Create(2048);
        RSAParameters pub = rsa.ExportParameters(includePrivateParameters: false);
        string n = Base64UrlEncoder.Encode(pub.Modulus!);
        string e = Base64UrlEncoder.Encode(pub.Exponent!);
        string canonical = $"{{\"e\":\"{e}\",\"kty\":\"RSA\",\"n\":\"{n}\"}}";
        string kid = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));

        string jwksJson = JsonSerializer.Serialize(new
        {
            keys = new[]
            {
                new
                {
                    kty = "RSA",
                    use = "sig",
                    alg = "RS256",
                    kid,
                    n,
                    e
                }
            }
        });

        return (rsa, kid, jwksJson);
    }

    private static string MintUpstreamIdToken(
        RSA signingRsa,
        string kid,
        string issuer,
        string audience,
        string subject,
        string nonce,
        DateTimeOffset nowUtc,
        TimeSpan lifetime,
        IEnumerable<Claim>? extraClaims = null)
    {
        var securityKey = new RsaSecurityKey(signingRsa) { KeyId = kid };
        var credentials = new SigningCredentials(securityKey, SecurityAlgorithms.RsaSha256);

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, subject),
            new(JwtRegisteredClaimNames.Nonce, nonce),
            new(JwtRegisteredClaimNames.Iat, nowUtc.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64)
        };

        if (extraClaims != null)
        {
            claims.AddRange(extraClaims);
        }

        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            Subject = new ClaimsIdentity(claims),
            NotBefore = nowUtc.UtcDateTime,
            IssuedAt = nowUtc.UtcDateTime,
            Expires = nowUtc.Add(lifetime).UtcDateTime,
            SigningCredentials = credentials
        };

        return handler.WriteToken(handler.CreateToken(descriptor));
    }

    // =========================================================================
    // 1. OIDC Discovery 1.0 Document
    // =========================================================================

    [Fact]
    public void DiscoveryDocument_Should_Expose_StandardsCompliant_Oidc_Metadata()
    {
        string dir = CreateTempDir("oidc_discovery");
        try
        {
            var (_, provider) = CreateProvider(dir);
            using (provider)
            {
                var controller = CreateOidcController(provider);
                var ok = Assert.IsType<OkObjectResult>(controller.GetDiscovery());
                var doc = Assert.IsType<OidcDiscoveryDocument>(ok.Value);

                Assert.Equal(TestIssuer, doc.Issuer);
                Assert.Equal($"{TestIssuer}/oauth2/authorize", doc.AuthorizationEndpoint);
                Assert.Equal($"{TestIssuer}/oauth2/token", doc.TokenEndpoint);
                Assert.Equal($"{TestIssuer}/oauth2/userinfo", doc.UserinfoEndpoint);
                Assert.Equal($"{TestIssuer}/.well-known/jwks.json", doc.JwksUri);
                Assert.Equal($"{TestIssuer}/oauth2/revoke", doc.RevocationEndpoint);
                Assert.Contains("code", doc.ResponseTypesSupported);
                Assert.Contains("RS256", doc.IdTokenSigningAlgValuesSupported);
                Assert.Equal(["S256"], doc.CodeChallengeMethodsSupported);
                Assert.Contains("authorization_code", doc.GrantTypesSupported);
                Assert.Contains("refresh_token", doc.GrantTypesSupported);
                Assert.Contains("openid", doc.ScopesSupported);

                // Verify RFC 8414 snake_case JSON wire format
                string json = JsonSerializer.Serialize(doc);
                Assert.Contains("\"authorization_endpoint\":", json);
                Assert.Contains("\"jwks_uri\":", json);
                Assert.Contains("\"code_challenge_methods_supported\":[\"S256\"]", json);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 2. JWKS RS256 Public Key Verification & Persistent PEM Key Across Restart
    // =========================================================================

    [Fact]
    public void Jwks_Public_Key_Should_Independently_Verify_AccessToken_And_IdToken_And_Persist_Across_Restart()
    {
        string dir = CreateTempDir("oidc_jwks_verify");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            var (_, provider1) = CreateProvider(dir, clock);

            string jwksJson;
            string kid1;
            OAuth2TokenResponse tokens;
            string expectedNonce = "nonce-verify-rs256-98765";

            using (provider1)
            {
                var jwksDoc = provider1.GetJwks();
                Assert.Single(jwksDoc.Keys);
                var key = jwksDoc.Keys[0];
                Assert.Equal("RSA", key.Kty);
                Assert.Equal("sig", key.Use);
                Assert.Equal("RS256", key.Alg);
                Assert.False(string.IsNullOrWhiteSpace(key.Kid));
                Assert.False(string.IsNullOrWhiteSpace(key.N));
                Assert.False(string.IsNullOrWhiteSpace(key.E));
                kid1 = key.Kid;

                // Ensure persistent RSA-2048 PEM file exists on disk
                string pemPath = Path.Combine(dir, "oidc_signing_key.pem");
                Assert.True(File.Exists(pemPath));

                // Ensure JWKS JSON exposes zero private key fields
                jwksJson = JsonSerializer.Serialize(jwksDoc);
                Assert.DoesNotContain("\"d\":", jwksJson, StringComparison.Ordinal);
                Assert.DoesNotContain("\"p\":", jwksJson, StringComparison.Ordinal);
                Assert.DoesNotContain("\"q\":", jwksJson, StringComparison.Ordinal);

                var (verifier, challenge) = CreatePkceS256Pair();
                var authRes = provider1.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
                {
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    ResponseType = "code",
                    Scope = "openid profile roles offline_access",
                    State = "state-123",
                    Nonce = expectedNonce,
                    CodeChallenge = challenge,
                    CodeChallengeMethod = "S256",
                    Username = "admin",
                    Password = "AdminOidcPassword!2026"
                }, TestIssuer);

                Assert.True(authRes.Succeeded);
                Assert.NotNull(authRes.Value);

                var tokenRes = provider1.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "authorization_code",
                    Code = authRes.Value.Code,
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    CodeVerifier = verifier
                }, TestIssuer);

                Assert.True(tokenRes.Succeeded);
                tokens = tokenRes.Value!;
            }

            // Independently verify BOTH access_token and id_token using ONLY the public JWKS JSON
            var publicJwks = new JsonWebKeySet(jwksJson);
            var signingKeys = publicJwks.GetSigningKeys();
            Assert.Single(signingKeys);

            var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
            var validationParams = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKeys = signingKeys,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                ValidateIssuer = true,
                ValidIssuer = TestIssuer,
                ValidateAudience = true,
                ValidAudience = OidcProviderService.DefaultClientId,
                ValidateLifetime = false // Deterministic FakeTimeProvider clock checked explicitly below
            };

            var accessPrincipal = handler.ValidateToken(tokens.AccessToken, validationParams, out var rawAccessJwt);
            var accessJwt = Assert.IsType<JwtSecurityToken>(rawAccessJwt);
            Assert.Equal("RS256", accessJwt.Header.Alg);
            Assert.Equal(kid1, accessJwt.Header.Kid);
            Assert.Equal("admin", accessPrincipal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value);
            Assert.Equal("Administrator", accessPrincipal.FindFirst("role")?.Value);
            Assert.Equal("Global SecOps", accessPrincipal.FindFirst("department")?.Value);
            Assert.NotEmpty(accessPrincipal.FindAll("permissions"));

            var idPrincipal = handler.ValidateToken(tokens.IdToken, validationParams, out var rawIdJwt);
            var idJwt = Assert.IsType<JwtSecurityToken>(rawIdJwt);
            Assert.Equal("RS256", idJwt.Header.Alg);
            Assert.Equal(kid1, idJwt.Header.Kid);
            Assert.Equal(expectedNonce, idPrincipal.FindFirst(JwtRegisteredClaimNames.Nonce)?.Value);
            Assert.Equal("admin", idPrincipal.FindFirst("preferred_username")?.Value);
            Assert.Equal("SOC Lead Administrator", idPrincipal.FindFirst("name")?.Value);
            Assert.False(string.IsNullOrWhiteSpace(idPrincipal.FindFirst("auth_time")?.Value));

            // Simulate server restart: reload persistent PEM key -> kid must match and ValidateAccessToken succeeds
            var (_, provider2) = CreateProvider(dir, clock);
            using (provider2)
            {
                Assert.Equal(kid1, provider2.GetJwks().Keys[0].Kid);
                var validated = provider2.ValidateAccessToken(tokens.AccessToken);
                Assert.NotNull(validated);
                Assert.Equal("admin", validated.Username);
                Assert.Equal("Administrator", validated.Role);

                // Defense-in-depth: an id_token must NEVER be accepted as an access_token
                Assert.Null(provider2.ValidateAccessToken(tokens.IdToken));
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 3. Full PKCE S256 Authorization Code Flow (Form-UrlEncoded + UserInfo)
    // =========================================================================

    [Fact]
    public async Task OAuth2OidcController_Full_Pkce_S256_Flow_With_FormUrlEncoded_Token_And_UserInfo()
    {
        string dir = CreateTempDir("oidc_full_flow");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                var (verifier, challenge) = CreatePkceS256Pair();
                var controller = CreateOidcController(provider);

                // Step 1: POST /oauth2/authorize
                var authAction = controller.Authorize(new OAuth2AuthorizeRequest
                {
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    ResponseType = "code",
                    Scope = "openid profile roles offline_access",
                    State = "csrf-state-xyz",
                    Nonce = "oidc-nonce-abc",
                    CodeChallenge = challenge,
                    CodeChallengeMethod = "S256",
                    Username = "analyst",
                    Password = "AnalystOidcPassword!2026"
                });

                var authOk = Assert.IsType<OkObjectResult>(authAction);
                var authPayload = Assert.IsType<OAuth2AuthorizeResponse>(authOk.Value);
                Assert.False(string.IsNullOrWhiteSpace(authPayload.Code));
                Assert.Equal("csrf-state-xyz", authPayload.State);
                Assert.Equal(AllowedRedirectUri, authPayload.RedirectUri);
                Assert.Equal(60, authPayload.ExpiresIn);

                // Step 2: POST /oauth2/token using standard RFC 6749 application/x-www-form-urlencoded
                var tokenController = CreateOidcController(provider);
                string formBody = string.Join("&", new[]
                {
                    "grant_type=authorization_code",
                    $"code={Uri.EscapeDataString(authPayload.Code)}",
                    $"redirect_uri={Uri.EscapeDataString(AllowedRedirectUri)}",
                    $"client_id={Uri.EscapeDataString(OidcProviderService.DefaultClientId)}",
                    $"code_verifier={Uri.EscapeDataString(verifier)}"
                });
                tokenController.HttpContext.Request.ContentType = "application/x-www-form-urlencoded";
                tokenController.HttpContext.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(formBody));

                var tokenAction = await tokenController.Token(cancellationToken: CancellationToken.None);
                var tokenOk = Assert.IsType<OkObjectResult>(tokenAction);
                var tokenPayload = Assert.IsType<OAuth2TokenResponse>(tokenOk.Value);

                Assert.Equal("Bearer", tokenPayload.TokenType);
                Assert.False(string.IsNullOrWhiteSpace(tokenPayload.AccessToken));
                Assert.False(string.IsNullOrWhiteSpace(tokenPayload.IdToken));
                Assert.False(string.IsNullOrWhiteSpace(tokenPayload.RefreshToken));
                Assert.Equal("no-store", tokenController.HttpContext.Response.Headers.CacheControl.ToString());

                // Step 3: GET /oauth2/userinfo with Bearer access_token
                var userInfoController = CreateOidcController(provider, tokenPayload.AccessToken);
                var userInfoOk = Assert.IsType<OkObjectResult>(userInfoController.UserInfo($"Bearer {tokenPayload.AccessToken}"));
                var userInfo = Assert.IsType<OidcUserInfoResponse>(userInfoOk.Value);

                Assert.Equal("analyst", userInfo.Sub);
                Assert.Equal("analyst", userInfo.PreferredUsername);
                Assert.Equal("SOC Tier 2 Analyst", userInfo.Name);
                Assert.Equal("SOCAnalyst", userInfo.Role);
                Assert.Equal("Threat Hunting", userInfo.Department);
                Assert.Contains("radar:read", userInfo.Permissions);
                Assert.Contains("incidents:write", userInfo.Permissions);
                Assert.DoesNotContain("users:manage", userInfo.Permissions);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 4. PKCE S256 Enforcement: Reject 'plain' & Wrong code_verifier (400)
    // =========================================================================

    [Fact]
    public async Task Pkce_Plain_And_Wrong_CodeVerifier_Should_FailClosed_With_400()
    {
        string dir = CreateTempDir("oidc_pkce_failclosed");
        try
        {
            var (_, provider) = CreateProvider(dir);
            using (provider)
            {
                var (verifier, challenge) = CreatePkceS256Pair();

                // 1. Reject PKCE method 'plain'
                var plainResult = provider.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
                {
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    ResponseType = "code",
                    CodeChallenge = verifier,
                    CodeChallengeMethod = "plain",
                    Username = "admin",
                    Password = "AdminOidcPassword!2026"
                }, TestIssuer);

                Assert.False(plainResult.Succeeded);
                Assert.Equal(400, plainResult.StatusCode);
                Assert.Equal("invalid_request", plainResult.Error);

                // 2. Issue valid S256 code, then present wrong code_verifier at /oauth2/token
                var validAuth = provider.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
                {
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    ResponseType = "code",
                    CodeChallenge = challenge,
                    CodeChallengeMethod = "S256",
                    Username = "admin",
                    Password = "AdminOidcPassword!2026"
                }, TestIssuer);
                Assert.True(validAuth.Succeeded);

                var tokenController = CreateOidcController(provider);
                string wrongVerifier = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
                string jsonBody = JsonSerializer.Serialize(new OAuth2TokenRequest
                {
                    GrantType = "authorization_code",
                    Code = validAuth.Value!.Code,
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    CodeVerifier = wrongVerifier
                });
                tokenController.HttpContext.Request.ContentType = "application/json";
                tokenController.HttpContext.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(jsonBody));

                var tokenAction = await tokenController.Token(cancellationToken: CancellationToken.None);
                var errorObj = Assert.IsType<ObjectResult>(tokenAction);
                Assert.Equal(400, errorObj.StatusCode);
                var err = Assert.IsType<OAuth2ErrorResponse>(errorObj.Value);
                Assert.Equal("invalid_grant", err.Error);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 5. Redirect URI Exact Allowlist Validation (Zero Open-Redirect)
    // =========================================================================

    [Theory]
    [InlineData("https://evil.example.com/auth/callback")]
    [InlineData("http://localhost:5173.evil.com/auth/callback")]
    [InlineData("http://localhost:5173/auth/callback#fragment")]
    [InlineData("http://localhost:5173/auth/callback?next=https://evil.com")]
    [InlineData("javascript:alert(1)")]
    public void Authorize_Should_Reject_NonAllowlisted_RedirectUris(string maliciousRedirectUri)
    {
        string dir = CreateTempDir("oidc_redirect_allowlist");
        try
        {
            var (_, provider) = CreateProvider(dir);
            using (provider)
            {
                var (_, challenge) = CreatePkceS256Pair();
                var result = provider.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
                {
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = maliciousRedirectUri,
                    ResponseType = "code",
                    CodeChallenge = challenge,
                    CodeChallengeMethod = "S256",
                    Username = "admin",
                    Password = "AdminOidcPassword!2026"
                }, TestIssuer);

                Assert.False(result.Succeeded);
                Assert.Equal(400, result.StatusCode);
                Assert.Equal("invalid_request", result.Error);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 6. Single-Use Authorization Code Replay & 60s TTL Expiration
    // =========================================================================

    [Fact]
    public void AuthorizationCode_Replay_And_Expiry_Should_FailClosed()
    {
        string dir = CreateTempDir("oidc_code_replay");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                // Replay test
                var (verifier1, challenge1) = CreatePkceS256Pair();
                var auth1 = provider.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
                {
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    ResponseType = "code",
                    CodeChallenge = challenge1,
                    CodeChallengeMethod = "S256",
                    Username = "admin",
                    Password = "AdminOidcPassword!2026"
                }, TestIssuer);
                Assert.True(auth1.Succeeded);

                var firstExchange = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "authorization_code",
                    Code = auth1.Value!.Code,
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    CodeVerifier = verifier1
                }, TestIssuer);
                Assert.True(firstExchange.Succeeded);

                // Second attempt with the exact same code MUST fail closed
                var replayExchange = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "authorization_code",
                    Code = auth1.Value.Code,
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    CodeVerifier = verifier1
                }, TestIssuer);
                Assert.False(replayExchange.Succeeded);
                Assert.Equal(400, replayExchange.StatusCode);
                Assert.Equal("invalid_grant", replayExchange.Error);

                // 60-second TTL expiration test
                var (verifier2, challenge2) = CreatePkceS256Pair();
                var auth2 = provider.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
                {
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    ResponseType = "code",
                    CodeChallenge = challenge2,
                    CodeChallengeMethod = "S256",
                    Username = "admin",
                    Password = "AdminOidcPassword!2026"
                }, TestIssuer);
                Assert.True(auth2.Succeeded);

                clock.Advance(TimeSpan.FromSeconds(61));
                var expiredExchange = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "authorization_code",
                    Code = auth2.Value!.Code,
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    CodeVerifier = verifier2
                }, TestIssuer);
                Assert.False(expiredExchange.Succeeded);
                Assert.Equal("invalid_grant", expiredExchange.Error);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 7. Refresh Token Rotation & Replay Detection Revokes Entire Token Family
    // =========================================================================

    [Fact]
    public void RefreshToken_Rotation_Should_Succeed_And_Replay_Must_Revoke_Entire_Family()
    {
        string dir = CreateTempDir("oidc_refresh_rotation");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                var (verifier, challenge) = CreatePkceS256Pair();
                var auth = provider.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
                {
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    ResponseType = "code",
                    CodeChallenge = challenge,
                    CodeChallengeMethod = "S256",
                    Username = "admin",
                    Password = "AdminOidcPassword!2026"
                }, TestIssuer);

                var initial = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "authorization_code",
                    Code = auth.Value!.Code,
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    CodeVerifier = verifier
                }, TestIssuer);
                Assert.True(initial.Succeeded);

                string r1 = initial.Value!.RefreshToken!;
                string a1 = initial.Value.AccessToken;
                Assert.NotNull(provider.ValidateAccessToken(a1));

                // Rotate R1 -> R2 (valid rotation)
                clock.Advance(TimeSpan.FromMinutes(5));
                var rotated = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "refresh_token",
                    RefreshToken = r1,
                    ClientId = OidcProviderService.DefaultClientId
                }, TestIssuer);
                Assert.True(rotated.Succeeded);
                string r2 = rotated.Value!.RefreshToken!;
                string a2 = rotated.Value.AccessToken;
                Assert.NotEqual(r1, r2);
                Assert.NotNull(provider.ValidateAccessToken(a2));

                // Replay Attack: attacker reuses already-rotated R1 -> MUST fail closed AND revoke entire family!
                var replay = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "refresh_token",
                    RefreshToken = r1,
                    ClientId = OidcProviderService.DefaultClientId
                }, TestIssuer);
                Assert.False(replay.Succeeded);
                Assert.Equal(400, replay.StatusCode);
                Assert.Equal("invalid_grant", replay.Error);

                // Even the previously valid successor R2 MUST now be revoked!
                var r2Attempt = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "refresh_token",
                    RefreshToken = r2,
                    ClientId = OidcProviderService.DefaultClientId
                }, TestIssuer);
                Assert.False(r2Attempt.Succeeded);
                Assert.Equal("invalid_grant", r2Attempt.Error);

                // All access tokens from the compromised family must also fail validation immediately
                Assert.Null(provider.ValidateAccessToken(a1));
                Assert.Null(provider.ValidateAccessToken(a2));
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 8. RFC 7009 Revocation Invalidates Access Token & Refresh Token Family
    // =========================================================================

    [Fact]
    public async Task Rfc7009_Revoke_Should_Invalidate_AccessToken_And_RefreshToken()
    {
        string dir = CreateTempDir("oidc_rfc7009_revoke");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                var (verifier, challenge) = CreatePkceS256Pair();
                var auth = provider.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
                {
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    ResponseType = "code",
                    CodeChallenge = challenge,
                    CodeChallengeMethod = "S256",
                    Username = "admin",
                    Password = "AdminOidcPassword!2026"
                }, TestIssuer);

                var tokens = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "authorization_code",
                    Code = auth.Value!.Code,
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    CodeVerifier = verifier
                }, TestIssuer).Value!;

                Assert.NotNull(provider.ValidateAccessToken(tokens.AccessToken));

                // Revoke access_token via POST /oauth2/revoke (form-urlencoded per RFC 7009)
                var revokeCtrl = CreateOidcController(provider);
                revokeCtrl.HttpContext.Request.ContentType = "application/x-www-form-urlencoded";
                revokeCtrl.HttpContext.Request.Body = new MemoryStream(
                    Encoding.UTF8.GetBytes($"token={Uri.EscapeDataString(tokens.AccessToken)}&token_type_hint=access_token"));

                var revokeRes = await revokeCtrl.Revoke(CancellationToken.None);
                Assert.IsType<OkObjectResult>(revokeRes);

                // Access token is now rejected by ValidateAccessToken and /oauth2/userinfo
                Assert.Null(provider.ValidateAccessToken(tokens.AccessToken));
                var userInfoCtrl = CreateOidcController(provider, tokens.AccessToken);
                Assert.IsType<UnauthorizedObjectResult>(userInfoCtrl.UserInfo($"Bearer {tokens.AccessToken}"));

                // Revoking refresh_token prevents further refresh exchanges
                Assert.True(provider.RevokeToken(tokens.RefreshToken));
                var refreshAfterRevoke = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "refresh_token",
                    RefreshToken = tokens.RefreshToken,
                    ClientId = OidcProviderService.DefaultClientId
                }, TestIssuer);
                Assert.False(refreshAfterRevoke.Succeeded);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 9. External OIDC Federation SSRF Guard (Block 169.254.169.254 & Metadata)
    // =========================================================================

    [Theory]
    [InlineData("http://169.254.169.254/latest/meta-data")]
    [InlineData("https://169.254.169.254/realms/soc")]
    [InlineData("http://[fd00:ec2::254]/latest/meta-data")]
    [InlineData("https://metadata.google.internal/computeMetadata/v1")]
    [InlineData("http://idp.company.com/realms/soc")] // non-loopback plain HTTP must fail closed
    public async Task ExternalOidc_SsrfGuard_Should_Block_Metadata_And_Insecure_Authorities(string blockedAuthority)
    {
        string dir = CreateTempDir("oidc_ssrf_block");
        try
        {
            var (_, provider) = CreateProvider(dir);
            using (provider)
            {
                bool upstreamCalled = false;
                var handler = new StubUpstreamIdpHandler((_, _, _) =>
                {
                    upstreamCalled = true;
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
                });

                using var httpClient = new HttpClient(handler);
                var config = new ConfigurationBuilder().Build();
                var options = Options.Create(new SiemServerOptions { StorageDirectory = dir });
                var federation = new OidcFederationService(
                    httpClient,
                    provider,
                    options,
                    config,
                    NullLogger<OidcFederationService>.Instance);

                // PUT /api/auth/oidc/config must fail closed before writing or calling network
                await Assert.ThrowsAsync<OidcFederationValidationException>(() =>
                    federation.UpdateConfigAsync(new UpdateExternalOidcConfigRequest
                    {
                        Enabled = true,
                        ProviderType = ExternalOidcProviderTypes.Keycloak,
                        Authority = blockedAuthority,
                        ClientId = "tum-siem-sso"
                    }));

                // POST /api/auth/oidc/test with override must fail closed before calling network
                await Assert.ThrowsAsync<OidcFederationValidationException>(() =>
                    federation.TestDiscoveryAsync(new UpdateExternalOidcConfigRequest
                    {
                        Enabled = true,
                        ProviderType = ExternalOidcProviderTypes.Keycloak,
                        Authority = blockedAuthority,
                        ClientId = "tum-siem-sso"
                    }));

                Assert.False(upstreamCalled);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 10. External OIDC Config Persistence, Secret Masking & Discovery SSRF Check
    // =========================================================================

    [Fact]
    public async Task ExternalOidc_Config_Should_Persist_Atomically_Mask_Secret_And_Allow_Localhost_Keycloak()
    {
        string dir = CreateTempDir("oidc_fed_persist");
        try
        {
            var (_, provider) = CreateProvider(dir);
            using (provider)
            {
                var (idpRsa, idpKid, idpJwksJson) = CreateUpstreamRsaIdpKey();
                using (idpRsa)
                {
                    const string localKeycloakAuthority = "http://localhost:8080/realms/tum-soc";

                    var handler = new StubUpstreamIdpHandler((req, _, _) =>
                    {
                        if (req.RequestUri!.AbsoluteUri == $"{localKeycloakAuthority}/.well-known/openid-configuration")
                        {
                            string discoveryJson = JsonSerializer.Serialize(new
                            {
                                issuer = localKeycloakAuthority,
                                authorization_endpoint = $"{localKeycloakAuthority}/protocol/openid-connect/auth",
                                token_endpoint = $"{localKeycloakAuthority}/protocol/openid-connect/token",
                                jwks_uri = $"{localKeycloakAuthority}/protocol/openid-connect/certs"
                            });
                            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(discoveryJson, Encoding.UTF8, "application/json")
                            });
                        }

                        if (req.RequestUri.AbsoluteUri == $"{localKeycloakAuthority}/protocol/openid-connect/certs")
                        {
                            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(idpJwksJson, Encoding.UTF8, "application/json")
                            });
                        }

                        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
                    });

                    using var httpClient = new HttpClient(handler);
                    var config = new ConfigurationBuilder().Build();
                    var options = Options.Create(new SiemServerOptions { StorageDirectory = dir });

                    var federation1 = new OidcFederationService(
                        httpClient,
                        provider,
                        options,
                        config,
                        NullLogger<OidcFederationService>.Instance);

                    const string secretValue = "super-secret-keycloak-client-9876";
                    var saved = await federation1.UpdateConfigAsync(new UpdateExternalOidcConfigRequest
                    {
                        Enabled = true,
                        ProviderName = "Local Keycloak SOC",
                        ProviderType = ExternalOidcProviderTypes.Keycloak,
                        Authority = localKeycloakAuthority,
                        ClientId = "tum-siem-web",
                        ClientSecret = secretValue,
                        RoleClaimName = "groups",
                        AdminRoleValues = ["siem-admin"]
                    });

                    Assert.True(saved.Enabled);
                    Assert.True(saved.IsConfigured);
                    Assert.True(saved.HasClientSecret);
                    Assert.Equal("sup...9876", saved.ClientSecretMasked);

                    // Plaintext secret MUST NEVER appear in DTO JSON
                    string dtoJson = JsonSerializer.Serialize(saved);
                    Assert.DoesNotContain(secretValue, dtoJson, StringComparison.Ordinal);

                    // Atomic config file must exist on disk and reload on restart
                    Assert.True(File.Exists(Path.Combine(dir, "oidc_federation_config.json")));
                    var federation2 = new OidcFederationService(
                        httpClient,
                        provider,
                        options,
                        config,
                        NullLogger<OidcFederationService>.Instance);

                    var reloaded = federation2.GetConfig();
                    Assert.True(reloaded.Enabled);
                    Assert.Equal(localKeycloakAuthority, reloaded.Authority);
                    Assert.True(reloaded.HasClientSecret);
                    Assert.Equal("sup...9876", reloaded.ClientSecretMasked);

                    // Live discovery probe against localhost Keycloak must succeed
                    var probe = await federation2.TestDiscoveryAsync();
                    Assert.True(probe.Success);
                    Assert.Equal(1, probe.SigningKeyCount);
                    Assert.Equal(localKeycloakAuthority, probe.Issuer);

                    // Public providers list shows enabled provider with zero secrets
                    var pub = federation2.GetPublicProvidersInfo();
                    Assert.True(pub.LocalOAuth2Enabled);
                    Assert.True(pub.ExternalOidcEnabled);
                    Assert.Single(pub.Providers);
                    Assert.Equal("Local Keycloak SOC", pub.Providers[0].Name);
                }
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 11. Full Mocked-Upstream External OIDC Callback (RS256 id_token + nonce + state + role mapping)
    // =========================================================================

    [Fact]
    public async Task ExternalOidc_Callback_Should_Verify_Rs256_IdToken_Nonce_State_And_Map_Roles()
    {
        string dir = CreateTempDir("oidc_fed_callback");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                var (idpRsa, idpKid, idpJwksJson) = CreateUpstreamRsaIdpKey();
                using (idpRsa)
                {
                    const string authority = "https://idp.enterprise.local/realms/soc";
                    const string clientId = "tum-siem-sso-client";
                    const string clientSecret = "enterprise-idp-secret-2026";
                    const string callbackUrl = "https://siem.tum.local/api/auth/oidc/callback";

                    string? capturedChallenge = null;
                    string? capturedNonce = null;
                    string? observedTokenFormBody = null;

                    var handler = new StubUpstreamIdpHandler((req, body, _) =>
                    {
                        if (req.RequestUri!.AbsoluteUri == $"{authority}/.well-known/openid-configuration")
                        {
                            string discoveryJson = JsonSerializer.Serialize(new
                            {
                                issuer = authority,
                                authorization_endpoint = $"{authority}/protocol/openid-connect/auth",
                                token_endpoint = $"{authority}/protocol/openid-connect/token",
                                jwks_uri = $"{authority}/protocol/openid-connect/certs"
                            });
                            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(discoveryJson, Encoding.UTF8, "application/json")
                            });
                        }

                        if (req.RequestUri.AbsoluteUri == $"{authority}/protocol/openid-connect/certs")
                        {
                            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(idpJwksJson, Encoding.UTF8, "application/json")
                            });
                        }

                        if (req.RequestUri.AbsoluteUri == $"{authority}/protocol/openid-connect/token")
                        {
                            observedTokenFormBody = body;
                            var parsedForm = HttpUtility.ParseQueryString(body);

                            // Upstream IdP verifies PKCE S256 code_verifier matches initial code_challenge
                            string verifier = parsedForm["code_verifier"] ?? string.Empty;
                            string recomputed = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
                            Assert.Equal(capturedChallenge, recomputed);
                            Assert.Equal(clientSecret, parsedForm["client_secret"]);

                            // Sign upstream RS256 id_token with Keycloak realm_access.roles -> maps to Administrator
                            string idToken = MintUpstreamIdToken(
                                idpRsa,
                                idpKid,
                                issuer: authority,
                                audience: clientId,
                                subject: "ext-uid-9001",
                                nonce: capturedNonce!,
                                nowUtc: clock.GetUtcNow(),
                                lifetime: TimeSpan.FromMinutes(10),
                                extraClaims:
                                [
                                    new Claim("preferred_username", "somchai.secops"),
                                    new Claim("name", "Somchai SecOps"),
                                    new Claim("email", "somchai@tum.local"),
                                    new Claim("department", "Enterprise SOC"),
                                    new Claim("realm_access", "{\"roles\":[\"siem-admin\",\"default-roles-soc\"]}")
                                ]);

                            string tokenJson = JsonSerializer.Serialize(new
                            {
                                access_token = "upstream-opaque-access-token",
                                token_type = "Bearer",
                                expires_in = 600,
                                id_token = idToken
                            });

                            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(tokenJson, Encoding.UTF8, "application/json")
                            });
                        }

                        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
                    });

                    using var httpClient = new HttpClient(handler);
                    var config = new ConfigurationBuilder().Build();
                    var options = Options.Create(new SiemServerOptions { StorageDirectory = dir });
                    var federation = new OidcFederationService(
                        httpClient,
                        provider,
                        options,
                        config,
                        NullLogger<OidcFederationService>.Instance,
                        clock);

                    await federation.UpdateConfigAsync(new UpdateExternalOidcConfigRequest
                    {
                        Enabled = true,
                        ProviderName = "Keycloak Enterprise",
                        ProviderType = ExternalOidcProviderTypes.Keycloak,
                        Authority = authority,
                        ClientId = clientId,
                        ClientSecret = clientSecret,
                        AdminRoleValues = ["siem-admin"]
                    });

                    // Step 1: Initiate authorization redirect
                    var redirect = await federation.CreateAuthorizationRedirectAsync(callbackUrl, "/dashboard");
                    Assert.False(string.IsNullOrWhiteSpace(redirect.State));
                    var authUri = new Uri(redirect.AuthorizationUrl);
                    var query = HttpUtility.ParseQueryString(authUri.Query);
                    Assert.Equal("code", query["response_type"]);
                    Assert.Equal("S256", query["code_challenge_method"]);
                    Assert.Equal(redirect.State, query["state"]);
                    capturedChallenge = query["code_challenge"];
                    capturedNonce = query["nonce"];
                    Assert.False(string.IsNullOrWhiteSpace(capturedChallenge));
                    Assert.False(string.IsNullOrWhiteSpace(capturedNonce));

                    // Step 2: Handle IdP callback
                    var callbackResult = await federation.HandleCallbackAsync("upstream-auth-code-777", redirect.State, callbackUrl);
                    Assert.True(callbackResult.Succeeded);
                    Assert.NotNull(callbackResult.Tokens);
                    Assert.NotNull(callbackResult.User);
                    Assert.Equal("somchai.secops", callbackResult.User.Username);
                    Assert.Equal(AdminUserRoles.Administrator, callbackResult.User.Role);
                    Assert.Equal("/dashboard", callbackResult.ReturnUrl);
                    Assert.NotNull(observedTokenFormBody);

                    // Step 3: Local minted RS256 access_token validates cleanly with Administrator role & permissions
                    var localPrincipal = provider.ValidateAccessToken(callbackResult.Tokens.AccessToken);
                    Assert.NotNull(localPrincipal);
                    Assert.Equal("somchai.secops", localPrincipal.Username);
                    Assert.Equal(AdminUserRoles.Administrator, localPrincipal.Role);
                    Assert.Contains("settings:manage", localPrincipal.Permissions);
                    Assert.Contains("users:manage", localPrincipal.Permissions);

                    // Step 4: Replaying the same callback state MUST fail closed
                    var replayedCallback = await federation.HandleCallbackAsync("upstream-auth-code-777", redirect.State, callbackUrl);
                    Assert.False(replayedCallback.Succeeded);
                    Assert.Equal("invalid_state", replayedCallback.Error);
                }
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 12. External OIDC Callback Fail-Closed Negative Security Tests
    // =========================================================================

    [Fact]
    public async Task ExternalOidc_Callback_Should_FailClosed_On_BadNonce_And_UntrustedSignature()
    {
        string dir = CreateTempDir("oidc_fed_negative");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                var (trustedRsa, trustedKid, trustedJwksJson) = CreateUpstreamRsaIdpKey();
                var (rogueRsa, rogueKid, _) = CreateUpstreamRsaIdpKey();
                using (trustedRsa)
                using (rogueRsa)
                {
                    const string authority = "https://idp.enterprise.local/realms/soc";
                    const string clientId = "tum-siem-sso-client";
                    const string callbackUrl = "https://siem.tum.local/api/auth/oidc/callback";

                    Func<string> idTokenFactory = () => string.Empty;

                    var handler = new StubUpstreamIdpHandler((req, _, _) =>
                    {
                        if (req.RequestUri!.AbsoluteUri == $"{authority}/.well-known/openid-configuration")
                        {
                            string discoveryJson = JsonSerializer.Serialize(new
                            {
                                issuer = authority,
                                authorization_endpoint = $"{authority}/auth",
                                token_endpoint = $"{authority}/token",
                                jwks_uri = $"{authority}/jwks"
                            });
                            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(discoveryJson, Encoding.UTF8, "application/json")
                            });
                        }

                        if (req.RequestUri.AbsoluteUri == $"{authority}/jwks")
                        {
                            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(trustedJwksJson, Encoding.UTF8, "application/json")
                            });
                        }

                        if (req.RequestUri.AbsoluteUri == $"{authority}/token")
                        {
                            string json = JsonSerializer.Serialize(new { id_token = idTokenFactory() });
                            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(json, Encoding.UTF8, "application/json")
                            });
                        }

                        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
                    });

                    using var httpClient = new HttpClient(handler);
                    var config = new ConfigurationBuilder().Build();
                    var options = Options.Create(new SiemServerOptions { StorageDirectory = dir });
                    var federation = new OidcFederationService(
                        httpClient,
                        provider,
                        options,
                        config,
                        NullLogger<OidcFederationService>.Instance,
                        clock);

                    await federation.UpdateConfigAsync(new UpdateExternalOidcConfigRequest
                    {
                        Enabled = true,
                        ProviderType = ExternalOidcProviderTypes.Okta,
                        Authority = authority,
                        ClientId = clientId
                    });

                    // Case A: Wrong nonce in validly-signed id_token -> MUST fail closed (401 invalid_id_token)
                    var redirect1 = await federation.CreateAuthorizationRedirectAsync(callbackUrl);
                    idTokenFactory = () => MintUpstreamIdToken(
                        trustedRsa,
                        trustedKid,
                        authority,
                        clientId,
                        "alice",
                        nonce: "tampered-wrong-nonce",
                        clock.GetUtcNow(),
                        TimeSpan.FromMinutes(10));

                    var badNonceResult = await federation.HandleCallbackAsync("code-1", redirect1.State, callbackUrl);
                    Assert.False(badNonceResult.Succeeded);
                    Assert.Equal(401, badNonceResult.StatusCode);
                    Assert.Equal("invalid_id_token", badNonceResult.Error);

                    // Case B: Forged signature (signed with rogue RSA key not in JWKS) -> MUST fail closed (401)
                    var redirect2 = await federation.CreateAuthorizationRedirectAsync(callbackUrl);
                    string validNonce2 = HttpUtility.ParseQueryString(new Uri(redirect2.AuthorizationUrl).Query)["nonce"]!;
                    idTokenFactory = () => MintUpstreamIdToken(
                        rogueRsa,
                        rogueKid,
                        authority,
                        clientId,
                        "alice",
                        nonce: validNonce2,
                        clock.GetUtcNow(),
                        TimeSpan.FromMinutes(10));

                    var badSigResult = await federation.HandleCallbackAsync("code-2", redirect2.State, callbackUrl);
                    Assert.False(badSigResult.Succeeded);
                    Assert.Equal(401, badSigResult.StatusCode);
                    Assert.Equal("invalid_id_token", badSigResult.Error);
                }
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 13. Controller Authorization Attribute Verification
    // =========================================================================

    [Fact]
    public void Oidc_Controllers_Should_Enforce_Required_Authorize_And_AllowAnonymous_Attributes()
    {
        Assert.NotNull(typeof(OAuth2OidcController).GetMethod(nameof(OAuth2OidcController.GetDiscovery))!.GetCustomAttribute<AllowAnonymousAttribute>());
        Assert.NotNull(typeof(OAuth2OidcController).GetMethod(nameof(OAuth2OidcController.GetJwks))!.GetCustomAttribute<AllowAnonymousAttribute>());
        Assert.NotNull(typeof(OAuth2OidcController).GetMethod(nameof(OAuth2OidcController.Authorize))!.GetCustomAttribute<AllowAnonymousAttribute>());
        Assert.NotNull(typeof(OAuth2OidcController).GetMethod(nameof(OAuth2OidcController.Token))!.GetCustomAttribute<AllowAnonymousAttribute>());
        Assert.NotNull(typeof(OAuth2OidcController).GetMethod(nameof(OAuth2OidcController.UserInfo))!.GetCustomAttribute<AuthorizeAttribute>());
        Assert.NotNull(typeof(OAuth2OidcController).GetMethod(nameof(OAuth2OidcController.Revoke))!.GetCustomAttribute<AllowAnonymousAttribute>());

        Assert.NotNull(typeof(OidcFederationController).GetMethod(nameof(OidcFederationController.GetProviders))!.GetCustomAttribute<AllowAnonymousAttribute>());
        Assert.Contains(
            typeof(OidcFederationController).GetMethod(nameof(OidcFederationController.GetConfig))!.GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == "oidc:manage");
        Assert.Contains(
            typeof(OidcFederationController).GetMethod(nameof(OidcFederationController.UpdateConfig))!.GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == "oidc:manage");
        Assert.Contains(
            typeof(OidcFederationController).GetMethod(nameof(OidcFederationController.TestDiscovery))!.GetCustomAttributes<AuthorizeAttribute>(),
            a => a.Policy == "oidc:manage");
        Assert.NotNull(typeof(OidcFederationController).GetMethod(nameof(OidcFederationController.Login))!.GetCustomAttribute<AllowAnonymousAttribute>());
        Assert.NotNull(typeof(OidcFederationController).GetMethod(nameof(OidcFederationController.Callback))!.GetCustomAttribute<AllowAnonymousAttribute>());
    }

    // =========================================================================
    // 14. GitHub OAuth 2.0 + Google/Microsoft UserInfo Enrichment & Browser Callback Redirect
    // =========================================================================

    [Fact]
    public async Task ExternalOAuth2_GitHub_Provider_Should_Authenticate_Via_UserInfo_And_Emails_And_Redirect_Browser()
    {
        string dir = CreateTempDir("oauth2_github");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero));
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                var handler = new StubUpstreamIdpHandler((req, _, _) =>
                {
                    if (req.RequestUri!.AbsoluteUri == "https://github.com/login/oauth/access_token")
                    {
                        string tokenJson = JsonSerializer.Serialize(new
                        {
                            access_token = "gho_valid_upstream_token",
                            token_type = "bearer",
                            scope = "read:user user:email"
                        });
                        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new StringContent(tokenJson, Encoding.UTF8, "application/json")
                        });
                    }

                    if (req.RequestUri.AbsoluteUri == "https://api.github.com/user")
                    {
                        Assert.Equal("gho_valid_upstream_token", req.Headers.Authorization?.Parameter);
                        string userJson = JsonSerializer.Serialize(new
                        {
                            id = 994411,
                            login = "dev.secops",
                            name = "Dev SecOps",
                            company = "TUM Cloud Team"
                        });
                        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new StringContent(userJson, Encoding.UTF8, "application/json")
                        });
                    }

                    if (req.RequestUri.AbsoluteUri == "https://api.github.com/user/emails")
                    {
                        string emailsJson = JsonSerializer.Serialize(new[]
                        {
                            new { email = "dev.secops@tum.local", primary = true, verified = true }
                        });
                        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new StringContent(emailsJson, Encoding.UTF8, "application/json")
                        });
                    }

                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
                });

                using var httpClient = new HttpClient(handler);
                var config = new ConfigurationBuilder().Build();
                var options = Options.Create(new SiemServerOptions { StorageDirectory = dir });
                var federation = new OidcFederationService(
                    httpClient,
                    provider,
                    options,
                    config,
                    NullLogger<OidcFederationService>.Instance,
                    clock);

                var updated = await federation.UpdateConfigAsync(new UpdateExternalOidcConfigRequest
                {
                    Enabled = true,
                    ProviderName = "GitHub Enterprise",
                    ProviderType = ExternalOidcProviderTypes.GitHub,
                    ClientId = "gh-client-id-123",
                    ClientSecret = "gh-secret-456",
                    DefaultRole = AdminUserRoles.SocAnalyst
                });

                Assert.Equal("https://github.com", updated.Authority);
                var testRes = await federation.TestDiscoveryAsync();
                Assert.True(testRes.Success);
                Assert.Equal(ExternalAuthProtocols.OAuth2, testRes.AuthProtocol);
                Assert.Equal("https://github.com/login/oauth/authorize", testRes.AuthorizationEndpoint);
                Assert.Equal("https://api.github.com/user", testRes.UserInfoEndpoint);

                string callbackUrl = "https://siem.tum.local/api/auth/oidc/callback";
                var redirect = await federation.CreateAuthorizationRedirectAsync(callbackUrl, "/radar");
                Assert.StartsWith("https://github.com/login/oauth/authorize?", redirect.AuthorizationUrl, StringComparison.Ordinal);

                // Exercise controller browser HTML Accept redirect (#access_token=... fragment)
                var controller = new OidcFederationController(federation)
                {
                    ControllerContext = new ControllerContext
                    {
                        HttpContext = new DefaultHttpContext()
                    }
                };
                controller.ControllerContext.HttpContext.Request.Scheme = "https";
                controller.ControllerContext.HttpContext.Request.Host = new HostString("siem.tum.local");
                controller.ControllerContext.HttpContext.Request.Headers.Accept = "text/html,application/xhtml+xml";

                var actionResult = await controller.Callback(code: "gh-auth-code-001", state: redirect.State);
                var redirectRes = Assert.IsType<RedirectResult>(actionResult);
                Assert.StartsWith("/radar#access_token=", redirectRes.Url, StringComparison.Ordinal);
                Assert.Contains("&token_type=Bearer&expires_in=", redirectRes.Url, StringComparison.Ordinal);

                // Extract issued access_token and verify identity claims mapped from GitHub + /user/emails
                string fragment = redirectRes.Url.Split('#')[1];
                var parsed = HttpUtility.ParseQueryString(fragment);
                string? localJwt = parsed["access_token"];
                Assert.False(string.IsNullOrWhiteSpace(localJwt));

                var principal = provider.ValidateAccessToken(localJwt!);
                Assert.NotNull(principal);
                Assert.Equal("dev.secops", principal!.Username);
                Assert.Equal("Dev SecOps", principal.FullName);
                Assert.Equal("TUM Cloud Team", principal.Department);
                Assert.Equal(AdminUserRoles.SocAnalyst, principal.Role);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task ExternalOidc_Microsoft_And_Google_Should_Enrich_Missing_UserInfo_Claims()
    {
        string dir = CreateTempDir("oidc_ms_google_enrich");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 12, 30, 0, TimeSpan.Zero));
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                var (idpRsa, idpKid, idpJwksJson) = CreateUpstreamRsaIdpKey();
                using (idpRsa)
                {
                    const string authority = "https://login.microsoftonline.com/common/v2.0";
                    const string clientId = "ms-entra-client-1";
                    const string callbackUrl = "https://siem.tum.local/api/auth/oidc/callback";
                    string? capturedNonce = null;

                    var handler = new StubUpstreamIdpHandler((req, _, _) =>
                    {
                        if (req.RequestUri!.AbsoluteUri == $"{authority}/.well-known/openid-configuration")
                        {
                            string discoveryJson = JsonSerializer.Serialize(new
                            {
                                issuer = authority,
                                authorization_endpoint = $"{authority}/oauth2/v2.0/authorize",
                                token_endpoint = $"{authority}/oauth2/v2.0/token",
                                jwks_uri = "https://login.microsoftonline.com/common/discovery/v2.0/keys"
                            });
                            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(discoveryJson, Encoding.UTF8, "application/json")
                            });
                        }

                        if (req.RequestUri.AbsoluteUri == "https://login.microsoftonline.com/common/discovery/v2.0/keys")
                        {
                            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(idpJwksJson, Encoding.UTF8, "application/json")
                            });
                        }

                        if (req.RequestUri.AbsoluteUri == $"{authority}/oauth2/v2.0/token")
                        {
                            // Sparse id_token without email/name -> must enrich from Microsoft Graph /v1.0/me
                            string idToken = MintUpstreamIdToken(
                                idpRsa,
                                idpKid,
                                authority,
                                clientId,
                                "ms-oid-777",
                                capturedNonce!,
                                clock.GetUtcNow(),
                                TimeSpan.FromMinutes(10));

                            string tokenJson = JsonSerializer.Serialize(new
                            {
                                access_token = "ms-graph-access-token",
                                id_token = idToken
                            });
                            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(tokenJson, Encoding.UTF8, "application/json")
                            });
                        }

                        if (req.RequestUri.AbsoluteUri == "https://graph.microsoft.com/v1.0/me")
                        {
                            Assert.Equal("ms-graph-access-token", req.Headers.Authorization?.Parameter);
                            string graphJson = JsonSerializer.Serialize(new
                            {
                                id = "ms-oid-777",
                                displayName = "Niran Entra",
                                mail = "niran@tum.ac.th",
                                department = "Cyber Defense",
                                userPrincipalName = "niran@tum.ac.th"
                            });
                            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(graphJson, Encoding.UTF8, "application/json")
                            });
                        }

                        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
                    });

                    using var httpClient = new HttpClient(handler);
                    var federation = new OidcFederationService(
                        httpClient,
                        provider,
                        Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                        new ConfigurationBuilder().Build(),
                        NullLogger<OidcFederationService>.Instance,
                        clock);

                    await federation.UpdateConfigAsync(new UpdateExternalOidcConfigRequest
                    {
                        Enabled = true,
                        ProviderName = "Microsoft Entra ID",
                        ProviderType = ExternalOidcProviderTypes.EntraId,
                        Authority = authority,
                        ClientId = clientId,
                        DefaultRole = AdminUserRoles.ComplianceAuditor
                    });

                    var redirect = await federation.CreateAuthorizationRedirectAsync(callbackUrl);
                    capturedNonce = HttpUtility.ParseQueryString(new Uri(redirect.AuthorizationUrl).Query)["nonce"];

                    var callback = await federation.HandleCallbackAsync("ms-code-1", redirect.State, callbackUrl);
                    Assert.True(callback.Succeeded);
                    Assert.NotNull(callback.User);
                    Assert.Equal("niran@tum.ac.th", callback.User!.Username);
                    Assert.Equal("Niran Entra", callback.User.FullName);
                    Assert.Equal("Cyber Defense", callback.User.Department);
                    Assert.Equal(AdminUserRoles.ComplianceAuditor, callback.User.Role);
                }
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void RefreshToken_Should_Preserve_Department_Reject_Deleted_Local_User_And_Isolate_Federated_Identity()
    {
        string dir = CreateTempDir("oidc_refresh_binding");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero));
            var (auth, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                auth.CreateUser(new CreateUserRequest
                {
                    Username = "local.secops",
                    Password = "LocalSecOps!2026",
                    FullName = "Local SecOps",
                    Role = AdminUserRoles.SocAnalyst,
                    Department = "Incident Response"
                }, "admin");

                // 1. Local user refresh preserves Department
                var (verifier, challenge) = CreatePkceS256Pair();
                var authRes = provider.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
                {
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    ResponseType = "code",
                    CodeChallenge = challenge,
                    CodeChallengeMethod = "S256",
                    Username = "local.secops",
                    Password = "LocalSecOps!2026"
                }, TestIssuer);
                Assert.True(authRes.Succeeded);

                var tokenRes = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "authorization_code",
                    Code = authRes.Value!.Code,
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    CodeVerifier = verifier
                }, TestIssuer);
                Assert.True(tokenRes.Succeeded);

                var refreshedLocal = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "refresh_token",
                    RefreshToken = tokenRes.Value!.RefreshToken,
                    ClientId = OidcProviderService.DefaultClientId
                }, TestIssuer);
                Assert.True(refreshedLocal.Succeeded);
                Assert.NotNull(refreshedLocal.Value?.User);
                Assert.Equal("Incident Response", refreshedLocal.Value!.User!.Department);

                // 2. Deleted local user refresh MUST fail closed
                Assert.True(auth.DeleteUser("local.secops", "admin").Deleted);
                var deletedLocalRefresh = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "refresh_token",
                    RefreshToken = refreshedLocal.Value!.RefreshToken,
                    ClientId = OidcProviderService.DefaultClientId
                }, TestIssuer);
                Assert.False(deletedLocalRefresh.Succeeded);
                Assert.Equal("invalid_grant", deletedLocalRefresh.Error);

                // 3. Federated session sharing a local username must NOT inherit local permissions
                var fedTokens = provider.IssueTokensForFederatedUser(new OidcUserIdentity
                {
                    Username = "admin",
                    FullName = "Federated Auditor",
                    Role = AdminUserRoles.ComplianceAuditor,
                    Department = "External Audit",
                    ExternalProvider = "Keycloak",
                    ExternalSubject = "ext-sub-999"
                }, TestIssuer);

                var fedRefresh = provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "refresh_token",
                    RefreshToken = fedTokens.RefreshToken,
                    ClientId = OidcProviderService.DefaultClientId
                }, TestIssuer);
                Assert.True(fedRefresh.Succeeded);
                Assert.NotNull(fedRefresh.Value?.User);
                Assert.Equal(AdminUserRoles.ComplianceAuditor, fedRefresh.Value!.User!.Role);
                Assert.Equal("External Audit", fedRefresh.Value.User.Department);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void ValidateAccessToken_Should_Enforce_Issuer_Audience_And_Persist_Revocations()
    {
        string dir = CreateTempDir("oidc_revocation");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 14, 0, 0, TimeSpan.Zero));
            var extra = new Dictionary<string, string?> { ["Oidc:Issuer"] = TestIssuer };
            var (auth, _) = CreateProvider(dir, clock, extra);

            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Siem:StorageDirectory"] = dir,
                    ["Oidc:Issuer"] = TestIssuer
                })
                .Build();

            string validToken;
            string foreignIssuerJwt;
            string wrongAudienceJwt;

            using (var provider1 = new OidcProviderService(auth, config, timeProvider: clock))
            {
                var (verifier, challenge) = CreatePkceS256Pair();
                var authRes = provider1.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
                {
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    ResponseType = "code",
                    CodeChallenge = challenge,
                    CodeChallengeMethod = "S256",
                    Username = "admin",
                    Password = "AdminOidcPassword!2026"
                }, TestIssuer);
                Assert.True(authRes.Succeeded);

                var tokenRes = provider1.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "authorization_code",
                    Code = authRes.Value!.Code,
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    CodeVerifier = verifier
                }, TestIssuer);
                Assert.True(tokenRes.Succeeded);
                validToken = tokenRes.Value!.AccessToken;
                // The fixtures below differ from the valid token only in the field under test (issuer or audience).
                string validAid = new JwtSecurityTokenHandler().ReadJwtToken(validToken).Claims.First(c => c.Type == "aid").Value;

                var pemPath = Path.Combine(dir, "oidc_signing_key.pem");
                using var rsa = RSA.Create();
                rsa.ImportFromPem(File.ReadAllText(pemPath));
                var creds = new SigningCredentials(new RsaSecurityKey(rsa), SecurityAlgorithms.RsaSha256);
                var jwtHandler = new JwtSecurityTokenHandler();

                foreignIssuerJwt = jwtHandler.WriteToken(jwtHandler.CreateToken(new SecurityTokenDescriptor
                {
                    Issuer = "https://attacker.evil.example",
                    Audience = OidcProviderService.DefaultClientId,
                    NotBefore = clock.GetUtcNow().UtcDateTime,
                    Expires = clock.GetUtcNow().AddMinutes(10).UtcDateTime,
                    Subject = new ClaimsIdentity(new[]
                    {
                        new Claim(JwtRegisteredClaimNames.Sub, "admin"),
                        new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
                        new Claim("token_use", "access"),
                        new Claim("auth_source", "local"),
                        new Claim("aid", validAid),
                        new Claim("preferred_username", "admin")
                    }),
                    SigningCredentials = creds
                }));

                wrongAudienceJwt = jwtHandler.WriteToken(jwtHandler.CreateToken(new SecurityTokenDescriptor
                {
                    Issuer = TestIssuer,
                    Audience = "untrusted-client",
                    NotBefore = clock.GetUtcNow().UtcDateTime,
                    Expires = clock.GetUtcNow().AddMinutes(10).UtcDateTime,
                    Subject = new ClaimsIdentity(new[]
                    {
                        new Claim(JwtRegisteredClaimNames.Sub, "admin"),
                        new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
                        new Claim("token_use", "access"),
                        new Claim("auth_source", "local"),
                        new Claim("aid", validAid),
                        new Claim("preferred_username", "admin")
                    }),
                    SigningCredentials = creds
                }));

                // Control: the same claims with the right issuer and audience are accepted, so the two rejections
                // above come from issuer and audience validation alone.
                string controlJwt = jwtHandler.WriteToken(jwtHandler.CreateToken(new SecurityTokenDescriptor
                {
                    Issuer = TestIssuer,
                    Audience = OidcProviderService.DefaultClientId,
                    NotBefore = clock.GetUtcNow().UtcDateTime,
                    Expires = clock.GetUtcNow().AddMinutes(10).UtcDateTime,
                    Subject = new ClaimsIdentity(new[]
                    {
                        new Claim(JwtRegisteredClaimNames.Sub, "admin"),
                        new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
                        new Claim("token_use", "access"),
                        new Claim("auth_source", "local"),
                        new Claim("aid", validAid),
                        new Claim("preferred_username", "admin")
                    }),
                    SigningCredentials = creds
                }));
                Assert.NotNull(provider1.ValidateAccessToken(controlJwt));

                string missingAuthSourceJwt = jwtHandler.WriteToken(jwtHandler.CreateToken(new SecurityTokenDescriptor
                {
                    Issuer = TestIssuer,
                    Audience = OidcProviderService.DefaultClientId,
                    NotBefore = clock.GetUtcNow().UtcDateTime,
                    Expires = clock.GetUtcNow().AddMinutes(10).UtcDateTime,
                    Subject = new ClaimsIdentity(new[]
                    {
                        new Claim(JwtRegisteredClaimNames.Sub, "admin"),
                        new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
                        new Claim("token_use", "access"),
                        new Claim("preferred_username", "admin")
                    }),
                    SigningCredentials = creds
                }));

                var validated = provider1.ValidateAccessToken(validToken);
                Assert.NotNull(validated);
                Assert.True(validated!.IsLocalAccount);
                Assert.Null(provider1.ValidateAccessToken(foreignIssuerJwt));
                Assert.Null(provider1.ValidateAccessToken(wrongAudienceJwt));
                Assert.Null(provider1.ValidateAccessToken(missingAuthSourceJwt));
                Assert.True(provider1.RevokeToken(validToken));
            }

            // Revoked JTI remains rejected after OidcProviderService restart
            using (var provider2 = new OidcProviderService(auth, config, timeProvider: clock))
            {
                Assert.Null(provider2.ValidateAccessToken(validToken));
            }

            // Corrupted revocation file fails closed on ValidateAccessToken
            File.WriteAllText(Path.Combine(dir, "oidc_revoked_jtis.json"), "{corrupt-json");
            using (var provider3 = new OidcProviderService(auth, config, timeProvider: clock))
            {
                Assert.Null(provider3.ValidateAccessToken(validToken));
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // Revocation / issuer persistence: retryable failures, fail-closed reads, shared storage across replicas
    // =========================================================================

    private static OAuth2TokenResponse IssueTokens(
        OidcProviderService provider, string issuer, string username = "admin", string password = "AdminOidcPassword!2026")
    {
        var (verifier, challenge) = CreatePkceS256Pair();
        var auth = provider.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
        {
            ClientId = OidcProviderService.DefaultClientId,
            RedirectUri = AllowedRedirectUri,
            ResponseType = "code",
            CodeChallenge = challenge,
            CodeChallengeMethod = "S256",
            Username = username,
            Password = password
        }, issuer);
        Assert.True(auth.Succeeded);

        var tokens = provider.ExchangeToken(new OAuth2TokenRequest
        {
            GrantType = "authorization_code",
            Code = auth.Value!.Code,
            ClientId = OidcProviderService.DefaultClientId,
            RedirectUri = AllowedRedirectUri,
            CodeVerifier = verifier
        }, issuer);
        Assert.True(tokens.Succeeded);
        return tokens.Value!;
    }

    [Fact]
    public void Discovery_Advertises_The_Configured_Issuer_That_Tokens_Are_Signed_With()
    {
        string dir = CreateTempDir("oidc_discovery_issuer");
        try
        {
            var (_, provider) = CreateProvider(dir, extraConfig: new() { ["Oidc:Issuer"] = TestIssuer });
            using (provider)
            {
                // The request arrives through a proxy under an internal scheme/host.
                var discovery = provider.GetDiscoveryDocument("http://siem-internal:5200");
                var tokens = IssueTokens(provider, "http://siem-internal:5200");

                Assert.Equal(TestIssuer, discovery.Issuer);
                Assert.Equal(TestIssuer, new JwtSecurityTokenHandler().ReadJwtToken(tokens.IdToken).Issuer);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task Failed_Revocation_Write_Is_Retryable_Keeps_The_Token_Rejected_And_Persists_On_Retry()
    {
        string dir = CreateTempDir("oidc_revoke_retry");
        string revokedPath = Path.Combine(dir, "oidc_revoked_jtis.json");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            OAuth2TokenResponse tokens;
            OAuth2TokenResponse family;
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                tokens = IssueTokens(provider, TestIssuer);
                Directory.CreateDirectory(revokedPath);   // storage now fails reads and writes at that path

                Assert.Throws<OidcRevocationStorageException>(() => provider.RevokeToken(tokens.AccessToken));
                Assert.Null(provider.ValidateAccessToken(tokens.AccessToken));   // still rejected in this process

                // The RFC 7009 endpoint reports the storage failure as retryable instead of 200.
                var ctrl = CreateOidcController(provider);
                ctrl.HttpContext.Request.ContentType = "application/x-www-form-urlencoded";
                ctrl.HttpContext.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes($"token={Uri.EscapeDataString(tokens.AccessToken)}"));
                var res = Assert.IsType<ObjectResult>(await ctrl.Revoke(CancellationToken.None));
                Assert.Equal(StatusCodes.Status503ServiceUnavailable, res.StatusCode);

                Directory.Delete(revokedPath);
                Assert.True(provider.RevokeToken(tokens.AccessToken));

                // A refresh-token (family) revocation, started with no other revocation pending, so its own failed
                // write is what the retry persists. The stored list is set aside while storage is broken.
                family = IssueTokens(provider, TestIssuer);
                File.Move(revokedPath, revokedPath + ".bak");
                Directory.CreateDirectory(revokedPath);
                Assert.Throws<OidcRevocationStorageException>(() => provider.RevokeToken(family.RefreshToken));
                Directory.Delete(revokedPath);
                File.Move(revokedPath + ".bak", revokedPath);
                Assert.True(provider.RevokeToken(family.RefreshToken));
            }

            var (_, restarted) = CreateProvider(dir, clock);
            using (restarted)
            {
                Assert.Null(restarted.ValidateAccessToken(tokens.AccessToken));
                Assert.Null(restarted.ValidateAccessToken(family.AccessToken));   // the family's access token too
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void A_Directory_At_The_Revocation_Path_Fails_Closed_For_An_Otherwise_Valid_Token()
    {
        string dir = CreateTempDir("oidc_revoke_dirpath");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            string token;
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                token = IssueTokens(provider, TestIssuer).AccessToken;
            }

            var (_, normal) = CreateProvider(dir, clock);
            using (normal)
            {
                Assert.NotNull(normal.ValidateAccessToken(token));   // accepted after a normal restart
            }

            Directory.CreateDirectory(Path.Combine(dir, "oidc_revoked_jtis.json"));
            var (_, quarantined) = CreateProvider(dir, clock);
            using (quarantined)
            {
                Assert.Null(quarantined.ValidateAccessToken(token));
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void A_Revocation_After_A_Corrupt_Load_Neither_Overwrites_The_File_Nor_Lifts_The_Quarantine()
    {
        string dir = CreateTempDir("oidc_revoke_corrupt");
        string revokedPath = Path.Combine(dir, "oidc_revoked_jtis.json");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            OAuth2TokenResponse first, second;
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                first = IssueTokens(provider, TestIssuer);
                second = IssueTokens(provider, TestIssuer);
            }

            File.WriteAllText(revokedPath, "{corrupt-json");
            var (_, quarantined) = CreateProvider(dir, clock);
            using (quarantined)
            {
                Assert.Throws<OidcRevocationStorageException>(() => quarantined.RevokeToken(second.AccessToken));
                Assert.Equal("{corrupt-json", File.ReadAllText(revokedPath));
                Assert.Null(quarantined.ValidateAccessToken(first.AccessToken));
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void Replicas_Sharing_Storage_Keep_Each_Others_Revocations_And_See_Them_Live()
    {
        string dir = CreateTempDir("oidc_revoke_replicas");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            var extra = new Dictionary<string, string?> { ["Oidc:Issuer"] = TestIssuer };
            var (_, a) = CreateProvider(dir, clock, extra);
            var (_, b) = CreateProvider(dir, clock, extra);   // both start from an empty revocation file
            using (a)
            using (b)
            {
                var tokenA = IssueTokens(a, TestIssuer).AccessToken;
                var tokenB = IssueTokens(b, TestIssuer).AccessToken;

                Assert.True(a.RevokeToken(tokenA));
                Assert.Null(b.ValidateAccessToken(tokenA));   // B picks up A's revocation without a restart
                Assert.True(b.RevokeToken(tokenB));           // and B's write keeps A's entry

                var (_, restarted) = CreateProvider(dir, clock, extra);
                using (restarted)
                {
                    Assert.Null(restarted.ValidateAccessToken(tokenA));
                    Assert.Null(restarted.ValidateAccessToken(tokenB));
                }
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void Replicas_Without_A_Configured_Issuer_Share_And_Preserve_Each_Others_Issuers()
    {
        string dir = CreateTempDir("oidc_issuer_replicas");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            var (_, a) = CreateProvider(dir, clock);
            var (_, b) = CreateProvider(dir, clock);
            using (a)
            using (b)
            {
                var tokenA = IssueTokens(a, "https://a.siem.example").AccessToken;
                Assert.NotNull(b.ValidateAccessToken(tokenA));   // B never issued for A's issuer: reloaded from disk

                var tokenB = IssueTokens(b, "https://b.siem.example").AccessToken;

                var (_, restarted) = CreateProvider(dir, clock);
                using (restarted)
                {
                    Assert.NotNull(restarted.ValidateAccessToken(tokenA));   // B's write did not drop A's issuer
                    Assert.NotNull(restarted.ValidateAccessToken(tokenB));
                }
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    private static async Task<AuthenticateResult> AuthenticateBearerAsync(IAuthService auth, IOidcProviderService provider, string token)
    {
        var options = new OptionsMonitor<AuthenticationSchemeOptions>(
            new OptionsFactory<AuthenticationSchemeOptions>(
                Array.Empty<IConfigureOptions<AuthenticationSchemeOptions>>(),
                Array.Empty<IPostConfigureOptions<AuthenticationSchemeOptions>>()),
            Array.Empty<IOptionsChangeTokenSource<AuthenticationSchemeOptions>>(),
            new OptionsCache<AuthenticationSchemeOptions>());
        var handler = new BearerTokenAuthenticationHandler(options, NullLoggerFactory.Instance, System.Text.Encodings.Web.UrlEncoder.Default, auth, provider);
        var ctx = new DefaultHttpContext();
        ctx.Request.Headers.Authorization = $"Bearer {token}";
        await handler.InitializeAsync(
            new AuthenticationScheme(BearerAuthenticationDefaults.AuthenticationScheme, null, typeof(BearerTokenAuthenticationHandler)), ctx);
        return await handler.AuthenticateAsync();
    }

    [Fact]
    public async Task Tokens_Of_A_Deleted_Account_Do_Not_Authenticate_A_Recreated_Account_With_The_Same_Username()
    {
        string dir = CreateTempDir("oidc_recreated_user");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            var (auth, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                var bob = new CreateUserRequest { Username = "bob", Password = "BobOidcPassword!2026", Role = AdminUserRoles.SocAnalyst };
                Assert.Null(auth.CreateUser(bob, "admin").Error);
                string legacyToken = auth.Authenticate(new LoginRequest { Username = "bob", Password = bob.Password })!.Token;
                var oidc = IssueTokens(provider, TestIssuer, "bob", bob.Password);

                // An authorization code issued to the old account, redeemed after the replacement exists.
                var (verifier, challenge) = CreatePkceS256Pair();
                var pendingCode = provider.AuthorizeWithCredentials(new OAuth2AuthorizeRequest
                {
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    ResponseType = "code",
                    CodeChallenge = challenge,
                    CodeChallengeMethod = "S256",
                    Username = "bob",
                    Password = bob.Password
                }, TestIssuer).Value!.Code;

                Assert.True((await AuthenticateBearerAsync(auth, provider, oidc.AccessToken)).Succeeded);

                // Delete and recreate inside the same second: timestamps at token precision would compare equal.
                Assert.Null(auth.DeleteUser("bob", "admin").Error);
                clock.Advance(TimeSpan.FromMilliseconds(1));
                Assert.Null(auth.CreateUser(bob, "admin").Error);

                Assert.Null(auth.ValidateToken(legacyToken));
                Assert.False((await AuthenticateBearerAsync(auth, provider, oidc.AccessToken)).Succeeded);
                Assert.False((await AuthenticateBearerAsync(auth, provider, legacyToken)).Succeeded);
                Assert.False(provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "refresh_token",
                    RefreshToken = oidc.RefreshToken,
                    ClientId = OidcProviderService.DefaultClientId
                }, TestIssuer).Succeeded);
                Assert.False(provider.ExchangeToken(new OAuth2TokenRequest
                {
                    GrantType = "authorization_code",
                    Code = pendingCode,
                    ClientId = OidcProviderService.DefaultClientId,
                    RedirectUri = AllowedRedirectUri,
                    CodeVerifier = verifier
                }, TestIssuer).Succeeded);

                // The recreated account's own sessions authenticate.
                string newLegacy = auth.Authenticate(new LoginRequest { Username = "bob", Password = bob.Password })!.Token;
                Assert.True((await AuthenticateBearerAsync(auth, provider, newLegacy)).Succeeded);
                Assert.True((await AuthenticateBearerAsync(auth, provider, IssueTokens(provider, TestIssuer, "bob", bob.Password).AccessToken)).Succeeded);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void An_Unwritten_Revocation_Is_Persisted_By_A_Later_Retry_Or_In_The_Background()
    {
        string dir = CreateTempDir("oidc_pending_revocation");
        string revokedPath = Path.Combine(dir, "oidc_revoked_jtis.json");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            OAuth2TokenResponse viaRetry, viaBackground;
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                viaRetry = IssueTokens(provider, TestIssuer);
                viaBackground = IssueTokens(provider, TestIssuer);

                Directory.CreateDirectory(revokedPath);
                Assert.Throws<OidcRevocationStorageException>(() => provider.RevokeToken(viaRetry.RefreshToken));
                Directory.Delete(revokedPath);

                // A retry that no longer finds the refresh token (e.g. it expired meanwhile) still persists first.
                Assert.False(provider.RevokeToken("not-a-known-token"));
                Assert.True(File.Exists(revokedPath));

                File.Delete(revokedPath);   // the next write rewrites everything still held in memory
                Directory.CreateDirectory(revokedPath);
                Assert.Throws<OidcRevocationStorageException>(() => provider.RevokeToken(viaBackground.AccessToken));
                Directory.Delete(revokedPath);

                // No client retry and no request at all: the background timer writes it.
                Assert.False(File.Exists(revokedPath));
                clock.Advance(TimeSpan.FromSeconds(6));
                Assert.True(File.Exists(revokedPath));
                Assert.Null(provider.ValidateAccessToken(viaBackground.AccessToken));
            }

            var (_, restarted) = CreateProvider(dir, clock);
            using (restarted)
            {
                Assert.Null(restarted.ValidateAccessToken(viaRetry.AccessToken));
                Assert.Null(restarted.ValidateAccessToken(viaBackground.AccessToken));
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void A_Running_Provider_Quarantines_On_An_Unreadable_Revocation_Path_And_Recovers_From_A_Clean_Read()
    {
        string dir = CreateTempDir("oidc_live_quarantine");
        string revokedPath = Path.Combine(dir, "oidc_revoked_jtis.json");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
            var (_, provider) = CreateProvider(dir, clock);
            using (provider)
            {
                string token = IssueTokens(provider, TestIssuer).AccessToken;
                Assert.NotNull(provider.ValidateAccessToken(token));   // started with no revocation file

                Directory.CreateDirectory(revokedPath);                 // a directory appears while running
                Assert.Null(provider.ValidateAccessToken(token));
                Directory.Delete(revokedPath);
                Assert.Null(provider.ValidateAccessToken(token));       // gone is not recovered: still quarantined


                File.WriteAllText(revokedPath, "{corrupt-json");
                Assert.Null(provider.ValidateAccessToken(token));
                Assert.Null(provider.ValidateAccessToken(token));       // a failed read is retried, not cached

                File.WriteAllText(revokedPath, "{}");                   // a clean list lifts the quarantine
                Assert.NotNull(provider.ValidateAccessToken(token));
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Theory]
    [InlineData("siem.example.com")]
    [InlineData("ftp://siem.example.com")]
    [InlineData("https://user:pw@siem.example.com")]
    public void A_Malformed_Configured_Issuer_Fails_At_Startup(string issuer)
    {
        string dir = CreateTempDir("oidc_bad_issuer");
        try
        {
            var ex = Assert.Throws<InvalidOperationException>(() => CreateProvider(dir, extraConfig: new() { ["Oidc:Issuer"] = issuer }));
            Assert.Contains("Oidc:Issuer", ex.Message, StringComparison.Ordinal);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void The_Oidc_Token_Profile_Carries_The_Local_Account_Id_Of_The_Access_Token()
    {
        string dir = CreateTempDir("oidc_profile_aid");
        try
        {
            var (_, provider) = CreateProvider(dir);
            using (provider)
            {
                var tokens = IssueTokens(provider, TestIssuer);
                string aid = new JwtSecurityTokenHandler().ReadJwtToken(tokens.AccessToken).Claims.First(c => c.Type == "aid").Value;
                Assert.False(string.IsNullOrEmpty(aid));
                Assert.Equal(aid, tokens.User!.AccountId);
            }
        }
        finally
        {
            CleanupDir(dir);
        }
    }
}
