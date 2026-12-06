// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Tum.Siem.Server.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Tum.Siem.Server.Extensions;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Identity;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Standards-compliant OAuth 2.0 (RFC 6749, RFC 7636 PKCE S256, RFC 7009 Revocation)
/// and OpenID Connect Core 1.0 (Discovery, RS256 JWKS, ID Token, UserInfo) endpoints.
/// </summary>
[ApiController]
[Produces("application/json")]
public sealed class OAuth2OidcController : ControllerBase
{
    private static readonly JsonSerializerOptions RequestJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly IOidcProviderService _oidcProvider;

    public OAuth2OidcController(IOidcProviderService oidcProvider)
    {
        _oidcProvider = oidcProvider ?? throw new ArgumentNullException(nameof(oidcProvider));
    }

    /// <summary>
    /// OpenID Connect Discovery 1.0 metadata document.
    /// </summary>
    [AllowAnonymous]
    [HttpGet("/.well-known/openid-configuration")]
    [ProducesResponseType(typeof(OidcDiscoveryDocument), StatusCodes.Status200OK)]
    public IActionResult GetDiscovery()
    {
        string issuer = ResolveIssuerBaseUrl();
        return Ok(_oidcProvider.GetDiscoveryDocument(issuer));
    }

    /// <summary>
    /// RFC 7517 public JSON Web Key Set (RS256) for independent JWT signature verification.
    /// </summary>
    [AllowAnonymous]
    [HttpGet("/.well-known/jwks.json")]
    [ProducesResponseType(typeof(JsonWebKeySetDocument), StatusCodes.Status200OK)]
    public IActionResult GetJwks()
    {
        return Ok(_oidcProvider.GetJwks());
    }

    /// <summary>
    /// OAuth 2.0 Authorization Code + mandatory PKCE S256 issuance endpoint.
    /// </summary>
    [AllowAnonymous]
    [EnableRateLimiting(ServiceCollectionExtensions.AuthRateLimitPolicyName)]
    [HttpPost("/oauth2/authorize")]
    [ProducesResponseType(typeof(OAuth2AuthorizeResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(OAuth2ErrorResponse), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(OAuth2ErrorResponse), StatusCodes.Status401Unauthorized)]
    public IActionResult Authorize([FromBody] OAuth2AuthorizeRequest? request)
    {
        SetNoStoreHeaders();
        var effectiveRequest = request ?? new OAuth2AuthorizeRequest();
        var result = _oidcProvider.AuthorizeWithCredentials(effectiveRequest, ResolveIssuerBaseUrl());
        if (!result.Succeeded)
        {
            return StatusCode(result.StatusCode, new OAuth2ErrorResponse
            {
                Error = result.Error ?? "invalid_request",
                ErrorDescription = result.ErrorDescription ?? "Authorization failed."
            });
        }

        return Ok(result.Value);
    }

    /// <summary>
    /// RFC 6749 OAuth 2.0 Token endpoint supporting both application/x-www-form-urlencoded
    /// and application/json payloads for authorization_code (PKCE S256) and refresh_token grants.
    /// </summary>
    [AllowAnonymous]
    [EnableRateLimiting(ServiceCollectionExtensions.AuthRateLimitPolicyName)]
    [HttpPost("/oauth2/token")]
    [Consumes("application/x-www-form-urlencoded", "application/json")]
    [ProducesResponseType(typeof(OAuth2TokenResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(OAuth2ErrorResponse), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> Token(
        CancellationToken cancellationToken = default,
        [FromHeader(Name = "Authorization")] string? authorizationHeader = null)
    {
        SetNoStoreHeaders();

        OAuth2TokenRequest? tokenRequest = await ReadTokenRequestAsync(authorizationHeader, cancellationToken).ConfigureAwait(false);
        if (tokenRequest == null)
        {
            return BadRequest(new OAuth2ErrorResponse
            {
                Error = "invalid_request",
                ErrorDescription = "Token request payload must be valid application/x-www-form-urlencoded or application/json."
            });
        }

        var result = _oidcProvider.ExchangeToken(tokenRequest, ResolveIssuerBaseUrl());
        if (!result.Succeeded)
        {
            return StatusCode(result.StatusCode, new OAuth2ErrorResponse
            {
                Error = result.Error ?? "invalid_grant",
                ErrorDescription = result.ErrorDescription ?? "Token exchange failed."
            });
        }

        return Ok(result.Value);
    }

    /// <summary>
    /// OpenID Connect Core 1.0 UserInfo endpoint returning identity claims for the active Bearer token.
    /// </summary>
    [Authorize]
    [HttpGet("/oauth2/userinfo")]
    [ProducesResponseType(typeof(OidcUserInfoResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(OAuth2ErrorResponse), StatusCodes.Status401Unauthorized)]
    public IActionResult UserInfo()
    {
        SetNoStoreHeaders();

        string? authHeader = Request?.Headers.TryGetValue("Authorization", out var authValues) == true
            ? authValues.FirstOrDefault()
            : null;
        OidcTokenPrincipal? principal = _oidcProvider.ValidateAccessToken(authHeader);

        if (principal == null && User?.Identity?.IsAuthenticated == true)
        {
            string username = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.Identity.Name ?? string.Empty;
            string role = User.FindFirstValue(ClaimTypes.Role) ?? string.Empty;
            if (!string.IsNullOrWhiteSpace(username))
            {
                principal = new OidcTokenPrincipal
                {
                    Subject = username,
                    Username = username,
                    FullName = User.FindFirstValue("full_name") ?? User.FindFirstValue("name") ?? username,
                    Role = role,
                    Department = User.FindFirstValue("department") ?? string.Empty,
                    Permissions = OidcProviderService.ResolvePermissionsForRole(role)
                };
            }
        }

        if (principal == null)
        {
            return Unauthorized(new OAuth2ErrorResponse
            {
                Error = "invalid_token",
                ErrorDescription = "A valid, non-revoked Bearer access token is required."
            });
        }

        return Ok(_oidcProvider.GetUserInfo(principal));
    }

    /// <summary>
    /// RFC 7009 OAuth 2.0 Token Revocation endpoint supporting both form-urlencoded and JSON payloads.
    /// </summary>
    [AllowAnonymous]
    [EnableRateLimiting(ServiceCollectionExtensions.AuthRateLimitPolicyName)]
    [HttpPost("/oauth2/revoke")]
    [Consumes("application/x-www-form-urlencoded", "application/json")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(OAuth2ErrorResponse), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(OAuth2ErrorResponse), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> Revoke(CancellationToken cancellationToken)
    {
        SetNoStoreHeaders();

        OAuth2RevokeRequest? revokeRequest = await ReadRevokeRequestAsync(cancellationToken).ConfigureAwait(false);
        if (revokeRequest == null || string.IsNullOrWhiteSpace(revokeRequest.Token))
        {
            return BadRequest(new OAuth2ErrorResponse
            {
                Error = "invalid_request",
                ErrorDescription = "The token parameter is required."
            });
        }

        try
        {
            bool revoked = _oidcProvider.RevokeToken(revokeRequest.Token);
            return Ok(new { revoked });
        }
        catch (OidcRevocationStorageException ex)
        {
            // RFC 7009 clients ignore the body of a 200: only a 503 tells them the token is still live and to retry.
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new OAuth2ErrorResponse
            {
                Error = "temporarily_unavailable",
                ErrorDescription = ex.Message
            });
        }
    }

    private async Task<OAuth2TokenRequest?> ReadTokenRequestAsync(string? authorizationHeader, CancellationToken cancellationToken)
    {
        (string? basicClientId, string? basicClientSecret) = TryParseBasicAuthHeader(authorizationHeader);

        if (Request.HasFormContentType)
        {
            IFormCollection form = await Request.ReadFormAsync(cancellationToken).ConfigureAwait(false);

            return new OAuth2TokenRequest
            {
                GrantType = form["grant_type"].FirstOrDefault() ?? string.Empty,
                Code = form["code"].FirstOrDefault(),
                RedirectUri = form["redirect_uri"].FirstOrDefault(),
                ClientId = form["client_id"].FirstOrDefault() ?? basicClientId,
                ClientSecret = form["client_secret"].FirstOrDefault() ?? basicClientSecret,
                CodeVerifier = form["code_verifier"].FirstOrDefault(),
                RefreshToken = form["refresh_token"].FirstOrDefault(),
                Scope = form["scope"].FirstOrDefault()
            };
        }

        try
        {
            var jsonRequest = await ServerAotJson.DeserializeAsync<OAuth2TokenRequest>(
                Request.Body,
                RequestJsonOptions,
                cancellationToken).ConfigureAwait(false);
            if (jsonRequest != null && string.IsNullOrWhiteSpace(jsonRequest.ClientId) && basicClientId != null)
            {
                return new OAuth2TokenRequest
                {
                    GrantType = jsonRequest.GrantType,
                    Code = jsonRequest.Code,
                    RedirectUri = jsonRequest.RedirectUri,
                    ClientId = basicClientId,
                    ClientSecret = jsonRequest.ClientSecret ?? basicClientSecret,
                    CodeVerifier = jsonRequest.CodeVerifier,
                    RefreshToken = jsonRequest.RefreshToken,
                    Scope = jsonRequest.Scope
                };
            }
            return jsonRequest;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private async Task<OAuth2RevokeRequest?> ReadRevokeRequestAsync(CancellationToken cancellationToken)
    {
        if (Request.HasFormContentType)
        {
            IFormCollection form = await Request.ReadFormAsync(cancellationToken).ConfigureAwait(false);
            return new OAuth2RevokeRequest
            {
                Token = form["token"].FirstOrDefault() ?? string.Empty,
                TokenTypeHint = form["token_type_hint"].FirstOrDefault()
            };
        }

        try
        {
            return await ServerAotJson.DeserializeAsync<OAuth2RevokeRequest>(
                Request.Body,
                RequestJsonOptions,
                cancellationToken).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static (string? ClientId, string? ClientSecret) TryParseBasicAuthHeader(string? auth)
    {
        if (string.IsNullOrWhiteSpace(auth) || !auth.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            return (null, null);
        }

        try
        {
            string decoded = Encoding.UTF8.GetString(Convert.FromBase64String(auth.Substring(6).Trim()));
            int sep = decoded.IndexOf(':');
            if (sep <= 0)
            {
                return (null, null);
            }

            return (
                Uri.UnescapeDataString(decoded[..sep]),
                Uri.UnescapeDataString(decoded[(sep + 1)..]));
        }
        catch (FormatException)
        {
            return (null, null);
        }
    }

    private string ResolveIssuerBaseUrl()
    {
        if (Request == null || !Request.Host.HasValue)
        {
            return "https://localhost";
        }

        string scheme = string.IsNullOrWhiteSpace(Request.Scheme) ? "https" : Request.Scheme;
        return $"{scheme}://{Request.Host}".TrimEnd('/');
    }

    private void SetNoStoreHeaders()
    {
        if (Response != null)
        {
            Response.Headers.CacheControl = "no-store";
            Response.Headers.Pragma = "no-cache";
        }
    }
}
