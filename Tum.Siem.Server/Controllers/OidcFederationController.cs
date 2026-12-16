// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.RateLimiting;
using Tum.Siem.Server.Extensions;
using Tum.Siem.Server.Middleware;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// External enterprise OIDC Identity Provider federation configuration, discovery testing,
/// and SSO login/callback endpoints (Keycloak, Entra ID, Okta, Auth0, Google Workspace).
/// </summary>
[ApiController]
[Route("api/auth/oidc")]
[Produces("application/json")]
public sealed class OidcFederationController : ControllerBase
{
    private readonly IOidcFederationService _federationService;
    private readonly ITenantContext? _tenantContext;

    public OidcFederationController(IOidcFederationService federationService, ITenantContext? tenantContext = null)
    {
        _federationService = federationService ?? throw new ArgumentNullException(nameof(federationService));
        _tenantContext = tenantContext;
    }

    private bool IsPlatformTenant => (_tenantContext?.TenantId ?? TenantIds.Default) == TenantIds.Default;

    private IActionResult PlatformAdminRequired() => StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
    {
        Title = "Platform Administrator Required",
        Detail = "Global OIDC federation configuration is shared across the platform and can only be managed by platform administrators.",
        Status = StatusCodes.Status403Forbidden
    });

    /// <summary>
    /// Returns publicly visible SSO login provider descriptors for the login screen.
    /// </summary>
    [AllowAnonymous]
    [HttpGet("providers")]
    [ProducesResponseType(typeof(OidcPublicProvidersResponse), StatusCodes.Status200OK)]
    public IActionResult GetProviders()
    {
        return Ok(_federationService.GetPublicProvidersInfo());
    }

    /// <summary>
    /// Returns the sanitized external OIDC federation configuration (client secret is always masked).
    /// </summary>
    [Authorize(Policy = SiemPermissions.OidcManage)]
    [HttpGet("config")]
    [ProducesResponseType(typeof(ExternalOidcConfigDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    public IActionResult GetConfig()
    {
        if (!IsPlatformTenant)
        {
            return PlatformAdminRequired();
        }

        return Ok(_federationService.GetConfig());
    }

    /// <summary>
    /// Validates and atomically persists external OIDC federation settings.
    /// </summary>
    [Authorize(Policy = SiemPermissions.OidcManage)]
    [HttpPut("config")]
    [ProducesResponseType(typeof(ExternalOidcConfigDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    public async Task<IActionResult> UpdateConfig(
        [FromBody] UpdateExternalOidcConfigRequest? request,
        CancellationToken cancellationToken)
    {
        if (!IsPlatformTenant)
        {
            return PlatformAdminRequired();
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid OIDC Federation Configuration",
                Detail = "Configuration payload is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            var updated = await _federationService.UpdateConfigAsync(request, cancellationToken).ConfigureAwait(false);
            return Ok(updated);
        }
        catch (OidcFederationValidationException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "OIDC Federation Validation Failed",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Performs a live OIDC discovery and JWKS verification probe against the configured (or overridden) Authority.
    /// </summary>
    [Authorize(Policy = SiemPermissions.OidcManage)]
    [HttpPost("test")]
    [ProducesResponseType(typeof(OidcDiscoveryTestResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    public async Task<IActionResult> TestDiscovery(
        [FromBody(EmptyBodyBehavior = EmptyBodyBehavior.Allow)] UpdateExternalOidcConfigRequest? overrideRequest,
        CancellationToken cancellationToken)
    {
        if (!IsPlatformTenant)
        {
            return PlatformAdminRequired();
        }

        try
        {
            var result = await _federationService.TestDiscoveryAsync(overrideRequest, cancellationToken)
                .ConfigureAwait(false);
            return Ok(result);
        }
        catch (OidcFederationValidationException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "OIDC Discovery Validation Failed",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Initiates external OIDC Authorization Code + PKCE S256 login flow.
    /// </summary>
    [AllowAnonymous]
    [EnableRateLimiting(ServiceCollectionExtensions.AuthRateLimitPolicyName)]
    [HttpGet("login")]
    [ProducesResponseType(StatusCodes.Status302Found)]
    [ProducesResponseType(typeof(OidcFederationAuthorizationRedirect), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> Login(
        [FromQuery] string? returnUrl = null,
        [FromQuery] bool redirect = true,
        CancellationToken cancellationToken = default)
    {
        try
        {
            string callbackUrl = ResolveCallbackUrl();
            var authRedirect = await _federationService
                .CreateAuthorizationRedirectAsync(callbackUrl, returnUrl, cancellationToken)
                .ConfigureAwait(false);

            if (redirect)
            {
                return Redirect(authRedirect.AuthorizationUrl);
            }

            return Ok(authRedirect);
        }
        catch (OidcFederationUnavailableException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "External OIDC SSO Unavailable",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable
            });
        }
        catch (OidcFederationValidationException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid OIDC Login Request",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
    }

    /// <summary>
    /// Handles external OIDC / OAuth 2.0 IdP authorization callback, validates state/nonce/JWKS signature or UserInfo,
    /// maps SIEM roles, mints local TUM-OpenSIEM RS256 OAuth 2.0 tokens, and redirects browser sessions with URL fragment tokens
    /// or returns JSON tokens for programmatic callers.
    /// </summary>
    [AllowAnonymous]
    [EnableRateLimiting(ServiceCollectionExtensions.AuthRateLimitPolicyName)]
    [HttpGet("callback")]
    [ProducesResponseType(typeof(OAuth2TokenResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status302Found)]
    [ProducesResponseType(typeof(OAuth2ErrorResponse), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(OAuth2ErrorResponse), StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Callback(
        [FromQuery] string? code = null,
        [FromQuery] string? state = null,
        [FromQuery] string? error = null,
        [FromQuery(Name = "error_description")] string? errorDescription = null,
        [FromQuery] string? format = null,
        CancellationToken cancellationToken = default)
    {
        if (Response != null)
        {
            Response.Headers.CacheControl = "no-store";
            Response.Headers.Pragma = "no-cache";
        }

        bool preferBrowserRedirect = ShouldRedirectBrowser(format);

        if (!string.IsNullOrWhiteSpace(error))
        {
            string trimmedErr = error.Trim();
            string trimmedDesc = string.IsNullOrWhiteSpace(errorDescription)
                ? "External Identity Provider returned an authentication error."
                : errorDescription.Trim();

            if (preferBrowserRedirect)
            {
                return Redirect($"/?error={Uri.EscapeDataString(trimmedErr)}&error_description={Uri.EscapeDataString(trimmedDesc)}");
            }

            return BadRequest(new OAuth2ErrorResponse
            {
                Error = trimmedErr,
                ErrorDescription = trimmedDesc
            });
        }

        string callbackUrl = ResolveCallbackUrl();
        var result = await _federationService
            .HandleCallbackAsync(code, state, callbackUrl, cancellationToken)
            .ConfigureAwait(false);

        if (!result.Succeeded || result.Tokens == null)
        {
            string errCode = result.Error ?? "authentication_failed";
            string errDesc = result.ErrorDescription ?? "External OIDC authentication failed.";
            if (preferBrowserRedirect)
            {
                return Redirect($"/?error={Uri.EscapeDataString(errCode)}&error_description={Uri.EscapeDataString(errDesc)}");
            }

            return StatusCode(result.StatusCode, new OAuth2ErrorResponse
            {
                Error = errCode,
                ErrorDescription = errDesc
            });
        }

        if (HttpContext != null && result.User != null)
        {
            HttpContext.Items[WebAuditMiddleware.AuditActorUsernameKey] = result.User.Username;
            HttpContext.Items[WebAuditMiddleware.AuditActorRoleKey] = result.User.Role;
        }

        if (preferBrowserRedirect)
        {
            string baseTarget = NormalizeSafeLocalPath(result.ReturnUrl);
            if (Url != null && !Url.IsLocalUrl(baseTarget))
            {
                baseTarget = "/";
            }

            var fragmentParts = new List<string>
            {
                $"access_token={Uri.EscapeDataString(result.Tokens.AccessToken)}",
                $"token_type={Uri.EscapeDataString(result.Tokens.TokenType)}",
                $"expires_in={result.Tokens.ExpiresIn}"
            };

            if (!string.IsNullOrWhiteSpace(result.Tokens.RefreshToken))
            {
                fragmentParts.Add($"refresh_token={Uri.EscapeDataString(result.Tokens.RefreshToken)}");
            }

            if (!string.IsNullOrWhiteSpace(result.Tokens.IdToken))
            {
                fragmentParts.Add($"id_token={Uri.EscapeDataString(result.Tokens.IdToken)}");
            }

            string target = $"{baseTarget}#{string.Join("&", fragmentParts)}";
            return Url != null ? LocalRedirect(target) : Redirect(target);
        }

        return Ok(result.Tokens);
    }

    private bool ShouldRedirectBrowser(string? format)
    {
        if (string.Equals(format?.Trim(), "json", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string? accept = Request?.Headers.Accept.ToString();
        return !string.IsNullOrWhiteSpace(accept) &&
               accept.Contains("text/html", StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeSafeLocalPath(string? returnUrl)
    {
        if (string.IsNullOrWhiteSpace(returnUrl))
        {
            return "/";
        }

        string trimmed = returnUrl.Trim();
        if (trimmed.Any(char.IsControl))
        {
            return "/";
        }

        if (trimmed.StartsWith('/') &&
            !trimmed.StartsWith("//", StringComparison.Ordinal) &&
            !trimmed.StartsWith("/\\", StringComparison.Ordinal) &&
            Uri.TryCreate(trimmed, UriKind.Relative, out _))
        {
            return trimmed;
        }

        return "/";
    }

    private string ResolveCallbackUrl()
    {
        if (Request == null || !Request.Host.HasValue)
        {
            return "https://localhost/api/auth/oidc/callback";
        }

        string scheme = string.IsNullOrWhiteSpace(Request.Scheme) ? "https" : Request.Scheme;
        return $"{scheme}://{Request.Host}/api/auth/oidc/callback";
    }
}
