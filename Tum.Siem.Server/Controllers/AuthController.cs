// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Linq;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Tum.Siem.Server.Extensions;
using Tum.Siem.Server.Middleware;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Server.Controllers;

[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public sealed class AuthController : ControllerBase
{
    private readonly IAuthService _authService;
    private readonly IOidcProviderService? _oidcProvider;

    public AuthController(IAuthService authService, IOidcProviderService? oidcProvider = null)
    {
        _authService = authService ?? throw new ArgumentNullException(nameof(authService));
        _oidcProvider = oidcProvider;
    }

    /// <summary>
    /// Authenticates user credentials and issues a cryptographic session bearer token.
    /// </summary>
    [AllowAnonymous]
    [EnableRateLimiting(ServiceCollectionExtensions.AuthRateLimitPolicyName)]
    [HttpPost("login")]
    [ProducesResponseType(typeof(LoginResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public IActionResult Login([FromBody] LoginRequest? request)
    {
        var effectiveRequest = request ?? new LoginRequest();

        if (HttpContext != null && !string.IsNullOrWhiteSpace(effectiveRequest.Username))
        {
            HttpContext.Items[WebAuditMiddleware.AuditActorUsernameKey] = effectiveRequest.Username.Trim();
        }

        var response = _authService.Authenticate(effectiveRequest);
        if (response == null)
        {
            return Unauthorized(new ProblemDetails
            {
                Title = "Authentication Failed",
                Detail = "Invalid username or password credentials provided.",
                Status = StatusCodes.Status401Unauthorized
            });
        }

        if (HttpContext != null)
        {
            HttpContext.Items[WebAuditMiddleware.AuditActorUsernameKey] = response.User.Username;
            HttpContext.Items[WebAuditMiddleware.AuditActorRoleKey] = response.User.Role;
        }

        return Ok(response);
    }

    /// <summary>
    /// Retrieves current authenticated user profile from bearer token.
    /// </summary>
    [Authorize]
    [HttpGet("me")]
    [ProducesResponseType(typeof(UserProfileDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public IActionResult GetCurrentUser()
    {
        string? authHeader = Request?.Headers.TryGetValue("Authorization", out var authValues) == true
            ? (string?)authValues
            : null;
        var profile = _authService.ValidateToken(authHeader);

        if (profile == null && User?.Identity?.IsAuthenticated == true)
        {
            string resolvedRole = User.FindFirstValue(ClaimTypes.Role) ?? string.Empty;
            var claimPerms = User.FindAll(SiemPermissions.ClaimType)
                .Select(c => c.Value)
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

            profile = new UserProfileDto
            {
                Username = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.Identity.Name ?? string.Empty,
                FullName = User.FindFirstValue("full_name") ?? string.Empty,
                Role = resolvedRole,
                Department = User.FindFirstValue("department") ?? string.Empty,
                Permissions = claimPerms.Length > 0 ? claimPerms : SiemPermissions.GetDefaultPermissionsForRole(resolvedRole)
            };
        }

        if (profile == null)
        {
            return Unauthorized(new ProblemDetails
            {
                Title = "Session Expired or Invalid",
                Detail = "A valid Bearer session token is required.",
                Status = StatusCodes.Status401Unauthorized
            });
        }

        return Ok(profile);
    }

    /// <summary>
    /// Terminates and revokes the current authenticated session token.
    /// </summary>
    [Authorize]
    [HttpPost("logout")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public IActionResult Logout()
    {
        string? authHeader = Request?.Headers.TryGetValue("Authorization", out var authValues) == true
            ? (string?)authValues
            : null;
        bool revoked = _authService.RevokeToken(authHeader);
        if (!revoked && _oidcProvider != null && !string.IsNullOrWhiteSpace(authHeader))
        {
            string rawToken = authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
                ? authHeader.Substring(7).Trim()
                : authHeader.Trim();
            try
            {
                revoked = _oidcProvider.RevokeToken(rawToken);
            }
            catch (OidcRevocationStorageException ex)
            {
                return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
                {
                    Title = "Logout could not be completed",
                    // This bearer is already rejected here, so a retry of /logout would get 401: point clients at the
                    // anonymous RFC 7009 endpoint. A revocation held in memory is also retried on a 5 s timer, but a
                    // client that gets 503 should still retry: a token never recorded here is not covered by that.
                    Detail = ex.Message + " Retry with POST /oauth2/revoke (token=<this token>).",
                    Status = StatusCodes.Status503ServiceUnavailable
                });
            }
        }
        return Ok(new { message = "Logged out successfully", revoked });
    }
}
