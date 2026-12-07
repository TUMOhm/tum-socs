// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;

using Tum.Siem.Server.Authentication;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Administrator RBAC user management endpoints.
/// Never serializes password hashes, salts, or plaintext credentials.
/// </summary>
[Authorize]
[ApiController]
[Route("api/users")]
[Produces("application/json")]
public sealed class UsersController : ControllerBase
{
    private readonly IAuthService _authService;
    private readonly ITenantContext? _tenant;

    public UsersController(IAuthService authService, ITenantContext? tenant = null)
    {
        _authService = authService ?? throw new ArgumentNullException(nameof(authService));
        _tenant = tenant;
    }

    private string TenantId => _tenant?.TenantId ?? TenantIds.Default;

    private bool IsPlatformTenant => TenantId == TenantIds.Default;

    /// <summary>Permission groups are shared across tenants, so only platform (default-tenant) admins change them.</summary>
    private ObjectResult? PlatformOnly()
        => IsPlatformTenant ? null : StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails { Title = "Permission groups are managed by the platform tenant.", Status = StatusCodes.Status403Forbidden });

    /// <summary>
    /// Lists all configured SIEM user accounts (sanitized metadata only).
    /// </summary>
    [Authorize(Policy = SiemPermissions.UsersRead)]
    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyList<ManagedUserDto>), StatusCodes.Status200OK)]
    public IActionResult GetUsers()
    {
        var users = _authService.GetUsers();
        return Ok(IsPlatformTenant ? users : users.Where(u => u.TenantId == TenantId).ToList());
    }

    /// <summary>
    /// Returns the canonical granular RBAC permission catalog and default role templates.
    /// </summary>
    [Authorize(Policy = SiemPermissions.UsersRead)]
    [HttpGet("permissions")]
    [ProducesResponseType(typeof(PermissionCatalogResponse), StatusCodes.Status200OK)]
    public IActionResult GetPermissionCatalog()
    {
        return Ok(SiemPermissions.BuildCatalogResponse());
    }

    /// <summary>
    /// Creates a new user account with PBKDF2-SHA256 password hashing and atomic persistence.
    /// </summary>
    [Authorize(Policy = SiemPermissions.UsersManage)]
    [HttpPost]
    [ProducesResponseType(typeof(ManagedUserDto), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public IActionResult CreateUser([FromBody] CreateUserRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid User Payload",
                Detail = "User creation request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        string? actorUsername = ResolveActorUsername();
        var (user, error) = _authService.CreateUser(request, actorUsername, ResolveActorAccountId());
        if (error != null)
        {
            if (error.Contains("already exists", StringComparison.OrdinalIgnoreCase))
            {
                return Conflict(new ProblemDetails
                {
                    Title = "User Already Exists",
                    Detail = error,
                    Status = StatusCodes.Status409Conflict
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "User Creation Failed",
                Detail = error,
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Created($"/api/users/{Uri.EscapeDataString(user!.Username)}", user);
    }

    /// <summary>
    /// Updates an existing user's profile, role, active status, or password.
    /// </summary>
    [Authorize(Policy = SiemPermissions.UsersManage)]
    [HttpPut("{username}")]
    [ProducesResponseType(typeof(ManagedUserDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public IActionResult UpdateUser(string username, [FromBody] UpdateUserRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Update Payload",
                Detail = "User update request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        string? actorUsername = ResolveActorUsername();
        var (user, error) = _authService.UpdateUser(username, request, actorUsername, ResolveActorAccountId());
        if (error != null)
        {
            if (error.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return NotFound(new ProblemDetails
                {
                    Title = "User Not Found",
                    Detail = error,
                    Status = StatusCodes.Status404NotFound
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "User Update Failed",
                Detail = error,
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(user);
    }

    /// <summary>
    /// Deletes a user account (guards against self-deletion and deleting the last active Administrator).
    /// </summary>
    [Authorize(Policy = SiemPermissions.UsersDelete)]
    [HttpDelete("{username}")]
    [ProducesResponseType(typeof(DeleteUserResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public IActionResult DeleteUser(string username)
    {
        string? actorUsername = ResolveActorUsername();
        var (deleted, error) = _authService.DeleteUser(username, actorUsername, ResolveActorAccountId());
        if (!deleted)
        {
            if (error != null && error.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return NotFound(new ProblemDetails
                {
                    Title = "User Not Found",
                    Detail = error,
                    Status = StatusCodes.Status404NotFound
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "User Deletion Rejected",
                Detail = error ?? "Unable to delete user account.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(new DeleteUserResponse
        {
            Deleted = true,
            Username = username.Trim()
        });
    }

    /// <summary>
    /// Lists all configured RBAC permission groups, assigned permissions, and member usernames.
    /// </summary>
    [Authorize(Policy = SiemPermissions.UsersRead)]
    [HttpGet("groups")]
    [ProducesResponseType(typeof(IReadOnlyList<PermissionGroupDto>), StatusCodes.Status200OK)]
    public IActionResult GetPermissionGroups()
    {
        return Ok(_authService.GetPermissionGroups());
    }

    /// <summary>
    /// Creates a new RBAC permission group with module permissions and member assignments.
    /// </summary>
    [Authorize(Policy = SiemPermissions.GroupsManage)]
    [HttpPost("groups")]
    [ProducesResponseType(typeof(PermissionGroupDto), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public IActionResult CreatePermissionGroup([FromBody] UpsertPermissionGroupRequest? request)
    {
        if (PlatformOnly() is { } forbidden)
        {
            return forbidden;
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Group Payload",
                Detail = "Permission group payload is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var (group, error) = _authService.CreatePermissionGroup(request, ResolveActorUsername(), ResolveActorAccountId());
        if (error != null)
        {
            if (error.Contains("already exists", StringComparison.OrdinalIgnoreCase))
            {
                return Conflict(new ProblemDetails
                {
                    Title = "Permission Group Already Exists",
                    Detail = error,
                    Status = StatusCodes.Status409Conflict
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "Permission Group Creation Failed",
                Detail = error,
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Created($"/api/users/groups/{Uri.EscapeDataString(group!.GroupId)}", group);
    }

    /// <summary>
    /// Updates an RBAC permission group's name, description, permissions, and members.
    /// </summary>
    [Authorize(Policy = SiemPermissions.GroupsManage)]
    [HttpPut("groups/{groupId}")]
    [ProducesResponseType(typeof(PermissionGroupDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public IActionResult UpdatePermissionGroup(string groupId, [FromBody] UpsertPermissionGroupRequest? request)
    {
        if (PlatformOnly() is { } forbidden)
        {
            return forbidden;
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Group Update Payload",
                Detail = "Permission group update payload is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var (group, error) = _authService.UpdatePermissionGroup(groupId, request, ResolveActorUsername(), ResolveActorAccountId());
        if (error != null)
        {
            if (error.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return NotFound(new ProblemDetails
                {
                    Title = "Permission Group Not Found",
                    Detail = error,
                    Status = StatusCodes.Status404NotFound
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "Permission Group Update Failed",
                Detail = error,
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(group);
    }

    /// <summary>
    /// Adds a user to an existing RBAC permission group.
    /// </summary>
    [Authorize(Policy = SiemPermissions.GroupsManage)]
    [HttpPost("groups/{groupId}/members/{username}")]
    [ProducesResponseType(typeof(PermissionGroupDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public IActionResult AddUserToGroup(string groupId, string username)
    {
        if (PlatformOnly() is { } forbidden)
        {
            return forbidden;
        }

        string? actorUsername = ResolveActorUsername();
        if (string.IsNullOrWhiteSpace(actorUsername))
        {
            return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
            {
                Title = "Actor Identity Required",
                Detail = "Authenticated actor identity could not be resolved.",
                Status = StatusCodes.Status403Forbidden
            });
        }

        var (group, error) = _authService.AddUserToGroup(groupId, username, actorUsername, ResolveActorAccountId());
        if (error != null)
        {
            if (error.Contains("Privilege escalation blocked", StringComparison.OrdinalIgnoreCase))
            {
                return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
                {
                    Title = "Privilege Escalation Blocked",
                    Detail = error,
                    Status = StatusCodes.Status403Forbidden
                });
            }

            if (error.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return NotFound(new ProblemDetails
                {
                    Title = "Group Membership Update Failed",
                    Detail = error,
                    Status = StatusCodes.Status404NotFound
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "Group Membership Update Failed",
                Detail = error,
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(group);
    }

    /// <summary>
    /// Removes a user from an existing RBAC permission group.
    /// </summary>
    [Authorize(Policy = SiemPermissions.GroupsManage)]
    [HttpDelete("groups/{groupId}/members/{username}")]
    [ProducesResponseType(typeof(PermissionGroupDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public IActionResult RemoveUserFromGroup(string groupId, string username)
    {
        if (PlatformOnly() is { } forbidden)
        {
            return forbidden;
        }

        var (group, error) = _authService.RemoveUserFromGroup(groupId, username, ResolveActorUsername(), ResolveActorAccountId());
        if (error != null)
        {
            if (error.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return NotFound(new ProblemDetails
                {
                    Title = "Permission Group Not Found",
                    Detail = error,
                    Status = StatusCodes.Status404NotFound
                });
            }

            return Conflict(new ProblemDetails
            {
                Title = "Group Membership Conflict",
                Detail = error,
                Status = StatusCodes.Status409Conflict
            });
        }

        return Ok(group);
    }

    /// <summary>
    /// Deletes an RBAC permission group.
    /// </summary>
    [Authorize(Policy = SiemPermissions.GroupsManage)]
    [HttpDelete("groups/{groupId}")]
    [ProducesResponseType(typeof(DeletePermissionGroupResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public IActionResult DeletePermissionGroup(string groupId)
    {
        if (PlatformOnly() is { } forbidden)
        {
            return forbidden;
        }

        var (deleted, error) = _authService.DeletePermissionGroup(groupId, ResolveActorUsername(), ResolveActorAccountId());
        if (!deleted)
        {
            if (error != null && !error.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return Conflict(new ProblemDetails
                {
                    Title = "Permission Group Conflict",
                    Detail = error,
                    Status = StatusCodes.Status409Conflict
                });
            }

            return NotFound(new ProblemDetails
            {
                Title = "Permission Group Not Found",
                Detail = error ?? "Permission group not found.",
                Status = StatusCodes.Status404NotFound
            });
        }

        return Ok(new DeletePermissionGroupResponse
        {
            Deleted = true,
            GroupId = groupId.Trim()
        });
    }

    /// <summary>
    /// The caller's name for the local-registry authorization checks in <see cref="IAuthService"/>. A federated
    /// session is passed as <c>federated:&lt;name&gt;</c>: ':' is not a legal local username, so it can never resolve to
    /// (and borrow the privileges of) a local account that happens to share the federated name; the service then
    /// rejects such actors before any local-account lookup (CWE-863).
    /// </summary>
    private string? ResolveActorUsername()
    {
        string? name = User?.FindFirstValue(ClaimTypes.NameIdentifier) ?? User?.Identity?.Name;
        if (string.IsNullOrWhiteSpace(name))
        {
            return name;
        }

        bool federated = string.Equals(
            User?.FindFirstValue(BearerAuthenticationDefaults.AuthSourceClaimType),
            BearerAuthenticationDefaults.FederatedAuthSource,
            StringComparison.Ordinal);
        return federated ? FederatedActorPrefix + name : name;
    }

    /// <summary>The account incarnation the request authenticated as (local accounts only), checked again at write time.</summary>
    private string? ResolveActorAccountId() => User?.FindFirstValue(BearerAuthenticationDefaults.AccountIdClaimType);

    internal const string FederatedActorPrefix = "federated:";
}
