// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Tum.Siem.Application.Ports.Detection;

namespace Tum.Siem.Server.Middleware;

/// <summary>
/// Decoy routes and canary bearer credentials. A request to an active decoy route, or one presenting a canary token as
/// its Authorization credential, raises a Critical canary alert. The decoy answers a plain 404 so a scanner learns
/// nothing; a canary credential continues to normal authentication, which rejects it.
/// </summary>
public sealed class DecoyRouteMiddleware
{
    private readonly RequestDelegate _next;

    public DecoyRouteMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext context, ICanaryTokenService canaries)
    {
        string sourceIp = context.Connection.RemoteIpAddress?.ToString() ?? "0.0.0.0";

        var decoy = canaries.FindDecoyRoute(context.Request.Path.Value);
        if (decoy != null)
        {
            await canaries.ReportTriggerAsync(decoy, "decoy-route", sourceIp,
                $"{context.Request.Method} {context.Request.Path} UA={context.Request.Headers.UserAgent}", context.RequestAborted);
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        string? auth = context.Request.Headers.Authorization;
        if (!string.IsNullOrEmpty(auth) && canaries.FindIn(auth) is { } credential)
        {
            await canaries.ReportTriggerAsync(credential, "authorization-header", sourceIp,
                $"{context.Request.Method} {context.Request.Path}", context.RequestAborted);
        }

        await _next(context);
    }
}
