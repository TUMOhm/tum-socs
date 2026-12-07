// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Text.Json;
using Tum.Siem.Server.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

using Tum.Trust.Security.Infrastructure.Logging;
namespace Tum.Siem.Server.Middleware;

/// <summary>
/// Production exception handling middleware conforming to RFC 7807 Problem Details.
/// </summary>
public sealed class GlobalExceptionMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<GlobalExceptionMiddleware> _logger;
    private readonly IHostEnvironment _environment;

    public GlobalExceptionMiddleware(
        RequestDelegate next,
        ILogger<GlobalExceptionMiddleware> logger,
        IHostEnvironment environment)
    {
        _next = next;
        _logger = logger;
        _environment = environment;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await _next(context);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unhandled exception processing {Method} {Path}", LogText.Sanitize(context.Request.Method), LogText.Sanitize(context.Request.Path.Value));
            await HandleExceptionAsync(context, ex);
        }
    }

    private async Task HandleExceptionAsync(HttpContext context, Exception exception)
    {
        if (context.Response.HasStarted)
        {
            _logger.LogWarning("Response has already started; unable to write RFC 7807 error payload for {Method} {Path}.", LogText.Sanitize(context.Request.Method), LogText.Sanitize(context.Request.Path.Value));
            return;
        }

        context.Response.ContentType = "application/problem+json";

        var (statusCode, safeTitle, safeDetail) = exception switch
        {
            ArgumentException => (HttpStatusCode.BadRequest, "Bad Request", "The request contains invalid parameters."),
            KeyNotFoundException => (HttpStatusCode.NotFound, "Not Found", "The requested resource was not found."),
            UnauthorizedAccessException => (HttpStatusCode.Unauthorized, "Unauthorized", "Authentication or authorization failed."),
            LogStoreUnavailableException => (HttpStatusCode.ServiceUnavailable, "Service Unavailable", "The log store is temporarily unavailable."),
            Tum.Siem.Domain.Configuration.ControlPlanePersistenceException => (HttpStatusCode.ServiceUnavailable, "Service Unavailable", "Control-plane persistence storage is temporarily unavailable."),
            _ => (HttpStatusCode.InternalServerError, "Internal Server Error", "An unexpected internal error occurred. Reference traceId for support.")
        };

        context.Response.StatusCode = (int)statusCode;

        var problem = new ProblemDetails
        {
            Status = (int)statusCode,
            Title = _environment.IsDevelopment() ? exception.GetType().Name : safeTitle,
            Detail = _environment.IsDevelopment() ? exception.ToString() : safeDetail,
            Instance = context.Request.Path
        };

        problem.Extensions["traceId"] = context.TraceIdentifier;

        var json = ServerAotJson.Serialize(problem, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            WriteIndented = true
        });

        await context.Response.WriteAsync(json, context.RequestAborted);
    }
}
