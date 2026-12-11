// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Drives the incident case-workflow endpoints directly against the real service to prove every
/// payload guard, not-found path, validation mapping, and fail-closed RBAC branch returns the right status.
/// </summary>
public sealed class IncidentsControllerGuardTests : IDisposable
{
    private readonly string _dir;
    private readonly IncidentManagementService _service;

    public IncidentsControllerGuardTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), $"inc_ctrl_guard_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_dir);
        _service = new IncidentManagementService(
            Options.Create(new SiemServerOptions { StorageDirectory = _dir }),
            NullLogger<IncidentManagementService>.Instance);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private IncidentsController Controller(string user, params string[] permissions)
    {
        var claims = new List<Claim> { new(ClaimTypes.Name, user) };
        foreach (string p in permissions)
        {
            claims.Add(new Claim(SiemPermissions.ClaimType, p));
        }

        return new IncidentsController(_service)
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test")) }
            }
        };
    }

    private IncidentsController Admin() => Controller("admin", SiemPermissions.SettingsManage, SiemPermissions.IncidentsDelete);

    private IncidentsController Analyst(string user = "analyst1") => Controller(user, SiemPermissions.IncidentsWrite);

    private string NewIncident(string? assignee = null)
        => _service.CreateIncident(new CreateIncidentRequest { Title = "Guard case", Severity = "High", AssignedTo = assignee }, "admin").IncidentId;

    private static int StatusOf(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode ?? 200,
        StatusCodeResult s => s.StatusCode,
        _ => throw new InvalidOperationException(result.GetType().Name)
    };

    private static string DetailOf(IActionResult result)
        => Assert.IsType<ProblemDetails>(Assert.IsAssignableFrom<ObjectResult>(result).Value).Detail ?? string.Empty;

    [Fact]
    public void ListIncidents_RejectsUnsupportedFiltersWith400AndAcceptsValidOnes()
    {
        var ctrl = Admin();
        Assert.Equal(400, StatusOf(ctrl.ListIncidents(status: "bogus")));
        Assert.Equal(400, StatusOf(ctrl.ListIncidents(tier: "L9")));
        Assert.Equal(400, StatusOf(ctrl.ListIncidents(sla: "late")));
        Assert.Equal(200, StatusOf(ctrl.ListIncidents(status: "open", tier: "unassigned", sla: "ok")));
    }

    [Fact]
    public void SlaConfig_NullBodyAndOutOfRangeThresholdReturn400_ValidReadReturns200()
    {
        var ctrl = Admin();
        Assert.Equal(400, StatusOf(ctrl.UpdateSlaConfig(null)));
        Assert.Equal(400, StatusOf(ctrl.UpdateSlaConfig(new UpdateIncidentSlaConfigRequest { AtRiskThresholdPercent = 101 })));
        Assert.Equal(400, StatusOf(ctrl.UpdateSlaConfig(new UpdateIncidentSlaConfigRequest { AtRiskThresholdPercent = 80 })));
        Assert.Equal(200, StatusOf(ctrl.GetSlaConfig()));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void EveryCaseEndpoint_RejectsBlankIncidentIdWith400(string blankId)
    {
        var ctrl = Admin();
        Assert.Equal(400, StatusOf(ctrl.GetIncident(blankId)));
        Assert.Equal(400, StatusOf(ctrl.AssignIncident(blankId, new AssignIncidentRequest { AssignedTo = "x" })));
        Assert.Equal(400, StatusOf(ctrl.TransitionIncident(blankId, new TransitionIncidentRequest { TargetStatus = "investigating" })));
        Assert.Equal(400, StatusOf(ctrl.AddNote(blankId, new AddIncidentNoteRequest { Content = "n" })));
        Assert.Equal(400, StatusOf(ctrl.UpdateIncident(blankId, new UpdateIncidentRequest())));
        Assert.Equal(400, StatusOf(ctrl.DeleteIncident(blankId)));
    }

    [Fact]
    public void EveryCaseEndpoint_RejectsMissingBodyWith400()
    {
        var ctrl = Admin();
        string id = NewIncident();
        Assert.Equal(400, StatusOf(ctrl.AssignIncident(id, null)));
        Assert.Equal(400, StatusOf(ctrl.TransitionIncident(id, null)));
        Assert.Equal(400, StatusOf(ctrl.AddNote(id, null)));
        Assert.Equal(400, StatusOf(ctrl.UpdateIncident(id, null)));
    }

    [Fact]
    public void EveryCaseEndpoint_ReturnsNotFoundForUnknownIncident()
    {
        var ctrl = Admin();
        const string missing = "INC-DOES-NOT-EXIST";
        Assert.Equal(404, StatusOf(ctrl.GetIncident(missing)));
        Assert.Equal(404, StatusOf(ctrl.AssignIncident(missing, new AssignIncidentRequest { AssignedTo = "analyst1" })));
        Assert.Equal(404, StatusOf(ctrl.TransitionIncident(missing, new TransitionIncidentRequest { TargetStatus = "investigating" })));
        Assert.Equal(404, StatusOf(ctrl.AddNote(missing, new AddIncidentNoteRequest { Content = "note" })));
        Assert.Equal(404, StatusOf(ctrl.UpdateIncident(missing, new UpdateIncidentRequest { Severity = "Low" })));
        Assert.Equal(404, StatusOf(ctrl.DeleteIncident(missing)));
        Assert.Equal(404, StatusOf(ctrl.GetNotificationDraft(missing, "pdpa")));
    }

    [Fact]
    public void ValidationFailures_MapTo400WithServiceMessage()
    {
        var ctrl = Admin();
        string id = NewIncident();

        var badAssign = ctrl.AssignIncident(id, new AssignIncidentRequest());
        Assert.Equal(400, StatusOf(badAssign));
        Assert.Contains("assignment target", DetailOf(badAssign));

        Assert.Equal(400, StatusOf(ctrl.TransitionIncident(id, new TransitionIncidentRequest { TargetStatus = "resolved", ResolutionReasonCode = "x" })));
        Assert.Equal(400, StatusOf(ctrl.AddNote(id, new AddIncidentNoteRequest { Content = "   " })));
        Assert.Equal(400, StatusOf(ctrl.GetNotificationDraft(id, "unknown-form")));
    }

    [Fact]
    public void HappyPath_AdminCanGetAssignTransitionNoteAndDelete()
    {
        var ctrl = Admin();
        string id = NewIncident();
        Assert.Equal(200, StatusOf(ctrl.GetIncident(id)));
        Assert.Equal(200, StatusOf(ctrl.AssignIncident(id, new AssignIncidentRequest { AssignedTo = "analyst2", AssignedTier = "L2", Reason = "escalate" })));
        Assert.Equal(200, StatusOf(ctrl.TransitionIncident(id, new TransitionIncidentRequest { TargetStatus = "investigating" })));
        Assert.Equal(200, StatusOf(ctrl.AddNote(id, new AddIncidentNoteRequest { Content = "triage started" })));
        var del = Assert.IsType<OkObjectResult>(ctrl.DeleteIncident($" {id} "));
        Assert.Equal(id, Assert.IsType<DeleteIncidentResponse>(del.Value).IncidentId);
    }

    [Fact]
    public void Analyst_AssignIsFailClosedExceptSelfAssignOfUnassignedIncident()
    {
        var analyst = Analyst();
        string unassigned = NewIncident();
        string ownedByOther = NewIncident(assignee: "analyst2");

        Assert.Equal(403, StatusOf(analyst.AssignIncident(unassigned, new AssignIncidentRequest { AssignedTier = "L3" })));
        Assert.Equal(403, StatusOf(analyst.AssignIncident(unassigned, new AssignIncidentRequest { ClearAssignee = true })));
        Assert.Equal(403, StatusOf(analyst.AssignIncident(unassigned, new AssignIncidentRequest { AssignedTo = "analyst2" })));
        Assert.Equal(403, StatusOf(analyst.AssignIncident(unassigned, new AssignIncidentRequest { AssignedTo = "  " })));
        Assert.Equal(403, StatusOf(analyst.AssignIncident(ownedByOther, new AssignIncidentRequest { AssignedTo = "analyst1" })));
        Assert.Equal(404, StatusOf(analyst.AssignIncident("INC-MISSING", new AssignIncidentRequest { AssignedTo = "analyst1" })));

        Assert.Equal(200, StatusOf(analyst.AssignIncident(unassigned, new AssignIncidentRequest { AssignedTo = "ANALYST1" })));
    }

    [Fact]
    public void Analyst_PatchCannotChangeTierOrReassignOthersButMaySelfAssign()
    {
        var analyst = Analyst();
        string unassigned = NewIncident();
        string ownedByOther = NewIncident(assignee: "analyst2");

        var tier = analyst.UpdateIncident(unassigned, new UpdateIncidentRequest { AssignedTier = "L2" });
        Assert.Equal(403, StatusOf(tier));
        Assert.Contains("tier", DetailOf(tier));

        Assert.Equal(403, StatusOf(analyst.UpdateIncident(unassigned, new UpdateIncidentRequest { AssignedTo = "analyst2" })));
        Assert.Equal(403, StatusOf(analyst.UpdateIncident(ownedByOther, new UpdateIncidentRequest { AssignedTo = "analyst1" })));
        Assert.Equal(403, StatusOf(analyst.UpdateIncident(ownedByOther, new UpdateIncidentRequest { AssignedTo = "" })));

        // Re-sending the current tier/assignee is not a change and is allowed.
        Assert.Equal(200, StatusOf(analyst.UpdateIncident(ownedByOther, new UpdateIncidentRequest { AssignedTo = "analyst2", AssignedTier = "" })));
        Assert.Equal(200, StatusOf(analyst.UpdateIncident(unassigned, new UpdateIncidentRequest { AssignedTo = "analyst1" })));
    }

    [Fact]
    public void Update_InvalidValuesMapTo400()
    {
        var ctrl = Admin();
        string id = NewIncident();
        Assert.Equal(400, StatusOf(ctrl.UpdateIncident(id, new UpdateIncidentRequest { Status = "resolved" })));
    }

    [Fact]
    public void AnonymousPrincipal_FallsBackToOperatorActorAndIsTreatedAsNonLead()
    {
        var ctrl = new IncidentsController(_service)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        string id = NewIncident();
        Assert.Equal(403, StatusOf(ctrl.AssignIncident(id, new AssignIncidentRequest { AssignedTier = "L1" })));

        var noted = Assert.IsType<OkObjectResult>(ctrl.AddNote(id, new AddIncidentNoteRequest { Content = "anon" }));
        var dto = Assert.IsType<SecurityIncidentDto>(noted.Value);
        Assert.Equal("operator", dto.Notes[^1].Author);
    }
}
