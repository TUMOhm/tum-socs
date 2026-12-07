// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Automated containment never touches OT/ICS assets: alert only, OT engineer hand-off, fail closed.</summary>
public sealed class OtActuationLockTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "otlock_" + Guid.NewGuid().ToString("N"));
    private readonly TamperProofLogChain _ledger;
    private readonly RecordingExecutor _executor = new();

    public OtActuationLockTests()
    {
        Directory.CreateDirectory(_dir);
        _ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private sealed class RecordingExecutor : IContainmentExecutor
    {
        public List<ContainmentProposalDto> Executed { get; } = new();
        public Task<ContainmentExecutionResult> ExecuteAsync(ContainmentProposalDto proposal, CancellationToken cancellationToken = default)
        {
            Executed.Add(proposal);
            return Task.FromResult(new ContainmentExecutionResult(true, "ran"));
        }
    }

    private ContainmentApprovalService Service(OtActuationLock otLock) => new(_ledger, _executor, otLock: otLock);

    private static AiThreatAnalysisResponse Analysis(params (string Action, string Target)[] actions) => new()
    {
        PromptSha256 = "abc",
        ContainmentProposals = actions.Select(a => new ContainmentProposalDto { Action = a.Action, Target = a.Target, Reason = "test" }).ToList()
    };

    [Fact]
    public async Task A_Target_In_An_Ot_Network_Is_Locked_And_Can_Never_Be_Approved()
    {
        var service = Service(new OtActuationLock(["10.50.0.0/16", "fd00:50::/64"], ["plc-07.plant.local"]));

        var registered = (await service.RegisterAsync(Analysis(
            ("isolate-host", "10.50.3.7"), ("block-indicator", "fd00:50::9"), ("isolate-host", "PLC-07.plant.local."), ("isolate-host", "10.60.0.4")), "analyst")).ContainmentProposals;

        Assert.Equal(new[] { ContainmentStatuses.OtSafetyLocked, ContainmentStatuses.OtSafetyLocked, ContainmentStatuses.OtSafetyLocked, ContainmentStatuses.Pending },
            registered.Select(p => p.Status));
        Assert.Equal(OtActuationLock.HandoffNotice, registered[0].Outcome);

        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => service.ApproveAsync(registered[0].Id, "lead", "approve the isolation now"));
        Assert.Contains("OT engineer", refused.Message, StringComparison.Ordinal);
        Assert.Empty(_executor.Executed);   // nothing dispatched

        await service.ApproveAsync(registered[3].Id, "lead", "IT host, approved after review");
        Assert.Single(_executor.Executed);
    }

    [Fact]
    public async Task A_Device_Seen_In_Ot_Telemetry_Is_Locked_But_The_Source_That_Wrote_To_It_Is_Not()
    {
        await _ledger.AppendEntryAsync(new TumLogEntry
        {
            EventName = "OT.COMMAND.WRITE",
            ClientIp = "10.9.9.9",   // the unauthorized controller: blocking it is not actuation on the plant
            Attributes = new() { ["device_id"] = "plc-07", [TumLogAttributes.DestinationIp] = "10.20.1.7" }
        });
        var service = Service(new OtActuationLock());

        var registered = (await service.RegisterAsync(Analysis(
            ("isolate-host", "plc-07"), ("block-indicator", "10.20.1.7"), ("block-indicator", "10.9.9.9")), "analyst")).ContainmentProposals;

        Assert.Equal(new[] { ContainmentStatuses.OtSafetyLocked, ContainmentStatuses.OtSafetyLocked, ContainmentStatuses.Pending }, registered.Select(p => p.Status));
    }

    [Fact]
    public async Task A_Target_Seen_As_Ot_After_The_Proposal_Still_Fails_Closed_At_Approval()
    {
        var service = Service(new OtActuationLock());
        var proposal = Assert.Single((await service.RegisterAsync(Analysis(("isolate-host", "rtu-3")), "analyst")).ContainmentProposals);
        Assert.Equal(ContainmentStatuses.Pending, proposal.Status);   // nothing known about rtu-3 yet

        await _ledger.AppendEntryAsync(new TumLogEntry { EventName = "OT.TELEMETRY.SAMPLE", Attributes = new() { ["device_id"] = "rtu-3" } });

        await Assert.ThrowsAsync<InvalidOperationException>(() => service.ApproveAsync(proposal.Id, "lead", "approve the isolation now"));
        Assert.Equal(ContainmentStatuses.OtSafetyLocked, Assert.Single(service.List()).Status);
        Assert.Empty(_executor.Executed);
    }

    [Fact]
    public void Ipv4_Mapped_Addresses_Match_The_Ot_Network()
        => Assert.True(new OtActuationLock(["10.50.0.0/16"]).Protects("::ffff:10.50.3.7"));

    [Fact]
    public void Addresses_Match_By_Identity_Not_Spelling()
    {
        var telemetry = new[] { new TumLogEntry { EventName = "OT.COMMAND.WRITE", Attributes = new() { [TumLogAttributes.DestinationIp] = "fd00:50:0:0:0:0:0:9" } } };
        var otLock = new OtActuationLock(protectedHosts: ["::ffff:10.20.1.7"]);

        Assert.True(otLock.Protects("fd00:50::9", telemetry));
        Assert.True(otLock.Protects("10.20.1.7"));
        Assert.False(otLock.Protects("10.20.1.8", telemetry));
    }

    [Fact]
    public void A_Mapped_Cidr_Protects_Mapped_And_Plain_Targets()
    {
        var mapped = new OtActuationLock(["::ffff:10.50.0.0/112"]);
        Assert.True(mapped.Protects("::ffff:10.50.3.7"));
        Assert.True(mapped.Protects("10.50.3.7"));
        Assert.False(mapped.Protects("10.51.0.1"));
        Assert.True(new OtActuationLock(["10.50.0.0/16"]).Protects("::ffff:10.50.3.7"));   // the existing direction
    }

    [Fact]
    public async Task An_Executed_Proposal_Keeps_Its_Outcome_When_Its_Target_Is_Later_Seen_As_Ot()
    {
        var service = Service(new OtActuationLock());
        var proposal = Assert.Single((await service.RegisterAsync(Analysis(("isolate-host", "rtu-9")), "analyst")).ContainmentProposals);
        await service.ApproveAsync(proposal.Id, "lead", "approved before anything was known");
        await _ledger.AppendEntryAsync(new TumLogEntry { EventName = "OT.TELEMETRY.SAMPLE", Attributes = new() { ["device_id"] = "rtu-9" } });

        await Assert.ThrowsAsync<InvalidOperationException>(() => service.ApproveAsync(proposal.Id, "lead", "approving it a second time"));
        Assert.Equal(ContainmentStatuses.Executed, Assert.Single(service.List()).Status);   // not overwritten
    }

    [Fact]
    public void A_Malformed_Cidr_Stops_Start_Up_Rather_Than_Protecting_Nothing()
        => Assert.Throws<InvalidOperationException>(() => new OtActuationLock(["10.50.0.0/33"]));
}
