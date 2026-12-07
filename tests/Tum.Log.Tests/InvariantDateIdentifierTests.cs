// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Dates in identifiers and file names are Gregorian whatever the server culture: a th-TH culture formats "yyyy" in
/// the Thai Buddhist era (2569 for 2026). Ledgers written that way keep their order and their chain.
/// </summary>
[Collection("CultureSensitive")]
public sealed class InvariantDateIdentifierTests : IDisposable
{
    private static readonly string[] UnsortedLedgerFiles =
    [
        "tumlog_20261202.jsonl",
        "tumlog_notes.jsonl",
        "/data/tumlog_25691201.jsonl",   // 1 Dec 2026, written before the upgrade
        "tumlog_20261201.jsonl",          // 1 Dec 2026, written after it the same day
        "tumlog_25691130.jsonl",
        "tumlog_20251231.jsonl",
    ];
    private static readonly string[] ExpectedSortedLedgerFiles =
    [
        "tumlog_20251231.jsonl",
        "tumlog_25691130.jsonl",
        "/data/tumlog_25691201.jsonl",
        "tumlog_20261201.jsonl",
        "tumlog_20261202.jsonl",
        "tumlog_notes.jsonl",
    ];
    private static readonly string[] ExpectedChainLogIds = ["e1", "e2", "e3", "e4"];
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ledger-date-" + Guid.NewGuid().ToString("N"));
    private readonly CultureInfo _culture = CultureInfo.CurrentCulture;

    public void Dispose()
    {
        CultureInfo.CurrentCulture = _culture;
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [Fact]
    public void Names_Are_Gregorian_Under_A_Thai_Culture()
    {
        CultureInfo.CurrentCulture = new CultureInfo("th-TH");
        Assert.Equal("2569", new DateTime(2026, 12, 2).ToString("yyyy"));   // the trap being avoided

        Assert.Equal("tumlog_20261202.jsonl", LedgerFileOrder.FileNameFor(new DateTime(2026, 12, 2, 23, 0, 0, DateTimeKind.Utc)));

        var incidents = new IncidentManagementService(Options.Create(new SiemServerOptions { StorageDirectory = _dir }), NullLogger<IncidentManagementService>.Instance);
        var created = incidents.CreateIncident(new CreateIncidentRequest { Title = "t", Severity = "High" }, "analyst");
        Assert.StartsWith("INC-" + DateTimeOffset.UtcNow.UtcDateTime.ToString("yyyyMMdd", CultureInfo.InvariantCulture) + "-", created.IncidentId, StringComparison.Ordinal);
    }

    [Fact]
    public void Files_Sort_By_Day_With_Buddhist_Era_Names_Read_As_Such()
    {
        var sorted = LedgerFileOrder.Sort(UnsortedLedgerFiles);

        Assert.Equal(ExpectedSortedLedgerFiles, sorted);
    }

    [Fact]
    public async Task A_Ledger_Begun_With_Buddhist_Era_Names_Keeps_Its_Chain_After_The_Upgrade()
    {
        // Before the upgrade: today's entries went to a Buddhist-era file.
        var before = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
        await before.AppendEntryAsync(new TumLogEntry { LogId = "e1", EventName = "BEFORE" });
        await before.AppendEntryAsync(new TumLogEntry { LogId = "e2", EventName = "BEFORE" });
        string gregorian = Directory.GetFiles(_dir, "tumlog_*.jsonl").Single();
        var today = DateTime.UtcNow;
        string buddhist = Path.Combine(_dir, $"tumlog_{(today.Year + 543).ToString(CultureInfo.InvariantCulture)}{today.ToString("MMdd", CultureInfo.InvariantCulture)}.jsonl");
        File.Move(gregorian, buddhist);

        // After it: a new process appends to the Gregorian-named file, continuing the same chain.
        var after = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
        await after.AppendEntryAsync(new TumLogEntry { LogId = "e3", EventName = "AFTER" });
        await after.AppendEntryAsync(new TumLogEntry { LogId = "e4", EventName = "AFTER" });

        Assert.Equal(2, Directory.GetFiles(_dir, "tumlog_*.jsonl").Length);
        Assert.True(await new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir }).VerifyChainIntegrityAsync());

        var read = await new LedgerFileReader(_dir).ReadAsync(null, 100);
        Assert.Equal(ExpectedChainLogIds, read.Entries.Select(e => e.LogId));
    }
}
