// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class DisplayCalendarAndTimezoneTests
{
    [Theory]
    [InlineData("Gregorian", "Gregorian")]
    [InlineData("buddhist", "Buddhist")]
    [InlineData("JAPANESE", "Japanese")]
    [InlineData("Islamic", "Islamic")]
    [InlineData("roc", "Roc")]
    public void TryNormalizeCalendar_SupportsAllFiveCalendars(string input, string expected)
    {
        Assert.True(DisplayCalendarSystems.TryNormalizeCalendar(input, out string normalized));
        Assert.Equal(expected, normalized);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("Julian")]
    [InlineData("Hebrew")]
    public void TryNormalizeCalendar_RejectsUnsupportedCalendars(string? input)
    {
        Assert.False(DisplayCalendarSystems.TryNormalizeCalendar(input, out string normalized));
        Assert.Equal(DisplayCalendarSystems.DefaultCalendar, normalized);
    }

    [Theory]
    [InlineData("UTC", "UTC")]
    [InlineData("Etc/UTC", "UTC")]
    [InlineData("Asia/Bangkok", "Asia/Bangkok")]
    [InlineData("Asia/Tokyo", "Asia/Tokyo")]
    [InlineData("Europe/Berlin", "Europe/Berlin")]
    public void TryResolveTimeZone_ResolvesValidIanaTimeZones(string input, string expectedId)
    {
        Assert.True(DisplayCalendarSystems.TryResolveTimeZone(input, out string normalizedId, out var tz));
        Assert.Equal(expectedId, normalizedId);
        Assert.NotNull(tz);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Invalid/Timezone")]
    [InlineData("Asia / Bangkok")]
    public void TryResolveTimeZone_RejectsInvalidTimeZones(string? input)
    {
        Assert.False(DisplayCalendarSystems.TryResolveTimeZone(input, out _, out _));
    }

    [Fact]
    public void FormatDisplayTimestamp_ConvertsTimeZoneAndCalendarEra()
    {
        var utc = new DateTimeOffset(2026, 12, 5, 18, 30, 0, TimeSpan.Zero);

        string gregorianUtc = DisplayCalendarSystems.FormatDisplayTimestamp(utc, DisplayCalendarSystems.Gregorian, "UTC");
        Assert.StartsWith("2026-12-05 18:30:00", gregorianUtc, StringComparison.Ordinal);
        Assert.Contains("UTC+00:00", gregorianUtc, StringComparison.Ordinal);

        // 18:30 UTC on 2026-12-05 is 01:30 on 2026-12-06 in Asia/Bangkok (UTC+7); Buddhist Era 2026 + 543 = 2569
        string buddhistBkk = DisplayCalendarSystems.FormatDisplayTimestamp(utc, DisplayCalendarSystems.Buddhist, "Asia/Bangkok");
        Assert.StartsWith("2569-12-06 01:30:00", buddhistBkk, StringComparison.Ordinal);
        Assert.Contains("UTC+07:00", buddhistBkk, StringComparison.Ordinal);

        string japaneseTokyo = DisplayCalendarSystems.FormatDisplayTimestamp(utc, DisplayCalendarSystems.Japanese, "Asia/Tokyo");
        Assert.Contains("Asia/Tokyo", japaneseTokyo, StringComparison.Ordinal);
        Assert.Contains("UTC+09:00", japaneseTokyo, StringComparison.Ordinal);

        string islamic = DisplayCalendarSystems.FormatDisplayTimestamp(utc, DisplayCalendarSystems.Islamic, "UTC");
        Assert.Contains("UTC+00:00", islamic, StringComparison.Ordinal);

        string roc = DisplayCalendarSystems.FormatDisplayTimestamp(utc, DisplayCalendarSystems.Roc, "Asia/Taipei");
        Assert.Contains("UTC+08:00", roc, StringComparison.Ordinal);
    }

    [Fact]
    public void OtDriftDetector_FromConfiguration_DefaultsToUtcAndHonorsSiteTimeZone()
    {
        // 10:00 UTC is on-shift (08:00-18:00) in UTC, but 19:00 JST (off-shift) in Asia/Tokyo (+9).
        var at10Utc = new DateTimeOffset(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);
        var entry = new TumLogEntry
        {
            EventName = "OT.SETPOINT.CHANGE",
            ClientIp = "10.20.0.5",
            TimestampUtc = at10Utc,
            Attributes = new Dictionary<string, string>
            {
                ["device_id"] = "plc-1",
                ["metric_name"] = "temp_setpoint",
                ["metric_value"] = "4.0"
            }
        };

        var defaultConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:Ot:AuthorizedControllerIps:0"] = "10.20.0.5",
                ["Siem:Ot:ShiftStartHour"] = "8",
                ["Siem:Ot:ShiftEndHour"] = "18"
            })
            .Build();

        var defaultDetector = OtDriftDetector.FromConfiguration(defaultConfig);
        Assert.Empty(defaultDetector.Observe(entry));

        var tokyoConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:Ot:AuthorizedControllerIps:0"] = "10.20.0.5",
                ["Siem:Ot:ShiftStartHour"] = "8",
                ["Siem:Ot:ShiftEndHour"] = "18",
                ["Siem:Ot:SiteTimeZone"] = "Asia/Tokyo"
            })
            .Build();

        var tokyoDetector = OtDriftDetector.FromConfiguration(tokyoConfig);
        var alerts = tokyoDetector.Observe(entry);
        Assert.Single(alerts);
    }

    [Fact]
    public void SettingsController_PersistsAndValidatesDisplayCalendarAndTimeZone()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"tum_cal_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var tumOpts = new TumLogOptions { StorageDirectory = tempDir };
            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });
            var controller = new SettingsController(tumOpts, siemOpts);

            var badCal = controller.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                DisplayCalendar = "Mayan"
            });
            Assert.IsType<BadRequestObjectResult>(badCal);

            var badTz = controller.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                DisplayTimeZone = "Mars/OlympusMons"
            });
            Assert.IsType<BadRequestObjectResult>(badTz);

            var ok = controller.UpdateSystemSettings(new UpdateSystemSettingsRequest
            {
                DisplayCalendar = "Buddhist",
                DisplayTimeZone = "Asia/Bangkok"
            });
            var okResult = Assert.IsType<OkObjectResult>(ok);
            var dto = Assert.IsType<SystemSettingsDto>(okResult.Value);
            Assert.Equal("Buddhist", dto.DisplayCalendar);
            Assert.Equal("Asia/Bangkok", dto.DisplayTimeZone);

            // Reload via a fresh controller instance using the persisted system_settings.json
            var reloadController = new SettingsController(
                new TumLogOptions { StorageDirectory = tempDir },
                Options.Create(new SiemServerOptions { StorageDirectory = tempDir }));
            var getResult = Assert.IsType<OkObjectResult>(reloadController.GetSystemSettings());
            var reloaded = Assert.IsType<SystemSettingsDto>(getResult.Value);
            Assert.Equal("Buddhist", reloaded.DisplayCalendar);
            Assert.Equal("Asia/Bangkok", reloaded.DisplayTimeZone);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async System.Threading.Tasks.Task WormStorageAndLedgerFileOrder_RemainGregorianUtcRegardlessOfDisplaySettings()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"tum_worm_cal_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var originalCulture = CultureInfo.CurrentCulture;
        try
        {
            // Simulate a Buddhist-calendar thread culture and Buddhist/Bangkok display options
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("th-TH");
            var options = new TumLogOptions
            {
                StorageDirectory = tempDir,
                EnableMerkleChaining = true,
                EnableAutoPiiMasking = false
            };

            var utc = new DateTime(2026, 12, 5, 18, 30, 0, DateTimeKind.Utc);
            var chain = new TamperProofLogChain(options);
            // The chain names the daily file by write time (UtcNow), not by the entry's timestamp. The expected
            // names are built here, not with LedgerFileOrder.FileNameFor, so a Buddhist-era regression there still fails.
            static string GregorianName(DateTime d) => "tumlog_" + d.ToString("yyyyMMdd", CultureInfo.InvariantCulture) + ".jsonl";
            string beforeName = GregorianName(DateTime.UtcNow);
            await chain.AppendEntryAsync(new TumLogEntry
            {
                EventName = "AUTH.LOGIN",
                TimestampUtc = utc,
                Attributes = new Dictionary<string, string>
                {
                    ["detail"] = "Gregorian UTC invariant check"
                }
            });

            string afterName = GregorianName(DateTime.UtcNow);

            // Either side of a UTC midnight is fine; a th-TH (Buddhist-era) name such as tumlog_2569xxxx is not.
            string ledgerFile = Assert.Single(Directory.GetFiles(tempDir, "tumlog_*.jsonl"));
            Assert.Contains(Path.GetFileName(ledgerFile), new[] { beforeName, afterName });

            string line = File.ReadAllText(ledgerFile);
            Assert.Contains("2026-12-05T18:30:00", line, StringComparison.Ordinal);
            Assert.DoesNotContain("2569-", line, StringComparison.Ordinal);
        }
        finally
        {
            CultureInfo.CurrentCulture = originalCulture;
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
