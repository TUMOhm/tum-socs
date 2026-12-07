// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Supported display calendar / year-era systems and IANA/system timezone helpers for UI and human-readable exports.
/// Internal WORM ledgers, Merkle chains, and wire contracts MUST remain strictly Gregorian UTC ISO-8601.
/// </summary>
public static class DisplayCalendarSystems
{
    public const string Gregorian = "Gregorian";
    public const string Buddhist = "Buddhist";
    public const string Japanese = "Japanese";
    public const string Islamic = "Islamic";
    public const string Roc = "Roc";

    public const string DefaultCalendar = Gregorian;
    public const string DefaultTimeZone = "UTC";

    public static readonly IReadOnlyList<string> SupportedCalendars =
    [
        Gregorian,
        Buddhist,
        Japanese,
        Islamic,
        Roc
    ];

    private static readonly Dictionary<string, string> CanonicalLookup =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [Gregorian] = Gregorian,
            [Buddhist] = Buddhist,
            [Japanese] = Japanese,
            [Islamic] = Islamic,
            [Roc] = Roc
        };

    public static bool TryNormalizeCalendar(string? raw, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            normalized = DefaultCalendar;
            return false;
        }

        string trimmed = raw.Trim();
        if (CanonicalLookup.TryGetValue(trimmed, out var canonical))
        {
            normalized = canonical;
            return true;
        }

        normalized = DefaultCalendar;
        return false;
    }

    public static bool TryResolveTimeZone(string? raw, out string normalizedId, out TimeZoneInfo timeZone)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            normalizedId = DefaultTimeZone;
            timeZone = TimeZoneInfo.Utc;
            return false;
        }

        string trimmed = raw.Trim();
        if (trimmed.Length > 100 || trimmed.Any(char.IsWhiteSpace))
        {
            normalizedId = DefaultTimeZone;
            timeZone = TimeZoneInfo.Utc;
            return false;
        }

        if (string.Equals(trimmed, "UTC", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(trimmed, "Etc/UTC", StringComparison.OrdinalIgnoreCase))
        {
            normalizedId = "UTC";
            timeZone = TimeZoneInfo.Utc;
            return true;
        }

        if (TimeZoneInfo.TryFindSystemTimeZoneById(trimmed, out var resolved))
        {
            normalizedId = trimmed;
            timeZone = resolved;
            return true;
        }

        normalizedId = DefaultTimeZone;
        timeZone = TimeZoneInfo.Utc;
        return false;
    }

    /// <summary>
    /// Formats a UTC timestamp for human-readable reports/exports using the configured display calendar and timezone.
    /// Never use this for WORM storage, Merkle hashing, or API JSON wire timestamps.
    /// </summary>
    public static string FormatDisplayTimestamp(DateTimeOffset utcTimestamp, string? calendar, string? timeZoneId)
    {
        string resolvedCalendar = TryNormalizeCalendar(calendar, out var normCal) ? normCal : DefaultCalendar;
        _ = TryResolveTimeZone(timeZoneId, out var resolvedTzId, out var tz);

        DateTimeOffset local = TimeZoneInfo.ConvertTime(utcTimestamp, tz);
        CultureInfo culture = CreateCalendarCulture(resolvedCalendar);
        string pattern = resolvedCalendar == Japanese ? "gg yyyy-MM-dd HH:mm:ss" : "yyyy-MM-dd HH:mm:ss";

        string offsetSign = local.Offset >= TimeSpan.Zero ? "+" : "-";
        TimeSpan absOffset = local.Offset.Duration();
        string offsetStr = $"{offsetSign}{absOffset.Hours:00}:{absOffset.Minutes:00}";

        return $"{local.DateTime.ToString(pattern, culture)} ({resolvedTzId}, UTC{offsetStr})";
    }

    private static CultureInfo CreateCalendarCulture(string canonicalCalendar)
    {
        switch (canonicalCalendar)
        {
            case Buddhist:
            {
                var c = (CultureInfo)CultureInfo.GetCultureInfo("th-TH").Clone();
                c.DateTimeFormat.Calendar = new ThaiBuddhistCalendar();
                return c;
            }
            case Japanese:
            {
                var c = (CultureInfo)CultureInfo.GetCultureInfo("ja-JP").Clone();
                c.DateTimeFormat.Calendar = new JapaneseCalendar();
                return c;
            }
            case Islamic:
            {
                var c = (CultureInfo)CultureInfo.GetCultureInfo("ar-SA").Clone();
                c.DateTimeFormat.Calendar = new UmAlQuraCalendar();
                return c;
            }
            case Roc:
            {
                var c = (CultureInfo)CultureInfo.GetCultureInfo("zh-TW").Clone();
                c.DateTimeFormat.Calendar = new TaiwanCalendar();
                return c;
            }
            default:
                return CultureInfo.InvariantCulture;
        }
    }
}
