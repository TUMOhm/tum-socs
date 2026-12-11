// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Names and orders the daily ledger files (<c>tumlog_yyyyMMdd.jsonl</c>). Names use the Gregorian calendar
    /// whatever the server culture is. Earlier versions formatted the date with the current culture, so a th-TH
    /// server wrote Thai Buddhist-era years (<c>tumlog_25691202.jsonl</c> for 2 Dec 2026); ordering by name alone would
    /// then put every new file before every old one and break the chain. Files are ordered by calendar day instead (a
    /// year of 2400 or more is read as Buddhist era, 543 years ahead), the old-style file first on a shared day.
    /// </summary>
    public static class LedgerFileOrder
    {
        private const string Prefix = "tumlog_";
        private const string Suffix = ".jsonl";
        private const int BuddhistEraOffset = 543;
        private const int FirstBuddhistEraYear = 2400;

        /// <summary>The ledger file name for the UTC day of <paramref name="utc"/>.</summary>
        public static string FileNameFor(DateTime utc) => Prefix + utc.ToString("yyyyMMdd", CultureInfo.InvariantCulture) + Suffix;

        /// <summary>Orders ledger file names (or paths) by the day they cover; unrecognised names go last, by name.</summary>
        public static IComparer<string> Comparer { get; } = Comparer<string>.Create(Compare);

        /// <summary>Sorts ledger file names or paths into chain order.</summary>
        public static List<string> Sort(IEnumerable<string> files)
        {
            var list = new List<string>(files);
            list.Sort(Comparer);
            return list;
        }

        /// <summary>
        /// Parses the Gregorian UTC calendar day covered by a ledger file name or path (<c>tumlog_yyyyMMdd.jsonl</c>,
        /// normalizing legacy Buddhist-era years).
        /// </summary>
        public static bool TryParseDate(string? path, out DateOnly day)
            => TryParse(path, out day, out _);

        /// <summary>
        /// Parses the Gregorian UTC calendar day covered by a ledger file name or path and reports whether the file
        /// name used the legacy Buddhist-era year format.
        /// </summary>
        public static bool TryParseDate(string? path, out DateOnly day, out bool buddhistEra)
            => TryParse(path, out day, out buddhistEra);

        /// <summary>
        /// Returns true only for a bare, traversal-safe daily ledger file name (<c>tumlog_yyyyMMdd.jsonl</c>).
        /// </summary>
        public static bool IsSafeSegmentFileName(string? fileName)
        {
            if (string.IsNullOrWhiteSpace(fileName))
            {
                return false;
            }

            if (fileName.IndexOfAny(['/', '\\', ':', '\0']) >= 0 ||
                fileName.Contains("..", StringComparison.Ordinal))
            {
                return false;
            }

            if (!string.Equals(Path.GetFileName(fileName), fileName, StringComparison.Ordinal))
            {
                return false;
            }

            return TryParse(fileName, out _, out _);
        }

        private static int Compare(string? a, string? b)
        {
            bool parsedA = TryParse(a, out DateOnly dayA, out bool legacyA);
            bool parsedB = TryParse(b, out DateOnly dayB, out bool legacyB);
            if (parsedA != parsedB)
            {
                return parsedA ? -1 : 1;
            }

            if (parsedA)
            {
                int byDay = dayA.CompareTo(dayB);
                if (byDay != 0)
                {
                    return byDay;
                }

                if (legacyA != legacyB)
                {
                    return legacyA ? -1 : 1;   // the day's Buddhist-era file was written before the upgrade
                }
            }

            return StringComparer.OrdinalIgnoreCase.Compare(Path.GetFileName(a), Path.GetFileName(b));
        }

        private static bool TryParse(string? path, out DateOnly day, out bool buddhistEra)
        {
            day = default;
            buddhistEra = false;
            string name = Path.GetFileName(path) ?? string.Empty;
            if (name.Length != Prefix.Length + 8 + Suffix.Length ||
                !name.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase) ||
                !name.EndsWith(Suffix, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            ReadOnlySpan<char> digits = name.AsSpan(Prefix.Length, 8);
            if (!int.TryParse(digits[..4], NumberStyles.None, CultureInfo.InvariantCulture, out int year) ||
                !int.TryParse(digits.Slice(4, 2), NumberStyles.None, CultureInfo.InvariantCulture, out int month) ||
                !int.TryParse(digits.Slice(6, 2), NumberStyles.None, CultureInfo.InvariantCulture, out int dayOfMonth))
            {
                return false;
            }

            if (year >= FirstBuddhistEraYear)
            {
                year -= BuddhistEraOffset;
                buddhistEra = true;
            }

            if (month is < 1 or > 12 || year is < 1 or > 9999 || dayOfMonth < 1 || dayOfMonth > DateTime.DaysInMonth(year, month))
            {
                return false;
            }

            day = new DateOnly(year, month, dayOfMonth);
            return true;
        }
    }
}
