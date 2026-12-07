// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Net;
using Microsoft.Extensions.Configuration;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>Write side of the OT drift engine: the ingestion pipeline feeds each event in.</summary>
public interface IOtDriftObserver
{
    IReadOnlyList<OtDriftAlert> Observe(TumLogEntry e);
}

/// <summary>
/// Deterministic statistical baseline for OT telemetry (no machine learning): an exponentially weighted mean and
/// variance per (device, metric, shift). It stays silent while learning (fewer than <see cref="MinSamples"/> samples),
/// and alerts when |z| exceeds <see cref="ZThreshold"/> on <see cref="StreakToAlert"/> consecutive samples while the
/// zone's door is closed. A drift within <see cref="DoorWindow"/> of a door opening is reported as the ordered pair
/// door-then-drift. Writes and setpoint changes from a host outside <c>Siem:Ot:AuthorizedControllerIps</c> are
/// Critical (an empty list authorizes nobody: fail closed); setpoint changes outside the shift are High.
/// </summary>
public sealed class OtDriftDetector : IOtDriftMonitor, IOtDriftObserver
{
    public const int MinSamples = OtBaseline.MinSamples;
    public const double ZThreshold = 3.5;
    public const int StreakToAlert = 3;
    public const double Alpha = 0.05;
    public static readonly TimeSpan DoorWindow = TimeSpan.FromMinutes(15);
    private const int MaxAlertsKept = 500;

    private readonly object _lock = new();
    private readonly Dictionary<(string Device, string Metric, string Shift), OtBaseline> _baselines = new();
    private readonly Dictionary<string, (bool Open, DateTimeOffset LastOpenedUtc)> _doors = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<OtDriftAlert> _alerts = new();
    private readonly HashSet<IPAddress> _authorized;
    private readonly int _shiftStartHour;
    private readonly int _shiftEndHour;
    private readonly TimeSpan _siteOffset;
    private readonly TimeZoneInfo? _siteTimeZone;

    public OtDriftDetector(
        IEnumerable<string>? authorizedControllerIps = null,
        int shiftStartHour = 8,
        int shiftEndHour = 18,
        TimeSpan? siteUtcOffset = null,
        TimeZoneInfo? siteTimeZone = null)
    {
        _authorized = (authorizedControllerIps ?? []).Select(s => IPAddress.TryParse(s.Trim(), out var ip)
            ? Normalize(ip)
            : throw new InvalidOperationException($"Siem:Ot:AuthorizedControllerIps entry '{s}' is not an IP address.")).ToHashSet();
        _shiftStartHour = shiftStartHour;
        _shiftEndHour = shiftEndHour;
        _siteOffset = siteUtcOffset ?? TimeSpan.Zero;
        _siteTimeZone = siteTimeZone ?? (siteUtcOffset.HasValue ? null : TimeZoneInfo.Utc);
    }

    /// <summary>Reads <c>Siem:Ot:AuthorizedControllerIps</c>, <c>ShiftStartHour</c>, <c>ShiftEndHour</c>, <c>SiteTimeZone</c> (or <c>Siem:DisplayTimeZone</c> / legacy <c>SiteUtcOffsetHours</c>).</summary>
    public static OtDriftDetector FromConfiguration(IConfiguration c)
    {
        var authorizedIps = c.GetSection("Siem:Ot:AuthorizedControllerIps").Get<string[]>();
        int shiftStart = c.GetValue("Siem:Ot:ShiftStartHour", 8);
        int shiftEnd = c.GetValue("Siem:Ot:ShiftEndHour", 18);

        string? otSiteTz = c["Siem:Ot:SiteTimeZone"];
        if (!string.IsNullOrWhiteSpace(otSiteTz))
        {
            if (!DisplayCalendarSystems.TryResolveTimeZone(otSiteTz, out _, out var tz))
            {
                throw new InvalidOperationException($"Configured OT site timezone '{otSiteTz}' is not a valid IANA or system timezone ID.");
            }

            return new OtDriftDetector(authorizedIps, shiftStart, shiftEnd, siteTimeZone: tz);
        }

        if (c.GetSection("Siem:Ot:SiteUtcOffsetHours").Exists())
        {
            return new OtDriftDetector(
                authorizedIps,
                shiftStart,
                shiftEnd,
                siteUtcOffset: TimeSpan.FromHours(c.GetValue("Siem:Ot:SiteUtcOffsetHours", 0.0)));
        }

        string? displayTz = c["Siem:DisplayTimeZone"];
        if (!string.IsNullOrWhiteSpace(displayTz))
        {
            if (!DisplayCalendarSystems.TryResolveTimeZone(displayTz, out _, out var tz))
            {
                throw new InvalidOperationException($"Configured OT site timezone '{displayTz}' is not a valid IANA or system timezone ID.");
            }

            return new OtDriftDetector(authorizedIps, shiftStart, shiftEnd, siteTimeZone: tz);
        }

        return new OtDriftDetector(authorizedIps, shiftStart, shiftEnd, siteTimeZone: TimeZoneInfo.Utc);
    }

    private enum OtKind { Write, Setpoint, Door, Sample }

    /// <summary>The OT events the engine reads; anything else is not OT telemetry and is passed over.</summary>
    private static readonly IReadOnlyDictionary<string, OtKind> Kinds = new Dictionary<string, OtKind>(StringComparer.Ordinal)
    {
        ["OT.COMMAND.WRITE"] = OtKind.Write,
        ["OT.SETPOINT.CHANGE"] = OtKind.Setpoint,
        ["OT.DOOR.STATE"] = OtKind.Door,
        ["OT.TELEMETRY.SAMPLE"] = OtKind.Sample
    };

    /// <summary>Observes one event; returns the alerts it completes (empty for non-OT events).</summary>
    public IReadOnlyList<OtDriftAlert> Observe(TumLogEntry e)
    {
        // Dispatch by lookup on the four OT event names; the telemetry selects which check runs, never whether one
        // is skipped for an OT event.
        var attributes = e.Attributes ?? new Dictionary<string, string>();
        string device = attributes.TryGetValue("device_id", out var id) ? id?.Trim() ?? string.Empty : string.Empty;
        if (!Kinds.TryGetValue(e.EventName ?? string.Empty, out var kind) || device.Length == 0)
        {
            return Array.Empty<OtDriftAlert>();
        }

        attributes.TryGetValue("metric_name", out var metric);
        string zone = attributes.TryGetValue("facility_zone", out var z) && !string.IsNullOrWhiteSpace(z) ? z : device;
        bool offShift = IsOffShift(e.TimestampUtc);
        var found = new List<OtDriftAlert>();

        lock (_lock)
        {
            switch (kind)
            {
                case OtKind.Write:
                case OtKind.Setpoint:
                    if (!IsAuthorized(e.ClientIp))
                    {
                        found.Add(new("unauthorized-write", "Critical", device, metric,
                            $"{e.EventName} on {device} from {e.ClientIp ?? "unknown"}, which is not an authorized controller", e.TimestampUtc, e.LogId));
                    }

                    if (kind == OtKind.Setpoint && offShift)
                    {
                        found.Add(new("off-shift-setpoint", "High", device, metric,
                            $"Setpoint change on {device} ({metric}) outside the {_shiftStartHour:00}:00–{_shiftEndHour:00}:00 shift", e.TimestampUtc, e.LogId));
                    }

                    break;
                case OtKind.Door:
                    ObserveDoor(zone, e);
                    break;
                case OtKind.Sample when IsDoorMetric(metric):
                    ObserveDoor(zone, e);
                    break;
                case OtKind.Sample:
                    if (!string.IsNullOrWhiteSpace(metric) && Value(e) is double x)
                    {
                        found.AddRange(ObserveSample(device, metric, zone, offShift ? "off-shift" : "on-shift", x, e));
                    }

                    break;
            }

            _alerts.AddRange(found);
            if (_alerts.Count > MaxAlertsKept)
            {
                _alerts.RemoveRange(0, _alerts.Count - MaxAlertsKept);
            }
        }

        return found;
    }

    private void ObserveDoor(string zone, TumLogEntry e)
    {
        if (Value(e) is double v)
        {
            bool open = v >= 0.5;
            var prior = _doors.TryGetValue(zone, out var d) ? d : (Open: false, LastOpenedUtc: DateTimeOffset.MinValue);
            // Only the closed-to-open transition is the opening; repeated "open" readings keep its time.
            _doors[zone] = (open, open && !prior.Open ? e.TimestampUtc : prior.LastOpenedUtc);
        }
    }

    private IEnumerable<OtDriftAlert> ObserveSample(string device, string metric, string zone, string shift, double x, TumLogEntry e)
    {
        var key = Key(device, metric, shift);
        if (!_baselines.TryGetValue(key, out var b))
        {
            b = new OtBaseline { DeviceId = device, MetricName = metric, Shift = shift, Mean = x };
            _baselines[key] = b;
        }

        var door = _doors.TryGetValue(zone, out var d) ? d : (Open: false, LastOpenedUtc: DateTimeOffset.MinValue);
        // A constant baseline (variance 0) has no spread: any different value is out of range, the same value is not.
        double z = b.Variance > 0 ? (x - b.Mean) / Math.Sqrt(b.Variance) : Math.Abs(x - b.Mean) <= 1e-12 ? 0 : Math.Sign(x - b.Mean) * double.PositiveInfinity;
        bool beyond = b.Samples >= MinSamples && Math.Abs(z) > ZThreshold;

        if (beyond && door.Open)
        {
            b.Streak = 0;   // an open door explains the swing
            yield break;
        }

        if (!beyond)
        {
            b.Streak = 0;
            Update(b, x);   // only in-range samples teach the baseline, so a drift cannot normalize itself
            yield break;
        }

        b.Streak++;
        if (b.Streak != StreakToAlert)
        {
            yield break;
        }

        string zText = double.IsInfinity(z) ? (z > 0 ? "+inf, constant baseline" : "-inf, constant baseline") : z.ToString("0.0", CultureInfo.InvariantCulture);
        bool afterDoor = e.TimestampUtc - door.LastOpenedUtc <= DoorWindow && door.LastOpenedUtc <= e.TimestampUtc;
        yield return afterDoor
            ? new OtDriftAlert("door-then-drift", "High", device, metric,
                $"{metric} on {device} drifted (z={zText}, {StreakToAlert} samples) within {DoorWindow.TotalMinutes:0} min of the {zone} door opening", e.TimestampUtc, e.LogId)
            : new OtDriftAlert("drift", "High", device, metric,
                $"{metric} on {device} drifted from its {b.Shift} baseline (mean {b.Mean.ToString("0.##", CultureInfo.InvariantCulture)}, z={zText}, {StreakToAlert} samples, door closed)", e.TimestampUtc, e.LogId);
    }

    private static void Update(OtBaseline b, double x)
    {
        if (b.Samples == 0)
        {
            b.Mean = x;
        }
        else
        {
            double diff = x - b.Mean;
            double incr = Alpha * diff;
            b.Mean += incr;
            b.Variance = (1 - Alpha) * (b.Variance + diff * incr);
        }

        b.Samples++;
    }

    public IReadOnlyList<OtBaseline> Baselines()
    {
        lock (_lock)
        {
            return _baselines.Values.Select(Copy).OrderBy(b => b.DeviceId).ThenBy(b => b.MetricName).ThenBy(b => b.Shift).ToList();
        }
    }

    public IReadOnlyList<OtDriftAlert> RecentAlerts(int limit = 100)
    {
        lock (_lock)
        {
            return _alerts.AsEnumerable().Reverse().Take(Math.Clamp(limit, 1, MaxAlertsKept)).ToList();
        }
    }

    /// <summary>Drops a device's baselines so it relearns (after maintenance or recalibration).</summary>
    public int Reset(string deviceId)
    {
        lock (_lock)
        {
            var keys = _baselines.Where(kv => string.Equals(kv.Value.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase)).Select(kv => kv.Key).ToList();
            keys.ForEach(k => _baselines.Remove(k));
            return keys.Count;
        }
    }

    /// <summary>Restores persisted baselines (startup).</summary>
    public void Load(IEnumerable<OtBaseline> baselines)
    {
        lock (_lock)
        {
            foreach (var b in baselines.Where(b => !string.IsNullOrWhiteSpace(b.DeviceId) && !string.IsNullOrWhiteSpace(b.MetricName)))
            {
                // Restored after an outage: keep whichever baseline has learned more (stored, or relearned meanwhile).
                var key = Key(b.DeviceId, b.MetricName, b.Shift);
                if (!_baselines.TryGetValue(key, out var existing) || existing.Samples < b.Samples)
                {
                    _baselines[key] = Copy(b);
                }
            }
        }
    }

    private bool IsAuthorized(string? source)
        => source != null && IPAddress.TryParse(source, out var ip) && _authorized.Contains(Normalize(ip));

    private bool IsOffShift(DateTimeOffset at)
    {
        int hour = _siteTimeZone != null
            ? TimeZoneInfo.ConvertTime(at, _siteTimeZone).Hour
            : at.ToOffset(_siteOffset).Hour;
        return _shiftStartHour <= _shiftEndHour
            ? hour < _shiftStartHour || hour >= _shiftEndHour
            : hour < _shiftStartHour && hour >= _shiftEndHour;   // a shift across midnight
    }

    /// <summary>Door-state metrics by name (outdoor_temp is a temperature, not a door).</summary>
    private static readonly HashSet<string> DoorMetrics = new(StringComparer.OrdinalIgnoreCase) { "door_open", "door_state", "door_status", "door" };

    private static bool IsDoorMetric(string? metric) => metric != null && DoorMetrics.Contains(metric.Trim());

    /// <summary>A structured, case-insensitive key: device "plc|temp" + metric "c" never collides with "plc" + "temp|c".</summary>
    private static (string, string, string) Key(string device, string metric, string shift)
        => (device.Trim().ToUpperInvariant(), metric.Trim().ToUpperInvariant(), shift.ToUpperInvariant());

    private static double? Value(TumLogEntry e)
        => e.Attributes!.TryGetValue("metric_value", out var v) && double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out double d) && double.IsFinite(d) ? d : null;

    private static IPAddress Normalize(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    private static OtBaseline Copy(OtBaseline b) => new()
    {
        TenantId = b.TenantId, DeviceId = b.DeviceId, MetricName = b.MetricName, Shift = b.Shift, Mean = b.Mean, Variance = b.Variance, Samples = b.Samples, Streak = b.Streak
    };
}
