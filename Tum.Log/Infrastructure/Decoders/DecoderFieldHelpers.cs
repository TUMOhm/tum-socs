// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Shared field extraction, port parsing, severity normalization, and event classification helpers
    /// used by structured log decoders.
    /// </summary>
    internal static class DecoderFieldHelpers
    {
        public static string? GetFirst(Dictionary<string, string> fields, params string[] keys)
        {
            foreach (string key in keys)
            {
                if (fields.TryGetValue(key, out string? val) && !string.IsNullOrWhiteSpace(val))
                {
                    return val;
                }
            }

            return null;
        }

        public static int? ParsePort(string? raw) =>
            int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int port) && port is >= 0 and <= 65535
                ? port
                : null;

        public static string MapNumericOrTextSeverity(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                return "Information";
            }

            if (int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int num))
            {
                return num switch
                {
                    >= 9 => "Critical",
                    >= 7 => "Error",
                    >= 4 => "Warning",
                    _ => "Information"
                };
            }

            return raw.Trim().ToLowerInvariant() switch
            {
                "very-high" or "critical" or "fatal" or "emerg" or "emergency" or "alert" => "Critical",
                "high" or "error" or "err" or "malicious" => "Error",
                "medium" or "warning" or "warn" or "suspicious" => "Warning",
                "debug" => "Debug",
                "trace" => "Trace",
                _ => "Information"
            };
        }

        public static (string EventName, LogCategory Category) ClassifyActionEvent(
            string prefix,
            string? action,
            string severity)
        {
            if (!string.IsNullOrWhiteSpace(action))
            {
                string act = action.Trim().ToLowerInvariant();
                if (act is "block" or "blocked" or "deny" or "denied" or "drop" or "dropped" or "quarantine"
                    or "reject" or "rejected" or "reset-both" or "reset-client" or "reset-server"
                    or "prevent" or "prevented" or "kill" or "killed")
                {
                    return ($"{prefix}.ACTION.BLOCK", LogCategory.SecurityThreat);
                }

                if (act is "allow" or "allowed" or "accept" or "accepted" or "permit" or "permitted" or "pass")
                {
                    return ($"{prefix}.ACTION.ALLOW", LogCategory.AuditTrail);
                }
            }

            return severity is "Critical" or "Error"
                ? ($"{prefix}.SECURITY.ALERT", LogCategory.SecurityThreat)
                : ($"{prefix}.EVENT", LogCategory.AuditTrail);
        }
    }
}
