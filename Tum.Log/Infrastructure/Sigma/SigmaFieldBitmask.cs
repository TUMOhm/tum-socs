// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Collections.Generic;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Shared 18-bit required-field bitmask definitions used by both the compiled hot path (<see cref="SigmaRuleEngine"/>)
    /// and the separate cold-path sandbox tracer (<see cref="SigmaExplainTracer"/>) so required-field semantics never drift.
    /// </summary>
    internal static class SigmaFieldBitmask
    {
        private static readonly string[] BitFieldNames =
        [
            nameof(TumLogEntry.EventName),
            nameof(TumLogEntry.PayloadSanitized),
            nameof(TumLogEntry.ClientIp),
            nameof(TumLogEntry.RequestPath),
            nameof(TumLogEntry.HttpMethod),
            nameof(TumLogEntry.StatusCode),
            nameof(TumLogEntry.UserId),
            nameof(TumLogEntry.Severity),
            nameof(TumLogEntry.StandardAction),
            nameof(TumLogEntry.ApplicationName),
            nameof(TumLogEntry.Environment),
            TumLogAttributes.ParentImage,
            TumLogAttributes.Image,
            TumLogAttributes.DestinationIp,
            TumLogAttributes.DestinationPort,
            TumLogAttributes.BytesReceived,
            TumLogAttributes.Hostname,
            TumLogAttributes.ProcessId
        ];

        public static ulong GetFieldBitMask(string fieldName)
        {
            if (!SigmaFieldMap.TryResolve(fieldName, out string mapped))
            {
                return 0UL;
            }

            int bit = mapped switch
            {
                nameof(TumLogEntry.EventName) => 0,
                nameof(TumLogEntry.PayloadSanitized) => 1,
                nameof(TumLogEntry.ClientIp) => 2,
                nameof(TumLogEntry.RequestPath) => 3,
                nameof(TumLogEntry.HttpMethod) => 4,
                nameof(TumLogEntry.StatusCode) => 5,
                nameof(TumLogEntry.UserId) => 6,
                nameof(TumLogEntry.Severity) => 7,
                nameof(TumLogEntry.StandardAction) => 8,
                nameof(TumLogEntry.ApplicationName) => 9,
                nameof(TumLogEntry.Environment) => 10,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.ParentImage => 11,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.Image => 12,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.DestinationIp => 13,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.DestinationPort => 14,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.BytesReceived => 15,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.Hostname => 16,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.ProcessId => 17,
                _ => -1
            };

            return bit >= 0 ? (1UL << bit) : 0UL;
        }

        public static ulong ComputePresentFieldsMask(TumLogEntry entry)
        {
            ulong mask = 0UL;
            if (entry.EventName != null) mask |= 1UL << 0;
            if (entry.PayloadSanitized != null) mask |= 1UL << 1;
            if (entry.ClientIp != null) mask |= 1UL << 2;
            if (entry.RequestPath != null) mask |= 1UL << 3;
            if (entry.HttpMethod != null) mask |= 1UL << 4;
            if (entry.StatusCode.HasValue) mask |= 1UL << 5;
            if (entry.UserId != null) mask |= 1UL << 6;
            if (entry.Severity != null) mask |= 1UL << 7;
            if (entry.StandardAction != null) mask |= 1UL << 8;
            if (entry.ApplicationName != null) mask |= 1UL << 9;
            if (entry.Environment != null) mask |= 1UL << 10;

            if (entry.Attributes is { Count: > 0 })
            {
                if (TumLogAttributes.Get(entry, TumLogAttributes.ParentImage) != null) mask |= 1UL << 11;
                if (TumLogAttributes.Get(entry, TumLogAttributes.Image) != null) mask |= 1UL << 12;
                if (TumLogAttributes.Get(entry, TumLogAttributes.DestinationIp) != null) mask |= 1UL << 13;
                if (TumLogAttributes.Get(entry, TumLogAttributes.DestinationPort) != null) mask |= 1UL << 14;
                if (TumLogAttributes.Get(entry, TumLogAttributes.BytesReceived) != null) mask |= 1UL << 15;
                if (TumLogAttributes.Get(entry, TumLogAttributes.Hostname) != null) mask |= 1UL << 16;
                if (TumLogAttributes.Get(entry, TumLogAttributes.ProcessId) != null) mask |= 1UL << 17;
            }

            return mask;
        }

        public static List<string> GetFieldNames(ulong mask)
        {
            var names = new List<string>();
            for (int i = 0; i < BitFieldNames.Length; i++)
            {
                if ((mask & (1UL << i)) != 0UL)
                {
                    names.Add(BitFieldNames[i]);
                }
            }

            return names;
        }
    }
}
