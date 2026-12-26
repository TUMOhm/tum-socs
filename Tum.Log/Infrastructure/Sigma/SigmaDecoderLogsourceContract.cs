// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Canonical set of lowercase <c>logsource</c> (<c>product</c>, <c>service</c>, <c>category</c>) values emitted
    /// by TUM-OpenSIEM's built-in log decoders, OTLP parser, and native endpoint agent readers.
    /// Used by <see cref="SigmaRuleCompatibilityValidator"/> to flag external Sigma rules targeting log sources
    /// that no built-in decoder currently produces.
    /// </summary>
    public static class SigmaDecoderLogsourceContract
    {
        private static readonly HashSet<string> ProductSet = new(StringComparer.OrdinalIgnoreCase)
        {
            "tumlog",
            "windows",
            "linux",
            "kubernetes",
            "java",
            "php",
            "azure",
            "checkpoint",
            "cisco",
            "crowdstrike",
            "fortigate",
            "huawei",
            "m365",
            "mikrotik",
            "paloalto",
            "sangfor",
            "sentinelone",
            "sophos",
            "suricata"
        };

        private static readonly HashSet<string> ServiceSet = new(StringComparer.OrdinalIgnoreCase)
        {
            "sysmon",
            "security",
            "system",
            "application",
            "windows",
            "auditd",
            "sshd",
            "sudo",
            "systemd-journald",
            "audit",
            "spring-boot",
            "php",
            "php-fpm",
            "webserver",
            "firewall",
            "ufw",
            "iptables",
            "pf",
            "cef",
            "leef",
            "pan-os",
            "qradar",
            "syslog",
            "json",
            "otlp",
            "fim",
            "ocsf-ai",
            "ot-modbus",
            "ot-bacnet",
            "ot-mqtt",
            "asa",
            "auditlogs",
            "dhcp",
            "eve",
            "falcon",
            "fortios",
            "mgmt",
            "ngaf",
            "signinlogs",
            "threat",
            "threat_detection",
            "threats",
            "traffic",
            "usg",
            "xg"
        };

        private static readonly HashSet<string> CategorySet = new(StringComparer.OrdinalIgnoreCase)
        {
            "process_creation",
            "network_connection",
            "process_access",
            "file_event",
            "registry_event",
            "authentication",
            "webserver",
            "firewall",
            "application",
            "kubernetes_audit",
            "file_modification",
            "ai_workload",
            "ot",
            "antimalware",
            "audit",
            "dhcp",
            "dns",
            "edr",
            "http",
            "ids",
            "tls"
        };

        /// <summary>Sorted canonical list of <c>logsource.product</c> values emitted by built-in decoders.</summary>
        public static IReadOnlyList<string> KnownProducts { get; } =
            ProductSet.OrderBy(x => x, StringComparer.Ordinal).ToArray();

        /// <summary>Sorted canonical list of <c>logsource.service</c> values emitted by built-in decoders.</summary>
        public static IReadOnlyList<string> KnownServices { get; } =
            ServiceSet.OrderBy(x => x, StringComparer.Ordinal).ToArray();

        /// <summary>Sorted canonical list of <c>logsource.category</c> values emitted by built-in decoders.</summary>
        public static IReadOnlyList<string> KnownCategories { get; } =
            CategorySet.OrderBy(x => x, StringComparer.Ordinal).ToArray();

        public static bool IsKnownProduct(string? product) => IsWildcardOrInSet(product, ProductSet);

        public static bool IsKnownService(string? service) => IsWildcardOrInSet(service, ServiceSet);

        public static bool IsKnownCategory(string? category) => IsWildcardOrInSet(category, CategorySet);

        private static bool IsWildcardOrInSet(string? value, HashSet<string> set)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return true;
            }

            string trimmed = value.Trim();
            return trimmed == "*" || set.Contains(trimmed);
        }
    }
}
