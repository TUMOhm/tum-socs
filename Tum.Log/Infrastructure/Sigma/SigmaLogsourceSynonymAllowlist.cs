// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Strict, built-in allowlist of well-known logsource synonyms (for example <c>k8s</c> and <c>kube</c> for
    /// <c>kubernetes</c>). It is the only source of alias suggestions: there is no fuzzy or edit-distance matching, so a
    /// near-miss spelling never produces a suggestion. Keys and targets are canonical lowercase values.
    /// </summary>
    public static class SigmaLogsourceSynonymAllowlist
    {
        public const string ProductDimension = "product";
        public const string ServiceDimension = "service";
        public const string CategoryDimension = "category";

        public static IReadOnlyDictionary<string, string> Products { get; } = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["k8s"] = "kubernetes",
            ["kube"] = "kubernetes",
            ["win"] = "windows",
            ["mswindows"] = "windows",
            ["ms-windows"] = "windows",
            ["win32"] = "windows",
            ["httpd"] = "apache",
            ["apache2"] = "apache",
            ["openresty"] = "nginx"
        };

        public static IReadOnlyDictionary<string, string> Services { get; } = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["kube_api"] = "kube-apiserver",
            ["kubeapi"] = "kube-apiserver",
            ["openssh"] = "sshd",
            ["ssh"] = "sshd",
            ["pwsh"] = "powershell",
            ["microsoft-windows-sysmon"] = "sysmon",
            ["microsoft-windows-security-auditing"] = "security",
            ["microsoft-windows-powershell"] = "powershell"
        };

        public static IReadOnlyDictionary<string, string> Categories { get; } = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["proc_creation"] = "process_creation",
            ["process_create"] = "process_creation",
            ["web"] = "webserver",
            ["http"] = "webserver",
            ["fw"] = "firewall",
            ["net_connection"] = "network_connection"
        };

        /// <summary>Returns the allowlist for <paramref name="dimension"/> (<c>product</c>, <c>service</c> or <c>category</c>).</summary>
        public static IReadOnlyDictionary<string, string> ForDimension(string dimension) => dimension switch
        {
            ProductDimension => Products,
            ServiceDimension => Services,
            CategoryDimension => Categories,
            _ => throw new ArgumentOutOfRangeException(nameof(dimension), dimension, "Unknown logsource dimension.")
        };

        /// <summary>Looks up the allowlisted canonical target for an exact (already lowercase) value.</summary>
        public static bool TryGetTarget(string dimension, string? value, out string target)
        {
            target = string.Empty;
            if (string.IsNullOrEmpty(value))
            {
                return false;
            }

            if (!ForDimension(dimension).TryGetValue(value, out string? found))
            {
                return false;
            }

            target = found;
            return true;
        }
    }
}
