// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.IO;
using System.Text.Json;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging;

/// <summary>
/// Persists and restores operator-updated <see cref="TumLogOptions"/> compliance policies
/// (<c>compliance_policy.json</c>) at server startup before ingestion pipelines begin processing events.
/// </summary>
public static class CompliancePolicyPersistence
{
    public const string PolicyFileName = "compliance_policy.json";
    private static readonly object PolicyLock = new();

    public static void ApplyIfPresent(TumLogOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.StorageDirectory))
        {
            return;
        }

        string path = Path.Combine(options.StorageDirectory, PolicyFileName);
        lock (PolicyLock)
        {
            if (!File.Exists(path))
            {
                return;
            }

            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(path));
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    return;
                }

                if (TryGetBoolean(root, nameof(TumLogOptions.EnableAutoPiiMasking), out bool autoMask))
                {
                    options.EnableAutoPiiMasking = autoMask;
                }

                if (root.TryGetProperty(nameof(TumLogOptions.WormRetentionDays), out var retention) &&
                    retention.ValueKind == JsonValueKind.Number &&
                    retention.TryGetInt32(out int days) &&
                    days is >= 1 and <= 36500)
                {
                    options.WormRetentionDays = days;
                }

                if (root.TryGetProperty(nameof(TumLogOptions.NtpServerHost), out var ntp) &&
                    ntp.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrWhiteSpace(ntp.GetString()))
                {
                    options.NtpServerHost = ntp.GetString()!.Trim();
                }

                if (TryGetBoolean(root, nameof(TumLogOptions.MaskThaiNationalId), out bool maskId))
                {
                    options.MaskThaiNationalId = maskId;
                }

                if (TryGetBoolean(root, nameof(TumLogOptions.MaskCreditCard), out bool maskCard))
                {
                    options.MaskCreditCard = maskCard;
                }

                if (TryGetBoolean(root, nameof(TumLogOptions.MaskPhoneNumber), out bool maskPhone))
                {
                    options.MaskPhoneNumber = maskPhone;
                }

                if (TryGetBoolean(root, nameof(TumLogOptions.MaskEmailAddress), out bool maskEmail))
                {
                    options.MaskEmailAddress = maskEmail;
                }

                if (TryGetBoolean(root, nameof(TumLogOptions.MaskPassportNumber), out bool maskPassport))
                {
                    options.MaskPassportNumber = maskPassport;
                }

                if (TryGetBoolean(root, nameof(TumLogOptions.MaskBearerToken), out bool maskBearer))
                {
                    options.MaskBearerToken = maskBearer;
                }

                if (TryGetBoolean(root, nameof(TumLogOptions.MaskSecretsAndPasswords), out bool maskSecrets))
                {
                    options.MaskSecretsAndPasswords = maskSecrets;
                }
            }
            catch
            {
                // Keep configured baseline options if persisted policy JSON is malformed or temporarily unreadable.
            }
        }
    }

    private static bool TryGetBoolean(JsonElement root, string propertyName, out bool value)
    {
        if (root.TryGetProperty(propertyName, out var el) &&
            el.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            value = el.GetBoolean();
            return true;
        }

        value = false;
        return false;
    }

    public static bool TryReadGovernancePolicy(
        string? storageDirectory,
        out string? retentionPolicyName,
        out int? advisoryMinRetentionDays,
        out bool? enforcePolicyFloor,
        out int? maxWormRetentionDays)
    {
        retentionPolicyName = null;
        advisoryMinRetentionDays = null;
        enforcePolicyFloor = null;
        maxWormRetentionDays = null;

        if (string.IsNullOrWhiteSpace(storageDirectory))
        {
            return false;
        }

        string path = Path.Combine(storageDirectory, PolicyFileName);
        lock (PolicyLock)
        {
            if (!File.Exists(path))
            {
                return false;
            }

            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(path));
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    return false;
                }

                if (root.TryGetProperty("RetentionPolicyName", out var nameEl) &&
                    nameEl.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrWhiteSpace(nameEl.GetString()))
                {
                    retentionPolicyName = nameEl.GetString()!.Trim();
                }

                if (root.TryGetProperty("AdvisoryMinRetentionDays", out var advEl) &&
                    advEl.ValueKind == JsonValueKind.Number &&
                    advEl.TryGetInt32(out int adv) &&
                    adv >= 0)
                {
                    advisoryMinRetentionDays = adv;
                }

                if (TryGetBoolean(root, "EnforcePolicyFloor", out bool floor))
                {
                    enforcePolicyFloor = floor;
                }

                if (root.TryGetProperty("MaxWormRetentionDays", out var maxEl) &&
                    maxEl.ValueKind == JsonValueKind.Number &&
                    maxEl.TryGetInt32(out int maxDays) &&
                    maxDays is >= 1 and <= 36500)
                {
                    maxWormRetentionDays = maxDays;
                }

                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}
