// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Domain.Entities.Operations;

public static class ReportFontPresets
{
    public const string Sarabun = "sarabun";
    public const string NotoSansThai = "noto-sans-thai";
    public const string IbmPlexSansThai = "ibm-plex-sans-thai";
    public const string Prompt = "prompt";
    public const string System = "system";

    public static readonly IReadOnlyList<string> All =
    [
        Sarabun,
        NotoSansThai,
        IbmPlexSansThai,
        Prompt,
        System
    ];
}

public static class ReportAudiences
{
    public const string Executive = "executive";
    public const string ItOps = "itops";
    public const string Technical = "technical";
    public const string Custom = "custom";

    public static readonly IReadOnlyList<string> All =
    [
        Executive,
        ItOps,
        Technical,
        Custom
    ];
}

public static class ReportDeliveryChannels
{
    public const string Email = "email";
    public const string S3 = "s3";

    public static readonly IReadOnlyList<string> All = [Email, S3];
}

public static class ReportScheduleFrequencies
{
    public const string Daily = "daily";
    public const string Weekly = "weekly";
    public const string Monthly = "monthly";

    public static readonly IReadOnlyList<string> All = [Daily, Weekly, Monthly];
}

public static class ReportDeliveryStatuses
{
    public const string Queued = "queued";
    public const string Sent = "sent";
    public const string Failed = "failed";
    public const string Skipped = "skipped";
}

public sealed class TiptapMarkAttrs
{
    public string? Href { get; set; }
    public string? Target { get; set; }
    public string? Rel { get; set; }
}

public sealed class TiptapMarkAst
{
    public string Type { get; set; } = string.Empty;
    public TiptapMarkAttrs? Attrs { get; set; }
}

public sealed class TiptapNodeAttrs
{
    public int? Level { get; set; }
    public int? Colspan { get; set; }
    public int? Rowspan { get; set; }
    public string? TextAlign { get; set; }
    public string? KpiKey { get; set; }
    public int? WindowDays { get; set; }
    public string? FontPreset { get; set; }
}

public sealed class TiptapNodeAst
{
    public string Type { get; set; } = string.Empty;
    public string? Text { get; set; }
    public TiptapNodeAttrs? Attrs { get; set; }
    public List<TiptapMarkAst>? Marks { get; set; }
    public List<TiptapNodeAst>? Content { get; set; }
}

public sealed class TiptapDocumentAst
{
    public string Type { get; set; } = "doc";
    public List<TiptapNodeAst> Content { get; set; } = new();
}

public sealed class ReportTemplateDto
{
    public string TemplateId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Audience { get; set; } = ReportAudiences.Executive;
    public string FontPreset { get; set; } = ReportFontPresets.Sarabun;
    public int WindowDays { get; set; } = 30;
    public TiptapDocumentAst Document { get; set; } = new();
    public bool IsBuiltIn { get; set; }
    public string CreatedBy { get; set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
}

public sealed class SaveReportTemplateRequest
{
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Audience { get; set; } = ReportAudiences.Custom;
    public string FontPreset { get; set; } = ReportFontPresets.Sarabun;
    public int WindowDays { get; set; } = 30;
    public TiptapDocumentAst Document { get; set; } = new();
}

public sealed record ReportScheduleDto
{
    public string ScheduleId { get; set; } = string.Empty;
    public string TemplateId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Frequency { get; set; } = ReportScheduleFrequencies.Weekly;
    public int? DayOfWeek { get; set; }
    public int? DayOfMonth { get; set; }
    public int HourUtc { get; set; } = 8;
    public int MinuteUtc { get; set; }
    public bool Enabled { get; set; } = true;
    public string DeliveryChannel { get; set; } = ReportDeliveryChannels.Email;
    public List<string> EmailRecipients { get; set; } = new();
    public string? S3Prefix { get; set; }
    public DateTimeOffset? LastRunAtUtc { get; set; }
    public DateTimeOffset? NextRunAtUtc { get; set; }
    public string? LastStatus { get; set; }
    public string CreatedBy { get; set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
}

public sealed class SaveReportScheduleRequest
{
    public string TemplateId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Frequency { get; set; } = ReportScheduleFrequencies.Weekly;
    public int? DayOfWeek { get; set; }
    public int? DayOfMonth { get; set; }
    public int HourUtc { get; set; } = 8;
    public int MinuteUtc { get; set; }
    public bool Enabled { get; set; } = true;
    public string DeliveryChannel { get; set; } = ReportDeliveryChannels.Email;
    public List<string> EmailRecipients { get; set; } = new();
    public string? S3Prefix { get; set; }
}

public sealed record ReportDeliveryRunDto
{
    public string RunId { get; set; } = string.Empty;
    public string ScheduleId { get; set; } = string.Empty;
    public string TemplateId { get; set; } = string.Empty;
    public string DeliveryChannel { get; set; } = ReportDeliveryChannels.Email;
    public string Status { get; set; } = ReportDeliveryStatuses.Skipped;
    public string Summary { get; set; } = string.Empty;
    public string? ArtifactLocation { get; set; }
    public string TriggeredBy { get; set; } = string.Empty;
    public DateTimeOffset ExecutedAtUtc { get; set; }
}

public sealed class ReportsCenterOverviewDto
{
    public List<ReportTemplateDto> Templates { get; set; } = new();
    public List<ReportScheduleDto> Schedules { get; set; } = new();
    public List<ReportDeliveryRunDto> RecentDeliveries { get; set; } = new();
    public bool SmtpConfigured { get; set; }
    public bool S3ArchiveConfigured { get; set; }
    public List<string> AvailableFontPresets { get; set; } = new(ReportFontPresets.All);
    public List<string> AvailableKpiKeys { get; set; } = new();
}
