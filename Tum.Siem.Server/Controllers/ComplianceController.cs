// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Server.Controllers;

public sealed record PdpaRulePolicyDto
{
    public string Key { get; init; } = string.Empty;
    public string NameTh { get; init; } = string.Empty;
    public string NameEn { get; init; } = string.Empty;
    public string Algorithm { get; init; } = string.Empty;
    public string MaskExample { get; init; } = string.Empty;
    public bool Enabled { get; init; }
}

public sealed record CompliancePolicyResponse
{
    public bool EnableAutoPiiMasking { get; init; }
    public bool EnableMerkleChaining { get; init; }
    public int WormRetentionDays { get; init; }
    public string RetentionPolicyName { get; init; } = "Global Default";
    public int AdvisoryMinRetentionDays { get; init; } = 90;
    public bool EnforcePolicyFloor { get; init; }
    public string? RetentionWarning { get; init; }
    public string LedgerCalendarBasis { get; init; } = "Gregorian UTC (tumlog_yyyyMMdd.jsonl)";
    public string NtpServerHost { get; init; } = string.Empty;
    public bool ChainIntegrityVerified { get; init; }
    public int StoredEventsSampled { get; init; }
    public int RedactedEventsCount { get; init; }
    public int RedactedElementsTotal { get; init; }
    public string DiagnosticReason { get; init; } = string.Empty;
    public IReadOnlyList<PdpaRulePolicyDto> PdpaRules { get; init; } = Array.Empty<PdpaRulePolicyDto>();
}

public sealed record UpdateCompliancePolicyRequest
{
    public bool EnableAutoPiiMasking { get; init; } = true;
    public int WormRetentionDays { get; init; } = 90;
    public string? RetentionPolicyName { get; init; }
    public int? AdvisoryMinRetentionDays { get; init; }
    public bool? EnforcePolicyFloor { get; init; }
    public bool? ConfirmRetentionShortening { get; init; }
    /// <summary>Optional: the from/to retention the operator confirmed. If sent and stale, the update is refused (409).</summary>
    public int? ConfirmedFromRetentionDays { get; init; }
    public int? ConfirmedToRetentionDays { get; init; }
    public string? NtpServerHost { get; init; }
    public bool MaskThaiNationalId { get; init; } = true;
    public bool MaskCreditCard { get; init; } = true;
    public bool MaskPhoneNumber { get; init; } = true;
    public bool MaskEmailAddress { get; init; } = true;
    public bool MaskPassportNumber { get; init; } = true;
    public bool MaskBearerToken { get; init; } = true;
    public bool MaskSecretsAndPasswords { get; init; } = true;
}

public sealed record PdpaTestRequest
{
    public string Text { get; init; } = string.Empty;
}

public sealed record PdpaDetectionItemDto
{
    public string Type { get; init; } = string.Empty;
    public string MaskedSnippet { get; init; } = string.Empty;
    public double ConfidenceScore { get; init; }
    public int CharacterOffset { get; init; }
}

public sealed record PdpaTestResponse
{
    public bool AutoPiiMaskingEnabled { get; init; }
    public string SanitizedText { get; init; } = string.Empty;
    public int RedactedCount { get; init; }
    public IReadOnlyList<PdpaDetectionItemDto> Detections { get; init; } = Array.Empty<PdpaDetectionItemDto>();
}

public sealed record WormVerifyResponse
{
    public bool ChainIntact { get; init; }
    public int CheckedEntries { get; init; }
    public string HeadHash { get; init; } = string.Empty;
    public string MerkleRoot { get; init; } = string.Empty;
    public string DiagnosticMessage { get; init; } = string.Empty;
    public DateTimeOffset VerifiedAtUtc { get; init; }
}

public sealed record RedactedEventSummaryDto
{
    public string LogId { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string ClientIp { get; init; } = string.Empty;
    public string EventName { get; init; } = string.Empty;
    public string? RequestPath { get; init; }
    public int PiiRedactedCount { get; init; }
    public IReadOnlyList<string> DetectedTypes { get; init; } = Array.Empty<string>();
    public string PayloadSanitized { get; init; } = string.Empty;
    public string TamperProofHash { get; init; } = string.Empty;
}

[Authorize]
[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public sealed class ComplianceController : ControllerBase
{
    private static readonly object PolicyLock = new();
    private readonly TumLogOptions _options;
    private readonly SiemServerOptions _siemOptions;
    private readonly ITumPiiSanitizer _piiSanitizer;
    private readonly ITamperProofLogStorage _storage;
    private readonly IClickHouseRetentionSyncPort? _clickHouseRetentionSync;
    private readonly ITenantContext? _tenantContext;

    public ComplianceController(
        TumLogOptions options,
        ITumPiiSanitizer piiSanitizer,
        ITamperProofLogStorage storage,
        IOptions<SiemServerOptions>? siemOptions = null,
        IClickHouseRetentionSyncPort? clickHouseRetentionSync = null,
        ITenantContext? tenantContext = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _piiSanitizer = piiSanitizer ?? throw new ArgumentNullException(nameof(piiSanitizer));
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _siemOptions = siemOptions?.Value ?? new SiemServerOptions();
        _clickHouseRetentionSync = clickHouseRetentionSync;
        _tenantContext = tenantContext;
    }

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpGet("policy")]
    [ProducesResponseType(typeof(CompliancePolicyResponse), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetPolicy(CancellationToken cancellationToken)
    {
        var response = await BuildPolicyResponseAsync(cancellationToken);
        return Ok(response);
    }

    [Authorize(Policy = SiemPermissions.ComplianceWrite)]
    [HttpPut("policy")]
    [ProducesResponseType(typeof(CompliancePolicyResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<IActionResult> UpdatePolicy(
        [FromBody] UpdateCompliancePolicyRequest? request,
        CancellationToken cancellationToken)
    {
        if ((_tenantContext?.TenantId ?? TenantIds.Default) != TenantIds.Default)
        {
            return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
            {
                Title = "Platform Administrator Required",
                Detail = "Compliance and PII masking policy is shared across tenants and can only be modified by platform administrators.",
                Status = StatusCodes.Status403Forbidden
            });
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Compliance Policy",
                Detail = "Request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        bool retentionChanged = false;
        await RetentionPolicyGate.Gate.WaitAsync(cancellationToken);
        try
        {
            int maxDays = Math.Clamp(_siemOptions.MaxWormRetentionDays, 1, 36500);
            int advisoryMin = request.AdvisoryMinRetentionDays ?? Math.Max(0, _siemOptions.AdvisoryMinRetentionDays);
            bool enforceFloor = request.EnforcePolicyFloor ?? _siemOptions.EnforcePolicyFloor;

            if (advisoryMin < 0)
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Invalid Advisory Minimum Retention",
                    Detail = "AdvisoryMinRetentionDays must be >= 0.",
                    Status = StatusCodes.Status400BadRequest
                });
            }

            if (request.WormRetentionDays < 1 || request.WormRetentionDays > maxDays)
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Invalid WORM Retention Policy",
                    Detail = $"WormRetentionDays must be between 1 and {maxDays} days.",
                    Status = StatusCodes.Status400BadRequest
                });
            }

            if (enforceFloor && advisoryMin > 0 && request.WormRetentionDays < advisoryMin)
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Policy Floor Enforced",
                    Detail = $"EnforcePolicyFloor is enabled: WormRetentionDays ({request.WormRetentionDays}) cannot be below AdvisoryMinRetentionDays ({advisoryMin}).",
                    Status = StatusCodes.Status400BadRequest
                });
            }

            int previousRetention = _options.WormRetentionDays;
            if (request.WormRetentionDays < previousRetention && request.ConfirmRetentionShortening != true)
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Retention Shortening Confirmation Required",
                    Detail = $"Lowering WormRetentionDays from {previousRetention} to {request.WormRetentionDays} days requires ConfirmRetentionShortening=true. Existing WORM files are preserved until Gregorian UTC calendar expiration.",
                    Status = StatusCodes.Status400BadRequest
                });
            }

            // Bound consent is checked whatever the direction now is: a confirmed 90->30 must not become a silent
            // 20->30 increase if another update lowered retention in between.
            if (RetentionPolicyGate.StaleShorteningConsent(previousRetention, request.WormRetentionDays, request.ConfirmedFromRetentionDays, request.ConfirmedToRetentionDays) is { } staleConsent)
            {
                return Conflict(new ProblemDetails
                {
                    Title = "Retention Shortening Confirmation Is Stale",
                    Detail = staleConsent,
                    Status = StatusCodes.Status409Conflict
                });
            }

            string policyName = !string.IsNullOrWhiteSpace(request.RetentionPolicyName)
                ? request.RetentionPolicyName.Trim()
                : _siemOptions.RetentionPolicyName;

            if (request.WormRetentionDays < previousRetention)
            {
                await _storage.AppendEntryAsync(new TumLogEntry
                {
                    EventName = "WORM.RETENTION.SHORTENED",
                    StandardAction = "WORM.RETENTION.SHORTENED",
                    Category = LogCategory.AuditTrail,
                    Severity = "Warning",
                    UserId = User?.Identity?.Name ?? "admin",
                    PayloadSanitized = $"WORM retention shortened from {previousRetention} to {request.WormRetentionDays} days under policy '{policyName}'.",
                    TimestampUtc = DateTimeOffset.UtcNow
                }, cancellationToken);
            }

            int? movedTo = null;
            lock (PolicyLock)
            {
                // The audit append above awaited: if retention moved meanwhile, the checks (and any bound consent)
                // were made against a value that is no longer current, so refuse instead of applying.
                if (_options.WormRetentionDays != previousRetention)
                {
                    movedTo = _options.WormRetentionDays;
                }
                else
                {
                    retentionChanged = request.WormRetentionDays != previousRetention;
                    _options.EnableAutoPiiMasking = request.EnableAutoPiiMasking;
                    _options.WormRetentionDays = request.WormRetentionDays;
                    _siemOptions.WormRetentionDays = request.WormRetentionDays;
                    _siemOptions.RetentionPolicyName = policyName;
                    _siemOptions.AdvisoryMinRetentionDays = advisoryMin;
                    _siemOptions.EnforcePolicyFloor = enforceFloor;
                    if (!string.IsNullOrWhiteSpace(request.NtpServerHost))
                    {
                        _options.NtpServerHost = request.NtpServerHost.Trim();
                        _siemOptions.NtpServerHost = _options.NtpServerHost;
                    }
                    _options.MaskThaiNationalId = request.MaskThaiNationalId;
                    _options.MaskCreditCard = request.MaskCreditCard;
                    _options.MaskPhoneNumber = request.MaskPhoneNumber;
                    _options.MaskEmailAddress = request.MaskEmailAddress;
                    _options.MaskPassportNumber = request.MaskPassportNumber;
                    _options.MaskBearerToken = request.MaskBearerToken;
                    _options.MaskSecretsAndPasswords = request.MaskSecretsAndPasswords;

                    PersistPolicySnapshotUnderLock();
                }
            }

            if (movedTo is { } moved)
            {
                // The shortening audit is already sealed: record that it was not applied, so the ledger and exports
                // never attest to a change that did not happen.
                if (request.WormRetentionDays < previousRetention)
                {
                    await _storage.AppendEntryAsync(new TumLogEntry
                    {
                        EventName = "WORM.RETENTION.SHORTENING_NOT_APPLIED",
                        StandardAction = "WORM.RETENTION.SHORTENING_NOT_APPLIED",
                        Category = LogCategory.AuditTrail,
                        Severity = "Warning",
                        UserId = User?.Identity?.Name ?? "admin",
                        PayloadSanitized = $"The WORM retention shortening from {previousRetention} to {request.WormRetentionDays} days recorded just before was NOT applied: retention changed to {moved} days in the meantime.",
                        TimestampUtc = DateTimeOffset.UtcNow
                    }, CancellationToken.None); // the "shortened" record is already sealed: its outcome must be too, even if the client left

                }

                return Conflict(new ProblemDetails
                {
                    Title = "Retention Policy Changed",
                    Detail = $"WormRetentionDays changed from {previousRetention} to {moved} days while this update was being applied. Reload and try again.",
                    Status = StatusCodes.Status409Conflict
                });
            }

            if (_clickHouseRetentionSync != null)
            {
                int effectiveTarget = request.WormRetentionDays > 0 ? Math.Max(90, request.WormRetentionDays) : 0;
                bool outOfSync = _clickHouseRetentionSync.LastSyncedRetentionDays is { } lastSynced && lastSynced != effectiveTarget;
                if (retentionChanged || _clickHouseRetentionSync.HasPendingSync || outOfSync)
                {
                    var syncResult = await _clickHouseRetentionSync.ApplyRetentionDaysAsync(request.WormRetentionDays, cancellationToken);
                    if (!syncResult.Applied && !syncResult.Skipped)
                    {
                        return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
                        {
                            Title = "ClickHouse Retention Sync Failed",
                            Detail = syncResult.ErrorMessage ?? "Compliance policy saved, but ClickHouse MODIFY TTL failed. Retry to synchronize ClickHouse.",
                            Status = StatusCodes.Status503ServiceUnavailable
                        });
                    }
                }
            }
        }
        finally
        {
            RetentionPolicyGate.Gate.Release();
        }

        var updated = await BuildPolicyResponseAsync(cancellationToken);
        return Ok(updated);
    }

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpPost("pdpa/test")]
    [ProducesResponseType(typeof(PdpaTestResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public IActionResult TestPdpaRedaction([FromBody] PdpaTestRequest? request)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.Text))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Missing Test Input",
                Detail = "Provide sample text to test live PDPA PII detection and masking.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (request.Text.Length > 16_384)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Input Too Large",
                Detail = "Sample input must not exceed 16,384 characters.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var (sanitized, detections) = _piiSanitizer.SanitizeText(request.Text);

        return Ok(new PdpaTestResponse
        {
            AutoPiiMaskingEnabled = _options.EnableAutoPiiMasking,
            SanitizedText = sanitized,
            RedactedCount = detections.Count,
            Detections = detections.Select(d => new PdpaDetectionItemDto
            {
                Type = d.Type.ToString(),
                MaskedSnippet = d.MaskedSnippet,
                ConfidenceScore = d.ConfidenceScore,
                CharacterOffset = d.CharacterOffset
            }).ToList()
        });
    }

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpPost("worm/verify")]
    [ProducesResponseType(typeof(WormVerifyResponse), StatusCodes.Status200OK)]
    public async Task<IActionResult> VerifyWormChain(CancellationToken cancellationToken)
    {
        // One storage operation: the head hash / Merkle root reported below belong to the ledger state the verdict describes.
        var snapshot = await _storage.VerifyChainWithRecentEntriesAsync(500, cancellationToken);
        bool intact = snapshot.ChainIntact;
        var entries = snapshot.RecentEntries;
        long total = snapshot.TotalEntryCount
            ?? (_storage is ILedgerEntryCountProvider counter ? counter.TotalEntryCount : entries.Count);
        int checkedCount = (int)Math.Min(total, int.MaxValue);
        string headHash = entries.Count > 0 ? entries[0].TamperProofHash : "GENESIS_LEGAL_SEAL";
        string merkleRoot = entries.Count > 0 ? entries[0].MerkleRoot : "GENESIS_MERKLE_ROOT";

        string diag = intact
            ? checkedCount == 0
                ? "WORM Ledger อยู่ในสถานะ Genesis (ยังไม่มีข้อมูล Log หรือเพิ่งล้างข้อมูลสะอาด)"
                : $"ตรวจสอบความสมบูรณ์ของสายโซ่ SHA-256 ผ่านครบทุกบล็อก ({checkedCount} รายการ)"
            : "ตรวจพบความไม่สอดคล้องของสายโซ่แฮช SHA-256 บนดิสก์ (อาจเกิดจากไฟล์ Log รูปแบบเก่าก่อนอัปเกรดโครงสร้างแฮช หรือมีการแก้ไขไฟล์โดยตรง) — ผู้ดูแลระบบสามารถล้างข้อมูลทดสอบคืนสู่ Genesis ได้ที่เมนู 'เครื่องมือปฏิบัติการ -> คลังชุดข้อมูล'";

        return Ok(new WormVerifyResponse
        {
            ChainIntact = intact,
            CheckedEntries = checkedCount,
            HeadHash = headHash,
            MerkleRoot = merkleRoot,
            DiagnosticMessage = diag,
            VerifiedAtUtc = DateTimeOffset.UtcNow
        });
    }

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpGet("pdpa/events")]
    [ProducesResponseType(typeof(IReadOnlyList<RedactedEventSummaryDto>), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetRedactedEvents([FromQuery] int limit = 25, CancellationToken cancellationToken = default)
    {
        int safeLimit = Math.Clamp(limit, 1, 100);
        var entries = await _storage.GetRecentEntriesAsync(500, cancellationToken);
        var redacted = entries
            .Where(e => e.PiiRedactedCount > 0)
            .Take(safeLimit)
            .Select(e => new RedactedEventSummaryDto
            {
                LogId = e.LogId,
                TimestampUtc = e.TimestampUtc,
                ClientIp = e.ClientIp,
                EventName = e.EventName,
                RequestPath = e.RequestPath,
                PiiRedactedCount = e.PiiRedactedCount,
                DetectedTypes = e.RedactedDetails?.Select(d => d.Type.ToString()).Distinct().ToList() ?? new List<string>(),
                PayloadSanitized = e.PayloadSanitized,
                TamperProofHash = e.TamperProofHash
            })
            .ToList();

        return Ok(redacted);
    }

    private async Task<CompliancePolicyResponse> BuildPolicyResponseAsync(CancellationToken cancellationToken)
    {
        // One storage operation: the head hash / Merkle root reported below belong to the ledger state the verdict describes.
        var snapshot = await _storage.VerifyChainWithRecentEntriesAsync(500, cancellationToken);
        bool intact = snapshot.ChainIntact;
        var entries = snapshot.RecentEntries;
        int redactedEvents = entries.Count(e => e.PiiRedactedCount > 0);
        int redactedElements = entries.Sum(e => e.PiiRedactedCount);

        string diagnostic = !intact
            ? "สายโซ่แฮช WORM บนดิสก์ไม่ตรงกัน (มักเกิดจากไฟล์ Log เก่าที่บันทึกไว้ก่อนอัปเกรดอัลกอริทึมแฮช 13 ฟิลด์) จึงทำให้สถานะ ม.26 และ PDPA ขึ้น UNVERIFIED/NON-COMPLIANT — Admin สามารถกดล้างข้อมูลทดสอบคืนสู่ Genesis ได้ที่ 'เครื่องมือปฏิบัติการ -> คลังชุดข้อมูล'"
            : !_options.EnableAutoPiiMasking
            ? "ปิดการตัดกำบังข้อมูลส่วนบุคคลอัตโนมัติ (Auto-PII Masking) อยู่ — ข้อมูล PII ใน Log ใหม่จะไม่ถูกปิดบัง"
            : "นโยบายตัดกำบังข้อมูลส่วนบุคคล PDPA และสายโซ่แฮช SHA-256 WORM ทำงานสมบูรณ์";

        int advisoryMin = Math.Max(0, _siemOptions.AdvisoryMinRetentionDays);
        string? retentionWarning = advisoryMin > 0 && _options.WormRetentionDays < advisoryMin
            ? $"Warning: WORM retention ({_options.WormRetentionDays}d) is below advisory minimum ({advisoryMin}d) for policy '{_siemOptions.RetentionPolicyName}'."
            : null;

        return new CompliancePolicyResponse
        {
            EnableAutoPiiMasking = _options.EnableAutoPiiMasking,
            EnableMerkleChaining = _options.EnableMerkleChaining,
            WormRetentionDays = _options.WormRetentionDays,
            RetentionPolicyName = _siemOptions.RetentionPolicyName,
            AdvisoryMinRetentionDays = advisoryMin,
            EnforcePolicyFloor = _siemOptions.EnforcePolicyFloor,
            RetentionWarning = retentionWarning,
            LedgerCalendarBasis = "Gregorian UTC (tumlog_yyyyMMdd.jsonl)",
            NtpServerHost = _options.NtpServerHost,
            ChainIntegrityVerified = intact,
            StoredEventsSampled = entries.Count,
            RedactedEventsCount = redactedEvents,
            RedactedElementsTotal = redactedElements,
            DiagnosticReason = diagnostic,
            PdpaRules = new[]
            {
                new PdpaRulePolicyDto
                {
                    Key = "maskThaiNationalId",
                    NameTh = "เลขบัตรประจำตัวประชาชนไทย (13 หลัก)",
                    NameEn = "Thai National ID (13 digits)",
                    Algorithm = "Modulo-11 Checksum",
                    MaskExample = "1-XXXX-XXXXX-XX-6",
                    Enabled = _options.MaskThaiNationalId
                },
                new PdpaRulePolicyDto
                {
                    Key = "maskCreditCard",
                    NameTh = "หมายเลขบัตรเครดิต / เดบิต (PAN)",
                    NameEn = "Credit / Debit Card (PAN)",
                    Algorithm = "Luhn Mod-10",
                    MaskExample = "4532-XXXX-XXXX-5678",
                    Enabled = _options.MaskCreditCard
                },
                new PdpaRulePolicyDto
                {
                    Key = "maskPhoneNumber",
                    NameTh = "หมายเลขโทรศัพท์มือถือไทย",
                    NameEn = "Thai Mobile Phone Number",
                    Algorithm = "Prefix +66 / 06-08-09",
                    MaskExample = "081-XXX-4567",
                    Enabled = _options.MaskPhoneNumber
                },
                new PdpaRulePolicyDto
                {
                    Key = "maskEmailAddress",
                    NameTh = "ที่อยู่อีเมลส่วนบุคคล",
                    NameEn = "Email Address",
                    Algorithm = "RFC Local-Part Masking",
                    MaskExample = "s***m@domain.co.th",
                    Enabled = _options.MaskEmailAddress
                },
                new PdpaRulePolicyDto
                {
                    Key = "maskPassportNumber",
                    NameTh = "หมายเลขหนังสือเดินทาง (Passport)",
                    NameEn = "Passport Number",
                    Algorithm = "Alpha-Numeric Pattern",
                    MaskExample = "AA***89",
                    Enabled = _options.MaskPassportNumber
                },
                new PdpaRulePolicyDto
                {
                    Key = "maskBearerToken",
                    NameTh = "โทเค็นยืนยันตัวตน (Bearer JWT)",
                    NameEn = "Bearer JWT Token",
                    Algorithm = "JWT Structure Detection",
                    MaskExample = "eyJ***[REDACTED_JWT]***",
                    Enabled = _options.MaskBearerToken
                },
                new PdpaRulePolicyDto
                {
                    Key = "maskSecretsAndPasswords",
                    NameTh = "รหัสผ่าน / API Key / PIN ใน JSON",
                    NameEn = "Passwords, API Keys & PINs",
                    Algorithm = "Key-Value Secret Guard",
                    MaskExample = "\"password\": \"[REDACTED_SECRET]\"",
                    Enabled = _options.MaskSecretsAndPasswords
                }
            }
        };
    }

    private void PersistPolicySnapshotUnderLock()
    {
        try
        {
            if (string.IsNullOrWhiteSpace(_options.StorageDirectory)) return;
            Directory.CreateDirectory(_options.StorageDirectory);
            string path = Path.Combine(_options.StorageDirectory, "compliance_policy.json");
            var snapshot = new System.Text.Json.Nodes.JsonObject
            {
                ["EnableAutoPiiMasking"] = _options.EnableAutoPiiMasking,
                ["WormRetentionDays"] = _options.WormRetentionDays,
                ["RetentionPolicyName"] = _siemOptions.RetentionPolicyName,
                ["AdvisoryMinRetentionDays"] = _siemOptions.AdvisoryMinRetentionDays,
                ["EnforcePolicyFloor"] = _siemOptions.EnforcePolicyFloor,
                ["MaxWormRetentionDays"] = _siemOptions.MaxWormRetentionDays,
                ["NtpServerHost"] = _options.NtpServerHost,
                ["MaskThaiNationalId"] = _options.MaskThaiNationalId,
                ["MaskCreditCard"] = _options.MaskCreditCard,
                ["MaskPhoneNumber"] = _options.MaskPhoneNumber,
                ["MaskEmailAddress"] = _options.MaskEmailAddress,
                ["MaskPassportNumber"] = _options.MaskPassportNumber,
                ["MaskBearerToken"] = _options.MaskBearerToken,
                ["MaskSecretsAndPasswords"] = _options.MaskSecretsAndPasswords,
                ["UpdatedAtUtc"] = DateTimeOffset.UtcNow
            };
            string json = snapshot.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
            System.IO.File.WriteAllText(path, json);
        }
        catch
        {
            // Non-fatal if storage directory is read-only; live in-memory policy still applies
        }
    }
}
