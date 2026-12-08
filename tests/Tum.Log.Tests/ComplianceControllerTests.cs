// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;
using Tum.Siem.Domain.Authorization;

namespace Tum.Trust.Security.Tests
{
    public class ComplianceControllerTests
    {
        [Fact]
        public async Task ComplianceController_Should_Manage_Pdpa_Policy_And_Test_Redaction()
        {
            string testDir = Path.Combine(Path.GetTempPath(), "compliance_ctrl_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(testDir);

            try
            {
                var options = new TumLogOptions { StorageDirectory = testDir };
                var sanitizer = new TumPiiSanitizer(options);
                var storage = new TamperProofLogChain(options);
                var controller = new ComplianceController(options, sanitizer, storage);

                // 1. Default policy has all 7 PDPA rules enabled and intact Genesis chain
                var getOk = Assert.IsType<OkObjectResult>(await controller.GetPolicy(CancellationToken.None));
                var policy = Assert.IsType<CompliancePolicyResponse>(getOk.Value);
                Assert.True(policy.EnableAutoPiiMasking);
                Assert.Equal(90, policy.WormRetentionDays);
                Assert.Equal(7, policy.PdpaRules.Count);
                Assert.True(policy.ChainIntegrityVerified);

                // 2. Test live PDPA redaction masks Thai ID (Modulo-11 valid: 1100500123451) + Email
                var testOk = Assert.IsType<OkObjectResult>(controller.TestPdpaRedaction(new PdpaTestRequest
                {
                    Text = "id=1100500123451 email=alice@example.co.th"
                }));
                var testRes = Assert.IsType<PdpaTestResponse>(testOk.Value);
                Assert.Equal(2, testRes.RedactedCount);
                Assert.Contains("1-XXXX-XXXXX-XX-1", testRes.SanitizedText);
                Assert.DoesNotContain("1100500123451", testRes.SanitizedText);
                Assert.DoesNotContain("alice@example.co.th", testRes.SanitizedText);

                // 3a. Rejects shortening without explicit confirmation (Safeguard 1)
                Assert.IsType<BadRequestObjectResult>(await controller.UpdatePolicy(new UpdateCompliancePolicyRequest
                {
                    EnableAutoPiiMasking = true,
                    WormRetentionDays = 30
                }, CancellationToken.None));

                // 3a'. A confirmation given for a different decrease is refused (stale consent)
                Assert.IsType<ConflictObjectResult>(await controller.UpdatePolicy(new UpdateCompliancePolicyRequest
                {
                    EnableAutoPiiMasking = true,
                    WormRetentionDays = 30,
                    ConfirmRetentionShortening = true,
                    ConfirmedFromRetentionDays = 90,
                    ConfirmedToRetentionDays = 45
                }, CancellationToken.None));

                // 3b. Warn-Only: allows 30d with ConfirmRetentionShortening=true and emits RetentionWarning
                var warnOk = Assert.IsType<OkObjectResult>(await controller.UpdatePolicy(new UpdateCompliancePolicyRequest
                {
                    EnableAutoPiiMasking = true,
                    WormRetentionDays = 30,
                    ConfirmRetentionShortening = true
                }, CancellationToken.None));
                var warnDto = Assert.IsType<CompliancePolicyResponse>(warnOk.Value);
                Assert.Equal(30, warnDto.WormRetentionDays);
                Assert.NotNull(warnDto.RetentionWarning);

                // 4. Disable Email masking only -> Thai ID still masked, email preserved
                var updateOk = Assert.IsType<OkObjectResult>(await controller.UpdatePolicy(new UpdateCompliancePolicyRequest
                {
                    EnableAutoPiiMasking = true,
                    WormRetentionDays = 180,
                    NtpServerHost = "time.nist.gov",
                    MaskThaiNationalId = true,
                    MaskCreditCard = true,
                    MaskPhoneNumber = true,
                    MaskEmailAddress = false,
                    MaskPassportNumber = true,
                    MaskBearerToken = true,
                    MaskSecretsAndPasswords = true
                }, CancellationToken.None));
                var updatedPolicy = Assert.IsType<CompliancePolicyResponse>(updateOk.Value);
                Assert.Equal(180, updatedPolicy.WormRetentionDays);
                Assert.Equal("time.nist.gov", updatedPolicy.NtpServerHost);

                var testAfterOk = Assert.IsType<OkObjectResult>(controller.TestPdpaRedaction(new PdpaTestRequest
                {
                    Text = "id=1100500123451 email=alice@example.co.th"
                }));
                var testAfter = Assert.IsType<PdpaTestResponse>(testAfterOk.Value);
                Assert.Equal(1, testAfter.RedactedCount);
                Assert.Contains("1-XXXX-XXXXX-XX-1", testAfter.SanitizedText);
                Assert.Contains("alice@example.co.th", testAfter.SanitizedText);

                // 5. Verify WORM chain endpoint returns intact status
                var verifyOk = Assert.IsType<OkObjectResult>(await controller.VerifyWormChain(CancellationToken.None));
                var verifyRes = Assert.IsType<WormVerifyResponse>(verifyOk.Value);
                Assert.True(verifyRes.ChainIntact);

                // 6. Enforce RBAC attributes
                Assert.NotNull(typeof(ComplianceController).GetCustomAttribute<AuthorizeAttribute>());
                Assert.Contains(
                    typeof(ComplianceController).GetMethod(nameof(ComplianceController.UpdatePolicy))!
                        .GetCustomAttributes<AuthorizeAttribute>(),
                    a => a.Policy == SiemPermissions.ComplianceWrite);
            }
            finally
            {
                if (Directory.Exists(testDir))
                {
                    try { Directory.Delete(testDir, true); } catch { }
                }
            }
        }

        [Fact]
        public async Task UpdatePolicy_PersistsGovernanceFields_AndRestoresViaCompliancePolicyPersistence()
        {
            string testDir = Path.Combine(Path.GetTempPath(), $"tum-comp-gov-{Guid.NewGuid():N}");
            Directory.CreateDirectory(testDir);
            try
            {
                var logOptions = new TumLogOptions { StorageDirectory = testDir, WormRetentionDays = 90 };
                var siemOptions = new Tum.Siem.Domain.Configuration.SiemServerOptions { StorageDirectory = testDir };
                var storage = new TamperProofLogChain(logOptions);
                var controller = new ComplianceController(
                    logOptions,
                    new TumPiiSanitizer(),
                    storage,
                    Microsoft.Extensions.Options.Options.Create(siemOptions));

                // Rejects below enforced floor
                var floorBad = Assert.IsType<BadRequestObjectResult>(await controller.UpdatePolicy(new UpdateCompliancePolicyRequest
                {
                    WormRetentionDays = 30,
                    AdvisoryMinRetentionDays = 90,
                    EnforcePolicyFloor = true,
                    RetentionPolicyName = "PCI-DSS",
                    EnableAutoPiiMasking = true
                }, CancellationToken.None));
                Assert.Equal(400, floorBad.StatusCode);

                // Persists custom retention (7d warn-only) + governance fields
                var ok = Assert.IsType<OkObjectResult>(await controller.UpdatePolicy(new UpdateCompliancePolicyRequest
                {
                    WormRetentionDays = 7,
                    AdvisoryMinRetentionDays = 90,
                    EnforcePolicyFloor = false,
                    RetentionPolicyName = "Short-Lab",
                    ConfirmRetentionShortening = true,
                    EnableAutoPiiMasking = true
                }, CancellationToken.None));
                Assert.IsType<CompliancePolicyResponse>(ok.Value);

                // Restores all fields cleanly into fresh options
                var restoredLog = new TumLogOptions { StorageDirectory = testDir, WormRetentionDays = 90 };
                CompliancePolicyPersistence.ApplyIfPresent(restoredLog);
                Assert.Equal(7, restoredLog.WormRetentionDays);

                Assert.True(CompliancePolicyPersistence.TryReadGovernancePolicy(
                    testDir, out string? policyName, out int? advisoryMin, out bool? enforceFloor, out int? maxRetention));
                Assert.Equal("Short-Lab", policyName);
                Assert.Equal(90, advisoryMin);
                Assert.False(enforceFloor);
                Assert.Equal(3650, maxRetention);
            }
            finally
            {
                if (Directory.Exists(testDir))
                {
                    try { Directory.Delete(testDir, true); } catch { }
                }
            }
        }
    }
}
