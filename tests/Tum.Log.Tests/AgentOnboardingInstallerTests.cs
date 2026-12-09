// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Server.Controllers;
using Xunit;

namespace Tum.Log.Tests;

public sealed class AgentOnboardingInstallerTests : IDisposable
{
    private readonly string _tempDir;

    public AgentOnboardingInstallerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"tum-onboard-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore cleanup race on Windows
        }
    }

    [Fact]
    public void EnrollAgent_GeneratesOneLinerCommands_AndNeverLogsPlaintextSecrets()
    {
        var logger = new CapturingLogger<AgentFleetService>();
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));
        var svc = CreateService(logger, clock);

        EnrollAgentResponse res = svc.EnrollAgent(
            new EnrollAgentRequest { Hostname = "edge-node-01", AgentGroup = "web-servers", OsPlatform = "linux" },
            "https://siem.example.org");

        Assert.StartsWith("curl -fsSL --proto '=https' --tlsv1.2 \"https://siem.example.org/api/agents/install.sh?token=", res.LinuxInstallCommand);
        Assert.EndsWith("| sudo bash", res.LinuxInstallCommand); // plain sudo works under every sudoers policy
        Assert.Contains("irm \"https://siem.example.org/api/agents/install.ps1?token=", res.WindowsInstallCommand);
        Assert.EndsWith("| iex", res.WindowsInstallCommand);
        Assert.Equal(clock.GetUtcNow().AddMinutes(15), res.BootstrapExpiresAtUtc);

        string bootstrapToken = ExtractTokenFromCommand(res.LinuxInstallCommand);
        Assert.False(string.IsNullOrWhiteSpace(bootstrapToken));

        foreach (string logLine in logger.Messages)
        {
            Assert.DoesNotContain(res.EnrollmentToken, logLine, StringComparison.Ordinal);
            Assert.DoesNotContain(bootstrapToken, logLine, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void RedeemInstallScript_IsSingleUse_AndRendersHardenedLinuxAndWindowsScripts()
    {
        var logger = new CapturingLogger<AgentFleetService>();
        var svc = CreateService(logger, TimeProvider.System);

        EnrollAgentResponse linuxEnroll = svc.EnrollAgent(
            new EnrollAgentRequest { Hostname = "linux-01", AgentGroup = "default", OsPlatform = "linux" },
            "https://siem.example.org");
        string linuxToken = ExtractTokenFromCommand(linuxEnroll.LinuxInstallCommand);

        string? bashScript = svc.RedeemInstallScript(linuxToken, "linux", "https://siem.example.org");
        Assert.NotNull(bashScript);
        Assert.Contains("set -euo pipefail", bashScript);
        Assert.Contains("CONFIG_DIR='/etc/tum-siem-agent'", bashScript);
        Assert.Contains("appsettings.json", bashScript);
        // Ordinal: a culture-aware search for "\r\n" also matches a lone "\n" under ICU (CR has no collation weight).
        Assert.DoesNotContain("\r\n", bashScript, StringComparison.Ordinal);
        Assert.Contains("chmod 0600", bashScript);
        Assert.Contains("sha256sum -c", bashScript);
        // Restart only after a binary was actually replaced; otherwise leave a running agent alone ("enable --now").
        Assert.Contains("BINARY_REPLACED=1", bashScript);
        Assert.Contains("systemctl restart tum-siem-agent", bashScript);
        Assert.Contains("systemctl enable --now tum-siem-agent", bashScript);
        Assert.Contains("--once", bashScript);
        Assert.Contains(linuxEnroll.Agent.AgentId, bashScript);
        Assert.Contains(linuxEnroll.EnrollmentToken, bashScript);
        // A failed install must not post a heartbeat (that would show the agent as Active); it only probes /health.
        Assert.DoesNotContain("-X POST", bashScript);
        Assert.Contains("${SERVER_URL}/health", bashScript);

        // Single-use: second redemption must fail closed
        Assert.Null(svc.RedeemInstallScript(linuxToken, "linux", "https://siem.example.org"));

        // Never log plaintext tokens during redemption either
        foreach (string logLine in logger.Messages)
        {
            Assert.DoesNotContain(linuxEnroll.EnrollmentToken, logLine, StringComparison.Ordinal);
            Assert.DoesNotContain(linuxToken, logLine, StringComparison.Ordinal);
        }

        EnrollAgentResponse winEnroll = svc.EnrollAgent(
            new EnrollAgentRequest { Hostname = "win-01", AgentGroup = "endpoints", OsPlatform = "windows" },
            "https://siem.example.org");
        string winToken = ExtractTokenFromCommand(winEnroll.WindowsInstallCommand);

        string? psScript = svc.RedeemInstallScript(winToken, "windows", "https://siem.example.org");
        Assert.NotNull(psScript);
        Assert.Contains("SecurityProtocolType]::Tls12", psScript);
        Assert.Contains("Get-FileHash -Path $TmpBin -Algorithm SHA256", psScript);
        Assert.Contains("appsettings.json", psScript);
        Assert.Contains("icacls $ConfigDir", psScript);
        Assert.Contains("icacls $ConfigPath", psScript);
        Assert.Contains("schtasks /Create", psScript);
        Assert.Contains("Set-ScheduledTask", psScript);
        Assert.Contains("LASTEXITCODE", psScript);
        Assert.Contains("--once", psScript);
        Assert.Contains(winEnroll.Agent.AgentId, psScript);
        Assert.Contains(winEnroll.EnrollmentToken, psScript);
        Assert.DoesNotContain("-Method Post", psScript);
        Assert.Contains("$ServerUrl/health", psScript);

        Assert.Null(svc.RedeemInstallScript(winToken, "windows", "https://siem.example.org"));

        Assert.Throws<ArgumentException>(() => svc.EnrollAgent(
            new EnrollAgentRequest { Hostname = "insecure-node", OsPlatform = "linux" },
            "http://siem.example.org"));
    }

    [Fact]
    public void RedeemInstallScript_LinuxIncludesRollbackAfterBinarySwapFailure()
    {
        var svc = CreateService(new CapturingLogger<AgentFleetService>(), TimeProvider.System);

        EnrollAgentResponse enroll = svc.EnrollAgent(
            new EnrollAgentRequest { Hostname = "rollback-linux-01", AgentGroup = "default", OsPlatform = "linux" },
            "https://siem.example.org");
        string token = ExtractTokenFromCommand(enroll.LinuxInstallCommand);

        string? bashScript = svc.RedeemInstallScript(token, "linux", "https://siem.example.org");
        Assert.NotNull(bashScript);
        Assert.DoesNotContain("\r\n", bashScript, StringComparison.Ordinal);

        // Backups are taken after sha256 verification and before installing the new binary
        int shaPos = bashScript.IndexOf("sha256sum -c -", StringComparison.Ordinal);
        int backupPos = bashScript.IndexOf("BACKUP_DIR=\"$(mktemp -d)\"", StringComparison.Ordinal);
        int installPos = bashScript.IndexOf("install -m 0755 \"${TMP_BIN}\" \"${BIN_PATH}\"", StringComparison.Ordinal);
        Assert.True(shaPos >= 0 && backupPos > shaPos && installPos > backupPos,
            "Expected backup directory creation after sha256 verification and before binary swap.");

        Assert.Contains("chmod 0700 \"${BACKUP_DIR}\"", bashScript);
        Assert.Contains("cp -a \"${BIN_PATH}\" \"${BACKUP_DIR}/bin\"", bashScript);
        Assert.Contains("cp -a \"${CONFIG_PATH}\" \"${BACKUP_DIR}/config\"", bashScript);
        Assert.Contains("cp -a \"${SERVICE_PATH}\" \"${BACKUP_DIR}/unit\"", bashScript);

        // Health verification after restart and rollback sequence on failure
        int restartPos = bashScript.IndexOf("systemctl enable tum-siem-agent && systemctl restart tum-siem-agent", StringComparison.Ordinal);
        int activeCheckPos = restartPos >= 0
            ? bashScript.IndexOf("systemctl is-active --quiet tum-siem-agent", restartPos, StringComparison.Ordinal)
            : -1;
        int rollbackPos = bashScript.IndexOf("if [[ \"${RESTART_OK}\" != 1 ]]; then", StringComparison.Ordinal);
        Assert.True(restartPos >= 0 && activeCheckPos > restartPos && rollbackPos > activeCheckPos,
            "Expected is-active check after restart and rollback branch when inactive.");

        string rollbackSection = bashScript[rollbackPos..];
        Assert.Contains("cp -a \"${BACKUP_DIR}/bin\" \"${BIN_PATH}.rollback\"", rollbackSection);
        Assert.Contains("mv -f \"${BIN_PATH}.rollback\" \"${BIN_PATH}\"", rollbackSection);
        Assert.Contains("cp -a \"${BACKUP_DIR}/config\" \"${CONFIG_PATH}\"", rollbackSection);
        Assert.Contains("cp -a \"${BACKUP_DIR}/unit\" \"${SERVICE_PATH}\"", rollbackSection);
        Assert.Contains("systemctl daemon-reload", rollbackSection);
        Assert.Contains("systemctl restart tum-siem-agent", rollbackSection);
        Assert.Contains("exit 1", rollbackSection);

        // If a restore step fails part-way, the EXIT trap must keep the backups instead of deleting them.
        Assert.Contains("RESTORING=1", rollbackSection, StringComparison.Ordinal);
        Assert.True(rollbackSection.IndexOf("RESTORING=0", StringComparison.Ordinal) < rollbackSection.IndexOf("rm -rf \"${BACKUP_DIR}\"", StringComparison.Ordinal));
        Assert.Contains("if [[ \"${RESTORING}\" == 1 ]]; then", bashScript, StringComparison.Ordinal);

        // EXIT trap rollback restores prior contents or prior absence and never starts, stops, or restarts the service.
        Assert.DoesNotContain("WAS_ACTIVE", bashScript, StringComparison.Ordinal);
        int trapStart = bashScript.IndexOf("cleanup_install_temps() {", StringComparison.Ordinal);
        int trapEnd = bashScript.IndexOf("trap cleanup_install_temps EXIT", StringComparison.Ordinal);
        Assert.True(trapStart >= 0 && trapEnd > trapStart, "Expected cleanup_install_temps definition before EXIT trap.");
        string trapSection = bashScript[trapStart..trapEnd];
        Assert.DoesNotContain("systemctl restart", trapSection, StringComparison.Ordinal);
        Assert.DoesNotContain("systemctl stop", trapSection, StringComparison.Ordinal);
        Assert.DoesNotContain("systemctl start", trapSection, StringComparison.Ordinal);
        Assert.Contains("rm -f \"${BIN_PATH}\" || exit 1", trapSection, StringComparison.Ordinal);
        Assert.Contains("rm -f \"${CONFIG_PATH}\" || exit 1", trapSection, StringComparison.Ordinal);
        Assert.Contains("rm -f \"${SERVICE_PATH}\" || exit 1", trapSection, StringComparison.Ordinal);
        Assert.Contains("systemctl daemon-reload || exit 1", trapSection, StringComparison.Ordinal);

        // Backups cleaned up on success and no-download branch preserved
        int rmBackupCount = Regex.Matches(bashScript, @"rm -rf ""\$\{BACKUP_DIR\}""").Count;
        Assert.True(rmBackupCount >= 2, "Expected backup cleanup in both rollback and success paths.");
        Assert.Contains("systemctl enable --now tum-siem-agent", bashScript);
    }

    [Fact]
    public void RedeemInstallScript_FailsClosed_WhenTokenExpiredOrInvalid()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));
        var svc = CreateService(new CapturingLogger<AgentFleetService>(), clock);

        EnrollAgentResponse res = svc.EnrollAgent(
            new EnrollAgentRequest { Hostname = "expiry-host", OsPlatform = "linux" },
            "https://siem.example.org");
        string token = ExtractTokenFromCommand(res.LinuxInstallCommand);

        Assert.Null(svc.RedeemInstallScript(null, "linux"));
        Assert.Null(svc.RedeemInstallScript("", "linux"));
        Assert.Null(svc.RedeemInstallScript("not-a-valid-token", "linux"));

        clock.Advance(TimeSpan.FromMinutes(16));
        Assert.Null(svc.RedeemInstallScript(token, "linux", "https://siem.example.org"));
    }

    [Fact]
    public void AgentsController_InstallScriptEndpoints_EnforceNoStoreAndSingleUse()
    {
        var svc = CreateService(new CapturingLogger<AgentFleetService>(), TimeProvider.System);
        var controller = new AgentsController(svc)
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext()
            }
        };
        controller.HttpContext.Request.Scheme = "https";
        controller.HttpContext.Request.Host = new HostString("siem.internal");

        var enrollAction = Assert.IsType<CreatedResult>(controller.EnrollAgent(new EnrollAgentRequest
        {
            Hostname = "ctrl-host-01",
            OsPlatform = "linux"
        }));
        var enroll = Assert.IsType<EnrollAgentResponse>(enrollAction.Value);
        string token = ExtractTokenFromCommand(enroll.LinuxInstallCommand);

        var first = Assert.IsType<ContentResult>(controller.GetLinuxInstallScript(token));
        Assert.Equal("text/x-shellscript; charset=utf-8", first.ContentType);
        Assert.Contains(enroll.Agent.AgentId, first.Content);
        Assert.Equal("no-store, no-cache, max-age=0", controller.Response.Headers.CacheControl.ToString());

        var second = Assert.IsType<UnauthorizedObjectResult>(controller.GetLinuxInstallScript(token));
        Assert.Equal(StatusCodes.Status401Unauthorized, second.StatusCode);

        var missing = Assert.IsType<UnauthorizedObjectResult>(controller.GetWindowsInstallScript(null));
        Assert.Equal(StatusCodes.Status401Unauthorized, missing.StatusCode);

        // When behind a TLS-terminating proxy (Request.Scheme == http), PublicBaseUrl supplies the HTTPS origin
        var proxiedController = new AgentsController(svc, Options.Create(new SiemServerOptions
        {
            StorageDirectory = _tempDir,
            PublicBaseUrl = "https://siem-public.example.org"
        }))
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        proxiedController.HttpContext.Request.Scheme = "http";
        proxiedController.HttpContext.Request.Host = new HostString("127.0.0.1", 5200);
        var proxiedCreated = Assert.IsType<CreatedResult>(proxiedController.EnrollAgent(new EnrollAgentRequest
        {
            Hostname = "proxied-host-01",
            OsPlatform = "linux"
        }));
        var proxiedEnroll = Assert.IsType<EnrollAgentResponse>(proxiedCreated.Value);
        Assert.Contains("https://siem-public.example.org/api/agents/install.sh?token=", proxiedEnroll.LinuxInstallCommand);
    }

    private AgentFleetService CreateService(ILogger<AgentFleetService> logger, TimeProvider timeProvider)
    {
        var opts = Options.Create(new SiemServerOptions { StorageDirectory = _tempDir });
        return new AgentFleetService(opts, logger, timeProvider);
    }

    private static string ExtractTokenFromCommand(string command)
    {
        Match m = Regex.Match(command, @"token=([a-f0-9]+)");
        Assert.True(m.Success, $"Expected bootstrap token in command: {command}");
        return m.Groups[1].Value;
    }

    private sealed class MutableTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;

        public MutableTimeProvider(DateTimeOffset initialUtcNow) => _utcNow = initialUtcNow;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<string> Messages { get; } = new();

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            Messages.Add(formatter(state, exception));
        }
    }
}
