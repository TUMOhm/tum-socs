// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Log.Tests;

public sealed class AgentInstallLayoutTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "agent_layout_" + Guid.NewGuid().ToString("N"));

    public AgentInstallLayoutTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private sealed class StubPostureService : IPostureAndCveService
    {
        public ScaBaselineReport EvaluateScaBaseline() => new();
        public Task<CveScanResponse> ScanPackagesForCvesAsync(CveScanRequest request, CancellationToken cancellationToken = default) =>
            Task.FromResult(new CveScanResponse());
    }

    private (AgentFleetService Fleet, EndpointDepthService Depth) CreateServices(Func<AgentReleaseManifest?>? manifest = null)
    {
        var opts = Options.Create(new SiemServerOptions { StorageDirectory = _dir });
        var fleet = new AgentFleetService(opts, NullLogger<AgentFleetService>.Instance, TimeProvider.System, releaseManifest: manifest);
        var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir, RecentEntryCacheSize = 16 });
        var depth = new EndpointDepthService(
            opts,
            fleet,
            new StubPostureService(),
            worm,
            NullLogger<EndpointDepthService>.Instance,
            releaseManifest: manifest);
        return (fleet, depth);
    }

    private static string RedeemScript(AgentFleetService fleet, string os)
    {
        EnrollAgentResponse enroll = fleet.EnrollAgent(
            new EnrollAgentRequest { Hostname = $"{os}-layout-01", OsPlatform = os, AgentGroup = "web-servers" },
            "https://siem.example.org");
        string cmd = os == "windows" ? enroll.WindowsInstallCommand : enroll.LinuxInstallCommand;
        string token = Regex.Match(cmd, "token=([a-f0-9]+)").Groups[1].Value;
        string? script = fleet.RedeemInstallScript(token, os, "https://siem.example.org");
        Assert.NotNull(script);
        return script!;
    }

    private static string JoinWizardText(DeployAgentWizardResponse wizard) =>
        string.Join("\n", wizard.Steps.Select(s => $"{s.Title}\n{s.Description}\n{s.CommandSnippet}"));

    [Fact]
    public void LinuxWizardAndInstaller_ShareCanonicalBinaryConfigAndServiceLayout()
    {
        var (fleet, depth) = CreateServices();
        string installer = RedeemScript(fleet, "linux");
        DeployAgentWizardResponse wizard = depth.BuildDeployWizard("linux", "https://siem.example.org", "web-servers");

        Assert.Equal(AgentInstallLayout.LinuxBinaryName, wizard.AgentBinaryName);

        // Installer uses canonical paths and service name
        Assert.Contains($"BIN_PATH='{AgentInstallLayout.LinuxBinaryPath}'", installer, StringComparison.Ordinal);
        Assert.Contains($"CONFIG_DIR='{AgentInstallLayout.LinuxConfigDir}'", installer, StringComparison.Ordinal);
        Assert.Contains($"CONFIG_PATH=\"${{CONFIG_DIR}}/{AgentInstallLayout.ConfigFileName}\"", installer, StringComparison.Ordinal);
        Assert.Contains($"SERVICE_PATH='{AgentInstallLayout.LinuxServicePath}'", installer, StringComparison.Ordinal);
        Assert.Contains($"systemctl enable --now {AgentInstallLayout.LinuxServiceName}", installer, StringComparison.Ordinal);
        Assert.Contains("ExecStart=${BIN_PATH} --config ${CONFIG_PATH}", installer, StringComparison.Ordinal);
        Assert.Contains("\"${BIN_PATH}\" --config \"${CONFIG_PATH}\" --once", installer, StringComparison.Ordinal);

        // Wizard uses the exact same canonical paths, CLI flags, and systemd unit/service name
        DeployWizardStepDto installStep = wizard.Steps.Single(s => s.StepNumber == 2);
        DeployWizardStepDto configStep = wizard.Steps.Single(s => s.StepNumber == 3);
        DeployWizardStepDto verifyStep = wizard.Steps.Single(s => s.StepNumber == 4);
        DeployWizardStepDto serviceStep = wizard.Steps.Single(s => s.StepNumber == 5);

        Assert.Contains(AgentInstallLayout.LinuxBinaryPath, installStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.LinuxConfigDir, installStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.LinuxConfigPath, configStep.Title, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.LinuxConfigPath, configStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains($"{AgentInstallLayout.LinuxBinaryPath} --config {AgentInstallLayout.LinuxConfigPath} --once",
            verifyStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.LinuxServicePath, serviceStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains($"ExecStart={AgentInstallLayout.LinuxBinaryPath} --config {AgentInstallLayout.LinuxConfigPath}",
            serviceStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains(
            $"sudo systemctl daemon-reload && sudo systemctl enable {AgentInstallLayout.LinuxServiceName} && sudo systemctl restart {AgentInstallLayout.LinuxServiceName}",
            serviceStep.CommandSnippet, StringComparison.Ordinal);
        Assert.DoesNotContain("systemctl enable --now", serviceStep.CommandSnippet, StringComparison.Ordinal);
        Assert.DoesNotContain("\r\n", serviceStep.CommandSnippet, StringComparison.Ordinal);

        // Old paths must never appear in Linux wizard output
        string wizardText = JoinWizardText(wizard);
        Assert.DoesNotContain("/usr/local/bin/tum-siem-agent", wizardText, StringComparison.Ordinal);
        Assert.DoesNotContain("/etc/tum-agent", wizardText, StringComparison.Ordinal);
        Assert.DoesNotContain("agent.json", wizardText, StringComparison.Ordinal);
    }

    [Fact]
    public void WindowsWizardAndInstaller_ShareCanonicalBinaryConfigAndScheduledTaskLayout()
    {
        var (fleet, depth) = CreateServices();
        string installer = RedeemScript(fleet, "windows");
        DeployAgentWizardResponse wizard = depth.BuildDeployWizard("windows", "https://siem.example.org", "web-servers");

        Assert.Equal(AgentInstallLayout.WindowsBinaryName, wizard.AgentBinaryName);

        // Installer uses canonical paths and scheduled task name
        Assert.Contains($"$BinDir = '{AgentInstallLayout.WindowsBinDir}'", installer, StringComparison.Ordinal);
        Assert.Contains($"$BinPath = Join-Path $BinDir '{AgentInstallLayout.WindowsBinaryName}'", installer, StringComparison.Ordinal);
        Assert.Contains($"$ConfigDir = '{AgentInstallLayout.WindowsConfigDir}'", installer, StringComparison.Ordinal);
        Assert.Contains($"$ConfigPath = Join-Path $ConfigDir '{AgentInstallLayout.ConfigFileName}'", installer, StringComparison.Ordinal);
        Assert.Contains($"$TaskName = '{AgentInstallLayout.WindowsTaskName}'", installer, StringComparison.Ordinal);
        Assert.Contains("& $BinPath --config $ConfigPath --once", installer, StringComparison.Ordinal);
        Assert.Contains("schtasks /Create", installer, StringComparison.Ordinal);

        // Wizard uses the exact same canonical paths, CLI flags, and scheduled task name
        DeployWizardStepDto installStep = wizard.Steps.Single(s => s.StepNumber == 2);
        DeployWizardStepDto configStep = wizard.Steps.Single(s => s.StepNumber == 3);
        DeployWizardStepDto verifyStep = wizard.Steps.Single(s => s.StepNumber == 4);
        DeployWizardStepDto taskStep = wizard.Steps.Single(s => s.StepNumber == 5);

        Assert.Contains(AgentInstallLayout.WindowsBinDir, installStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.WindowsBinaryPath, installStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.WindowsConfigDir, configStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.WindowsConfigPath, configStep.Title, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.WindowsConfigPath, configStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains($"& '{AgentInstallLayout.WindowsBinaryPath}' --config '{AgentInstallLayout.WindowsConfigPath}' --once",
            verifyStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains("schtasks /Create", taskStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.WindowsTaskName, taskStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.WindowsBinaryPath, taskStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.WindowsConfigPath, taskStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains($"--config `\"{AgentInstallLayout.WindowsConfigPath}`\"", taskStep.CommandSnippet, StringComparison.Ordinal);

        // Windows wizard must not use sc.exe (agent is a console binary, not an SCM service) or old Linux paths
        string wizardText = JoinWizardText(wizard);
        Assert.DoesNotContain("sc.exe", wizardText, StringComparison.Ordinal);
        Assert.DoesNotContain("/usr/local/bin/tum-siem-agent", wizardText, StringComparison.Ordinal);
        Assert.DoesNotContain("/etc/tum-agent", wizardText, StringComparison.Ordinal);
    }

    [Fact]
    public void MacOsWizard_UsesCanonicalUnixPathsAndRealCliFlags()
    {
        var (_, depth) = CreateServices();
        DeployAgentWizardResponse wizard = depth.BuildDeployWizard("macos", "https://siem.example.org", "web-servers");

        Assert.Equal(AgentInstallLayout.MacOsBinaryName, wizard.AgentBinaryName);

        DeployWizardStepDto installStep = wizard.Steps.Single(s => s.StepNumber == 2);
        DeployWizardStepDto configStep = wizard.Steps.Single(s => s.StepNumber == 3);
        DeployWizardStepDto verifyStep = wizard.Steps.Single(s => s.StepNumber == 4);
        DeployWizardStepDto launchStep = wizard.Steps.Single(s => s.StepNumber == 5);

        Assert.Contains(AgentInstallLayout.MacOsBinaryPath, installStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.MacOsConfigDir, installStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains(AgentInstallLayout.MacOsConfigPath, configStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains($"{AgentInstallLayout.MacOsBinaryPath} --config {AgentInstallLayout.MacOsConfigPath} --once",
            verifyStep.CommandSnippet, StringComparison.Ordinal);
        Assert.Contains($"{AgentInstallLayout.MacOsBinaryPath} --config {AgentInstallLayout.MacOsConfigPath}",
            launchStep.CommandSnippet, StringComparison.Ordinal);

        string wizardText = JoinWizardText(wizard);
        Assert.DoesNotContain("/usr/local/bin/tum-siem-agent", wizardText, StringComparison.Ordinal);
        Assert.DoesNotContain("/etc/tum-agent", wizardText, StringComparison.Ordinal);
        Assert.DoesNotContain("agent.json", wizardText, StringComparison.Ordinal);
        Assert.DoesNotContain("\r\n", wizardText, StringComparison.Ordinal);
    }

    [Fact]
    public void AllWizardsWithManifest_ContainNoLegacyInstallPaths()
    {
        const string sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const string manifestJson =
            "{\"version\":\"2.1.0\",\"artifacts\":{" +
            "\"linux-x64\":{\"url\":\"https://github.com/o/r/releases/download/v2.1.0/tum-siem-agent-2.1.0-linux-x64\",\"sha256\":\"" + sha + "\",\"size\":123}," +
            "\"win-x64\":{\"url\":\"https://github.com/o/r/releases/download/v2.1.0/tum-siem-agent-2.1.0-win-x64.exe\",\"sha256\":\"" + sha + "\",\"size\":456}}}";

        var (_, depth) = CreateServices(() => AgentReleaseManifest.Parse(manifestJson, out _));

        foreach (string os in new[] { "linux", "windows", "macos" })
        {
            DeployAgentWizardResponse wizard = depth.BuildDeployWizard(os, "https://siem.example.org", "default");
            string text = JoinWizardText(wizard);
            Assert.DoesNotContain("/usr/local/bin/tum-siem-agent", text, StringComparison.Ordinal);
            Assert.DoesNotContain("/etc/tum-agent", text, StringComparison.Ordinal);
            Assert.DoesNotContain("agent.json", text, StringComparison.Ordinal);
            Assert.NotEqual("tum-siem-agent", wizard.AgentBinaryName);
        }
    }

    [Fact]
    public void LinuxWizard_BacksUpExistingConfigAndRestartsServiceAfterConfigStep()
    {
        var (_, depth) = CreateServices();
        DeployAgentWizardResponse wizard = depth.BuildDeployWizard("linux", "https://siem.example.org", "web-servers");

        DeployWizardStepDto configStep = wizard.Steps.Single(s => s.StepNumber == 3);
        DeployWizardStepDto serviceStep = wizard.Steps.Single(s => s.StepNumber == 5);
        Assert.True(serviceStep.StepNumber > configStep.StepNumber);

        // Description must warn about identity replacement and where the backup is saved.
        Assert.Contains("replaces its identity", configStep.Description, StringComparison.Ordinal);
        Assert.Contains($"{AgentInstallLayout.LinuxConfigPath}.bak-", configStep.Description, StringComparison.Ordinal);

        // Config step creates a timestamped recovery copy before overwriting the canonical config.
        string cfgCmd = configStep.CommandSnippet;
        string expectedBackup = $"if sudo [ -f {AgentInstallLayout.LinuxConfigPath} ]; then sudo cp -a {AgentInstallLayout.LinuxConfigPath} \"{AgentInstallLayout.LinuxConfigPath}.bak-$(date +%Y%m%d%H%M%S)\"; fi";
        int backupPos = cfgCmd.IndexOf(expectedBackup, StringComparison.Ordinal);
        int writePos = cfgCmd.IndexOf($"sudo tee {AgentInstallLayout.LinuxConfigPath}", StringComparison.Ordinal);
        int chmodPos = cfgCmd.IndexOf($"sudo chmod 0600 {AgentInstallLayout.LinuxConfigPath}", StringComparison.Ordinal);
        Assert.True(backupPos >= 0 && writePos > backupPos && chmodPos > writePos,
            $"Expected backup -> write -> chmod order in Linux config step: {cfgCmd}");

        // Service step restarts an already-running daemon so it picks up the new identity.
        string svcCmd = serviceStep.CommandSnippet;
        Assert.Contains(
            $"sudo systemctl daemon-reload && sudo systemctl enable {AgentInstallLayout.LinuxServiceName} && sudo systemctl restart {AgentInstallLayout.LinuxServiceName}",
            svcCmd, StringComparison.Ordinal);
        Assert.DoesNotContain("systemctl enable --now", svcCmd, StringComparison.Ordinal);
    }

    [Fact]
    public void WindowsWizard_AppliesDirectoryAclBeforeWrite_BacksUpConfig_ChecksEveryIcacls_AndEndsAgentBeforeRun()
    {
        var (_, depth) = CreateServices();
        DeployAgentWizardResponse wizard = depth.BuildDeployWizard("windows", "https://siem.example.org", "web-servers");

        DeployWizardStepDto configStep = wizard.Steps.Single(s => s.StepNumber == 3);
        DeployWizardStepDto taskStep = wizard.Steps.Single(s => s.StepNumber == 5);
        Assert.True(taskStep.StepNumber > configStep.StepNumber);

        // Description must warn about identity replacement and where the backup is saved.
        Assert.Contains("replaces its identity", configStep.Description, StringComparison.Ordinal);
        Assert.Contains($"{AgentInstallLayout.WindowsConfigPath}.bak-", configStep.Description, StringComparison.Ordinal);

        // Directory ACL must precede backup and config write, and use /inheritance:r /grant:r.
        string cfgCmd = configStep.CommandSnippet;
        string expectedDirAcl = $"& icacls '{AgentInstallLayout.WindowsConfigDir}' /inheritance:r /grant:r \"SYSTEM:(OI)(CI)(F)\" \"Administrators:(OI)(CI)(F)\"";
        string expectedBackup = $"if (Test-Path '{AgentInstallLayout.WindowsConfigPath}') {{ Copy-Item -Force '{AgentInstallLayout.WindowsConfigPath}' (\"{AgentInstallLayout.WindowsConfigPath}.bak-\" + (Get-Date -Format 'yyyyMMddHHmmss')) -ErrorAction Stop }}";
        string expectedWrite = $"[System.IO.File]::WriteAllText('{AgentInstallLayout.WindowsConfigPath}'";
        string expectedFileAcl = $"& icacls '{AgentInstallLayout.WindowsConfigPath}' /inheritance:r /grant:r \"SYSTEM:(F)\" \"Administrators:(F)\"";

        int dirAclPos = cfgCmd.IndexOf(expectedDirAcl, StringComparison.Ordinal);
        int backupPos = cfgCmd.IndexOf(expectedBackup, StringComparison.Ordinal);
        int writePos = cfgCmd.IndexOf(expectedWrite, StringComparison.Ordinal);
        int fileAclPos = cfgCmd.IndexOf(expectedFileAcl, StringComparison.Ordinal);
        Assert.True(dirAclPos >= 0 && backupPos > dirAclPos && writePos > backupPos && fileAclPos > writePos,
            $"Expected dir ACL -> backup -> config write -> file ACL order in Windows config step: {cfgCmd}");

        // Every icacls invocation must be immediately followed by a LASTEXITCODE check.
        string[] cfgLines = cfgCmd.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        int icaclsCount = 0;
        for (int i = 0; i < cfgLines.Length; i++)
        {
            string line = cfgLines[i].Trim();
            if (line.Contains("icacls", StringComparison.Ordinal) &&
                !line.StartsWith("if ($LASTEXITCODE -ne 0)", StringComparison.Ordinal))
            {
                icaclsCount++;
                Assert.Contains("/inheritance:r /grant:r", line, StringComparison.Ordinal);
                Assert.True(i + 1 < cfgLines.Length, "icacls line must be followed by a LASTEXITCODE check.");
                Assert.Equal("if ($LASTEXITCODE -ne 0) { throw \"icacls failed with exit code $LASTEXITCODE\" }", cfgLines[i + 1].Trim());
            }
        }
        Assert.Equal(2, icaclsCount);

        // Task step must end any running task/agent before schtasks /Run.
        string taskCmd = taskStep.CommandSnippet;
        int endTaskPos = taskCmd.IndexOf($"& schtasks /End /TN '{AgentInstallLayout.WindowsTaskName}'", StringComparison.Ordinal);
        int stopProcPos = taskCmd.IndexOf($"$_.Path -eq '{AgentInstallLayout.WindowsBinaryPath}'", StringComparison.Ordinal);
        int runTaskPos = taskCmd.IndexOf($"& schtasks /Run /TN '{AgentInstallLayout.WindowsTaskName}'", StringComparison.Ordinal);
        Assert.True(endTaskPos >= 0 && stopProcPos > endTaskPos && runTaskPos > stopProcPos,
            $"Expected schtasks /End -> stop canonical process -> schtasks /Run order in Windows task step: {taskCmd}");
    }

    [Fact]
    public void MacOsWizard_BacksUpExistingConfigBeforeOverwrite()
    {
        var (_, depth) = CreateServices();
        DeployAgentWizardResponse wizard = depth.BuildDeployWizard("macos", "https://siem.example.org", "web-servers");

        DeployWizardStepDto configStep = wizard.Steps.Single(s => s.StepNumber == 3);
        Assert.Contains("replaces its identity", configStep.Description, StringComparison.Ordinal);
        Assert.Contains($"{AgentInstallLayout.MacOsConfigPath}.bak-", configStep.Description, StringComparison.Ordinal);

        string cfgCmd = configStep.CommandSnippet;
        int backupPos = cfgCmd.IndexOf($"sudo cp -a {AgentInstallLayout.MacOsConfigPath} \"{AgentInstallLayout.MacOsConfigPath}.bak-$(date +%Y%m%d%H%M%S)\"", StringComparison.Ordinal);
        int writePos = cfgCmd.IndexOf($"sudo tee {AgentInstallLayout.MacOsConfigPath}", StringComparison.Ordinal);
        Assert.True(backupPos >= 0 && writePos > backupPos,
            $"Expected backup before write in macOS config step: {cfgCmd}");
    }
}
