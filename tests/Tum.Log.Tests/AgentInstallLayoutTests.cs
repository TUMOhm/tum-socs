// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Text.Json;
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

        // Config step gates overwrite behind a successful backup inside a ( set -e; ... ) subshell,
        // embeds serialized JSON via a quoted heredoc into a temp file, tries --merge-config, and moves into place.
        string cfgCmd = configStep.CommandSnippet;
        Assert.StartsWith("( set -e;", cfgCmd, StringComparison.Ordinal);
        Assert.EndsWith(")", cfgCmd, StringComparison.Ordinal);
        Assert.DoesNotContain("\r\n", cfgCmd, StringComparison.Ordinal);
        string expectedBackup = $"sudo cp -a {AgentInstallLayout.LinuxConfigPath} \"$BACKUP\" || {{ echo \"ERROR: backup failed; config not replaced\" >&2; exit 1; }}";
        string expectedWrite = "sudo tee \"$TMP_TPL\" >/dev/null <<'__TUM_AGENT_CONFIG_EOF__'";
        string expectedMerge = $"sudo {AgentInstallLayout.LinuxBinaryPath} --merge-config {AgentInstallLayout.LinuxConfigPath} \"$TMP_TPL\" \"$TMP_OUT\"";
        string expectedMove = $"sudo mv -f \"$STAGE\" {AgentInstallLayout.LinuxConfigPath}";
        int backupPos = cfgCmd.IndexOf(expectedBackup, StringComparison.Ordinal);
        int writePos = cfgCmd.IndexOf(expectedWrite, StringComparison.Ordinal);
        int heredocEndPos = cfgCmd.IndexOf("\n__TUM_AGENT_CONFIG_EOF__\n", StringComparison.Ordinal);
        int mergePos = cfgCmd.IndexOf(expectedMerge, StringComparison.Ordinal);
        int movePos = cfgCmd.IndexOf(expectedMove, StringComparison.Ordinal);
        int chmodPos = cfgCmd.IndexOf($"sudo chmod 0600 {AgentInstallLayout.LinuxConfigPath}", StringComparison.Ordinal);
        Assert.True(backupPos > 0 && writePos > backupPos && heredocEndPos > writePos && mergePos > heredocEndPos && movePos > mergePos && chmodPos > movePos,
            $"Expected subshell -> gated backup -> quoted heredoc temp write -> merge -> atomic mv -> chmod order in Linux config step: {cfgCmd}");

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

        // Directory ACL must precede backup, temp write, merge, atomic move, and file ACL, using /inheritance:r /grant:r.
        string cfgCmd = configStep.CommandSnippet;
        string expectedDirAcl = $"& icacls '{AgentInstallLayout.WindowsConfigDir}' /inheritance:r /grant:r \"SYSTEM:(OI)(CI)(F)\" \"Administrators:(OI)(CI)(F)\"";
        string expectedBackup = $"Copy-Item -Force -LiteralPath '{AgentInstallLayout.WindowsConfigPath}' -Destination $BackupPath -ErrorAction Stop";
        string expectedWrite = "[System.IO.File]::WriteAllText($TmpTpl, $ConfigContent";
        string expectedMerge = $"& '{AgentInstallLayout.WindowsBinaryPath}' --merge-config '{AgentInstallLayout.WindowsConfigPath}' $TmpTpl $TmpOut";
        string expectedMove = $"Move-Item -Force -LiteralPath $StagePath -Destination '{AgentInstallLayout.WindowsConfigPath}' -ErrorAction Stop";
        string expectedFileAcl = $"& icacls '{AgentInstallLayout.WindowsConfigPath}' /inheritance:r /grant:r \"SYSTEM:(F)\" \"Administrators:(F)\"";

        int dirAclPos = cfgCmd.IndexOf(expectedDirAcl, StringComparison.Ordinal);
        int backupPos = cfgCmd.IndexOf(expectedBackup, StringComparison.Ordinal);
        int writePos = cfgCmd.IndexOf(expectedWrite, StringComparison.Ordinal);
        int mergePos = cfgCmd.IndexOf(expectedMerge, StringComparison.Ordinal);
        int movePos = cfgCmd.IndexOf(expectedMove, StringComparison.Ordinal);
        int fileAclPos = cfgCmd.IndexOf(expectedFileAcl, StringComparison.Ordinal);
        Assert.True(dirAclPos >= 0 && backupPos > dirAclPos && writePos > backupPos && mergePos > writePos && movePos > mergePos && fileAclPos > movePos,
            $"Expected dir ACL -> backup -> temp write -> merge -> atomic move -> file ACL order in Windows config step: {cfgCmd}");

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
        Assert.Equal(5, icaclsCount);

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
        Assert.StartsWith("( set -e;", cfgCmd, StringComparison.Ordinal);
        Assert.EndsWith(")", cfgCmd, StringComparison.Ordinal);
        Assert.DoesNotContain("\r\n", cfgCmd, StringComparison.Ordinal);
        string expectedBackup = $"sudo cp -a {AgentInstallLayout.MacOsConfigPath} \"$BACKUP\" || {{ echo \"ERROR: backup failed; config not replaced\" >&2; exit 1; }}";
        string expectedWrite = "sudo tee \"$TMP_TPL\" >/dev/null <<'__TUM_AGENT_CONFIG_EOF__'";
        string expectedMerge = $"sudo {AgentInstallLayout.MacOsBinaryPath} --merge-config {AgentInstallLayout.MacOsConfigPath} \"$TMP_TPL\" \"$TMP_OUT\"";
        string expectedMove = $"sudo mv -f \"$STAGE\" {AgentInstallLayout.MacOsConfigPath}";
        int backupPos = cfgCmd.IndexOf(expectedBackup, StringComparison.Ordinal);
        int writePos = cfgCmd.IndexOf(expectedWrite, StringComparison.Ordinal);
        int heredocEndPos = cfgCmd.IndexOf("\n__TUM_AGENT_CONFIG_EOF__\n", StringComparison.Ordinal);
        int mergePos = cfgCmd.IndexOf(expectedMerge, StringComparison.Ordinal);
        int movePos = cfgCmd.IndexOf(expectedMove, StringComparison.Ordinal);
        int chmodPos = cfgCmd.IndexOf($"sudo chmod 0600 {AgentInstallLayout.MacOsConfigPath}", StringComparison.Ordinal);
        Assert.True(backupPos > 0 && writePos > backupPos && heredocEndPos > writePos && mergePos > heredocEndPos && movePos > mergePos && chmodPos > movePos,
            $"Expected subshell -> gated backup -> quoted heredoc temp write -> merge -> atomic mv -> chmod order in macOS config step: {cfgCmd}");
    }

    [Fact]
    public void WindowsWizard_Step2_StopsRunningTaskAndCanonicalProcessBeforeCopy_WithAndWithoutManifest()
    {
        const string sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const string manifestJson =
            "{\"version\":\"2.2.0\",\"artifacts\":{" +
            "\"linux-x64\":{\"url\":\"https://github.com/o/r/releases/download/v2.2.0/tum-siem-agent-2.2.0-linux-x64\",\"sha256\":\"" + sha + "\",\"size\":123}," +
            "\"win-x64\":{\"url\":\"https://github.com/o/r/releases/download/v2.2.0/tum-siem-agent-2.2.0-win-x64.exe\",\"sha256\":\"" + sha + "\",\"size\":456}}}";

        var (_, depthNoManifest) = CreateServices(null);
        var (_, depthWithManifest) = CreateServices(() => AgentReleaseManifest.Parse(manifestJson, out _));

        foreach (bool withManifest in new[] { false, true })
        {
            EndpointDepthService svc = withManifest ? depthWithManifest : depthNoManifest;
            string cmd = svc.BuildDeployWizard("windows", "https://siem.example.org", "web-servers")
                .Steps.Single(s => s.StepNumber == 2).CommandSnippet;

            int endTaskPos = cmd.IndexOf($"try {{ & schtasks /End /TN '{AgentInstallLayout.WindowsTaskName}' *>&1 | Out-Null }} catch {{ }}", StringComparison.Ordinal);
            int getProcPos = cmd.IndexOf($"Get-Process -Name '{AgentInstallLayout.WindowsProcessName}' -ErrorAction SilentlyContinue", StringComparison.Ordinal);
            int pathFilterPos = cmd.IndexOf($"Where-Object {{ $_.Path -eq '{AgentInstallLayout.WindowsBinaryPath}' }}", StringComparison.Ordinal);
            int killPos = cmd.IndexOf("try { $_.Kill(); [void]$_.WaitForExit(10000) } catch { }", StringComparison.Ordinal);
            string expectedCopy = withManifest
                ? $"Copy-Item -Force $TmpBin '{AgentInstallLayout.WindowsBinaryPath}' -ErrorAction Stop"
                : $"Copy-Item -Force -LiteralPath $Src -Destination '{AgentInstallLayout.WindowsBinaryPath}' -ErrorAction Stop";
            int copyPos = cmd.IndexOf(expectedCopy, StringComparison.Ordinal);

            Assert.True(
                endTaskPos >= 0 && getProcPos > endTaskPos && pathFilterPos > getProcPos && killPos > pathFilterPos && copyPos > killPos,
                $"Expected schtasks /End -> Get-Process -> Path filter -> Kill+WaitForExit -> Copy-Item order (withManifest={withManifest}): {cmd}");

            if (withManifest)
            {
                int checksumThrowPos = cmd.IndexOf("throw 'SHA-256 checksum mismatch", StringComparison.Ordinal);
                Assert.True(checksumThrowPos >= 0 && endTaskPos > checksumThrowPos,
                    $"Manifest variant must verify SHA-256 before stopping running agent: {cmd}");
            }
            else
            {
                int srcPos = cmd.IndexOf($"$Src = Join-Path (Get-Location) '{AgentInstallLayout.WindowsBinaryName}'", StringComparison.Ordinal);
                int testPathPos = cmd.IndexOf("Test-Path -LiteralPath $Src -PathType Leaf", StringComparison.Ordinal);
                int missingThrowPos = cmd.IndexOf($"throw \"{AgentInstallLayout.WindowsBinaryName} not found in the current directory; the running agent was left untouched.\"", StringComparison.Ordinal);
                Assert.True(
                    srcPos >= 0 && testPathPos > srcPos && missingThrowPos > testPathPos &&
                    endTaskPos > missingThrowPos && killPos > missingThrowPos,
                    $"No-manifest variant must check Test-Path before schtasks /End and Kill: {cmd}");
            }
        }
    }

    [Fact]
    public void AllWizards_SerializeConfigJsonSafely_EvenWithQuotesAndBackslashesInServerUrl()
    {
        const string trickyServerUrl = @"https://siem.example.org/tenant""quoted\path";
        var (_, depth) = CreateServices();

        // Windows: single-quoted here-string @' ... '@
        string winCfgCmd = depth.BuildDeployWizard("windows", trickyServerUrl, "web-servers")
            .Steps.Single(s => s.StepNumber == 3).CommandSnippet;
        string winNormalized = winCfgCmd.Replace("\r\n", "\n", StringComparison.Ordinal);
        const string winOpen = "$ConfigContent = @'\n";
        const string winClose = "\n'@\n";
        int winStart = winNormalized.IndexOf(winOpen, StringComparison.Ordinal);
        Assert.True(winStart >= 0, $"Missing PowerShell single-quoted here-string start: {winCfgCmd}");
        int winBodyStart = winStart + winOpen.Length;
        int winEnd = winNormalized.IndexOf(winClose, winBodyStart, StringComparison.Ordinal);
        Assert.True(winEnd > winBodyStart, $"Missing PowerShell single-quoted here-string terminator: {winCfgCmd}");

        using (JsonDocument winDoc = JsonDocument.Parse(winNormalized[winBodyStart..winEnd]))
        {
            Assert.Equal(trickyServerUrl, winDoc.RootElement.GetProperty("serverUrl").GetString());
            Assert.Equal("<AGENT_ID>", winDoc.RootElement.GetProperty("agentId").GetString());
            Assert.Equal("<ENROLLMENT_TOKEN>", winDoc.RootElement.GetProperty("agentToken").GetString());
            Assert.Equal("web-servers", winDoc.RootElement.GetProperty("agentGroup").GetString());
            Assert.Equal(30, winDoc.RootElement.GetProperty("heartbeatIntervalSeconds").GetInt32());
        }

        // Linux & macOS: quoted heredoc <<'__TUM_AGENT_CONFIG_EOF__'
        foreach ((string os, string configPath, string expectedLogFile) in new[]
        {
            ("linux", AgentInstallLayout.LinuxConfigPath, "/var/log/auth.log"),
            ("macos", AgentInstallLayout.MacOsConfigPath, "/var/log/system.log")
        })
        {
            string unixCfgCmd = depth.BuildDeployWizard(os, trickyServerUrl, "web-servers")
                .Steps.Single(s => s.StepNumber == 3).CommandSnippet;
            Assert.DoesNotContain("\r\n", unixCfgCmd, StringComparison.Ordinal);

            const string openMarker = "sudo tee \"$TMP_TPL\" >/dev/null <<'__TUM_AGENT_CONFIG_EOF__'\n";
            const string closeMarker = "\n__TUM_AGENT_CONFIG_EOF__\n";
            int start = unixCfgCmd.IndexOf(openMarker, StringComparison.Ordinal);
            Assert.True(start >= 0, $"Missing quoted heredoc start in {os} config step: {unixCfgCmd}");
            int bodyStart = start + openMarker.Length;
            int end = unixCfgCmd.IndexOf(closeMarker, bodyStart, StringComparison.Ordinal);
            Assert.True(end > bodyStart, $"Missing quoted heredoc terminator in {os} config step: {unixCfgCmd}");

            using JsonDocument doc = JsonDocument.Parse(unixCfgCmd[bodyStart..end]);
            Assert.Equal(trickyServerUrl, doc.RootElement.GetProperty("serverUrl").GetString());
            Assert.Equal("<AGENT_ID>", doc.RootElement.GetProperty("agentId").GetString());
            Assert.Equal("<ENROLLMENT_TOKEN>", doc.RootElement.GetProperty("agentToken").GetString());
            Assert.Equal("web-servers", doc.RootElement.GetProperty("agentGroup").GetString());
            Assert.Equal(30, doc.RootElement.GetProperty("heartbeatIntervalSeconds").GetInt32());
            Assert.Contains("/etc/passwd", doc.RootElement.GetProperty("fimPaths").EnumerateArray().Select(e => e.GetString()));
            Assert.Contains(expectedLogFile, doc.RootElement.GetProperty("logFiles").EnumerateArray().Select(e => e.GetString()));
        }
    }

    [Fact]
    public void AllWizards_PreflightStep4_ClearsTumEnvVarsForRunAndFailsOnNonZeroExit()
    {
        var (_, depth) = CreateServices();

        // Windows Step 4: saves & clears Env:TUM_* scoped to the step, runs --once, throws on non-zero exit, restores in finally.
        string winStep4 = depth.BuildDeployWizard("windows", "https://siem.example.org", "default")
            .Steps.Single(s => s.StepNumber == 4).CommandSnippet;
        int savePos = winStep4.IndexOf("Get-ChildItem Env:TUM_* -ErrorAction SilentlyContinue)", StringComparison.Ordinal);
        int clearPos = winStep4.IndexOf("Get-ChildItem Env:TUM_* -ErrorAction SilentlyContinue | Remove-Item", StringComparison.Ordinal);
        int runPos = winStep4.IndexOf($"& '{AgentInstallLayout.WindowsBinaryPath}' --config '{AgentInstallLayout.WindowsConfigPath}' --once", StringComparison.Ordinal);
        int exitCheckPos = winStep4.IndexOf("if ($LASTEXITCODE -ne 0) { throw", StringComparison.Ordinal);
        int finallyPos = winStep4.IndexOf("finally {", StringComparison.Ordinal);
        int restorePos = winStep4.IndexOf("Set-Item -Path (\"Env:\" +", StringComparison.Ordinal);
        Assert.True(
            savePos >= 0 && clearPos > savePos && runPos > clearPos && exitCheckPos > runPos &&
            finallyPos > exitCheckPos && restorePos > finallyPos,
            $"Expected save -> clear Env:TUM_* -> --once -> LASTEXITCODE check -> finally restore in Windows step 4: {winStep4}");

        // Linux & macOS Step 4: subshell with set -e unsets TUM_* inside sudo sh -c before exec --once.
        foreach ((string os, string binPath, string cfgPath) in new[]
        {
            ("linux", AgentInstallLayout.LinuxBinaryPath, AgentInstallLayout.LinuxConfigPath),
            ("macos", AgentInstallLayout.MacOsBinaryPath, AgentInstallLayout.MacOsConfigPath)
        })
        {
            string unixStep4 = depth.BuildDeployWizard(os, "https://siem.example.org", "default")
                .Steps.Single(s => s.StepNumber == 4).CommandSnippet;
            Assert.StartsWith("( set -e;", unixStep4, StringComparison.Ordinal);
            Assert.EndsWith(")", unixStep4, StringComparison.Ordinal);
            Assert.DoesNotContain("\r\n", unixStep4, StringComparison.Ordinal);
            int unsetPos = unixStep4.IndexOf("unset \"$v\"", StringComparison.Ordinal);
            int tumFilterPos = unixStep4.IndexOf("TUM_[A-Za-z0-9_]*", StringComparison.Ordinal);
            int execPos = unixStep4.IndexOf($"exec {binPath} --config {cfgPath} --once", StringComparison.Ordinal);
            Assert.True(
                tumFilterPos >= 0 && unsetPos > tumFilterPos && execPos > unsetPos,
                $"Expected TUM_* filter -> unset -> exec --once in {os} step 4: {unixStep4}");
        }
    }
}
