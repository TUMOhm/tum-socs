// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Log.Tests;

public sealed class AgentReleaseManifestTests : IDisposable
{
    private const string LinuxSha = "1111111111111111111111111111111111111111111111111111111111111111";
    private const string WinSha = "2222222222222222222222222222222222222222222222222222222222222222";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "agent_manifest_" + Guid.NewGuid().ToString("N"));

    public AgentReleaseManifestTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private static string ValidManifest(string linuxUrl = "https://github.com/o/r/releases/download/v2.1.0/tum-siem-agent-2.1.0-linux-x64") =>
        "{\"version\":\"2.1.0\",\"artifacts\":{" +
        "\"linux-x64\":{\"url\":\"" + linuxUrl + "\",\"sha256\":\"" + LinuxSha + "\",\"size\":123}," +
        "\"win-x64\":{\"url\":\"https://github.com/o/r/releases/download/v2.1.0/tum-siem-agent-2.1.0-win-x64.exe\",\"sha256\":\"" + WinSha + "\",\"size\":456}}}";

    [Fact]
    public void ValidManifest_ParsesBothRuntimes()
    {
        var m = AgentReleaseManifest.Parse(ValidManifest(), out string? error);

        Assert.Null(error);
        Assert.Equal("2.1.0", m!.Version);
        Assert.Equal(LinuxSha, m.ForOs("linux")!.Sha256);
        Assert.Equal(WinSha, m.ForOs("windows")!.Sha256);
    }

    [Theory]
    [InlineData("{\"artifacts\":{}}", "missing version")]
    [InlineData("{\"version\":\"1\",\"artifacts\":{\"linux-arm64\":{\"url\":\"https://x/y\",\"sha256\":\"" + LinuxSha + "\",\"size\":1}}}", "unsupported runtime")]
    [InlineData("{\"version\":\"1\",\"artifacts\":{\"linux-x64\":{\"url\":\"http://x/y\",\"sha256\":\"" + LinuxSha + "\",\"size\":1}}}", "https URL")]
    [InlineData("{\"version\":\"1\",\"artifacts\":{\"linux-x64\":{\"url\":\"https://x/y';rm -rf /;'\",\"sha256\":\"" + LinuxSha + "\",\"size\":1}}}", "https URL")]
    [InlineData("{\"version\":\"1\",\"artifacts\":{\"linux-x64\":{\"url\":\"https://x/y\",\"sha256\":\"abc\",\"size\":1}}}", "64-hex")]
    [InlineData("{\"version\":\"1\",\"artifacts\":{\"linux-x64\":{\"url\":\"https://x/y\",\"sha256\":\"" + LinuxSha + "\",\"size\":0}}}", "positive size")]
    [InlineData("not json", "invalid JSON")]
    [InlineData("[]", "must be a JSON object")]
    [InlineData("{\"version\":\"1\",\"artifacts\":{\"linux-x64\":null}}", "must be a JSON object")]
    // PowerShell also treats typographic quotes (U+2018/U+2019) as string delimiters: they must not get through.
    [InlineData("{\"version\":\"1\",\"artifacts\":{\"win-x64\":{\"url\":\"https://x/y’;calc;‘\",\"sha256\":\"" + LinuxSha + "\",\"size\":1}}}", "https URL")]
    [InlineData("{\"version\":\"1\",\"artifacts\":{\"linux-x64\":{\"url\":\"https://x/$(id)\",\"sha256\":\"" + LinuxSha + "\",\"size\":1}}}", "https URL")]
    public void InvalidManifest_IsRejectedWithAReason(string json, string reason)
    {
        Assert.Null(AgentReleaseManifest.Parse(json, out string? error));
        Assert.Contains(reason, error);
    }

    [Fact]
    public void Load_ReadsTheFile_AndRejectsPlainHttpUrls()
    {
        string path = Path.Combine(_dir, "agent-manifest.json");
        File.WriteAllText(path, ValidManifest());

        Assert.NotNull(AgentReleaseManifest.Load(new AgentReleaseOptions { ReleaseManifestPath = path }, NullLogger.Instance));
        Assert.Null(AgentReleaseManifest.Load(new AgentReleaseOptions { ReleaseManifestUrl = "http://insecure/manifest.json" }, NullLogger.Instance, _ => ValidManifest()));
        Assert.NotNull(AgentReleaseManifest.Load(new AgentReleaseOptions { ReleaseManifestUrl = "https://h/manifest.json" }, NullLogger.Instance, _ => ValidManifest()));
        Assert.Null(AgentReleaseManifest.Load(new AgentReleaseOptions(), NullLogger.Instance));
        // Any read failure (e.g. an unrecognised declared charset) means "no manifest", not a failed redemption.
        Assert.Null(AgentReleaseManifest.Load(new AgentReleaseOptions { ReleaseManifestUrl = "https://h/manifest.json" }, NullLogger.Instance,
            _ => throw new InvalidOperationException("The character set provided in ContentType is invalid.")));
    }

    private (string Linux, string Windows) RedeemBoth(Func<AgentReleaseManifest?>? manifest)
    {
        var svc = new AgentFleetService(Options.Create(new SiemServerOptions { StorageDirectory = _dir }),
            NullLogger<AgentFleetService>.Instance, TimeProvider.System, releaseManifest: manifest);
        string Script(string os)
        {
            var enroll = svc.EnrollAgent(new EnrollAgentRequest { Hostname = os + "-01", OsPlatform = os }, "https://siem.example.org");
            string command = os == "windows" ? enroll.WindowsInstallCommand : enroll.LinuxInstallCommand;
            string token = Regex.Match(command, "token=([a-f0-9]+)").Groups[1].Value;
            return svc.RedeemInstallScript(token, os, "https://siem.example.org")!;
        }

        return (Script("linux"), Script("windows"));
    }

    [Fact]
    public void WithAManifest_InstallersDefaultToItsBinary_ButOperatorValuesStillWin()
    {
        var (linux, windows) = RedeemBoth(() => AgentReleaseManifest.Parse(ValidManifest(), out _));

        // Only x86_64 hosts take the linux-x64 default; an ARM64 agent must never be overwritten with it.
        Assert.Contains("if [[ -z \"${TUM_AGENT_BINARY_URL:-}\" && \"$(uname -m)\" == \"x86_64\" ]]; then", linux);
        Assert.Contains("TUM_AGENT_BINARY_URL='https://github.com/o/r/releases/download/v2.1.0/tum-siem-agent-2.1.0-linux-x64'", linux);
        Assert.Contains($"TUM_AGENT_SHA256='{LinuxSha}'", linux);
        Assert.Contains("sha256sum -c", linux); // the downloaded binary is still verified

        Assert.Contains("$BinaryUrl = $env:TUM_AGENT_BINARY_URL", windows);
        Assert.Contains("if (-not $BinaryUrl) {", windows);
        Assert.Contains($"$BinarySha256 = '{WinSha}'", windows);
        // Defaults stay in script variables: writing $env would leak into the next install in the same session.
        Assert.DoesNotContain("$env:TUM_AGENT_BINARY_URL =", windows, StringComparison.Ordinal);
        Assert.DoesNotContain("$env:TUM_AGENT_SHA256 =", windows, StringComparison.Ordinal);
        // A running agent is stopped before its executable is replaced.
        Assert.True(windows.IndexOf("$_.Kill()", StringComparison.Ordinal) < windows.IndexOf("Move-Item -Force $TmpBin $BinPath", StringComparison.Ordinal));
        Assert.Contains("Get-FileHash -Path $TmpBin -Algorithm SHA256", windows);
    }

    [Fact]
    public void WithoutAManifest_InstallersAreUnchanged()
    {
        var (linux, windows) = RedeemBoth(null);

        Assert.DoesNotContain("TUM_AGENT_BINARY_URL='", linux, StringComparison.Ordinal);
        Assert.DoesNotContain("$BinaryUrl = '", windows, StringComparison.Ordinal); // ordinal: ICU ignores the quote
    }

    private sealed class StubPostureService : IPostureAndCveService
    {
        public ScaBaselineReport EvaluateScaBaseline() => new();
        public Task<CveScanResponse> ScanPackagesForCvesAsync(CveScanRequest request, CancellationToken cancellationToken = default) =>
            Task.FromResult(new CveScanResponse());
    }

    private sealed class MutableTenantContext : ITenantContext
    {
        public string TenantId { get; set; } = TenantIds.Default;
        public bool IsSet => TenantId != TenantIds.Default;
    }

    private sealed class FakeTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;
        public FakeTimeProvider(DateTimeOffset initialUtc) => _utcNow = initialUtc;
        public override DateTimeOffset GetUtcNow() => _utcNow;
        public void Advance(TimeSpan delta) => _utcNow += delta;
    }

    private EndpointDepthService CreateDepthService(Func<AgentReleaseManifest?>? manifest)
    {
        var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = _dir });
        var fleet = new AgentFleetService(siemOpts, NullLogger<AgentFleetService>.Instance, TimeProvider.System, releaseManifest: manifest);
        var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir, RecentEntryCacheSize = 16 });
        return new EndpointDepthService(
            siemOpts,
            fleet,
            new StubPostureService(),
            worm,
            NullLogger<EndpointDepthService>.Instance,
            releaseManifest: manifest);
    }

    [Fact]
    public void DeployWizard_WithManifest_IncludesDownloadAndChecksumBeforeInstall()
    {
        const string linuxUrl = "https://github.com/o/r/releases/download/v2.1.0/tum-siem-agent-2.1.0-linux-x64";
        const string winUrl = "https://github.com/o/r/releases/download/v2.1.0/tum-siem-agent-2.1.0-win-x64.exe";
        var depth = CreateDepthService(() => AgentReleaseManifest.Parse(ValidManifest(linuxUrl), out _));

        DeployAgentWizardResponse linux = depth.BuildDeployWizard("linux", "https://siem.example.org", "web-servers");
        Assert.Equal("2.1.0", linux.AgentVersion);
        Assert.Equal(linuxUrl, linux.BinaryUrl);
        Assert.Equal(LinuxSha, linux.BinarySha256);

        DeployWizardStepDto linuxStep = linux.Steps.Single(s => s.StepNumber == 2);
        Assert.Contains("x86_64", linuxStep.Description, StringComparison.Ordinal);
        string linuxCmd = linuxStep.CommandSnippet;
        Assert.DoesNotContain("\r\n", linuxCmd, StringComparison.Ordinal);
        Assert.DoesNotContain("-o Tum.Siem.Agent", linuxCmd, StringComparison.Ordinal);
        Assert.DoesNotContain("./Tum.Siem.Agent", linuxCmd, StringComparison.Ordinal);
        const string expectedSubshell = "( set -e;";
        const string expectedMktemp = "TMPD=\"$(mktemp -d)\"";
        const string expectedTrap = "trap 'rm -rf \"$TMPD\"' EXIT";
        string expectedCurl = $"curl -fsSL --proto '=https' --tlsv1.2 '{linuxUrl}' -o \"$TMPD/Tum.Siem.Agent\"";
        string expectedVerify = $"echo '{LinuxSha}  '\"$TMPD\"'/Tum.Siem.Agent' | sha256sum -c -";
        const string expectedLinuxInstall = "sudo install -m 0755 \"$TMPD/Tum.Siem.Agent\" /usr/local/bin/Tum.Siem.Agent";
        const string expectedMkdir = "sudo install -d -m 0750 /etc/tum-siem-agent )";
        Assert.DoesNotContain("; rm -rf \"$TMPD\"", linuxCmd, StringComparison.Ordinal);
        int subshellPos = linuxCmd.IndexOf(expectedSubshell, StringComparison.Ordinal);
        int mktempPos = linuxCmd.IndexOf(expectedMktemp, StringComparison.Ordinal);
        int trapPos = linuxCmd.IndexOf(expectedTrap, StringComparison.Ordinal);
        int curlPos = linuxCmd.IndexOf(expectedCurl, StringComparison.Ordinal);
        int verifyPos = linuxCmd.IndexOf(expectedVerify, StringComparison.Ordinal);
        int linuxInstallPos = linuxCmd.IndexOf(expectedLinuxInstall, StringComparison.Ordinal);
        int mkdirPos = linuxCmd.IndexOf(expectedMkdir, StringComparison.Ordinal);
        Assert.True(
            subshellPos == 0 && mktempPos > subshellPos && trapPos > mktempPos &&
            curlPos > trapPos && verifyPos > curlPos && linuxInstallPos > verifyPos && mkdirPos > linuxInstallPos,
            $"Expected subshell+set -e -> mktemp -> EXIT trap -> curl -> sha256sum -> install -> mkdir order in Linux wizard step: {linuxCmd}");

        DeployAgentWizardResponse windows = depth.BuildDeployWizard("windows", "https://siem.example.org", "web-servers");
        Assert.Equal("2.1.0", windows.AgentVersion);
        Assert.Equal(winUrl, windows.BinaryUrl);
        Assert.Equal(WinSha, windows.BinarySha256);

        DeployWizardStepDto winStep = windows.Steps.Single(s => s.StepNumber == 2);
        string winCmd = winStep.CommandSnippet;
        Assert.DoesNotContain("-OutFile Tum.Siem.Agent.exe", winCmd, StringComparison.Ordinal);
        Assert.DoesNotContain(".\\Tum.Siem.Agent.exe", winCmd, StringComparison.Ordinal);
        int tempDirPos = winCmd.IndexOf("$TmpDir = Join-Path $env:TEMP", StringComparison.Ordinal);
        int guidPos = winCmd.IndexOf("[Guid]::NewGuid()", StringComparison.Ordinal);
        int mkdirTempPos = winCmd.IndexOf("New-Item -ItemType Directory -Path $TmpDir", StringComparison.Ordinal);
        string expectedDownload = $"Invoke-WebRequest -UseBasicParsing -Uri '{winUrl}' -OutFile $TmpBin";
        int downloadPos = winCmd.IndexOf(expectedDownload, StringComparison.Ordinal);
        int hashPos = winCmd.IndexOf("Get-FileHash -Algorithm SHA256 -Path $TmpBin", StringComparison.Ordinal);
        int shaPos = winCmd.IndexOf($"'{WinSha}'", StringComparison.Ordinal);
        int throwPos = winCmd.IndexOf("throw", StringComparison.Ordinal);
        int stopTaskPos = winCmd.IndexOf("schtasks /End /TN 'TumSiemAgent'", StringComparison.Ordinal);
        int stopProcPos = winCmd.IndexOf("$_.Path -eq 'C:\\Program Files\\TumSiemAgent\\Tum.Siem.Agent.exe'", StringComparison.Ordinal);
        int winInstallPos = winCmd.IndexOf("Copy-Item -Force $TmpBin 'C:\\Program Files\\TumSiemAgent\\Tum.Siem.Agent.exe'", StringComparison.Ordinal);
        int finallyCleanupPos = winCmd.IndexOf("finally { Remove-Item -Recurse -Force $TmpDir", StringComparison.Ordinal);
        Assert.True(
            tempDirPos >= 0 && guidPos > tempDirPos && mkdirTempPos > guidPos && downloadPos > mkdirTempPos &&
            hashPos > downloadPos && shaPos > hashPos && throwPos > shaPos && stopTaskPos > throwPos &&
            stopProcPos > stopTaskPos && winInstallPos > stopProcPos && finallyCleanupPos > winInstallPos,
            $"Expected GUID temp dir -> Invoke-WebRequest -> Get-FileHash -> sha256 compare -> throw -> stop task/process -> Copy-Item -> finally cleanup order in Windows wizard step: {winCmd}");

        // macOS is not in SupportedRids: it must not receive the linux-x64 binary.
        DeployAgentWizardResponse macos = depth.BuildDeployWizard("macos", "https://siem.example.org", "web-servers");
        Assert.Null(macos.AgentVersion);
        Assert.Null(macos.BinaryUrl);
        Assert.Null(macos.BinarySha256);
        Assert.Equal("sudo install -m 0755 ./Tum.Siem.Agent /usr/local/bin/Tum.Siem.Agent && sudo install -d -m 0750 /etc/tum-siem-agent",
            macos.Steps.Single(s => s.StepNumber == 2).CommandSnippet);
    }

    [Fact]
    public void DeployWizard_ManifestSteps_PropagateFailuresWhileAlwaysCleaningTempDir()
    {
        var depth = CreateDepthService(() => AgentReleaseManifest.Parse(ValidManifest(), out _));

        string linuxCmd = depth.BuildDeployWizard("linux", "https://siem.example.org", "default")
            .Steps.Single(s => s.StepNumber == 2).CommandSnippet;
        Assert.StartsWith("( set -e;", linuxCmd, StringComparison.Ordinal);
        Assert.EndsWith(")", linuxCmd, StringComparison.Ordinal);
        Assert.Contains("TMPD=\"$(mktemp -d)\"", linuxCmd, StringComparison.Ordinal);
        Assert.Contains("trap 'rm -rf \"$TMPD\"' EXIT", linuxCmd, StringComparison.Ordinal);
        Assert.DoesNotContain("; rm -rf \"$TMPD\"", linuxCmd, StringComparison.Ordinal);

        string winCmd = depth.BuildDeployWizard("windows", "https://siem.example.org", "default")
            .Steps.Single(s => s.StepNumber == 2).CommandSnippet;
        Assert.Contains("-OutFile $TmpBin -ErrorAction Stop", winCmd, StringComparison.Ordinal);
        Assert.Contains("Get-FileHash -Algorithm SHA256 -Path $TmpBin -ErrorAction Stop", winCmd, StringComparison.Ordinal);
        Assert.Contains("New-Item -ItemType Directory -Force 'C:\\Program Files\\TumSiemAgent' -ErrorAction Stop", winCmd, StringComparison.Ordinal);
        Assert.Contains("Copy-Item -Force $TmpBin 'C:\\Program Files\\TumSiemAgent\\Tum.Siem.Agent.exe' -ErrorAction Stop", winCmd, StringComparison.Ordinal);
        Assert.Contains("finally { Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue }", winCmd, StringComparison.Ordinal);
    }

    [Fact]
    public void DeployWizard_WithoutManifest_StepsAreUnchanged()
    {
        var depth = CreateDepthService(null);

        DeployAgentWizardResponse linux = depth.BuildDeployWizard("linux", "https://siem.example.org", "web-servers");
        Assert.Null(linux.AgentVersion);
        Assert.Null(linux.BinaryUrl);
        Assert.Null(linux.BinarySha256);
        DeployWizardStepDto linuxStep = linux.Steps.Single(s => s.StepNumber == 2);
        Assert.Equal("Install Standalone Binary", linuxStep.Title);
        Assert.Equal("Deploy the Native AOT Tum.Siem.Agent Linux binary to /usr/local/bin/Tum.Siem.Agent.", linuxStep.Description);
        Assert.Equal("sudo install -m 0755 ./Tum.Siem.Agent /usr/local/bin/Tum.Siem.Agent && sudo install -d -m 0750 /etc/tum-siem-agent", linuxStep.CommandSnippet);

        DeployAgentWizardResponse windows = depth.BuildDeployWizard("windows", "https://siem.example.org", "web-servers");
        Assert.Null(windows.AgentVersion);
        Assert.Null(windows.BinaryUrl);
        Assert.Null(windows.BinarySha256);
        DeployWizardStepDto winStep = windows.Steps.Single(s => s.StepNumber == 2);
        Assert.Equal("Create Agent Directory & Download Binary", winStep.Title);
        Assert.Equal("Prepare C:\\Program Files\\TumSiemAgent and copy the Native AOT Tum.Siem.Agent.exe binary.", winStep.Description);
        Assert.Equal(
            "$Src = Join-Path (Get-Location) 'Tum.Siem.Agent.exe'; " +
            "if (-not (Test-Path -LiteralPath $Src -PathType Leaf)) { throw \"Tum.Siem.Agent.exe not found in the current directory; the running agent was left untouched.\" }; " +
            "New-Item -ItemType Directory -Force 'C:\\Program Files\\TumSiemAgent' -ErrorAction Stop | Out-Null; " +
            "try { & schtasks /End /TN 'TumSiemAgent' *>&1 | Out-Null } catch { }; " +
            "Get-Process -Name 'Tum.Siem.Agent' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq 'C:\\Program Files\\TumSiemAgent\\Tum.Siem.Agent.exe' } | ForEach-Object { try { $_.Kill(); [void]$_.WaitForExit(10000) } catch { } }; " +
            "Copy-Item -Force -LiteralPath $Src -Destination 'C:\\Program Files\\TumSiemAgent\\Tum.Siem.Agent.exe' -ErrorAction Stop",
            winStep.CommandSnippet);
    }

    [Fact]
    public void DependencyInjection_LoadsManifestOnlyOnce_AcrossFleetAndTenantedDeployWizard()
    {
        string manifestPath = Path.Combine(_dir, "agent-manifest.json");
        File.WriteAllText(manifestPath, ValidManifest());

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = _dir,
                ["Siem:Tenancy:Enabled"] = "true",
                ["Siem:NtpCheckEnabled"] = "false",
                ["Siem:Hunting:Autonomous:Enabled"] = "false",
                ["Siem:Agent:ReleaseManifestPath"] = manifestPath
            })
            .Build();
        var siemOptions = config.GetSection(SiemServerOptions.SectionName).Get<SiemServerOptions>() ?? new SiemServerOptions();
        var tenantContext = new MutableTenantContext();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(config);
        services.Configure<SiemServerOptions>(config.GetSection(SiemServerOptions.SectionName));
        services.AddSingleton<ITenantContext>(tenantContext);
        services.AddSiemInfrastructureLayer(config, siemOptions);

        using ServiceProvider sp = services.BuildServiceProvider();
        var depth = sp.GetRequiredService<IEndpointDepthService>();
        var fleet = sp.GetRequiredService<IAgentFleetService>();

        // 1. First use (default tenant wizard) triggers the single manifest load from disk.
        DeployAgentWizardResponse defaultLinux = depth.BuildDeployWizard("linux", "https://siem.example.org", "default");
        Assert.Equal(LinuxSha, defaultLinux.BinarySha256);
        Assert.Contains(LinuxSha, defaultLinux.Steps.Single(s => s.StepNumber == 2).CommandSnippet, StringComparison.Ordinal);

        // Delete the manifest file: any second load attempt from AgentFleetService or another tenant's
        // EndpointDepthService would fail and return null.
        File.Delete(manifestPath);

        // 2. AgentFleetService must reuse the same cached manifest without reloading.
        EnrollAgentResponse enroll = fleet.EnrollAgent(
            new EnrollAgentRequest { Hostname = "di-linux-01", OsPlatform = "linux" },
            "https://siem.example.org");
        string token = Regex.Match(enroll.LinuxInstallCommand, "token=([a-f0-9]+)").Groups[1].Value;
        string script = fleet.RedeemInstallScript(token, "linux", "https://siem.example.org")!;
        Assert.Contains($"TUM_AGENT_SHA256='{LinuxSha}'", script, StringComparison.Ordinal);

        // 3. Per-tenant EndpointDepthService instance (via Tenanted<IEndpointDepthService>) must also share the single load.
        tenantContext.TenantId = "tenant-beta";
        DeployAgentWizardResponse tenantWindows = depth.BuildDeployWizard("windows", "https://siem.example.org", "default");
        Assert.Equal(WinSha, tenantWindows.BinarySha256);
        Assert.Contains(WinSha, tenantWindows.Steps.Single(s => s.StepNumber == 2).CommandSnippet, StringComparison.Ordinal);
    }

    [Fact]
    public void SharedManifestProvider_IsInvokedOnlyOnce_WhenUsedByBothServices()
    {
        int loadCount = 0;
        var provider = new AgentReleaseManifestProvider(() =>
        {
            Interlocked.Increment(ref loadCount);
            return AgentReleaseManifest.Parse(ValidManifest(), out _);
        });

        var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = _dir });
        var fleet = new AgentFleetService(siemOpts, NullLogger<AgentFleetService>.Instance, TimeProvider.System, releaseManifest: provider.Get);
        var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir, RecentEntryCacheSize = 16 });
        var depth = new EndpointDepthService(siemOpts, fleet, new StubPostureService(), worm, NullLogger<EndpointDepthService>.Instance, releaseManifest: provider.Get);

        Assert.Equal(0, Volatile.Read(ref loadCount));

        DeployAgentWizardResponse linuxWizard = depth.BuildDeployWizard("linux", "https://siem.example.org", "default");
        DeployAgentWizardResponse winWizard = depth.BuildDeployWizard("windows", "https://siem.example.org", "default");
        EnrollAgentResponse enroll = fleet.EnrollAgent(new EnrollAgentRequest { Hostname = "shared-01", OsPlatform = "linux" }, "https://siem.example.org");
        string token = Regex.Match(enroll.LinuxInstallCommand, "token=([a-f0-9]+)").Groups[1].Value;
        string script = fleet.RedeemInstallScript(token, "linux", "https://siem.example.org")!;

        Assert.Equal(LinuxSha, linuxWizard.BinarySha256);
        Assert.Equal(WinSha, winWizard.BinarySha256);
        Assert.Contains(LinuxSha, script, StringComparison.Ordinal);
        Assert.Equal(1, Volatile.Read(ref loadCount));
    }

    [Fact]
    public void ManifestProvider_RetriesAfterFailedLoadOnceIntervalPasses_AndCachesSuccess()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 9, 12, 0, 0, TimeSpan.Zero));
        int attempts = 0;
        var expected = AgentReleaseManifest.Parse(ValidManifest(), out _)!;

        var provider = new AgentReleaseManifestProvider(() =>
        {
            int attempt = Interlocked.Increment(ref attempts);
            return attempt >= 3 ? expected : null;
        }, clock);

        // First call fails and starts the 60s cooldown.
        Assert.Null(provider.Get());
        Assert.Equal(1, Volatile.Read(ref attempts));

        // Calls inside the 60s interval must not re-invoke the loader.
        Assert.Null(provider.Get());
        clock.Advance(TimeSpan.FromSeconds(59));
        Assert.Null(provider.Get());
        Assert.Equal(1, Volatile.Read(ref attempts));

        // Once 60s have elapsed, the provider retries; still failing starts a new 60s window.
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Null(provider.Get());
        Assert.Equal(2, Volatile.Read(ref attempts));

        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.Null(provider.Get());
        Assert.Equal(2, Volatile.Read(ref attempts));

        // After another 30s (60s since the 2nd failure), the 3rd attempt succeeds and is cached forever.
        clock.Advance(TimeSpan.FromSeconds(30));
        AgentReleaseManifest? firstSuccess = provider.Get();
        Assert.Same(expected, firstSuccess);
        Assert.Equal(3, Volatile.Read(ref attempts));

        // Further calls (even well past the retry interval) return the cached manifest without reloading.
        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.Same(expected, provider.Get());
        Assert.Equal(3, Volatile.Read(ref attempts));
    }

    [Fact]
    public void DependencyInjection_RetriesTransientManifestFailureAfterInterval_AcrossFleetAndDeployWizard()
    {
        string manifestPath = Path.Combine(_dir, "late-manifest.json");
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 9, 12, 0, 0, TimeSpan.Zero));

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = _dir,
                ["Siem:Tenancy:Enabled"] = "false",
                ["Siem:NtpCheckEnabled"] = "false",
                ["Siem:Hunting:Autonomous:Enabled"] = "false",
                ["Siem:Agent:ReleaseManifestPath"] = manifestPath
            })
            .Build();
        var siemOptions = config.GetSection(SiemServerOptions.SectionName).Get<SiemServerOptions>() ?? new SiemServerOptions();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(config);
        services.AddSingleton<TimeProvider>(clock);
        services.Configure<SiemServerOptions>(config.GetSection(SiemServerOptions.SectionName));
        services.AddSiemInfrastructureLayer(config, siemOptions);

        using ServiceProvider sp = services.BuildServiceProvider();
        var depth = sp.GetRequiredService<IEndpointDepthService>();
        var fleet = sp.GetRequiredService<IAgentFleetService>();

        // 1. Initial wizard call occurs while the manifest file is not yet available (transient failure).
        DeployAgentWizardResponse initialWizard = depth.BuildDeployWizard("linux", "https://siem.example.org", "default");
        Assert.Null(initialWizard.BinarySha256);

        // 2. Manifest becomes available, but within the 60s retry window neither service retries yet.
        File.WriteAllText(manifestPath, ValidManifest());
        clock.Advance(TimeSpan.FromSeconds(59));
        Assert.Null(depth.BuildDeployWizard("linux", "https://siem.example.org", "default").BinarySha256);

        EnrollAgentResponse enrollBefore = fleet.EnrollAgent(
            new EnrollAgentRequest { Hostname = "retry-before-01", OsPlatform = "linux" },
            "https://siem.example.org");
        string tokenBefore = Regex.Match(enrollBefore.LinuxInstallCommand, "token=([a-f0-9]+)").Groups[1].Value;
        string scriptBefore = fleet.RedeemInstallScript(tokenBefore, "linux", "https://siem.example.org")!;
        Assert.DoesNotContain("TUM_AGENT_BINARY_URL='", scriptBefore, StringComparison.Ordinal);

        // 3. Once the 60s interval passes, retry succeeds and reaches both services.
        clock.Advance(TimeSpan.FromSeconds(1));
        DeployAgentWizardResponse recoveredWizard = depth.BuildDeployWizard("linux", "https://siem.example.org", "default");
        Assert.Equal(LinuxSha, recoveredWizard.BinarySha256);

        // Delete the file to verify the successful load is now cached for both services.
        File.Delete(manifestPath);

        EnrollAgentResponse enrollAfter = fleet.EnrollAgent(
            new EnrollAgentRequest { Hostname = "retry-after-01", OsPlatform = "linux" },
            "https://siem.example.org");
        string tokenAfter = Regex.Match(enrollAfter.LinuxInstallCommand, "token=([a-f0-9]+)").Groups[1].Value;
        string scriptAfter = fleet.RedeemInstallScript(tokenAfter, "linux", "https://siem.example.org")!;
        Assert.Contains($"TUM_AGENT_SHA256='{LinuxSha}'", scriptAfter, StringComparison.Ordinal);
        Assert.Equal(WinSha, depth.BuildDeployWizard("windows", "https://siem.example.org", "default").BinarySha256);
    }
}
