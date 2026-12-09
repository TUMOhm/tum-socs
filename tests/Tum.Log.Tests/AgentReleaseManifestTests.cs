// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Endpoint;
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

        Assert.DoesNotContain("TUM_AGENT_BINARY_URL='", linux);
        Assert.DoesNotContain("$BinaryUrl = '", windows, StringComparison.Ordinal); // ordinal: ICU ignores the quote
    }
}
