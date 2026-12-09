// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;
using AgentProgram = Tum.Siem.Agent.Program;

namespace Tum.Log.Tests;

public sealed partial class AgentConfigMergeTests : IDisposable
{
    private static readonly string[] ExpectedPreservedFimPaths = ["/etc/passwd", "/opt/custom-app/config"];
    private static readonly string[] ExpectedPreservedLogFiles = ["/var/log/auth.log", "/var/log/custom-app.log"];
    private static readonly string[] ExpectedAdminTags = ["prod", "pci"];
    private static readonly string[] ExpectedUploadsFimPaths = ["/srv/app/uploads"];
    private static readonly string[] ExpectedAuthLogFiles = ["/var/log/auth.log"];
    private static readonly string[] ExpectedAppConfigFimPaths = ["/srv/app/config"];
    private static readonly string[] ExpectedSecretFimPaths = ["/data/secret"];

    [GeneratedRegex("token=([a-f0-9]+)")]
    private static partial Regex EnrollmentTokenRegex();

    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "agent_cfg_merge_" + Guid.NewGuid().ToString("N"));

    public AgentConfigMergeTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void TryMergeConfigJson_ReplacesOnlyIdentityKeys_AndPreservesHostSettings()
    {
        const string existingJson = """
            {
              "serverUrl": "https://old-siem.local",
              "agentId": "agt-old000000001",
              "agentToken": "old-secret-token",
              "agentGroup": "legacy-group",
              "heartbeatIntervalSeconds": 15,
              "fimPaths": [
                "/etc/passwd",
                "/opt/custom-app/config"
              ],
              "logFiles": [
                "/var/log/auth.log",
                "/var/log/custom-app.log"
              ],
              "journaldPriority": "warning",
              "customAdminNote": {
                "owner": "secops",
                "tags": ["prod", "pci"]
              }
            }
            """;

        const string templateJson = """
            {
              "serverUrl": "https://new-siem.example.org",
              "agentId": "agt-new999999999",
              "agentToken": "new-secret-token",
              "agentGroup": "web-servers",
              "heartbeatIntervalSeconds": 30,
              "fimPaths": [
                "/etc/passwd",
                "/etc/ssh/sshd_config"
              ],
              "logFiles": [
                "/var/log/auth.log"
              ]
            }
            """;

        bool ok = AgentProgram.TryMergeConfigJson(existingJson, templateJson, out string mergedJson, out string? error);

        Assert.True(ok, error);
        Assert.Null(error);

        using JsonDocument doc = JsonDocument.Parse(mergedJson);
        JsonElement root = doc.RootElement;

        // Identity keys updated from template
        Assert.Equal("https://new-siem.example.org", root.GetProperty("serverUrl").GetString());
        Assert.Equal("agt-new999999999", root.GetProperty("agentId").GetString());
        Assert.Equal("new-secret-token", root.GetProperty("agentToken").GetString());
        Assert.Equal("web-servers", root.GetProperty("agentGroup").GetString());

        // Host-specific settings and unknown keys preserved verbatim
        Assert.Equal(15, root.GetProperty("heartbeatIntervalSeconds").GetInt32());
        Assert.Equal(ExpectedPreservedFimPaths,
            root.GetProperty("fimPaths").EnumerateArray().Select(e => e.GetString()).ToArray());
        Assert.Equal(ExpectedPreservedLogFiles,
            root.GetProperty("logFiles").EnumerateArray().Select(e => e.GetString()).ToArray());
        Assert.Equal("warning", root.GetProperty("journaldPriority").GetString());
        Assert.Equal("secops", root.GetProperty("customAdminNote").GetProperty("owner").GetString());
        Assert.Equal(ExpectedAdminTags,
            root.GetProperty("customAdminNote").GetProperty("tags").EnumerateArray().Select(e => e.GetString()).ToArray());
    }

    [Fact]
    public void TryMergeConfigJson_AddsTemplateOnlyKeys_AndMatchesCaseInsensitivelyPreservingExistingCasing()
    {
        const string existingJson = """
            {
              "ServerUrl": "https://old.local",
              "AgentId": "agt-111111111111",
              "agentId": "agt-duplicate-stale",
              "AgentToken": "old-tok",
              "FimPaths": ["/srv/app/uploads"]
            }
            """;

        const string templateJson = """
            {
              "serverUrl": "https://siem.example.org",
              "agentId": "<AGENT_ID>",
              "agentToken": "<ENROLLMENT_TOKEN>",
              "agentGroup": "web-servers",
              "heartbeatIntervalSeconds": 30,
              "fimPaths": ["/etc/passwd"],
              "logFiles": ["/var/log/auth.log"]
            }
            """;

        bool ok = AgentProgram.TryMergeConfigJson(existingJson, templateJson, out string mergedJson, out string? error);

        Assert.True(ok, error);
        Assert.Null(error);
        // Placeholders must not be HTML-escaped to \u003C
        Assert.Contains("<AGENT_ID>", mergedJson, StringComparison.Ordinal);
        Assert.Contains("<ENROLLMENT_TOKEN>", mergedJson, StringComparison.Ordinal);

        using JsonDocument doc = JsonDocument.Parse(mergedJson);
        JsonElement root = doc.RootElement;

        // Existing PascalCase identity keys kept their casing; duplicate case-variant removed
        Assert.Equal("https://siem.example.org", root.GetProperty("ServerUrl").GetString());
        Assert.Equal("<AGENT_ID>", root.GetProperty("AgentId").GetString());
        Assert.False(root.TryGetProperty("agentId", out _));
        Assert.Equal("<ENROLLMENT_TOKEN>", root.GetProperty("AgentToken").GetString());

        // Existing PascalCase FimPaths preserved (not overwritten or duplicated as fimPaths)
        Assert.Equal(ExpectedUploadsFimPaths,
            root.GetProperty("FimPaths").EnumerateArray().Select(e => e.GetString()).ToArray());
        Assert.False(root.TryGetProperty("fimPaths", out _));

        // Keys missing from existing config were added from template
        Assert.Equal("web-servers", root.GetProperty("agentGroup").GetString());
        Assert.Equal(30, root.GetProperty("heartbeatIntervalSeconds").GetInt32());
        Assert.Equal(ExpectedAuthLogFiles,
            root.GetProperty("logFiles").EnumerateArray().Select(e => e.GetString()).ToArray());
    }

    [Theory]
    [InlineData("{ not valid json")]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("\"just a string\"")]
    public void TryMergeConfigJson_UnparseableOrNonObjectExisting_ReturnsFailure(string badExisting)
    {
        const string templateJson = """
            {
              "serverUrl": "https://siem.example.org",
              "agentId": "agt-123",
              "agentToken": "tok-123",
              "agentGroup": "default"
            }
            """;

        bool ok = AgentProgram.TryMergeConfigJson(badExisting, templateJson, out string mergedJson, out string? error);

        Assert.False(ok);
        Assert.Equal(string.Empty, mergedJson);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void TryMergeConfigJson_StripsTransportSecurityOverrides_WhenAbsentFromTemplate_AndUsesTemplateValueWhenPresent()
    {
        const string existingWithInsecure = """
            {
              "serverUrl": "http://old-siem.internal:5000",
              "agentId": "agt-old",
              "agentToken": "tok-old",
              "AllowInsecureTransport": true,
              "allowInsecureTransport": true,
              "fimPaths": ["/srv/app/config"],
              "heartbeatIntervalSeconds": 20
            }
            """;

        const string templateWithoutFlag = """
            {
              "serverUrl": "https://new-siem.example.org",
              "agentId": "agt-new",
              "agentToken": "tok-new",
              "agentGroup": "web-servers"
            }
            """;

        bool ok = AgentProgram.TryMergeConfigJson(existingWithInsecure, templateWithoutFlag, out string mergedJson, out string? error);
        Assert.True(ok, error);
        Assert.Null(error);

        using (JsonDocument doc = JsonDocument.Parse(mergedJson))
        {
            JsonElement root = doc.RootElement;
            Assert.False(root.TryGetProperty("AllowInsecureTransport", out _));
            Assert.False(root.TryGetProperty("allowInsecureTransport", out _));
            Assert.Equal("https://new-siem.example.org", root.GetProperty("serverUrl").GetString());
            Assert.Equal(ExpectedAppConfigFimPaths,
                root.GetProperty("fimPaths").EnumerateArray().Select(e => e.GetString()).ToArray());
            Assert.Equal(20, root.GetProperty("heartbeatIntervalSeconds").GetInt32());
        }

        // When template explicitly specifies AllowInsecureTransport, the template value replaces all case variants.
        const string templateWithFalse = """
            {
              "serverUrl": "https://new-siem.example.org",
              "agentId": "agt-new",
              "agentToken": "tok-new",
              "allowInsecureTransport": false
            }
            """;

        bool okExplicit = AgentProgram.TryMergeConfigJson(existingWithInsecure, templateWithFalse, out string mergedExplicit, out string? explicitError);
        Assert.True(okExplicit, explicitError);
        using (JsonDocument doc = JsonDocument.Parse(mergedExplicit))
        {
            JsonElement root = doc.RootElement;
            Assert.False(root.GetProperty("AllowInsecureTransport").GetBoolean());
            Assert.False(root.TryGetProperty("allowInsecureTransport", out _));
        }
    }

    [Theory]
    [InlineData("""{"serverUrl":"https://old","agentId":"a","agentToken":"t","heartbeatIntervalSeconds":"thirty"}""")]
    [InlineData("""{"serverUrl":"https://old","agentId":"a","agentToken":"t","fimPaths":"/etc/passwd"}""")]
    [InlineData("""{"serverUrl":"https://old","agentId":"a","agentToken":"t","enableJournald":"yes"}""")]
    [InlineData("""{"serverUrl":"https://old","agentId":"a","agentToken":"t","heartbeatIntervalSeconds":0}""")]
    [InlineData("""{"serverUrl":"https://old","agentId":"a","agentToken":"t","maxFimFileSizeBytes":-1}""")]
    [InlineData("""{"serverUrl":"https://old","agentId":"a","agentToken":"t","fimPaths":[null]}""")]
    public void TryMergeConfigJson_InvalidOrWrongTypedMergedOptions_ReturnsFailureIndependentOfEnvironment(string badExisting)
    {
        const string templateJson = """
            {
              "serverUrl": "https://siem.example.org",
              "agentId": "agt-123",
              "agentToken": "tok-123",
              "agentGroup": "default"
            }
            """;

        string? prevHeartbeatEnv = Environment.GetEnvironmentVariable("TUM_HEARTBEAT_INTERVAL_SEC");
        try
        {
            // Merge validation must ignore caller TUM_* environment overrides.
            Environment.SetEnvironmentVariable("TUM_HEARTBEAT_INTERVAL_SEC", "30");
            bool ok = AgentProgram.TryMergeConfigJson(badExisting, templateJson, out string mergedJson, out string? error);

            Assert.False(ok);
            Assert.Equal(string.Empty, mergedJson);
            Assert.False(string.IsNullOrWhiteSpace(error));
        }
        finally
        {
            Environment.SetEnvironmentVariable("TUM_HEARTBEAT_INTERVAL_SEC", prevHeartbeatEnv);
        }
    }

    [Fact]
    public async Task AgentMain_MergeConfigCli_WritesAtomically_SupportsInPlace_AndLeavesOutputUntouchedOnFailure()
    {
        string existingPath = Path.Combine(_tempDir, "existing.json");
        string templatePath = Path.Combine(_tempDir, "template.json");
        string outputPath = Path.Combine(_tempDir, "out.json");

        File.WriteAllText(existingPath, """{"serverUrl":"https://old","agentId":"old","agentToken":"old","allowInsecureTransport":true,"fimPaths":["/data/secret"]}""", new UTF8Encoding(false));
        File.WriteAllText(templatePath, """{"serverUrl":"https://new","agentId":"agt-new","agentToken":"tok-new","agentGroup":"ops"}""", new UTF8Encoding(false));

        int exitCode = await AgentProgram.Main(["--merge-config", existingPath, templatePath, outputPath]);
        Assert.Equal(0, exitCode);

        using (JsonDocument doc = JsonDocument.Parse(File.ReadAllText(outputPath)))
        {
            Assert.Equal("https://new", doc.RootElement.GetProperty("serverUrl").GetString());
            Assert.Equal("agt-new", doc.RootElement.GetProperty("agentId").GetString());
            Assert.Equal("tok-new", doc.RootElement.GetProperty("agentToken").GetString());
            Assert.Equal("ops", doc.RootElement.GetProperty("agentGroup").GetString());
            Assert.False(doc.RootElement.TryGetProperty("allowInsecureTransport", out _));
            Assert.Equal(ExpectedSecretFimPaths,
                doc.RootElement.GetProperty("fimPaths").EnumerateArray().Select(e => e.GetString()).ToArray());
        }

        if (!OperatingSystem.IsWindows())
        {
            UnixFileMode mode = File.GetUnixFileMode(outputPath);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode);
        }
        else
        {
            using var icacls = Process.Start(new ProcessStartInfo("icacls", $"\"{outputPath}\"")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            });
            Assert.NotNull(icacls);
            string aclOutput = icacls!.StandardOutput.ReadToEnd();
            icacls.WaitForExit();
            Assert.Equal(0, icacls.ExitCode);
            Assert.DoesNotContain("(I)", aclOutput, StringComparison.Ordinal);
            Assert.DoesNotContain("Everyone", aclOutput, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(@"BUILTIN\Users", aclOutput, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(@"NT AUTHORITY\SYSTEM:(F)", aclOutput, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(@"BUILTIN\Administrators:(F)", aclOutput, StringComparison.OrdinalIgnoreCase);
        }

        // In-place merge (outputPath == existingPath) succeeds cleanly and leaves no temp files behind
        int inPlaceCode = await AgentProgram.Main(["--merge-config", existingPath, templatePath, existingPath]);
        Assert.Equal(0, inPlaceCode);
        using (JsonDocument doc = JsonDocument.Parse(File.ReadAllText(existingPath)))
        {
            Assert.Equal("https://new", doc.RootElement.GetProperty("serverUrl").GetString());
            Assert.Equal("agt-new", doc.RootElement.GetProperty("agentId").GetString());
            Assert.False(doc.RootElement.TryGetProperty("allowInsecureTransport", out _));
            Assert.Equal(ExpectedSecretFimPaths,
                doc.RootElement.GetProperty("fimPaths").EnumerateArray().Select(e => e.GetString()).ToArray());
        }

        Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

        // Failed merge (corrupt JSON) leaves a pre-existing output file untouched
        string corruptPath = Path.Combine(_tempDir, "corrupt.json");
        string preExistingOut = Path.Combine(_tempDir, "preexisting.json");
        const string sentinelContent = """{"sentinel":"do-not-touch"}""";
        File.WriteAllText(corruptPath, "{broken", new UTF8Encoding(false));
        File.WriteAllText(preExistingOut, sentinelContent, new UTF8Encoding(false));
        int failCode = await AgentProgram.Main(["--merge-config", corruptPath, templatePath, preExistingOut]);
        Assert.Equal(1, failCode);
        Assert.Equal(sentinelContent, File.ReadAllText(preExistingOut, Encoding.UTF8));

        // Failed merge (wrong-typed setting) in-place leaves existingPath untouched and exits 1
        string wrongTypedPath = Path.Combine(_tempDir, "wrongtyped.json");
        const string wrongTypedContent = """{"serverUrl":"https://old","agentId":"old","agentToken":"old","heartbeatIntervalSeconds":"not-an-int"}""";
        File.WriteAllText(wrongTypedPath, wrongTypedContent, new UTF8Encoding(false));
        int wrongTypeCode = await AgentProgram.Main(["--merge-config", wrongTypedPath, templatePath, wrongTypedPath]);
        Assert.Equal(1, wrongTypeCode);
        Assert.Equal(wrongTypedContent, File.ReadAllText(wrongTypedPath, Encoding.UTF8));
        Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

        // Wrong arg count returns exit code 2
        int usageCode = await AgentProgram.Main(["--merge-config", existingPath]);
        Assert.Equal(2, usageCode);
    }

    [Theory]
    [InlineData("{ not valid json")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("\"just a string\"")]
    [InlineData("42")]
    public void TryMergeConfigJson_UnparseableEmptyOrNonObjectTemplate_ReturnsFailure(string badTemplate)
    {
        const string existingJson = """
            {
              "serverUrl": "https://siem.example.org",
              "agentId": "agt-123",
              "agentToken": "tok-123",
              "agentGroup": "default"
            }
            """;

        bool ok = AgentProgram.TryMergeConfigJson(existingJson, badTemplate, out string mergedJson, out string? error);

        Assert.False(ok);
        Assert.Equal(string.Empty, mergedJson);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void TryMergeConfigJson_KeepsAllowInsecureTransportTrue_WhenTemplateSetsIt_AndHandlesBomAndNullTemplateValues()
    {
        const string existingWithoutFlag = "\uFEFF" + """
            {
              "serverUrl": "https://old-siem.local",
              "agentId": "agt-old",
              "agentToken": "tok-old",
              "fimPaths": ["/srv/app/config"]
            }
            """;

        const string templateWithInsecureTrue = "\uFEFF" + """
            {
              "serverUrl": "http://lab-siem.local:5000",
              "agentId": "agt-lab",
              "agentToken": "tok-lab",
              "agentGroup": null,
              "allowInsecureTransport": true
            }
            """;

        bool okAdd = AgentProgram.TryMergeConfigJson(existingWithoutFlag, templateWithInsecureTrue, out string mergedAdd, out string? addError);
        Assert.True(okAdd, addError);
        Assert.Null(addError);

        using (JsonDocument doc = JsonDocument.Parse(mergedAdd))
        {
            JsonElement root = doc.RootElement;
            Assert.True(root.GetProperty("allowInsecureTransport").GetBoolean());
            Assert.Equal("http://lab-siem.local:5000", root.GetProperty("serverUrl").GetString());
            Assert.Equal(JsonValueKind.Null, root.GetProperty("agentGroup").ValueKind);
            Assert.Equal(ExpectedAppConfigFimPaths,
                root.GetProperty("fimPaths").EnumerateArray().Select(e => e.GetString()).ToArray());
        }

        const string existingWithFalse = """
            {
              "serverUrl": "https://old-siem.local",
              "agentId": "agt-old",
              "agentToken": "tok-old",
              "AllowInsecureTransport": false
            }
            """;

        bool okOverride = AgentProgram.TryMergeConfigJson(existingWithFalse, templateWithInsecureTrue, out string mergedOverride, out string? overrideError);
        Assert.True(okOverride, overrideError);
        Assert.Null(overrideError);

        using (JsonDocument doc = JsonDocument.Parse(mergedOverride))
        {
            JsonElement root = doc.RootElement;
            Assert.True(root.GetProperty("AllowInsecureTransport").GetBoolean());
            Assert.False(root.TryGetProperty("allowInsecureTransport", out _));
        }
    }

    [Fact]
    public void TryMergeConfigFiles_MissingFilesEmptyFilesInvalidOutputAndMoveFailure_ReturnFailureAndCleanUpTemps()
    {
        string existingPath = Path.Combine(_tempDir, "valid-existing.json");
        string templatePath = Path.Combine(_tempDir, "valid-template.json");
        string emptyPath = Path.Combine(_tempDir, "empty.json");
        string missingExisting = Path.Combine(_tempDir, "does-not-exist-existing.json");
        string missingTemplate = Path.Combine(_tempDir, "does-not-exist-template.json");
        string outputPath = Path.Combine(_tempDir, "result.json");

        File.WriteAllText(existingPath, """{"serverUrl":"https://old","agentId":"old","agentToken":"old"}""", new UTF8Encoding(false));
        File.WriteAllText(templatePath, """{"serverUrl":"https://new","agentId":"new","agentToken":"new"}""", new UTF8Encoding(false));
        File.WriteAllText(emptyPath, string.Empty, new UTF8Encoding(false));

        Assert.False(AgentProgram.TryMergeConfigFiles(existingPath, templatePath, "", out string? emptyOutErr));
        Assert.False(string.IsNullOrWhiteSpace(emptyOutErr));

        Assert.False(AgentProgram.TryMergeConfigFiles(existingPath, templatePath, "   ", out string? whitespaceOutErr));
        Assert.False(string.IsNullOrWhiteSpace(whitespaceOutErr));

        Assert.False(AgentProgram.TryMergeConfigFiles(missingExisting, templatePath, outputPath, out string? missingExistingErr));
        Assert.False(string.IsNullOrWhiteSpace(missingExistingErr));

        Assert.False(AgentProgram.TryMergeConfigFiles(existingPath, missingTemplate, outputPath, out string? missingTemplateErr));
        Assert.False(string.IsNullOrWhiteSpace(missingTemplateErr));

        Assert.False(AgentProgram.TryMergeConfigFiles(emptyPath, templatePath, outputPath, out string? emptyExistingErr));
        Assert.False(string.IsNullOrWhiteSpace(emptyExistingErr));

        Assert.False(AgentProgram.TryMergeConfigFiles(existingPath, emptyPath, outputPath, out string? emptyTemplateErr));
        Assert.False(string.IsNullOrWhiteSpace(emptyTemplateErr));

        string rootPath = Path.GetPathRoot(_tempDir)!;
        Assert.False(AgentProgram.TryMergeConfigFiles(existingPath, templatePath, rootPath, out string? rootOutErr));
        Assert.False(string.IsNullOrWhiteSpace(rootOutErr));

        string missingDirOutput = Path.Combine(_tempDir, "missing-subdir", "out.json");
        Assert.False(AgentProgram.TryMergeConfigFiles(existingPath, templatePath, missingDirOutput, out string? missingDirErr));
        Assert.False(string.IsNullOrWhiteSpace(missingDirErr));

        // Output path pointing to an existing directory creates the temp file, fails on File.Move, and cleans up the temp file.
        string dirAsOutput = Path.Combine(_tempDir, "existing-dir-as-output");
        Directory.CreateDirectory(dirAsOutput);
        Assert.False(AgentProgram.TryMergeConfigFiles(existingPath, templatePath, dirAsOutput, out string? moveErr));
        Assert.False(string.IsNullOrWhiteSpace(moveErr));
        Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
        Assert.False(File.Exists(outputPath));
    }

    [Fact]
    public async Task AgentMain_MergeConfigCli_MissingInputsAndWrongArgCounts_ReturnExpectedExitCodes()
    {
        string existingPath = Path.Combine(_tempDir, "cli-existing.json");
        string templatePath = Path.Combine(_tempDir, "cli-template.json");
        string outPath = Path.Combine(_tempDir, "cli-out.json");

        File.WriteAllText(existingPath, """{"serverUrl":"https://old","agentId":"old","agentToken":"old"}""", new UTF8Encoding(false));
        File.WriteAllText(templatePath, """{"serverUrl":"https://new","agentId":"new","agentToken":"new"}""", new UTF8Encoding(false));

        Assert.Equal(1, await AgentProgram.Main(["--merge-config", Path.Combine(_tempDir, "missing.json"), templatePath, outPath]));
        Assert.Equal(1, await AgentProgram.Main(["--merge-config", existingPath, Path.Combine(_tempDir, "missing-tpl.json"), outPath]));
        Assert.Equal(1, await AgentProgram.Main(["--merge-config", existingPath, templatePath, Path.Combine(_tempDir, "no-such-dir", "out.json")]));
        Assert.Equal(2, await AgentProgram.Main(["--merge-config", existingPath, templatePath, outPath, "extra"]));
        Assert.False(File.Exists(outPath));
    }

    [Fact]
    public void AgentOptions_DeserializeFromJson_ValidatesNullArgumentsAndNullJson()
    {
        Assert.Throws<ArgumentNullException>(() => AgentOptions.DeserializeFromJson(null!));
        Assert.Throws<JsonException>(() => AgentOptions.DeserializeFromJson("null"));

        AgentOptions parsed = AgentOptions.DeserializeFromJson("""{"serverUrl":"https://siem.example.org/","agentId":" agt-1 ","agentToken":" tok-1 "}""");
        Assert.Equal("https://siem.example.org", parsed.ServerUrl);
        Assert.Equal("agt-1", parsed.AgentId);
        Assert.Equal("tok-1", parsed.AgentToken);
        Assert.Equal(AgentOptions.DefaultHeartbeatIntervalSeconds, parsed.HeartbeatIntervalSeconds);
        Assert.Empty(parsed.FimPaths);
    }

    [Fact]
    public void LinuxInstallerScript_StagesConfigBeforeBinarySwap_RollsBackOnLateFailure_AndKeepsPermissionsAndRollback()
    {
        var (fleet, _) = CreateServices();
        string script = RedeemScript(fleet, "linux");

        Assert.DoesNotContain("\r\n", script, StringComparison.Ordinal);

        // Config dir/template staging happen BEFORE the binary download/install block,
        // while the actual merge runs after the new binary is installed.
        Assert.DoesNotContain("WAS_ACTIVE", script, StringComparison.Ordinal);
        int configDirPos = script.IndexOf("install -d -m 0750 \"${CONFIG_DIR}\"", StringComparison.Ordinal);
        int tmpTplPos = script.IndexOf("TMP_CFG_TPL=\"$(mktemp \"${CONFIG_DIR}/.appsettings.tpl.XXXXXX\")\"", StringComparison.Ordinal);
        int installBinPos = script.IndexOf("install -m 0755 \"${TMP_BIN}\" \"${BIN_PATH}\"", StringComparison.Ordinal);
        int mergePos = script.IndexOf("if [[ -x \"${BIN_PATH}\" ]] && \"${BIN_PATH}\" --merge-config \"${CONFIG_PATH}\" \"${TMP_CFG_TPL}\" \"${TMP_CFG_OUT}\"", StringComparison.Ordinal);
        int backupPos = script.IndexOf("CONFIG_BACKUP=\"${CONFIG_PATH}.bak-$(date +%Y%m%d%H%M%S)\"", StringComparison.Ordinal);
        int warningPos = script.IndexOf("echo \"WARNING: Could not merge existing ${CONFIG_PATH}; writing fresh template. Host-specific settings were not carried forward (backup saved to ${CONFIG_BACKUP}).\" >&2", StringComparison.Ordinal);
        int movePos = script.IndexOf("mv -f \"${TMP_CFG_STAGE}\" \"${CONFIG_PATH}\"", StringComparison.Ordinal);
        int chmodPos = script.IndexOf("chmod 0600 \"${CONFIG_PATH}\"", movePos, StringComparison.Ordinal);

        Assert.True(
            configDirPos >= 0 && tmpTplPos > configDirPos && installBinPos > tmpTplPos &&
            mergePos > installBinPos && backupPos > mergePos && warningPos > backupPos &&
            movePos > warningPos && chmodPos > movePos,
            $"Expected config dir -> temp template -> binary install -> merge -> fallback backup & warning -> atomic mv -> chmod 0600 order in Linux installer: {script}");

        // EXIT trap rolls back any unexpected failure after BINARY_REPLACED=1 (prior to the explicit restart check):
        // it restores prior contents or prior absence for binary, config, and unit, reloads systemd, and never touches service state.
        int trapStart = script.IndexOf("cleanup_install_temps() {", StringComparison.Ordinal);
        int trapEnd = script.IndexOf("trap cleanup_install_temps EXIT", StringComparison.Ordinal);
        Assert.True(trapStart >= 0 && trapEnd > trapStart, "Expected cleanup_install_temps definition before EXIT trap.");
        string trapBody = script[trapStart..trapEnd];
        Assert.Contains("local exit_code=$?", trapBody, StringComparison.Ordinal);
        Assert.Contains("if [[ \"${exit_code}\" -ne 0 && \"${BINARY_REPLACED}\" == 1 && \"${RESTORING}\" == 0 && -n \"${BACKUP_DIR}\" ]]; then", trapBody, StringComparison.Ordinal);
        Assert.DoesNotContain("WAS_ACTIVE", trapBody, StringComparison.Ordinal);
        Assert.DoesNotContain("systemctl restart", trapBody, StringComparison.Ordinal);
        Assert.DoesNotContain("systemctl stop", trapBody, StringComparison.Ordinal);
        Assert.DoesNotContain("systemctl start", trapBody, StringComparison.Ordinal);
        int trapRestoreBinPos = trapBody.IndexOf("cp -a \"${BACKUP_DIR}/bin\" \"${BIN_PATH}.rollback\" || exit 1", StringComparison.Ordinal);
        int trapRemoveBinPos = trapBody.IndexOf("rm -f \"${BIN_PATH}\" || exit 1", StringComparison.Ordinal);
        int trapRestoreCfgPos = trapBody.IndexOf("cp -a \"${BACKUP_DIR}/config\" \"${CONFIG_PATH}\" || exit 1", StringComparison.Ordinal);
        int trapRemoveCfgPos = trapBody.IndexOf("rm -f \"${CONFIG_PATH}\" || exit 1", StringComparison.Ordinal);
        int trapRestoreUnitPos = trapBody.IndexOf("cp -a \"${BACKUP_DIR}/unit\" \"${SERVICE_PATH}\" || exit 1", StringComparison.Ordinal);
        int trapRemoveUnitPos = trapBody.IndexOf("rm -f \"${SERVICE_PATH}\" || exit 1", StringComparison.Ordinal);
        int trapReloadPos = trapBody.IndexOf("systemctl daemon-reload || exit 1", StringComparison.Ordinal);
        Assert.True(
            trapRestoreBinPos >= 0 && trapRemoveBinPos > trapRestoreBinPos &&
            trapRestoreCfgPos > trapRemoveBinPos && trapRemoveCfgPos > trapRestoreCfgPos &&
            trapRestoreUnitPos > trapRemoveCfgPos && trapRemoveUnitPos > trapRestoreUnitPos &&
            trapReloadPos > trapRemoveUnitPos,
            $"Expected binary/config/unit restore-or-remove -> daemon-reload order in EXIT trap rollback: {trapBody}");

        // Explicit post-restart failure rollback branch still stops the failed new service before restoring
        int explicitRollbackPos = script.IndexOf("if [[ \"${RESTART_OK}\" != 1 ]]; then", StringComparison.Ordinal);
        Assert.True(explicitRollbackPos >= 0, "Expected explicit post-restart rollback branch.");
        Assert.Contains($"systemctl stop {AgentInstallLayout.LinuxServiceName} || true", script[explicitRollbackPos..], StringComparison.Ordinal);

        // Existing BACKUP_DIR rollback still restores original config byte-for-byte
        Assert.Contains("cp -a \"${CONFIG_PATH}\" \"${BACKUP_DIR}/config\"", script, StringComparison.Ordinal);
        Assert.Contains("cp -a \"${BACKUP_DIR}/config\" \"${CONFIG_PATH}\"", script, StringComparison.Ordinal);
    }

    [Fact]
    public void WindowsInstallerScript_LocksStagingFilesBeforeWrite_BacksUpAlways_MergesViaTempFile_AndKeepsAcls()
    {
        var (fleet, _) = CreateServices();
        string script = RedeemScript(fleet, "windows");

        // Must stay Windows PowerShell 5.1 compatible
        Assert.DoesNotContain("-AsHashtable", script, StringComparison.Ordinal);
        Assert.DoesNotContain("??", script, StringComparison.Ordinal);

        int installBinPos = script.IndexOf("Move-Item -Force $TmpBin $BinPath", StringComparison.Ordinal);
        int dirAclPos = script.IndexOf("& icacls $ConfigDir /inheritance:r /grant:r \"SYSTEM:(OI)(CI)(F)\" \"Administrators:(OI)(CI)(F)\"", StringComparison.Ordinal);
        int tmpTplDeclPos = script.IndexOf("$TmpTpl = Join-Path $ConfigDir", StringComparison.Ordinal);
        int backupCreatePos = script.IndexOf("New-Item -ItemType File -Path $BackupPath -Force -ErrorAction Stop | Out-Null", StringComparison.Ordinal);
        int backupAclPos = script.IndexOf("& icacls $BackupPath /inheritance:r /grant:r \"SYSTEM:(F)\" \"Administrators:(F)\"", StringComparison.Ordinal);
        int backupCopyPos = script.IndexOf("Copy-Item -Force -LiteralPath $ConfigPath -Destination $BackupPath -ErrorAction Stop", StringComparison.Ordinal);
        int tplCreatePos = script.IndexOf("New-Item -ItemType File -Path $TmpTpl -Force -ErrorAction Stop | Out-Null", StringComparison.Ordinal);
        int tplAclPos = script.IndexOf("& icacls $TmpTpl /inheritance:r /grant:r \"SYSTEM:(F)\" \"Administrators:(F)\"", StringComparison.Ordinal);
        int tplWritePos = script.IndexOf("[System.IO.File]::WriteAllText($TmpTpl, $ConfigContent", StringComparison.Ordinal);
        int binCheckPos = script.IndexOf("if (Test-Path -LiteralPath $BinPath -PathType Leaf)", StringComparison.Ordinal);
        int outCreatePos = script.IndexOf("New-Item -ItemType File -Path $TmpOut -Force -ErrorAction Stop | Out-Null", StringComparison.Ordinal);
        int outAclPos = script.IndexOf("& icacls $TmpOut /inheritance:r /grant:r \"SYSTEM:(F)\" \"Administrators:(F)\"", StringComparison.Ordinal);
        int mergePos = script.IndexOf("& $BinPath --merge-config $ConfigPath $TmpTpl $TmpOut", StringComparison.Ordinal);
        int warningPos = script.IndexOf("[Console]::Error.WriteLine(\"WARNING: Could not merge existing $ConfigPath; writing fresh template. Host-specific settings were not carried forward (backup saved to $BackupPath).\")", StringComparison.Ordinal);
        int movePos = script.IndexOf("Move-Item -Force -LiteralPath $StagePath -Destination $ConfigPath -ErrorAction Stop", StringComparison.Ordinal);
        int fileAclPos = script.IndexOf("& icacls $ConfigPath /inheritance:r /grant:r \"SYSTEM:(F)\" \"Administrators:(F)\"", StringComparison.Ordinal);

        Assert.True(
            installBinPos >= 0 && dirAclPos > installBinPos && tmpTplDeclPos > dirAclPos &&
            backupCreatePos > tmpTplDeclPos && backupAclPos > backupCreatePos && backupCopyPos > backupAclPos &&
            tplCreatePos > backupCopyPos && tplAclPos > tplCreatePos && tplWritePos > tplAclPos &&
            binCheckPos > tplWritePos && outCreatePos > binCheckPos && outAclPos > outCreatePos &&
            mergePos > outAclPos && warningPos > mergePos && movePos > warningPos && fileAclPos > movePos,
            $"Expected binary install -> dir ACL -> backup (pre-create+ACL+copy) -> template (pre-create+ACL+write) -> merge out (pre-create+ACL+merge) -> fallback warning -> atomic move -> file ACL in Windows installer: {script}");

        // Every icacls invocation in Windows installer must check $LASTEXITCODE immediately after.
        string[] lines = script.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        int icaclsCount = 0;
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.StartsWith("& icacls ", StringComparison.Ordinal))
            {
                icaclsCount++;
                Assert.Contains("/inheritance:r /grant:r", line, StringComparison.Ordinal);
                Assert.True(i + 1 < lines.Length, "icacls line must be followed by a $LASTEXITCODE check.");
                Assert.Contains("if ($LASTEXITCODE -ne 0)", lines[i + 1].Trim(), StringComparison.Ordinal);
            }
        }
        Assert.Equal(5, icaclsCount);
    }

    [Theory]
    [InlineData("linux", AgentInstallLayout.LinuxBinaryPath, AgentInstallLayout.LinuxConfigDir, AgentInstallLayout.LinuxConfigPath)]
    [InlineData("macos", AgentInstallLayout.MacOsBinaryPath, AgentInstallLayout.MacOsConfigDir, AgentInstallLayout.MacOsConfigPath)]
    public void UnixWizardConfigStep_MergesViaTempFile_WarnsOnFallback_AndKeepsBackupAndPermissions(
        string os, string binPath, string configDir, string configPath)
    {
        var (_, depth) = CreateServices();
        string cfgCmd = depth.BuildDeployWizard(os, "https://siem.example.org", "web-servers")
            .Steps.Single(s => s.StepNumber == 3).CommandSnippet;

        Assert.DoesNotContain("\r\n", cfgCmd, StringComparison.Ordinal);
        Assert.DoesNotContain("jq", cfgCmd, StringComparison.Ordinal);
        Assert.DoesNotContain("python", cfgCmd, StringComparison.Ordinal);

        int backupPos = cfgCmd.IndexOf($"BACKUP=\"{configPath}.bak-$(date +%Y%m%d%H%M%S)\"", StringComparison.Ordinal);
        int tmpTplPos = cfgCmd.IndexOf($"TMP_TPL=\"$(sudo mktemp {configDir}/.appsettings.tpl.XXXXXX)\"", StringComparison.Ordinal);
        int mergePos = cfgCmd.IndexOf($"if sudo [ -x {binPath} ] && sudo {binPath} --merge-config {configPath} \"$TMP_TPL\" \"$TMP_OUT\"", StringComparison.Ordinal);
        int warningPos = cfgCmd.IndexOf($"echo \"WARNING: Could not merge existing {configPath}; writing fresh template. Host-specific settings were not carried forward (backup saved to $BACKUP).\" >&2", StringComparison.Ordinal);
        int movePos = cfgCmd.IndexOf($"sudo mv -f \"$STAGE\" {configPath}", StringComparison.Ordinal);
        int chmodPos = cfgCmd.IndexOf($"sudo chmod 0600 {configPath}", StringComparison.Ordinal);

        Assert.True(
            backupPos >= 0 && tmpTplPos > backupPos && mergePos > tmpTplPos &&
            warningPos > mergePos && movePos > warningPos && chmodPos > movePos,
            $"Expected backup -> temp file -> merge -> fallback stderr warning -> atomic mv -> chmod 0600 in {os} wizard config step: {cfgCmd}");
    }

    [Fact]
    public void WindowsWizardConfigStep_MergesViaTempFile_WarnsOnFallback_AndKeepsBackupAndAcls()
    {
        var (_, depth) = CreateServices();
        string cfgCmd = depth.BuildDeployWizard("windows", "https://siem.example.org", "web-servers")
            .Steps.Single(s => s.StepNumber == 3).CommandSnippet;

        // Must stay Windows PowerShell 5.1 compatible
        Assert.DoesNotContain("-AsHashtable", cfgCmd, StringComparison.Ordinal);
        Assert.DoesNotContain("??", cfgCmd, StringComparison.Ordinal);

        int dirAclPos = cfgCmd.IndexOf($"& icacls '{AgentInstallLayout.WindowsConfigDir}' /inheritance:r /grant:r \"SYSTEM:(OI)(CI)(F)\" \"Administrators:(OI)(CI)(F)\"", StringComparison.Ordinal);
        int tmpTplPos = cfgCmd.IndexOf($"$TmpTpl = Join-Path '{AgentInstallLayout.WindowsConfigDir}'", StringComparison.Ordinal);
        int backupAclPos = cfgCmd.IndexOf("& icacls $BackupPath /inheritance:r /grant:r \"SYSTEM:(F)\" \"Administrators:(F)\"", StringComparison.Ordinal);
        int backupPos = cfgCmd.IndexOf($"Copy-Item -Force -LiteralPath '{AgentInstallLayout.WindowsConfigPath}' -Destination $BackupPath -ErrorAction Stop", StringComparison.Ordinal);
        int tplAclPos = cfgCmd.IndexOf("& icacls $TmpTpl /inheritance:r /grant:r \"SYSTEM:(F)\" \"Administrators:(F)\"", StringComparison.Ordinal);
        int tplWritePos = cfgCmd.IndexOf("[System.IO.File]::WriteAllText($TmpTpl, $ConfigContent", StringComparison.Ordinal);
        int binCheckPos = cfgCmd.IndexOf($"if (Test-Path -LiteralPath '{AgentInstallLayout.WindowsBinaryPath}' -PathType Leaf)", StringComparison.Ordinal);
        int outAclPos = cfgCmd.IndexOf("& icacls $TmpOut /inheritance:r /grant:r \"SYSTEM:(F)\" \"Administrators:(F)\"", StringComparison.Ordinal);
        int mergePos = cfgCmd.IndexOf($"& '{AgentInstallLayout.WindowsBinaryPath}' --merge-config '{AgentInstallLayout.WindowsConfigPath}' $TmpTpl $TmpOut", StringComparison.Ordinal);
        int warningPos = cfgCmd.IndexOf($"[Console]::Error.WriteLine(\"WARNING: Could not merge existing {AgentInstallLayout.WindowsConfigPath}; writing fresh template. Host-specific settings were not carried forward (backup saved to $BackupPath).\")", StringComparison.Ordinal);
        int movePos = cfgCmd.IndexOf($"Move-Item -Force -LiteralPath $StagePath -Destination '{AgentInstallLayout.WindowsConfigPath}' -ErrorAction Stop", StringComparison.Ordinal);
        int fileAclPos = cfgCmd.IndexOf($"& icacls '{AgentInstallLayout.WindowsConfigPath}' /inheritance:r /grant:r \"SYSTEM:(F)\" \"Administrators:(F)\"", StringComparison.Ordinal);

        Assert.True(
            dirAclPos >= 0 && tmpTplPos > dirAclPos && backupAclPos > tmpTplPos && backupPos > backupAclPos &&
            tplAclPos > backupPos && tplWritePos > tplAclPos && binCheckPos > tplWritePos &&
            outAclPos > binCheckPos && mergePos > outAclPos && warningPos > mergePos &&
            movePos > warningPos && fileAclPos > movePos,
            $"Expected dir ACL -> backup (ACL+copy) -> template (ACL+write) -> bin check -> merge out (ACL+merge) -> fallback stderr warning -> atomic move -> file ACL order in Windows wizard config step: {cfgCmd}");
    }

    private sealed class StubPostureService : IPostureAndCveService
    {
        public ScaBaselineReport EvaluateScaBaseline() => new();
        public Task<CveScanResponse> ScanPackagesForCvesAsync(CveScanRequest request, CancellationToken cancellationToken = default) =>
            Task.FromResult(new CveScanResponse());
    }

    private (AgentFleetService Fleet, EndpointDepthService Depth) CreateServices()
    {
        var opts = Options.Create(new SiemServerOptions { StorageDirectory = _tempDir });
        var fleet = new AgentFleetService(opts, NullLogger<AgentFleetService>.Instance, TimeProvider.System);
        var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _tempDir, RecentEntryCacheSize = 16 });
        var depth = new EndpointDepthService(
            opts,
            fleet,
            new StubPostureService(),
            worm,
            NullLogger<EndpointDepthService>.Instance);
        return (fleet, depth);
    }

    private static string RedeemScript(AgentFleetService fleet, string os)
    {
        EnrollAgentResponse enroll = fleet.EnrollAgent(
            new EnrollAgentRequest { Hostname = $"{os}-merge-01", OsPlatform = os, AgentGroup = "web-servers" },
            "https://siem.example.org");
        string cmd = os == "windows" ? enroll.WindowsInstallCommand : enroll.LinuxInstallCommand;
        string token = EnrollmentTokenRegex().Match(cmd).Groups[1].Value;
        string? script = fleet.RedeemInstallScript(token, os, "https://siem.example.org");
        Assert.NotNull(script);
        return script!;
    }
}
