// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using Tum.Log.Core.Models;
using Tum.Log.Infrastructure.Decoders;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Log.Tests;

public sealed class CefLeefJsonK8sDecoderTests
{
    private readonly LogDecoderPipeline _pipeline = LogDecoderPipeline.CreateDefault();

    [Fact]
    public void CefDecoder_ParsesValidHeaderAndEscapedExtension_AndMasksPii()
    {
        const string raw = @"CEF:0|PaloAlto|PAN-OS|11.0|THREAT|SQL\|Injection Attempt|8|src=192.0.2.10 dst=10.1.2.3 spt=54321 dpt=443 proto=TCP act=block suser=alice@example.com msg=Blocked SQL\=Injection from alice@example.com";

        DecodedLogResult decoded = _pipeline.Decode(raw);
        Assert.True(decoded.Success);
        Assert.Equal(nameof(CefLogDecoder), decoded.DecoderName);
        Assert.Equal("CEF.ACTION.BLOCK", decoded.EventName);
        Assert.Equal("Error", decoded.Severity);
        Assert.Equal("192.0.2.10", decoded.ClientIp);
        Assert.Equal("10.1.2.3", decoded.DestinationIp);
        Assert.Equal(54321, decoded.SourcePort);
        Assert.Equal(443, decoded.DestinationPort);
        Assert.Equal("TCP", decoded.Protocol);
        Assert.Equal("block", decoded.Action);
        Assert.Equal("SQL|Injection Attempt", decoded.ExtractedFields["cef_name"]);
        Assert.Contains("SQL=Injection", decoded.Message);

        TumLogEntry entry = decoded.ToTumLogEntry("cef-test");
        var sanitizer = new TumPiiSanitizer();
        var (maskedText, _) = sanitizer.SanitizeText(entry.PayloadSanitized);
        Assert.DoesNotContain("alice@example.com", maskedText);
    }

    [Fact]
    public void CefDecoder_RejectsMalformedAndNonCefInputs()
    {
        var cef = new CefLogDecoder();
        Assert.False(cef.CanDecode(""));
        Assert.False(cef.CanDecode("LEEF:1.0|Vendor|Prod|1.0|100|src=1.2.3.4"));
        Assert.False(cef.TryDecode("CEF:0|OnlyThree|Fields", out _));
        Assert.False(cef.CanDecode(new string('a', CefLogDecoder.MaxRawLogLength + 1)));
    }

    [Fact]
    public void LeefDecoder_ParsesV1AndV2WithCustomDelimiter_AndMasksPii()
    {
        const string leef1 = "LEEF:1.0|IBM|Security|2.1|AUTH_FAIL|src=198.51.100.7\tdst=10.0.0.5\tdstPort=22\tproto=TCP\taction=deny\tsev=7\tusrName=bob@corp.local";
        DecodedLogResult d1 = _pipeline.Decode(leef1);
        Assert.True(d1.Success);
        Assert.Equal(nameof(LeefLogDecoder), d1.DecoderName);
        Assert.Equal("LEEF-1.0", d1.Format);
        Assert.Equal("LEEF.ACTION.BLOCK", d1.EventName);
        Assert.Equal("Error", d1.Severity);
        Assert.Equal("198.51.100.7", d1.ClientIp);
        Assert.Equal(22, d1.DestinationPort);

        const string leef2 = "LEEF:2.0|Fortinet|FortiGate|7.4|IPS_ALERT|^|src=203.0.113.9^dst=10.0.0.8^action=allow^sev=3^msg=Contact admin@example.org";
        DecodedLogResult d2 = _pipeline.Decode(leef2);
        Assert.True(d2.Success);
        Assert.Equal("LEEF-2.0", d2.Format);
        Assert.Equal("LEEF.ACTION.ALLOW", d2.EventName);
        Assert.Equal("203.0.113.9", d2.ClientIp);

        var sanitizer = new TumPiiSanitizer();
        Assert.DoesNotContain("admin@example.org", sanitizer.SanitizeText(d2.Message).SanitizedText);

        var leef = new LeefLogDecoder();
        Assert.False(leef.TryDecode("LEEF:1.0|Incomplete|Header", out _));
    }

    [Fact]
    public void GenericJsonDecoder_ParsesStructuredJson_AndRespectsSpecializedPrecedence()
    {
        const string jsonLog = """{"timestamp":"2026-12-07T10:00:00Z","level":"warning","service":"billing-api","host":"app-01","src_ip":"192.0.2.55","user":"carol@example.com","message":"Rate limit exceeded for carol@example.com","meta":{"region":"ap-southeast-1"}}""";

        DecodedLogResult decoded = _pipeline.Decode(jsonLog);
        Assert.True(decoded.Success);
        Assert.Equal(nameof(GenericJsonDecoder), decoded.DecoderName);
        Assert.Equal("Warning", decoded.Severity);
        Assert.Equal("billing-api", decoded.ApplicationName);
        Assert.Equal("app-01", decoded.Hostname);
        Assert.Equal("192.0.2.55", decoded.ClientIp);
        Assert.Equal("ap-southeast-1", decoded.ExtractedFields["meta.region"]);

        var sanitizer = new TumPiiSanitizer();
        Assert.DoesNotContain("carol@example.com", sanitizer.SanitizeText(decoded.Message).SanitizedText);

        var generic = new GenericJsonDecoder();
        Assert.False(generic.TryDecode("{not valid json}", out _));
        Assert.False(generic.TryDecode("{}", out _));
    }

    [Fact]
    public void KubernetesAuditDecoder_ParsesAuditEvent_BeforeGenericJson()
    {
        const string k8sExec = """{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"RequestResponse","auditID":"a1b2","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/prod/pods/web-0/exec?command=sh","verb":"create","user":{"username":"dev@example.com"},"sourceIPs":["198.51.100.42"],"objectRef":{"resource":"pods","namespace":"prod","name":"web-0","subresource":"exec"},"responseStatus":{"code":200},"stageTimestamp":"2026-12-07T11:00:00Z"}""";

        DecodedLogResult decoded = _pipeline.Decode(k8sExec);
        Assert.True(decoded.Success);
        Assert.Equal(nameof(KubernetesAuditDecoder), decoded.DecoderName);
        Assert.Equal("K8S.AUDIT.POD_EXEC", decoded.EventName);
        Assert.Equal("Warning", decoded.Severity);
        Assert.Equal("198.51.100.42", decoded.ClientIp);
        Assert.Equal("pods", decoded.ExtractedFields["k8s_resource"]);
        Assert.Equal("exec", decoded.ExtractedFields["k8s_subresource"]);

        var sanitizer = new TumPiiSanitizer();
        Assert.DoesNotContain("dev@example.com", sanitizer.SanitizeText(decoded.Message).SanitizedText);

        var k8s = new KubernetesAuditDecoder();
        Assert.False(k8s.TryDecode("""{"apiVersion":"audit.k8s.io/v1"}""", out _));
    }

    [Fact]
    public void BaselineSigmaRules_MatchPositiveCases_AndIgnoreNegativeBoundaryCases()
    {
        string repoRoot = FindRepoRoot();
        var engine = new SigmaRuleEngine();
        foreach (string file in Directory.EnumerateFiles(Path.Combine(repoRoot, "rules"), "*.yml", SearchOption.AllDirectories))
        {
            SigmaRule rule = SigmaRuleParser.ParseYaml(File.ReadAllText(file));
            engine.RegisterRule(rule);
        }
        int loaded = engine.ActiveRuleCount;
        Assert.True(loaded >= 24, $"Expected at least 24 Sigma rules, got {loaded}");

        // 1. CEF positive & negative
        DecodedLogResult cefPositive = _pipeline.Decode("CEF:0|PaloAlto|PAN-OS|11.0|THREAT|Exploit|9|src=192.0.2.10 dst=10.0.0.1 act=block");
        var cefMatches = engine.Evaluate(cefPositive.ToTumLogEntry("cef"));
        Assert.Contains(cefMatches, m => m.RuleTitle.Contains("CEF or LEEF", StringComparison.OrdinalIgnoreCase));

        DecodedLogResult cefBenign = _pipeline.Decode("CEF:0|PaloAlto|PAN-OS|11.0|TRAFFIC|Session End|1|src=10.0.0.2 dst=10.0.0.3 act=allow");
        var cefBenignMatches = engine.Evaluate(cefBenign.ToTumLogEntry("cef"));
        Assert.DoesNotContain(cefBenignMatches, m => m.RuleTitle.Contains("CEF or LEEF", StringComparison.OrdinalIgnoreCase));

        // 2. K8s Audit positive & negative
        DecodedLogResult k8sExec = _pipeline.Decode("""{"kind":"Event","apiVersion":"audit.k8s.io/v1","verb":"create","user":{"username":"sre"},"sourceIPs":["10.0.0.5"],"objectRef":{"resource":"pods","namespace":"default","name":"api-1","subresource":"exec"},"responseStatus":{"code":101}}""");
        var k8sMatches = engine.Evaluate(k8sExec.ToTumLogEntry("k8s"));
        Assert.Contains(k8sMatches, m => m.RuleTitle.Contains("Kubernetes Audit", StringComparison.OrdinalIgnoreCase));

        DecodedLogResult k8sReadOnly = _pipeline.Decode("""{"kind":"Event","apiVersion":"audit.k8s.io/v1","verb":"get","user":{"username":"kubelet"},"sourceIPs":["10.0.0.2"],"objectRef":{"resource":"pods","namespace":"default","name":"api-1"},"responseStatus":{"code":200}}""");
        var k8sReadOnlyMatches = engine.Evaluate(k8sReadOnly.ToTumLogEntry("k8s"));
        Assert.DoesNotContain(k8sReadOnlyMatches, m => m.RuleTitle.Contains("Kubernetes Audit", StringComparison.OrdinalIgnoreCase));

        // 3. Independent CEF/LEEF boundary & false-positive checks
        DecodedLogResult cefBlockNoThreat = _pipeline.Decode("CEF:0|PaloAlto|PAN-OS|11.0|TRAFFIC|Port Scan|9|src=192.0.2.10 dst=10.0.0.1 act=block");
        Assert.DoesNotContain(engine.Evaluate(cefBlockNoThreat.ToTumLogEntry("cef")), m => m.RuleTitle.Contains("CEF or LEEF", StringComparison.OrdinalIgnoreCase));

        DecodedLogResult cefThreatAllow = _pipeline.Decode("CEF:0|PaloAlto|PAN-OS|11.0|THREAT|Exploit|9|src=192.0.2.10 dst=10.0.0.1 act=allow");
        Assert.DoesNotContain(engine.Evaluate(cefThreatAllow.ToTumLogEntry("cef")), m => m.RuleTitle.Contains("CEF or LEEF", StringComparison.OrdinalIgnoreCase));

        DecodedLogResult cefLowSev = _pipeline.Decode("CEF:0|PaloAlto|PAN-OS|11.0|THREAT|Exploit|4|src=192.0.2.10 dst=10.0.0.1 act=block");
        Assert.DoesNotContain(engine.Evaluate(cefLowSev.ToTumLogEntry("cef")), m => m.RuleTitle.Contains("CEF or LEEF", StringComparison.OrdinalIgnoreCase));

        DecodedLogResult leefPositive = _pipeline.Decode("LEEF:1.0|Fortinet|FortiGate|7.4|IPS_ALERT|src=203.0.113.9\tdst=10.0.0.8\taction=drop\tsev=8\tmsg=Intrusion blocked");
        Assert.Contains(engine.Evaluate(leefPositive.ToTumLogEntry("leef")), m => m.RuleTitle.Contains("CEF or LEEF", StringComparison.OrdinalIgnoreCase));

        // Direct CEF/LEEF input preserves original extension/body text alongside structured summary
        DecodedLogResult cefTraversal = _pipeline.Decode("CEF:0|PaloAlto|PAN-OS|11.0|THREAT|Exploit|9|src=192.0.2.10 dst=10.0.0.1 act=block request=/api/v1/../../../etc/passwd");
        Assert.Contains("../../../etc/passwd", cefTraversal.Message);
        var traversalMatches = engine.Evaluate(cefTraversal.ToTumLogEntry("cef"));
        Assert.Contains(traversalMatches, m => m.RuleTitle.Contains("CEF or LEEF", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(traversalMatches, m => m.RuleTitle.Contains("Path Traversal", StringComparison.OrdinalIgnoreCase));

        // 4. Syslog-wrapped CEF retains both structured summary and original payload for Sigma rules
        DecodedLogResult syslogCef = _pipeline.Decode("<134>Dec  7 10:00:00 fw-01 pan-os: CEF:0|PaloAlto|PAN-OS|11.0|THREAT|Exploit|9|src=192.0.2.10 dst=10.0.0.1 act=block");
        Assert.True(syslogCef.Success);
        Assert.Contains("cef_product=PAN-OS", syslogCef.Message);
        Assert.Contains("CEF:0|PaloAlto", syslogCef.Message);
        Assert.Contains(engine.Evaluate(syslogCef.ToTumLogEntry("syslog-cef")), m => m.RuleTitle.Contains("CEF or LEEF", StringComparison.OrdinalIgnoreCase));

        // 5. K8s verb-boundary, attach, and RBAC mutation checks
        DecodedLogResult k8sGetExec = _pipeline.Decode("""{"kind":"Event","apiVersion":"audit.k8s.io/v1","verb":"get","user":{"username":"sre"},"objectRef":{"resource":"pods","namespace":"default","name":"api-1","subresource":"exec"}}""");
        Assert.Contains(engine.Evaluate(k8sGetExec.ToTumLogEntry("k8s")), m => m.RuleTitle.Contains("Kubernetes Audit", StringComparison.OrdinalIgnoreCase));

        DecodedLogResult k8sGetAttach = _pipeline.Decode("""{"kind":"Event","apiVersion":"audit.k8s.io/v1","verb":"get","user":{"username":"sre"},"objectRef":{"resource":"pods","namespace":"default","name":"api-1","subresource":"attach"}}""");
        Assert.Contains(engine.Evaluate(k8sGetAttach.ToTumLogEntry("k8s")), m => m.RuleTitle.Contains("Kubernetes Audit", StringComparison.OrdinalIgnoreCase));

        DecodedLogResult k8sRbacPatch = _pipeline.Decode("""{"kind":"Event","apiVersion":"audit.k8s.io/v1","verb":"patch","user":{"username":"admin"},"objectRef":{"resource":"clusterrolebindings","name":"cluster-admin"}}""");
        Assert.Equal("K8S.AUDIT.RBAC_CHANGE", k8sRbacPatch.EventName);
        Assert.Contains(engine.Evaluate(k8sRbacPatch.ToTumLogEntry("k8s")), m => m.RuleTitle.Contains("Kubernetes Audit", StringComparison.OrdinalIgnoreCase));

        DecodedLogResult k8sRbacRead = _pipeline.Decode("""{"kind":"Event","apiVersion":"audit.k8s.io/v1","verb":"list","user":{"username":"viewer"},"objectRef":{"resource":"clusterrolebindings"}}""");
        Assert.NotEqual("K8S.AUDIT.RBAC_CHANGE", k8sRbacRead.EventName);
        Assert.DoesNotContain(engine.Evaluate(k8sRbacRead.ToTumLogEntry("k8s")), m => m.RuleTitle.Contains("Kubernetes Audit", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void LeefAndK8sEdgeCases_DelimitersIdentityAndNonNumericStatus_AreHandledSafely()
    {
        // Space delimiter & x-prefixed hex delimiter in LEEF 2.0
        DecodedLogResult spaceDelim = _pipeline.Decode("LEEF:2.0|Vendor|Prod|1.0|EV| |src=192.0.2.1 dst=10.0.0.1 sev=high");
        Assert.True(spaceDelim.Success);
        Assert.Equal("192.0.2.1", spaceDelim.ClientIp);
        Assert.Equal("Error", spaceDelim.Severity);

        DecodedLogResult xHexDelim = _pipeline.Decode("LEEF:2.0|Vendor|Prod|1.0|EV|x09|src=192.0.2.2\tdst=10.0.0.2\tsev=critical");
        Assert.True(xHexDelim.Success);
        Assert.Equal("192.0.2.2", xHexDelim.ClientIp);
        Assert.Equal("Critical", xHexDelim.Severity);

        // Non-Kubernetes application JSON with verb+objectRef must fall through to GenericJsonDecoder
        DecodedLogResult appJson = _pipeline.Decode("""{"verb":"create","objectRef":{"id":"123"},"message":"order created"}""");
        Assert.True(appJson.Success);
        Assert.Equal(nameof(GenericJsonDecoder), appJson.DecoderName);

        // Non-numeric responseStatus.code must not throw
        DecodedLogResult badCode = _pipeline.Decode("""{"kind":"Event","apiVersion":"audit.k8s.io/v1","verb":"get","objectRef":{"resource":"secrets"},"responseStatus":{"code":"403"}}""");
        Assert.True(badCode.Success);
        Assert.Equal("K8S.AUDIT.SECRET_ACCESS", badCode.EventName);
        Assert.False(badCode.ExtractedFields.ContainsKey("http_status"));
    }

    [Fact]
    public async System.Threading.Tasks.Task GenericJsonDecoder_WithTumLogEngine_RedactsSensitiveAttributeKeys()
    {
        const string jsonWithSecret = """{"timestamp":"2026-12-07T10:00:00Z","level":"info","service":"auth-api","password":"super-secret-value","auth":{"apiKey":"key-98765"}}""";
        DecodedLogResult decoded = _pipeline.Decode(jsonWithSecret);
        Assert.True(decoded.Success);

        string tempDir = Path.Combine(Path.GetTempPath(), $"tum-json-secret-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var options = new TumLogOptions
            {
                StorageDirectory = tempDir,
                EnableThreatDetection = false
            };
            var storage = new TamperProofLogChain(options);
            var sanitizer = new TumPiiSanitizer();
            var engine = new TumLogEngine(
                sanitizer,
                new TumThreatDetector(),
                new OutboundLeakDetector(sanitizer, options),
                storage,
                new LogSinkDispatcher(options, storage),
                new EndpointRegistry(),
                options);

            TumLogEntry entry = await engine.LogAsync(decoded.ToTumLogEntry("json-secret-test"));
            Assert.NotNull(entry.Attributes);
            Assert.Equal("[REDACTED]", entry.Attributes!["password"]);
            Assert.Equal("[REDACTED]", entry.Attributes["auth.apiKey"]);

            DecodedLogResult leefWithSecret = _pipeline.Decode("LEEF:1.0|Vendor|Prod|1.0|AUTH|src=192.0.2.9\tpassword=hunter2\trequest=/api/v1/status");
            TumLogEntry leefEntry = await engine.LogAsync(leefWithSecret.ToTumLogEntry("leef-secret-test"));
            Assert.DoesNotContain("hunter2", leefEntry.PayloadSanitized);
            Assert.Contains("/api/v1/status", leefEntry.PayloadSanitized);

            // Empty password before LEEF tab delimiter must preserve next field without false redaction
            DecodedLogResult leefEmptySecret = _pipeline.Decode("LEEF:1.0|Vendor|Prod|1.0|AUTH|src=192.0.2.9\tpassword=\trequest=/api/v1/status");
            TumLogEntry leefEmptyEntry = await engine.LogAsync(leefEmptySecret.ToTumLogEntry("leef-empty-test"));
            Assert.Contains("request=/api/v1/status", leefEmptyEntry.PayloadSanitized);
            Assert.Equal(0, leefEmptyEntry.PiiRedactedCount);

            // Bearer JWT after authorization= must remain masked
            DecodedLogResult leefBearer = _pipeline.Decode("LEEF:1.0|Vendor|Prod|1.0|AUTH|src=192.0.2.9\tauthorization=Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig\trequest=/api/v1/status");
            TumLogEntry leefBearerEntry = await engine.LogAsync(leefBearer.ToTumLogEntry("leef-bearer-test"));
            Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", leefBearerEntry.PayloadSanitized);
            Assert.Contains("/api/v1/status", leefBearerEntry.PayloadSanitized);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !Directory.Exists(Path.Combine(dir.FullName, "rules")))
        {
            dir = dir.Parent;
        }
        return dir?.FullName ?? throw new DirectoryNotFoundException("Could not locate repository root containing rules/");
    }
}
