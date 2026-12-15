using Tum.Siem.Agent.Security;
using Xunit;

namespace Tum.Log.Tests
{
    public class FalcoRuleAdapterTests
    {
        [Fact]
        public void TryDecodeFalcoJson_NormalizesPriorityAndOutputFields()
        {
            string falcoJson = """{"output":"Terminal shell in container","priority":"Critical","rule":"Terminal shell in container","output_fields":{"container.id":"abc123","proc.name":"bash","user.name":"root"}}""";

            bool ok = FalcoRuleAdapter.TryDecodeFalcoJson(falcoJson, out var entry);
            Assert.True(ok);
            Assert.NotNull(entry);
            Assert.Equal("Critical", entry!.Severity);
            Assert.Equal("falco: Terminal shell in container", entry.EventName);
            Assert.Equal("bash", entry.Attributes!["proc.name"]);
            Assert.Equal("abc123", entry.Attributes["container.id"]);
        }

        [Fact]
        public void Matches_EvaluatesSyscallProcessAndPathPrefixes()
        {
            var rule = new FalcoRuleDefinition(
                "Read sensitive file untrusted",
                "Warning",
                "openat",
                ["cat", "curl"],
                ["/etc/shadow", "/etc/passwd"]);

            Assert.True(FalcoRuleAdapter.Matches(rule, new FalcoSyscallEvent("openat", "cat", "/etc/shadow")));
            Assert.False(FalcoRuleAdapter.Matches(rule, new FalcoSyscallEvent("openat", "cat", "/tmp/test.txt")));
            Assert.False(FalcoRuleAdapter.Matches(rule, new FalcoSyscallEvent("openat", "cat", null)));
            Assert.False(FalcoRuleAdapter.Matches(rule, new FalcoSyscallEvent("openat", "python", "/etc/shadow")));
            Assert.False(FalcoRuleAdapter.Matches(rule, new FalcoSyscallEvent("execve", "cat", "/etc/shadow")));

            var openRule = new FalcoRuleDefinition("Any", "Notice", null, [], []);
            Assert.True(FalcoRuleAdapter.Matches(openRule, new FalcoSyscallEvent("execve", "ls", null, "root", "c1", "ls -la")));
        }

        [Fact]
        public void TryDecodeFalcoJson_HandlesInvalidInputsDefaultsAndSeverities()
        {
            Assert.False(FalcoRuleAdapter.TryDecodeFalcoJson("", out _));
            Assert.False(FalcoRuleAdapter.TryDecodeFalcoJson("[1, 2, 3]", out _));
            Assert.False(FalcoRuleAdapter.TryDecodeFalcoJson("{invalid-json", out _));

            Assert.True(FalcoRuleAdapter.TryDecodeFalcoJson("""{"priority":"Warning","output_fields":{"proc.pid":42}}""", out var warn));
            Assert.Equal("Warning", warn!.Severity);
            Assert.Equal("falco: falco.event", warn.EventName);
            Assert.Equal("42", warn.Attributes["proc.pid"]);

            Assert.True(FalcoRuleAdapter.TryDecodeFalcoJson("""{"priority":"Notice","rule":"Info Rule"}""", out var info));
            Assert.Equal("Information", info!.Severity);
        }
    }
}
