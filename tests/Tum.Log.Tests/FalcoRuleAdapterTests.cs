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
            Assert.False(FalcoRuleAdapter.Matches(rule, new FalcoSyscallEvent("execve", "cat", "/etc/shadow")));
        }
    }
}
