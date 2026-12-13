using System.Text;
using Tum.Siem.Agent.Security;
using Xunit;

namespace Tum.Log.Tests
{
    public class YaraFimScannerTests
    {
        [Fact]
        public void ScanBytes_MatchesAsciiAndHexRules_WithAnyAndAllConditions()
        {
            var scanner = new YaraFimScanner();
            string yara = """
            rule SuspiciousWebshell {
                strings:
                    $a = "eval(base64_decode("
                    $b = { 4D 5A 90 00 }
                condition:
                    any of them
            }
            rule StrictDropper {
                strings:
                    $x = "powershell"
                    $y = "-EncodedCommand"
                condition:
                    all of them
            }
            """;

            int loaded = scanner.LoadRules(yara);
            Assert.Equal(2, loaded);

            byte[] payload1 = Encoding.UTF8.GetBytes("<?php eval(base64_decode('abc')); ?>");
            var hits1 = scanner.ScanBytes("/var/www/shell.php", payload1);
            Assert.Single(hits1);
            Assert.Equal("SuspiciousWebshell", hits1[0].RuleName);

            byte[] payload2 = Encoding.UTF8.GetBytes("powershell -NoProfile -EncodedCommand ZQBjAGgAbwA=");
            var hits2 = scanner.ScanBytes("C:\\temp\\run.bat", payload2);
            Assert.Single(hits2);
            Assert.Equal("StrictDropper", hits2[0].RuleName);
            Assert.Equal(2, hits2[0].MatchedStrings.Count);
        }
    }
}
