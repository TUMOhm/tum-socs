using System;
using System.IO;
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

            // Partial match on "all of them" rule should not trigger
            Assert.Empty(scanner.ScanBytes("C:\\temp\\partial.bat", Encoding.UTF8.GetBytes("powershell -NoProfile")));
        }

        [Fact]
        public void ScanFile_And_InvalidInputs_AreHandledSafely()
        {
            var emptyScanner = new YaraFimScanner();
            Assert.Equal(0, emptyScanner.LoadRules("   "));
            Assert.Empty(emptyScanner.ScanBytes("a.bin", new byte[] { 1, 2, 3 }));

            // Rule with only invalid odd-length hex should be skipped
            int loaded = emptyScanner.LoadRules("""
            rule EmptyOrInvalidHex {
                strings:
                    $bad = { 4D 5 }
                condition:
                    any of them
            }
            rule HexDropper {
                strings:
                    $mz = { 4D 5A 90 00 }
                condition:
                    any of them
            }
            """);
            Assert.Equal(1, loaded);
            Assert.Empty(emptyScanner.ScanBytes("empty.bin", ReadOnlySpan<byte>.Empty));
            Assert.Empty(emptyScanner.ScanFile(""));
            Assert.Empty(emptyScanner.ScanFile(Path.Combine(Path.GetTempPath(), $"missing_{Guid.NewGuid():N}.bin")));

            string tempFile = Path.Combine(Path.GetTempPath(), $"yara_fim_{Guid.NewGuid():N}.bin");
            try
            {
                File.WriteAllBytes(tempFile, new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x03 });
                Assert.Empty(emptyScanner.ScanFile(tempFile, maxScanBytes: 2));

                var fileHits = emptyScanner.ScanFile(tempFile);
                var hit = Assert.Single(fileHits);
                Assert.Equal("HexDropper", hit.RuleName);
                Assert.Equal(tempFile, hit.FilePath);
                Assert.Equal(64, hit.FileSha256.Length);
            }
            finally
            {
                if (File.Exists(tempFile))
                    File.Delete(tempFile);
            }
        }
    }
}
