// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    /// <summary>The agent watches web upload directories by default, so the webshell-drop rule has events to see.</summary>
    public class WebUploadFimPolicyTests : IDisposable
    {
        private readonly string _root = Path.Combine(Path.GetTempPath(), "webroot_" + Guid.NewGuid().ToString("N"));

        public WebUploadFimPolicyTests()
        {
            Directory.CreateDirectory(Path.Combine(_root, "blog", "wp-content", "uploads", "2026", "12"));
            Directory.CreateDirectory(Path.Combine(_root, "shop", "public", "media"));
            Directory.CreateDirectory(Path.Combine(_root, "shop", "src", "Controllers"));          // not an upload dir
            Directory.CreateDirectory(Path.Combine(_root, "a", "b", "c", "d", "e", "uploads"));    // beyond MaxDepth
        }

        public void Dispose()
        {
            try { Directory.Delete(_root, true); } catch { }
            GC.SuppressFinalize(this);
        }

        [Fact]
        public void Upload_Directories_Under_A_Web_Root_Are_Found_Within_The_Depth_Limit()
        {
            var found = WebUploadFimPolicy.Discover(new[] { _root });

            Assert.Equal(
                new[] { Path.Combine(_root, "blog", "wp-content", "uploads"), Path.Combine(_root, "shop", "public", "media") }.OrderBy(p => p),
                found.OrderBy(p => p));
        }

        [Fact]
        public void The_Policy_Adds_Them_To_The_Fim_Paths_Once_And_Can_Be_Turned_Off()
        {
            string uploads = Path.Combine(_root, "blog", "wp-content", "uploads");
            var options = new AgentOptions { FimPaths = { uploads }, FimWebRoots = { _root } };
            AgentOptions.ApplyWebUploadPolicy(options);
            Assert.Equal(2, options.FimPaths.Count);   // uploads was already listed; media is added
            Assert.Contains(Path.Combine(_root, "shop", "public", "media"), options.FimPaths);

            var off = new AgentOptions { FimWebUploadDefaults = false, FimWebRoots = { _root } };
            AgentOptions.ApplyWebUploadPolicy(off);
            Assert.Empty(off.FimPaths);
        }

        [Fact]
        public void Missing_Web_Roots_Add_Nothing()
        {
            Assert.Empty(WebUploadFimPolicy.Discover(new[] { Path.Combine(_root, "does-not-exist") }));
        }

        [Fact]
        public void A_Php_File_Dropped_In_A_Watched_Upload_Directory_Fires_The_Webshell_Rule()
        {
            var options = new AgentOptions { FimWebRoots = { _root } };
            AgentOptions.ApplyWebUploadPolicy(options);
            using var fim = new FileIntegrityMonitor(options.FimPaths, AgentOptions.DefaultMaxFimFileSizeBytes, 0, includeSubdirectories: true);
            fim.BuildBaseline();

            string shell = Path.Combine(_root, "blog", "wp-content", "uploads", "2026", "12", "avatar.php.jpg");
            File.WriteAllText(shell, "synthetic test file");   // the rule matches the path; real webshell text trips local AV
            string image = Path.Combine(_root, "shop", "public", "media", "banner.png");
            File.WriteAllText(image, "png");

            var changes = fim.ScanForChanges();
            var created = changes.Where(c => c.ChangeType == FimChangeType.Created).ToList();
            Assert.Equal(2, created.Count);

            var engine = new SigmaRuleEngine();
            engine.RegisterRule(SigmaRuleParser.ParseYaml(File.ReadAllText(FindRepoFile(Path.Combine("rules", "web_post_exploit", "php_webroot_webshell_drop.yml")))));
            bool Fires(FimChangeEvent c) => engine.Evaluate(new TumLogEntry { EventName = c.ToAgentEvent().EventName, RequestPath = c.FilePath }).Count > 0;

            Assert.True(Fires(created.Single(c => c.FilePath.EndsWith("avatar.php.jpg", StringComparison.Ordinal))));
            Assert.False(Fires(created.Single(c => c.FilePath.EndsWith("banner.png", StringComparison.Ordinal))));   // benign upload
        }

        private static string FindRepoFile(string relative)
        {
            for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
            {
                string candidate = Path.Combine(dir.FullName, relative);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }

            throw new FileNotFoundException(relative);
        }
    }
}
