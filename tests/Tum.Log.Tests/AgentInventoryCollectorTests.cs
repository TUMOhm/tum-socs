// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class AgentInventoryCollectorTests
{
    [Fact]
    public void SystemInventoryCollector_Should_Collect_Authentic_Process_Port_And_Nic_Data()
    {
        AgentInventoryReportPayload report = SystemInventoryCollector.Collect();

        Assert.False(string.IsNullOrWhiteSpace(report.Hostname));
        Assert.False(string.IsNullOrWhiteSpace(report.OsDescription));
        Assert.False(string.IsNullOrWhiteSpace(report.Architecture));
        Assert.NotEmpty(report.Processes);
        Assert.Contains(report.Processes, p => p.Pid == Environment.ProcessId);
        Assert.NotNull(report.ListeningPorts);
        Assert.NotNull(report.NetworkInterfaces);
    }

    [Fact]
    public void Dpkg_And_Apk_Parsers_Should_Extract_Authentic_Installed_Packages()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"agent_pkg_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            string dpkgPath = Path.Combine(dir, "dpkg_status");
            File.WriteAllText(dpkgPath, """
                Package: openssl
                Status: install ok installed
                Architecture: amd64
                Version: 3.0.11-1~deb12u2

                Package: removed-pkg
                Status: deinstall ok config-files
                Architecture: amd64
                Version: 1.0.0

                Package: curl
                Status: install ok installed
                Architecture: amd64
                Version: 7.88.1-10+deb12u5
                """);

            var debianPkgs = SystemInventoryCollector.ParseDpkgStatusFile(dpkgPath);
            Assert.Equal(2, debianPkgs.Count);
            Assert.Equal("Debian", debianPkgs[0].Ecosystem);
            Assert.Equal("openssl", debianPkgs[0].Name);
            Assert.Equal("3.0.11-1~deb12u2", debianPkgs[0].Version);
            Assert.DoesNotContain(debianPkgs, p => p.Name == "removed-pkg");

            string apkPath = Path.Combine(dir, "apk_installed");
            File.WriteAllText(apkPath, """
                P:musl
                V:1.2.4-r2
                A:x86_64

                P:busybox
                V:1.36.1-r15
                A:x86_64
                """);

            var alpinePkgs = SystemInventoryCollector.ParseApkInstalledFile(apkPath);
            Assert.Equal(2, alpinePkgs.Count);
            Assert.Equal("Alpine", alpinePkgs[0].Ecosystem);
            Assert.Equal("musl", alpinePkgs[0].Name);
            Assert.Equal("1.2.4-r2", alpinePkgs[0].Version);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void FileIntegrityMonitor_Should_Expose_Current_Baseline_Snapshot()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"agent_fim_snap_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            string filePath = Path.Combine(dir, "sshd_config");
            File.WriteAllText(filePath, "PermitRootLogin no\n");

            using var fim = new FileIntegrityMonitor([dir]);
            int indexed = fim.BuildBaseline();
            Assert.Equal(1, indexed);

            var snapshot = fim.GetCurrentBaselineSnapshot();
            Assert.Single(snapshot);
            Assert.Equal(Path.GetFullPath(filePath), snapshot[0].FilePath);
            Assert.Equal(64, snapshot[0].Sha256Hex.Length);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
