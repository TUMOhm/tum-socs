// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// Canonical endpoint agent filesystem layout and service/task names shared by the
/// one-liner installers (<see cref="AgentFleetService"/>) and the deploy wizard
/// (<see cref="EndpointDepthService"/>). Rollback and re-enrollment depend on these paths.
/// </summary>
public static class AgentInstallLayout
{
    public const string ConfigFileName = "appsettings.json";

    // Linux (canonical systemd layout)
    public const string LinuxBinDir = "/usr/local/bin";
    public const string LinuxBinaryName = "Tum.Siem.Agent";
    public const string LinuxBinaryPath = LinuxBinDir + "/" + LinuxBinaryName;
    public const string LinuxConfigDir = "/etc/tum-siem-agent";
    public const string LinuxConfigPath = LinuxConfigDir + "/" + ConfigFileName;
    public const string LinuxServiceName = "tum-siem-agent";
    public const string LinuxServiceUnitFileName = LinuxServiceName + ".service";
    public const string LinuxServicePath = "/etc/systemd/system/" + LinuxServiceUnitFileName;

    // Windows (canonical Program Files / ProgramData / Scheduled Task layout)
    public const string WindowsBinDir = @"C:\Program Files\TumSiemAgent";
    public const string WindowsBinaryName = "Tum.Siem.Agent.exe";
    public const string WindowsBinaryPath = WindowsBinDir + @"\" + WindowsBinaryName;
    public const string WindowsProcessName = "Tum.Siem.Agent";
    public const string WindowsConfigDir = @"C:\ProgramData\TumSiemAgent";
    public const string WindowsConfigPath = WindowsConfigDir + @"\" + ConfigFileName;
    public const string WindowsTaskName = "TumSiemAgent";

    // macOS (shares canonical Unix binary/config layout; manual launch)
    public const string MacOsBinDir = LinuxBinDir;
    public const string MacOsBinaryName = LinuxBinaryName;
    public const string MacOsBinaryPath = LinuxBinaryPath;
    public const string MacOsConfigDir = LinuxConfigDir;
    public const string MacOsConfigPath = LinuxConfigPath;
    public const string MacOsLogPath = "/var/log/tum-siem-agent.log";

    public static string BinaryNameForOs(string os) =>
        string.Equals(os, "windows", StringComparison.OrdinalIgnoreCase)
            ? WindowsBinaryName
            : LinuxBinaryName;
}
