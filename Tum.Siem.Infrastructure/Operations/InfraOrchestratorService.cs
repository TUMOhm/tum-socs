// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Text;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Infrastructure.Operations;

public sealed class InfraOrchestratorService : IInfraOrchestratorService
{
    private static readonly HashSet<string> AllowlistedDiagnostics = new(StringComparer.OrdinalIgnoreCase)
    {
        "uptime",
        "disk-usage",
        "network-stats",
        "process-info"
    };

    private readonly AwsEc2FleetProvisioner? _ec2;

    /// <param name="ec2">Null when Siem:Infra:AwsEc2 is off: EC2 requests then fail closed without touching AWS.</param>
    public InfraOrchestratorService(AwsEc2FleetProvisioner? ec2 = null)
    {
        _ec2 = ec2;
    }

    public Task<CloudScaleResult> ScaleAsync(CloudScaleRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        switch (request.Provider)
        {
            case CloudProviderType.Kubernetes:
            {
                string? kubeconfig = Environment.GetEnvironmentVariable("KUBECONFIG");
                bool inCluster = File.Exists("/var/run/secrets/kubernetes.io/serviceaccount/token");
                if (string.IsNullOrWhiteSpace(kubeconfig) && !inCluster)
                {
                    return Task.FromResult(new CloudScaleResult
                    {
                        Success = false,
                        Provider = CloudProviderType.Kubernetes,
                        TargetName = $"{request.Namespace}/{request.TargetDeploymentName}",
                        PreviousReplicas = 0,
                        CurrentReplicas = 0,
                        Message = "Kubernetes cluster connection unconfigured. Set KUBECONFIG or deploy with in-cluster service account to scale workloads.",
                        ProviderAttribution = "[OFFLINE_UNCONFIGURED_KUBERNETES]"
                    });
                }

                return Task.FromResult(new CloudScaleResult
                {
                    Success = false,
                    Provider = CloudProviderType.Kubernetes,
                    TargetName = $"{request.Namespace}/{request.TargetDeploymentName}",
                    PreviousReplicas = 0,
                    CurrentReplicas = 0,
                    Message = "Kubernetes configuration detected, but Kubernetes API client integration is not implemented in this build. No workload scaling was executed.",
                    ProviderAttribution = "[UNIMPLEMENTED_KUBERNETES_CLIENT]"
                });
            }

            case CloudProviderType.AwsEc2 when _ec2 != null:
                return ScaleEc2Async(request, cancellationToken);

            case CloudProviderType.AwsEc2:
            {
                return Task.FromResult(new CloudScaleResult
                {
                    Success = false,
                    Provider = CloudProviderType.AwsEc2,
                    TargetName = request.TargetDeploymentName,
                    PreviousReplicas = 0,
                    CurrentReplicas = 0,
                    Message = "AWS EC2 provisioning is not configured (Siem:Infra:AwsEc2:Enabled with ImageId or LaunchTemplateId). No cloud mutation was executed.",
                    ProviderAttribution = "[OFFLINE_UNCONFIGURED_AWS_EC2]"
                });
            }

            default:
            {
                return Task.FromResult(new CloudScaleResult
                {
                    Success = false,
                    Provider = request.Provider,
                    TargetName = request.TargetDeploymentName,
                    PreviousReplicas = 0,
                    CurrentReplicas = 0,
                    Message = $"Cloud scaling for provider '{request.Provider}' is unconfigured or unsupported.",
                    ProviderAttribution = "[UNSUPPORTED_PROVIDER]"
                });
            }
        }
    }

    private async Task<CloudScaleResult> ScaleEc2Async(CloudScaleRequest request, CancellationToken cancellationToken)
    {
        try
        {
            return await _ec2!.ScaleAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (Amazon.Runtime.AmazonServiceException ex)
        {
            // AWS said no (permissions, quota, bad AMI): report it; part of a launch may still have happened.
            return new CloudScaleResult
            {
                Success = false,
                Provider = CloudProviderType.AwsEc2,
                TargetName = request.TargetDeploymentName,
                Message = $"AWS EC2 rejected the request: {ex.ErrorCode} {ex.Message}",
                ProviderAttribution = "[AWS_EC2_ERROR]"
            };
        }
        catch (Exception ex) when (ex is Amazon.Runtime.AmazonClientException or HttpRequestException or IOException
            || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            // EC2 never answered (DNS, refused connection, SDK timeout). The caller's own cancellation still propagates.
            return new CloudScaleResult
            {
                Success = false,
                Provider = CloudProviderType.AwsEc2,
                TargetName = request.TargetDeploymentName,
                Message = $"AWS EC2 could not be reached: {ex.GetType().Name}: {ex.Message}",
                ProviderAttribution = "[AWS_EC2_ERROR]"
            };
        }
    }

    public Task<HostCommandResult> ExecuteHostCommandAsync(HostCommandRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        var sw = Stopwatch.StartNew();

        if (string.IsNullOrWhiteSpace(request.Command))
        {
            sw.Stop();
            return Task.FromResult(new HostCommandResult
            {
                Success = false,
                NodeId = request.NodeId,
                ExitCode = -1,
                StandardError = "COMMAND_NOT_ALLOWLISTED: Command cannot be null or empty.",
                ExecutionDurationMs = sw.Elapsed.TotalMilliseconds
            });
        }

        string action = request.Command.Trim();
        if (!AllowlistedDiagnostics.Contains(action))
        {
            sw.Stop();
            return Task.FromResult(new HostCommandResult
            {
                Success = false,
                NodeId = request.NodeId,
                ExitCode = -1,
                StandardError = $"COMMAND_NOT_ALLOWLISTED: Action '{action}' is not in the permitted diagnostic allowlist ({string.Join(", ", AllowlistedDiagnostics)}).",
                ExecutionDurationMs = sw.Elapsed.TotalMilliseconds
            });
        }

        try
        {
            string output = action.ToLowerInvariant() switch
            {
                "uptime" => FormatUptime(),
                "disk-usage" => FormatDiskUsage(),
                "network-stats" => FormatNetworkStats(),
                "process-info" => FormatProcessInfo(),
                _ => throw new InvalidOperationException("Unsupported allowlisted action.")
            };

            sw.Stop();
            return Task.FromResult(new HostCommandResult
            {
                Success = true,
                NodeId = request.NodeId,
                ExitCode = 0,
                StandardOutput = output,
                StandardError = string.Empty,
                ExecutionDurationMs = sw.Elapsed.TotalMilliseconds
            });
        }
        catch (Exception ex)
        {
            sw.Stop();
            return Task.FromResult(new HostCommandResult
            {
                Success = false,
                NodeId = request.NodeId,
                ExitCode = -1,
                StandardError = $"Diagnostic execution failed: {ex.Message}",
                ExecutionDurationMs = sw.Elapsed.TotalMilliseconds
            });
        }
    }

    private static string FormatUptime()
    {
        var uptime = TimeSpan.FromMilliseconds(Environment.TickCount64);
        return $"host={Environment.MachineName}; os={Environment.OSVersion}; uptime={uptime:c}; utc={DateTimeOffset.UtcNow:O}";
    }

    private static string FormatDiskUsage()
    {
        var sb = new StringBuilder();
        foreach (var drive in DriveInfo.GetDrives())
        {
            if (drive.IsReady && (drive.DriveType == DriveType.Fixed || drive.DriveType == DriveType.Network))
            {
                sb.AppendLine($"{drive.Name} total={drive.TotalSize} free={drive.AvailableFreeSpace}");
            }
        }
        return sb.Length > 0 ? sb.ToString().TrimEnd() : "No ready fixed/network drives detected.";
    }

    private static string FormatNetworkStats()
    {
        var sb = new StringBuilder();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus == OperationalStatus.Up && ni.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            {
                var stats = ni.GetIPv4Statistics();
                sb.AppendLine($"{ni.Name} ({ni.NetworkInterfaceType}) rxBytes={stats.BytesReceived} txBytes={stats.BytesSent}");
            }
        }

        var ipProps = IPGlobalProperties.GetIPGlobalProperties();
        int listeners = ipProps.GetActiveTcpListeners().Length;
        int connections = ipProps.GetActiveTcpConnections().Length;
        sb.Append($"tcpConnections={connections} tcpListeners={listeners}");
        return sb.ToString();
    }

    private static string FormatProcessInfo()
    {
        using var proc = Process.GetCurrentProcess();
        return $"pid={proc.Id}; process={proc.ProcessName}; cores={Environment.ProcessorCount}; workingSetBytes={proc.WorkingSet64}; threads={proc.Threads.Count}";
    }
}
