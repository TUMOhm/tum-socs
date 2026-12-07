// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using Tum.Siem.Domain.Entities.Endpoint;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// Finds local AI runtimes (LLM inference daemons, AI agent builders, MCP servers) in an agent inventory report.
/// A runtime process alone is "discovered" (Low); one whose default port is bound beyond loopback is "exposed" (High):
/// local inference and MCP endpoints usually have no authentication. A distinctive AI port listening beyond loopback
/// without a matching process name (renamed binary, container) is reported as a Medium port-only finding.
/// ponytail: name/port fingerprints from the existing inventory (no pid-to-port mapping, no cmdline); binary hashes
/// or cmdline collection on the agent are the upgrade path.
/// </summary>
internal static class AiShadowItDetector
{
    private sealed record Signature(string Runtime, string[] ProcessNames, int[] Ports, bool DistinctivePort);

    private static readonly Signature[] Signatures =
    [
        new("Ollama", ["ollama", "ollama_llama_server"], [11434], DistinctivePort: true),
        new("vLLM", ["vllm"], [8000], DistinctivePort: false),
        new("llama.cpp server", ["llama-server", "llama_server", "llamafile"], [8080], DistinctivePort: false),
        new("LM Studio", ["lm studio", "lmstudio", "lms"], [1234], DistinctivePort: true),
        new("LocalAI", ["local-ai", "localai"], [8080], DistinctivePort: false),
        new("text-generation-webui", ["text-generation-webui", "oobabooga"], [7860], DistinctivePort: false),
        new("Open WebUI", ["open-webui"], [3000, 8080], DistinctivePort: false),
        new("Langflow", ["langflow"], [7860], DistinctivePort: false),
        new("MCP server", ["mcp-server", "mcp_server", "mcp-proxy"], [], DistinctivePort: false),
    ];

    public static IReadOnlyList<AiShadowItFindingDto> Detect(AgentInventorySnapshotDto inventory)
    {
        // Stable order, so the representative address of a runtime on several interfaces does not depend on report order.
        var exposedPorts = inventory.ListeningPorts
            .Where(p => !IsLoopback(p.LocalAddress))
            .OrderBy(p => p.LocalAddress, StringComparer.Ordinal)
            .ThenBy(p => p.LocalPort)
            .ToList();
        var findings = new List<AiShadowItFindingDto>();

        foreach (var sig in Signatures)
        {
            var processes = inventory.Processes.Where(p => Matches(p.Name, sig)).ToList();
            var exposed = exposedPorts.FirstOrDefault(p => sig.Ports.Contains(p.LocalPort));

            if (processes.Count > 0)
            {
                bool isExposed = exposed != null;
                findings.Add(new AiShadowItFindingDto
                {
                    AgentId = inventory.AgentId,
                    Hostname = inventory.Hostname,
                    Runtime = sig.Runtime,
                    Severity = isExposed ? "High" : "Low",
                    Exposed = isExposed,
                    ListenAddress = isExposed ? $"{exposed!.LocalAddress}:{exposed.LocalPort}" : null,
                    Evidence = isExposed
                        ? $"process '{processes[0].Name}' (pid {processes[0].Pid}) running and its default port {exposed!.LocalPort} listening on {exposed.LocalAddress} (candidate: the agent does not report which process owns a port)"
                        : $"process '{processes[0].Name}' (pid {processes[0].Pid}); no default port bound beyond loopback"
                });
            }
            else if (sig.DistinctivePort && exposed != null)
            {
                findings.Add(new AiShadowItFindingDto
                {
                    AgentId = inventory.AgentId,
                    Hostname = inventory.Hostname,
                    Runtime = sig.Runtime,
                    Severity = "Medium",
                    Exposed = true,
                    ListenAddress = $"{exposed.LocalAddress}:{exposed.LocalPort}",
                    Evidence = $"port {exposed.LocalPort} (default for {sig.Runtime}) listening on {exposed.LocalAddress} without a matching process name"
                });
            }
        }

        return findings;
    }

    private static bool Matches(string processName, Signature sig)
    {
        string name = processName.Trim();
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            name = name[..^4];
        }

        return sig.ProcessNames.Any(n => string.Equals(name, n, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Loopback only (127.0.0.0/8, ::1, localhost). Wildcard (0.0.0.0, ::, *) and real addresses are exposed.</summary>
    private static bool IsLoopback(string? address)
    {
        if (string.IsNullOrWhiteSpace(address))
        {
            return false;
        }

        string a = address.Trim().Trim('[', ']');
        if (string.Equals(a, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(a, out var ip) && IPAddress.IsLoopback(ip);
    }
}
