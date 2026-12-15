using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Tum.MlCascadeBench.Dataset;

public sealed record EvaluationSample(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("category")] string Category,
    [property: JsonPropertyName("is_malicious")] bool IsMalicious,
    [property: JsonPropertyName("attack_family")] string AttackFamily,
    [property: JsonPropertyName("obfuscated")] bool Obfuscated,
    [property: JsonPropertyName("payload")] string Payload,
    [property: JsonPropertyName("request_path")] string RequestPath);

[JsonSerializable(typeof(EvaluationSample))]
internal sealed partial class DatasetJsonContext : JsonSerializerContext;

public static class EvaluationDataset
{
    public static (IReadOnlyList<EvaluationSample> Samples, string Sha256) LoadAndVerify(string datasetDir)
    {
        string jsonlPath = Path.Combine(datasetDir, "samples.jsonl");
        string manifestPath = Path.Combine(datasetDir, "manifest.sha256");

        if (!File.Exists(jsonlPath))
        {
            throw new FileNotFoundException($"Dataset file not found: {jsonlPath}");
        }

        byte[] bytes = File.ReadAllBytes(jsonlPath);
        string actualSha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

        if (File.Exists(manifestPath))
        {
            string expectedLine = File.ReadAllText(manifestPath, Encoding.UTF8).Trim();
            string expectedSha256 = expectedLine.Split(' ', StringSplitOptions.RemoveEmptyEntries)[0].ToLowerInvariant();
            if (!string.Equals(actualSha256, expectedSha256, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"Dataset SHA-256 mismatch: expected {expectedSha256}, actual {actualSha256}");
            }
        }

        var samples = new List<EvaluationSample>(256);
        using var reader = new StreamReader(new MemoryStream(bytes), Encoding.UTF8);
        while (reader.ReadLine() is { } line)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            EvaluationSample? sample = JsonSerializer.Deserialize(line, DatasetJsonContext.Default.EvaluationSample);
            if (sample is not null)
            {
                samples.Add(sample);
            }
        }

        return (samples, actualSha256);
    }
}
