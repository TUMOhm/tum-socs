// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Server.Controllers;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>
/// The JSON calls moved from reflection to source-generated metadata (TS-15, trim/AOT). Persisted stores and wire
/// payloads must not change: for every registered type, and every type reachable from it, the generated contract must
/// match the reflection one (property names, order, types, and whether each can be read and written).
/// </summary>
public sealed partial class SourceGeneratedJsonContractTests
{
    private static readonly string[] ProductionProjects =
    [
        "Tum.Siem.Domain",
        "Tum.Siem.Application",
        "Tum.Siem.Infrastructure",
        "Tum.Siem.Server"
    ];

    [System.Text.RegularExpressions.GeneratedRegex(@"JsonSerializer\.(Serialize|Deserialize)|\b(PostAsJsonAsync|PutAsJsonAsync|ReadFromJsonAsync|GetFromJsonAsync)\b")]
    private static partial System.Text.RegularExpressions.Regex ReflectionJsonCallPattern();

    public static TheoryData<string, string> Contexts() => new()
    {
        { typeof(AuthService).Assembly.GetName().Name!, "Tum.Siem.Infrastructure.Serialization.SiemInfrastructureJsonContext" },
        { typeof(SettingsController).Assembly.GetName().Name!, "Tum.Siem.Server.Serialization.SiemServerJsonContext" },
    };

    [Theory]
    [MemberData(nameof(Contexts))]
    public void Every_Source_Generated_Contract_Matches_The_Reflection_Contract(string assembly, string contextTypeName)
    {
        var contextType = Assembly.Load(assembly).GetType(contextTypeName, throwOnError: true)!;
        var context = (JsonSerializerContext)contextType.GetProperty("Default", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;
        var roots = contextType.GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => p.PropertyType.IsGenericType && p.PropertyType.GetGenericTypeDefinition() == typeof(JsonTypeInfo<>))
            .Select(p => p.PropertyType.GetGenericArguments()[0])
            .ToList();
        Assert.True(roots.Count > 3, $"{contextTypeName} exposes {roots.Count} types");

        var defaultLosses = new List<string>();
        foreach (var naming in new[] { null, JsonNamingPolicy.CamelCase })
        {
            var reflection = new JsonSerializerOptions { PropertyNamingPolicy = naming, TypeInfoResolver = new DefaultJsonTypeInfoResolver() };
            var generated = new JsonSerializerOptions { PropertyNamingPolicy = naming, TypeInfoResolver = context };
            var seen = new HashSet<Type>();
            var pending = new Queue<Type>(roots);
            while (pending.TryDequeue(out var type))
            {
                if (!seen.Add(type))
                {
                    continue;
                }

                var expected = reflection.GetTypeInfo(type);
                var actual = generated.GetTypeInfo(type);   // throws if a reachable type is not generated
                Assert.Equal(Describe(expected), Describe(actual));

                // Same values too: .NET 8 source generation sets an init-only property that the JSON omits to its CLR
                // default, not its initializer (dotnet/runtime#84484). An object read from "{}" must come out the same.
                if (expected.Kind == JsonTypeInfoKind.Object && !expected.Properties.Any(p => p.IsRequired))
                {
                    string viaReflection = FromEmpty(expected, expected, out var volatileKeys);
                    string viaGenerated = FromEmpty(actual, expected, out _, volatileKeys);
                    if (viaReflection != viaGenerated)
                    {
                        defaultLosses.Add($"{type.FullName}:\n  reflection {viaReflection}\n  generated  {viaGenerated}");
                    }
                }

                if (expected.Kind is JsonTypeInfoKind.Enumerable or JsonTypeInfoKind.Dictionary)
                {
                    foreach (var argument in CollectionArguments(type)) pending.Enqueue(argument);
                }

                foreach (var property in expected.Properties) pending.Enqueue(property.PropertyType);
            }
        }

        Assert.True(defaultLosses.Count == 0, "Omitted properties lose their initializers:\n" + string.Join("\n", defaultLosses.Distinct()));
    }

    /// <summary>
    /// Reads "{}" with <paramref name="reader"/> and writes it with <paramref name="writer"/>. Date/time values are reduced
    /// to whether they were set (a UtcNow initializer) or left at the default, so a clock that has not ticked between
    /// reads cannot hide anything. Other per-run initializers (NewGuid) never repeat, so reading twice finds them; they
    /// are left out.
    /// </summary>
    private static string FromEmpty(JsonTypeInfo reader, JsonTypeInfo writer, out HashSet<string> volatileKeys, HashSet<string>? skip = null)
    {
        var clockKeys = writer.Properties
            .Where(p => (Nullable.GetUnderlyingType(p.PropertyType) ?? p.PropertyType) is var t && (t == typeof(DateTime) || t == typeof(DateTimeOffset)))
            .Select(p => p.Name)
            .ToHashSet();

        System.Text.Json.Nodes.JsonObject Read()
        {
            var node = System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.Serialize(JsonSerializer.Deserialize("{}", reader), writer))!.AsObject();
            foreach (string key in clockKeys.Where(k => node[k] is not null))
            {
                node[key] = node[key]!.GetValue<string>().StartsWith("0001-01-01", StringComparison.Ordinal) ? "default" : "set";
            }

            return node;
        }

        var first = Read();
        var second = Read();
        volatileKeys = skip ?? first.Where(p => !System.Text.Json.Nodes.JsonNode.DeepEquals(p.Value, second[p.Key])).Select(p => p.Key).ToHashSet();
        foreach (string key in volatileKeys) first.Remove(key);
        return first.ToJsonString();
    }

    /// <summary>Element type, or key and value types, of a collection (.NET 8 JsonTypeInfo does not expose them).</summary>
    private static Type[] CollectionArguments(Type type)
    {
        if (type.IsArray)
        {
            return new[] { type.GetElementType()! };
        }

        var shapes = new[] { typeof(IDictionary<,>), typeof(IReadOnlyDictionary<,>), typeof(IEnumerable<>) };
        var all = type.IsInterface ? type.GetInterfaces().Append(type) : type.GetInterfaces();
        foreach (var shape in shapes)
        {
            var match = all.FirstOrDefault(i => i.IsGenericType && i.GetGenericTypeDefinition() == shape);
            if (match != null)
            {
                return match.GetGenericArguments();   // [element] or [key, value]
            }
        }

        return Type.EmptyTypes;
    }

    /// <summary>
    /// Reflection-based JSON (serializer calls and the HttpClient JSON extensions without a JsonTypeInfo) fails under
    /// trimming and Native AOT. Production code goes through AotJson / ServerAotJson or passes generated metadata.
    /// </summary>
    [Fact]
    public void Production_Code_Makes_No_Reflection_Based_Json_Calls()
    {
        var call = ReflectionJsonCallPattern();
        string root = RepoRoot();
        var offenders = ProductionProjects
            .SelectMany(project => System.IO.Directory.EnumerateFiles(System.IO.Path.Combine(root, project), "*.cs", System.IO.SearchOption.AllDirectories))
            .Where(f => !f.Contains($"{System.IO.Path.DirectorySeparatorChar}obj{System.IO.Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                        && !System.IO.Path.GetFileName(f).EndsWith("AotJson.cs", StringComparison.Ordinal))
            .SelectMany(f => System.IO.File.ReadLines(f).Select((line, i) => (f, i, line)))
            .Where(x => call.IsMatch(x.line) && !x.line.Contains("Info<", StringComparison.Ordinal) && !x.line.Contains("TypeInfo", StringComparison.Ordinal))
            .Select(x => $"{System.IO.Path.GetRelativePath(root, x.f)}:{x.i + 1}: {x.line.Trim()}")
            .ToList();

        Assert.True(offenders.Count == 0, string.Join(Environment.NewLine, offenders));
    }

    private static string RepoRoot()
    {
        for (var dir = new System.IO.DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            if (System.IO.File.Exists(System.IO.Path.Combine(dir.FullName, "Tum.Socs.sln")))
            {
                return dir.FullName;
            }
        }

        throw new System.IO.DirectoryNotFoundException("Tum.Socs.sln");
    }

    private static string Describe(JsonTypeInfo info)
        => $"{info.Type}: {info.Kind} [" + string.Join(", ", info.Properties.Select(p =>
            $"{p.Name}:{p.PropertyType.Name}{(p.Get != null ? " get" : "")}{(p.Set != null ? " set" : "")}{(p.IsRequired ? " required" : "")}")) + "]";
}
