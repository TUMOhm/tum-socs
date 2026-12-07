// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace Tum.Siem.Infrastructure.Serialization;

/// <summary>
/// Drop-in for <see cref="JsonSerializer"/> that uses source-generated metadata instead of reflection (trim/AOT-safe).
/// The metadata is bound to the caller's own options, so naming policy, indentation, encoder, converters and case
/// rules stay exactly as before. A type missing from <see cref="SiemInfrastructureJsonContext"/> throws
/// <see cref="NotSupportedException"/> on first use.
/// </summary>
internal static class AotJson
{
    private static readonly ConditionalWeakTable<JsonSerializerOptions, JsonSerializerOptions> Bound = new();

    public static JsonTypeInfo<T> Info<T>(JsonSerializerOptions? options = null)
    {
        var bound = options == null
            ? SiemInfrastructureJsonContext.Default.Options
            : Bound.GetValue(options, o => new JsonSerializerOptions(o) { TypeInfoResolver = SiemInfrastructureJsonContext.Default });
        return (JsonTypeInfo<T>)bound.GetTypeInfo(typeof(T));
    }

    public static string Serialize<T>(T value, JsonSerializerOptions? options = null)
        => JsonSerializer.Serialize(value, Info<T>(options));

    public static byte[] SerializeToUtf8Bytes<T>(T value, JsonSerializerOptions? options = null)
        => JsonSerializer.SerializeToUtf8Bytes(value, Info<T>(options));

    public static T? Deserialize<T>(string json, JsonSerializerOptions? options = null)
        => JsonSerializer.Deserialize(json, Info<T>(options));

    public static T? Deserialize<T>(ReadOnlySpan<byte> utf8Json, JsonSerializerOptions? options = null)
        => JsonSerializer.Deserialize(utf8Json, Info<T>(options));
}
