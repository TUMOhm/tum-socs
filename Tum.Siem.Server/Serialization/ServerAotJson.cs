// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Server.Controllers;

namespace Tum.Siem.Server.Serialization;

/// <summary>
/// The server's counterpart of the infrastructure <c>AotJson</c>: source-generated metadata bound to the caller's own
/// options (trim/AOT-safe, same output). A type missing from <see cref="SiemServerJsonContext"/> throws on first use.
/// </summary>
internal static class ServerAotJson
{
    private static readonly ConditionalWeakTable<JsonSerializerOptions, JsonSerializerOptions> Bound = new();

    public static JsonTypeInfo<T> Info<T>(JsonSerializerOptions? options = null)
    {
        var bound = options == null
            ? SiemServerJsonContext.Default.Options
            : Bound.GetValue(options, o => new JsonSerializerOptions(o) { TypeInfoResolver = SiemServerJsonContext.Default });
        return (JsonTypeInfo<T>)bound.GetTypeInfo(typeof(T));
    }

    public static string Serialize<T>(T value, JsonSerializerOptions? options = null)
        => JsonSerializer.Serialize(value, Info<T>(options));

    public static T? Deserialize<T>(string json, JsonSerializerOptions? options = null)
        => JsonSerializer.Deserialize(json, Info<T>(options));

    public static ValueTask<T?> DeserializeAsync<T>(Stream utf8Json, JsonSerializerOptions? options = null, CancellationToken cancellationToken = default)
        => JsonSerializer.DeserializeAsync(utf8Json, Info<T>(options), cancellationToken);
}

/// <summary>Source-generated JSON metadata for the server's own payloads (see <see cref="ServerAotJson"/>).</summary>
[JsonSerializable(typeof(OAuth2TokenRequest))]
[JsonSerializable(typeof(OAuth2RevokeRequest))]
[JsonSerializable(typeof(SettingsController.PersistedSystemSettings))]
[JsonSerializable(typeof(ProblemDetails))]
[JsonSerializable(typeof(RegisterAiSuggestedRuleRequest))]
[JsonSerializable(typeof(SigmaEngineConfigExportDto))]
[JsonSerializable(typeof(TelemetryExportResponse))]
[JsonSerializable(typeof(DiagnosticsReport))]
[JsonSerializable(typeof(string))]   // ProblemDetails extension values (traceId)
internal sealed partial class SiemServerJsonContext : JsonSerializerContext
{
}
