// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Extensions.Configuration;
using Tum.Siem.Server.Extensions;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>TUM_REQUIRE_TLS=true fails closed unless every listening URL is https://.</summary>
public sealed class TlsBoundaryTests : IDisposable
{
    private static readonly string[] ValidHttpsUrls = ["https://+:5443"];
    private readonly string _cert = Path.Combine(Path.GetTempPath(), $"tls_boundary_{Guid.NewGuid():N}.pfx");

    public TlsBoundaryTests() => File.WriteAllText(_cert, "placeholder");   // existence is what the start-up check verifies

    public void Dispose() => File.Delete(_cert);

    private static IReadOnlyList<string> Urls(Dictionary<string, string?> settings)
        => TlsBoundary.ListeningUrls(new ConfigurationBuilder().AddInMemoryCollection(settings).Build());

    [Theory]
    [InlineData("http://+:5200;https://+:5443")]
    [InlineData("https://+:5443; http://localhost:5200")]
    [InlineData("http://+:5200")]
    public void Mixed_Or_Plaintext_Urls_Fail_Closed(string urls)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => TlsBoundary.Validate(Urls(new() { ["urls"] = urls }), _cert, null));
        Assert.Contains("http://", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_Plaintext_Kestrel_Endpoint_Fails_Even_With_Https_Urls()
    {
        var urls = Urls(new()
        {
            ["urls"] = "https://+:5443",
            ["Kestrel:Endpoints:Api:Url"] = "https://+:5444",
            ["Kestrel:Endpoints:Legacy:Url"] = "http://+:8080"
        });

        Assert.Equal(3, urls.Count);
        var ex = Assert.Throws<InvalidOperationException>(() => TlsBoundary.Validate(urls, _cert, null));
        Assert.Contains("http://+:8080", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Https_Only_With_A_Certificate_Passes_And_No_Binding_Fails()
    {
        TlsBoundary.Validate(Urls(new() { ["urls"] = "https://+:5443;https://localhost:5444" }), _cert, null);

        Assert.Throws<InvalidOperationException>(() => TlsBoundary.Validate(Array.Empty<string>(), _cert, null));
        Assert.Throws<InvalidOperationException>(() => TlsBoundary.Validate(ValidHttpsUrls, _cert + ".missing", null));
    }
}
