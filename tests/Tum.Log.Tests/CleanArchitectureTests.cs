// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Reflection;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Server.Authentication;
using Xunit;
using Tum.Siem.Infrastructure;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Automated Clean Architecture boundary guardrails for TUM-OpenSIEM.
/// Fails the test suite immediately if any layer violates dependency direction
/// or reintroduces flat legacy directories under Tum.Siem.Server.
/// </summary>
public sealed class CleanArchitectureTests
{
    private static readonly Assembly DomainAssembly = typeof(SiemPermissions).Assembly;
    private static readonly Assembly ApplicationAssembly = typeof(IAuthService).Assembly;
    private static readonly Assembly InfrastructureAssembly = typeof(AuthService).Assembly;
    private static readonly Assembly ServerAssembly = typeof(BearerTokenAuthenticationHandler).Assembly;

    private static string FindRepoRoot()
    {
        string? dir = AppContext.BaseDirectory;
        for (int i = 0; i < 8 && dir != null; i++)
        {
            if (File.Exists(Path.Combine(dir, "Tum.Socs.sln")))
            {
                return dir;
            }
            dir = Directory.GetParent(dir)?.FullName;
        }

        throw new InvalidOperationException("Could not locate repository root containing Tum.Socs.sln.");
    }

    [Fact]
    public void Domain_Should_Not_Depend_On_Outer_Layers_Or_Infrastructure_Packages()
    {
        var referencedNames = DomainAssembly.GetReferencedAssemblies()
            .Select(a => a.Name ?? string.Empty)
            .ToArray();

        string[] forbiddenPrefixes =
        [
            "Tum.Siem.Application",
            "Tum.Siem.Infrastructure",
            "Tum.Siem.Server",
            "Microsoft.AspNetCore",
            "Npgsql",
            "System.Net.Http",
            "System.IdentityModel.Tokens.Jwt",
            "Microsoft.Extensions.DependencyInjection"
        ];

        foreach (string prefix in forbiddenPrefixes)
        {
            Assert.DoesNotContain(
                referencedNames,
                name => name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
        }

        var forbiddenTypes = DomainAssembly.GetTypes()
            .Where(t => (t.Namespace ?? string.Empty).Contains(".Controllers", StringComparison.Ordinal) ||
                        (t.Namespace ?? string.Empty).Contains(".Middleware", StringComparison.Ordinal) ||
                        (t.Namespace ?? string.Empty).Contains(".Services", StringComparison.Ordinal))
            .ToList();
        Assert.Empty(forbiddenTypes);
    }

    [Fact]
    public void Application_Should_Depend_Only_On_Domain_And_TumLog_And_Expose_Interfaces_In_Ports()
    {
        var referencedNames = ApplicationAssembly.GetReferencedAssemblies()
            .Select(a => a.Name ?? string.Empty)
            .ToArray();

        Assert.Contains(referencedNames, n => string.Equals(n, "Tum.Siem.Domain", StringComparison.OrdinalIgnoreCase));

        string[] forbiddenPrefixes =
        [
            "Tum.Siem.Infrastructure",
            "Tum.Siem.Server",
            "Microsoft.AspNetCore",
            "Npgsql",
            "System.Net.Http",
            "System.IdentityModel.Tokens.Jwt",
            "Microsoft.Extensions.DependencyInjection"
        ];

        foreach (string prefix in forbiddenPrefixes)
        {
            Assert.DoesNotContain(
                referencedNames,
                name => name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
        }

        var nonInterfacePorts = ApplicationAssembly.GetTypes()
            .Where(t => t.IsPublic &&
                        (t.Namespace ?? string.Empty).StartsWith("Tum.Siem.Application.Ports", StringComparison.Ordinal) &&
                        !t.IsInterface)
            .ToList();
        Assert.Empty(nonInterfacePorts);
    }

    [Fact]
    public void Infrastructure_Should_Not_Depend_On_Presentation_Or_AspNetCore()
    {
        var referencedNames = InfrastructureAssembly.GetReferencedAssemblies()
            .Select(a => a.Name ?? string.Empty)
            .ToArray();

        Assert.Contains(referencedNames, n => string.Equals(n, "Tum.Siem.Application", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(referencedNames, n => string.Equals(n, "Tum.Siem.Domain", StringComparison.OrdinalIgnoreCase));

        Assert.DoesNotContain(referencedNames, n => string.Equals(n, "Tum.Siem.Server", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(referencedNames, n => n.StartsWith("Microsoft.AspNetCore", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Server_Controllers_Middleware_And_AuthHandlers_Should_Inject_Interfaces_Not_Concrete_Infrastructure()
    {
        string infraNamespacePrefix = "Tum.Siem.Infrastructure";
        var presentationTypes = ServerAssembly.GetTypes()
            .Where(t => !t.IsAbstract &&
                        (typeof(ControllerBase).IsAssignableFrom(t) ||
                         (t.Namespace ?? string.Empty).StartsWith("Tum.Siem.Server.Middleware", StringComparison.Ordinal) ||
                         (t.Namespace ?? string.Empty).StartsWith("Tum.Siem.Server.Authentication", StringComparison.Ordinal)));

        foreach (var type in presentationTypes)
        {
            foreach (var ctor in type.GetConstructors(BindingFlags.Public | BindingFlags.Instance))
            {
                foreach (var param in ctor.GetParameters())
                {
                    string? paramNs = param.ParameterType.Namespace;
                    Assert.False(
                        paramNs != null && paramNs.StartsWith(infraNamespacePrefix, StringComparison.Ordinal),
                        $"{type.FullName} constructor parameter '{param.Name}' directly depends on Infrastructure type '{param.ParameterType.FullName}'. Inject an Application port interface instead.");
                }
            }

            // Action-method injection ([FromServices]) is held to the same rule as constructors.
            foreach (var method in type.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly))
            {
                foreach (var param in method.GetParameters().Where(p => p.IsDefined(typeof(Microsoft.AspNetCore.Mvc.FromServicesAttribute), inherit: false)))
                {
                    string? paramNs = param.ParameterType.Namespace;
                    Assert.False(
                        paramNs != null && paramNs.StartsWith(infraNamespacePrefix, StringComparison.Ordinal),
                        $"{type.FullName}.{method.Name} [FromServices] parameter '{param.Name}' directly depends on Infrastructure type '{param.ParameterType.FullName}'. Inject an Application port interface instead.");
                }
            }
        }
    }

    [Fact]
    public void Server_Project_Must_Not_Contain_Legacy_Flat_Services_Models_Or_Persistence_Folders()
    {
        string repoRoot = FindRepoRoot();
        string serverRoot = Path.Combine(repoRoot, "Tum.Siem.Server");

        string[] prohibitedFolders =
        [
            "Services",
            "Persistence",
            "Models",
            "Authorization",
            "Configuration"
        ];

        foreach (string folder in prohibitedFolders)
        {
            string fullPath = Path.Combine(serverRoot, folder);
            if (!Directory.Exists(fullPath))
            {
                continue;
            }

            string[] csFiles = Directory.GetFiles(fullPath, "*.cs", SearchOption.AllDirectories);
            Assert.True(
                csFiles.Length == 0,
                $"Prohibited Clean Architecture violation: C# file(s) found under Tum.Siem.Server/{folder}: {string.Join(", ", csFiles)}");
        }
    }

    [Fact]
    public void Core_Assemblies_Reference_Only_Allowed_Tum_Projects()
    {
        var allowedTumAssemblies = new HashSet<string>(StringComparer.Ordinal)
        {
            "Tum.Log",
            "Tum.Siem.Domain",
            "Tum.Siem.Application",
            "Tum.Siem.Infrastructure",
            "Tum.Siem.Server",
            "Tum.Siem.Agent",
        };

        Assembly[] coreAssemblies =
        [
            typeof(Tum.Trust.Security.Core.Models.Logging.TumLogOptions).Assembly,
            typeof(Tum.Siem.Domain.Authorization.SiemPermissions).Assembly,
            typeof(Tum.Siem.Application.Ports.System.ISystemCapabilitiesProvider).Assembly,
            InfrastructureAssembly,
            ServerAssembly,
        ];

        foreach (Assembly assembly in coreAssemblies)
        {
            string[] unexpected = assembly.GetReferencedAssemblies()
                .Select(a => a.Name)
                .Where(name => !string.IsNullOrEmpty(name) && name!.StartsWith("Tum.", StringComparison.Ordinal))
                .Where(name => !allowedTumAssemblies.Contains(name!))
                .ToArray()!;

            Assert.Empty(unexpected);
        }
    }
}
