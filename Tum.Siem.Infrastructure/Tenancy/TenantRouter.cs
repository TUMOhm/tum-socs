// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.Reflection;
using System.Runtime.ExceptionServices;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Infrastructure.Tenancy;

/// <summary>
/// Store per tenant for a stateful singleton service: the default tenant uses the existing instance, every other
/// tenant gets its own instance (built on first use with that tenant's stores), and each interface call goes to the
/// caller's tenant instance. Consumers keep depending on the plain interface.
/// ponytail: instances live for the process lifetime; add idle eviction if tenants number in the thousands.
/// </summary>
public class TenantRouter<T> : DispatchProxy where T : class
{
    private T _default = null!;
    private Func<string, T> _factory = null!;
    private ITenantContext? _tenants;
    private readonly ConcurrentDictionary<string, Lazy<T>> _instances = new(StringComparer.Ordinal);

    public static T Create(T defaultInstance, Func<string, T> tenantFactory, ITenantContext? tenants)
    {
        T proxy = Create<T, TenantRouter<T>>();
        var router = (TenantRouter<T>)(object)proxy;
        router._default = defaultInstance ?? throw new ArgumentNullException(nameof(defaultInstance));
        router._factory = tenantFactory ?? throw new ArgumentNullException(nameof(tenantFactory));
        router._tenants = tenants;
        return proxy;
    }

    private T Current
    {
        get
        {
            string tenant = _tenants?.TenantId ?? TenantIds.Default;
            if (tenant == TenantIds.Default)
            {
                return _default;
            }

            if (!TenantIds.IsValid(tenant))
            {
                throw new InvalidOperationException($"Invalid tenant id '{tenant}'.");
            }

            return _instances.GetOrAdd(tenant, t => new Lazy<T>(() => _factory(t))).Value;
        }
    }

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        ArgumentNullException.ThrowIfNull(targetMethod);
        try
        {
            return targetMethod.Invoke(Current, args);
        }
        catch (TargetInvocationException ex) when (ex.InnerException != null)
        {
            ExceptionDispatchInfo.Capture(ex.InnerException).Throw();
            throw;
        }
    }
}
