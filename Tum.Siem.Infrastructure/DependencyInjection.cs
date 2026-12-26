// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Log;
using Tum.Log.Core.Interfaces;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Application.Ports.Dashboard;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Application.Ports.System;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Audit;
using Tum.Siem.Infrastructure.Dashboard;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Infrastructure.Operations.Diagnostics;
using Tum.Siem.Infrastructure.Operations.NetFlow;
using Tum.Siem.Infrastructure.Operations.Snmp;
using Tum.Siem.Infrastructure.Operations.Syslog;
using Tum.Siem.Infrastructure.Persistence;
using Tum.Siem.Infrastructure.Extensibility;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Adapters.DuckDB;
using Tum.Trust.Security.Infrastructure.Analytics;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Query;

namespace Tum.Siem.Infrastructure;

/// <summary>
/// Registers Clean Architecture Infrastructure adapters, durable PostgreSQL/JSON persistence stores,
/// and core Tum.Log ingestion/analytics engines.
/// </summary>
public static class DependencyInjection
{
    /// <summary>
    /// Registers the named client the diagnostics CRL check downloads with: SSRF-protected transport, and no request logging.
    /// A signed CRL URL carries its signature in the query string, and the default HttpClient logging handlers write the
    /// full request URI at Information, so this client's handler categories are silenced (Microsoft.Extensions.Http 8.0
    /// has no per-client opt-out); the checker reports its own sanitized outcome.
    /// </summary>
    internal static IHttpClientBuilder AddDiagnosticsCrlHttpClient(this IServiceCollection services)
    {
        services.AddLogging(logging => logging.AddFilter(
            "System.Net.Http.HttpClient." + ApplianceDiagnosticsService.CrlHttpClientName, LogLevel.None));
        return services.AddHttpClient(ApplianceDiagnosticsService.CrlHttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => OutboundHttpSecurity.CreateSsrfProtectedHandler());
    }

    /// <summary>
    /// Registers the named client the IOC feed sync downloads with: SSRF-protected transport, and no request logging.
    /// An abuse.ch Auth-Key can sit in the feed URL and the MISP key travels in the Authorization header, which the default
    /// HttpClient logging handlers write (URI at Information, headers at Trace), so this client's categories are silenced.
    /// </summary>
    internal static IHttpClientBuilder AddIocFeedHttpClient(this IServiceCollection services)
    {
        services.AddLogging(logging => logging.AddFilter(
            "System.Net.Http.HttpClient." + Tum.Siem.Infrastructure.ThreatIntel.IocFeedService.HttpClientName, LogLevel.None));
        return services.AddHttpClient(Tum.Siem.Infrastructure.ThreatIntel.IocFeedService.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => OutboundHttpSecurity.CreateSsrfProtectedHandler());
    }

    public static IServiceCollection AddSiemInfrastructureLayer(
        this IServiceCollection services,
        IConfiguration configuration,
        SiemServerOptions siemOptions,
        bool offlineDiagnostics = false)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(siemOptions);

        string storageDirectory = Path.IsPathRooted(siemOptions.StorageDirectory)
            ? siemOptions.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, siemOptions.StorageDirectory);

        // 0.5 ClickHouse columnar log store (registered ONLY when Siem:Storage:ClickHouse:Endpoint is configured).
        // Registered before AddTumLog so its TryAdd registration of ClickHouseSinkAdapter picks up these options.
        var clickHouseSection = configuration.GetSection(ClickHouseStorageOptions.SectionName);
        services.Configure<ClickHouseStorageOptions>(clickHouseSection);
        // The serving host fails fast on invalid settings; offline diagnostics must survive them and report them. A value
        // the binder cannot convert (BatchSize=abc) throws here already, so the binding is guarded as well as Validate().
        ClickHouseStorageOptions clickHouseOptions;
        string? clickHouseBindingError = null;
        try
        {
            clickHouseOptions = clickHouseSection.Get<ClickHouseStorageOptions>() ?? new ClickHouseStorageOptions();
        }
        catch (InvalidOperationException) when (offlineDiagnostics)
        {
            clickHouseOptions = new ClickHouseStorageOptions();
            clickHouseBindingError = $"a value under {ClickHouseStorageOptions.SectionName} has the wrong type and cannot be read.";
        }

        bool clickHouseValid = clickHouseBindingError == null;
        try
        {
            clickHouseOptions.Validate();
        }
        catch (InvalidOperationException) when (offlineDiagnostics)
        {
            clickHouseValid = false;
        }

        bool useClickHouse = clickHouseValid && clickHouseOptions.IsConfigured;

        // The serving host fails fast on invalid archive settings; offline diagnostics survives them, starts no archive
        // worker, and reports the error beside the other checks.
        var wormArchiveSection = configuration.GetSection(WormArchiveOptions.SectionName);
        var wormArchiveOptions = wormArchiveSection.Get<WormArchiveOptions>() ?? new WormArchiveOptions();
        string? wormArchiveConfigurationError = null;
        try
        {
            wormArchiveOptions.Validate();
        }
        catch (ArgumentException ex) when (offlineDiagnostics)
        {
            wormArchiveConfigurationError = ex.Message;
        }

        var persistedWorm = new TumLogOptions { StorageDirectory = storageDirectory, WormRetentionDays = -1 };
        Tum.Trust.Security.Infrastructure.Logging.CompliancePolicyPersistence.ApplyIfPresent(persistedWorm);
        if (persistedWorm.WormRetentionDays >= 0)
        {
            clickHouseOptions.RetentionDays = persistedWorm.WormRetentionDays > 0 ? Math.Max(90, persistedWorm.WormRetentionDays) : 0;
            services.PostConfigure<ClickHouseStorageOptions>(opts => opts.RetentionDays = clickHouseOptions.RetentionDays);
        }
        if (useClickHouse)
        {
            string trimmedEndpoint = clickHouseOptions.Endpoint!.Trim();
            bool hasCredentials = !string.IsNullOrEmpty(clickHouseOptions.Username) || !string.IsNullOrEmpty(clickHouseOptions.Password);
            bool usesHttpWithCreds = hasCredentials && Uri.TryCreate(trimmedEndpoint, UriKind.Absolute, out var chUri) && chUri.Scheme == Uri.UriSchemeHttp;

            services.AddSingleton(new ClickHouseSinkOptions
            {
                EndpointUri = trimmedEndpoint,
                Database = clickHouseOptions.Database,
                TableName = clickHouseOptions.Table,
                Username = clickHouseOptions.Username,
                Password = clickHouseOptions.Password,
                AllowInsecureTransport = clickHouseOptions.AllowInsecureTransport,
                BatchSize = clickHouseOptions.BatchSize,
                RetentionDays = clickHouseOptions.RetentionDays,
                IsEnabled = true
            });
            services.AddSingleton(sp =>
            {
                var logger = sp.GetRequiredService<ILogger<ColumnarLedgerReplicator>>();
                if (usesHttpWithCreds)
                {
                    logger.LogWarning(
                        "ClickHouse endpoint '{Endpoint}' uses unencrypted http:// with credentials; use https:// outside trusted private networks.",
                        trimmedEndpoint);
                }

                return new ColumnarLedgerReplicator(
                    sp.GetRequiredService<ClickHouseSinkAdapter>(),
                    new LedgerFileReader(storageDirectory),
                    Path.Combine(storageDirectory, ".replication", clickHouseOptions.CheckpointFileName),
                    clickHouseOptions.BatchSize,
                    logger);
            });
            services.AddHostedService<ColumnarReplicationService>();

            // OT telemetry samples go to ot_telemetry_metrics instead of the ledger (TS-78).
            services.AddSingleton<ClickHouseOtTelemetryStore>();
            services.AddSingleton<IOtTelemetryStore>(sp => sp.GetRequiredService<ClickHouseOtTelemetryStore>());
            services.AddHostedService(sp => sp.GetRequiredService<ClickHouseOtTelemetryStore>());
            // Store per tenant: each tenant ledger replicates into its own ClickHouse table.
            if (bool.TryParse(configuration["Siem:Tenancy:Enabled"], out bool tenantTables) && tenantTables)
            {
                services.AddSingleton(sp => new Tum.Siem.Infrastructure.Tenancy.TenantClickHouse(sp.GetRequiredService<ClickHouseSinkOptions>(), sp.GetRequiredService<ILoggerFactory>()));
                services.AddSingleton(sp => new Tum.Siem.Infrastructure.Tenancy.TenantColumnarReplicationService(
                    storageDirectory, clickHouseOptions.CheckpointFileName, clickHouseOptions.BatchSize,
                    sp.GetRequiredService<Tum.Siem.Infrastructure.Tenancy.TenantClickHouse>(), sp.GetRequiredService<ILoggerFactory>()));
                services.AddHostedService(sp => sp.GetRequiredService<Tum.Siem.Infrastructure.Tenancy.TenantColumnarReplicationService>());
            }
        }

        // 0.6 Embedded DuckDB analytical projection (registered ONLY when Siem:Storage:DuckDb:DatabasePath is set).
        var duckDbOptions = configuration.GetSection(DuckDbStorageOptions.SectionName).Get<DuckDbStorageOptions>()
            ?? new DuckDbStorageOptions();
        duckDbOptions.Validate();
        if (duckDbOptions.IsConfigured)
        {
            services.AddSingleton(new DuckDbSinkOptions
            {
                DatabasePath = duckDbOptions.ResolveDatabasePath(storageDirectory),
                TableName = duckDbOptions.Table,
                BatchSize = duckDbOptions.BatchSize,
                IsEnabled = true
            });
            services.AddSingleton(sp => new ColumnarLedgerReplicator(
                sp.GetRequiredService<DuckDbSinkAdapter>(),
                new LedgerFileReader(storageDirectory),
                Path.Combine(storageDirectory, ".replication", duckDbOptions.CheckpointFileName(storageDirectory)),
                duckDbOptions.BatchSize,
                sp.GetRequiredService<ILogger<ColumnarLedgerReplicator>>()));
            services.AddHostedService<ColumnarReplicationService>();   // TryAddEnumerable: one service drives all replicators
        }
        else
        {
            // AddTumLog always registers the adapter; keep it inert unless configured (no stray tum_siem_edge.duckdb).
            services.AddSingleton(new DuckDbSinkOptions { IsEnabled = false });
        }

        // Optional HMAC key for keyed ledger hashing (hash v3). Base64, >= 32 bytes; from a secret store / env, never the ledger dir.
        string? ledgerKeyBase64 = configuration["Siem:Ledger:HmacKey"];
        byte[]? ledgerHmacKey = null;
        if (!string.IsNullOrWhiteSpace(ledgerKeyBase64))
        {
            try
            {
                ledgerHmacKey = Convert.FromBase64String(ledgerKeyBase64.Trim());
            }
            catch (FormatException ex)
            {
                throw new InvalidOperationException("Siem:Ledger:HmacKey must be base64 (at least 32 bytes decoded).", ex);
            }
        }

        // 1. OpenSIEM / TumLog Core Compliance & WORM Engine
        services.AddTumLog(opts =>
        {
            opts.ApplicationName = siemOptions.ApplicationName;
            opts.Environment = siemOptions.Environment;
            opts.EnableAutoPiiMasking = siemOptions.EnableAutoPiiMasking;
            opts.EnableThreatDetection = siemOptions.EnableThreatDetection;
            opts.EnableMerkleChaining = siemOptions.EnableMerkleChaining;
            opts.WormRetentionDays = siemOptions.WormRetentionDays;
            opts.StorageDirectory = storageDirectory;
            opts.NtpServerHost = siemOptions.NtpServerHost;
            opts.RecentEntryCacheSize = siemOptions.RecentEntryCacheSize;
            opts.LedgerHmacKey = ledgerHmacKey;
            Tum.Trust.Security.Infrastructure.Logging.CompliancePolicyPersistence.ApplyIfPresent(opts);
        });

        services.PostConfigure<SiemServerOptions>(opts =>
        {
            if (Tum.Trust.Security.Infrastructure.Logging.CompliancePolicyPersistence.TryReadGovernancePolicy(
                storageDirectory, out string? policyName, out int? advisoryMin, out bool? enforceFloor, out int? maxRetention))
            {
                if (!string.IsNullOrWhiteSpace(policyName)) opts.RetentionPolicyName = policyName;
                if (advisoryMin.HasValue) opts.AdvisoryMinRetentionDays = advisoryMin.Value;
                if (enforceFloor.HasValue) opts.EnforcePolicyFloor = enforceFloor.Value;
                if (maxRetention.HasValue) opts.MaxWormRetentionDays = maxRetention.Value;
            }
        });

        // Tenant routers only when multi-tenancy is on: with it off every service is registered exactly as before.
        bool tenancyEnabled = bool.TryParse(configuration["Siem:Tenancy:Enabled"], out bool tenancyFlag) && tenancyFlag;
        T Tenanted<T>(IServiceProvider sp, T platformInstance, Func<string, T> tenantFactory) where T : class
            => tenancyEnabled ? Tum.Siem.Infrastructure.Tenancy.TenantRouter<T>.Create(platformInstance, tenantFactory, sp.GetService<ITenantContext>()) : platformInstance;

        // Store per tenant: the default tenant keeps the ledger in StorageDirectory, others get tenants/{id}/.
        services.AddSingleton(sp => new TamperProofLogChain(sp.GetRequiredService<TumLogOptions>()));
        services.AddSingleton(sp => new Tum.Siem.Infrastructure.Tenancy.TenantRoutedLedger(
            sp.GetRequiredService<TamperProofLogChain>(), sp.GetRequiredService<TumLogOptions>(), sp.GetService<ITenantContext>()));
        services.Replace(ServiceDescriptor.Singleton<ITamperProofLogStorage>(sp => sp.GetRequiredService<Tum.Siem.Infrastructure.Tenancy.TenantRoutedLedger>()));

        // Bind and fail-closed validate Sigma engine options (boot-time hard caps and defaults).
        var sigmaEngineSection = configuration.GetSection(SigmaEngineOptions.SectionName);
        services.Configure<SigmaEngineOptions>(sigmaEngineSection);
        var sigmaEngineOptions = sigmaEngineSection.Get<SigmaEngineOptions>() ?? new SigmaEngineOptions();
        var sigmaRoutingLimits = SigmaLogsourceRoutingLimits.FromOptions(sigmaEngineOptions);
        _ = SigmaEngineRuntimeMode.FromOptions(sigmaEngineOptions);
        _ = SigmaLogsourceRoutingConfig.Create(
            sigmaEngineOptions.LogsourceAliases,
            sigmaEngineOptions.GlobalBucketProducts,
            sigmaRoutingLimits);
        services.AddSingleton(sigmaEngineOptions);

        // Shared rule catalog and logsource routing config, per-tenant detection and risk state (correlation windows never mix tenants).
        services.Replace(ServiceDescriptor.Singleton<ISigmaRuleEngine>(sp => new Tum.Siem.Infrastructure.Tenancy.TenantSigmaRuleEngine(
            new Tum.Trust.Security.Infrastructure.Sigma.SigmaRuleEngine(
                sigmaEngineOptions,
                sp.GetService<ILogger<Tum.Trust.Security.Infrastructure.Sigma.SigmaRuleEngine>>()),
            () => new Tum.Trust.Security.Infrastructure.Sigma.SigmaRuleEngine(
                sigmaEngineOptions,
                sp.GetService<ILogger<Tum.Trust.Security.Infrastructure.Sigma.SigmaRuleEngine>>()),
            sp.GetService<ITenantContext>())));
        services.Replace(ServiceDescriptor.Singleton<IDynamicRiskEngine>(sp => Tenanted<IDynamicRiskEngine>(sp,
            new Tum.Trust.Security.Infrastructure.Risk.DynamicRiskEngine(sp.GetService<Tum.Trust.Security.Core.Models.Risk.DynamicRiskOptions>(), sp.GetService<ILogger<Tum.Trust.Security.Infrastructure.Risk.DynamicRiskEngine>>()),
            _ => new Tum.Trust.Security.Infrastructure.Risk.DynamicRiskEngine(sp.GetService<Tum.Trust.Security.Core.Models.Risk.DynamicRiskOptions>(), sp.GetService<ILogger<Tum.Trust.Security.Infrastructure.Risk.DynamicRiskEngine>>()))));

        // 2. Analytics & Query Engines
        services.AddSingleton<IEventQueryEngine, EventQueryEngine>();
        services.AddSingleton<IClickHouseRetentionSyncPort>(sp => new Tum.Siem.Infrastructure.Persistence.ClickHouseRetentionSyncService(
            sp.GetRequiredService<IOptions<ClickHouseStorageOptions>>(),
            sp.GetService<ClickHouseSinkAdapter>(),
            sp.GetService<ILogger<Tum.Siem.Infrastructure.Persistence.ClickHouseRetentionSyncService>>(),
            sp.GetService<Tum.Siem.Infrastructure.Tenancy.TenantClickHouse>()));
        if (useClickHouse)
        {
            // Each tenant queries its own ClickHouse table (full history); the default tenant the configured one.
            // Events sealed but not yet replicated are added from the ledger tail, so a query right after an
            // acknowledged ingest finds them (the ledger is routed to the caller's tenant as well).
            services.AddSingleton<ILogQueryStore>(sp => new ReplicationTailLogQueryStore(
                Tenanted<ILogQueryStore>(sp,
                    sp.GetRequiredService<ClickHouseSinkAdapter>(),
                    tenant => sp.GetRequiredService<Tum.Siem.Infrastructure.Tenancy.TenantClickHouse>().For(tenant)),
                sp.GetRequiredService<ITamperProofLogStorage>(),
                sp.GetRequiredService<IEventQueryEngine>(),
                // Same tenant the ledger and columnar routers resolve, so held ids are remembered per tenant (TS-142).
                sp.GetService<ITenantContext>() is { } tenants ? () => tenants.TenantId : null));
        }
        else
        {
            services.AddSingleton<ILogQueryStore, InMemoryRecentLogQueryStore>();
        }
        // Per-tenant dashboard counters, top IPs, MITRE breakdown and attack graph: one engine per tenant, routed by the
        // ambient tenant (ingest scope or the caller's claim), so a summary never aggregates another tenant's events.
        services.AddSingleton<IThreatAnalyticsEngine>(sp => Tenanted<IThreatAnalyticsEngine>(sp,
            ActivatorUtilities.CreateInstance<ThreatAnalyticsEngine>(sp),
            _ => ActivatorUtilities.CreateInstance<ThreatAnalyticsEngine>(sp)));

        // 3. Durable PostgreSQL Control-Plane Store (registered ONLY when ConnectionStrings:AppDatabase is configured)
        string? appDatabaseConnectionString = configuration.GetConnectionString(ControlPlanePersistenceOptions.ConnectionStringName);
        if (!string.IsNullOrWhiteSpace(appDatabaseConnectionString))
        {
            string trimmedConnString = appDatabaseConnectionString.Trim();
            services.Configure<ControlPlanePersistenceOptions>(opts =>
            {
                opts.ConnectionString = trimmedConnString;
            });
            services.AddSingleton<IControlPlaneStore>(sp => new PostgresControlPlaneStore(
                trimmedConnString,
                sp.GetRequiredService<ILogger<PostgresControlPlaneStore>>()));
        }

        // 4. Infrastructure Implementations of Application Ports
        services.AddSingleton<IAuthService>(sp => new AuthService(
            sp.GetRequiredService<ILogger<AuthService>>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetService<IControlPlaneStore>()));
        services.AddSingleton<ISigmaRuleLoaderService, SigmaRuleLoaderService>();
        services.AddSingleton<SigmaEngineConfigService>(sp => new SigmaEngineConfigService(
            sp.GetRequiredService<ISigmaRuleEngine>(),
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<SigmaEngineConfigService>>(),
            sp.GetService<IControlPlaneStore>(),
            sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<ISigmaEngineConfigService>(sp => sp.GetRequiredService<SigmaEngineConfigService>());
        services.AddHostedService<SigmaEngineConfigSyncWorker>();
        services.AddSingleton<IPurpleRuleSynthesisService, PurpleRuleSynthesisService>();
        services.AddSingleton<ISigmaBacktestService, SigmaBacktestService>();
        services.AddSingleton<ISigmaExplainService>(sp => new SigmaExplainService(
            sp.GetRequiredService<ISigmaRuleEngine>(),
            sp.GetRequiredService<ILogDecoderPipeline>(),
            sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetRequiredService<ITumPiiSanitizer>()));
        services.AddSingleton<IDigitalReceiptService, DigitalReceiptService>();
        // ponytail: software key next to the ledger by default; point Siem:KeyCustody:KeyPath elsewhere or register an HSM IKeyCustody.
        services.AddSingleton<IKeyCustody>(_ => new SoftwareKeyCustody(configuration["Siem:KeyCustody:KeyPath"] ?? Path.Combine(storageDirectory, "keys", "ledger-signing.p8")));
        services.AddSingleton<ILedgerCheckpointService, LedgerCheckpointService>();
        services.AddSingleton<IEbpfFileTracingService, EbpfFileTracingService>();
        services.AddSingleton<ISmartSamplingGovernor, SmartSamplingGovernor>();
        services.AddSingleton<IDeploymentGeneratorService, DeploymentGeneratorService>();
        services.AddHttpClient();
        // Two pools: local-only requests never share a connection that a public-eligible request opened.
        foreach (string aiClient in new[] { AiThreatAnalyzerService.HttpClientName, AiThreatAnalyzerService.LocalOnlyHttpClientName })
        {
            services.AddHttpClient(aiClient)
                .ConfigurePrimaryHttpMessageHandler(sp => OutboundHttpSecurity.CreateSsrfProtectedHandler(
                    AiNetworkPolicy.FromConfiguration(sp.GetRequiredService<IConfiguration>()).IsAllowed,
                    AiThreatAnalyzerService.AllowsConnection));
        }
        var otActuationLock = OtActuationLock.FromConfiguration(configuration);   // read now: a bad CIDR stops start-up
        services.AddSingleton(otActuationLock);
        services.AddHttpClient(SoarPlaybookService.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => OutboundHttpSecurity.CreateSsrfProtectedHandler());
        services.AddSingleton<SoarPlaybookService>();
        services.AddSingleton<ISoarPlaybookService>(sp => sp.GetRequiredService<SoarPlaybookService>());
        services.AddHostedService<SoarSlaMonitor>();
        services.AddHttpClient(OidcFederationService.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => OutboundHttpSecurity.CreateSsrfProtectedHandler());
        services.AddHttpClient(CloudConnectorsService.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => OutboundHttpSecurity.CreateSsrfProtectedHandler());
        services.AddHttpClient(KevPrioritizerService.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => OutboundHttpSecurity.CreateSsrfProtectedHandler());
        services.AddSingleton<IKevPrioritizerService, KevPrioritizerService>();
        services.AddSingleton<IPersonaReportService, PersonaReportService>();
        services.AddHostedService<KevSyncBackgroundService>();

        // Threat-intel IOC feeds (MISP, abuse.ch): off unless Siem:Ioc:Enabled and the feed's own Enabled are set.
        services.Configure<IocOptions>(configuration.GetSection(IocOptions.SectionName));
        services.AddIocFeedHttpClient();
        services.AddSingleton<Tum.Siem.Infrastructure.ThreatIntel.IocFeedService>();
        services.AddSingleton<IIocMatcher>(sp => sp.GetRequiredService<Tum.Siem.Infrastructure.ThreatIntel.IocFeedService>());
        services.AddSingleton<IIocFeedStatusView>(sp => sp.GetRequiredService<Tum.Siem.Infrastructure.ThreatIntel.IocFeedService>());
        services.AddHostedService<Tum.Siem.Infrastructure.ThreatIntel.IocFeedSyncBackgroundService>();

        // Kernel eBPF file and packet probes: off unless Siem:Ebpf:KernelProbes:Enabled (needs Linux + bpftrace + CAP_BPF).
        if (bool.TryParse(configuration["Siem:Ebpf:KernelProbes:Enabled"], out bool kernelProbes) && kernelProbes)
        {
            string bpftrace = configuration["Siem:Ebpf:KernelProbes:BpftracePath"] ?? "bpftrace";
            Microsoft.Extensions.DependencyInjection.Extensions.ServiceCollectionDescriptorExtensions.Replace(services, ServiceDescriptor.Singleton(new Tum.Log.Core.Models.Ebpf.EbpfFileHookOptions { EnableKernelProbes = true, BpftracePath = bpftrace }));
            Microsoft.Extensions.DependencyInjection.Extensions.ServiceCollectionDescriptorExtensions.Replace(services, ServiceDescriptor.Singleton(new Tum.Log.Core.Models.Ebpf.EbpfSnifferOptions { EnableKernelProbes = true, BpftracePath = bpftrace }));
            services.AddHostedService<Tum.Siem.Infrastructure.Endpoint.KernelProbeHostedService>();
        }
        services.AddSingleton<IHostTelemetryService, HostTelemetryService>();
        var ec2Options = configuration.GetSection(AwsEc2FleetOptions.SectionName).Get<AwsEc2FleetOptions>() ?? new AwsEc2FleetOptions();
        if (ec2Options.Enabled && (!string.IsNullOrWhiteSpace(ec2Options.ImageId) || !string.IsNullOrWhiteSpace(ec2Options.LaunchTemplateId)))
        {
            // Credentials come from the SDK's default chain (instance role, env, profile); none are stored here.
            services.AddSingleton<Amazon.EC2.IAmazonEC2>(_ =>
            {
                var config = new Amazon.EC2.AmazonEC2Config();
                if (!string.IsNullOrWhiteSpace(ec2Options.Region))
                {
                    config.RegionEndpoint = Amazon.RegionEndpoint.GetBySystemName(ec2Options.Region);
                }

                if (!string.IsNullOrWhiteSpace(ec2Options.ServiceUrl))
                {
                    config.ServiceURL = ec2Options.ServiceUrl;
                    config.AuthenticationRegion = ec2Options.Region;
                }

                return new Amazon.EC2.AmazonEC2Client(config);
            });
            services.AddSingleton(sp => new AwsEc2FleetProvisioner(sp.GetRequiredService<Amazon.EC2.IAmazonEC2>(), ec2Options));
            services.AddSingleton<IInfraOrchestratorService>(sp => new InfraOrchestratorService(sp.GetRequiredService<AwsEc2FleetProvisioner>()));
        }
        else
        {
            services.AddSingleton<IInfraOrchestratorService>(_ => new InfraOrchestratorService());
        }
        services.AddSingleton<IResidencyGuardService>(sp => new ResidencyGuardService(
            sp.GetRequiredService<IConfiguration>(), sp.GetRequiredService<IAiThreatAnalyzerService>(),
            sp.GetRequiredService<IAlertChannelManagerService>(), sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetService<TimeProvider>(), sp.GetService<TumLogOptions>(), sp.GetService<IEventQueryEngine>()));
        services.AddHostedService<ResidencyRuntimeMonitor>();
        services.AddSingleton<IAiEvalService>(sp => new AiEvalService(
            sp.GetRequiredService<IAiThreatAnalyzerService>(), sp.GetRequiredService<ITamperProofLogStorage>(), sp.GetRequiredService<IOptions<SiemServerOptions>>()));
        services.AddSingleton<IContainmentApprovalService>(sp => new ContainmentApprovalService(
            sp.GetRequiredService<ITamperProofLogStorage>(), sp.GetService<IContainmentExecutor>(), otLock: otActuationLock));
        services.AddSingleton<IAutonomousHuntService>(sp => new AutonomousHuntService(
            sp.GetRequiredService<ILogQueryStore>(), sp.GetRequiredService<IContainmentApprovalService>(),
            Path.Combine(storageDirectory, "hunting", "hunt_runs.jsonl"), logger: sp.GetRequiredService<ILogger<AutonomousHuntService>>()));
        if (configuration.GetValue("Siem:Hunting:Autonomous:Enabled", true))
        {
            var huntInterval = TimeSpan.FromMinutes(Math.Clamp(configuration.GetValue("Siem:Hunting:Autonomous:IntervalMinutes", 15), 1, 1440));
            services.AddHostedService(sp => new AutonomousHuntWorker(
                sp.GetRequiredService<IAutonomousHuntService>(), huntInterval, sp.GetRequiredService<ILogger<AutonomousHuntWorker>>()));
        }
        // Store per tenant: alert channels and incidents get one instance (and one store) per tenant.
        IControlPlaneStore? TenantStore(IServiceProvider sp, string tenant)
            => sp.GetService<IControlPlaneStore>() == null
                ? null
                : new PostgresControlPlaneStore(appDatabaseConnectionString!.Trim(), sp.GetRequiredService<ILogger<PostgresControlPlaneStore>>(),
                    schema: Tum.Siem.Infrastructure.Tenancy.TenantStores.SchemaName(tenant));
        string TenantDir(string tenant) => Tum.Siem.Infrastructure.Tenancy.TenantRoutedLedger.TenantDirectory(storageDirectory, tenant);

        services.Configure<ExternalNotificationOptions>(configuration.GetSection(ExternalNotificationOptions.SectionName));
        services.AddHttpClient(AlertChannelManagerService.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(sp =>
            {
                var opts = sp.GetService<IOptions<ExternalNotificationOptions>>()?.Value ?? new ExternalNotificationOptions();
                return OutboundHttpSecurity.CreateSsrfProtectedHandler((host, ip) =>
                {
                    if (OutboundHttpSecurity.IsHostAllowlisted(host, opts.AllowedHosts))
                    {
                        return true;
                    }

                    if (opts.AllowedHosts.Count > 0)
                    {
                        return false;
                    }

                    return !opts.BlockPrivateIps || !OutboundHttpSecurity.IsPrivateOrLoopbackAddress(ip);
                });
            });

        services.AddSingleton<IAlertChannelManagerService>(sp => Tenanted<IAlertChannelManagerService>(sp,
            new AlertChannelManagerService(
                sp.GetRequiredService<TumLogOptions>(),
                sp.GetRequiredService<IHttpClientFactory>(),
                sp.GetRequiredService<ILogger<AlertChannelManagerService>>(),
                sp.GetService<IControlPlaneStore>(),
                sp.GetService<IOptions<ExternalNotificationOptions>>()),
            tenant => new AlertChannelManagerService(
                sp.GetRequiredService<TumLogOptions>().WithStorageDirectory(TenantDir(tenant)),
                sp.GetRequiredService<IHttpClientFactory>(),
                sp.GetRequiredService<ILogger<AlertChannelManagerService>>(),
                TenantStore(sp, tenant),
                sp.GetService<IOptions<ExternalNotificationOptions>>())));
        // Report templates, schedules and recipients per tenant: own directory, own store, own archive prefix.
        ReportsCenterService ReportsCenter(IServiceProvider sp, IOptions<SiemServerOptions> options, IControlPlaneStore? store, string tenant)
            => new(
                options,
                sp.GetRequiredService<IPersonaReportService>(),
                store,
                sp.GetService<ITamperProofLogStorage>(),
                sp.GetService<IAlertChannelManagerService>(),
                sp.GetService<ISmtpDeliveryClient>(),
                sp.GetService<IOptions<WormArchiveOptions>>(),
                sp.GetService<TimeProvider>(),
                sp.GetRequiredService<ILogger<ReportsCenterService>>(),
                tenant);
        services.AddSingleton<IReportsCenterService>(sp => Tenanted<IReportsCenterService>(sp,
            ReportsCenter(sp, sp.GetRequiredService<IOptions<SiemServerOptions>>(), sp.GetService<IControlPlaneStore>(), Tum.Siem.Domain.Entities.Identity.TenantIds.Default),
            tenant =>
            {
                // The directory is how the schedule worker finds this tenant again after a restart.
                Directory.CreateDirectory(TenantDir(tenant));
                return ReportsCenter(sp, Options.Create(new SiemServerOptions { StorageDirectory = TenantDir(tenant) }), TenantStore(sp, tenant), tenant);
            }));
        services.AddHostedService(sp => new ReportScheduleWorker(
            sp.GetRequiredService<IReportsCenterService>(),
            () => tenancyEnabled
                ? IncidentSlaMonitor.PersistedTenantIds(storageDirectory)
                : [Tum.Siem.Domain.Entities.Identity.TenantIds.Default],
            sp.GetRequiredService<ILogger<ReportScheduleWorker>>()));
        // Shared release manifest provider: caches a successful load forever and retries failed loads at most once per 60s.
        services.AddSingleton(sp => new AgentReleaseManifestProvider(
            () => AgentReleaseManifest.Load(
                sp.GetService<IOptions<AgentReleaseOptions>>()?.Value,
                sp.GetRequiredService<ILogger<AgentReleaseManifest>>()),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IAgentFleetService>(sp =>
        {
            var manifest = sp.GetRequiredService<AgentReleaseManifestProvider>();
            return new AgentFleetService(
                sp.GetRequiredService<IOptions<SiemServerOptions>>(),
                sp.GetRequiredService<ILogger<AgentFleetService>>(),
                sp.GetService<TimeProvider>(),
                sp.GetService<IControlPlaneStore>(),
                sp.GetService<ITenantContext>(),
                manifest.Get);
        });
        // SLA breach alerts go to the incident tenant's own enabled channels, never a shared channel list.
        Func<Tum.Trust.Security.Core.Models.Alerts.AlertNotification, CancellationToken, Task<bool>> SlaNotifier(IServiceProvider sp, string tenant)
            => IncidentSlaChannelNotifier.Create(
                tenant,
                sp.GetRequiredService<IAlertChannelManagerService>(),
                sp.GetRequiredService<IExternalNotificationService>(),
                sp.GetService<TimeProvider>());
        services.AddSingleton<IIncidentManagementService>(sp =>
        {
            var defaultIncidents = new IncidentManagementService(
                sp.GetRequiredService<IOptions<SiemServerOptions>>(),
                sp.GetRequiredService<ILogger<IncidentManagementService>>(),
                sp.GetService<TimeProvider>(),
                sp.GetService<IControlPlaneStore>(),
                SlaNotifier(sp, Tum.Siem.Domain.Entities.Identity.TenantIds.Default),
                sp.GetService<ITamperProofLogStorage>());

            return Tenanted<IIncidentManagementService>(sp,
                defaultIncidents,
                tenant =>
                {
                    // The directory is how the SLA monitor finds this tenant again after a restart.
                    Directory.CreateDirectory(TenantDir(tenant));
                    return new IncidentManagementService(
                        Options.Create(new SiemServerOptions { StorageDirectory = TenantDir(tenant) }),
                        sp.GetRequiredService<ILogger<IncidentManagementService>>(),
                        sp.GetService<TimeProvider>(),
                        TenantStore(sp, tenant),
                        SlaNotifier(sp, tenant),
                        sp.GetService<ITamperProofLogStorage>());
                });
        });
        services.AddHostedService(sp => new IncidentSlaMonitor(
            () =>
            {
                var incidents = sp.GetRequiredService<IIncidentManagementService>();
                IReadOnlyList<string> tenants = tenancyEnabled
                    ? IncidentSlaMonitor.PersistedTenantIds(storageDirectory)
                    : [Tum.Siem.Domain.Entities.Identity.TenantIds.Default];
                return tenants.Select(t => (t, incidents));
            },
            sp.GetRequiredService<ILogger<IncidentSlaMonitor>>()));
        // AI provider configuration and analysis history per tenant (a tenant brings its own model/endpoint).
        services.AddSingleton<IAiThreatAnalyzerService>(sp => Tenanted<IAiThreatAnalyzerService>(sp,
            new AiThreatAnalyzerService(
                sp.GetRequiredService<IHttpClientFactory>(),
                sp.GetRequiredService<ITamperProofLogStorage>(),
                sp.GetRequiredService<ITumPiiSanitizer>(),
                sp.GetRequiredService<IOptions<SiemServerOptions>>(),
                sp.GetRequiredService<IConfiguration>(),
                sp.GetRequiredService<ILogger<AiThreatAnalyzerService>>(),
                sp.GetService<IControlPlaneStore>(),
                sp.GetService<IAlertDispatcher>()),
            tenant => new AiThreatAnalyzerService(
                sp.GetRequiredService<IHttpClientFactory>(),
                sp.GetRequiredService<ITamperProofLogStorage>(),
                sp.GetRequiredService<ITumPiiSanitizer>(),
                Options.Create(new SiemServerOptions { StorageDirectory = TenantDir(tenant) }),
                sp.GetRequiredService<IConfiguration>(),
                sp.GetRequiredService<ILogger<AiThreatAnalyzerService>>(),
                TenantStore(sp, tenant),
                sp.GetService<IAlertDispatcher>())));
        var decoderPacksSection = configuration.GetSection(DecoderPacksOptions.SectionName);
        services.Configure<DecoderPacksOptions>(decoderPacksSection);
        var decoderPacksOptions = decoderPacksSection.Get<DecoderPacksOptions>() ?? new DecoderPacksOptions();
        services.AddSingleton(_ =>
        {
            string userPackDirectory = string.IsNullOrWhiteSpace(decoderPacksOptions.UserDirectory)
                ? Path.Combine(storageDirectory, DecoderPacksOptions.DefaultUserDirectoryName)
                : decoderPacksOptions.UserDirectory;
            var store = new DecoderPackStore(decoderPacksOptions.Directory, AppContext.BaseDirectory, userPackDirectory);
            store.Reload();
            return store;
        });
        services.AddSingleton<IDecoderPackSnapshotProvider>(sp => sp.GetRequiredService<DecoderPackStore>());
        services.AddSingleton<IDecoderPackService>(sp => new DecoderPackService(
            sp.GetRequiredService<DecoderPackStore>(),
            sp.GetService<ITumPiiSanitizer>()));
        services.AddSingleton<IDecoderStudioService>(sp => new DecoderStudioService(
            sp.GetRequiredService<DecoderPackStore>(),
            sp.GetRequiredService<IDecoderPackService>(),
            sp.GetRequiredService<ISigmaRuleEngine>(),
            sp.GetService<ITamperProofLogStorage>(),
            sp.GetService<ITumPiiSanitizer>(),
            sp.GetService<ILogger<DecoderStudioService>>()));
        services.AddSingleton<ILogDecoderPipeline>(sp => LogDecoderPipeline.CreateDefault(
            sp.GetRequiredService<IDecoderPackSnapshotProvider>()));
        if (!string.IsNullOrWhiteSpace(decoderPacksOptions.Directory) && decoderPacksOptions.EnableHotReload)
        {
            services.AddHostedService<DecoderPackWatcherHostedService>();
        }
        services.AddSingleton<IPostureAndCveService>(sp => new PostureAndCveService(
            sp.GetRequiredService<TumLogOptions>(),
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetService<ISmartSamplingGovernor>(),
            sp.GetRequiredService<ILogger<PostureAndCveService>>()));
        services.AddSingleton<IOidcProviderService>(sp => new OidcProviderService(
            sp.GetRequiredService<IAuthService>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<OidcProviderService>>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IOidcFederationService>(sp => new OidcFederationService(
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetRequiredService<IOidcProviderService>(),
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetRequiredService<ILogger<OidcFederationService>>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IWebAuditService>(sp => new WebAuditService(
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<WebAuditService>>(),
            sp.GetService<ITamperProofLogStorage>(),
            sp.GetService<ITumPiiSanitizer>(),
            sp.GetService<TimeProvider>()));
        // Agent inventory, FIM snapshots, groups and CVE scans per tenant (files under tenants/{id}/).
        EndpointDepthService DepthStore(IServiceProvider sp, IOptions<SiemServerOptions> options)
        {
            var manifest = sp.GetRequiredService<AgentReleaseManifestProvider>();
            return new(
                options,
                sp.GetRequiredService<IAgentFleetService>(),
                sp.GetRequiredService<IPostureAndCveService>(),
                sp.GetRequiredService<ITamperProofLogStorage>(),
                sp.GetRequiredService<ILogger<EndpointDepthService>>(),
                sp.GetService<IEbpfFileTracingService>(),
                sp.GetService<TimeProvider>(),
                manifest.Get);
        }
        services.AddSingleton<IEndpointDepthService>(sp => Tenanted<IEndpointDepthService>(sp,
            DepthStore(sp, sp.GetRequiredService<IOptions<SiemServerOptions>>()),
            tenant => DepthStore(sp, Options.Create(new SiemServerOptions { StorageDirectory = TenantDir(tenant) }))));
        services.AddSingleton<IEvidenceCitationVerifier>(sp => new EvidenceCitationVerifier.Service(sp.GetRequiredService<ILogQueryStore>()));
        services.AddSingleton<IThreatHuntingService>(sp => new ThreatHuntingService(
            sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetRequiredService<ISigmaRuleEngine>(),
            sp.GetRequiredService<IAgentFleetService>(),
            sp.GetRequiredService<IEndpointDepthService>(),
            sp.GetService<IEbpfFileTracingService>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IComplianceFrameworksService>(sp => new ComplianceFrameworksService(
            sp.GetRequiredService<TumLogOptions>(),
            sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetRequiredService<ISigmaRuleEngine>(),
            sp.GetRequiredService<IPostureAndCveService>(),
            sp.GetRequiredService<IWebAuditService>(),
            sp.GetRequiredService<IEndpointDepthService>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<IControlPlaneStore>(),
            sp.GetService<ITimeSyncStatus>(),
            sp.GetService<IIncidentManagementService>()));
        services.AddSingleton<ICloudConnectorsService>(sp => Tenanted<ICloudConnectorsService>(sp,
            new CloudConnectorsService(
                sp.GetRequiredService<IHttpClientFactory>(),
                sp.GetRequiredService<ITamperProofLogStorage>(),
                sp.GetRequiredService<IOptions<SiemServerOptions>>(),
                sp.GetRequiredService<ILogger<CloudConnectorsService>>(),
                sp.GetService<ITumPiiSanitizer>(),
                sp.GetService<TimeProvider>(),
                Tum.Siem.Infrastructure.Security.SecretProtector.Create(configuration, storageDirectory)),
            tenant => new CloudConnectorsService(
                sp.GetRequiredService<IHttpClientFactory>(),
                sp.GetRequiredService<ITamperProofLogStorage>(),
                Options.Create(new SiemServerOptions { StorageDirectory = TenantDir(tenant) }),
                sp.GetRequiredService<ILogger<CloudConnectorsService>>(),
                sp.GetService<ITumPiiSanitizer>(),
                sp.GetService<TimeProvider>(),
                Tum.Siem.Infrastructure.Security.SecretProtector.Create(configuration, storageDirectory))));
        services.AddSingleton<IReadOnlyApiKeyService>(sp => new ReadOnlyApiKeyService(
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<ReadOnlyApiKeyService>>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IPersonalViewPresetService>(sp => new PersonalViewPresetService(
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<PersonalViewPresetService>>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<ProcessLineageTracker>();
        services.AddSingleton<IdentityRiskScorer>();
        services.AddSingleton<IIdentityRiskView>(sp => sp.GetRequiredService<IdentityRiskScorer>());   // per-identity windows outlive a request scope
        services.AddSingleton(OtDriftDetector.FromConfiguration(configuration));   // read now: a bad controller IP stops start-up
        // One OT drift detector per tenant (baselines, door state and alerts never mix); with tenancy off only the platform one.
        services.AddSingleton(sp => new Tum.Siem.Infrastructure.Tenancy.TenantOtDrift(
            sp.GetRequiredService<OtDriftDetector>(), () => OtDriftDetector.FromConfiguration(configuration), sp.GetService<ITenantContext>(),
            (tenant, detector) => sp.GetRequiredService<OtBaselinePersistence>().Restore(tenant, detector)));
        services.AddSingleton<IOtDriftMonitor>(sp => sp.GetRequiredService<Tum.Siem.Infrastructure.Tenancy.TenantOtDrift>());
        services.AddSingleton<IOtDriftObserver>(sp => sp.GetRequiredService<Tum.Siem.Infrastructure.Tenancy.TenantOtDrift>());
        // One control-plane store per tenant for the process lifetime (each owns a connection pool).
        var otBaselineStores = new System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<IControlPlaneStore?>>(StringComparer.Ordinal);
        services.AddSingleton(sp => new OtBaselinePersistence(
            () => sp.GetRequiredService<Tum.Siem.Infrastructure.Tenancy.TenantOtDrift>().All(),
            tenant => tenant == Tum.Siem.Domain.Entities.Identity.TenantIds.Default
                ? sp.GetService<IControlPlaneStore>()
                : otBaselineStores.GetOrAdd(tenant, t => new Lazy<IControlPlaneStore?>(() => TenantStore(sp, t))).Value,
            tenant => Path.Combine(tenant == Tum.Siem.Domain.Entities.Identity.TenantIds.Default ? storageDirectory : TenantDir(tenant), "ot", "drift_baselines.json"),
            sp.GetRequiredService<ILogger<OtBaselinePersistence>>()));
        services.AddHostedService(sp => sp.GetRequiredService<OtBaselinePersistence>());
        services.AddSingleton<IBehavioralAnalyzer, BehavioralAnalyzer>();   // per-source state must outlive a request scope
        services.AddSingleton<ICanaryTokenService, CanaryTokenService>();
        services.AddScoped<IEventIngestionPipeline, EventIngestionPipeline>();
        services.AddScoped<IDatasetIngestionService, DatasetIngestionService>();
        services.AddScoped<IOtlpLogsIngestionService, OtlpLogsIngestionService>();

        // 5. Syslog receiver (registered ONLY when Siem:Syslog:UdpPort and/or TcpPort is configured)
        var syslogSection = configuration.GetSection(SyslogListenerOptions.SectionName);
        services.Configure<SyslogListenerOptions>(syslogSection);
        // Like ClickHouse above: a value the binder cannot convert (UdpPort=abc) fails the serving host here, but offline
        // diagnostics reports it on listeners.ports instead of exiting without a report.
        var listenerBindingErrors = new List<string>(2);
        // Settings the binder drops without stopping the host: reported as failed, but not as a startup refusal.
        var listenerOmissions = new List<string>(1);
        SyslogListenerOptions syslogBound;
        try
        {
            syslogBound = syslogSection.Get<SyslogListenerOptions>() ?? new SyslogListenerOptions();
        }
        catch (InvalidOperationException) when (offlineDiagnostics)
        {
            syslogBound = new SyslogListenerOptions();
            listenerBindingErrors.Add($"a value under {SyslogListenerOptions.SectionName} has the wrong type and cannot be read");
        }

        bool syslogBindable = listenerBindingErrors.Count == 0;
        if (syslogBound.IsEnabled)
        {
            services.AddSingleton<SyslogListenerService>();
            services.AddHostedService(sp => sp.GetRequiredService<SyslogListenerService>());
        }

        // 5.5 SNMP Trap receiver (registered ONLY when Siem:SnmpTrap:UdpPort is configured)
        var snmpSection = configuration.GetSection(SnmpTrapListenerOptions.SectionName);
        services.Configure<SnmpTrapListenerOptions>(snmpSection);
        SnmpTrapListenerOptions snmpBound;
        bool snmpBindable = true;
        try
        {
            snmpBound = snmpSection.Get<SnmpTrapListenerOptions>() ?? new SnmpTrapListenerOptions();
        }
        catch (InvalidOperationException) when (offlineDiagnostics)
        {
            snmpBound = new SnmpTrapListenerOptions();
            snmpBindable = false;
            listenerBindingErrors.Add($"a value under {SnmpTrapListenerOptions.SectionName} has the wrong type and cannot be read");
        }

        // The binder skips a collection element it cannot convert (V3Users:0:AuthProtocol=bogus) without throwing: the
        // listener would then reject that user's traps as unknown. Report it; the readable users stay bound.
        int configuredV3Users = snmpSection.GetSection(nameof(SnmpTrapListenerOptions.V3Users)).GetChildren().Count();
        if (snmpBindable && snmpBound.V3Users.Count < configuredV3Users)
        {
            listenerOmissions.Add($"an entry under {SnmpTrapListenerOptions.SectionName}:{nameof(SnmpTrapListenerOptions.V3Users)} has a value of the wrong type and cannot be read, so that SNMPv3 user was omitted (the listener still starts with the remaining users and rejects traps from the omitted one)");
        }

        if (snmpBound.IsEnabled)
        {
            services.AddSingleton<SnmpTrapListenerService>();
            services.AddHostedService(sp => sp.GetRequiredService<SnmpTrapListenerService>());
        }

        // 5.6 Appliance self-diagnostics engine (on-demand checks for GET /api/diagnostics and --diagnose)
        services.Configure<DiagnosticsOptions>(configuration.GetSection(DiagnosticsOptions.SectionName));
        services.TryAddSingleton<CachedLedgerIntegrityVerifier>();
        services.AddHttpClient(ApplianceDiagnosticsService.ClickHouseHttpClientName);
        services.AddDiagnosticsCrlHttpClient();
        // Defer ITamperProofLogStorage resolution via factory so offline CLI diagnostics never construct
        // TamperProofLogChain (which would create a missing storage directory before checking it).
        services.AddSingleton<IApplianceDiagnosticsService>(sp =>
        {
            // A malformed Siem:Diagnostics value (ProbeTimeoutSeconds=abc) must not stop every check, offline or on the
            // live API: run with the default thresholds and report the configuration error as a failed check.
            DiagnosticsOptions diagnosticsOptions;
            string? diagnosticsBindingError = null;
            try
            {
                diagnosticsOptions = sp.GetRequiredService<IOptions<DiagnosticsOptions>>().Value;
            }
            catch (InvalidOperationException)
            {
                diagnosticsOptions = new DiagnosticsOptions();
                diagnosticsBindingError = $"a value under {DiagnosticsOptions.SectionName} has the wrong type and cannot be read";
            }

            return new ApplianceDiagnosticsService(
                () => sp.GetRequiredService<ITamperProofLogStorage>(),
                sp.GetRequiredService<CachedLedgerIntegrityVerifier>(),
                sp.GetRequiredService<TumLogOptions>(),
                sp.GetRequiredService<IOptions<SiemServerOptions>>(),
                // Re-binding the section through IOptions would throw the same binder error the offline check must report.
                clickHouseBindingError != null
                    ? Options.Create(clickHouseOptions)
                    : sp.GetRequiredService<IOptions<ClickHouseStorageOptions>>(),
                Options.Create(diagnosticsOptions),
                sp.GetRequiredService<IConfiguration>(),
                sp.GetRequiredService<IHttpClientFactory>(),
                controlPlaneStore: null,
                // Reading an unbindable section through IOptions would throw the same binder error.
                syslogBindable ? sp.GetService<IOptions<SyslogListenerOptions>>() : null,
                // Offline, nothing is bound: constructing a listener only parses its settings, and a bad CIDR would throw
                // before any check runs. The offline port check works from the options alone.
                offlineDiagnostics ? null : sp.GetService<SyslogListenerService>(),
                snmpBindable ? sp.GetService<IOptions<SnmpTrapListenerOptions>>() : null,
                offlineDiagnostics ? null : sp.GetService<SnmpTrapListenerService>(),
                sp.GetService<IHttpListenerInfoProvider>(),
                sp.GetService<ITenantContext>(),
                sp.GetService<TimeProvider>(),
                sp.GetService<ILogger<ApplianceDiagnosticsService>>())
            {
                // Resolved inside the PostgreSQL check: a connection string the store cannot parse must fail that check only.
                ControlPlaneStoreFactory = () => sp.GetService<IControlPlaneStore>(),
                ClickHouseConfigurationError = clickHouseBindingError,
                WormArchiveConfigurationError = wormArchiveConfigurationError,
                ListenerConfigurationError = listenerBindingErrors.Count > 0 ? string.Join("; ", listenerBindingErrors) : null,
                ListenerConfigurationOmission = listenerOmissions.Count > 0 ? string.Join("; ", listenerOmissions) : null,
                DiagnosticsConfigurationError = diagnosticsBindingError,
                SyslogConfigurationUnreadable = !syslogBindable
            };
        });

        // 6. NetFlow / IPFIX receiver (registered ONLY when Siem:NetFlow:UdpPort is configured)
        var netFlowSection = configuration.GetSection(NetFlowListenerOptions.SectionName);
        var netFlowOptions = netFlowSection.Get<NetFlowListenerOptions>() ?? new NetFlowListenerOptions();
        if (netFlowOptions.IsEnabled)
        {
            netFlowOptions.Validate();
            services.Configure<NetFlowListenerOptions>(netFlowSection);
            services.AddSingleton<NetFlowListenerService>();
            services.AddHostedService(sp => sp.GetRequiredService<NetFlowListenerService>());
        }

        // Clock integrity for WORM timestamps: poll Siem:NtpServerHost (disable with Siem:NtpCheckEnabled=false).
        if (!string.IsNullOrWhiteSpace(siemOptions.NtpServerHost) && configuration.GetValue("Siem:NtpCheckEnabled", true))
        {
            services.AddSingleton(sp => new NtpTimeSyncService(
                siemOptions.NtpServerHost,
                logger: sp.GetRequiredService<ILogger<NtpTimeSyncService>>()));
            services.AddSingleton<ITimeSyncStatus>(sp => sp.GetRequiredService<NtpTimeSyncService>());
            services.AddHostedService(sp => sp.GetRequiredService<NtpTimeSyncService>());
        }

        // SIEM self-defense: silent-sensor tamper alerts, and alert-storm clustering in front of the dispatcher.
        services.AddSingleton<IAlertDeduplicationService, AlertDeduplicationService>();
        // The options type itself is not registered, so the client must be given the bound value or it runs without AllowedHosts.
        services.TryAddSingleton<ISmtpDeliveryClient>(sp => new SystemNetSmtpDeliveryClient(sp.GetService<IOptions<ExternalNotificationOptions>>()?.Value));
        services.AddSingleton<IExternalNotificationService>(sp => new ExternalNotificationService(
            sp.GetRequiredService<IAlertChannelManagerService>(),
            sp.GetRequiredService<IHttpClientFactory>(),
            directHttpClient: null,
            sp.GetService<ISmtpDeliveryClient>(),
            sp.GetService<ITamperProofLogStorage>(),
            sp.GetService<IOptions<ExternalNotificationOptions>>(),
            sp.GetRequiredService<ILogger<ExternalNotificationService>>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<SensorSilenceMonitor>();
        services.AddHostedService(sp => sp.GetRequiredService<SensorSilenceMonitor>());

        // Continuous background SIEM self-monitoring (UDP kernel drops, queue saturation, WORM/ClickHouse disk, silent assets)
        services.Configure<SelfMonitoringOptions>(configuration.GetSection(SelfMonitoringOptions.SectionName));
        services.TryAddSingleton<ILogSourceActivityTracker, LogSourceActivityTracker>();
        services.TryAddSingleton<IUdpKernelDropProbe>(_ => new LinuxProcUdpKernelDropProbe());
        services.TryAddSingleton<IIngestionQueueProbe>(sp => new PipelineIngestionQueueProbe(
            sp.GetService<ITumRingBufferIngestor>(),
            sp.GetService<SyslogListenerService>(),
            sp.GetService<SnmpTrapListenerService>(),
            sp.GetService<ClickHouseOtTelemetryStore>(),
            sp.GetService<NetFlowListenerService>()));
        services.TryAddSingleton<IStorageDiskProbe>(sp => new StorageDiskWatermarkProbe(
            sp.GetService<TumLogOptions>(),
            sp.GetService<IOptions<SiemServerOptions>>(),
            sp.GetService<IOptions<ClickHouseStorageOptions>>(),
            sp.GetService<ClickHouseSinkAdapter>(),
            sp.GetService<ILogger<StorageDiskWatermarkProbe>>()));
        services.TryAddSingleton<ISelfMonitoringService>(sp => new SelfMonitoringService(
            sp.GetRequiredService<IOptions<SelfMonitoringOptions>>(),
            sp.GetRequiredService<IUdpKernelDropProbe>(),
            sp.GetRequiredService<IIngestionQueueProbe>(),
            sp.GetRequiredService<IStorageDiskProbe>(),
            sp.GetRequiredService<IAgentFleetService>(),
            sp.GetRequiredService<ILogSourceActivityTracker>(),
            sp.GetRequiredService<IIncidentManagementService>(),
            sp.GetService<IAlertDispatcher>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<ILogger<SelfMonitoringService>>()));
        services.AddHostedService<SelfMonitoringBackgroundService>();
        if (services.LastOrDefault(d => d.ServiceType == typeof(IAlertDispatcher)) is { } dispatcher)
        {
            services.Remove(dispatcher);
            services.AddSingleton(sp => new AlertStormShield(
                new ExternalNotificationDispatcher(
                    (IAlertDispatcher)(dispatcher.ImplementationInstance
                        ?? dispatcher.ImplementationFactory?.Invoke(sp)
                        ?? ActivatorUtilities.CreateInstance(sp, dispatcher.ImplementationType!)),
                    sp.GetRequiredService<IExternalNotificationService>(),
                    sp.GetService<ITenantContext>())));
            // SOAR playbooks react to every alert after it went out through the shield;
            // ExternalNotificationDispatcher sits inside AlertStormShield so suppressed repeats stay suppressed
            // and storm summaries reach external channels; AlertDeduplicatingDispatcher sits in front.
            services.AddSingleton<IAlertDispatcher>(sp => new AlertDeduplicatingDispatcher(
                new SoarTriggerDispatcher(
                    sp.GetRequiredService<AlertStormShield>(),
                    sp.GetRequiredService<SoarPlaybookService>(),
                    sp.GetRequiredService<ILogger<SoarTriggerDispatcher>>()),
                sp.GetRequiredService<IAlertDeduplicationService>(),
                sp.GetService<ITenantContext>()));
            services.AddHostedService(sp => new AlertStormFlusher(
                sp.GetRequiredService<AlertStormShield>(), sp.GetRequiredService<ILogger<AlertStormFlusher>>()));
        }

        // Open-Core extension port defaults (downstream hosts may override via DI before or after).
        services.Configure<GeoIpOptions>(configuration.GetSection(GeoIpOptions.SectionName));
        services.Configure<AgentReleaseOptions>(configuration.GetSection(AgentReleaseOptions.SectionName));
        services.TryAddSingleton<IGeoIpLookupPort, MaxMindGeoIpLookupAdapter>();
        services.TryAddSingleton<ISystemCapabilitiesProvider, OssSystemCapabilitiesProvider>();
        services.TryAddSingleton<IRetentionFreezePolicy, AllowAllRetentionFreezePolicy>();
        services.TryAddSingleton<IStoragePolicyProvider, OssStoragePolicyProvider>();
        services.TryAddSingleton<ICompliancePackProvider, EmptyCompliancePackProvider>();
        services.TryAddSingleton<ICustomReportProvider, EmptyCustomReportProvider>();

        // WORM cold archive, retention purge archive-guard, and isolated DR restore-and-verify drill.
        // (Bound and validated near the top of this method so offline diagnostics can report an invalid setting.)
        services.Configure<WormArchiveOptions>(wormArchiveSection);
        bool wormTenancyEnabled = bool.TryParse(configuration["Siem:Tenancy:Enabled"], out bool wormTenancyFlag) && wormTenancyFlag;
        services.AddSingleton(sp => ActivatorUtilities.CreateInstance<WormArchiveService>(sp, wormTenancyEnabled));
        services.AddSingleton<IWormArchiveService>(sp => sp.GetRequiredService<WormArchiveService>());
        if (wormArchiveOptions.Enabled && wormArchiveOptions.IsConfigured && wormArchiveConfigurationError == null)
        {
            services.AddHostedService<WormArchiveBackgroundService>();
        }

        return services;
    }
}
