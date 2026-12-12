// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Siem.Infrastructure.Tenancy;

/// <summary>
/// One shared rule catalog, separate detection state per tenant. Rule changes (register, enable, remove) apply to
/// every tenant's engine; evaluation and correlation windows run in the caller's tenant engine, so one tenant's
/// events never complete another tenant's correlation (e.g. a brute-force count).
/// ponytail: a new tenant engine starts cold (no correlation warm-up from its ledger history).
/// </summary>
public sealed class TenantSigmaRuleEngine : ISigmaRuleEngine
{
    private readonly ISigmaRuleEngine _default;
    private readonly Func<ISigmaRuleEngine> _newEngine;
    private readonly ITenantContext? _tenants;
    private readonly Dictionary<string, ISigmaRuleEngine> _engines = new(StringComparer.Ordinal);
    private readonly object _catalogLock = new();
    private TenantCatalogState? _latestCapture;

    public TenantSigmaRuleEngine(ISigmaRuleEngine defaultEngine, Func<ISigmaRuleEngine> newEngine, ITenantContext? tenants)
    {
        _default = defaultEngine ?? throw new ArgumentNullException(nameof(defaultEngine));
        _newEngine = newEngine ?? throw new ArgumentNullException(nameof(newEngine));
        _tenants = tenants;
    }

    private ISigmaRuleEngine Current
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

            lock (_catalogLock)
            {
                if (!_engines.TryGetValue(tenant, out var engine))
                {
                    // Seeded under the catalog lock, so no rule or routing change can slip between copy and registration.
                    engine = _newEngine();
                    if (engine.SupportsLogsourceRoutingUpdates)
                    {
                        engine.UpdateLogsourceRouting(_default.GetLogsourceRouting());
                        engine.UpdateEvaluationSettings(_default.GetEvaluationSettings());
                    }
                    foreach (var rule in _default.GetRules())
                    {
                        engine.RegisterRule(rule);
                        engine.SetRuleEnabled(rule.Id, rule.Enabled);
                    }

                    _engines[tenant] = engine;
                }

                return engine;
            }
        }
    }

    private T Everywhere<T>(Func<ISigmaRuleEngine, T> change, bool catalogChange = true)
    {
        lock (_catalogLock)
        {
            if (catalogChange)
            {
                CaptureLateEnginesUnderLock();
            }

            T result = change(_default);
            foreach (var engine in _engines.Values)
            {
                change(engine);
            }

            return result;
        }
    }

    // A tenant engine created after the latest capture but before the first catalog change still holds the captured
    // catalog; capture it now, before that change resets its correlation windows, so a restore can bring them back.
    private void CaptureLateEnginesUnderLock()
    {
        var capture = _latestCapture;
        if (capture == null || capture.Swapped)
        {
            return;
        }

        foreach (var engine in _engines.Values)
        {
            if (!capture.States.ContainsKey(engine))
            {
                capture.States[engine] = engine.CaptureCatalogState();
            }
        }

        capture.Swapped = true;
    }

    public int ActiveRuleCount => _default.ActiveRuleCount;

    public IReadOnlyList<SigmaRule> GetRules() => _default.GetRules();

    public bool RemoveRule(string ruleId) => Everywhere(e => e.RemoveRule(ruleId));

    public bool SetRuleEnabled(string ruleId, bool enabled) => Everywhere(e => e.SetRuleEnabled(ruleId, enabled));

    public void RegisterRule(SigmaRule rule) => Everywhere(e => { e.RegisterRule(rule); return true; });

    public void RegisterRules(IEnumerable<SigmaRule> rules)
    {
        var list = rules.ToList();
        Everywhere(e => { e.RegisterRules(list); return true; });
    }

    public void ReplaceRules(IEnumerable<SigmaRule> rules)
    {
        var list = rules.ToList();
        Everywhere(e => { e.ReplaceRules(list); return true; });
    }

    private sealed class TenantCatalogState(Dictionary<ISigmaRuleEngine, object?> states, IReadOnlyList<SigmaRule> rules)
    {
        public Dictionary<ISigmaRuleEngine, object?> States { get; } = states;
        public IReadOnlyList<SigmaRule> Rules { get; } = rules;
        public bool Swapped { get; set; }
    }

    public object? CaptureCatalogState()
    {
        lock (_catalogLock)
        {
            var states = new Dictionary<ISigmaRuleEngine, object?>(ReferenceEqualityComparer.Instance) { [_default] = _default.CaptureCatalogState() };
            foreach (var engine in _engines.Values)
            {
                states[engine] = engine.CaptureCatalogState();
            }

            var capture = new TenantCatalogState(states, _default.GetRules().ToList());
            _latestCapture = capture;
            return capture;
        }
    }

    public void ReleaseCatalogState(object state)
    {
        if (state is not TenantCatalogState captured)
        {
            return;
        }

        lock (_catalogLock)
        {
            // The capture is only needed until the update it guarded has finished; do not keep the old catalogs and windows.
            if (ReferenceEquals(_latestCapture, captured))
            {
                _latestCapture = null;
            }

            foreach (var (engine, engineState) in captured.States)
            {
                if (engineState != null)
                {
                    engine.ReleaseCatalogState(engineState);
                }
            }
        }
    }

    public void RestoreCatalogState(object state)
    {
        if (state is not TenantCatalogState captured)
        {
            throw new ArgumentException("State was not captured by this engine.", nameof(state));
        }

        lock (_catalogLock)
        {
            // An engine without an exact state (or created after the capture) gets the captured rule set instead.
            foreach (var engine in new[] { _default }.Concat(_engines.Values))
            {
                if (captured.States.TryGetValue(engine, out var engineState) && engineState != null)
                {
                    engine.RestoreCatalogState(engineState);
                }
                else
                {
                    engine.ReplaceRules(captured.Rules);
                }
            }
        }
    }

    public void ClearRules() => Everywhere(e => { e.ClearRules(); return true; });

    public bool SupportsLogsourceRoutingUpdates => _default.SupportsLogsourceRoutingUpdates;

    public SigmaLogsourceRoutingConfig GetLogsourceRouting() => _default.GetLogsourceRouting();

    public SigmaLogsourceRoutingLimits GetLogsourceRoutingLimits() => _default.GetLogsourceRoutingLimits();

    public void UpdateLogsourceRouting(SigmaLogsourceRoutingConfig config)
        => Everywhere(e => { e.UpdateLogsourceRouting(config); return true; }, catalogChange: false);

    public SigmaEngineRuntimeMode GetEvaluationSettings() => _default.GetEvaluationSettings();

    public void UpdateEvaluationSettings(SigmaEngineRuntimeMode settings)
        => Everywhere(e => { e.UpdateEvaluationSettings(settings); return true; }, catalogChange: false);

    public void UpdateEngineConfiguration(SigmaLogsourceRoutingConfig routing, SigmaEngineRuntimeMode settings)
        => Everywhere(e => { e.UpdateEngineConfiguration(routing, settings); return true; }, catalogChange: false);

    public SigmaEngineDiagnosticSnapshot GetDiagnosticSnapshot() => _default.GetDiagnosticSnapshot();

    public SigmaBucketStats GetBucketStats() => _default.GetBucketStats();

    public IReadOnlyList<SigmaMatchResult> Evaluate(TumLogEntry entry) => Current.Evaluate(entry);

    public int WarmUpCorrelations(IEnumerable<TumLogEntry> history, DateTimeOffset nowUtc) => Current.WarmUpCorrelations(history, nowUtc);
}
