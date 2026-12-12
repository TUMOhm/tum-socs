// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models.Decoders;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;

namespace Tum.Siem.Infrastructure.Ingestion;

/// <summary>
/// Single-node Decoder Studio. Analyzes pasted samples, previews draft packs against the Sigma logsource index, and
/// manages locally stored user packs and built-in overrides.
/// </summary>
/// <remarks>
/// Reuses <see cref="CompiledDecoderPack.TryCompile"/> (the file loader's parser, regex safety, and limits),
/// <see cref="IDecoderPackService.ValidateAndTest"/> (PII-sanitized decode preview), and
/// <see cref="SigmaExplainTracer"/> (logsource index and required-field masks). Every mutation is written to the WORM
/// ledger and fails closed: when the audit append fails the file change is rolled back and no reload happens.
/// The pasted sample is processed in memory only and never reaches disk, the ledger, or a log.
/// </remarks>
public sealed class DecoderStudioService : IDecoderStudioService
{
    public const string AuditEventCreated = "DECODER.STUDIO.PACK_CREATED";
    public const string AuditEventUpdated = "DECODER.STUDIO.PACK_UPDATED";
    public const string AuditEventOverridden = "DECODER.STUDIO.PACK_OVERRIDDEN";
    public const string AuditEventImported = "DECODER.STUDIO.PACK_IMPORTED";
    public const string AuditEventDeleted = "DECODER.STUDIO.PACK_DELETED";

    /// <summary>Maximum number of locally stored user packs (including overrides).</summary>
    public const int MaxUserPacks = 128;

    /// <summary>Maximum length of a token value returned by sample analysis.</summary>
    public const int MaxTokenValueLength = 200;

    private static readonly Regex SafeIdRegex = new(
        "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        TimeSpan.FromMilliseconds(100));

    private static readonly HashSet<string> ReservedDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    private static readonly Dictionary<string, string?> FieldTargets = new(StringComparer.Ordinal)
    {
        ["EventName"] = "event_name",
        ["PayloadSanitized"] = "message",
        ["ClientIp"] = "client_ip",
        ["RequestPath"] = "request_path",
        ["HttpMethod"] = "http_method",
        ["StatusCode"] = "status_code",
        ["UserId"] = "user_id",
        ["Severity"] = "severity",
        ["StandardAction"] = "event_name",
        ["ApplicationName"] = "application_name",
        ["Environment"] = null,
        ["ParentImage"] = "attributes.ParentImage",
        ["Image"] = "attributes.Image",
        ["DestinationIp"] = "destination_ip",
        ["DestinationPort"] = "destination_port",
        ["BytesReceived"] = "attributes.BytesReceived",
        ["Hostname"] = "hostname",
        ["ProcessId"] = "attributes.ProcessId"
    };

    private readonly DecoderPackStore _store;
    private readonly IDecoderPackService _packService;
    private readonly ISigmaRuleEngine _sigmaEngine;
    private readonly ITamperProofLogStorage? _ledger;
    private readonly ITumPiiSanitizer _pii;
    private readonly ILogger<DecoderStudioService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private volatile bool _recoveryRequired;

    /// <summary>
    /// Existence check used to confirm a rolled-back create is really gone. Defaults to <see cref="IsConfirmedAbsent"/>;
    /// tests replace it to exercise the unconfirmed-rollback (quarantine) path.
    /// </summary>
    internal Func<string, bool> ConfirmedAbsentProbe { get; set; } = IsConfirmedAbsent;

    public DecoderStudioService(
        DecoderPackStore store,
        IDecoderPackService packService,
        ISigmaRuleEngine sigmaEngine,
        ITamperProofLogStorage? ledger = null,
        ITumPiiSanitizer? piiSanitizer = null,
        ILogger<DecoderStudioService>? logger = null,
        TimeProvider? timeProvider = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _packService = packService ?? throw new ArgumentNullException(nameof(packService));
        _sigmaEngine = sigmaEngine ?? throw new ArgumentNullException(nameof(sigmaEngine));
        _ledger = ledger;
        _pii = piiSanitizer ?? new TumPiiSanitizer();
        _logger = logger ?? NullLogger<DecoderStudioService>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    // ------------------------------------------------------------------------------------------------
    // Analyze / preview (read-only, nothing persisted)
    // ------------------------------------------------------------------------------------------------

    /// <inheritdoc />
    public DecoderStudioAnalyzeResponse Analyze(DecoderStudioAnalyzeRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        string sample = RequireSingleLineSample(request.Sample);

        DecoderSampleAnalysis analysis = request.Parse is { } retained
            ? DecoderSampleAnalyzer.AnalyzeWithParser(sample, ToParseDefinition(retained))
            : DecoderSampleAnalyzer.Analyze(sample);
        var candidates = analysis.Candidates
            .Select(c => new DecoderStudioCandidate
            {
                Primitive = c.Primitive,
                Label = c.Label,
                Detected = c.Detected,
                Parse = ToParseDraft(c.Parse),
                Tokens = c.Fields
                    .Select(f => new DecoderStudioToken(
                        Truncate(f.Key, TumLogAttributesMaxKey),
                        Truncate(_pii.SanitizeText(f.Value).SanitizedText, MaxTokenValueLength)))
                    .ToArray(),
                Note = c.Note
            })
            .ToArray();

        return new DecoderStudioAnalyzeResponse
        {
            RecommendedPrimitive = analysis.RecommendedPrimitive,
            RecommendedIndex = analysis.RecommendedIndex,
            Candidates = candidates,
            MaxSampleLength = LogDecoderPipeline.MaxRawLogLength,
            Persisted = false
        };
    }

    private const int TumLogAttributesMaxKey = 64;

    /// <inheritdoc />
    public DecoderStudioPreviewResponse Preview(DecoderStudioPreviewRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        string sample = RequireSingleLineSample(request.Sample);

        if (!TryBuildPackText(request.PackText, request.Draft, out string packText, out DecoderPackValidationError? buildError))
        {
            return new DecoderStudioPreviewResponse { Valid = false, Errors = [buildError!] };
        }

        ValidateDecoderPackResult result = _packService.ValidateAndTest(packText, sample, request.SourceHint);
        if (!result.Valid)
        {
            return new DecoderStudioPreviewResponse { Valid = false, Errors = result.Errors, Result = result };
        }

        DecoderStudioBucketSummary? bucket = null;
        IReadOnlyList<DecoderStudioFieldHint> hints = Array.Empty<DecoderStudioFieldHint>();

        if (result.SampleDecoded &&
            CompiledDecoderPack.TryCompile(packText, "<studio>", out CompiledDecoderPack? compiled, out _) &&
            compiled is not null &&
            compiled.TryDecode(sample, out var decoded) &&
            decoded is not null)
        {
            TumLogEntry entry = decoded.ToTumLogEntry(request.SourceHint);
            SigmaEngineDiagnosticSnapshot engine = _sigmaEngine.GetDiagnosticSnapshot();
            SigmaBucketFieldSummary summary = SigmaExplainTracer.SummarizeBucketFieldRequirements(entry, engine.Rules, engine.Routing);

            bucket = new DecoderStudioBucketSummary
            {
                HasLogsourceTags = summary.HasLogsourceTags,
                Product = summary.ResolvedLogSource.Product,
                Service = summary.ResolvedLogSource.Service,
                Category = summary.ResolvedLogSource.Category,
                TotalRuleCount = summary.TotalRuleCount,
                GlobalBucketRuleCount = summary.GlobalBucketRuleCount,
                CandidateRuleCount = summary.CandidateRuleCount,
                ScopedCandidateRuleCount = summary.ScopedCandidateRuleCount,
                EnabledScopedRuleCount = summary.EnabledScopedRuleCount,
                BlockedByMissingFieldsCount = summary.BlockedByMissingFieldsCount,
                MatchedBuckets = summary.MatchedBuckets.ToArray()
            };

            hints = summary.Fields
                .Where(f => f.MissingForRuleCount > 0)
                .Select(f => new DecoderStudioFieldHint
                {
                    Field = f.FieldName,
                    RequiredByRuleCount = f.RequiredByRuleCount,
                    MissingForRuleCount = f.MissingForRuleCount,
                    SuggestedTarget = FieldTargets.GetValueOrDefault(f.FieldName)
                })
                .ToArray();
        }

        return new DecoderStudioPreviewResponse
        {
            Valid = true,
            Result = result,
            LogSource = result.LogSource ?? result.Pack?.LogSource,
            Bucket = bucket,
            MissingFields = hints,
            CanonicalYaml = packText,
            Persisted = false
        };
    }

    // ------------------------------------------------------------------------------------------------
    // Inventory / read
    // ------------------------------------------------------------------------------------------------

    /// <inheritdoc />
    public DecoderStudioInventory List()
    {
        DecoderPackSnapshot snapshot = _store.CurrentSnapshot;
        var builtInIds = new HashSet<string>(_store.BuiltInPacks.Select(p => p.Id), StringComparer.OrdinalIgnoreCase);

        var entries = snapshot.Packs
            .Select(p => ToEntry(p, builtInIds))
            .OrderBy(e => e.Origin == "builtin" ? 1 : 0)
            .ThenBy(e => e.Id, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        return new DecoderStudioInventory
        {
            Enabled = _store.ResolvedUserDirectory is not null,
            MaxUserPacks = MaxUserPacks,
            UserPackCount = entries.Count(e => e.Origin != "builtin"),
            Packs = entries,
            Errors = snapshot.Errors
                .Where(e => e.Source.StartsWith(DecoderPackStore.UserSourcePrefix, StringComparison.Ordinal) ||
                            e.Source == "<user-directory>")
                .ToArray()
        };
    }

    /// <inheritdoc />
    public DecoderStudioPackDetail Get(string id, bool builtInOriginal)
    {
        (CompiledDecoderPack pack, string text) = LoadPackText(id, builtInOriginal);
        var builtInIds = new HashSet<string>(_store.BuiltInPacks.Select(p => p.Id), StringComparer.OrdinalIgnoreCase);

        DecoderStudioDraft? draft = null;
        if (DecoderPackParser.TryParse(text, "<studio>", out DecoderPackDefinition? def, out _) && def is not null)
        {
            draft = ToDraft(def);
        }

        return new DecoderStudioPackDetail
        {
            Pack = ToEntry(pack, builtInIds),
            Draft = draft,
            Yaml = ToYaml(text)
        };
    }

    /// <inheritdoc />
    public string ExportYaml(string id, bool builtInOriginal)
    {
        (_, string text) = LoadPackText(id, builtInOriginal);
        return ToYaml(text);
    }

    private (CompiledDecoderPack Pack, string Text) LoadPackText(string id, bool builtInOriginal)
    {
        string trimmed = (id ?? string.Empty).Trim();
        CompiledDecoderPack? pack;
        string? text;
        bool read;
        if (builtInOriginal)
        {
            // Built-in files are never written by Studio, so no gate is needed; the built-in list is the trusted origin.
            pack = _store.BuiltInPacks.FirstOrDefault(p => string.Equals(p.Id, trimmed, StringComparison.OrdinalIgnoreCase));
            if (pack is null)
            {
                throw NotLoaded(trimmed, builtInOriginal);
            }

            read = _store.TryReadPackSourceText(pack, out text);
        }
        else
        {
            // User pack files are replaced before the audit append completes. Waiting for the mutation gate means a read
            // only ever sees committed bytes: the new file after success, the restored file after rollback, and a refusal
            // when the rollback failed and the on-disk state is unaudited. The effective pack is chosen after the wait
            // so a replacement or deletion that committed meanwhile is never read through stale metadata.
            _gate.Wait();
            try
            {
                EnsureNotQuarantined();
                pack = _store.CurrentSnapshot.Packs.FirstOrDefault(p => string.Equals(p.Id, trimmed, StringComparison.OrdinalIgnoreCase));
                if (pack is null)
                {
                    throw NotLoaded(trimmed, builtInOriginal);
                }

                read = _store.TryReadPackSourceText(pack, out text);
            }
            finally
            {
                _gate.Release();
            }
        }

        if (!read || text is null)
        {
            throw new KeyNotFoundException($"The source file of decoder pack '{LogText.Sanitize(trimmed)}' could not be read.");
        }

        return (pack, text);
    }

    private static KeyNotFoundException NotLoaded(string trimmedId, bool builtInOriginal)
        => new($"No {(builtInOriginal ? "built-in " : string.Empty)}decoder pack with id '{LogText.Sanitize(trimmedId)}' is loaded.");

    // ------------------------------------------------------------------------------------------------
    // Mutations (audited, fail closed)
    // ------------------------------------------------------------------------------------------------

    private enum SaveMode
    {
        Create,
        Replace,
        Import,
        OverrideBuiltIn
    }

    /// <inheritdoc />
    public Task<DecoderStudioMutationResult> CreateAsync(DecoderStudioSaveRequest request, string actor, CancellationToken cancellationToken = default)
        => SaveAsync(SaveMode.Create, null, request, actor, cancellationToken);

    /// <inheritdoc />
    public Task<DecoderStudioMutationResult> ReplaceAsync(string id, DecoderStudioSaveRequest request, string actor, CancellationToken cancellationToken = default)
        => SaveAsync(SaveMode.Replace, id, request, actor, cancellationToken);

    /// <inheritdoc />
    public Task<DecoderStudioMutationResult> ImportAsync(DecoderStudioSaveRequest request, string actor, CancellationToken cancellationToken = default)
        => SaveAsync(SaveMode.Import, null, request, actor, cancellationToken);

    /// <inheritdoc />
    public async Task<DecoderStudioMutationResult> OverrideBuiltInAsync(string id, string actor, CancellationToken cancellationToken = default)
    {
        string trimmed = (id ?? string.Empty).Trim();
        CompiledDecoderPack? builtIn = _store.BuiltInPacks.FirstOrDefault(p => string.Equals(p.Id, trimmed, StringComparison.OrdinalIgnoreCase));
        if (builtIn is null)
        {
            throw new KeyNotFoundException($"No built-in decoder pack with id '{LogText.Sanitize(trimmed)}' exists.");
        }

        if (!_store.TryReadPackSourceText(builtIn, out string? text) || text is null)
        {
            throw new KeyNotFoundException($"The source file of built-in pack '{LogText.Sanitize(trimmed)}' could not be read.");
        }

        return await SaveAsync(
            SaveMode.OverrideBuiltIn,
            null,
            new DecoderStudioSaveRequest { PackText = text, OverrideBuiltIn = true },
            actor,
            cancellationToken).ConfigureAwait(false);
    }

    private async Task<DecoderStudioMutationResult> SaveAsync(
        SaveMode mode,
        string? expectedId,
        DecoderStudioSaveRequest request,
        string actor,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        string safeActor = SafeActor(actor);

        if (!TryBuildPackText(request.PackText, request.Draft, out string packText, out DecoderPackValidationError? buildError))
        {
            return Rejected(mode, null, buildError!);
        }

        if (!CompiledDecoderPack.TryCompile(packText, "<studio>", out CompiledDecoderPack? compiled, out List<DecoderPackValidationError> errors) ||
            compiled is null)
        {
            return new DecoderStudioMutationResult { Succeeded = false, Action = ActionName(mode), Errors = errors };
        }

        string packId = compiled.Id;
        if (!IsSafeFileId(packId))
        {
            return Rejected(mode, packId, new DecoderPackValidationError(
                "<studio>", packId, "INVALID_ID", "The pack id cannot be used as a stored file name (reserved or ends with a dot)."));
        }

        if (mode == SaveMode.Replace && !string.Equals(packId, (expectedId ?? string.Empty).Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return Rejected(mode, packId, new DecoderPackValidationError(
                "<studio>", packId, "ID_MISMATCH", "The pack id in the body must match the pack being replaced."));
        }

        string? userDirectory = _store.ResolvedUserDirectory;
        if (userDirectory is null)
        {
            throw new IOException("The local decoder user-pack directory is not available; the change was not applied.");
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureNotQuarantined();
            DecoderPackSnapshot snapshot = _store.CurrentSnapshot;
            CompiledDecoderPack? existingUser = snapshot.Packs.FirstOrDefault(p =>
                _store.IsUserPack(p) &&
                string.Equals(p.Id, packId, StringComparison.OrdinalIgnoreCase));
            bool builtInExists = _store.BuiltInPacks.Any(p => string.Equals(p.Id, packId, StringComparison.OrdinalIgnoreCase));

            if (mode == SaveMode.Replace && existingUser is null)
            {
                throw new KeyNotFoundException($"No stored user pack with id '{LogText.Sanitize(packId)}' exists.");
            }

            if (mode is SaveMode.Create or SaveMode.OverrideBuiltIn && existingUser is not null)
            {
                throw new DecoderStudioConflictException($"A user pack with id '{LogText.Sanitize(packId)}' already exists; replace it instead.");
            }

            if (mode == SaveMode.Import && existingUser is not null && !request.ReplaceExisting)
            {
                throw new DecoderStudioConflictException($"A user pack with id '{LogText.Sanitize(packId)}' already exists; set replaceExisting to overwrite it.");
            }

            if (existingUser is null && builtInExists && !request.OverrideBuiltIn)
            {
                throw new DecoderStudioConflictException(
                    $"The id '{LogText.Sanitize(packId)}' belongs to a built-in pack; set overrideBuiltIn to store a local override.");
            }

            int userCount = snapshot.Packs.Count(p => _store.IsUserPack(p));
            if (existingUser is null && userCount >= MaxUserPacks)
            {
                throw new DecoderStudioConflictException($"The local user-pack limit of {MaxUserPacks} packs has been reached.");
            }

            string auditEvent = mode switch
            {
                SaveMode.Import => AuditEventImported,
                _ when existingUser is not null => AuditEventUpdated,
                _ when builtInExists => AuditEventOverridden,
                _ => AuditEventCreated
            };

            string destination = ResolveDestination(userDirectory, packId, existingUser);
            byte[]? previousBytes = File.Exists(destination) ? File.ReadAllBytes(destination) : null;
            if (existingUser is null && previousBytes is not null)
            {
                throw new DecoderStudioConflictException(
                    $"The file name for pack id '{LogText.Sanitize(packId)}' is already used by a different stored pack.");
            }

            if (existingUser is not null &&
                (previousBytes is null ||
                 !CompiledDecoderPack.TryCompile(Encoding.UTF8.GetString(previousBytes), "<studio>", out CompiledDecoderPack? onDisk, out _) ||
                 onDisk is null ||
                 !string.Equals(onDisk.Id, packId, StringComparison.OrdinalIgnoreCase)))
            {
                throw new DecoderStudioConflictException(
                    $"The stored file for pack id '{LogText.Sanitize(packId)}' changed on disk; reload the inventory and retry.");
            }
            byte[] newBytes = new UTF8Encoding(false).GetBytes(packText);

            string summary = BuildAuditSummary(auditEvent, packId, compiled, newBytes, builtInExists);

            using IDisposable mutation = _store.BeginMutation();
            WriteAtomically(userDirectory, destination, newBytes, overwrite: existingUser is not null);
            try
            {
                await AppendAuditAsync(auditEvent, safeActor, summary, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                RollbackOrQuarantine(userDirectory, destination, previousBytes);
                throw;
            }

            DecoderPackSnapshot reloaded = _store.ReloadForMutation();
            CompiledDecoderPack? loaded = reloaded.Packs.FirstOrDefault(p =>
                _store.IsUserPack(p) &&
                string.Equals(p.Id, packId, StringComparison.OrdinalIgnoreCase));
            if (loaded is null)
            {
                _logger.LogError("Decoder Studio wrote pack '{PackId}' but it did not load after reload.", LogText.Sanitize(packId));
                throw new DecoderStudioStoredNotActiveException("The pack was stored but did not load; review the pack inventory errors.");
            }

            _logger.LogInformation("Decoder Studio {Event} pack '{PackId}' by {Actor}.", auditEvent, LogText.Sanitize(packId), LogText.Sanitize(safeActor));

            var builtInIds = new HashSet<string>(_store.BuiltInPacks.Select(p => p.Id), StringComparer.OrdinalIgnoreCase);
            return new DecoderStudioMutationResult
            {
                Succeeded = true,
                Action = ActionName(mode),
                PackId = packId,
                AuditEvent = auditEvent,
                AuditSummary = summary,
                Pack = ToEntry(loaded, builtInIds)
            };
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async Task<DecoderStudioMutationResult> DeleteAsync(string id, string actor, CancellationToken cancellationToken = default)
    {
        string trimmed = (id ?? string.Empty).Trim();
        string safeActor = SafeActor(actor);

        string? userDirectory = _store.ResolvedUserDirectory;
        if (userDirectory is null)
        {
            throw new IOException("The local decoder user-pack directory is not available; the change was not applied.");
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureNotQuarantined();
            DecoderPackSnapshot snapshot = _store.CurrentSnapshot;
            CompiledDecoderPack? existingUser = snapshot.Packs.FirstOrDefault(p =>
                _store.IsUserPack(p) &&
                string.Equals(p.Id, trimmed, StringComparison.OrdinalIgnoreCase));

            if (existingUser is null)
            {
                if (_store.BuiltInPacks.Any(p => string.Equals(p.Id, trimmed, StringComparison.OrdinalIgnoreCase)))
                {
                    throw new DecoderStudioConflictException("Built-in decoder packs cannot be deleted.");
                }

                throw new KeyNotFoundException($"No stored user pack with id '{LogText.Sanitize(trimmed)}' exists.");
            }

            if (!_store.TryResolvePackSourcePath(existingUser, out string? path, out _) || path is null)
            {
                throw new IOException("The stored pack file could not be resolved safely; the change was not applied.");
            }

            bool restoresBuiltIn = _store.BuiltInPacks.Any(p => string.Equals(p.Id, existingUser.Id, StringComparison.OrdinalIgnoreCase));
            byte[] previousBytes = File.ReadAllBytes(path);
            if (!CompiledDecoderPack.TryCompile(Encoding.UTF8.GetString(previousBytes), "<studio>", out CompiledDecoderPack? onDisk, out _) ||
                onDisk is null ||
                !string.Equals(onDisk.Id, existingUser.Id, StringComparison.OrdinalIgnoreCase))
            {
                throw new DecoderStudioConflictException(
                    $"The stored file for pack id '{LogText.Sanitize(trimmed)}' changed on disk; reload the inventory and retry.");
            }

            string summary =
                $"Decoder Studio deleted user pack '{existingUser.Id}' v{existingUser.Version} " +
                $"(primitive={existingUser.PrimitiveName}, sha256={Sha256Prefix(previousBytes)}" +
                (restoresBuiltIn ? ", built-in pack restored)" : ")");

            using IDisposable mutation = _store.BeginMutation();
            File.Delete(path);
            try
            {
                await AppendAuditAsync(AuditEventDeleted, safeActor, summary, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                RollbackOrQuarantine(userDirectory, path, previousBytes);
                throw;
            }

            _store.ReloadForMutation();
            _logger.LogInformation("Decoder Studio deleted pack '{PackId}' by {Actor}.", LogText.Sanitize(existingUser.Id), LogText.Sanitize(safeActor));

            return new DecoderStudioMutationResult
            {
                Succeeded = true,
                Action = "deleted",
                PackId = existingUser.Id,
                AuditEvent = AuditEventDeleted,
                AuditSummary = summary
            };
        }
        finally
        {
            _gate.Release();
        }
    }

    // ------------------------------------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------------------------------------

    private async Task AppendAuditAsync(string eventName, string actor, string summary, CancellationToken cancellationToken)
    {
        if (_ledger is null)
        {
            throw new IOException($"The WORM audit ledger is unavailable; {eventName} was not applied.");
        }

        try
        {
            await _ledger.AppendEntryAsync(new TumLogEntry
            {
                EventName = eventName,
                StandardAction = eventName,
                Category = LogCategory.AuditTrail,
                Severity = "Warning",
                UserId = actor,
                PayloadSanitized = summary,
                TimestampUtc = _timeProvider.GetUtcNow()
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to append WORM audit entry '{EventName}'; aborting decoder studio change.", eventName);
            throw new IOException($"Unable to record {eventName} WORM audit entry; the change was aborted.", ex);
        }
    }

    private static string BuildAuditSummary(string auditEvent, string packId, CompiledDecoderPack compiled, byte[] bytes, bool shadowsBuiltIn)
    {
        string verb = auditEvent switch
        {
            AuditEventImported => "imported",
            AuditEventUpdated => "updated",
            AuditEventOverridden => "stored a local override for built-in",
            _ => "created"
        };

        string logsource = $"{compiled.LogSource.Product}/{compiled.LogSource.Service}/{compiled.LogSource.Category ?? "-"}";
        return $"Decoder Studio {verb} pack '{packId}' v{compiled.Version} " +
               $"(primitive={compiled.PrimitiveName}, logsource={logsource}, sha256={Sha256Prefix(bytes)}" +
               (shadowsBuiltIn ? ", overrides built-in" : string.Empty) + ")";
    }

    private static string Sha256Prefix(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes))[..16].ToLowerInvariant();

    private static string ActionName(SaveMode mode) => mode switch
    {
        SaveMode.Create => "created",
        SaveMode.Replace => "replaced",
        SaveMode.Import => "imported",
        _ => "overridden"
    };

    private static DecoderStudioMutationResult Rejected(SaveMode mode, string? packId, DecoderPackValidationError error) => new()
    {
        Succeeded = false,
        Action = ActionName(mode),
        PackId = packId,
        Errors = [error]
    };

    private static string SafeActor(string? actor)
    {
        string value = string.IsNullOrWhiteSpace(actor) ? "admin" : actor.Trim();
        return value.Length > 128 ? value[..128] : value;
    }

    private static string RequireSingleLineSample(string? sample)
    {
        if (string.IsNullOrWhiteSpace(sample))
        {
            throw new ArgumentException("A sample log line is required.", nameof(sample));
        }

        if (sample.Length > LogDecoderPipeline.MaxRawLogLength)
        {
            throw new ArgumentException(
                $"Sample exceeds maximum permitted length of {LogDecoderPipeline.MaxRawLogLength} characters.",
                nameof(sample));
        }

        string trimmed = sample.Trim('\r', '\n');
        if (trimmed.Contains('\n') || trimmed.Contains('\r'))
        {
            throw new ArgumentException("Provide a single log line; multi-line samples are not supported.", nameof(sample));
        }

        return trimmed;
    }

    /// <summary>Resolves the pack text from exactly one of YAML/JSON text or a structured draft.</summary>
    private static bool TryBuildPackText(string? packText, DecoderStudioDraft? draft, out string text, out DecoderPackValidationError? error)
    {
        text = string.Empty;
        error = null;

        bool hasText = !string.IsNullOrWhiteSpace(packText);
        if (hasText == (draft is not null))
        {
            error = new DecoderPackValidationError("<studio>", null, "INVALID_REQUEST", "Provide exactly one of 'packText' or 'draft'.");
            return false;
        }

        if (hasText)
        {
            if (Encoding.UTF8.GetByteCount(packText!) > DecoderPackLimits.MaxPackFileBytes)
            {
                error = new DecoderPackValidationError(
                    "<studio>", null, "FILE_TOO_LARGE",
                    $"Decoder pack exceeds the maximum allowed {DecoderPackLimits.MaxPackFileBytes} bytes.");
                return false;
            }

            string candidate = packText!;
            if (candidate.TrimStart('﻿', ' ', '\t', '\r', '\n').StartsWith('{'))
            {
                // JSON packs are stored as canonical YAML so every stored pack has one on-disk shape.
                if (!DecoderPackParser.TryParse(candidate, "<studio>", out DecoderPackDefinition? def, out List<DecoderPackValidationError> errs) || def is null)
                {
                    error = errs.Count > 0 ? errs[0] : new DecoderPackValidationError("<studio>", null, "INVALID_JSON", "Invalid JSON pack.");
                    return false;
                }

                return TryWriteDefinition(def, out text, out error);
            }

            text = candidate;
            return true;
        }

        return TryWriteDefinition(ToDefinition(draft!), out text, out error);
    }

    private static bool TryWriteDefinition(DecoderPackDefinition def, out string text, out DecoderPackValidationError? error)
    {
        text = string.Empty;
        error = null;
        string yaml;
        try
        {
            yaml = DecoderPackYamlWriter.Write(def);
        }
        catch (ArgumentException ex)
        {
            error = new DecoderPackValidationError("<studio>", NullIfEmpty(def.Id), "INVALID_VALUE", ex.Message);
            return false;
        }

        // Fail closed unless the YAML parses back to exactly the definition that was written.
        if (!DecoderPackParser.TryParse(yaml, "<studio>", out DecoderPackDefinition? reparsed, out List<DecoderPackValidationError> errs) || reparsed is null)
        {
            error = errs.Count > 0 ? errs[0] : new DecoderPackValidationError("<studio>", NullIfEmpty(def.Id), "INVALID_YAML", "The pack could not be represented as YAML.");
            return false;
        }

        if (!string.Equals(DecoderPackYamlWriter.Write(reparsed), yaml, StringComparison.Ordinal))
        {
            error = new DecoderPackValidationError("<studio>", NullIfEmpty(def.Id), "INVALID_YAML", "The pack could not be represented as YAML without loss.");
            return false;
        }

        text = yaml;
        return true;
    }

    private static string? NullIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    private static string ToYaml(string text)
    {
        if (!text.TrimStart('﻿', ' ', '\t', '\r', '\n').StartsWith('{'))
        {
            return text;
        }

        return DecoderPackParser.TryParse(text, "<studio>", out DecoderPackDefinition? def, out _) && def is not null
            ? DecoderPackYamlWriter.Write(def)
            : text;
    }

    internal static bool IsSafeFileId(string id)
    {
        if (string.IsNullOrEmpty(id) || !SafeIdRegex.IsMatch(id) || id.Contains("..", StringComparison.Ordinal) || id.EndsWith('.'))
        {
            return false;
        }

        int dot = id.IndexOf('.');
        string stem = dot >= 0 ? id[..dot] : id;
        return !ReservedDeviceNames.Contains(stem);
    }

    private string ResolveDestination(string userDirectory, string packId, CompiledDecoderPack? existingUser)
    {
        if (existingUser is not null && _store.TryResolvePackSourcePath(existingUser, out string? existingPath, out _) && existingPath is not null)
        {
            return existingPath;
        }

        string candidate = Path.GetFullPath(Path.Combine(userDirectory, packId + ".yml"));
        string root = userDirectory.EndsWith(Path.DirectorySeparatorChar) ? userDirectory : userDirectory + Path.DirectorySeparatorChar;
        StringComparison cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!candidate.StartsWith(root, cmp) || !string.Equals(Path.GetDirectoryName(candidate), userDirectory.TrimEnd(Path.DirectorySeparatorChar), cmp))
        {
            throw new IOException("The pack id resolves outside the user-pack directory.");
        }

        return candidate;
    }

    private static void WriteAtomically(string userDirectory, string destination, byte[] bytes, bool overwrite = true)
    {
        DirectoryInfo root = Directory.CreateDirectory(userDirectory);
        if ((root.Attributes & FileAttributes.ReparsePoint) != 0 || root.LinkTarget is not null)
        {
            throw new IOException("The user-pack directory cannot be a symbolic link.");
        }

        if (File.Exists(destination))
        {
            var existing = new FileInfo(destination);
            if ((existing.Attributes & FileAttributes.ReparsePoint) != 0 || existing.LinkTarget is not null)
            {
                throw new IOException("The stored pack file is a symbolic link; the change was not applied.");
            }
        }

        string temp = Path.Combine(Path.GetDirectoryName(destination)!, "." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            File.WriteAllBytes(temp, bytes);
            File.Move(temp, destination, overwrite);
        }
        finally
        {
            if (File.Exists(temp))
            {
                try { File.Delete(temp); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        }
    }

    private void EnsureNotQuarantined()
    {
        if (_recoveryRequired || _store.ReloadsBlocked)
        {
            throw new DecoderStudioRecoveryRequiredException(
                "A previous decoder studio change could not be rolled back; studio changes are blocked until an operator restores the pack directory and restarts the service.");
        }
    }

    /// <summary>
    /// Restores the pre-change file after a failed audit append. When the restore itself fails, the unaudited on-disk
    /// state must never become active: all reloads are blocked (fail closed) and the caller gets a recovery-required error.
    /// </summary>
    private void RollbackOrQuarantine(string userDirectory, string destination, byte[]? previousBytes)
    {
        if (RestoreFile(userDirectory, destination, previousBytes))
        {
            return;
        }

        _recoveryRequired = true;
        _store.BlockReloads();
        throw new DecoderStudioRecoveryRequiredException(
            "The audit append failed and the pack file could not be rolled back; decoder studio changes and reloads are blocked until an operator restores the pack directory and restarts the service.");
    }

    private bool RestoreFile(string userDirectory, string destination, byte[]? previousBytes)
    {
        try
        {
            if (previousBytes is null)
            {
                File.Delete(destination);
                if (!ConfirmedAbsentProbe(destination))
                {
                    return false;
                }
            }
            else
            {
                WriteAtomically(userDirectory, destination, previousBytes);
            }

            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Any failure to restore or to confirm removal leaves unaudited bytes possible: never let it escape and
            // mask the quarantine.
            _logger.LogError(ex, "Decoder Studio could not roll back a pack file after a failed audit append.");
            return false;
        }
    }

    /// <summary>
    /// Confirms a file is gone. <see cref="File.Exists(string)"/> reports <c>false</c> on access errors, so only an explicit
    /// not-found result counts as absent; any other failure propagates and is treated as an unconfirmed rollback.
    /// </summary>
    internal static bool IsConfirmedAbsent(string path)
    {
        try
        {
            _ = File.GetAttributes(path);
            return false;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return true;
        }
    }

    private DecoderStudioPackEntry ToEntry(CompiledDecoderPack pack, HashSet<string> builtInIds)
    {
        bool isUser = _store.IsUserPack(pack);
        string origin = !isUser ? "builtin" : builtInIds.Contains(pack.Id) ? "override" : "user";
        return new DecoderStudioPackEntry
        {
            Id = pack.Id,
            Version = pack.Version,
            Vendor = pack.Vendor,
            Name = pack.Name,
            Primitive = pack.PrimitiveName,
            Priority = pack.Priority,
            LogSource = pack.LogSource,
            Origin = origin,
            Deletable = isUser
        };
    }

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max];

    // ------------------------------------------------------------------------------------------------
    // Draft <-> definition mapping
    // ------------------------------------------------------------------------------------------------

    internal static DecoderPackDefinition ToDefinition(DecoderStudioDraft draft)
    {
        var def = new DecoderPackDefinition
        {
            Id = draft.Id ?? string.Empty,
            Version = draft.Version ?? string.Empty,
            Vendor = draft.Vendor ?? string.Empty,
            Name = draft.Name,
            Description = draft.Description,
            Priority = draft.Priority,
            Format = draft.Format,
            EventName = draft.EventName,
            Category = draft.Category,
            Severity = draft.Severity,
            Timezone = draft.Timezone,
            HasLogSourceBlock = true,
            LogSourceProduct = draft.LogSource?.Product,
            LogSourceService = draft.LogSource?.Service,
            LogSourceCategory = draft.LogSource?.Category
        };

        DecoderStudioMatchDraft match = draft.Match ?? new DecoderStudioMatchDraft();
        def.Match.Literals = new List<string>(match.Literals ?? new List<string>());
        def.Match.ExcludeLiterals = new List<string>(match.ExcludeLiterals ?? new List<string>());
        def.Match.Condition = string.IsNullOrWhiteSpace(match.Condition) ? "any" : match.Condition;
        def.Match.IgnoreCase = match.IgnoreCase;

        def.Parse = ToParseDefinition(draft.Parse ?? new DecoderStudioParseDraft());

        DecoderStudioMappingsDraft mappings = draft.Mappings ?? new DecoderStudioMappingsDraft();
        def.Mappings.KeepUnmapped = mappings.KeepUnmapped;
        foreach (var kv in mappings.Normalized ?? new Dictionary<string, List<string>>())
        {
            if (kv.Value is { Count: > 0 })
            {
                def.Mappings.Normalized[kv.Key.Trim().ToLowerInvariant()] = kv.Value.Where(s => !string.IsNullOrWhiteSpace(s)).ToList();
            }
        }

        foreach (var kv in mappings.Attributes ?? new Dictionary<string, List<string>>())
        {
            if (kv.Value is { Count: > 0 })
            {
                def.Mappings.Attributes[kv.Key.Trim()] = kv.Value.Where(s => !string.IsNullOrWhiteSpace(s)).ToList();
            }
        }

        return def;
    }

    internal static DecoderPackParseDefinition ToParseDefinition(DecoderStudioParseDraft parse) => new()
    {
        Primitive = parse.Primitive ?? string.Empty,
        Delimiter = parse.Delimiter,
        KvSeparator = parse.KvSeparator,
        Quote = parse.Quote,
        Prefix = parse.Prefix,
        Headers = new List<string>(parse.Headers ?? new List<string>()),
        TrimFields = parse.TrimFields ?? true,
        MinColumns = parse.MinColumns,
        StrictColumns = parse.StrictColumns ?? false,
        ExpectColumn = parse.ExpectColumn,
        ExpectValue = parse.ExpectValue,
        Variant = parse.Variant,
        Pattern = parse.Pattern,
        IgnoreCase = parse.IgnoreCase ?? false,
        TimeoutMs = parse.TimeoutMs
    };


    internal static DecoderStudioDraft ToDraft(DecoderPackDefinition def) => new()
    {
        Id = def.Id,
        Version = def.Version,
        Vendor = def.Vendor,
        Name = def.Name,
        Description = def.Description,
        Priority = def.Priority,
        Format = def.Format,
        EventName = def.EventName,
        Category = def.Category,
        Severity = def.Severity,
        Timezone = def.Timezone,
        LogSource = new DecoderStudioLogSourceDraft
        {
            Product = def.LogSourceProduct,
            Service = def.LogSourceService,
            Category = def.LogSourceCategory
        },
        Match = new DecoderStudioMatchDraft
        {
            Literals = new List<string>(def.Match.Literals),
            Condition = def.Match.Condition,
            IgnoreCase = def.Match.IgnoreCase,
            ExcludeLiterals = new List<string>(def.Match.ExcludeLiterals)
        },
        Parse = ToParseDraft(def.Parse),
        Mappings = new DecoderStudioMappingsDraft
        {
            KeepUnmapped = def.Mappings.KeepUnmapped,
            Normalized = def.Mappings.Normalized.ToDictionary(kv => kv.Key, kv => new List<string>(kv.Value), StringComparer.OrdinalIgnoreCase),
            Attributes = def.Mappings.Attributes.ToDictionary(kv => kv.Key, kv => new List<string>(kv.Value), StringComparer.OrdinalIgnoreCase)
        }
    };

    internal static DecoderStudioParseDraft ToParseDraft(DecoderPackParseDefinition parse) => new()
    {
        Primitive = parse.Primitive,
        Delimiter = parse.Delimiter,
        KvSeparator = parse.KvSeparator,
        Quote = parse.Quote,
        Prefix = parse.Prefix,
        Headers = new List<string>(parse.Headers),
        TrimFields = parse.TrimFields,
        MinColumns = parse.MinColumns,
        StrictColumns = parse.StrictColumns,
        ExpectColumn = parse.ExpectColumn,
        ExpectValue = parse.ExpectValue,
        Variant = parse.Variant,
        Pattern = parse.Pattern,
        IgnoreCase = parse.IgnoreCase,
        TimeoutMs = parse.TimeoutMs
    };
}
