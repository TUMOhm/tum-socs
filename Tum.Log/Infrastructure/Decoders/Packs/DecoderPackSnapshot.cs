// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using Tum.Log.Core.Models.Decoders;

namespace Tum.Log.Infrastructure.Decoders.Packs
{
    /// <summary>
    /// Immutable point-in-time snapshot of all loaded declarative decoder packs, their compiled
    /// Aho-Corasick router, and any validation errors encountered during directory loading.
    /// Swapped atomically so ingestion threads never observe partial reload state.
    /// </summary>
    public sealed class DecoderPackSnapshot
    {
        public static readonly DecoderPackSnapshot Empty = new(
            generation: 0,
            loadedAtUtc: DateTimeOffset.UtcNow,
            directoryStatus: "disabled",
            packs: Array.Empty<CompiledDecoderPack>(),
            errors: Array.Empty<DecoderPackValidationError>(),
            router: AhoCorasickRouter.Empty);

        public DecoderPackSnapshot(
            long generation,
            DateTimeOffset loadedAtUtc,
            string directoryStatus,
            IReadOnlyList<CompiledDecoderPack> packs,
            IReadOnlyList<DecoderPackValidationError> errors,
            AhoCorasickRouter router)
        {
            Generation = generation;
            LoadedAtUtc = loadedAtUtc;
            DirectoryStatus = directoryStatus;
            Packs = packs;
            Errors = errors;
            Router = router;
        }

        public long Generation { get; }
        public DateTimeOffset LoadedAtUtc { get; }
        public string DirectoryStatus { get; }
        public IReadOnlyList<CompiledDecoderPack> Packs { get; }
        public IReadOnlyList<DecoderPackValidationError> Errors { get; }
        public AhoCorasickRouter Router { get; }
    }

    /// <summary>
    /// Lock-free provider of the current atomic <see cref="DecoderPackSnapshot"/> for <see cref="LogDecoderPipeline"/>.
    /// </summary>
    public interface IDecoderPackSnapshotProvider
    {
        /// <summary>Gets the current immutable decoder pack snapshot.</summary>
        DecoderPackSnapshot CurrentSnapshot { get; }
    }
}
