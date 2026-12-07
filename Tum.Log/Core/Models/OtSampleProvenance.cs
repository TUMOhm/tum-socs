// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Runtime.CompilerServices;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Core.Models
{
    /// <summary>
    /// Which entries are OT telemetry samples that this process decoded from a raw collector record. Only these may skip
    /// the WORM ledger: an event name is caller-supplied on structured ingest, so it proves nothing. The mark lives
    /// beside the object (never serialized), so a deserialized or copied entry never carries it and is sealed as usual.
    /// </summary>
    public static class OtSampleProvenance
    {
        /// <summary>The decoder whose samples are marked.</summary>
        public const string DecoderName = "OtProtocolLogDecoder";

        /// <summary>The event name of a sample.</summary>
        public const string SampleEventName = "OT.TELEMETRY.SAMPLE";

        private static readonly ConditionalWeakTable<TumLogEntry, object> Marked = new();

        /// <summary>Marks <paramref name="entry"/> when it came from <paramref name="decoded"/>, an OT sample decode.</summary>
        internal static void MarkIfSample(DecodedLogResult decoded, TumLogEntry entry)
        {
            if (decoded.Success && decoded.DecoderName == DecoderName && entry.EventName == SampleEventName)
            {
                Marked.AddOrUpdate(entry, Marked);
            }
        }

        /// <summary>Whether this exact entry object is an OT sample decoded in this process.</summary>
        public static bool IsDecodedSample(TumLogEntry entry) => Marked.TryGetValue(entry, out _);
    }
}
