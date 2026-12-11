// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Log.Core.Models;
using Tum.Log.Core.Models.Decoders;

namespace Tum.Log.Infrastructure.Decoders.Packs
{
    /// <summary>One key/value token a primitive extracted from the analyzed sample.</summary>
    public sealed record DecoderSampleField(string Key, string Value);

    /// <summary>
    /// Outcome of trying one parse primitive (with one set of options) against a sample line.
    /// </summary>
    /// <param name="Primitive">Primitive name (<c>kv</c>, <c>cef_leef</c>, <c>delimited</c>, <c>json</c>, <c>regex</c>).</param>
    /// <param name="Label">Short human-readable description of the option set that was tried.</param>
    /// <param name="Detected">Whether the primitive parsed the sample into a plausible structure.</param>
    /// <param name="Parse">The <c>parse</c> block (primitive plus options and generated headers) that produced this result.</param>
    /// <param name="Fields">Extracted tokens (empty when not detected).</param>
    /// <param name="Note">Why a primitive was not detected, or a usage hint.</param>
    public sealed record DecoderSampleCandidate(
        string Primitive,
        string Label,
        bool Detected,
        DecoderPackParseDefinition Parse,
        IReadOnlyList<DecoderSampleField> Fields,
        string? Note);

    /// <summary>
    /// Result of analyzing a sample line: every attempted candidate and the one recommended for authoring.
    /// </summary>
    public sealed record DecoderSampleAnalysis(
        string? RecommendedPrimitive,
        int RecommendedIndex,
        IReadOnlyList<DecoderSampleCandidate> Candidates);

    /// <summary>
    /// Tries each built-in parse primitive against one pasted sample line and reports the detected structure.
    /// Every attempt compiles a throwaway pack through <see cref="CompiledDecoderPack.TryCompile"/> and decodes with
    /// <see cref="CompiledDecoderPack.TryDecode"/>, so detection uses exactly the parsers and limits that production
    /// packs use. The analyzer holds no state and never stores or logs the sample.
    /// </summary>
    public static class DecoderSampleAnalyzer
    {
        private static readonly char[] DelimitedCandidates = [',', '\t', '|', ';'];

        /// <summary>Minimum extracted pairs for a <c>kv</c> candidate to count as detected.</summary>
        public const int MinKvPairs = 2;

        /// <summary>Minimum columns for a <c>delimited</c> candidate to count as detected.</summary>
        public const int MinDelimitedColumns = 3;

        /// <summary>
        /// Analyzes <paramref name="sample"/>. Throws <see cref="ArgumentException"/> for an empty or oversized sample.
        /// </summary>
        public static DecoderSampleAnalysis Analyze(string sample)
        {
            string line = RequireLine(sample);
            var candidates = new List<DecoderSampleCandidate>();

            candidates.Add(TryProbe(line, "cef_leef", "CEF / LEEF (auto)", new DecoderPackParseDefinition { Primitive = "cef_leef", Variant = "auto" }, minFields: 1));
            candidates.Add(TryProbe(line, "json", "JSON object", new DecoderPackParseDefinition { Primitive = "json" }, minFields: 1));
            candidates.Add(TryProbe(line, "kv", "key=value, whitespace separated", new DecoderPackParseDefinition { Primitive = "kv" }, MinKvPairs));
            foreach (char kvDelimiter in new[] { ',', ';', '|' })
            {
                if (line.Contains(kvDelimiter))
                {
                    candidates.Add(TryProbe(
                        line,
                        "kv",
                        $"key=value, '{kvDelimiter}' separated",
                        new DecoderPackParseDefinition { Primitive = "kv", Delimiter = kvDelimiter.ToString() },
                        MinKvPairs));
                }
            }

            foreach (char delimiter in DelimitedCandidates)
            {
                int columns = CountColumns(line, delimiter);
                if (columns < MinDelimitedColumns)
                {
                    continue;
                }

                string label = delimiter == '\t' ? "delimited, tab" : $"delimited, '{delimiter}'";
                if (columns > DecoderPackLimits.MaxMappedFields)
                {
                    candidates.Add(new DecoderSampleCandidate(
                        "delimited",
                        label,
                        false,
                        new DecoderPackParseDefinition { Primitive = "delimited", Delimiter = delimiter.ToString() },
                        Array.Empty<DecoderSampleField>(),
                        $"The line has {columns} columns; a delimited pack supports at most {DecoderPackLimits.MaxMappedFields}."));
                    continue;
                }

                var parse = new DecoderPackParseDefinition
                {
                    Primitive = "delimited",
                    Delimiter = delimiter.ToString(),
                    Headers = Enumerable.Range(1, columns).Select(i => "col_" + i).ToList()
                };
                candidates.Add(TryProbe(line, "delimited", label, parse, MinDelimitedColumns));
            }

            candidates.Add(new DecoderSampleCandidate(
                "regex",
                "regular expression",
                false,
                new DecoderPackParseDefinition { Primitive = "regex" },
                Array.Empty<DecoderSampleField>(),
                "Regex packs need an authored pattern with named groups; the studio cannot infer one."));

            int recommended = PickRecommended(candidates);
            return new DecoderSampleAnalysis(
                recommended >= 0 ? candidates[recommended].Primitive : null,
                recommended,
                candidates);
        }

        /// <summary>
        /// Analyzes <paramref name="sample"/> with one fixed, already-configured parser (a loaded pack keeps its own parse),
        /// so the extracted tokens carry exactly the keys that pack's mappings resolve against. The single candidate is
        /// recommended when it extracts at least one field.
        /// </summary>
        public static DecoderSampleAnalysis AnalyzeWithParser(string sample, DecoderPackParseDefinition parse)
        {
            ArgumentNullException.ThrowIfNull(parse);
            string line = RequireLine(sample);
            DecoderSampleCandidate candidate = TryProbe(line, parse.Primitive ?? string.Empty, "retained parser", parse, minFields: 1);
            return new DecoderSampleAnalysis(
                candidate.Detected ? candidate.Primitive : null,
                candidate.Detected ? 0 : -1,
                [candidate]);
        }

        private static string RequireLine(string sample)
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

            return sample.Trim('\r', '\n');
        }

        private static int PickRecommended(List<DecoderSampleCandidate> candidates)
        {
            // Structured self-describing formats win over positional guesses; within a primitive the richest parse wins.
            string[] precedence = ["cef_leef", "json", "kv", "delimited"];
            foreach (string primitive in precedence)
            {
                int best = -1;
                for (int i = 0; i < candidates.Count; i++)
                {
                    if (candidates[i].Detected &&
                        candidates[i].Primitive == primitive &&
                        (best < 0 || candidates[i].Fields.Count > candidates[best].Fields.Count))
                    {
                        best = i;
                    }
                }

                if (best >= 0)
                {
                    return best;
                }
            }

            return -1;
        }

        private static DecoderSampleCandidate TryProbe(
            string line,
            string primitive,
            string label,
            DecoderPackParseDefinition parse,
            int minFields)
        {
            var definition = new DecoderPackDefinition
            {
                Id = "studio-probe",
                Version = "0",
                Vendor = "studio",
                HasLogSourceBlock = true,
                LogSourceProduct = "studio",
                LogSourceService = "probe",
                Match = new DecoderPackMatchDefinition { Literals = new List<string> { "x" } },
                Parse = parse,
                Mappings = new DecoderPackMappingsDefinition { KeepUnmapped = true }
            };

            string yaml;
            try
            {
                yaml = DecoderPackYamlWriter.Write(definition);
            }
            catch (ArgumentException)
            {
                return new DecoderSampleCandidate(primitive, label, false, parse, Array.Empty<DecoderSampleField>(), "Probe could not be built.");
            }

            if (!CompiledDecoderPack.TryCompile(yaml, "<analyze>", out CompiledDecoderPack? pack, out _) || pack is null)
            {
                return new DecoderSampleCandidate(primitive, label, false, parse, Array.Empty<DecoderSampleField>(), "Probe pack did not compile.");
            }

            if (!pack.TryDecode(line, out DecodedLogResult? decoded) || decoded is null)
            {
                return new DecoderSampleCandidate(primitive, label, false, parse, Array.Empty<DecoderSampleField>(), "The primitive could not parse the sample.");
            }

            var fields = decoded.ExtractedFields
                .Where(kv => !string.IsNullOrWhiteSpace(kv.Key))
                .Take(DecoderPackLimits.MaxExtractedFields)
                .Select(kv => new DecoderSampleField(kv.Key, kv.Value ?? string.Empty))
                .ToList();

            bool detected = fields.Count >= minFields;
            return new DecoderSampleCandidate(
                primitive,
                label,
                detected,
                parse,
                fields,
                detected ? null : $"Fewer than {minFields} fields were extracted.");
        }

        private static int CountColumns(string line, char delimiter)
        {
            int columns = 1;
            bool inQuotes = false;
            foreach (char c in line)
            {
                if (c == '"')
                {
                    inQuotes = !inQuotes;
                }
                else if (c == delimiter && !inQuotes)
                {
                    columns++;
                }
            }

            return columns;
        }
    }
}
