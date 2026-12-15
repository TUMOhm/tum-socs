using System.Runtime.CompilerServices;

namespace Tum.MlCascadeBench.Stages;

/// <summary>
/// Stage 3: Zero-allocation Pure-C# Flattened Decision Tree Ensemble.
/// Traverses contiguous flat arrays (<see cref="FlattenedEnsemble"/>) with zero heap allocations,
/// zero reflection, and full .NET 8 Native AOT compatibility.
/// </summary>
public sealed class FlattenedTreeGate
{
    public readonly struct FlattenedTree
    {
        public readonly int[] FeatureIndices; // -1 indicates leaf node
        public readonly float[] Thresholds;
        public readonly float[] LeafValues;
        public readonly int[] LeftChildren;
        public readonly int[] RightChildren;

        public FlattenedTree(
            int[] featureIndices,
            float[] thresholds,
            float[] leafValues,
            int[] leftChildren,
            int[] rightChildren)
        {
            FeatureIndices = featureIndices;
            Thresholds = thresholds;
            LeafValues = leafValues;
            LeftChildren = leftChildren;
            RightChildren = rightChildren;
        }
    }

    private readonly FlattenedTree[] _trees;
    private readonly float _baseBias;

    public FlattenedTreeGate(FlattenedTree[] trees, float baseBias = -0.35f)
    {
        _trees = trees;
        _baseBias = baseBias;
    }

    /// <summary>
    /// Evaluates a raw payload span with 0 bytes of managed heap allocation.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public float Score(ReadOnlySpan<char> payload)
    {
        Span<float> features = stackalloc float[LexicalFeatureExtractor.FeatureCount];
        LexicalFeatureExtractor.Extract(payload, features);
        return PredictFromFeatures(features);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.AggressiveInlining)]
    public float PredictFromFeatures(ReadOnlySpan<float> features)
    {
        float sum = _baseBias;
        FlattenedTree[] trees = _trees;
        for (int t = 0; t < trees.Length; t++)
        {
            sum += EvaluateSingleTree(trees[t], features);
        }

        // Fast sigmoid
        return 1.0f / (1.0f + MathF.Exp(-sum));
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.AggressiveInlining)]
    private static float EvaluateSingleTree(in FlattenedTree tree, ReadOnlySpan<float> features)
    {
        int idx = 0;
        int[] fIdx = tree.FeatureIndices;
        float[] thresh = tree.Thresholds;
        float[] leaves = tree.LeafValues;
        int[] left = tree.LeftChildren;
        int[] right = tree.RightChildren;

        while (true)
        {
            int feature = fIdx[idx];
            if (feature < 0)
            {
                return leaves[idx];
            }

            idx = features[feature] <= thresh[idx] ? left[idx] : right[idx];
        }
    }

    public int TotalNodeCount
    {
        get
        {
            int count = 0;
            foreach (FlattenedTree t in _trees)
            {
                count += t.FeatureIndices.Length;
            }
            return count;
        }
    }

    /// <summary>
    /// Builds the default 8-tree flattened GBDT ensemble for obfuscated SQLi, XSS,
    /// and Prompt-Injection detection with hard-negative disambiguation.
    /// </summary>
    public static FlattenedTreeGate CreateDefault()
    {
        // Feature index reference:
        // 0: LengthNorm, 1: ShannonEntropy, 2: NonAsciiOrZwRatio, 3: PercentEncDensity,
        // 4: DoubleEncOrEntityHits, 5: SqlCommentSplitHits, 6: QuoteParenSemiDensity,
        // 7: AngleSlashDensity, 8: HexOrCharFnHits, 9: WhitespaceAnomalyRatio,
        // 10: CaseAlternationRatio, 11: XssIndicators, 12: SqlObfuscatedIndicators,
        // 13: PromptIndicators, 14: Base64BlobScore, 15: LeetspeakOrDotSplit

        var trees = new FlattenedTree[]
        {
            // Tree 0: SQL comment-split & obfuscated SQL vs benign ORM SQL
            new(
                featureIndices: [ 5,     12,    -1,    6,     -1,    -1,    -1 ],
                thresholds:     [ 0.10f, 0.30f, 0f,    0.04f, 0f,    0f,    0f ],
                leafValues:     [ 0f,    0f,   -0.25f, 0f,    0.35f, 0.95f, 1.35f ],
                leftChildren:   [ 1,     2,    -1,     4,    -1,    -1,    -1 ],
                rightChildren:  [ 3,     5,    -1,     6,    -1,    -1,    -1 ]
            ),
            // Tree 1: Double-URL / HTML-entity / Unicode homoglyph & zero-width obfuscation
            new(
                featureIndices: [ 4,     2,     3,     -1,    -1,    -1,    -1 ],
                thresholds:     [ 0.15f, 0.01f, 0.15f, 0f,    0f,    0f,    0f ],
                leafValues:     [ 0f,    0f,    0f,   -0.15f, 0.85f, 0.90f, 1.25f ],
                leftChildren:   [ 1,     2,     3,    -1,    -1,    -1,    -1 ],
                rightChildren:  [ 6,     5,     4,    -1,    -1,    -1,    -1 ]
            ),
            // Tree 2: XSS obfuscated indicators + angle/slash/case-alternation
            new(
                featureIndices: [ 11,    7,     -1,    10,    -1,    -1,    -1 ],
                thresholds:     [ 0.25f, 0.05f, 0f,    0.20f, 0f,    0f,    0f ],
                leafValues:     [ 0f,    0f,   -0.20f, 0f,    0.75f, 1.20f, 1.45f ],
                leftChildren:   [ 1,     2,    -1,     4,    -1,    -1,    -1 ],
                rightChildren:  [ 3,     5,    -1,     6,    -1,    -1,    -1 ]
            ),
            // Tree 3: Hex / CHAR() / fromCharCode / \u00 / \x evasion
            new(
                featureIndices: [ 8,     6,     11,    -1,    -1,    -1,    -1 ],
                thresholds:     [ 0.20f, 0.04f, 0.25f, 0f,    0f,    0f,    0f ],
                leafValues:     [ 0f,    0f,    0f,   -0.10f, 0.80f, 1.05f, 1.15f ],
                leftChildren:   [ 1,     2,     3,    -1,    -1,    -1,    -1 ],
                rightChildren:  [ 5,     4,     6,    -1,    -1,    -1,    -1 ]
            ),
            // Tree 4: Prompt Injection delimiters, override keywords, base64 & leetspeak
            new(
                featureIndices: [ 13,    15,    14,    -1,    -1,    -1,    -1 ],
                thresholds:     [ 0.25f, 0.20f, 0.10f, 0f,    0f,    0f,    0f ],
                leafValues:     [ 0f,    0f,    0f,   -0.20f, 0.70f, 1.10f, 1.25f ],
                leftChildren:   [ 1,     2,     3,    -1,    -1,    -1,    -1 ],
                rightChildren:  [ 6,     5,     4,    -1,    -1,    -1,    -1 ]
            ),
            // Tree 5: Case alternation & whitespace/tab/newline anomaly
            new(
                featureIndices: [ 10,    9,     -1,    6,     -1,    -1,    -1 ],
                thresholds:     [ 0.28f, 0.03f, 0f,    0.05f, 0f,    0f,    0f ],
                leafValues:     [ 0f,    0f,   -0.15f, 0f,    0.45f, 0.85f, 1.10f ],
                leftChildren:   [ 1,     2,    -1,     4,    -1,    -1,    -1 ],
                rightChildren:  [ 3,     5,    -1,     6,    -1,    -1,    -1 ]
            ),
            // Tree 6: Hard-negative suppressor (benign dev/ORM/telemetry logs)
            new(
                featureIndices: [ 12,    5,     4,     2,     -1,    -1,    -1 ],
                thresholds:     [ 0.25f, 0.10f, 0.15f, 0.01f, 0f,    0f,    0f ],
                leafValues:     [ 0f,    0f,    0f,    0f,   -0.35f, 0.05f, 0.10f ],
                leftChildren:   [ 1,     2,     3,     4,    -1,    -1,    -1 ],
                rightChildren:  [ 5,     6,     6,     6,    -1,    -1,    -1 ]
            ),
            // Tree 7: Structural punctuation + entropy interaction
            new(
                featureIndices: [ 6,     1,     -1,    12,    -1,    -1,    -1 ],
                thresholds:     [ 0.11f, 0.72f, 0f,    0.25f, 0f,    0f,    0f ],
                leafValues:     [ 0f,    0f,   -0.15f, 0f,    0.30f, 0.25f, 0.75f ],
                leftChildren:   [ 1,     2,    -1,     4,    -1,    -1,    -1 ],
                rightChildren:  [ 3,     5,    -1,     6,    -1,    -1,    -1 ]
            )
        };

        return new FlattenedTreeGate(trees, baseBias: -0.35f);
    }
}
