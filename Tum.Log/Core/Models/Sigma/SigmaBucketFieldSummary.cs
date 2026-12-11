// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Collections.Generic;

namespace Tum.Trust.Security.Core.Models.Sigma
{
    /// <summary>
    /// How many rules require (and how many would be blocked for lack of) one bitmask-tracked event field.
    /// Counts only; no rule identifiers or content.
    /// </summary>
    public sealed class SigmaFieldRequirementCount
    {
        public string FieldName { get; set; } = string.Empty;
        public int RequiredByRuleCount { get; set; }
        public int MissingForRuleCount { get; set; }
    }

    /// <summary>
    /// Count-only summary of the Sigma logsource bucket an event lands in and the event fields that the bucket's
    /// enabled rules require. Produced off the hot path by <c>SigmaExplainTracer.SummarizeBucketFieldRequirements</c>.
    /// </summary>
    public sealed class SigmaBucketFieldSummary
    {
        public bool HasLogsourceTags { get; set; }
        public SigmaLogSourceTags ResolvedLogSource { get; set; } = new();
        public int TotalRuleCount { get; set; }
        public int GlobalBucketRuleCount { get; set; }
        public int CandidateRuleCount { get; set; }
        public int ScopedCandidateRuleCount { get; set; }
        public int EnabledScopedRuleCount { get; set; }
        public int BlockedByMissingFieldsCount { get; set; }
        public List<string> MatchedBuckets { get; set; } = new();
        public List<SigmaFieldRequirementCount> Fields { get; set; } = new();
    }
}
