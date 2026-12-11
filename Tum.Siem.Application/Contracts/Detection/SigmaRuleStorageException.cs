// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Detection;

/// <summary>
/// Raised when a Sigma rule's persisted file cannot be removed, so the rule was left active rather than reported as deleted.
/// </summary>
public sealed class SigmaRuleStorageException : IOException
{
    public SigmaRuleStorageException(string message, Exception innerException) : base(message, innerException)
    {
    }
}
