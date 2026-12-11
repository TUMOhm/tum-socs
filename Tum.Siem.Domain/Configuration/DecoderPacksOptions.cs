// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Configuration options for declarative YAML/JSON decoder packs loaded from a directory.
/// </summary>
public sealed class DecoderPacksOptions
{
    public const string SectionName = "Siem:DecoderPacks";

    /// <summary>
    /// Default relative directory containing built-in declarative YAML decoder packs.
    /// </summary>
    public const string DefaultDirectory = "decoder-packs";

    /// <summary>
    /// Directory containing declarative <c>.yml</c>/<c>.yaml</c>/<c>.json</c> decoder packs.
    /// Defaults to <see cref="DefaultDirectory"/> so built-in packs load automatically; set to a custom directory
    /// to override or set to an empty string to disable directory pack loading.
    /// </summary>
    public string Directory { get; set; } = DefaultDirectory;

    /// <summary>
    /// Subdirectory of the node storage directory (<c>Siem:StorageDirectory</c>) that holds operator-authored packs and
    /// built-in overrides saved from the Decoder Studio when <see cref="UserDirectory"/> is not set.
    /// </summary>
    public const string DefaultUserDirectoryName = "decoder-packs-user";

    /// <summary>
    /// Local directory for packs authored in the Decoder Studio. Empty (default) uses
    /// <see cref="DefaultUserDirectoryName"/> under the node storage directory. A user pack with the same id as a
    /// built-in pack overrides it; built-in pack files are never modified. Single node only: this directory is never
    /// distributed to other nodes or tenants.
    /// </summary>
    public string UserDirectory { get; set; } = string.Empty;

    /// <summary>
    /// When <c>true</c>, watches <see cref="Directory"/> for file changes and performs atomic snapshot reloads.
    /// </summary>
    public bool EnableHotReload { get; set; } = true;

    /// <summary>
    /// Debounce interval (milliseconds) coalescing rapid file edits before reloading (clamped to 50..10000 ms).
    /// </summary>
    public int ReloadDebounceMs { get; set; } = 300;

    public int EffectiveDebounceMs => Math.Clamp(ReloadDebounceMs, 50, 10_000);
}
