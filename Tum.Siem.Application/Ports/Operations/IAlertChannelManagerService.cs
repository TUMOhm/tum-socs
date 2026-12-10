// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Service contract for durable alert notification channel administration and live webhook testing.
/// </summary>
public interface IAlertChannelManagerService
{
    /// <summary>
    /// Lists all configured alert channels with masked endpoint URLs.
    /// </summary>
    IReadOnlyList<AlertChannelDto> GetChannels();

    /// <summary>
    /// Returns enabled channels with routing filters and credentials for internal dispatchers.
    /// </summary>
    IReadOnlyList<DispatchableAlertChannel> GetEnabledDispatchChannels() => Array.Empty<DispatchableAlertChannel>();

    /// <summary>
    /// Validates (including SSRF checks), creates, and atomically persists a new alert channel.
    /// </summary>
    (AlertChannelDto? Channel, string? Error) CreateChannel(CreateAlertChannelRequest request);

    /// <summary>
    /// Validates and updates an existing alert channel, persisting changes atomically.
    /// </summary>
    (AlertChannelDto? Channel, string? Error) UpdateChannel(string id, UpdateAlertChannelRequest request);

    /// <summary>
    /// Deletes an existing alert channel and updates persistent storage atomically.
    /// </summary>
    (bool Deleted, string? Error) DeleteChannel(string id);

    /// <summary>
    /// Dispatches a real HTTP POST connectivity test payload to the specified alert channel.
    /// Fails closed on HTTP errors, timeouts, or network failures.
    /// </summary>
    Task<(AlertChannelTestResponse? Result, string? Error)> TestChannelAsync(
        string id,
        CancellationToken cancellationToken = default);
}
