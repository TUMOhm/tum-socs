// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Net.Mail;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// The retry contract of one external notification delivery (one alert to one channel), in one place.
/// <list type="bullet">
/// <item>Attempts: <see cref="ExternalNotificationOptions.MaxRetries"/> is the total number of attempts, clamped to 1-5.</item>
/// <item>Retried: HTTP 429 and 5xx, a timed-out attempt (<see cref="ExternalNotificationOptions.TimeoutSeconds"/>, clamped to
/// 1-60 s), a transport failure, and transient SMTP statuses (for recipient failures only the failed recipients are resent).</item>
/// <item>Not retried, the delivery fails at once: a destination refused by the SSRF or HTTPS checks, an incomplete SMTP
/// configuration, any other HTTP status (4xx, 3xx), permanent SMTP statuses, and cancellation by the caller.</item>
/// <item>Backoff: the wait before attempt n+1 is <see cref="ExternalNotificationOptions.InitialBackoffMs"/> (clamped to
/// 0-10000) doubled n-1 times, with no jitter and no wait after the last attempt: at most 10 s, 20 s, 40 s and 80 s.</item>
/// <item>Idempotency: an HTTP delivery carries one <c>Idempotency-Key</c> (alert id and channel id) on every attempt, and on
/// every later redelivery of the same alert to the same channel, so a receiver can drop a repeat. Email has no such key,
/// so it is at-least-once.</item>
/// </list>
/// A delivery that exhausts its attempts is reported failed to the caller, which decides whether to try again later.
/// </summary>
internal static class NotificationRetryPolicy
{
    internal const int MinAttempts = 1;
    internal const int MaxAttemptsLimit = 5;
    internal const int MaxBackoffMs = 10_000;
    internal const int MinTimeoutSeconds = 1;
    internal const int MaxTimeoutSeconds = 60;

    internal static int MaxAttempts(ExternalNotificationOptions options)
        => Math.Clamp(options.MaxRetries, MinAttempts, MaxAttemptsLimit);

    internal static TimeSpan AttemptTimeout(ExternalNotificationOptions options)
        => TimeSpan.FromSeconds(Math.Clamp(options.TimeoutSeconds, MinTimeoutSeconds, MaxTimeoutSeconds));

    /// <summary>The wait after failed attempt <paramref name="failedAttempt"/> (1-based) before the next one.</summary>
    internal static TimeSpan BackoffAfter(ExternalNotificationOptions options, int failedAttempt)
    {
        if (failedAttempt < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(failedAttempt), "Attempts are numbered from 1.");
        }

        int baseMs = Math.Clamp(options.InitialBackoffMs, 0, MaxBackoffMs);
        return TimeSpan.FromMilliseconds((long)baseMs << (failedAttempt - 1));
    }

    internal static bool IsRetryableHttpStatus(int statusCode) => statusCode == 429 || statusCode >= 500;

    /// <summary>A server-side or temporary SMTP condition; anything else is permanent (refused recipient, bad command, auth).</summary>
    internal static bool IsTransientSmtpStatus(SmtpStatusCode statusCode) =>
        statusCode is SmtpStatusCode.ServiceNotAvailable
            or SmtpStatusCode.MailboxBusy
            or SmtpStatusCode.InsufficientStorage
            or SmtpStatusCode.LocalErrorInProcessing;

    /// <summary>
    /// A general SMTP failure (connection reset, TLS or socket error) is transient; every other status the server named is
    /// judged by <see cref="IsTransientSmtpStatus"/>.
    /// </summary>
    internal static bool IsRetryableSmtpFailure(SmtpException exception)
        => exception.StatusCode == SmtpStatusCode.GeneralFailure || IsTransientSmtpStatus(exception.StatusCode);
}
