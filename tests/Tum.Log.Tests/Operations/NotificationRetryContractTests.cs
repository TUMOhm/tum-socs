// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Mail;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Xunit;

namespace Tum.Log.Tests.Operations;

/// <summary>
/// The retry contract of external notification delivery (<c>NotificationRetryPolicy</c>) and the per-channel delivery
/// record of the SLA breach notifier: which failures are retried, how many attempts, the backoff schedule, idempotency.
/// </summary>
public sealed class NotificationRetryContractTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"tum-notif-contract-{Guid.NewGuid():N}");

    public NotificationRetryContractTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    // ---- the policy, at its boundaries ------------------------------------------------------------------------------

    [Theory]
    [InlineData(-5, 1)]
    [InlineData(0, 1)]
    [InlineData(1, 1)]
    [InlineData(3, 3)]
    [InlineData(5, 5)]
    [InlineData(6, 5)]
    [InlineData(int.MaxValue, 5)]
    public void MaxAttempts_IsClampedToOneThroughFive(int configured, int expected)
        => Assert.Equal(expected, NotificationRetryPolicy.MaxAttempts(new ExternalNotificationOptions { MaxRetries = configured }));

    [Theory]
    [InlineData(500, 1, 500)]
    [InlineData(500, 2, 1_000)]
    [InlineData(500, 3, 2_000)]
    [InlineData(500, 4, 4_000)]
    [InlineData(0, 3, 0)]
    [InlineData(-1, 3, 0)]
    [InlineData(10_000, 1, 10_000)]
    [InlineData(10_000, 4, 80_000)]
    [InlineData(10_001, 1, 10_000)]
    [InlineData(int.MaxValue, 4, 80_000)]
    public void Backoff_DoublesAfterEachFailedAttemptAndIsCappedAtTenSecondsToStart(int initialMs, int failedAttempt, int expectedMs)
        => Assert.Equal(
            TimeSpan.FromMilliseconds(expectedMs),
            NotificationRetryPolicy.BackoffAfter(new ExternalNotificationOptions { InitialBackoffMs = initialMs }, failedAttempt));

    [Fact]
    public void Backoff_RejectsAnAttemptNumberBelowOne()
        => Assert.Throws<ArgumentOutOfRangeException>(
            () => NotificationRetryPolicy.BackoffAfter(new ExternalNotificationOptions(), 0));

    [Theory]
    [InlineData(-1, 1)]
    [InlineData(0, 1)]
    [InlineData(15, 15)]
    [InlineData(60, 60)]
    [InlineData(61, 60)]
    public void AttemptTimeout_IsClampedToOneThroughSixtySeconds(int configured, int expectedSeconds)
        => Assert.Equal(
            TimeSpan.FromSeconds(expectedSeconds),
            NotificationRetryPolicy.AttemptTimeout(new ExternalNotificationOptions { TimeoutSeconds = configured }));

    [Theory]
    [InlineData(429, true)]
    [InlineData(500, true)]
    [InlineData(503, true)]
    [InlineData(599, true)]
    [InlineData(499, false)]
    [InlineData(408, false)]
    [InlineData(404, false)]
    [InlineData(401, false)]
    [InlineData(400, false)]
    [InlineData(302, false)]
    public void OnlyTooManyRequestsAndServerErrorsAreRetryableHttpStatuses(int status, bool retryable)
        => Assert.Equal(retryable, NotificationRetryPolicy.IsRetryableHttpStatus(status));

    [Theory]
    [InlineData(SmtpStatusCode.ServiceNotAvailable, true)]
    [InlineData(SmtpStatusCode.MailboxBusy, true)]
    [InlineData(SmtpStatusCode.InsufficientStorage, true)]
    [InlineData(SmtpStatusCode.LocalErrorInProcessing, true)]
    [InlineData(SmtpStatusCode.GeneralFailure, true)]
    [InlineData(SmtpStatusCode.MailboxUnavailable, false)]
    [InlineData(SmtpStatusCode.ClientNotPermitted, false)]
    [InlineData(SmtpStatusCode.MustIssueStartTlsFirst, false)]
    [InlineData(SmtpStatusCode.CommandNotImplemented, false)]
    public void OnlyTemporarySmtpFailuresAreRetryable(SmtpStatusCode status, bool retryable)
        => Assert.Equal(retryable, NotificationRetryPolicy.IsRetryableSmtpFailure(new SmtpException(status)));

    // ---- the policy, enforced by the service ------------------------------------------------------------------------

    [Theory]
    [InlineData(0, 1)]
    [InlineData(1, 1)]
    [InlineData(3, 3)]
    [InlineData(5, 5)]
    [InlineData(99, 5)]
    public async Task AFailingHttpDelivery_StopsAtTheConfiguredAttemptCount(int maxRetries, int expectedAttempts)
    {
        var handler = new ScriptedHandler((_, _) => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var (service, _) = CreateService(handler, new ExternalNotificationOptions { MaxRetries = maxRetries, InitialBackoffMs = 0 }, ("hook", "https://hooks.example.com/a"));

        var outcomes = await service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>());

        Assert.False(Assert.Single(outcomes).Succeeded);
        Assert.Equal(expectedAttempts, handler.Calls);
        Assert.Equal(expectedAttempts, Assert.Single(service.GetRecentDeliveries("default")).AttemptCount);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.RequestTimeout)]
    public async Task AClientErrorIsNotRetried(HttpStatusCode status)
    {
        var handler = new ScriptedHandler((_, _) => new HttpResponseMessage(status));
        var (service, _) = CreateService(handler, new ExternalNotificationOptions { MaxRetries = 5, InitialBackoffMs = 0 }, ("hook", "https://hooks.example.com/a"));

        var outcomes = await service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>());

        Assert.False(Assert.Single(outcomes).Succeeded);
        Assert.Equal(1, handler.Calls);
    }

    [Theory]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.BadGateway)]
    public async Task ATemporaryServerResponseIsRetriedUntilItSucceeds(HttpStatusCode first)
    {
        var handler = new ScriptedHandler((_, call) => new HttpResponseMessage(call == 1 ? first : HttpStatusCode.OK));
        var (service, _) = CreateService(handler, new ExternalNotificationOptions { MaxRetries = 3, InitialBackoffMs = 0 }, ("hook", "https://hooks.example.com/a"));

        var outcomes = await service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>());

        Assert.True(Assert.Single(outcomes).Succeeded);
        Assert.Equal(2, handler.Calls);
    }

    [Fact]
    public async Task ATransportFailureIsRetried()
    {
        var handler = new ScriptedHandler((_, call) => call == 1 ? throw new HttpRequestException("connection reset") : new HttpResponseMessage(HttpStatusCode.OK));
        var (service, _) = CreateService(handler, new ExternalNotificationOptions { MaxRetries = 2, InitialBackoffMs = 0 }, ("hook", "https://hooks.example.com/a"));

        var outcomes = await service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>());

        Assert.True(Assert.Single(outcomes).Succeeded);
        Assert.Equal(2, handler.Calls);
    }

    [Fact]
    public async Task TheWaitBetweenAttemptsDoublesAndThereIsNoWaitAfterTheLastAttempt()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
        DateTimeOffset start = clock.GetUtcNow();
        var requestTimes = new List<TimeSpan>();
        var handler = new ScriptedHandler((_, _) =>
        {
            lock (requestTimes)
            {
                requestTimes.Add(clock.GetUtcNow() - start);
            }

            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        });
        var (service, _) = CreateServiceWithClock(
            handler,
            new ExternalNotificationOptions { MaxRetries = 4, InitialBackoffMs = 1_000 },
            clock,
            ("hook", "https://hooks.example.com/a"));

        var dispatch = service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>());
        int guard = 0;
        while (!dispatch.IsCompleted && guard++ < 2_000)
        {
            // A registered timer means the dispatch has recorded its request and is waiting out the backoff; only then is
            // the next advance safe. Completion is the other way out (the last attempt has no wait after it).
            await clock.WaitForPendingTimerOrAsync(dispatch);
            clock.Advance(TimeSpan.FromMilliseconds(500));
        }

        Assert.True(dispatch.IsCompleted);
        Assert.False(Assert.Single(await dispatch).Succeeded);
        // Requests at 0 s, then after waits of 1 s, 2 s and 4 s; nothing is waited for after the fourth attempt.
        Assert.Equal(
            [TimeSpan.Zero, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(7)],
            requestTimes);
    }

    [Fact]
    public async Task EveryAttemptAndEveryRedeliveryOfTheSameAlertCarriesTheSameIdempotencyKey_SignedOrNot()
    {
        var handler = new ScriptedHandler((_, call) => new HttpResponseMessage(call == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK));
        var (service, channelIds) = CreateService(handler, new ExternalNotificationOptions { MaxRetries = 3, InitialBackoffMs = 0 }, ("hook", "https://hooks.example.com/a"));
        string channelId = channelIds.Single();

        await service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>());   // attempt 1 fails, attempt 2 lands
        await service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>());   // a later redelivery of the same alert
        await service.DispatchToChannelsAsync("default", Alert("alt-2"), new HashSet<string>());   // a different alert

        var keys = handler.Headers.Select(h => h["Idempotency-Key"]).ToList();
        Assert.Equal(4, keys.Count);
        Assert.Equal($"alt-1.{channelId}", keys[0]);
        Assert.Equal(keys[0], keys[1]);
        Assert.Equal(keys[0], keys[2]);
        Assert.Equal($"alt-2.{channelId}", keys[3]);
        // The delivery id is the audit identity: the same on the attempts of one delivery, new for the next one.
        Assert.Equal(handler.Headers[0]["X-Tum-Delivery"], handler.Headers[1]["X-Tum-Delivery"]);
        Assert.NotEqual(handler.Headers[1]["X-Tum-Delivery"], handler.Headers[2]["X-Tum-Delivery"]);
        Assert.All(handler.Headers, h => Assert.False(h.ContainsKey("X-Tum-Signature")));
    }

    [Fact]
    public async Task ATemporarySmtpFailureIsRetriedAndAPermanentOneIsNot()
    {
        var transient = new ThrowingSmtp(new SmtpException(SmtpStatusCode.ServiceNotAvailable), failFirst: 1);
        var (service, _) = CreateEmailService(transient, new ExternalNotificationOptions { MaxRetries = 3, InitialBackoffMs = 0 });
        Assert.True(Assert.Single(await service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>())).Succeeded);
        Assert.Equal(2, transient.Calls);

        var permanent = new ThrowingSmtp(new SmtpException(SmtpStatusCode.ClientNotPermitted), failFirst: int.MaxValue);
        var (service2, _) = CreateEmailService(permanent, new ExternalNotificationOptions { MaxRetries = 5, InitialBackoffMs = 0 });
        Assert.False(Assert.Single(await service2.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>())).Succeeded);
        Assert.Equal(1, permanent.Calls);
    }

    [Fact]
    public async Task AFailedRecipientIsRetriedAloneWhenTemporaryAndNotAtAllWhenPermanent()
    {
        string[] both = ["a@example.com", "b@example.com"];
        var transient = new ThrowingSmtp(new SmtpFailedRecipientException(SmtpStatusCode.MailboxBusy, "b@example.com"), failFirst: 1);
        var (service, _) = CreateEmailService(transient, new ExternalNotificationOptions { MaxRetries = 3, InitialBackoffMs = 0 }, both);
        Assert.True(Assert.Single(await service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>())).Succeeded);
        Assert.Equal(both, transient.Recipients[0]);
        Assert.Equal(["b@example.com"], transient.Recipients[1]);   // the recipient that did not fail is not mailed twice

        var permanent = new ThrowingSmtp(new SmtpFailedRecipientException(SmtpStatusCode.MailboxUnavailable, "b@example.com"), failFirst: int.MaxValue);
        var (service2, _) = CreateEmailService(permanent, new ExternalNotificationOptions { MaxRetries = 5, InitialBackoffMs = 0 }, both);
        Assert.False(Assert.Single(await service2.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>())).Succeeded);
        Assert.Equal(1, permanent.Calls);

        // A refusal that names no recipient cannot be narrowed down, so it is not replayed either.
        var unnamed = new ThrowingSmtp(new SmtpFailedRecipientException(SmtpStatusCode.MailboxBusy, ""), failFirst: int.MaxValue);
        var (service3, _) = CreateEmailService(unnamed, new ExternalNotificationOptions { MaxRetries = 5, InitialBackoffMs = 0 }, both);
        Assert.False(Assert.Single(await service3.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>())).Succeeded);
        Assert.Equal(1, unnamed.Calls);
    }

    [Fact]
    public async Task OnlyTheTemporarilyFailedRecipientsOfAMultiRecipientRefusalAreRetried()
    {
        string[] three = ["a@example.com", "b@example.com", "c@example.com"];
        var mixed = new SmtpFailedRecipientsException("some recipients failed",
        [
            new SmtpFailedRecipientException(SmtpStatusCode.MailboxBusy, "b@example.com"),
            new SmtpFailedRecipientException(SmtpStatusCode.MailboxUnavailable, "c@example.com")
        ]);
        var smtp = new ThrowingSmtp(mixed, failFirst: 1);
        var (service, _) = CreateEmailService(smtp, new ExternalNotificationOptions { MaxRetries = 3, InitialBackoffMs = 0 }, three);
        Assert.True(Assert.Single(await service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>())).Succeeded);
        Assert.Equal(["b@example.com"], smtp.Recipients[1]);   // not a (accepted) and not c (refused for good)

        var allPermanent = new SmtpFailedRecipientsException("all refused",
        [
            new SmtpFailedRecipientException(SmtpStatusCode.MailboxUnavailable, "b@example.com"),
            new SmtpFailedRecipientException(SmtpStatusCode.MailboxUnavailable, "c@example.com")
        ]);
        var refused = new ThrowingSmtp(allPermanent, failFirst: int.MaxValue);
        var (service2, _) = CreateEmailService(refused, new ExternalNotificationOptions { MaxRetries = 5, InitialBackoffMs = 0 }, three);
        Assert.False(Assert.Single(await service2.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>())).Succeeded);
        Assert.Equal(1, refused.Calls);
    }

    // ---- per-channel delivery -----------------------------------------------------------------------------------------

    [Fact]
    public async Task DispatchToChannels_SkipsTheChannelsItIsToldHaveAcceptedTheAlertAndReportsEachOutcome()
    {
        var handler = new ScriptedHandler((request, _) => new HttpResponseMessage(request.RequestUri!.Host == "b.example.com" ? HttpStatusCode.BadRequest : HttpStatusCode.OK));
        var (service, ids) = CreateService(
            handler,
            new ExternalNotificationOptions { MaxRetries = 1, InitialBackoffMs = 0 },
            ("a", "https://a.example.com/hook"),
            ("b", "https://b.example.com/hook"));

        var first = await service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>());
        Assert.Equal([(ids[0], true), (ids[1], false)], first.OrderBy(o => o.ChannelId == ids[0] ? 0 : 1).Select(o => (o.ChannelId, o.Succeeded)));

        handler.Reset();
        var second = await service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string> { ids[0] });
        Assert.Equal(ids[1], Assert.Single(second).ChannelId);
        Assert.Equal(["b.example.com"], handler.Hosts);

        handler.Reset();
        Assert.Empty(await service.DispatchToChannelsAsync("default", Alert("alt-1"), new HashSet<string>(ids)));
        Assert.Empty(handler.Hosts);
    }

    [Fact]
    public async Task SlaNotifier_RetriesOnlyTheChannelsThatHaveNotAcceptedTheAlert()
    {
        var state = new Dictionary<string, HttpStatusCode> { ["a.example.com"] = HttpStatusCode.OK, ["b.example.com"] = HttpStatusCode.ServiceUnavailable };
        var handler = new ScriptedHandler((request, _) => new HttpResponseMessage(state[request.RequestUri!.Host]));
        var (channels, service, ids) = CreateServiceAndChannels(
            handler,
            new ExternalNotificationOptions { MaxRetries = 1, InitialBackoffMs = 0 },
            ("a", "https://a.example.com/hook"),
            ("b", "https://b.example.com/hook"));
        var notify = IncidentSlaChannelNotifier.Create("default", channels, service);
        var alert = Alert("sla-breach-inc-1");

        // One channel accepting does not make the delivery complete.
        Assert.False(await notify(alert, CancellationToken.None));
        Assert.Equal(["a.example.com", "b.example.com"], handler.Hosts.OrderBy(h => h, StringComparer.Ordinal));

        // The retry goes only to the channel that failed.
        handler.Reset();
        Assert.False(await notify(alert, CancellationToken.None));
        Assert.Equal(["b.example.com"], handler.Hosts);

        state["b.example.com"] = HttpStatusCode.OK;
        handler.Reset();
        Assert.True(await notify(alert, CancellationToken.None));
        Assert.Equal(["b.example.com"], handler.Hosts);
    }

    [Fact]
    public async Task SlaNotifier_StopsOwingAChannelThatWasRemovedAndKeepsAlertsApart()
    {
        var state = new Dictionary<string, HttpStatusCode> { ["a.example.com"] = HttpStatusCode.OK, ["b.example.com"] = HttpStatusCode.ServiceUnavailable };
        var handler = new ScriptedHandler((request, _) => new HttpResponseMessage(state[request.RequestUri!.Host]));
        var (channels, service, ids) = CreateServiceAndChannels(
            handler,
            new ExternalNotificationOptions { MaxRetries = 1, InitialBackoffMs = 0 },
            ("a", "https://a.example.com/hook"),
            ("b", "https://b.example.com/hook"));
        var notify = IncidentSlaChannelNotifier.Create("default", channels, service);

        Assert.False(await notify(Alert("sla-breach-inc-1"), CancellationToken.None));

        // A second alert has its own record: both channels are tried for it.
        handler.Reset();
        Assert.False(await notify(Alert("sla-breach-inc-2"), CancellationToken.None));
        Assert.Equal(["a.example.com", "b.example.com"], handler.Hosts.OrderBy(h => h, StringComparer.Ordinal));

        // The failing channel is deleted: what remains has accepted the first alert, so it is complete without a request.
        Assert.True(channels.DeleteChannel(ids[1]).Deleted);
        handler.Reset();
        Assert.True(await notify(Alert("sla-breach-inc-1"), CancellationToken.None));
        Assert.Empty(handler.Hosts);
    }

    [Fact]
    public async Task SlaNotifier_AllChannelsFailingKeepsTheWholeAlertPending()
    {
        var handler = new ScriptedHandler((_, _) => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var (channels, service, _) = CreateServiceAndChannels(
            handler,
            new ExternalNotificationOptions { MaxRetries = 1, InitialBackoffMs = 0 },
            ("a", "https://a.example.com/hook"),
            ("b", "https://b.example.com/hook"));
        var notify = IncidentSlaChannelNotifier.Create("default", channels, service);

        Assert.False(await notify(Alert("sla-breach-inc-1"), CancellationToken.None));
        handler.Reset();
        Assert.False(await notify(Alert("sla-breach-inc-1"), CancellationToken.None));
        Assert.Equal(2, handler.Hosts.Count);   // nothing accepted it, so both are tried again
    }

    [Fact]
    public async Task SlaNotifier_NeverResendsToAnAcceptingChannelEvenWithMoreThanTheTrackingLimitPending()
    {
        var state = new Dictionary<string, HttpStatusCode> { ["a.example.com"] = HttpStatusCode.OK, ["b.example.com"] = HttpStatusCode.ServiceUnavailable };
        var handler = new ScriptedHandler((request, _) => new HttpResponseMessage(state[request.RequestUri!.Host]));
        var (channels, service, _) = CreateServiceAndChannels(
            handler,
            new ExternalNotificationOptions { MaxRetries = 1, InitialBackoffMs = 0 },
            ("a", "https://a.example.com/hook"),
            ("b", "https://b.example.com/hook"));
        var notify = IncidentSlaChannelNotifier.Create("default", channels, service);
        int pending = IncidentSlaChannelNotifier.MaxTrackedAlerts + 1;

        for (int i = 0; i < pending; i++)
        {
            Assert.False(await notify(Alert($"sla-breach-{i}"), CancellationToken.None));
        }

        // Every later sweep retries only the failing channel for every pending alert, the over-limit one included.
        for (int sweep = 0; sweep < 2; sweep++)
        {
            handler.Reset();
            for (int i = 0; i < pending; i++)
            {
                Assert.False(await notify(Alert($"sla-breach-{i}"), CancellationToken.None));
            }

            Assert.Equal(pending, handler.Hosts.Count);
            Assert.All(handler.Hosts, host => Assert.Equal("b.example.com", host));
        }
    }

    [Fact]
    public async Task SlaNotifier_PrunesOnlyRecordsOfAlertsNoLongerRetriedOnceTheLimitIsReached()
    {
        var state = new Dictionary<string, HttpStatusCode> { ["a.example.com"] = HttpStatusCode.OK, ["b.example.com"] = HttpStatusCode.ServiceUnavailable };
        var handler = new ScriptedHandler((request, _) => new HttpResponseMessage(state[request.RequestUri!.Host]));
        var (channels, service, _) = CreateServiceAndChannels(
            handler,
            new ExternalNotificationOptions { MaxRetries = 1, InitialBackoffMs = 0 },
            ("a", "https://a.example.com/hook"),
            ("b", "https://b.example.com/hook"));
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
        var notify = IncidentSlaChannelNotifier.Create("default", channels, service, clock);

        // The first record is older than every other one by the time the limit is reached.
        Assert.False(await notify(Alert("sla-breach-old"), CancellationToken.None));
        clock.Advance(IncidentSlaChannelNotifier.StaleAfter - TimeSpan.FromMinutes(1));
        for (int i = 1; i < IncidentSlaChannelNotifier.MaxTrackedAlerts; i++)
        {
            Assert.False(await notify(Alert($"sla-breach-{i}"), CancellationToken.None));
        }

        // One minute short of the stale age: a new record does not remove the old one.
        Assert.False(await notify(Alert("sla-breach-new-1"), CancellationToken.None));
        handler.Reset();
        Assert.False(await notify(Alert("sla-breach-old"), CancellationToken.None));
        Assert.Equal(["b.example.com"], handler.Hosts);

        // Half a stale period later one alert is still being retried; at the full stale age the others were not touched,
        // so a new record prunes them (their alerts were resolved or taken over) but keeps the retried one.
        clock.Advance(IncidentSlaChannelNotifier.StaleAfter / 2);
        Assert.False(await notify(Alert("sla-breach-1"), CancellationToken.None));
        clock.Advance(IncidentSlaChannelNotifier.StaleAfter / 2);
        Assert.False(await notify(Alert("sla-breach-new-2"), CancellationToken.None));

        handler.Reset();
        Assert.False(await notify(Alert("sla-breach-1"), CancellationToken.None));
        Assert.Equal(["b.example.com"], handler.Hosts);

        handler.Reset();
        Assert.False(await notify(Alert("sla-breach-3"), CancellationToken.None));
        Assert.Equal(["a.example.com", "b.example.com"], handler.Hosts.OrderBy(h => h, StringComparer.Ordinal));
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------

    private static AlertNotification Alert(string id) => new()
    {
        AlertId = id,
        Title = "SLA breach",
        Description = "breach",
        RiskScore = 90,
        SeverityBand = RiskSeverityBand.Critical
    };

    private (ExternalNotificationService Service, List<string> ChannelIds) CreateService(
        ScriptedHandler handler,
        ExternalNotificationOptions options,
        params (string Name, string Url)[] channels)
    {
        var (_, service, ids) = CreateServiceAndChannels(handler, options, null, channels);
        return (service, ids);
    }

    private (ExternalNotificationService Service, List<string> ChannelIds) CreateServiceWithClock(
        ScriptedHandler handler,
        ExternalNotificationOptions options,
        TimeProvider time,
        params (string Name, string Url)[] channels)
    {
        var (_, service, ids) = CreateServiceAndChannels(handler, options, time, channels);
        return (service, ids);
    }

    private (AlertChannelManagerService Channels, ExternalNotificationService Service, List<string> ChannelIds) CreateServiceAndChannels(
        ScriptedHandler handler,
        ExternalNotificationOptions options,
        params (string Name, string Url)[] channels)
        => CreateServiceAndChannels(handler, options, null, channels);

    private (AlertChannelManagerService Channels, ExternalNotificationService Service, List<string> ChannelIds) CreateServiceAndChannels(
        ScriptedHandler handler,
        ExternalNotificationOptions options,
        TimeProvider? time,
        params (string Name, string Url)[] channels)
    {
        string dir = Path.Combine(_dir, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var http = new HttpClient(handler);
        var manager = new AlertChannelManagerService(
            new TumLogOptions { StorageDirectory = dir },
            http,
            logger: null,
            controlPlaneStore: null,
            notificationOptions: Options.Create(options));
        var ids = new List<string>();
        foreach (var (name, url) in channels)
        {
            var (channel, error) = manager.CreateChannel(new CreateAlertChannelRequest { Name = name, Type = "webhook", EndpointUrl = url, MinRiskScore = 50 });
            Assert.Null(error);
            ids.Add(channel!.Id);
        }

        var service = new ExternalNotificationService(manager, directHttpClient: http, options: Options.Create(options), timeProvider: time);
        return (manager, service, ids);
    }

    private (ExternalNotificationService Service, List<string> ChannelIds) CreateEmailService(ThrowingSmtp smtp, ExternalNotificationOptions options, string[]? recipients = null)
    {
        string dir = Path.Combine(_dir, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var manager = new AlertChannelManagerService(
            new TumLogOptions { StorageDirectory = dir },
            new HttpClient(new ScriptedHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK))),
            logger: null,
            controlPlaneStore: null,
            notificationOptions: Options.Create(options),
            smtpClient: smtp);
        var (channel, error) = manager.CreateChannel(new CreateAlertChannelRequest
        {
            Name = "mail",
            Type = "email",
            MinRiskScore = 50,
            SmtpHost = "smtp.example.com",
            SmtpPort = 587,
            SmtpFromAddress = "siem@example.com",
            SmtpToAddresses = recipients ?? ["soc@example.com"]
        });
        Assert.Null(error);
        var service = new ExternalNotificationService(manager, smtpClient: smtp, options: Options.Create(options));
        return (service, [channel!.Id]);
    }

    /// <summary>A clock that only moves on <see cref="Advance"/>, and whose timers (so <c>Task.Delay</c>) fire only then.</summary>
    private sealed class ManualTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private readonly List<ManualTimer> _timers = new();
        private DateTimeOffset _now = start;

        public override DateTimeOffset GetUtcNow() => _now;

        /// <summary>Completes when a timer is waiting for the clock to move, or when <paramref name="work"/> has finished.</summary>
        public async Task WaitForPendingTimerOrAsync(Task work)
        {
            var deadline = DateTime.UtcNow.AddSeconds(30);   // a hang guard only; it never orders events
            while (!work.IsCompleted && !HasPendingTimer())
            {
                Assert.True(DateTime.UtcNow < deadline, "Neither a pending timer nor completion was observed.");
                await Task.Yield();
            }
        }

        private bool HasPendingTimer()
        {
            lock (_timers)
            {
                return _timers.Any(t => t.DueAt is not null);
            }
        }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new ManualTimer(this, callback, state);
            timer.Change(dueTime, period);
            lock (_timers)
            {
                _timers.Add(timer);
            }

            return timer;
        }

        public void Advance(TimeSpan delta)
        {
            List<ManualTimer> due;
            lock (_timers)
            {
                _now += delta;
                due = _timers.Where(t => t.DueAt is { } at && at <= _now).ToList();
            }

            foreach (var timer in due)
            {
                timer.Fire();
            }
        }

        private sealed class ManualTimer(ManualTimeProvider owner, TimerCallback callback, object? state) : ITimer
        {
            public DateTimeOffset? DueAt { get; private set; }

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                DueAt = dueTime == Timeout.InfiniteTimeSpan ? null : owner._now + dueTime;
                return true;
            }

            public void Fire()
            {
                DueAt = null;
                callback(state);
            }

            public void Dispose() => DueAt = null;

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class ScriptedHandler(Func<HttpRequestMessage, int, HttpResponseMessage> respond) : HttpMessageHandler
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public List<string> Hosts { get; } = new();

        public List<Dictionary<string, string>> Headers { get; } = new();

        public void Reset()
        {
            lock (Hosts)
            {
                Hosts.Clear();
                Headers.Clear();
            }
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            int call = Interlocked.Increment(ref _calls);
            lock (Hosts)
            {
                Hosts.Add(request.RequestUri!.Host);
                Headers.Add(request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value), StringComparer.OrdinalIgnoreCase));
            }

            return Task.FromResult(respond(request, call));
        }
    }

    private sealed class ThrowingSmtp(SmtpException failure, int failFirst) : ISmtpDeliveryClient
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        /// <summary>The recipients of each send, in order.</summary>
        public List<string[]> Recipients { get; } = new();

        public Task SendAsync(string host, int port, bool useTls, string? username, string? password, string fromAddress, IReadOnlyList<string> toAddresses, string subject, string body, CancellationToken cancellationToken)
        {
            int call = Interlocked.Increment(ref _calls);
            lock (Recipients)
            {
                Recipients.Add(toAddresses.ToArray());
            }

            return call <= failFirst ? throw failure : Task.CompletedTask;
        }
    }
}
