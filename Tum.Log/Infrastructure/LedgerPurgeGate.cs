// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Concurrent;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// In-process reader/writer gate per ledger directory: chain verifications share it, a retention purge holds it
    /// alone. A waiting purge blocks new verifications so it is not starved. Appends never take it.
    /// </summary>
    internal sealed class LedgerPurgeGate
    {
        private static readonly ConcurrentDictionary<string, LedgerPurgeGate> Gates = new(
            OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

        private readonly SemaphoreSlim _turnstile = new(1, 1);
        private readonly SemaphoreSlim _readerCount = new(1, 1);
        private readonly SemaphoreSlim _room = new(1, 1);
        private int _readers;

        public static LedgerPurgeGate For(string ledgerDirectory)
            => Gates.GetOrAdd(Path.TrimEndingDirectorySeparator(Path.GetFullPath(ledgerDirectory)), static _ => new LedgerPurgeGate());

        public async Task<IDisposable> EnterVerifyAsync(CancellationToken cancellationToken)
        {
            await _turnstile.WaitAsync(cancellationToken).ConfigureAwait(false);
            _turnstile.Release();

            await _readerCount.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (_readers == 0)
                {
                    await _room.WaitAsync(cancellationToken).ConfigureAwait(false);
                }

                _readers++;
            }
            finally
            {
                _readerCount.Release();
            }

            return new Releaser(ExitVerify);
        }

        public async Task<IDisposable> EnterPurgeAsync(CancellationToken cancellationToken)
        {
            await _turnstile.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await _room.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _turnstile.Release();
            }

            return new Releaser(() => _room.Release());
        }

        private void ExitVerify()
        {
            // Cannot block on a waiting reader: only a first reader waits inside this section, and then none is left to exit.
            _readerCount.Wait();
            try
            {
                if (--_readers == 0)
                {
                    _room.Release();
                }
            }
            finally
            {
                _readerCount.Release();
            }
        }

        private sealed class Releaser(Action release) : IDisposable
        {
            public void Dispose() => release();
        }
    }
}
