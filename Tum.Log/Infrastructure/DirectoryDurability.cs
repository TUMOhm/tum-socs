// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.IO;
using System.Runtime.InteropServices;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>Commits a directory's entries (created and renamed names) to disk.</summary>
    public static class DirectoryDurability
    {
        private const int ReadOnly = 0;

        /// <summary>
        /// fsyncs <paramref name="directory"/> and throws <see cref="IOException"/> if that cannot be confirmed.
        /// Does nothing on Windows, which has no directory fsync (NTFS journals its metadata).
        /// </summary>
        public static void Flush(string directory)
        {
            if (OperatingSystem.IsWindows())
            {
                return;
            }

            int descriptor = Open(directory, ReadOnly);
            if (descriptor < 0)
            {
                throw new IOException($"Could not open directory '{directory}' to flush it (errno {Marshal.GetLastWin32Error()}).");
            }

            try
            {
                if (Fsync(descriptor) != 0)
                {
                    throw new IOException($"Could not flush directory '{directory}' to disk (errno {Marshal.GetLastWin32Error()}).");
                }
            }
            finally
            {
                _ = Close(descriptor);
            }
        }

        [DllImport("libc", EntryPoint = "open", SetLastError = true)]
        private static extern int Open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

        [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
        private static extern int Fsync(int descriptor);

        [DllImport("libc", EntryPoint = "close")]
        private static extern int Close(int descriptor);
    }
}
